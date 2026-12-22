use aes_gcm::aead::{Aead, Generate};
use aes_gcm::Nonce;
use fastcdc::v2020::FastCDC;
use opendal::{services, Operator};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tokio::fs;

use crate::crypto::{pad_id, unpad_id, KeyRing, KEY_ID_LEN};

const MIN: usize = 256 * 1024;
const AVG: usize = 1024 * 1024;
const MAX: usize = 4 * 1024 * 1024;
const NONCE_LEN: usize = 12;
/// Etiquette d'authentification AES-GCM ajoutee au texte chiffre.
const GCM_TAG_LEN: usize = 16;

/// Taille en clair de chaque chunk deja vue (un chunk est adresse par son contenu : sa taille ne change
/// jamais). Evite de refaire un `stat` + une requete par chunk a chaque lecture partielle d'un gros fichier.
/// Plafonnee : au-dela, on repart de zero plutot que de grossir sans fin.
static TAILLES_CHUNKS: std::sync::OnceLock<Mutex<std::collections::HashMap<String, u64>>> = std::sync::OnceLock::new();
const TAILLES_CHUNKS_MAX: usize = 500_000;

/// Directory the master encryption key is persisted under, independent of storage backend
/// (S3-backed stores still need a local place to keep the key). `PLASTE_DATA_DIR`, default
/// `./data`.
fn master_key_dir() -> PathBuf {
    PathBuf::from(std::env::var("PLASTE_DATA_DIR").unwrap_or_else(|_| "./data".to_string()))
}

pub struct ChunkStore {
    /// The hot backend, behind a lock so `activate_backend` can swap it at runtime (mirrors
    /// how `keyring` below is locked for `rotate`). `Operator` is a cheap `Arc`-like handle,
    /// so callers lock only long enough to clone it out, never across an `.await`.
    op: Mutex<Operator>,
    /// Local-fs root, kept for callers that still want a plain path (metadata only, not
    /// meaningful when backed by S3, and stale after `activate_backend` swaps to a different
    /// backend — only used by `chunk_path`, a best-effort debug helper).
    root: Option<PathBuf>,
    /// Keyring for chunk-blob encryption at rest — supports rotation (see `crypto::KeyRing`).
    /// Mutex only because `rotate` needs to mutate it; reads/writes take a brief lock.
    keyring: Mutex<KeyRing>,
    /// Optional cold-tier backend + db handle for hot/cold chunk tiering (see `tiering.rs`).
    /// `None` for stores built without `with_tiering` (existing callers): tiering is then a
    /// no-op and behavior is identical to before.
    cold: Option<Operator>,
    db: Option<hiqlite::Client>,
}

/// A `storage_backends` row's routing-relevant columns (id + how to build its `Operator`).
/// Used by `ChunkStore`'s shard/replica routing (`active_backends_by_role`/`locations_for`).
struct BackendCfgRow {
    id: i64,
    kind: String,
    config: String,
}
impl From<&mut hiqlite::Row<'_>> for BackendCfgRow {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self { id: row.get("id"), kind: row.get("kind"), config: row.get("config") }
    }
}
impl BackendCfgRow {
    fn config_json(&self) -> std::io::Result<serde_json::Value> {
        serde_json::from_str(&self.config)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("backend {} config corrupt: {e}", self.id)))
    }
}

impl ChunkStore {
    /// Local-disk backend rooted at `root` (opendal `services::Fs`).
    pub fn new_fs(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let builder = services::Fs::default().root(&root.to_string_lossy());
        let op = Operator::new(builder).expect("build fs operator").finish();
        let keyring = KeyRing::load_or_init(&master_key_dir()).expect("load keyring");
        Self { op: Mutex::new(op), root: Some(root), keyring: Mutex::new(keyring), cold: None, db: None }
    }

    /// Kept as an alias so existing call sites don't need to change.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self::new_fs(root)
    }

    /// S3 (or S3-compatible, e.g. MinIO via `endpoint`) backend.
    pub fn new_s3(
        bucket: &str,
        endpoint: Option<&str>,
        region: &str,
        access_key: &str,
        secret_key: &str,
    ) -> Self {
        let mut builder = services::S3::default()
            .bucket(bucket)
            .region(region)
            .access_key_id(access_key)
            .secret_access_key(secret_key);
        if let Some(endpoint) = endpoint {
            builder = builder.endpoint(endpoint);
        }
        let op = Operator::new(builder).expect("build s3 operator").finish();
        let keyring = KeyRing::load_or_init(&master_key_dir()).expect("load keyring");
        Self { op: Mutex::new(op), root: None, keyring: Mutex::new(keyring), cold: None, db: None }
    }

    /// Attaches a cold-tier backend + db handle, enabling hot/cold tiering (`tiering.rs`).
    /// Existing constructors (`new_fs`/`new_s3`/`from_env`) don't call this, so tiering stays
    /// a strict opt-in and every current caller is unaffected.
    pub fn with_tiering(mut self, cold: Operator, db: hiqlite::Client) -> Self {
        self.cold = Some(cold);
        self.db = Some(db);
        self
    }

    /// Attaches just a db handle (no cold tier), enabling the multi-backend shard/replica
    /// routing below (it needs to query `storage_backends`/`chunk_locations`) without opting
    /// into hot/cold tiering. `with_tiering` also sets `db`, so a store built via that path
    /// already gets shard/replica routing for free.
    pub fn with_db(mut self, db: hiqlite::Client) -> Self {
        self.db = Some(db);
        self
    }

    /// MVP cold tier: a second local directory (see task spec — real deployment would point
    /// this at S3 Glacier/IA via `new_s3` with different bucket/storage-class params instead).
    pub fn new_fs_cold(cold_root: impl Into<PathBuf>) -> Operator {
        let builder = services::Fs::default().root(&cold_root.into().to_string_lossy());
        Operator::new(builder).expect("build cold fs operator").finish()
    }

    /// Builds a `ChunkStore` from env vars: `PLASTE_STORAGE_BACKEND` (`"s3"` or `"fs"`,
    /// default `"fs"`). S3 needs `PLASTE_S3_BUCKET`, `PLASTE_S3_REGION`,
    /// `PLASTE_S3_ACCESS_KEY`, `PLASTE_S3_SECRET_KEY`, and optional `PLASTE_S3_ENDPOINT`.
    /// fs uses `PLASTE_DATA_DIR` (default `./data`) + `/chunks`.
    pub fn from_env() -> Self {
        let (kind, config) = Self::resolve_env_backend();
        if kind == "s3" {
            Self::new_s3(
                config["bucket"].as_str().unwrap(),
                config.get("endpoint").and_then(|v| v.as_str()),
                config["region"].as_str().unwrap(),
                config["access_key"].as_str().unwrap(),
                config["secret_key"].as_str().unwrap(),
            )
        } else {
            Self::new_fs(config["path"].as_str().unwrap())
        }
    }

    /// Resolves the same env vars `from_env` does into a `(kind, config)` pair matching the
    /// `storage_backends` table's shape. Used by `from_env` itself and by `main.rs` at
    /// startup to persist the very first bootstrap backend as a DB row (so the DB becomes the
    /// source of truth going forward — see storage_backends.rs).
    pub fn resolve_env_backend() -> (String, serde_json::Value) {
        let backend = std::env::var("PLASTE_STORAGE_BACKEND").unwrap_or_else(|_| "fs".to_string());
        if backend == "s3" {
            let bucket = std::env::var("PLASTE_S3_BUCKET").expect("PLASTE_S3_BUCKET required for s3 backend");
            let region = std::env::var("PLASTE_S3_REGION").expect("PLASTE_S3_REGION required for s3 backend");
            let access_key =
                std::env::var("PLASTE_S3_ACCESS_KEY").expect("PLASTE_S3_ACCESS_KEY required for s3 backend");
            let secret_key =
                std::env::var("PLASTE_S3_SECRET_KEY").expect("PLASTE_S3_SECRET_KEY required for s3 backend");
            let endpoint = std::env::var("PLASTE_S3_ENDPOINT").ok();
            (
                "s3".to_string(),
                serde_json::json!({
                    "bucket": bucket, "region": region, "access_key": access_key,
                    "secret_key": secret_key, "endpoint": endpoint,
                }),
            )
        } else {
            let data_dir = std::env::var("PLASTE_DATA_DIR").unwrap_or_else(|_| "./data".to_string());
            let chunks_dir = Path::new(&data_dir).join("chunks");
            ("fs".to_string(), serde_json::json!({ "path": chunks_dir.to_string_lossy() }))
        }
    }

    fn path_for(&self, hash: &str) -> String {
        format!("{}/{hash}", &hash[0..2])
    }

    /// Clones the current hot-backend handle out from behind the lock. `Operator` is a cheap
    /// `Arc`-like handle (see opendal docs), so this is not a meaningful clone cost, and it
    /// lets every call site `.await` without holding the lock across an await point.
    fn op(&self) -> Operator {
        self.op.lock().unwrap().clone()
    }

    /// Builds an `Operator` from an admin-defined backend config (see `storage_backends.rs`).
    /// `kind` is `"fs"` or `"s3"`; `config` is the JSON blob stored in the `storage_backends`
    /// table (`{"path": "..."}` for fs — including CIFS/NFS, which from Plaste's perspective
    /// is just a local path the OS has already mounted a network share onto; `{"bucket":...,
    /// "region":..., ...}` for s3). Shared by `activate_backend` (runtime swap) and `main.rs`
    /// (startup bootstrap-from-DB).
    pub fn build_operator(kind: &str, config: &serde_json::Value) -> std::io::Result<Operator> {
        match kind {
            "fs" => {
                let path = config
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "fs config missing 'path'"))?;
                let builder = services::Fs::default().root(path);
                Operator::new(builder).map(|b| b.finish()).map_err(to_io_err)
            }
            "s3" => {
                let get = |k: &str| -> std::io::Result<String> {
                    config
                        .get(k)
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("s3 config missing '{k}'")))
                };
                let mut builder = services::S3::default()
                    .bucket(&get("bucket")?)
                    .region(&get("region")?)
                    .access_key_id(&get("access_key")?)
                    .secret_access_key(&get("secret_key")?);
                if let Some(endpoint) = config.get("endpoint").and_then(|v| v.as_str()) {
                    builder = builder.endpoint(endpoint);
                }
                Operator::new(builder).map(|b| b.finish()).map_err(to_io_err)
            }
            other => Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("unknown backend kind {other:?}"))),
        }
    }

    /// Swaps the live hot backend to the one described by `kind`/`config`, taking effect
    /// immediately for all subsequent writes/reads. NOTE (deliberate MVP scope, same as
    /// hot/cold tiering's limitation): this does NOT migrate chunks already stored under the
    /// previously-active backend — only new writes land on the newly-activated backend. An
    /// admin switching backends is responsible for any migration of existing data.
    pub async fn activate_backend(&self, kind: &str, config: &serde_json::Value) -> std::io::Result<()> {
        let new_op = Self::build_operator(kind, config)?;
        *self.op.lock().unwrap() = new_op;
        Ok(())
    }

    /// Active `storage_backends` rows for a given role (`"shard"` / `"replica"` / `"primary"`).
    /// Empty (not an error) when there's no db attached (stores built without `with_tiering`/
    /// `with_db`) — those stores are the legacy single-hot-backend path unconditionally.
    async fn active_backends_by_role(&self, role: &str) -> Vec<BackendCfgRow> {
        let Some(db) = &self.db else { return Vec::new() };
        db.query_map(
            "SELECT id, kind, config FROM storage_backends WHERE role = $1 AND is_active = 1 ORDER BY id",
            hiqlite::params!(role),
        )
        .await
        .unwrap_or_default()
    }

    /// The `chunk_locations` rows recorded for `hash`, joined with their backend's kind/config
    /// (whatever's needed to build an `Operator` for each). Empty for legacy chunks (written
    /// before this feature existed, or written while only a plain `primary` backend was active).
    async fn locations_for(&self, hash: &str) -> Vec<BackendCfgRow> {
        let Some(db) = &self.db else { return Vec::new() };
        db.query_map(
            "SELECT sb.id AS id, sb.kind AS kind, sb.config AS config FROM chunk_locations cl \
             JOIN storage_backends sb ON sb.id = cl.backend_id WHERE cl.hash = $1 ORDER BY cl.created_at",
            hiqlite::params!(hash),
        )
        .await
        .unwrap_or_default()
    }

    /// Dedup-checks (against `op` specifically), encrypts if new, and writes the blob to `op`
    /// at `path`. Factored out of `write_chunk_bytes` so shard/replica routing can target
    /// arbitrary on-the-fly-built operators without duplicating the encrypt/dedup logic.
    async fn write_encrypted(&self, op: &Operator, path: &str, bytes: &[u8]) -> std::io::Result<()> {
        if !op.exists(path).await.map_err(to_io_err)? {
            let (key_id, ciphertext, nonce) = {
                let keyring = self.keyring.lock().unwrap();
                let (key_id, cipher) = keyring.current();
                let nonce = Nonce::generate();
                let ciphertext = cipher
                    .encrypt(&nonce, bytes)
                    .map_err(|e| std::io::Error::other(format!("chunk encryption failed: {e}")))?;
                (key_id.to_string(), ciphertext, nonce)
            };
            let mut stored = Vec::with_capacity(KEY_ID_LEN + NONCE_LEN + ciphertext.len());
            stored.extend_from_slice(&pad_id(&key_id));
            stored.extend_from_slice(&nonce);
            stored.extend_from_slice(&ciphertext);
            op.write(path, stored).await.map_err(to_io_err)?;
        }
        Ok(())
    }

    /// Shared per-chunk body (dedup-check, encrypt, write blob, routing, tiering bookkeeping)
    /// used by both `write` (CDC-splits a whole buffer) and `write_single_chunk` (already-hashed
    /// chunk from the client dedup-aware upload path, see chunk_upload.rs). Caller is
    /// responsible for `hash` actually matching `bytes` (verified at the HTTP boundary for
    /// the single-chunk path; always true for `write` since it computes the hash itself).
    ///
    /// Routing (multi-disk shard/replica support): if any active `shard`-role backends exist,
    /// the chunk is routed to exactly one of them, picked deterministically from the hash so
    /// repeated writes of the same content always land on the same shard as long as the shard
    /// *set* doesn't change (ponytail: resharding on shard-set-change isn't handled — existing
    /// chunks stay wherever they were originally routed; a real rebalance operation is out of
    /// scope). With no shard backends active, behavior is unchanged: the single hot `Operator`.
    /// Independently, if any active `replica`-role backends exist, the same bytes are ALSO
    /// written to all of them (best-effort: a failed replica write is logged and skipped, not
    /// fatal — availability-over-consistency, since the point of replicas is redundancy, not
    /// an all-or-nothing transaction). Every backend the chunk actually landed on gets a
    /// `chunk_locations` row, which is what the read path uses to find it again.
    async fn write_chunk_bytes(&self, hash: &str, bytes: &[u8]) -> std::io::Result<()> {
        let path = self.path_for(hash);
        let shard_backends = self.active_backends_by_role("shard").await;
        let replica_backends = self.active_backends_by_role("replica").await;

        let mut location_ids: Vec<i64> = Vec::new();
        let mut used_shard_or_replica = false;

        if !shard_backends.is_empty() {
            used_shard_or_replica = true;
            let idx = (hash.as_bytes()[0] as usize) % shard_backends.len();
            let target = &shard_backends[idx];
            let op = Self::build_operator(&target.kind, &target.config_json()?)?;
            self.write_encrypted(&op, &path, bytes).await?;
            location_ids.push(target.id);
        } else {
            self.write_encrypted(&self.op(), &path, bytes).await?;
            // If there's an active `primary`-role row tracked in storage_backends (the normal
            // case once an admin has ever used this API — see main.rs's bootstrap), record it
            // as this chunk's location too, so replica fan-out below has something to pair it
            // with. No row (a store with no db attached, or db attached but no primary row
            // ever inserted) just means no location gets recorded for it — purely legacy.
            if let Some(primary) = self.active_backends_by_role("primary").await.into_iter().next() {
                location_ids.push(primary.id);
            }
        }

        if !replica_backends.is_empty() {
            used_shard_or_replica = true;
            for replica in &replica_backends {
                let result = async {
                    let cfg = replica.config_json()?;
                    let op = Self::build_operator(&replica.kind, &cfg)?;
                    self.write_encrypted(&op, &path, bytes).await
                }
                .await;
                match result {
                    Ok(()) => location_ids.push(replica.id),
                    Err(e) => tracing::warn!("replica backend {} write failed for chunk {hash}: {e}", replica.id),
                }
            }
        }

        if let Some(db) = &self.db {
            let now = chrono::Utc::now().to_rfc3339();
            for id in &location_ids {
                let _ = db
                    .execute(
                        "INSERT OR IGNORE INTO chunk_locations (hash, backend_id, created_at) VALUES ($1, $2, $3)",
                        hiqlite::params!(hash.to_string(), *id, now.clone()),
                    )
                    .await;
            }
            // Tiering bookkeeping (chunk_access) only applies to the legacy single-hot-backend
            // path: once a chunk is shard/replica routed, hot/cold tiering (which only ever
            // reads/writes via `self.op()`) can't reach it anyway, so recording it there would
            // just confuse the tiering sweep. Unchanged behavior for plain-primary stores.
            if !used_shard_or_replica {
                let _ = db
                    .execute(
                        "INSERT INTO chunk_access (hash, tier, last_accessed, bytes) VALUES ($1, 'hot', $2, $3) \
                         ON CONFLICT(hash) DO UPDATE SET tier = 'hot', last_accessed = $2, bytes = $3",
                        hiqlite::params!(hash.to_string(), now, bytes.len() as i64),
                    )
                    .await;
            }
        }
        Ok(())
    }

    /// Splits data into content-defined chunks, writes new ones (dedup via BLAKE3 CAS),
    /// returns manifest (ordered list of chunk hashes) and total size.
    pub async fn write(&self, data: &[u8]) -> std::io::Result<(Vec<String>, i64)> {
        let mut manifest = Vec::new();
        for chunk in FastCDC::new(data, MIN, AVG, MAX) {
            let bytes = &data[chunk.offset..chunk.offset + chunk.length];
            let hash = blake3::hash(bytes).to_hex().to_string();
            self.write_chunk_bytes(&hash, bytes).await?;
            manifest.push(hash);
        }
        Ok((manifest, data.len() as i64))
    }

    /// Découpe et stocke le contenu d'un FICHIER sans jamais le charger entier.
    ///
    /// `write` prend un `&[u8]`, donc tout appelant doit d'abord tenir le
    /// fichier complet en memoire. Pour un envoi de plusieurs gigaoctets dans un
    /// conteneur limite a 1 Gio, ca ne reduit pas les performances : ca tue le
    /// processus, et coupe le stockage de tous les comptes.
    ///
    /// `StreamCDC` produit les memes frontieres de morceaux que `FastCDC` a
    /// parametres egaux, donc la deduplication reste identique entre les deux
    /// chemins : un fichier envoye d'une facon ou de l'autre partage ses morceaux.
    ///
    /// ponytail: lecture bloquante dans un contexte async, acceptable ici (voie
    /// de finalisation, hors chemin critique, et un morceau fait au plus 4 Mio).
    /// A passer en `spawn_blocking` si ca devient un point chaud.
    pub async fn write_from_path(&self, path: &std::path::Path) -> std::io::Result<(Vec<String>, i64)> {
        let file = std::fs::File::open(path)?;
        let mut manifest = Vec::new();
        let mut total: i64 = 0;
        for result in fastcdc::v2020::StreamCDC::new(file, MIN, AVG, MAX) {
            let chunk = result.map_err(std::io::Error::other)?;
            let hash = blake3::hash(&chunk.data).to_hex().to_string();
            self.write_chunk_bytes(&hash, &chunk.data).await?;
            total += chunk.length as i64;
            manifest.push(hash);
        }
        Ok((manifest, total))
    }

    /// Writes one already-hashed chunk (the chunk-aware upload path's `POST
    /// /chunks/upload/{hash}` — see chunk_upload.rs). Caller must have already verified
    /// `hash == blake3(bytes)` before calling this (this method trusts `hash` as given).
    pub async fn write_single_chunk(&self, hash: &str, bytes: &[u8]) -> std::io::Result<()> {
        self.write_chunk_bytes(hash, bytes).await
    }

    /// Reads the tier a chunk is currently stored in ('hot' if there's no tiering db attached
    /// or no row yet — i.e. the same behavior as before tiering existed).
    async fn tier_of(&self, hash: &str) -> String {
        let Some(db) = &self.db else { return "hot".to_string() };
        struct TierRow {
            tier: String,
        }
        impl From<&mut hiqlite::Row<'_>> for TierRow {
            fn from(row: &mut hiqlite::Row<'_>) -> Self {
                Self { tier: row.get("tier") }
            }
        }
        let row: Option<TierRow> = db
            .query_map_optional("SELECT tier FROM chunk_access WHERE hash = $1", hiqlite::params!(hash))
            .await
            .unwrap_or(None);
        row.map(|r| r.tier).unwrap_or_else(|| "hot".to_string())
    }

    /// Reads and decrypts a single chunk to plaintext. Split out of `read_manifest` so callers
    /// serving large files can walk a manifest chunk-by-chunk and stream each piece out as it
    /// arrives, instead of materializing the whole file in memory (see `sharing.rs`).
    pub async fn read_chunk(&self, hash: &str) -> std::io::Result<Vec<u8>> {
        let buf = self.read_chunk_encrypted(hash).await?;
        if buf.len() < KEY_ID_LEN + NONCE_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("chunk {hash} too short to contain a key id + nonce"),
            ));
        }
        let (key_id_bytes, rest) = buf.split_at(KEY_ID_LEN);
        let key_id_arr: [u8; KEY_ID_LEN] = key_id_bytes.try_into().unwrap();
        let key_id = unpad_id(&key_id_arr);
        let (nonce_bytes, ciphertext) = rest.split_at(NONCE_LEN);
        let nonce = Nonce::try_from(nonce_bytes)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad nonce length"))?;
        let keyring = self.keyring.lock().unwrap();
        let cipher = keyring.get(&key_id).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("chunk {hash} encrypted with unknown key id {key_id:?} (key rotated out / lost)"),
            )
        })?;
        cipher
            .decrypt(&nonce, ciphertext)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("chunk {hash} decryption failed: {e}")))
    }

    pub async fn read_manifest(&self, manifest: &[String]) -> std::io::Result<Vec<u8>> {
        let mut out = Vec::new();
        for hash in manifest {
            out.extend_from_slice(&self.read_chunk(hash).await?);
        }
        Ok(out)
    }

    /// Taille EN CLAIR d'un chunk, sans le lire ni le dechiffrer : on mesure le blob stocke (`stat`) et on
    /// retranche l'en-tete (identifiant de cle + nonce) et l'etiquette GCM. C'est ce qui permet de trouver
    /// le chunk qui contient un decalage donne sans relire tout ce qui precede.
    pub async fn chunk_plain_len(&self, hash: &str) -> std::io::Result<u64> {
        let cache = TAILLES_CHUNKS.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
        if let Some(n) = cache.lock().unwrap().get(hash) {
            return Ok(*n);
        }
        let path = self.path_for(hash);
        let mut stocke: Option<u64> = None;
        for loc in self.locations_for(hash).await {
            let Ok(cfg) = loc.config_json() else { continue };
            let Ok(op) = Self::build_operator(&loc.kind, &cfg) else { continue };
            if let Ok(m) = op.stat(&path).await {
                stocke = Some(m.content_length());
                break;
            }
        }
        if stocke.is_none() {
            // Meme ordre que `read_legacy` : palier chaud, puis froid.
            if let Ok(m) = self.op().stat(&path).await {
                stocke = Some(m.content_length());
            } else if let Some(cold) = &self.cold {
                if let Ok(m) = cold.stat(&path).await {
                    stocke = Some(m.content_length());
                }
            }
        }
        let stocke = stocke.ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, format!("chunk {hash} introuvable")))?;
        let surcout = (KEY_ID_LEN + NONCE_LEN + GCM_TAG_LEN) as u64;
        let n = stocke.checked_sub(surcout).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, format!("chunk {hash} trop court ({stocke} octets)"))
        })?;
        let mut c = cache.lock().unwrap();
        if c.len() >= TAILLES_CHUNKS_MAX {
            c.clear();
        }
        c.insert(hash.to_string(), n);
        Ok(n)
    }

    /// Les octets `[debut, fin]` (inclusifs) du fichier decrit par `manifest`, en lisant UNIQUEMENT les chunks
    /// qui recouvrent la plage. La memoire est bornee par la plage demandee, pas par la taille du fichier.
    pub async fn read_range(&self, manifest: &[String], debut: u64, fin: u64) -> std::io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity((fin - debut + 1).min(64 * 1024 * 1024) as usize);
        let mut pos = 0u64;
        for hash in manifest {
            if pos > fin {
                break;
            }
            let fin_chunk = pos + self.chunk_plain_len(hash).await?;
            if fin_chunk > debut {
                let data = self.read_chunk(hash).await?;
                let a = (debut.saturating_sub(pos) as usize).min(data.len());
                let b = (((fin + 1).min(fin_chunk) - pos) as usize).min(data.len());
                out.extend_from_slice(&data[a..b.max(a)]);
            }
            pos = fin_chunk;
        }
        Ok(out)
    }

    /// Reads a chunk's encrypted bytes, routing through `chunk_locations` when rows exist
    /// (shard/replica-written chunks): tries each recorded backend in order (shard/primary
    /// location first, then replicas) until one succeeds, so a replica going unreachable
    /// doesn't fail the read as long as another copy is reachable. Falls back to the plain
    /// hot-`Operator`/tiering path (unchanged from before this feature existed) when there are
    /// no `chunk_locations` rows for this hash — the legacy-chunk / plain-primary-mode case.
    async fn read_chunk_encrypted(&self, hash: &str) -> std::io::Result<Vec<u8>> {
        let locations = self.locations_for(hash).await;
        if locations.is_empty() {
            return self.read_legacy(hash).await;
        }
        let path = self.path_for(hash);
        let mut last_err: Option<std::io::Error> = None;
        for loc in &locations {
            let attempt = async {
                let cfg = loc.config_json()?;
                let op = Self::build_operator(&loc.kind, &cfg)?;
                op.read(&path).await.map(|b| b.to_vec()).map_err(to_io_err)
            }
            .await;
            match attempt {
                Ok(bytes) => return Ok(bytes),
                Err(e) => last_err = Some(e),
            }
        }
        // Derniere chance : le chemin conscient du tiering. `chunk_locations`
        // n'enregistre QUE le backend d'ecriture ; la retrogradation vers le
        // palier froid deplace le fichier sans toucher ces lignes. Un chunk
        // ecrit sur le backend fs primaire puis passe au froid avait donc une
        // ligne pointant vers /data/chunks, ou il n'est plus — et cette branche
        // rendait NotFound sans jamais essayer /data/chunks_cold. Le 05/09/2026
        // les 893 chunks de la prod sont partis au froid d'un coup : plus AUCUN
        // fichier telechargeable, avec un simple « Telechargement echoue ».
        if let Ok(bytes) = self.read_legacy(hash).await {
            return Ok(bytes);
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!(
                "chunk {hash}: all {} known location(s) failed to read, and the tiering fallback found nothing either; last error: {}",
                locations.len(),
                last_err.map(|e| e.to_string()).unwrap_or_else(|| "none".to_string())
            ),
        ))
    }

    /// The pre-multi-backend read path: hot/cold tiering via `self.op()`/`self.cold`.
    ///
    /// `chunk_access.tier` n'est qu'un indice de l'endroit ou chercher d'abord : `demote_to_cold` deplace le
    /// blob PUIS met la ligne a jour, donc un arret entre les deux laisse un blob froid note « hot ». Le
    /// croire sur parole rendait ce fichier illisible pour toujours (lien public vide du 07/10 au 22/12/2026).
    async fn read_legacy(&self, hash: &str) -> std::io::Result<Vec<u8>> {
        let path = self.path_for(hash);
        let hot = if self.tier_of(hash).await == "cold" { None } else { Some(self.op().read(&path).await) };
        let bytes = match (hot, &self.cold) {
            (Some(Ok(b)), _) => b.to_vec(),
            (Some(Err(e)), None) => return Err(to_io_err(e)),
            (_, cold) => {
                let cold = cold.as_ref().expect("chunk_access says cold but no cold tier attached");
                match cold.read(&path).await {
                    Ok(b) => {
                        // Promote back to hot on read: realistic tiering behavior — data that's
                        // re-accessed after going cold is likely to be accessed again soon.
                        let bytes = b.to_vec();
                        self.op().write(&path, bytes.clone()).await.map_err(to_io_err)?;
                        let _ = cold.delete(&path).await;
                        bytes
                    }
                    // Une lecture concurrente vient peut-etre de le remonter au chaud.
                    Err(e) => self.op().read(&path).await.map_err(|_| to_io_err(e))?.to_vec(),
                }
            }
        };
        if let Some(db) = &self.db {
            let now = chrono::Utc::now().to_rfc3339();
            let _ = db
                .execute(
                    "UPDATE chunk_access SET tier = 'hot', last_accessed = $1 WHERE hash = $2",
                    hiqlite::params!(now, hash.to_string()),
                )
                .await;
        }
        Ok(bytes)
    }

    /// Deplace UN chunk du chaud vers le froid. Rend `false` si le blob n'existe
    /// plus (deja ramasse par le gc) : ce n'est pas une erreur.
    async fn demote_to_cold(&self, hash: &str) -> std::io::Result<bool> {
        let (Some(db), Some(cold)) = (&self.db, &self.cold) else { return Ok(false) };
        let path = self.path_for(hash);
        let bytes = match self.op().read(&path).await {
            Ok(b) => b.to_vec(),
            Err(_) => return Ok(false),
        };
        // Ecrire le froid AVANT de supprimer le chaud : dans l'autre ordre, une
        // interruption entre les deux perdrait le chunk. Ici le pire cas est un
        // doublon, que la prochaine passe corrigera.
        cold.write(&path, bytes).await.map_err(to_io_err)?;
        self.op().delete(&path).await.map_err(to_io_err)?;
        db.execute(
            "UPDATE chunk_access SET tier = 'cold' WHERE hash = $1",
            hiqlite::params!(hash.to_string()),
        )
        .await
        .map_err(std::io::Error::other)?;
        Ok(true)
    }

    /// Demeut les chunks du chaud vers le froid, en deux passes.
    ///
    /// 1. Par AGE : tout ce qui n'a pas ete lu depuis `cold_after_days` jours.
    /// 2. Par TAILLE : si `hot_max_bytes` est donne et que le palier chaud le
    ///    depasse, on demeut du moins recemment accede au plus recent jusqu'a
    ///    repasser dessous.
    ///
    /// La seconde passe existe parce que la premiere ne borne RIEN : une rafale
    /// d'envois sur une journee reste sous le seuil de temps tout en remplissant
    /// le disque. Le palier chaud partageant `sda` avec le cluster, un
    /// debordement y provoque une DiskPressure qui deborde sur tout le noeud.
    ///
    /// Rend le nombre de chunks deplaces. Sans palier attache, `Ok(0)`.
    pub async fn run_tiering_sweep(
        &self,
        cold_after_days: i64,
        hot_max_bytes: Option<i64>,
    ) -> std::io::Result<u64> {
        let Some(db) = &self.db else { return Ok(0) };
        if self.cold.is_none() {
            return Ok(0);
        }

        struct HashRow {
            hash: String,
        }
        impl From<&mut hiqlite::Row<'_>> for HashRow {
            fn from(row: &mut hiqlite::Row<'_>) -> Self {
                Self { hash: row.get("hash") }
            }
        }
        struct TailleRow {
            total: i64,
        }
        impl From<&mut hiqlite::Row<'_>> for TailleRow {
            fn from(row: &mut hiqlite::Row<'_>) -> Self {
                Self { total: row.get("total") }
            }
        }

        let mut migrated = 0u64;

        // ---- passe 1 : age ----
        let cutoff = (chrono::Utc::now() - chrono::Duration::days(cold_after_days)).to_rfc3339();
        let rows: Vec<HashRow> = db
            .query_map(
                "SELECT hash FROM chunk_access WHERE tier = 'hot' AND last_accessed < $1",
                hiqlite::params!(cutoff),
            )
            .await
            .map_err(std::io::Error::other)?;
        for row in rows {
            if self.demote_to_cold(&row.hash).await? {
                migrated += 1;
            }
        }

        // ---- passe 2 : taille ----
        let Some(plafond) = hot_max_bytes else { return Ok(migrated) };

        // Rattrapage des lignes anterieures a la colonne `bytes` : sans elle
        // elles comptent pour 0, et le palier paraitrait plus petit qu'il n'est
        // — exactement l'erreur qui laisserait le disque se remplir. On les
        // mesure sur le stockage, par lots bornes pour ne pas transformer un
        // balayage en parcours integral.
        {
            struct AComplete {
                hash: String,
            }
            impl From<&mut hiqlite::Row<'_>> for AComplete {
                fn from(row: &mut hiqlite::Row<'_>) -> Self {
                    Self { hash: row.get("hash") }
                }
            }
            let heritees: Vec<AComplete> = db
                .query_map(
                    "SELECT hash FROM chunk_access WHERE tier = 'hot' AND bytes = 0 LIMIT 5000",
                    hiqlite::params!(),
                )
                .await
                .map_err(std::io::Error::other)?;
            for r in heritees {
                let taille = match self.op().stat(&self.path_for(&r.hash)).await {
                    Ok(m) => m.content_length() as i64,
                    Err(_) => continue, // blob disparu : le gc s'en occupera
                };
                let _ = db
                    .execute(
                        "UPDATE chunk_access SET bytes = $1 WHERE hash = $2",
                        hiqlite::params!(taille, r.hash),
                    )
                    .await;
            }
        }

        let total: Option<TailleRow> = db
            .query_map_optional(
                "SELECT COALESCE(SUM(bytes), 0) AS total FROM chunk_access WHERE tier = 'hot'",
                hiqlite::params!(),
            )
            .await
            .map_err(std::io::Error::other)?;
        let mut chaud = total.map(|t| t.total).unwrap_or(0);
        if chaud <= plafond {
            return Ok(migrated);
        }
        tracing::info!(
            "palier chaud a {} octets pour un plafond de {} : demotion des plus anciens",
            chaud, plafond
        );

        // Par lots : sans `LIMIT`, un palier a plusieurs millions de chunks
        // chargerait tout en memoire pour n'en demouvoir qu'une fraction.
        const LOT: i64 = 2000;
        while chaud > plafond {
            struct Candidat {
                hash: String,
                size: i64,
            }
            impl From<&mut hiqlite::Row<'_>> for Candidat {
                fn from(row: &mut hiqlite::Row<'_>) -> Self {
                    Self { hash: row.get("hash"), size: row.get("size") }
                }
            }
            let lot: Vec<Candidat> = db
                .query_map(
                    "SELECT hash, bytes AS size FROM chunk_access WHERE tier = 'hot' \
                     ORDER BY last_accessed ASC LIMIT $1",
                    hiqlite::params!(LOT),
                )
                .await
                .map_err(std::io::Error::other)?;
            if lot.is_empty() {
                // Plus rien de demouvable alors qu'on est au-dessus du plafond :
                // le palier est plein de chunks sans taille connue. On s'arrete
                // plutot que de boucler indefiniment.
                tracing::warn!("plafond du palier chaud non atteignable : plus aucun candidat");
                break;
            }
            let mut progresse = false;
            for c in lot {
                if chaud <= plafond {
                    break;
                }
                if self.demote_to_cold(&c.hash).await? {
                    chaud -= c.size;
                    migrated += 1;
                    progresse = true;
                }
            }
            if !progresse {
                tracing::warn!("aucun chunk demouvable dans le lot : arret du balayage par taille");
                break;
            }
        }

        Ok(migrated)
    }

    /// Local-disk path for a chunk blob, only meaningful for the fs backend (returns `None`
    /// for S3-backed stores). Prefer `chunk_exists` for backend-agnostic checks.
    pub fn chunk_path(&self, hash: &str) -> Option<PathBuf> {
        self.root.as_ref().map(|root| root.join(&hash[0..2]).join(hash))
    }

    pub async fn chunk_exists(&self, hash: &str) -> std::io::Result<bool> {
        let locations = self.locations_for(hash).await;
        if locations.is_empty() {
            return self.op().exists(&self.path_for(hash)).await.map_err(to_io_err);
        }
        let path = self.path_for(hash);
        for loc in &locations {
            if let Ok(cfg) = loc.config_json() {
                if let Ok(op) = Self::build_operator(&loc.kind, &cfg) {
                    if op.exists(&path).await.unwrap_or(false) {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    /// Removes a chunk blob from storage. Missing blob is not an error (already gone). Deletes
    /// from every recorded location (best-effort) and from BOTH tiers: `chunk_locations` only
    /// knows where a chunk was written, not that it was demoted to cold since. The
    /// `chunk_access` row goes last, so a failed delete stays visible to the gc sweep.
    pub async fn delete_chunk(&self, hash: &str) -> std::io::Result<()> {
        let path = self.path_for(hash);
        for loc in &self.locations_for(hash).await {
            if let Ok(cfg) = loc.config_json() {
                if let Ok(op) = Self::build_operator(&loc.kind, &cfg) {
                    let _ = op.delete(&path).await;
                }
            }
        }
        self.op().delete(&path).await.map_err(to_io_err)?;
        if let Some(cold) = &self.cold {
            cold.delete(&path).await.map_err(to_io_err)?;
        }
        if let Some(db) = &self.db {
            let _ = db.execute("DELETE FROM chunk_locations WHERE hash = $1", hiqlite::params!(hash.to_string())).await;
            let _ = db.execute("DELETE FROM chunk_access WHERE hash = $1", hiqlite::params!(hash.to_string())).await;
        }
        Ok(())
    }

    /// Derives a purpose-bound subkey from the master keyring's current key (see
    /// `KeyRing::derive_subkey`). Used by `sharing.rs` to sign short-lived download tickets so
    /// they need no extra secret and no extra dependency.
    pub fn derive_subkey(&self, context: &str) -> [u8; 32] {
        self.keyring.lock().unwrap().derive_subkey(context)
    }

    /// Rotates the master keyring: generates a new key, makes it current for all future
    /// writes, and keeps the old key(s) around so existing chunks still decrypt. Returns the
    /// new key id.
    pub async fn rotate_key(&self) -> std::io::Result<String> {
        let mut keyring = self.keyring.lock().unwrap();
        keyring.rotate(&master_key_dir())
    }
}

fn to_io_err(e: opendal::Error) -> std::io::Error {
    std::io::Error::other(e)
}

pub async fn ensure_dir(p: &Path) {
    let _ = fs::create_dir_all(p).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fs_backend_write_read_and_dedup() {
        let dir = tempfile::tempdir().unwrap();
        let store = ChunkStore::new_fs(dir.path());

        let data = b"hello world, this is some test chunk data for opendal".to_vec();
        let (manifest, size) = store.write(&data).await.unwrap();
        assert_eq!(size as usize, data.len());

        let read_back = store.read_manifest(&manifest).await.unwrap();
        assert_eq!(read_back, data);

        // second write of identical content should hit the dedup ("already exists") path
        // without erroring.
        let (manifest2, _) = store.write(&data).await.unwrap();
        assert_eq!(manifest, manifest2);
    }

    #[tokio::test]
    async fn chunks_are_encrypted_at_rest_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let store = ChunkStore::new_fs(dir.path());

        let data = b"plaintext that must not appear verbatim on disk".to_vec();
        let (manifest, _) = store.write(&data).await.unwrap();

        // Bypass ChunkStore and read the raw file the fs backend wrote.
        let hash = &manifest[0];
        let raw_path = dir.path().join(&hash[0..2]).join(hash);
        let raw = tokio::fs::read(&raw_path).await.unwrap();

        assert_ne!(raw, data, "stored bytes must not match plaintext");
        assert!(
            raw.len() >= data.len() + crate::crypto::KEY_ID_LEN + 12,
            "expect key_id + nonce + ciphertext (+ GCM tag) overhead"
        );

        // Round-trip through ChunkStore still yields the original plaintext.
        let read_back = store.read_manifest(&manifest).await.unwrap();
        assert_eq!(read_back, data);
    }

    /// Contenu pseudo-aleatoire (donc decoupe en plusieurs chunks par FastCDC), sans dependance de plus.
    fn contenu_pseudo_aleatoire(n: usize) -> Vec<u8> {
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    /// La taille en clair deduite du `stat` doit etre exacte pour CHAQUE chunk, et une plage doit rendre
    /// exactement les octets du fichier, y compris a cheval sur plusieurs chunks et en fin de fichier.
    #[tokio::test]
    async fn lecture_partielle_rend_les_bons_octets_sans_tout_relire() {
        let dir = tempfile::tempdir().unwrap();
        let store = ChunkStore::new_fs(dir.path());
        let data = contenu_pseudo_aleatoire(9 * 1024 * 1024 + 123);
        let (manifest, size) = store.write(&data).await.unwrap();
        assert!(manifest.len() >= 3, "le test doit couvrir plusieurs chunks, pas {}", manifest.len());

        let mut somme = 0u64;
        for h in &manifest {
            let lu = store.read_chunk(h).await.unwrap().len() as u64;
            assert_eq!(store.chunk_plain_len(h).await.unwrap(), lu, "taille deduite du stat != taille reelle");
            somme += lu;
        }
        assert_eq!(somme, size as u64);

        let n = data.len() as u64;
        for (a, b) in [(0, 0), (0, 99), (1_000_000, 1_000_005), (3_000_000, 7_000_000), (n - 10, n - 1), (0, n - 1), (n / 2, n - 1)] {
            let tranche = store.read_range(&manifest, a, b).await.unwrap();
            assert_eq!(tranche, data[a as usize..=b as usize], "plage {a}-{b}");
        }
    }

    /// L'invariant du plafond : des chunks TOUS recents (donc intouchables par
    /// la passe d'age) doivent quand meme etre demus si le palier chaud depasse
    /// la taille permise, et ce sont les moins recemment accedes qui partent.
    ///
    /// C'est precisement le cas que l'eviction par age ne couvrait pas, et qui
    /// aurait laisse le disque se remplir.
    #[tokio::test]
    async fn le_plafond_de_taille_demeut_meme_des_chunks_recents() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::init(dir.path().to_str().unwrap()).await;
        crate::tiering::init_schema(&db).await;

        let hot_dir = dir.path().join("chunks_hot");
        let cold_dir = dir.path().join("chunks_cold");
        tokio::fs::create_dir_all(&hot_dir).await.unwrap();
        tokio::fs::create_dir_all(&cold_dir).await.unwrap();
        let store =
            ChunkStore::new_fs(&hot_dir).with_tiering(ChunkStore::new_fs_cold(&cold_dir), db.clone());

        // Trois contenus distincts, donc trois chunks, tous ecrits a l'instant.
        let mut hashes = Vec::new();
        for i in 0..3u8 {
            let data = vec![b'a' + i; 40_000];
            let (manifest, _) = store.write(&data).await.unwrap();
            hashes.push(manifest[0].clone());
        }

        // Ordre d'anciennete d'acces explicite : hashes[0] le plus ancien.
        for (rang, h) in hashes.iter().enumerate() {
            let quand = (chrono::Utc::now() - chrono::Duration::minutes(30 - rang as i64))
                .to_rfc3339();
            db.execute(
                "UPDATE chunk_access SET last_accessed = $1 WHERE hash = $2",
                hiqlite::params!(quand, h.clone()),
            )
            .await
            .unwrap();
        }

        struct T {
            total: i64,
        }
        impl From<&mut hiqlite::Row<'_>> for T {
            fn from(row: &mut hiqlite::Row<'_>) -> Self {
                Self { total: row.get("total") }
            }
        }
        let avant: T = db
            .query_map_one(
                "SELECT COALESCE(SUM(bytes),0) AS total FROM chunk_access WHERE tier = 'hot'",
                hiqlite::params!(),
            )
            .await
            .unwrap();
        assert!(avant.total > 0, "le palier chaud doit contenir quelque chose");

        // Seuil d'age d'un an : la passe 1 ne peut RIEN demouvoir. Plafond a la
        // moitie du volume : seule la passe de taille peut agir.
        let plafond = avant.total / 2;
        let migres = store.run_tiering_sweep(365, Some(plafond)).await.unwrap();
        assert!(migres > 0, "le plafond doit avoir declenche des demotions");

        let apres: T = db
            .query_map_one(
                "SELECT COALESCE(SUM(bytes),0) AS total FROM chunk_access WHERE tier = 'hot'",
                hiqlite::params!(),
            )
            .await
            .unwrap();
        assert!(
            apres.total <= plafond,
            "palier chaud a {} apres balayage, plafond {}",
            apres.total,
            plafond
        );

        // Le plus anciennement accede doit etre parti le premier, et son blob
        // avoir change de place pour de vrai.
        let froid = cold_dir.join(&hashes[0][0..2]).join(&hashes[0]);
        assert!(froid.exists(), "le chunk le plus ancien doit etre dans le froid");
        let chaud = hot_dir.join(&hashes[0][0..2]).join(&hashes[0]);
        assert!(!chaud.exists(), "et avoir quitte le chaud");

        // Le plus recemment accede doit avoir survecu.
        let dernier = hot_dir.join(&hashes[2][0..2]).join(&hashes[2]);
        assert!(dernier.exists(), "le plus recemment accede doit rester chaud");
    }

    #[tokio::test]
    async fn tiering_sweep_migrates_cold_and_read_transparently_promotes_back_to_hot() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::init(dir.path().to_str().unwrap()).await;
        crate::tiering::init_schema(&db).await;

        let hot_dir = dir.path().join("chunks_hot");
        let cold_dir = dir.path().join("chunks_cold");
        tokio::fs::create_dir_all(&hot_dir).await.unwrap();
        tokio::fs::create_dir_all(&cold_dir).await.unwrap();

        let store = ChunkStore::new_fs(&hot_dir).with_tiering(ChunkStore::new_fs_cold(&cold_dir), db.clone());

        let data = b"tiered chunk data that should migrate hot to cold and back".to_vec();
        let (manifest, _size) = store.write(&data).await.unwrap();
        let hash = manifest[0].clone();

        // Backdate last_accessed so the sweep picks it up with a 1-day threshold.
        let old = (chrono::Utc::now() - chrono::Duration::days(2)).to_rfc3339();
        db.execute(
            "UPDATE chunk_access SET last_accessed = $1 WHERE hash = $2",
            hiqlite::params!(old, hash.clone()),
        )
        .await
        .unwrap();

        let migrated = store.run_tiering_sweep(1, None).await.unwrap();
        assert_eq!(migrated, 1);

        let hot_path = hot_dir.join(&hash[0..2]).join(&hash);
        let cold_path = cold_dir.join(&hash[0..2]).join(&hash);
        assert!(!hot_path.exists(), "blob should be gone from hot after migration");
        assert!(cold_path.exists(), "blob should now be in cold");

        // Transparent read: still returns correct plaintext via the cold path.
        let read_back = store.read_manifest(&manifest).await.unwrap();
        assert_eq!(read_back, data);

        // Promote-back-to-hot: after the read, blob is back in hot and tier is 'hot' again.
        assert!(hot_path.exists(), "blob should be promoted back to hot after read");
        assert!(!cold_path.exists(), "blob should be removed from cold after promotion");

        struct TierRow {
            tier: String,
        }
        impl From<&mut hiqlite::Row<'_>> for TierRow {
            fn from(row: &mut hiqlite::Row<'_>) -> Self {
                Self { tier: row.get("tier") }
            }
        }
        let row: Option<TierRow> = db
            .query_map_optional("SELECT tier FROM chunk_access WHERE hash = $1", hiqlite::params!(hash))
            .await
            .unwrap();
        assert_eq!(row.unwrap().tier, "hot");
    }

    #[test]
    fn s3_backend_constructs_without_panicking() {
        // Building the Operator is local/lazy; no network call happens until an actual
        // read/write, so this doesn't require real credentials or a live bucket.
        let _store = ChunkStore::new_s3(
            "test-bucket",
            Some("http://localhost:9000"),
            "us-east-1",
            "fake-access-key",
            "fake-secret-key",
        );
    }

    #[tokio::test]
    async fn activate_backend_swaps_hot_operator_for_new_writes() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let store = ChunkStore::new_fs(dir_a.path());

        let (manifest_a, _) = store.write(b"data written before activation").await.unwrap();
        let hash_a = manifest_a[0].clone();
        assert!(dir_a.path().join(&hash_a[0..2]).join(&hash_a).exists());

        let config = serde_json::json!({ "path": dir_b.path().to_string_lossy() });
        store.activate_backend("fs", &config).await.unwrap();

        let (manifest_b, _) = store.write(b"data written after activation, different bytes").await.unwrap();
        let hash_b = manifest_b[0].clone();
        assert!(dir_b.path().join(&hash_b[0..2]).join(&hash_b).exists(), "post-activation write should land in new backend");
        assert!(!dir_a.path().join(&hash_b[0..2]).join(&hash_b).exists(), "post-activation write should NOT land in old backend");
    }

    // ---------- multi-backend shard/replica routing ----------

    async fn insert_backend(db: &hiqlite::Client, name: &str, path: &std::path::Path, role: &str) -> i64 {
        let config = serde_json::json!({ "path": path.to_string_lossy() }).to_string();
        let row: crate::db::IdRow = db
            .execute_returning_map_one(
                "INSERT INTO storage_backends (name, kind, config, role, is_active, created_at) VALUES ($1, 'fs', $2, $3, 1, $4) RETURNING id",
                hiqlite::params!(name, config, role, chrono::Utc::now().to_rfc3339()),
            )
            .await
            .unwrap();
        row.id
    }

    /// Regression : `chunk_locations` n'enregistre que le backend d'ECRITURE, et
    /// la retrogradation vers le froid deplace le blob sans toucher ces lignes.
    /// La branche « locations » rendait donc NotFound sans jamais essayer le
    /// palier froid. En prod le 05/09/2026, les 893 chunks sont passes au froid
    /// d'un coup : plus aucun fichier telechargeable.
    #[tokio::test]
    async fn un_chunk_avec_une_location_reste_lisible_apres_passage_au_froid() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::init(dir.path().to_str().unwrap()).await;
        crate::storage_backends::init_schema(&db).await;
        crate::tiering::init_schema(&db).await;

        let hot_dir = dir.path().join("chunks_hot");
        let cold_dir = dir.path().join("chunks_cold");
        tokio::fs::create_dir_all(&hot_dir).await.unwrap();
        tokio::fs::create_dir_all(&cold_dir).await.unwrap();
        let store = ChunkStore::new_fs(&hot_dir)
            .with_tiering(ChunkStore::new_fs_cold(&cold_dir), db.clone());

        // Le backend chaud est enregistre : l'ecriture pose donc une ligne
        // chunk_locations, exactement comme la prod (ligne « bootstrap »).
        insert_backend(&db, "bootstrap", &hot_dir, "primary").await;

        let data = b"contenu qui doit rester lisible une fois passe au froid".to_vec();
        let (manifest, _) = store.write(&data).await.unwrap();
        let hash = &manifest[0];

        // Precondition du test : sans ligne chunk_locations, la lecture prendrait
        // read_legacy directement et ce test passerait meme sans le correctif.
        struct N {
            n: i64,
        }
        impl From<&mut hiqlite::Row<'_>> for N {
            fn from(row: &mut hiqlite::Row<'_>) -> Self {
                Self { n: row.get("n") }
            }
        }
        let rows: Vec<N> = db
            .query_map(
                "SELECT COUNT(*) as n FROM chunk_locations WHERE hash = $1",
                hiqlite::params!(hash),
            )
            .await
            .unwrap();
        assert_eq!(rows[0].n, 1, "le test doit passer par la branche chunk_locations");

        assert!(store.demote_to_cold(hash).await.unwrap(), "le chunk doit partir au froid");
        let rel = format!("{}/{hash}", &hash[0..2]);
        assert!(!hot_dir.join(&rel).exists(), "le blob ne doit plus etre au chaud");
        assert!(cold_dir.join(&rel).exists(), "le blob doit etre au froid");

        assert_eq!(store.read_chunk(hash).await.unwrap(), data);

        // Demotion interrompue : blob deja au froid, ligne encore a « hot ».
        assert!(store.demote_to_cold(hash).await.unwrap());
        db.execute("UPDATE chunk_access SET tier = 'hot' WHERE hash = $1", hiqlite::params!(hash.to_string()))
            .await
            .unwrap();
        assert_eq!(store.read_chunk(hash).await.unwrap(), data);
        assert!(hot_dir.join(&rel).exists(), "le blob doit etre remonte au chaud");

        // L'inverse : ligne « cold », blob au chaud.
        db.execute("UPDATE chunk_access SET tier = 'cold' WHERE hash = $1", hiqlite::params!(hash.to_string()))
            .await
            .unwrap();
        store.read_legacy(hash).await.expect("lu au chaud malgre la ligne");

        // Perdu des deux cotes : une erreur, pas une panique.
        std::fs::remove_file(hot_dir.join(&rel)).unwrap();
        assert!(store.read_chunk(hash).await.is_err());
    }

    async fn setup_store_with_db() -> (ChunkStore, hiqlite::Client, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::init(dir.path().to_str().unwrap()).await;
        crate::storage_backends::init_schema(&db).await;
        let primary_dir = dir.path().join("primary");
        tokio::fs::create_dir_all(&primary_dir).await.unwrap();
        let store = ChunkStore::new_fs(&primary_dir).with_db(db.clone());
        (store, db, dir)
    }

    #[tokio::test]
    async fn shard_routing_spreads_chunks_and_reads_back_correctly() {
        let (store, db, dir) = setup_store_with_db().await;
        let shard_a = dir.path().join("shard_a");
        let shard_b = dir.path().join("shard_b");
        tokio::fs::create_dir_all(&shard_a).await.unwrap();
        tokio::fs::create_dir_all(&shard_b).await.unwrap();
        insert_backend(&db, "shard-a", &shard_a, "shard").await;
        insert_backend(&db, "shard-b", &shard_b, "shard").await;

        // Enough distinct chunks that both shards are exercised (each write is its own
        // dedup'd content, so each gets independently hashed/routed).
        let mut manifests = Vec::new();
        for i in 0..12 {
            let data = format!("shard test payload number {i} with some distinguishing content").into_bytes();
            let (manifest, _) = store.write(&data).await.unwrap();
            manifests.push((manifest, data));
        }

        struct LocRow {
            backend_id: i64,
        }
        impl From<&mut hiqlite::Row<'_>> for LocRow {
            fn from(row: &mut hiqlite::Row<'_>) -> Self {
                Self { backend_id: row.get("backend_id") }
            }
        }
        let mut distinct_backends = std::collections::HashSet::new();
        for (manifest, _) in &manifests {
            for hash in manifest {
                let rows: Vec<LocRow> = db
                    .query_map("SELECT backend_id FROM chunk_locations WHERE hash = $1", hiqlite::params!(hash))
                    .await
                    .unwrap();
                assert_eq!(rows.len(), 1, "shard-only chunk should have exactly one location row");
                distinct_backends.insert(rows[0].backend_id);
            }
        }
        assert_eq!(distinct_backends.len(), 2, "both shards should have been used across this many chunks");

        for (manifest, data) in &manifests {
            let read_back = store.read_manifest(manifest).await.unwrap();
            assert_eq!(&read_back, data, "read-back must be byte-correct regardless of which shard it landed on");
        }
    }

    #[tokio::test]
    async fn replica_routing_survives_one_replica_going_missing() {
        let (store, db, dir) = setup_store_with_db().await;
        let primary_dir = dir.path().join("primary");
        let replica_a = dir.path().join("replica_a");
        let replica_b = dir.path().join("replica_b");
        tokio::fs::create_dir_all(&replica_a).await.unwrap();
        tokio::fs::create_dir_all(&replica_b).await.unwrap();
        // Register the store's own hot backend as a tracked `primary` row too, so its writes
        // also get a chunk_locations row (the realistic case once storage_backends has ever
        // been used via the admin API — see main.rs's bootstrap-row behavior).
        insert_backend(&db, "primary", &primary_dir, "primary").await;
        insert_backend(&db, "replica-a", &replica_a, "replica").await;
        insert_backend(&db, "replica-b", &replica_b, "replica").await;

        let data = b"replicated chunk data that must survive one disk vanishing".to_vec();
        let (manifest, _) = store.write(&data).await.unwrap();
        let hash = &manifest[0];

        struct LocRow {
            backend_id: i64,
        }
        impl From<&mut hiqlite::Row<'_>> for LocRow {
            fn from(row: &mut hiqlite::Row<'_>) -> Self {
                Self { backend_id: row.get("backend_id") }
            }
        }
        let rows: Vec<LocRow> = db
            .query_map("SELECT backend_id FROM chunk_locations WHERE hash = $1", hiqlite::params!(hash))
            .await
            .unwrap();
        // No shard backends active, so the primary path also gets a location row alongside
        // both replicas: 3 locations total (primary + replica-a + replica-b).
        assert_eq!(rows.len(), 3, "expected primary + 2 replica locations");

        // Confirm the chunk actually landed in both replica directories on disk.
        let rel_path = format!("{}/{hash}", &hash[0..2]);
        assert!(replica_a.join(&rel_path).exists(), "chunk should be in replica-a");
        assert!(replica_b.join(&rel_path).exists(), "chunk should be in replica-b");

        // Simulate replica-a's disk becoming unavailable by deleting its blob directly.
        tokio::fs::remove_file(replica_a.join(&rel_path)).await.unwrap();

        let read_back = store.read_manifest(&manifest).await.unwrap();
        assert_eq!(read_back, data, "read must still succeed via replica-b (or primary) after replica-a vanishes");
    }

    #[tokio::test]
    async fn legacy_chunk_with_no_location_rows_falls_back_to_hot_operator() {
        let (store, db, _dir) = setup_store_with_db().await;

        // Write with no shard/replica backends configured at all: pure legacy path, no
        // chunk_locations rows recorded (matches behavior before this feature existed).
        let data = b"legacy pre-feature chunk, no chunk_locations row".to_vec();
        let (manifest, _) = store.write(&data).await.unwrap();
        let hash = &manifest[0];

        struct CountRow {
            n: i64,
        }
        impl From<&mut hiqlite::Row<'_>> for CountRow {
            fn from(row: &mut hiqlite::Row<'_>) -> Self {
                Self { n: row.get("n") }
            }
        }
        let rows: Vec<CountRow> = db
            .query_map("SELECT COUNT(*) as n FROM chunk_locations WHERE hash = $1", hiqlite::params!(hash))
            .await
            .unwrap();
        assert_eq!(rows[0].n, 0, "plain-primary-mode write should leave no chunk_locations rows");

        let read_back = store.read_manifest(&manifest).await.unwrap();
        assert_eq!(read_back, data, "must still read correctly via hot-Operator fallback");
    }

    #[tokio::test]
    async fn mixed_shard_and_replica_active_simultaneously_compose_correctly() {
        let (store, db, dir) = setup_store_with_db().await;
        let shard_dir = dir.path().join("mixed_shard");
        let replica_dir = dir.path().join("mixed_replica");
        tokio::fs::create_dir_all(&shard_dir).await.unwrap();
        tokio::fs::create_dir_all(&replica_dir).await.unwrap();
        let shard_id = insert_backend(&db, "mixed-shard", &shard_dir, "shard").await;
        let replica_id = insert_backend(&db, "mixed-replica", &replica_dir, "replica").await;

        let data = b"mixed mode chunk: one shard, one replica, both active".to_vec();
        let (manifest, _) = store.write(&data).await.unwrap();
        let hash = &manifest[0];

        struct LocRow {
            backend_id: i64,
        }
        impl From<&mut hiqlite::Row<'_>> for LocRow {
            fn from(row: &mut hiqlite::Row<'_>) -> Self {
                Self { backend_id: row.get("backend_id") }
            }
        }
        let rows: Vec<LocRow> = db
            .query_map("SELECT backend_id FROM chunk_locations WHERE hash = $1", hiqlite::params!(hash))
            .await
            .unwrap();
        let ids: std::collections::HashSet<i64> = rows.into_iter().map(|r| r.backend_id).collect();
        assert!(ids.contains(&shard_id), "chunk should be recorded on its assigned shard");
        assert!(ids.contains(&replica_id), "chunk should also be recorded on the replica");
        assert_eq!(ids.len(), 2, "no unexpected extra locations (no active primary-role row in this test)");

        let rel_path = format!("{}/{hash}", &hash[0..2]);
        assert!(shard_dir.join(&rel_path).exists(), "chunk should physically be on the shard");
        assert!(replica_dir.join(&rel_path).exists(), "chunk should also physically be on the replica");

        let read_back = store.read_manifest(&manifest).await.unwrap();
        assert_eq!(read_back, data);
    }
}

#[cfg(test)]
mod tests_flux {
    use super::*;
    use std::io::Write;

    /// Le decoupage en flux doit produire EXACTEMENT le meme manifeste que le
    /// decoupage en memoire. Sinon un fichier envoye par la voie resumable ne
    /// partagerait plus ses morceaux avec le meme fichier envoye en une requete :
    /// la deduplication tomberait sans que rien n'echoue, et le stockage
    /// doublerait en silence.
    #[test]
    fn flux_et_memoire_donnent_les_memes_frontieres() {
        // Assez gros pour depasser MIN et produire plusieurs morceaux, et
        // pseudo-aleatoire pour que les frontieres ne soient pas triviales.
        let mut donnees = Vec::with_capacity(6 * 1024 * 1024);
        let mut graine: u64 = 0x12345678;
        while donnees.len() < 6 * 1024 * 1024 {
            graine = graine.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            donnees.extend_from_slice(&graine.to_le_bytes());
        }

        let en_memoire: Vec<(usize, usize)> = FastCDC::new(&donnees, MIN, AVG, MAX)
            .map(|c| (c.offset, c.length))
            .collect();

        let mut fichier = tempfile::NamedTempFile::new().expect("fichier temporaire");
        fichier.write_all(&donnees).expect("ecriture");
        let en_flux: Vec<(usize, usize)> = fastcdc::v2020::StreamCDC::new(
            std::fs::File::open(fichier.path()).expect("ouverture"), MIN, AVG, MAX,
        )
        .map(|r| {
            let c = r.expect("morceau");
            (c.offset as usize, c.length)
        })
        .collect();

        assert_eq!(en_memoire, en_flux, "frontieres divergentes : la deduplication serait perdue");
        assert!(en_memoire.len() > 1, "le jeu de test doit produire plusieurs morceaux");
    }
}
