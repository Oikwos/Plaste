//! Import depuis un lien : le SERVEUR télécharge une URL et range le fichier chez l'appelant.
//!
//! L'octet ne passe jamais par la connexion de l'utilisateur. Le corps est écrit dans le même dossier
//! partiel que tus, puis assemblé par `tus::finish_upload` : découpage, chiffrement et versions sont
//! donc ceux d'un envoi ordinaire.
//!
//! SÉCURITÉ. L'utilisateur choisit une adresse que le serveur va visiter : sans garde, il lirait les
//! services internes (API Kubernetes, bases, administration). Trois barrières, toutes nécessaires :
//! - `PublicResolver` ne rend que des adresses publiques, donc un nom qui pointe vers l'interne échoue,
//!   y compris si sa réponse DNS change entre deux requêtes ;
//! - les redirections sont suivies à la main, chaque saut repassant par `check_url` (reqwest n'appelle
//!   pas le résolveur pour une IP littérale) ;
//! - l'adresse réellement contactée est revérifiée avant de lire le corps.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    routing::{delete, post},
    Json, Router,
};
use hiqlite::params;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

use crate::{auth::TokenCtx, tus, AppState};

/// Imports simultanés par compte ; au-delà, refus explicite.
const MAX_PER_OWNER: usize = 2;
/// Téléchargements simultanés pour tout le serveur ; au-delà, l'import attend son tour.
const MAX_GLOBAL: usize = 4;
const MAX_REDIRECTS: usize = 10;
/// Échecs consécutifs SANS nouvel octet reçu avant d'abandonner.
const MAX_FAILURES: u32 = 5;
const MAX_DURATION: Duration = Duration::from_secs(6 * 3600);
/// Place à laisser libre : le dossier partiel partage le disque système de l'hôte.
const DISK_RESERVE: u64 = 20 * 1024 * 1024 * 1024;
const DISK_CHECK_EVERY: i64 = 64 * 1024 * 1024;
const HISTORY_DAYS: i64 = 7;

type ApiErr = (StatusCode, &'static str);
const DB_ERR: ApiErr = (StatusCode::INTERNAL_SERVER_ERROR, "db error");

pub async fn init_schema(db: &hiqlite::Client) {
    db.execute(
        r#"CREATE TABLE IF NOT EXISTS url_imports (
            id TEXT PRIMARY KEY,
            owner_token_id INTEGER NOT NULL,
            folder_id INTEGER,
            url TEXT NOT NULL,
            name TEXT,
            total_size INTEGER,
            validator TEXT,
            status TEXT NOT NULL,
            received INTEGER NOT NULL DEFAULT 0,
            error TEXT,
            created_at TEXT NOT NULL,
            finished_at TEXT
        )"#,
        params!(),
    )
    .await
    .expect("url_imports schema init");
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/imports", post(create).get(list))
        .route("/imports/{id}", delete(cancel_or_forget))
}

// ---------- imports en cours ----------

/// État vivant d'un import. La progression reste en mémoire : l'écrire en base à chaque bloc ferait
/// autant d'écritures raft.
struct Job {
    owner: i64,
    received: AtomicI64,
    /// -1 tant que la taille est inconnue.
    total: AtomicI64,
    assembling: AtomicBool,
    cancel: tokio::sync::watch::Sender<bool>,
}

static JOBS: LazyLock<Mutex<HashMap<String, Arc<Job>>>> = LazyLock::new(Default::default);
static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_GLOBAL);

/// Compte et réserve sous le même verrou : deux requêtes simultanées ne dépassent pas la limite.
fn reserve(id: &str, owner: i64, limit: usize) -> Option<Arc<Job>> {
    let mut jobs = JOBS.lock().unwrap();
    if jobs.values().filter(|j| j.owner == owner).count() >= limit {
        return None;
    }
    let job = Arc::new(Job {
        owner,
        received: AtomicI64::new(0),
        total: AtomicI64::new(-1),
        assembling: AtomicBool::new(false),
        cancel: tokio::sync::watch::Sender::new(false),
    });
    jobs.insert(id.to_string(), job.clone());
    Some(job)
}

fn release(id: &str) {
    JOBS.lock().unwrap().remove(id);
}

/// Octets déjà reçus par tous les imports en cours d'un compte (pas encore dans `used_bytes`).
fn in_flight(owner: i64) -> i64 {
    JOBS.lock().unwrap().values().filter(|j| j.owner == owner).map(|j| j.received.load(Ordering::Relaxed)).sum()
}

// ---------- base ----------

struct ImportRow {
    id: String,
    owner_token_id: i64,
    folder_id: Option<i64>,
    url: String,
    name: Option<String>,
    total_size: Option<i64>,
    validator: Option<String>,
    status: String,
    received: i64,
    error: Option<String>,
    created_at: String,
}
impl From<&mut hiqlite::Row<'_>> for ImportRow {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            id: row.get("id"),
            owner_token_id: row.get("owner_token_id"),
            folder_id: row.get("folder_id"),
            url: row.get("url"),
            name: row.get("name"),
            total_size: row.get("total_size"),
            validator: row.get("validator"),
            status: row.get("status"),
            received: row.get("received"),
            error: row.get("error"),
            created_at: row.get("created_at"),
        }
    }
}
const COLUMNS: &str = "id, owner_token_id, folder_id, url, name, total_size, validator, status, received, error, created_at";

#[derive(Serialize)]
struct ImportView {
    id: String,
    name: Option<String>,
    source: String,
    folder_id: Option<i64>,
    /// queued | downloading | assembling | done | error | cancelled
    status: String,
    received: i64,
    total: Option<i64>,
    error: Option<String>,
    created_at: String,
}

impl From<ImportRow> for ImportView {
    fn from(r: ImportRow) -> Self {
        let job = JOBS.lock().unwrap().get(&r.id).cloned();
        let received = job.as_ref().map_or(r.received, |j| j.received.load(Ordering::Relaxed));
        let total = job.as_ref().map(|j| j.total.load(Ordering::Relaxed)).filter(|t| *t >= 0).or(r.total_size);
        Self {
            id: r.id,
            name: r.name,
            source: without_secrets(&r.url),
            folder_id: r.folder_id,
            status: r.status,
            received,
            total,
            error: r.error,
            created_at: r.created_at,
        }
    }
}

/// Les liens signés portent leur secret dans la requête : on ne la montre ni ne la journalise.
fn without_secrets(url: &str) -> String {
    match Url::parse(url) {
        Ok(mut u) => {
            u.set_query(None);
            u.set_fragment(None);
            u.to_string()
        }
        Err(_) => String::new(),
    }
}

async fn token_by_id(state: &AppState, id: i64) -> Option<TokenCtx> {
    let ctx: Option<TokenCtx> = state
        .db
        .query_map_optional(
            "SELECT id, owner, is_admin, quota_bytes, used_bytes, expires_at FROM tokens WHERE id = $1",
            params!(id),
        )
        .await
        .ok()
        .flatten();
    ctx.filter(|c| !crate::auth::is_expired(&c.expires_at))
}

// ---------- routes ----------

#[derive(Deserialize)]
struct CreateReq {
    url: String,
    #[serde(default)]
    folder_id: Option<i64>,
    #[serde(default)]
    name: Option<String>,
}

async fn create(
    State(state): State<AppState>,
    ctx: TokenCtx,
    Json(req): Json<CreateReq>,
) -> Result<(StatusCode, Json<ImportView>), ApiErr> {
    let url = req.url.trim();
    if url.len() > 4096 {
        return Err((StatusCode::BAD_REQUEST, "Lien trop long."));
    }
    let url = Url::parse(url).map_err(|_| (StatusCode::BAD_REQUEST, "Lien invalide."))?;
    check_url(&url).map_err(|m| (StatusCode::BAD_REQUEST, m))?;
    crate::files::check_upload_folder(&state, &ctx, req.folder_id).await?;

    let id = uuid::Uuid::new_v4().to_string();
    let job = reserve(&id, ctx.id, MAX_PER_OWNER)
        .ok_or((StatusCode::CONFLICT, "Deux imports sont déjà en cours : attends la fin de l'un d'eux."))?;

    let now = chrono::Utc::now();
    let row = ImportRow {
        id: id.clone(),
        owner_token_id: ctx.id,
        folder_id: req.folder_id,
        url: url.to_string(),
        name: req.name.filter(|n| !n.trim().is_empty()).map(|n| clean_name(&n)),
        total_size: None,
        validator: None,
        status: "queued".into(),
        received: 0,
        error: None,
        created_at: now.to_rfc3339(),
    };
    let _ = state
        .db
        .execute(
            "DELETE FROM url_imports WHERE finished_at < $1",
            params!((now - chrono::Duration::days(HISTORY_DAYS)).to_rfc3339()),
        )
        .await;
    let inserted = state
        .db
        .execute(
            "INSERT INTO url_imports (id, owner_token_id, folder_id, url, name, status, created_at) \
             VALUES ($1, $2, $3, $4, $5, 'queued', $6)",
            params!(&id, ctx.id, req.folder_id, &row.url, row.name.clone(), &row.created_at),
        )
        .await;
    if inserted.is_err() {
        release(&id);
        return Err(DB_ERR);
    }
    crate::audit::log(&state.db, ctx.id, "file.import_url", None, None, Some(&without_secrets(&row.url))).await;

    let task_row = ImportRow { name: row.name.clone(), url: row.url.clone(), id, created_at: String::new(), status: String::new(), error: None, validator: None, ..row };
    let view = ImportView {
        id: task_row.id.clone(),
        name: task_row.name.clone(),
        source: without_secrets(&task_row.url),
        folder_id: task_row.folder_id,
        status: "queued".into(),
        received: 0,
        total: None,
        error: None,
        created_at: now.to_rfc3339(),
    };
    tokio::spawn(run(state, task_row, job));
    Ok((StatusCode::ACCEPTED, Json(view)))
}

async fn list(State(state): State<AppState>, ctx: TokenCtx) -> Result<Json<Vec<ImportView>>, ApiErr> {
    let rows: Vec<ImportRow> = state
        .db
        .query_map(
            format!("SELECT {COLUMNS} FROM url_imports WHERE owner_token_id = $1 ORDER BY created_at DESC LIMIT 50"),
            params!(ctx.id),
        )
        .await
        .map_err(|_| DB_ERR)?;
    Ok(Json(rows.into_iter().map(Into::into).collect()))
}

/// Annule un import en cours, ou retire de la liste un import terminé (le fichier, lui, reste).
async fn cancel_or_forget(
    State(state): State<AppState>,
    ctx: TokenCtx,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiErr> {
    let job = JOBS.lock().unwrap().get(&id).cloned();
    if let Some(job) = job {
        if job.owner != ctx.id {
            return Err((StatusCode::NOT_FOUND, "Import introuvable."));
        }
        if job.assembling.load(Ordering::SeqCst) {
            return Err((StatusCode::CONFLICT, "Le fichier est déjà en cours d'enregistrement."));
        }
        job.cancel.send_replace(true);
        return Ok(StatusCode::NO_CONTENT);
    }
    let removed = state
        .db
        .execute("DELETE FROM url_imports WHERE id = $1 AND owner_token_id = $2", params!(&id, ctx.id))
        .await
        .map_err(|_| DB_ERR)?;
    if removed == 0 {
        return Err((StatusCode::NOT_FOUND, "Import introuvable."));
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---------- exécution ----------

enum Failure {
    /// Rejouable : coupure, serveur occupé.
    Retry(String),
    Fatal(String),
}
fn fatal<T>(m: impl Into<String>) -> Result<T, Failure> {
    Err(Failure::Fatal(m.into()))
}

/// Relance au démarrage les imports qu'un arrêt a interrompus : le fichier partiel permet de reprendre.
pub async fn resume_pending(state: &AppState) {
    let rows: Vec<ImportRow> = match state
        .db
        .query_map(
            format!("SELECT {COLUMNS} FROM url_imports WHERE status IN ('queued', 'downloading', 'assembling')"),
            params!(),
        )
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("reprise des imports par lien impossible : {e}");
            return;
        }
    };
    for row in rows {
        // `finish_upload` efface le partiel en dernier : absent pendant l'assemblage = fichier déjà rangé.
        if row.status == "assembling" && !tus::partial_path(&row.id).exists() {
            close(state, &row, "done", None, row.total_size.unwrap_or(0)).await;
            continue;
        }
        if let Some(job) = reserve(&row.id, row.owner_token_id, usize::MAX) {
            tokio::spawn(run(state.clone(), row, job));
        }
    }
}

async fn run(state: AppState, mut row: ImportRow, job: Arc<Job>) {
    let mut cancel = job.cancel.subscribe();
    let downloaded = tokio::select! {
        r = tokio::time::timeout(MAX_DURATION, download(&state, &mut row, &job)) => match r {
            Ok(r) => r.map(|()| true),
            Err(_) => Err("Le téléchargement a dépassé 6 heures.".to_string()),
        },
        _ = async { let _ = cancel.wait_for(|c| *c).await; } => Ok(false),
    };

    let received = job.received.load(Ordering::Relaxed);
    let (status, error) = match downloaded {
        Ok(true) => {
            job.assembling.store(true, Ordering::SeqCst);
            // Une annulation arrivée juste avant le drapeau a reçu un 204 : elle doit être honorée.
            if *job.cancel.borrow() {
                ("cancelled", None)
            } else {
                match store(&state, &row, received).await {
                    Ok(()) => ("done", None),
                    Err(m) => ("error", Some(m)),
                }
            }
        }
        Ok(false) => ("cancelled", None),
        Err(m) => ("error", Some(m)),
    };
    let _ = tokio::fs::remove_file(tus::partial_path(&row.id)).await;
    close(&state, &row, status, error, received).await;
    release(&row.id);
}

/// Clôt la ligne et retire les paramètres du lien, inutiles une fois l'import fini.
async fn close(state: &AppState, row: &ImportRow, status: &str, error: Option<String>, received: i64) {
    if let Some(e) = &error {
        tracing::info!("import {} en échec : {e}", row.id);
    }
    if let Err(e) = state
        .db
        .execute(
            "UPDATE url_imports SET status = $1, error = $2, received = $3, url = $4, finished_at = $5 WHERE id = $6",
            params!(status, error, received, without_secrets(&row.url), chrono::Utc::now().to_rfc3339(), &row.id),
        )
        .await
    {
        tracing::error!("import {} : état final non enregistré : {e}", row.id);
    }
}

async fn store(state: &AppState, row: &ImportRow, received: i64) -> Result<(), String> {
    // Relus maintenant : le compte ou le dossier ont pu disparaître pendant des heures de téléchargement.
    let ctx = token_by_id(state, row.owner_token_id).await.ok_or("Le compte n'est plus actif.")?;
    crate::files::check_upload_folder(state, &ctx, row.folder_id)
        .await
        .map_err(|_| "Le dossier de destination n'existe plus.")?;
    if ctx.used_bytes + received > ctx.quota_bytes {
        return Err("Quota de stockage dépassé.".into());
    }
    state
        .db
        .execute(
            "UPDATE url_imports SET status = 'assembling', total_size = $1 WHERE id = $2",
            params!(received, &row.id),
        )
        .await
        .map_err(|_| "Erreur de base de données.")?;
    let name = row.name.as_deref().unwrap_or(DEFAULT_NAME);
    tus::finish_upload(state, row.owner_token_id, &row.id, name, row.folder_id, None)
        .await
        .map(|_| ())
        .map_err(|(_, m)| format!("Enregistrement impossible : {m}"))
}

async fn download(state: &AppState, row: &mut ImportRow, job: &Job) -> Result<(), String> {
    let _slot = SLOTS.acquire().await.map_err(|_| "Serveur en cours d'arrêt.")?;
    let ctx = token_by_id(state, row.owner_token_id).await.ok_or("Le compte n'est plus actif.")?;
    let path = tus::partial_path(&row.id);
    if let Some(dir) = path.parent() {
        tokio::fs::create_dir_all(dir).await.map_err(|_| "Erreur d'écriture sur le serveur.")?;
    }
    let client = reqwest::Client::builder()
        .dns_resolver(Arc::new(PublicResolver))
        .redirect(reqwest::redirect::Policy::none())
        // Un proxy d'environnement contournerait le résolveur ci-dessus.
        .no_proxy()
        .user_agent("Plaste-Import/1.0")
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(60))
        .build()
        .map_err(|_| "Client HTTP indisponible.")?;

    let mut failures = 0;
    loop {
        let before = job.received.load(Ordering::Relaxed);
        match attempt(state, &client, row, job, &ctx, &path).await {
            Ok(()) => return Ok(()),
            Err(Failure::Fatal(m)) => return Err(m),
            Err(Failure::Retry(m)) => {
                failures = if job.received.load(Ordering::Relaxed) > before { 1 } else { failures + 1 };
                if failures >= MAX_FAILURES {
                    return Err(m);
                }
                tokio::time::sleep(Duration::from_secs(1 << failures)).await;
            }
        }
    }
}

/// Une connexion : reprend au bout du fichier partiel si la source le permet, sinon repart de zéro.
async fn attempt(
    state: &AppState,
    client: &reqwest::Client,
    row: &mut ImportRow,
    job: &Job,
    ctx: &TokenCtx,
    path: &std::path::Path,
) -> Result<(), Failure> {
    let on_disk = tokio::fs::metadata(path).await.map(|m| m.len() as i64).unwrap_or(0);
    // Sans marqueur de version, rien ne prouve que la source sert encore le même fichier.
    let mut offset = if row.validator.is_some() { on_disk } else { 0 };
    if offset > 0 && row.total_size == Some(offset) {
        job.received.store(offset, Ordering::Relaxed);
        return Ok(());
    }

    let (mut resp, url) = fetch(client, &row.url, offset, row.validator.as_deref()).await?;
    let status = resp.status();
    if status == StatusCode::RANGE_NOT_SATISFIABLE && offset > 0 {
        row.validator = None;
        return Err(Failure::Retry("La source refuse la reprise du téléchargement.".into()));
    }
    if !status.is_success() {
        let m = format!("Le site a répondu {}.", status.as_u16());
        return match status.as_u16() {
            401 | 403 => fatal("Le site refuse l'accès à ce fichier (connexion requise ou lien expiré)."),
            404 | 410 => fatal("Fichier introuvable à cette adresse."),
            408 | 425 | 429 | 500..=599 => Err(Failure::Retry(m)),
            _ => fatal(m),
        };
    }
    let resumed = offset > 0
        && status == StatusCode::PARTIAL_CONTENT
        && header_str(resp.headers(), header::CONTENT_RANGE)
            .is_some_and(|v| v.starts_with(&format!("bytes {offset}-")));
    if !resumed {
        if status == StatusCode::PARTIAL_CONTENT {
            row.validator = None;
            return Err(Failure::Retry("La source a mal repris le téléchargement.".into()));
        }
        offset = 0;
        // Une page de connexion ou d'aperçu, pas le fichier attendu.
        let is_page = header_str(resp.headers(), header::CONTENT_TYPE)
            .is_some_and(|t| t.trim_start().to_ascii_lowercase().starts_with("text/html"));
        let wants_page = [".html", ".htm"].iter().any(|e| url.path().to_ascii_lowercase().ends_with(e));
        if is_page && !wants_page && !resp.headers().contains_key(header::CONTENT_DISPOSITION) {
            return fatal("Ce lien mène à une page web, pas à un fichier. Il faut le lien direct du fichier.");
        }
    }

    let total = resp.content_length().map(|n| n as i64 + offset);
    job.total.store(total.unwrap_or(-1), Ordering::Relaxed);
    job.received.store(offset, Ordering::Relaxed);
    if let Some(t) = total {
        if t > tus::TUS_MAX_SIZE {
            return fatal("Fichier trop gros : 5 Go au maximum.");
        }
        if ctx.used_bytes + t > ctx.quota_bytes {
            return fatal("Quota de stockage dépassé.");
        }
        // Le double : le fichier partiel, puis ses morceaux pendant l'assemblage.
        if free_space(path) < DISK_RESERVE + 2 * (t as u64) {
            return fatal(NO_SPACE);
        }
    }
    if !resumed {
        row.validator = validator(resp.headers());
        row.total_size = total;
        if row.name.is_none() {
            row.name = Some(name_from(resp.headers(), &url));
        }
        state
            .db
            .execute(
                "UPDATE url_imports SET status = 'downloading', name = $1, total_size = $2, validator = $3 WHERE id = $4",
                params!(row.name.clone(), total, row.validator.clone(), &row.id),
            )
            .await
            .map_err(|_| Failure::Fatal("Erreur de base de données.".into()))?;
    }

    let io = |_| Failure::Fatal("Erreur d'écriture sur le serveur.".into());
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(path)
        .await
        .map_err(io)?;
    file.set_len(offset as u64).await.map_err(io)?;
    tokio::io::AsyncSeekExt::seek(&mut file, std::io::SeekFrom::End(0)).await.map_err(io)?;

    let mut received = offset;
    let mut next_disk_check = offset;
    let outcome = loop {
        let chunk = match resp.chunk().await {
            Ok(Some(c)) => c,
            Ok(None) => break Ok(()),
            Err(_) => break Err(Failure::Retry("La connexion avec le site a été coupée.".into())),
        };
        received += chunk.len() as i64;
        // La taille annoncée peut manquer ou mentir : seules comptent les limites vérifiées ici.
        if received > tus::TUS_MAX_SIZE {
            break fatal("Fichier trop gros : 5 Go au maximum.");
        }
        if received >= next_disk_check {
            if free_space(path) < DISK_RESERVE + received as u64 {
                break fatal(NO_SPACE);
            }
            next_disk_check = received + DISK_CHECK_EVERY;
        }
        file.write_all(&chunk).await.map_err(io)?;
        job.received.store(received, Ordering::Relaxed);
        if ctx.used_bytes + in_flight(job.owner) > ctx.quota_bytes {
            break fatal("Quota de stockage dépassé.");
        }
    };
    // tokio écrit en arrière-plan : sans `flush`, l'assemblage pourrait lire un fichier incomplet.
    file.flush().await.map_err(io)?;
    outcome?;
    if total.is_some_and(|t| t != received) {
        return Err(Failure::Retry("Le site a envoyé un fichier incomplet.".into()));
    }
    Ok(())
}

const NO_SPACE: &str = "Le serveur manque de place pour cet import. Réessaie plus tard.";

/// Place libre sur le disque du fichier partiel ; 0 si elle est illisible, donc refus.
fn free_space(path: &std::path::Path) -> u64 {
    path.parent().and_then(|d| fs4::available_space(d).ok()).unwrap_or(0)
}

async fn fetch(
    client: &reqwest::Client,
    start: &str,
    offset: i64,
    validator: Option<&str>,
) -> Result<(reqwest::Response, Url), Failure> {
    let mut url = Url::parse(start).map_err(|_| Failure::Fatal("Lien invalide.".into()))?;
    for _ in 0..=MAX_REDIRECTS {
        check_url(&url).map_err(|m| Failure::Fatal(m.into()))?;
        // `identity` : un corps compressé fausserait la taille et la reprise.
        let mut req = client.get(url.clone()).header(header::ACCEPT_ENCODING, "identity");
        if let (true, Some(v)) = (offset > 0, validator) {
            req = req.header(header::RANGE, format!("bytes={offset}-")).header(header::IF_RANGE, v);
        }
        let resp = req.send().await.map_err(send_error)?;
        if !resp.remote_addr().is_some_and(|a| allowed(a.ip())) {
            return fatal(BLOCKED);
        }
        if !matches!(resp.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            return Ok((resp, url));
        }
        let next = header_str(resp.headers(), header::LOCATION).and_then(|l| url.join(&l).ok());
        url = next.ok_or_else(|| Failure::Fatal("Le site redirige vers une adresse invalide.".into()))?;
    }
    fatal("Trop de redirections.")
}

fn send_error(e: reqwest::Error) -> Failure {
    let mut source = std::error::Error::source(&e);
    while let Some(s) = source {
        if s.is::<BlockedAddress>() {
            return Failure::Fatal(BLOCKED.into());
        }
        source = s.source();
    }
    Failure::Retry(if e.is_timeout() { "Le site ne répond pas.".into() } else { "Connexion au site impossible.".into() })
}

// ---------- adresses autorisées ----------

const BLOCKED: &str = "Cette adresse n'est pas accessible depuis Internet.";

#[derive(Debug)]
struct BlockedAddress;
impl std::fmt::Display for BlockedAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(BLOCKED)
    }
}
impl std::error::Error for BlockedAddress {}

struct PublicResolver;
impl reqwest::dns::Resolve for PublicResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((name.as_str(), 0)).await?.filter(|a| allowed(a.ip())).collect();
            if addrs.is_empty() {
                return Err(Box::new(BlockedAddress) as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Les tests téléchargent depuis un serveur local, qu'il faut donc pouvoir autoriser.
#[cfg(test)]
static ALLOW_LOOPBACK: AtomicBool = AtomicBool::new(false);

fn allowed(ip: IpAddr) -> bool {
    #[cfg(test)]
    if ALLOW_LOOPBACK.load(Ordering::SeqCst) && ip.is_loopback() {
        return true;
    }
    is_public(ip)
}

/// Vrai seulement pour une adresse d'Internet. `IpAddr::is_global` n'est pas stable.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_documentation()
        || a == 0
        || a >= 240
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (18..20).contains(&b)))
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    let embedded = Ipv4Addr::from(((s[6] as u32) << 16) | s[7] as u32);
    // IPv4 projetée, puis NAT64 (64:ff9b::/96, celui du cluster) : c'est l'IPv4 portée qui compte.
    if ip.to_ipv4_mapped().is_some() || s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return is_public_v4(embedded);
    }
    // Hors 2000::/3, rien n'est routé sur Internet : local, privé (fc00::/7), lien, multidiffusion.
    s[0] & 0xe000 == 0x2000
        // Teredo et 6to4 transportent une IPv4 arbitraire ; 2001:db8::/32 est réservé à la documentation.
        && !(s[0] == 0x2001 && (s[1] == 0 || s[1] == 0xdb8))
        && s[0] != 0x2002
}

fn check_url(url: &Url) -> Result<(), &'static str> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err("Seuls les liens http et https sont acceptés.");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("Les liens contenant un identifiant ne sont pas acceptés.");
    }
    // Les ports système servent à autre chose que des fichiers (SSH, mail…).
    if !matches!(url.port_or_known_default(), Some(80 | 443 | 1024..)) {
        return Err("Ce port n'est pas autorisé.");
    }
    let host = url.host_str().unwrap_or("");
    let literal = host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>();
    match literal {
        Ok(ip) if !allowed(ip) => Err(BLOCKED),
        Err(_) if host.is_empty() => Err("Lien invalide."),
        _ => Ok(()),
    }
}

// ---------- en-têtes et nom ----------

const DEFAULT_NAME: &str = "telechargement";

fn header_str(headers: &HeaderMap, name: header::HeaderName) -> Option<String> {
    headers.get(name).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
}

/// Marqueur utilisable avec `If-Range` : ETag fort, sinon date de modification.
fn validator(headers: &HeaderMap) -> Option<String> {
    header_str(headers, header::ETAG)
        .filter(|e| !e.starts_with("W/"))
        .or_else(|| header_str(headers, header::LAST_MODIFIED))
}

fn name_from(headers: &HeaderMap, url: &Url) -> String {
    let from_header = header_str(headers, header::CONTENT_DISPOSITION).and_then(|v| disposition_name(&v));
    let from_url = || url.path_segments().and_then(|mut s| s.next_back()).map(crate::dav::percent_decode);
    clean_name(&from_header.or_else(from_url).unwrap_or_default())
}

/// Nom porté par `Content-Disposition` ; `filename*` (RFC 5987) l'emporte sur `filename`.
pub fn disposition_name(value: &str) -> Option<String> {
    // Même longueur en octets : les positions valent pour `value`.
    let lower = value.to_ascii_lowercase();
    if let Some(i) = lower.find("filename*=") {
        let raw = value[i + 10..].split(';').next()?.trim().trim_matches('"');
        if let Some((charset, rest)) = raw.split_once('\'') {
            let encoded = rest.split_once('\'').map_or(rest, |(_, n)| n);
            if charset.eq_ignore_ascii_case("utf-8") && !encoded.is_empty() {
                return Some(crate::dav::percent_decode(encoded));
            }
        }
    }
    let raw = value[lower.find("filename=")? + 9..].trim_start();
    let name = match raw.strip_prefix('"') {
        Some(quoted) => {
            let mut out = String::new();
            let mut chars = quoted.chars();
            while let Some(c) = chars.next() {
                match c {
                    '"' => break,
                    '\\' => out.extend(chars.next()),
                    c => out.push(c),
                }
            }
            out
        }
        None => raw.split(';').next()?.trim().to_string(),
    };
    Some(name).filter(|n| !n.is_empty())
}

/// Nom de fichier sûr : dernier segment, sans caractère de contrôle, jamais vide ni `..`.
pub fn clean_name(raw: &str) -> String {
    let last = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let name: String = last.chars().filter(|c| !c.is_control()).take(200).collect();
    let name = name.trim();
    if name.chars().all(|c| c == '.') { DEFAULT_NAME.to_string() } else { name.to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use tower::ServiceExt;

    #[test]
    fn seules_les_adresses_d_internet_passent() {
        for ip in ["1.1.1.1", "88.151.197.1", "172.32.0.1", "2606:4700::1111", "64:ff9b::101:101", "::ffff:1.1.1.1"] {
            assert!(is_public(ip.parse().unwrap()), "{ip} devrait passer");
        }
        for ip in [
            "0.0.0.0", "10.8.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254", "172.16.0.1", "172.31.255.1",
            "192.0.0.1", "192.168.1.1", "198.18.0.1", "224.0.0.1", "255.255.255.255",
            "::", "::1", "::127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a08:1", "64:ff9b::7f00:1", "64:ff9b:1::1",
            "fd42::1", "fd43::a", "fe80::1", "ff02::1", "2002:a00:1::", "2001::1", "2001:db8::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip} devrait être refusée");
        }
    }

    #[test]
    fn les_liens_dangereux_sont_refuses() {
        let check = |u: &str| check_url(&Url::parse(u).unwrap());
        assert!(check("https://example.com/a.iso").is_ok());
        assert!(check("http://example.com:8080/a.iso").is_ok());
        for u in [
            "ftp://example.com/a", "file:///etc/passwd", "http://user:pw@example.com/a", "http://example.com:22/",
            "http://127.0.0.1/", "http://2130706433/", "http://0x7f.1/", "http://[::1]/", "http://[fd43::a]/",
            "http://[::ffff:127.0.0.1]/", "http://[64:ff9b::7f00:1]/",
        ] {
            assert!(check(u).is_err(), "{u} devrait être refusé");
        }
    }

    #[test]
    fn le_nom_vient_de_l_en_tete_et_ne_sort_pas_du_dossier() {
        let d = |v: &str| disposition_name(v).map(|n| clean_name(&n));
        assert_eq!(d("attachment; filename=\"a;b.zip\"").as_deref(), Some("a;b.zip"));
        assert_eq!(d("attachment; filename=x.zip; filename*=UTF-8''%C3%A9t%C3%A9.zip").as_deref(), Some("été.zip"));
        assert_eq!(d("attachment; filename=\"../../etc/passwd\"").as_deref(), Some("passwd"));
        assert_eq!(d("inline"), None);
        assert_eq!(clean_name(".."), DEFAULT_NAME);
        assert_eq!(clean_name("a/"), DEFAULT_NAME);
        assert_eq!(clean_name("C:\\x\\b\r\n.txt"), "b.txt");
    }

    proptest::proptest! {
        /// Ces fonctions lisent des en-têtes choisis par un serveur inconnu.
        #[test]
        fn aucun_en_tete_ne_fait_paniquer(v in ".{0,300}") {
            let n = clean_name(&disposition_name(&v).unwrap_or_default());
            proptest::prop_assert!(!n.is_empty() && !n.contains('/') && !n.contains('\\'));
            let _ = disposition_name(&format!("attachment; filename*={v}; filename=\"{v}"));
        }
    }

    // ---------- bout en bout ----------

    const SIZE: usize = 3_000_000;
    fn payload() -> Vec<u8> {
        (0..SIZE).map(|i| (i * 31 % 251) as u8).collect()
    }

    /// Source locale : `/cut.bin` coupe la première connexion à mi-chemin et sait reprendre.
    async fn source() -> String {
        static CUTS: AtomicI64 = AtomicI64::new(0);
        let app = Router::new()
            .route("/named", get(|| async { ([(header::CONTENT_DISPOSITION, "attachment; filename=\"nom.bin\"")], payload()) }))
            .route("/page", get(|| async { ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], "<html>") }))
            .route("/to-named", get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/named")]) }))
            .route("/to-internal", get(|| async { (StatusCode::FOUND, [(header::LOCATION, "http://10.8.0.1/")]) }))
            .route("/endless", get(|| async {
                Body::from_stream(futures_util::stream::unfold((), |()| async {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Some((Ok::<_, std::io::Error>(vec![0u8; 1000]), ()))
                }))
            }))
            .route("/cut.bin", get(|h: HeaderMap| async move {
                let data = payload();
                let start = header_str(&h, header::RANGE)
                    .and_then(|r| r.strip_prefix("bytes=")?.strip_suffix('-')?.parse::<usize>().ok());
                match start {
                    Some(s) => (
                        StatusCode::PARTIAL_CONTENT,
                        [(header::CONTENT_RANGE, format!("bytes {s}-{}/{SIZE}", SIZE - 1)), (header::ETAG, "\"v1\"".into())],
                        data[s..].to_vec(),
                    ).into_response(),
                    None => {
                        CUTS.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(CUTS.load(Ordering::SeqCst), 1, "la reprise doit demander la suite, pas tout");
                        let parts = vec![Ok(data[..SIZE / 2].to_vec()), Err(std::io::Error::other("coupure"))];
                        let stream = futures_util::StreamExt::then(futures_util::stream::iter(parts), |p| async {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            p
                        });
                        ([(header::ETAG, "\"v1\""), (header::CONTENT_LENGTH, "3000000")], Body::from_stream(stream)).into_response()
                    }
                }
            }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        base
    }

    async fn call(app: &Router, method: &str, uri: &str, token: &str, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::String(String::from_utf8_lossy(&bytes).into())))
    }

    async fn wait(app: &Router, id: &str, until: &[&str]) -> serde_json::Value {
        for _ in 0..600 {
            let (_, all) = call(app, "GET", "/imports", "a", serde_json::json!(null)).await;
            let one = all.as_array().unwrap().iter().find(|i| i["id"] == id).unwrap().clone();
            if until.contains(&one["status"].as_str().unwrap()) {
                return one;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("import {id} : aucun des états {until:?}");
    }

    async fn stored(state: &AppState, name: &str) -> Vec<u8> {
        let mut row = state
            .db
            .query_raw_one(
                "SELECT fv.manifest AS manifest FROM file_versions fv JOIN files f ON f.current_version_id = fv.id WHERE f.name = $1",
                params!(name),
            )
            .await
            .unwrap();
        let manifest: Vec<String> = serde_json::from_str(&row.get::<String>("manifest")).unwrap();
        state.storage.read_manifest(&manifest).await.unwrap()
    }

    #[tokio::test]
    async fn parcours_complet() {
        let dir = tempfile::tempdir().unwrap();
        unsafe { std::env::set_var("PLASTE_DATA_DIR", dir.path()) };
        let db = crate::db::init(dir.path().to_str().unwrap()).await;
        tus::init_schema(&db).await;
        crate::audit::init_schema(&db).await;
        init_schema(&db).await;
        for (t, quota) in [("a", 1_000_000_000i64), ("b", 1000)] {
            db.execute(
                "INSERT INTO tokens (token, owner, is_admin, quota_bytes, created_at) VALUES ($1, $1, 0, $2, 'x')",
                params!(t, quota),
            )
            .await
            .unwrap();
        }
        let state = AppState {
            db,
            storage: Arc::new(crate::storage::ChunkStore::new(dir.path().join("chunks"))),
            chunks_dir: dir.path().join("chunks"),
            fts: Arc::new(crate::fulltext::FullTextIndex::open_or_create(&dir.path().join("fts")).unwrap()),
        };
        std::mem::forget(dir);
        let app = router().with_state(state.clone());
        let base = source().await;
        let import = |path: &str| serde_json::json!({ "url": format!("{base}{path}") });
        let id = |v: &serde_json::Value| v["id"].as_str().unwrap().to_string();

        // Sans dérogation, la source locale est refusée d'emblée.
        let (s, _) = call(&app, "POST", "/imports", "a", import("/named")).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        // Un nom qui pointe vers l'interne passe `check_url` : c'est le résolveur qui l'arrête.
        let port = base.rsplit(':').next().unwrap();
        let (s, v) = call(&app, "POST", "/imports", "a", serde_json::json!({ "url": format!("http://localhost:{port}/named") })).await;
        assert_eq!(s, StatusCode::ACCEPTED);
        assert_eq!(wait(&app, &id(&v), &["error"]).await["error"], BLOCKED);

        ALLOW_LOOPBACK.store(true, Ordering::SeqCst);

        // Redirection, nom de l'en-tête, contenu identique, secret du lien retiré.
        let (s, v) = call(&app, "POST", "/imports", "a", import("/to-named?sig=secret")).await;
        assert_eq!(s, StatusCode::ACCEPTED);
        let done = wait(&app, &id(&v), &["done", "error"]).await;
        assert_eq!((&done["status"], &done["name"]), (&"done".into(), &"nom.bin".into()), "{done}");
        assert_eq!(stored(&state, "nom.bin").await, payload());
        let mut row = state.db.query_raw_one("SELECT url FROM url_imports WHERE id = $1", params!(id(&v))).await.unwrap();
        assert!(!row.get::<String>("url").contains("secret"));

        // Coupure à mi-chemin : reprise, contenu intact.
        let (_, v) = call(&app, "POST", "/imports", "a", import("/cut.bin")).await;
        let done = wait(&app, &id(&v), &["done", "error"]).await;
        assert_eq!(done["status"], "done", "{done}");
        assert_eq!(stored(&state, "cut.bin").await, payload());

        // Refus : page web, redirection vers l'interne.
        let (_, v) = call(&app, "POST", "/imports", "a", import("/page")).await;
        assert!(wait(&app, &id(&v), &["error"]).await["error"].as_str().unwrap().contains("page web"));
        let (_, v) = call(&app, "POST", "/imports", "a", import("/to-internal")).await;
        assert_eq!(wait(&app, &id(&v), &["error"]).await["error"], BLOCKED);

        // Taille inconnue : le quota coupe en cours de route.
        let (_, _) = call(&app, "POST", "/imports", "b", import("/endless")).await;
        let mut over = String::new();
        for _ in 0..200 {
            let (_, all) = call(&app, "GET", "/imports", "b", serde_json::json!(null)).await;
            over = all[0]["error"].as_str().unwrap_or("").to_string();
            if !over.is_empty() { break }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(over.contains("Quota"), "{over}");

        // Limite par compte, cloisonnement, annulation et nettoyage du partiel.
        let (_, one) = call(&app, "POST", "/imports", "a", import("/endless")).await;
        let (_, two) = call(&app, "POST", "/imports", "a", import("/endless")).await;
        assert_eq!(call(&app, "POST", "/imports", "a", import("/endless")).await.0, StatusCode::CONFLICT);
        wait(&app, &id(&one), &["downloading"]).await;
        let uri = format!("/imports/{}", id(&one));
        assert_eq!(call(&app, "DELETE", &uri, "b", serde_json::json!(null)).await.0, StatusCode::NOT_FOUND);
        for v in [&one, &two] {
            let uri = format!("/imports/{}", id(v));
            assert_eq!(call(&app, "DELETE", &uri, "a", serde_json::json!(null)).await.0, StatusCode::NO_CONTENT);
            wait(&app, &id(v), &["cancelled"]).await;
            assert!(!tus::partial_path(&id(v)).exists());
        }

        // Import interrompu par un arrêt : relancé au démarrage.
        state
            .db
            .execute(
                "INSERT INTO url_imports (id, owner_token_id, url, name, status, created_at) \
                 SELECT 'repris', id, $1, 'repris.bin', 'downloading', 'x' FROM tokens WHERE token = 'a'",
                params!(format!("{base}/named")),
            )
            .await
            .unwrap();
        resume_pending(&state).await;
        assert_eq!(wait(&app, "repris", &["done", "error"]).await["status"], "done");
        assert_eq!(stored(&state, "repris.bin").await, payload());

        ALLOW_LOOPBACK.store(false, Ordering::SeqCst);
    }
}
