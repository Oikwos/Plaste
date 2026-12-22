use hiqlite::params;

use crate::storage::ChunkStore;

struct RefcountRow {
    refcount: i64,
}
impl From<&mut hiqlite::Row<'_>> for RefcountRow {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            refcount: row.get("refcount"),
        }
    }
}

/// Releases one reference to each chunk in `manifest` (call once per permanently-deleted
/// file_versions row, AFTER deleting that row). Decrements `chunks.refcount`; when it reaches 0
/// and no remaining manifest names the chunk, deletes the DB row and the blob.
///
/// The manifests have the last word: on 2026-12-22 three counters in production were too low
/// (writes replayed after an unclean stop), and trusting them would have destroyed live data.
pub async fn release_manifest(db: &hiqlite::Client, storage: &ChunkStore, manifest: &[String]) {
    for hash in manifest {
        let row: Result<RefcountRow, _> = db
            .execute_returning_map_one(
                "UPDATE chunks SET refcount = refcount - 1 WHERE hash = $1 RETURNING refcount",
                params!(hash),
            )
            .await;
        let Ok(row) = row else { continue };
        if row.refcount > 0 {
            continue;
        }
        // ponytail: scans every manifest per freed chunk; a (hash, version_id) table if purges get slow.
        let still_used: Result<Vec<HashRow>, _> = db
            .query_map(
                "SELECT $1 AS hash FROM file_versions WHERE instr(manifest, $1) > 0 LIMIT 1",
                params!(hash),
            )
            .await;
        match still_used {
            Ok(rows) if rows.is_empty() => {}
            Ok(_) => {
                tracing::warn!("chunk {hash}: refcount at zero but still referenced, kept");
                continue;
            }
            Err(e) => {
                tracing::warn!("chunk {hash}: cannot check references, kept: {e}");
                continue;
            }
        }
        let _ = db
            .execute("DELETE FROM chunks WHERE hash = $1", params!(hash))
            .await;
        if let Err(e) = storage.delete_chunk(hash).await {
            tracing::warn!("chunk {hash}: delete failed, the gc sweep will retry: {e}");
        }
    }
}

/// Recomputes every `chunks.refcount` from the manifests, the only source of truth. Startup only,
/// before anything writes: an upload bumps its counters before inserting its version row, so
/// running this alongside one would undo the bump. Returns the number of corrected rows.
pub async fn reconcile_refcounts(db: &hiqlite::Client) -> Result<usize, hiqlite::Error> {
    db.execute(
        "UPDATE chunks SET refcount = r.n FROM ( \
            SELECT c.hash AS h, COALESCE(x.n, 0) AS n FROM chunks c LEFT JOIN ( \
                SELECT j.value AS h, COUNT(*) AS n FROM file_versions v, json_each(v.manifest) j GROUP BY j.value \
            ) x ON x.h = c.hash WHERE c.refcount <> COALESCE(x.n, 0) \
         ) r WHERE chunks.hash = r.h",
        params!(),
    )
    .await
}

struct HashRow {
    hash: String,
}
impl From<&mut hiqlite::Row<'_>> for HashRow {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self { hash: row.get("hash") }
    }
}

/// Grace period before the sweep touches an unreferenced chunk: an upload writes its chunks long
/// before the version row that references them.
const ORPHAN_GRACE_HOURS: i64 = 24;

/// Periodic backstop for what `release_manifest` missed (crash between the UPDATE and the delete,
/// blobs left in the cold tier before 2026-12-22, uploads never finalized). A chunk goes only if
/// it is unreferenced by counter AND by manifest, and untouched for `ORPHAN_GRACE_HOURS`.
/// Returns the count of chunks cleaned up.
pub async fn sweep_orphaned_chunks(db: &hiqlite::Client, storage: &ChunkStore) -> std::io::Result<u64> {
    let cutoff = (chrono::Utc::now() - chrono::Duration::hours(ORPHAN_GRACE_HOURS)).to_rfc3339();
    let rows: Vec<HashRow> = db
        .query_map(
            "SELECT hash FROM ( \
                SELECT hash FROM chunks WHERE refcount <= 0 \
                    AND hash NOT IN (SELECT hash FROM chunk_access WHERE last_accessed >= $1) \
                UNION \
                SELECT hash FROM chunk_access WHERE last_accessed < $1 AND hash NOT IN (SELECT hash FROM chunks) \
             ) WHERE hash NOT IN (SELECT j.value FROM file_versions v, json_each(v.manifest) j)",
            params!(cutoff),
        )
        .await
        .map_err(std::io::Error::other)?;

    let mut cleaned = 0u64;
    for row in rows {
        let _ = db
            .execute("DELETE FROM chunks WHERE hash = $1", params!(row.hash.clone()))
            .await;
        match storage.delete_chunk(&row.hash).await {
            Ok(()) => cleaned += 1,
            Err(e) => tracing::warn!("chunk {}: delete failed, will retry: {e}", row.hash),
        }
    }
    Ok(cleaned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::ChunkStore;

    struct RcRow {
        refcount: i64,
    }
    impl From<&mut hiqlite::Row<'_>> for RcRow {
        fn from(row: &mut hiqlite::Row<'_>) -> Self {
            Self {
                refcount: row.get("refcount"),
            }
        }
    }

    async fn setup() -> (hiqlite::Client, ChunkStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::init(dir.path().to_str().unwrap()).await;
        crate::tiering::init_schema(&db).await;
        let storage_dir = dir.path().join("chunks");
        tokio::fs::create_dir_all(&storage_dir).await.unwrap();
        (db, ChunkStore::new(storage_dir), dir)
    }

    /// Inserts a chunk row (or bumps refcount) exactly like files.rs's upload handler does.
    async fn bump_refcount(db: &hiqlite::Client, hash: &str, size: i64) {
        let existing: Option<RcRow> = db
            .query_map_optional("SELECT refcount FROM chunks WHERE hash = $1", params!(hash))
            .await
            .unwrap();
        if existing.is_some() {
            db.execute("UPDATE chunks SET refcount = refcount + 1 WHERE hash = $1", params!(hash))
                .await
                .unwrap();
        } else {
            db.execute(
                "INSERT INTO chunks (hash, size, refcount) VALUES ($1, $2, 1)",
                params!(hash, size),
            )
            .await
            .unwrap();
        }
    }

    async fn refcount(db: &hiqlite::Client, hash: &str) -> Option<i64> {
        let row: Option<RcRow> = db
            .query_map_optional("SELECT refcount FROM chunks WHERE hash = $1", params!(hash))
            .await
            .unwrap();
        row.map(|r| r.refcount)
    }

    #[tokio::test]
    async fn purge_deletes_chunk_row_and_blob_when_refcount_hits_zero() {
        let (db, storage, _dir) = setup().await;
        let (manifest, _size) = storage.write(b"hello world, this is chunk data").await.unwrap();
        for h in &manifest {
            bump_refcount(&db, h, 32).await;
        }
        for h in &manifest {
            assert!(storage.chunk_exists(h).await.unwrap());
        }

        release_manifest(&db, &storage, &manifest).await;

        for h in &manifest {
            assert_eq!(refcount(&db, h).await, None, "chunk row should be gone");
            assert!(!storage.chunk_exists(h).await.unwrap(), "blob should be deleted");
        }
    }

    #[tokio::test]
    async fn shared_chunk_survives_until_last_reference_released() {
        let (db, storage, _dir) = setup().await;
        let (manifest, _size) = storage.write(b"shared content across two versions").await.unwrap();

        // Two manifest-references (e.g. original version + a restore reusing it):
        // each creation increments refcount once, per the upload/restore invariant.
        for h in &manifest {
            bump_refcount(&db, h, 32).await; // version 1
        }
        for h in &manifest {
            bump_refcount(&db, h, 32).await; // version 2 (restore)
        }

        // Purge version 1's reference: chunk must survive.
        release_manifest(&db, &storage, &manifest).await;
        for h in &manifest {
            assert!(refcount(&db, h).await.unwrap_or(0) >= 1, "chunk should still be referenced");
            assert!(storage.chunk_exists(h).await.unwrap(), "blob should still be readable");
        }

        // Purge version 2's reference: now it should be gone.
        release_manifest(&db, &storage, &manifest).await;
        for h in &manifest {
            assert_eq!(refcount(&db, h).await, None);
            assert!(!storage.chunk_exists(h).await.unwrap());
        }
    }

    #[tokio::test]
    async fn sweep_cleans_up_zero_refcount_row_and_blob() {
        let (db, storage, _dir) = setup().await;
        let (manifest, size) = storage.write(b"orphaned chunk that slipped through").await.unwrap();
        let hash = &manifest[0];
        // Insert directly with refcount 0, bypassing the normal write path (simulates a
        // crash between decrement and blob-delete, or a manual DB edit).
        db.execute(
            "INSERT INTO chunks (hash, size, refcount) VALUES ($1, $2, 0)",
            params!(hash, size),
        )
        .await
        .unwrap();
        assert!(storage.chunk_exists(hash).await.unwrap());

        let cleaned = sweep_orphaned_chunks(&db, &storage).await.unwrap();

        assert_eq!(cleaned, 1);
        assert_eq!(refcount(&db, hash).await, None, "row should be gone");
        assert!(!storage.chunk_exists(hash).await.unwrap(), "blob should be gone");
    }

    #[tokio::test]
    async fn sweep_does_not_touch_referenced_chunks() {
        let (db, storage, _dir) = setup().await;
        let (manifest, _size) = storage.write(b"still referenced chunk data").await.unwrap();
        let hash = &manifest[0];
        bump_refcount(&db, hash, 32).await;

        let cleaned = sweep_orphaned_chunks(&db, &storage).await.unwrap();

        assert_eq!(cleaned, 0);
        assert_eq!(refcount(&db, hash).await, Some(1));
        assert!(storage.chunk_exists(hash).await.unwrap());
    }

    async fn insert_version(db: &hiqlite::Client, manifest: &[String]) {
        db.execute(
            "INSERT INTO tokens (id, token, owner, created_at) VALUES (1, 'h', 'o', '') ON CONFLICT DO NOTHING",
            params!(),
        )
        .await
        .unwrap();
        db.execute(
            "INSERT INTO files (id, name, owner_token_id, created_at) VALUES (1, 'f', 1, '') ON CONFLICT DO NOTHING",
            params!(),
        )
        .await
        .unwrap();
        db.execute(
            "INSERT INTO file_versions (file_id, version_no, size, manifest, created_at) VALUES (1, 1, 1, $1, '')",
            params!(serde_json::to_string(manifest).unwrap()),
        )
        .await
        .unwrap();
    }

    /// The three production cases of 2026-12-22: a purged chunk sitting in the cold tier, a
    /// counter too low for a chunk still in use, and blobs orphaned by the old code.
    #[tokio::test]
    async fn cold_chunks_are_deleted_but_never_while_a_manifest_names_them() {
        let (db, _, dir) = setup().await;
        crate::storage_backends::init_schema(&db).await;
        let (hot_dir, cold_dir) = (dir.path().join("chunks"), dir.path().join("cold"));
        std::fs::create_dir_all(&cold_dir).unwrap();
        let storage = ChunkStore::new_fs(&hot_dir).with_tiering(ChunkStore::new_fs_cold(&cold_dir), db.clone());
        let cold = |h: &str| cold_dir.join(&h[0..2]).join(h).exists();
        let demote_all = || async {
            db.execute("UPDATE chunk_access SET last_accessed = '2026-01-01T00:00:00+00:00'", params!()).await.unwrap();
            storage.run_tiering_sweep(1, None).await.unwrap();
        };

        // Counter at 1 for two references: the first purge must not destroy the second's data.
        let (shared, _) = storage.write(b"chunk with an undercounted refcount").await.unwrap();
        bump_refcount(&db, &shared[0], 1).await;
        insert_version(&db, &shared).await;
        demote_all().await;
        assert!(cold(&shared[0]));
        release_manifest(&db, &storage, &shared).await;
        assert!(cold(&shared[0]), "still named by a manifest: must survive");
        assert_eq!(sweep_orphaned_chunks(&db, &storage).await.unwrap(), 0);
        assert_eq!(reconcile_refcounts(&db).await.unwrap(), 1);
        assert_eq!(refcount(&db, &shared[0]).await, Some(1));
        assert_eq!(reconcile_refcounts(&db).await.unwrap(), 0);

        // Last reference purged: gone from the cold tier too.
        db.execute("DELETE FROM file_versions", params!()).await.unwrap();
        release_manifest(&db, &storage, &shared).await;
        assert!(!cold(&shared[0]), "cold blob must be deleted");

        // Orphan with no `chunks` row: swept once old, left alone while an upload may own it.
        let (orphan, _) = storage.write(b"left behind in the cold tier").await.unwrap();
        assert_eq!(sweep_orphaned_chunks(&db, &storage).await.unwrap(), 0, "too recent");
        demote_all().await;
        assert!(cold(&orphan[0]));
        assert_eq!(sweep_orphaned_chunks(&db, &storage).await.unwrap(), 1);
        assert!(!cold(&orphan[0]));
        assert_eq!(sweep_orphaned_chunks(&db, &storage).await.unwrap(), 0, "no leftover row");
    }
}
