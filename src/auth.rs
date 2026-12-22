use axum::{
    extract::{FromRequestParts, State},
    http::{request::Parts, StatusCode},
};
use hiqlite::params;

use crate::AppState;

#[derive(Clone, Debug)]
pub struct TokenCtx {
    pub id: i64,
    pub owner: String,
    pub is_admin: bool,
    pub quota_bytes: i64,
    pub used_bytes: i64,
    pub expires_at: Option<String>,
}

impl From<&mut hiqlite::Row<'_>> for TokenCtx {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            id: row.get("id"),
            owner: row.get("owner"),
            is_admin: row.get::<i64>("is_admin") != 0,
            quota_bytes: row.get("quota_bytes"),
            used_bytes: row.get("used_bytes"),
            expires_at: row.get("expires_at"),
        }
    }
}

/// Returns true if `expires_at` (an rfc3339 timestamp, if present) is in the past.
pub(crate) fn is_expired(expires_at: &Option<String>) -> bool {
    expires_at
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .is_some_and(|t| t < chrono::Utc::now())
}

impl FromRequestParts<AppState> for TokenCtx {
    type Rejection = (StatusCode, &'static str);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        // Deux façons de s'authentifier, dans cet ordre :
        //
        // 1. `Authorization: Bearer <jeton>` — clients d'API et de bureau ;
        // 2. cookie de session — connexion KonnectID (voir `konnect.rs`).
        //
        // Le Bearer garde la priorité : un client qui envoie explicitement un
        // jeton doit agir avec CE jeton, même si un cookie traîne dans la
        // requête. Le cookie est résolu vers le MÊME `TokenCtx`, donc tout le
        // reste du service ignore par quel chemin l'appelant est arrivé.
        let entete = parts
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok());

        // `Basic` est accepté en plus de `Bearer` : les clients WebDAV standards
        // (davfs2, gestionnaires de fichiers de bureau) ne savent envoyer que
        // ça. Le mot de passe EST le jeton, l'identifiant est ignoré — même
        // secret, même force, seul l'encodage change.
        let bearer = entete.and_then(|h| {
            if let Some(t) = h.strip_prefix("Bearer ") {
                return Some(t.to_string());
            }
            let b64 = h.strip_prefix("Basic ")?;
            let brut = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64).ok()?;
            let paire = String::from_utf8(brut).ok()?;
            paire.split_once(':').map(|(_, mdp)| mdp.to_string())
        });

        let requete = match bearer {
            Some(t) => (
                "SELECT id, owner, is_admin, quota_bytes, used_bytes, expires_at FROM tokens WHERE token = $1",
                t,
            ),
            None => {
                let sid = parts
                    .headers
                    .get("cookie")
                    .and_then(|v| v.to_str().ok())
                    .and_then(session_depuis_cookies)
                    .ok_or((StatusCode::UNAUTHORIZED, "missing authorization header"))?;
                (
                    // La session doit être valide ET non expirée : une ligne
                    // périmée ne vaut pas mieux qu'un cookie inventé. Même format
                    // que la valeur stockée (rfc3339, « T ») : la comparaison est
                    // textuelle, et `datetime('now')` met une espace à la place.
                    "SELECT t.id, t.owner, t.is_admin, t.quota_bytes, t.used_bytes, t.expires_at \
                     FROM sessions s JOIN tokens t ON t.id = s.token_id \
                     WHERE s.id = $1 AND s.expires_at > strftime('%Y-%m-%dT%H:%M:%S', 'now')",
                    sid,
                )
            }
        };

        let ctx: Option<TokenCtx> = state
            .db
            .query_map_optional(requete.0, params!(requete.1))
            .await
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;

        let ctx = ctx.ok_or((StatusCode::UNAUTHORIZED, "invalid token"))?;
        if is_expired(&ctx.expires_at) {
            return Err((StatusCode::UNAUTHORIZED, "token expired"));
        }
        Ok(ctx)
    }
}

/// Extrait le cookie de session d'un en-tête `Cookie` brut.
///
/// Écrit à la main : aucune bibliothèque de cookies n'est dans les dépendances,
/// et en ajouter une pour lire une paire clé/valeur serait disproportionné.
/// On compare le nom exact après découpage, jamais par `contains` — sinon un
/// cookie nommé `autre_plaste_session` passerait pour le bon.
pub fn session_depuis_cookies(brut: &str) -> Option<String> {
    cookie_value(brut, crate::konnect::SESSION_COOKIE)
}

pub(crate) fn cookie_value(brut: &str, name: &str) -> Option<String> {
    brut.split(';')
        .filter_map(|p| p.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

#[cfg(test)]
mod tests_cookies {
    use super::session_depuis_cookies;

    #[test]
    fn trouve_le_cookie_parmi_d_autres() {
        assert_eq!(
            session_depuis_cookies("theme=dark; plaste_session=abc123; lang=fr"),
            Some("abc123".to_string())
        );
    }

    /// Le piege : un `contains` naif accepterait `autre_plaste_session`, ce qui
    /// laisserait n'importe quel cookie tiers usurper une session.
    #[test]
    fn refuse_un_nom_qui_se_termine_par_le_bon() {
        assert_eq!(session_depuis_cookies("autre_plaste_session=vole"), None);
    }

    #[test]
    fn refuse_une_valeur_vide_ou_absente() {
        assert_eq!(session_depuis_cookies("plaste_session="), None);
        assert_eq!(session_depuis_cookies("theme=dark"), None);
        assert_eq!(session_depuis_cookies(""), None);
    }
}

pub fn require_admin(ctx: &TokenCtx) -> Result<(), (StatusCode, &'static str)> {
    if ctx.is_admin {
        Ok(())
    } else {
        Err((StatusCode::FORBIDDEN, "admin token required"))
    }
}

#[allow(dead_code)]
pub async fn bootstrap_admin(state: &AppState) {
    let mut count_row = state
        .db
        .query_raw_one("SELECT COUNT(*) AS count FROM tokens", params!())
        .await
        .unwrap();
    let count: i64 = count_row.get("count");
    if count == 0 {
        let provided = std::env::var("PLASTE_ADMIN_TOKEN").ok();
        let token = provided
            .clone()
            .unwrap_or_else(|| format!("admin-{}", uuid::Uuid::new_v4()));
        let created_at = chrono::Utc::now().to_rfc3339();
        state
            .db
            .execute(
                "INSERT INTO tokens (token, owner, is_admin, quota_bytes, created_at) VALUES ($1, 'admin', 1, 1099511627776, $2)",
                params!(&token, created_at),
            )
            .await
            .unwrap();
        // Affiché seulement s'il vient d'être généré : un jeton fourni par
        // l'exploitant est déjà connu de lui et n'a rien à faire dans les journaux.
        if provided.is_none() {
            println!("PLASTE ADMIN TOKEN: {token}");
        }
    }
}

#[allow(unused)]
type _Unused = State<AppState>;

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use axum::routing::get;
    use axum::Router;
    use tower::ServiceExt;

    async fn setup() -> (AppState, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::init(dir.path().to_str().unwrap()).await;
        let storage_dir = dir.path().join("chunks");
        tokio::fs::create_dir_all(&storage_dir).await.unwrap();
        let fts_dir = dir.path().join("fts_index");
        let fts = crate::fulltext::FullTextIndex::open_or_create(&fts_dir).unwrap();
        let state = AppState {
            db,
            storage: std::sync::Arc::new(crate::storage::ChunkStore::new(storage_dir)),
            chunks_dir: dir.path().join("chunks"),
            fts: std::sync::Arc::new(fts),
        };
        (state, dir)
    }

    async fn insert_token(db: &hiqlite::Client, expires_at: Option<String>) -> String {
        let token = uuid::Uuid::new_v4().to_string();
        db.execute(
            "INSERT INTO tokens (token, owner, created_at, expires_at) VALUES ($1, 'u', $2, $3)",
            params!(&token, chrono::Utc::now().to_rfc3339(), expires_at),
        )
        .await
        .unwrap();
        token
    }

    async fn whoami(_ctx: TokenCtx) -> &'static str {
        "ok"
    }

    fn test_router() -> Router<AppState> {
        Router::new().route("/whoami", get(whoami))
    }

    #[tokio::test]
    async fn expired_token_is_rejected() {
        let (state, _dir) = setup().await;
        let past = (chrono::Utc::now() - chrono::Duration::days(1)).to_rfc3339();
        let token = insert_token(&state.db, Some(past)).await;

        let app = test_router().with_state(state);
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/whoami")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(body.as_ref(), b"token expired");
    }

    #[tokio::test]
    async fn token_with_no_expiry_or_future_expiry_works() {
        let (state, _dir) = setup().await;
        let no_expiry = insert_token(&state.db, None).await;
        let future = (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339();
        let future_expiry = insert_token(&state.db, Some(future)).await;

        for token in [no_expiry, future_expiry] {
            let app = test_router().with_state(state.clone());
            let resp = app
                .oneshot(
                    Request::builder()
                        .uri("/whoami")
                        .header("authorization", format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }
    }
}
