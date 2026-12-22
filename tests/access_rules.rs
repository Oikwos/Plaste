//! Règles d'accès vérifiées de bout en bout, à travers les routes publiques.
//!
//! Un seul test : `db::init` écoute sur des ports fixes, une seule base peut donc
//! exister par processus. Les écarts sont cumulés pour être tous signalés d'un coup.

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
    routing::{get, post},
};
use hiqlite::params;
use plaste::{AppState, storage::ChunkStore};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

struct Rep {
    status: StatusCode,
    headers: header::HeaderMap,
    body: Value,
}

async fn send(app: &Router, req: Request<Body>) -> Rep {
    let r = app.clone().oneshot(req).await.unwrap();
    let (status, headers) = (r.status(), r.headers().clone());
    let bytes = to_bytes(r.into_body(), usize::MAX).await.unwrap();
    Rep { status, headers, body: serde_json::from_slice(&bytes).unwrap_or(Value::Null) }
}

fn call(method: &str, uri: &str, token: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn upload(token: &str, folder: i64, name: &str, data: &str) -> Request<Body> {
    let part = |n: &str, v: &str| format!("--b\r\nContent-Disposition: form-data; name=\"{n}\"\r\n\r\n{v}\r\n");
    let body = part("folder_id", &folder.to_string())
        + &part("name", name)
        + &format!("--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"f\"\r\n\r\n{data}\r\n--b--\r\n");
    Request::builder()
        .method("POST")
        .uri("/files/upload")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "multipart/form-data; boundary=b")
        .body(Body::from(body))
        .unwrap()
}

fn with_cookie(uri: &str, cookie: &str) -> Request<Body> {
    Request::builder().uri(uri).header("cookie", cookie).body(Body::empty()).unwrap()
}

/// Démarre une connexion SSO ; rend le `state` et le cookie posé, s'il y en a un.
async fn sso_login(app: &Router) -> (String, String) {
    let r = send(app, with_cookie("/auth/konnect/login", "")).await;
    let url = r.headers[header::LOCATION].to_str().unwrap().to_string();
    let state = url.split("&state=").nth(1).unwrap().split('&').next().unwrap().to_string();
    let cookie = r.headers.get(header::SET_COOKIE).map(|c| c.to_str().unwrap().split(';').next().unwrap().to_string());
    (state, cookie.unwrap_or_default())
}

#[tokio::test]
async fn access_rules() {
    // Faux KonnectID : l'adresse déclarée est celle d'alice, vérifiée ou non selon le code.
    let idp = Router::new()
        .route(
            "/api/trpc/oauth2.token",
            post(|Json(b): Json<Value>| async move { Json(json!({"result": {"data": {"access_token": b["code"]}}})) }),
        )
        .route(
            "/api/trpc/oauth2.userInfo",
            get(|h: header::HeaderMap| async move {
                let verified = h["authorization"] == "Bearer verified";
                Json(json!({"result": {"data": {"email": "alice", "email_verified": verified}}}))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, idp).await });
    // SAFETY: seul test de ce binaire, aucun autre fil ne lit l'environnement ici.
    unsafe {
        std::env::set_var("PLASTE_KONNECT_BASE_URL", base);
        std::env::set_var("PLASTE_KONNECT_CLIENT_ID", "c");
        std::env::set_var("PLASTE_KONNECT_CLIENT_SECRET", "s");
        std::env::set_var("PLASTE_KONNECT_REDIRECT_URI", "http://localhost/cb");
    }

    let dir = tempfile::tempdir().unwrap();
    let db = plaste::db::init(dir.path().to_str().unwrap()).await;
    plaste::audit::init_schema(&db).await;
    plaste::comments::init_schema(&db).await;
    plaste::tags::init_schema(&db).await;
    plaste::retention::init_schema(&db).await;
    plaste::files::init_schema(&db).await;
    plaste::tus::init_schema(&db).await;
    plaste::storage_backends::init_schema(&db).await;
    let chunks_dir = dir.path().join("chunks");
    std::fs::create_dir_all(&chunks_dir).unwrap();
    let state = AppState {
        db: db.clone(),
        storage: Arc::new(ChunkStore::new(chunks_dir.clone())),
        chunks_dir,
        fts: Arc::new(plaste::fulltext::FullTextIndex::open_or_create(&dir.path().join("fts")).unwrap()),
    };
    let now = chrono::Utc::now();
    for (token, owner, expires) in [
        ("alice", "alice", None),
        ("bob", "bob", None),
        ("old", "old", Some((now - chrono::Duration::days(1)).to_rfc3339())),
    ] {
        db.execute(
            "INSERT INTO tokens (token, owner, quota_bytes, created_at, expires_at) VALUES ($1, $2, 1000000, $3, $4)",
            params!(token, owner, now.to_rfc3339(), expires),
        )
        .await
        .unwrap();
    }
    let app = Router::new()
        .merge(plaste::files::router())
        .merge(plaste::folders::router())
        .merge(plaste::tags::router())
        .merge(plaste::comments::router())
        .merge(plaste::chunk_upload::router())
        .merge(plaste::tus::router())
        .merge(plaste::graphql::router())
        .merge(plaste::mcp::router())
        .merge(plaste::konnect::router())
        .with_state(state);

    let mut gaps: Vec<&str> = Vec::new();
    let mut check = |ok: bool, what: &'static str| {
        if !ok {
            gaps.push(what);
        }
    };

    let folder = send(&app, call("POST", "/folders", "alice", json!({"name": "prive"}))).await.body["id"].as_i64().unwrap();
    let html = send(&app, upload("alice", folder, "a\".html", "<script>1</script>")).await;
    let file = html.body["file_id"].as_i64().expect("alice écrit dans son propre dossier");
    let pdf = send(&app, upload("alice", folder, "a.pdf", "%PDF")).await.body["file_id"].as_i64().unwrap();

    // --- jeton échu ---
    let q = json!({"query": "{ folders { id } }"});
    check(send(&app, call("POST", "/graphql", "old", q.clone())).await.status == 401, "graphql: jeton echu");
    check(send(&app, call("POST", "/graphql", "alice", q)).await.status == 200, "graphql: jeton valide");
    let mcp = |t: &str| {
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "list_folders", "arguments": {"token": t}}})
    };
    let old = send(&app, call("POST", "/mcp", "x", mcp("old"))).await.body.to_string();
    check(old.contains("expired"), "mcp: jeton echu");
    let live = send(&app, call("POST", "/mcp", "x", mcp("alice"))).await.body.to_string();
    check(live.contains("prive"), "mcp: jeton valide");

    // --- ressources d'autrui : favoris, étiquettes, commentaires ---
    let target = json!({"resource_type": "folder", "resource_id": folder});
    check(send(&app, call("POST", "/favorites", "bob", target.clone())).await.status == 404, "favori sur autrui");
    check(send(&app, call("POST", "/favorites", "alice", target)).await.status.is_success(), "favori sur soi");
    db.execute(
        "INSERT INTO favorites (owner_token_id, resource_type, resource_id, created_at) \
         SELECT id, 'files', $1, created_at FROM tokens WHERE token = 'bob'",
        params!(file),
    )
    .await
    .unwrap();
    let list = send(&app, call("GET", "/favorites", "bob", Value::Null)).await.body.to_string();
    check(!list.contains(".html"), "nom d'autrui dans les favoris");
    let list = send(&app, call("GET", "/favorites", "alice", Value::Null)).await.body.to_string();
    check(list.contains("prive"), "nom de ses propres favoris");
    let gql = json!({"query": "{ favorites { name } }"});
    let list = send(&app, call("POST", "/graphql", "bob", gql)).await.body.to_string();
    check(!list.contains(".html"), "graphql: nom d'autrui dans les favoris");
    let gql = json!({"query": format!("mutation {{ addFavorite(resourceType: \"folder\", resourceId: \"{folder}\") {{ id }} }}")});
    check(!send(&app, call("POST", "/graphql", "bob", gql)).await.body["errors"].is_null(), "graphql: favori sur autrui");
    let tag = send(&app, call("POST", "/tags", "bob", json!({"name": "t"}))).await.body["id"].clone();
    let body = json!({"resource_type": "file", "resource_id": file, "tag_id": tag});
    check(send(&app, call("POST", "/resource-tags", "bob", body)).await.status == 404, "etiquette sur autrui");
    let body = json!({"resource_type": "file", "resource_id": file, "body": "x"});
    check(send(&app, call("POST", "/comments", "bob", body.clone())).await.status == 404, "commentaire sur autrui");
    check(send(&app, call("POST", "/comments", "alice", body)).await.status.is_success(), "commentaire sur soi");
    let gql = json!({"query": format!("mutation {{ addComment(resourceType: \"file\", resourceId: \"{file}\", body: \"x\") {{ id }} }}")});
    check(!send(&app, call("POST", "/graphql", "bob", gql)).await.body["errors"].is_null(), "graphql: commentaire sur autrui");

    // --- dépôt dans le dossier d'autrui, par les trois voies ---
    check(send(&app, upload("bob", folder, "x.txt", "x")).await.status == 404, "envoi chez autrui");
    let body = json!({"folder_id": folder, "name": "x", "manifest": [], "size": 0});
    check(send(&app, call("POST", "/files/finalize", "bob", body)).await.status == 404, "assemblage chez autrui");
    let tus = |token: &str| {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let meta = format!("filename {},folder_id {}", STANDARD.encode("x"), STANDARD.encode(folder.to_string()));
        Request::builder()
            .method("POST")
            .uri("/tus/uploads")
            .header("authorization", format!("Bearer {token}"))
            .header("tus-resumable", "1.0.0")
            .header("upload-length", "4")
            .header("upload-metadata", meta)
            .body(Body::empty())
            .unwrap()
    };
    check(send(&app, tus("bob")).await.status == 404, "tus chez autrui");
    check(send(&app, tus("alice")).await.status == 201, "tus chez soi");

    // --- contenu servi ---
    let r = send(&app, call("GET", &format!("/files/{file}/preview"), "alice", Value::Null)).await;
    check(r.headers.get("content-security-policy").is_some_and(|v| v == "sandbox"), "apercu html isole");
    check(r.headers.get("x-content-type-options").is_some_and(|v| v == "nosniff"), "apercu nosniff");
    let r = send(&app, call("GET", &format!("/files/{pdf}/preview"), "alice", Value::Null)).await;
    check(r.headers.get("content-security-policy").is_none(), "apercu pdf affichable");
    let r = send(&app, call("GET", &format!("/files/{file}/download"), "alice", Value::Null)).await;
    let cd = r.headers.get("content-disposition").and_then(|v| v.to_str().ok()).unwrap_or("");
    check(cd.matches('"').count() == 2, "nom de fichier dans content-disposition");

    // --- partage créé par GraphQL ---
    let share = |extra: &str| {
        json!({"query": format!("mutation {{ createShare(resourceType: \"file\", resourceId: \"{file}\", permission: \"read\", {extra}) {{ id }} }}")})
    };
    let r = send(&app, call("POST", "/graphql", "alice", share("password: \"motdepasse\""))).await;
    assert!(r.body["errors"].is_null(), "{}", r.body);
    let mut row = db.query_raw_one("SELECT password_hash AS h FROM shares ORDER BY id DESC LIMIT 1", params!()).await.unwrap();
    check(row.get::<String>("h").starts_with("$argon2"), "empreinte du mot de passe de partage");
    let r = send(&app, call("POST", "/graphql", "alice", share("expiresAt: \"demain\""))).await;
    check(!r.body["errors"].is_null(), "echeance de partage illisible");

    // --- session de navigateur ---
    // Dans la MÊME journée UTC : c'est là que la comparaison textuelle se trompait.
    for (sid, end) in [
        ("finie", now.format("%Y-%m-%dT00:00:00+00:00").to_string()),
        ("active", (now + chrono::Duration::hours(1)).to_rfc3339()),
    ] {
        db.execute("INSERT INTO sessions (id, token_id, created_at, expires_at) VALUES ($1, 1, $2, $3)", params!(sid, now.to_rfc3339(), end))
            .await
            .unwrap();
    }
    check(send(&app, with_cookie("/folders", "plaste_session=finie")).await.status == 401, "session echue");
    check(send(&app, with_cookie("/folders", "plaste_session=active")).await.status == 200, "session active");

    // --- connexion KonnectID ---
    let cb = |state: &str, code: &str| format!("/auth/konnect/callback?code={code}&state={state}");
    let (s, _) = sso_login(&app).await;
    check(send(&app, with_cookie(&cb(&s, "verified"), "")).await.status == 400, "sso: autre navigateur");
    let (s, c) = sso_login(&app).await;
    check(send(&app, with_cookie(&cb(&s, "unverified"), &c)).await.status == 403, "sso: adresse non verifiee");
    let (s, c) = sso_login(&app).await;
    let r = send(&app, with_cookie(&cb(&s, "verified"), &c)).await;
    check(r.status == 200 && r.body["session"].is_string(), "sso: connexion normale");

    assert!(gaps.is_empty(), "règles non tenues : {gaps:#?}");
}
