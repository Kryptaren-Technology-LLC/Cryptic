//! Router-level contract tests. Every case drives the real `AuthService` over
//! `InMemoryStore` through `tower::ServiceExt::oneshot`.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use chrono::Utc;
use core_auth::crypto;
use core_auth::{AuthConfig, AuthService, InMemoryStore, RevocationBus};
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::build_router;
use crate::state::AppState;

const PASSWORD: &str = "correct horse battery staple";
const ADMIN_EMAIL: &str = "admin@acme.test";
const ORG_SLUG: &str = "acme";

struct Harness {
    app: Router,
}

fn harness() -> Harness {
    let store = Arc::new(InMemoryStore::new());
    let bus = RevocationBus::new();
    let auth = Arc::new(AuthService::new(store, bus.clone(), AuthConfig::default()));
    let state = AppState {
        auth: Arc::clone(&auth),
        bus,
        gateway_public_key: "test-gateway-key".into(),
        version: "test".into(),
    };
    Harness {
        app: build_router(state),
    }
}

fn request(method: Method, uri: &str, token: Option<&str>, body: Option<Value>) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    match body {
        Some(value) => builder
            .header("content-type", "application/json")
            .body(Body::from(value.to_string()))
            .expect("request"),
        None => builder.body(Body::empty()).expect("request"),
    }
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let response = app.clone().oneshot(req).await.expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, value)
}

fn setup_body() -> Value {
    json!({
        "org_name": "Acme",
        "org_slug": ORG_SLUG,
        "admin_email": ADMIN_EMAIL,
        "admin_password": PASSWORD,
        "admin_display_name": "Admin",
    })
}

fn login_body(password: &str) -> Value {
    json!({ "org_slug": ORG_SLUG, "email": ADMIN_EMAIL, "password": password })
}

async fn setup(h: &Harness) {
    let (status, _) = send(
        &h.app,
        request(Method::POST, "/api/v1/setup/complete", None, Some(setup_body())),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
}

async fn login(h: &Harness) -> Value {
    let (status, body) = send(
        &h.app,
        request(Method::POST, "/api/v1/auth/login", None, Some(login_body(PASSWORD))),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login failed: {body}");
    body
}

async fn admin_token(h: &Harness) -> String {
    setup(h).await;
    let body = login(h).await;
    body["session_token"]
        .as_str()
        .expect("session token")
        .to_string()
}

fn error_code(body: &Value) -> &str {
    body["error"]["code"].as_str().unwrap_or("<missing>")
}

fn current_code(secret_base32: &str) -> String {
    let secret = base32::decode(base32::Alphabet::Rfc4648 { padding: false }, secret_base32)
        .expect("base32 secret");
    let now = u64::try_from(Utc::now().timestamp()).expect("timestamp");
    crypto::totp_code(&secret, now)
}

#[tokio::test]
async fn health_is_public_and_ok() {
    let h = harness();
    let (status, body) = send(&h.app, request(Method::GET, "/api/v1/health", None, None)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
    assert_eq!(body["version"], "test");
}

#[tokio::test]
async fn setup_is_single_winner() {
    let h = harness();
    setup(&h).await;

    let (status, body) = send(
        &h.app,
        request(Method::POST, "/api/v1/setup/complete", None, Some(setup_body())),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error_code(&body), "setup_completed");

    let (status, body) = send(&h.app, request(Method::GET, "/api/v1/setup/status", None, None)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["completed"], true);
}

#[tokio::test]
async fn wrong_password_is_invalid_credentials() {
    let h = harness();
    setup(&h).await;

    let (status, body) = send(
        &h.app,
        request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some(login_body("definitely-not-the-password")),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&body), "invalid_credentials");
}

#[tokio::test]
async fn login_then_me_requires_bearer() {
    let h = harness();
    let token = admin_token(&h).await;

    let (status, body) = send(
        &h.app,
        request(Method::GET, "/api/v1/auth/me", Some(&token), None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["email"], ADMIN_EMAIL);
    assert_eq!(body["user"]["is_org_admin"], true);
    assert_eq!(body["trust_level"], "yellow");
    assert_eq!(body["mfa_enrolled"], false);

    let (status, body) = send(&h.app, request(Method::GET, "/api/v1/auth/me", None, None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&body), "unauthorized");
}

#[tokio::test]
async fn totp_enrollment_then_replay_is_rejected() {
    let h = harness();
    let token = admin_token(&h).await;

    let (status, body) = send(
        &h.app,
        request(
            Method::POST,
            "/api/v1/auth/totp/enroll/begin",
            Some(&token),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let secret = body["secret_base32"].as_str().expect("secret").to_string();
    assert!(body["otpauth_uri"].as_str().expect("uri").starts_with("otpauth://"));

    let code = current_code(&secret);
    let (status, _) = send(
        &h.app,
        request(
            Method::POST,
            "/api/v1/auth/totp/enroll/confirm",
            Some(&token),
            Some(json!({ "code": code })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let body = login(&h).await;
    assert_eq!(body["mfa_required"], true);
    let challenge_id = body["challenge_id"].as_str().expect("challenge").to_string();
    assert!(body.get("session_token").is_none());

    let (status, body) = send(
        &h.app,
        request(
            Method::POST,
            "/api/v1/auth/totp/verify",
            None,
            Some(json!({ "challenge_id": challenge_id, "code": code })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "verify failed: {body}");
    assert!(body["session_token"].as_str().is_some());
    assert_eq!(body["trust_level"], "yellow");

    // A fresh challenge with the already-consumed step must be a replay.
    let body = login(&h).await;
    let challenge_id = body["challenge_id"].as_str().expect("challenge").to_string();
    let (status, body) = send(
        &h.app,
        request(
            Method::POST,
            "/api/v1/auth/totp/verify",
            None,
            Some(json!({ "challenge_id": challenge_id, "code": code })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error_code(&body), "mfa_replay");
}

#[tokio::test]
async fn non_admin_cannot_list_users() {
    let h = harness();
    let token = admin_token(&h).await;

    let (status, body) = send(
        &h.app,
        request(
            Method::POST,
            "/api/v1/admin/roles",
            Some(&token),
            Some(json!({ "name": "Viewer", "description": "no permissions", "permissions": [] })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "role create: {body}");
    let role_id = body["id"].as_str().expect("role id").to_string();

    let (status, body) = send(
        &h.app,
        request(
            Method::POST,
            "/api/v1/admin/users",
            Some(&token),
            Some(json!({
                "email": "viewer@acme.test",
                "display_name": "Viewer",
                "password": PASSWORD,
                "role_ids": [role_id],
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "user create: {body}");

    let (status, body) = send(
        &h.app,
        request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some(json!({
                "org_slug": ORG_SLUG,
                "email": "viewer@acme.test",
                "password": PASSWORD,
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let viewer_token = body["session_token"].as_str().expect("token").to_string();

    let (status, body) = send(
        &h.app,
        request(Method::GET, "/api/v1/admin/users", Some(&viewer_token), None),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&body), "forbidden");
}

#[tokio::test]
async fn cross_tenant_device_revoke_is_not_found() {
    let tenant_a = harness();
    let token_a = admin_token(&tenant_a).await;

    let tenant_b = harness();
    let token_b = admin_token(&tenant_b).await;
    let (status, body) = send(
        &tenant_b.app,
        request(
            Method::POST,
            "/api/v1/devices/enroll",
            Some(&token_b),
            Some(json!({
                "name": "laptop",
                "ed25519_public_key": base64_key(1),
                "x25519_public_key": base64_key(2),
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "enroll: {body}");
    let foreign_device = body["device"]["id"].as_str().expect("device id").to_string();

    let (status, body) = send(
        &tenant_a.app,
        request(
            Method::POST,
            &format!("/api/v1/admin/devices/{foreign_device}/revoke"),
            Some(&token_a),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(error_code(&body), "not_found");
}

#[tokio::test]
async fn connect_with_yellow_trust_is_denied() {
    let h = harness();
    let token = admin_token(&h).await;

    let (status, body) = send(
        &h.app,
        request(
            Method::POST,
            "/api/v1/admin/services",
            Some(&token),
            Some(json!({
                "name": "internal-api",
                "protocol": "https",
                "host": "10.0.0.5",
                "port": 443,
                "required_permission": "services.connect",
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "service create: {body}");
    let service_id = body["id"].as_str().expect("service id").to_string();

    // No MFA and no approved device => yellow => VPN denied.
    let (status, body) = send(
        &h.app,
        request(
            Method::POST,
            &format!("/api/v1/services/{service_id}/connect"),
            Some(&token),
            Some(json!({ "device_id": uuid::Uuid::new_v4() })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&body), "trust_denied");
}

#[tokio::test]
async fn error_bodies_never_leak_secrets() {
    let h = harness();
    setup(&h).await;

    let (_, body) = send(
        &h.app,
        request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some(login_body("SuperSecretPassword123")),
        ),
    )
    .await;
    let rendered = body.to_string();
    assert!(!rendered.contains("SuperSecretPassword123"), "{rendered}");
    assert!(!rendered.contains("password"), "{rendered}");

    let (_, body) = send(
        &h.app,
        request(
            Method::POST,
            "/api/v1/setup/complete",
            None,
            Some(json!({
                "org_name": "Acme",
                "org_slug": "acme",
                "admin_email": "admin@acme.test",
                "admin_password": "short",
                "admin_display_name": "Admin",
            })),
        ),
    )
    .await;
    let rendered = body.to_string();
    assert!(!rendered.contains("short"), "{rendered}");
    assert!(!rendered.contains("secret"), "{rendered}");

    let token = login(&h).await["session_token"]
        .as_str()
        .expect("token")
        .to_string();
    let (_, body) = send(
        &h.app,
        request(
            Method::POST,
            "/api/v1/auth/totp/enroll/confirm",
            Some(&token),
            Some(json!({ "code": "000000" })),
        ),
    )
    .await;
    let rendered = body.to_string();
    assert!(!rendered.contains(&token), "{rendered}");
    assert!(!rendered.contains("000000"), "{rendered}");

    let (_, body) = send(
        &h.app,
        request(Method::GET, "/api/v1/auth/me", Some("not-a-real-token"), None),
    )
    .await;
    let rendered = body.to_string();
    assert!(!rendered.contains("not-a-real-token"), "{rendered}");
    assert_eq!(error_code(&body), "unauthorized");
}

fn base64_key(seed: u8) -> String {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    STANDARD.encode([seed; 32])
}
