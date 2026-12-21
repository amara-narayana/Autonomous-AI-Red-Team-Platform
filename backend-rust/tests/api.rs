//! HTTP integration tests against the real router with the in-memory store.
//! These prove handler/auth/scope behaviour end-to-end. They do NOT prove
//! PostgreSQL persistence (no database is started by these tests; see
//! docs/TESTING.md for the PostgreSQL verification step that requires
//! operator approval to start the local cluster).

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use tower::ServiceExt;

use redteam_backend::config::Config;
use redteam_backend::store::memory_store;
use redteam_backend::{build_router, AppState};

const PW: &str = "Str0ng-and-unique-pw-42";

fn app_with(config: Config) -> Router {
    build_router(AppState::new(memory_store(), config))
}

fn app() -> Router {
    app_with(Config::for_test_memory())
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let body = match body {
        Some(v) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&v).unwrap())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .expect("router call must not fail");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body readable");
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or(Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, value)
}

macro_rules! register {
    ($app:expr, $username:expr, $workspace:expr) => {{
        let (status, body) = call(
            $app,
            Method::POST,
            "/api/v1/auth/register",
            None,
            Some(json!({
                "email": format!("{}@example.com", $username),
                "username": $username,
                "password": PW,
                "workspace_name": $workspace,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "register {body}");
        body
    }};
}

macro_rules! login_token {
    ($app:expr, $identifier:expr) => {{
        let (status, body) = call(
            $app,
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some(json!({ "identifier": $identifier, "password": PW })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "login {body}");
        body["access_token"].as_str().expect("access_token").to_string()
    }};
}

macro_rules! provision {
    ($app:expr, $admin_token:expr, $username:expr, $role:expr) => {{
        let (status, body) = call(
            $app,
            Method::POST,
            "/api/v1/users",
            Some($admin_token),
            Some(json!({
                "email": format!("{}@example.com", $username),
                "username": $username,
                "password": PW,
                "role": $role,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "provision {body}");
        body
    }};
}

#[tokio::test]
async fn health_reports_memory_store() {
    let app = app();
    let (status, body) = call(&app, Method::GET, "/health", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
    assert_eq!(body["store"], "memory");
    assert_eq!(body["database"], "up");
    assert!(
        body.get("jwt_secret").is_none(),
        "health must not leak secrets"
    );
}

#[tokio::test]
async fn auth_and_scope_approval_lifecycle() {
    let app = app();
    let alice_body = register!(&app, "alice", "Lab One");
    assert_eq!(alice_body["role"], "admin");
    assert!(
        alice_body.get("password_hash").is_none(),
        "password hash must never be serialised: {alice_body}"
    );

    // Role escalation through registration is rejected by deny_unknown_fields.
    let (status, _) = call(
        &app,
        Method::POST,
        "/api/v1/auth/register",
        None,
        Some(json!({
            "email": "mallory@example.com", "username": "mallory",
            "password": PW, "workspace_name": "X", "role": "admin"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Wrong password: generic 401. Correct: token. /me without token: 401.
    let (status, body) = call(
        &app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({ "identifier": "alice", "password": "WrongPassword123" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "unauthorized");
    let (status, _) = call(&app, Method::GET, "/api/v1/auth/me", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let alice = login_token!(&app, "alice");
    let (status, me) = call(&app, Method::GET, "/api/v1/auth/me", Some(&alice), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["username"], "alice");
    assert_eq!(me["is_active"], true);

    // Tampered token is rejected.
    let mut tampered = alice.clone();
    tampered.push('x');
    let (status, _) = call(&app, Method::GET, "/api/v1/auth/me", Some(&tampered), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Admin provisions a lead (approver) and an analyst (target owner) and a viewer.
    provision!(&app, &alice, "carol", "security_lead");
    provision!(&app, &alice, "bob", "analyst");
    provision!(&app, &alice, "dave", "viewer");
    let carol = login_token!(&app, "carol");
    let bob = login_token!(&app, "bob");
    let dave = login_token!(&app, "dave");

    // Analyst registers a target: canonicalised, pending, NOT scannable.
    let (status, target) = call(
        &app,
        Method::POST,
        "/api/v1/targets",
        Some(&bob),
        Some(json!({ "name": "Web", "kind": "domain", "value": "Example.COM.", "exclusions": ["bad.example.com"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{target}");
    assert_eq!(target["value"], "example.com");
    assert_eq!(target["authz_status"], "pending");
    let target_id = target["id"].as_str().unwrap().to_string();

    let (status, preview) = call(
        &app,
        Method::GET,
        &format!("/api/v1/targets/{target_id}/scope-preview"),
        Some(&bob),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview["evaluation"]["scannable"], false);
    assert!(preview["evaluation"]["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "scope_not_approved"));

    // A non-owner analyst cannot modify another analyst's target.
    provision!(&app, &alice, "erin", "analyst");
    let erin = login_token!(&app, "erin");
    let (status, _) = call(
        &app,
        Method::PUT,
        &format!("/api/v1/targets/{target_id}"),
        Some(&erin),
        Some(json!({ "value": "hijacked.example.net" })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "non-owner analyst must not modify the target"
    );

    // Duplicate registration in the same workspace conflicts.
    let (status, _) = call(
        &app,
        Method::POST,
        "/api/v1/targets",
        Some(&bob),
        Some(json!({ "name": "Web2", "kind": "domain", "value": "example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Viewer cannot create targets.
    let (status, _) = call(
        &app,
        Method::POST,
        "/api/v1/targets",
        Some(&dave),
        Some(json!({ "name": "Nope", "kind": "domain", "value": "nope.example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Analyst cannot approve; the workspace admin cannot approve (no self-approval
    // applies to owners, but alice is not the owner... bob owns it, so alice CAN
    // approve - assert analyst denial and lead success instead).
    let expires = (Utc::now() + Duration::days(30)).to_rfc3339();
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("/api/v1/targets/{target_id}/approve"),
        Some(&bob),
        Some(json!({ "expires_at": expires })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "analyst must not approve scope"
    );

    // Bad expiry values are rejected before any state change.
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("/api/v1/targets/{target_id}/approve"),
        Some(&carol),
        Some(json!({ "expires_at": (Utc::now() - Duration::days(1)).to_rfc3339() })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("/api/v1/targets/{target_id}/approve"),
        Some(&carol),
        Some(json!({ "expires_at": (Utc::now() + Duration::days(400)).to_rfc3339() })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Security lead approves: now scannable.
    let (status, approved) = call(
        &app,
        Method::POST,
        &format!("/api/v1/targets/{target_id}/approve"),
        Some(&carol),
        Some(json!({ "expires_at": expires })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(approved["authz_status"], "approved");
    let (status, preview) = call(
        &app,
        Method::GET,
        &format!("/api/v1/targets/{target_id}/scope-preview"),
        Some(&dave),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview["evaluation"]["scannable"], true, "{preview}");

    // Changing the scanned value resets approval to pending.
    let (status, updated) = call(
        &app,
        Method::PUT,
        &format!("/api/v1/targets/{target_id}"),
        Some(&bob),
        Some(json!({ "value": "other.example.org" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["authz_status"], "pending");
    assert!(updated["expires_at"].is_null());

    // Owner (admin alice is not owner; bob is) - separation of duties:
    // bob owns the new target too; have carol create target to test self-approval denial.
    let (status, carols) = call(
        &app,
        Method::POST,
        "/api/v1/targets",
        Some(&carol),
        Some(json!({ "name": "Carols", "kind": "ip", "value": "10.0.0.5", "exclusions": ["10.0.0.0/24"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{carols}");
    let carols_id = carols["id"].as_str().unwrap().to_string();
    let expires = (Utc::now() + Duration::days(30)).to_rfc3339();
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("/api/v1/targets/{carols_id}/approve"),
        Some(&carol),
        Some(json!({ "expires_at": expires })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "owner who is a lead must not self-approve"
    );

    // Exclusion blocks scannability even when approved (alice, admin, approves carol's ip target).
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("/api/v1/targets/{carols_id}/approve"),
        Some(&alice),
        Some(json!({ "expires_at": expires })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, preview) = call(
        &app,
        Method::GET,
        &format!("/api/v1/targets/{carols_id}/scope-preview"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview["evaluation"]["scannable"], false);
    assert!(preview["evaluation"]["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "excluded_by_active_exclusion"));

    // Delete: unrelated analyst cannot delete bob's target? bob OWNS it, so use dave viewer (already 403 on create; delete must also 403).
    let (status, _) = call(
        &app,
        Method::DELETE,
        &format!("/api/v1/targets/{target_id}"),
        Some(&dave),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Admin can delete another user's target.
    let (status, _) = call(
        &app,
        Method::DELETE,
        &format!("/api/v1/targets/{target_id}"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(
        &app,
        Method::GET,
        &format!("/api/v1/targets/{target_id}"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Audit: analyst forbidden, admin sees the lifecycle actions.
    let (status, _) = call(&app, Method::GET, "/api/v1/audit", Some(&bob), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, audit_body) = call(
        &app,
        Method::GET,
        "/api/v1/audit?limit=100",
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{audit_body}");
    let actions: Vec<&str> = audit_body
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["action"].as_str().unwrap())
        .collect();
    for expected in [
        "auth.register",
        "target.created",
        "target.scope_approved",
        "target.scope_changed_reset_pending",
        "target.deleted",
    ] {
        assert!(
            actions.contains(&expected),
            "audit missing {expected}: {actions:?}"
        );
    }
}

#[tokio::test]
async fn workspace_isolation_hides_other_workspace_targets() {
    let app = app(); // open registration enabled in test config
    register!(&app, "alice", "Ws One");
    register!(&app, "eve", "Ws Two");
    let alice = login_token!(&app, "alice");
    let eve = login_token!(&app, "eve");

    let (status, target) = call(
        &app,
        Method::POST,
        "/api/v1/targets",
        Some(&alice),
        Some(json!({ "name": "Secret", "kind": "domain", "value": "secret.lab.example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = target["id"].as_str().unwrap();

    // Eve (admin of another workspace) gets 404 everywhere - existence is not leaked.
    let (status, _) = call(
        &app,
        Method::GET,
        &format!("/api/v1/targets/{id}"),
        Some(&eve),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, list) = call(&app, Method::GET, "/api/v1/targets", Some(&eve), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().len(), 0);
    let expires = (Utc::now() + Duration::days(10)).to_rfc3339();
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("/api/v1/targets/{id}/approve"),
        Some(&eve),
        Some(json!({ "expires_at": expires })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn closed_registration_after_bootstrap() {
    let mut config = Config::for_test_memory();
    config.allow_open_registration = false;
    let app = app_with(config);
    register!(&app, "firstadmin", "Only Ws");
    let (status, body) = call(
        &app,
        Method::POST,
        "/api/v1/auth/register",
        None,
        Some(json!({
            "email": "second@example.com", "username": "seconduser",
            "password": PW, "workspace_name": "Nope"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

#[tokio::test]
async fn login_lockout_after_repeated_failures() {
    let app = app();
    register!(&app, "victim", "Ws");
    for _ in 0..5 {
        let (status, _) = call(
            &app,
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some(json!({ "identifier": "victim", "password": "NopeNopeNope123" })),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, body) = call(
        &app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({ "identifier": "victim", "password": PW })),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
}

#[tokio::test]
async fn invalid_targets_and_unauthenticated_access() {
    let app = app();
    register!(&app, "alice", "Ws");
    let alice = login_token!(&app, "alice");

    let (status, _) = call(&app, Method::GET, "/api/v1/targets", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    for payload in [
        json!({ "name": "B", "kind": "domain", "value": "bad_domain!.com" }),
        json!({ "name": "B", "kind": "cidr", "value": "10.0.0.1/24" }),
        json!({ "name": "B", "kind": "cidr", "value": "0.0.0.0/0" }),
        json!({ "name": "B", "kind": "url", "value": "https://user:pass@example.com/" }),
        json!({ "name": "B", "kind": "hostname-ish", "value": "example.com" }),
        json!({ "name": "B", "kind": "ip", "value": "999.1.1.1" }),
    ] {
        let (status, body) = call(
            &app,
            Method::POST,
            "/api/v1/targets",
            Some(&alice),
            Some(payload),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    // Loopback/lab targets are explicitly allowed as registrable values.
    let (status, body) = call(
        &app,
        Method::POST,
        "/api/v1/targets",
        Some(&alice),
        Some(json!({ "name": "Lab", "kind": "url", "value": "http://127.0.0.1:3000/" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["value"], "http://127.0.0.1:3000/");
}
