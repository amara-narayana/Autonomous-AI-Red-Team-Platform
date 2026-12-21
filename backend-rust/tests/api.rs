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

// ---------------------------------------------------------------------------
// Milestone 2: scan jobs with a fake Nmap executable
// (No real network scan runs in these tests.)
// ---------------------------------------------------------------------------

fn fake_nmap(mode: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = std::env::temp_dir().join(format!(
        "redteam-fake-nmap-{}-{mode}.sh",
        uuid::Uuid::new_v4()
    ));
    let body = match mode {
        "fast" => {
            r#"#!/bin/sh
OUT=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "-oX" ]; then OUT="$arg"; fi
  prev="$arg"
done
cat > "$OUT" <<'XML'
<?xml version="1.0"?>
<nmaprun scanner="nmap" args="fake" start="1700000000" version="7.99">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.24"/></port>
      <port protocol="tcp" portid="8080"><state state="open"/><service name="http" product="nginx" version="1.24"/></port>
    </ports>
  </host>
  <finished elapsed="0.42"/>
</nmaprun>
XML
exit 0
"#
        }
        "sleep" => {
            r#"#!/bin/sh
sleep 30
exit 0
"#
        }
        "badxml" => {
            r#"#!/bin/sh
OUT=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "-oX" ]; then OUT="$arg"; fi
  prev="$arg"
done
echo '<html>not nmap</html>' > "$OUT"
exit 0
"#
        }
        "fail" => {
            r#"#!/bin/sh
echo 'fake nmap error' >&2
exit 2
"#
        }
        other => panic!("unknown fake nmap mode {other}"),
    };
    std::fs::write(&path, body).expect("write fake nmap script");
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms).unwrap();
    path
}

async fn wait_for_scan(app: &Router, token: &str, id: &str) -> Value {
    for _ in 0..100 {
        let (status, body) = call(
            app,
            Method::GET,
            &format!("/api/v1/scans/{id}"),
            Some(token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let scan_status = body["status"].as_str().unwrap_or("");
        if matches!(
            scan_status,
            "completed" | "failed" | "cancelled" | "timed_out"
        ) {
            return body;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("scan {id} did not finish in time");
}

async fn setup_approved_target(app: &Router) -> (String, String, String, String) {
    register!(app, "alice", "Lab");
    let alice = login_token!(app, "alice");
    provision!(app, &alice, "carol", "security_lead");
    provision!(app, &alice, "bob", "analyst");
    let carol = login_token!(app, "carol");
    let bob = login_token!(app, "bob");
    let (status, target) = call(
        app,
        Method::POST,
        "/api/v1/targets",
        Some(&bob),
        Some(json!({ "name": "Lab", "kind": "ip", "value": "127.0.0.1" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{target}");
    let target_id = target["id"].as_str().unwrap().to_string();
    let expires = (Utc::now() + Duration::days(30)).to_rfc3339();
    let (status, _) = call(
        app,
        Method::POST,
        &format!("/api/v1/targets/{target_id}/approve"),
        Some(&carol),
        Some(json!({ "expires_at": expires })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    (alice, bob, carol, target_id)
}

#[tokio::test]
async fn scan_requires_scope_and_parses_nmap_xml() {
    let mut config = Config::for_test_memory();
    config.nmap_path = fake_nmap("fast").to_string_lossy().to_string();
    let app = app_with(config);
    let alice = register!(&app, "alice", "Lab")["username"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(alice, "alice");
    let alice_tok = login_token!(&app, "alice");
    provision!(&app, &alice_tok, "carol", "security_lead");
    provision!(&app, &alice_tok, "bob", "analyst");
    provision!(&app, &alice_tok, "dave", "viewer");
    let carol = login_token!(&app, "carol");
    let bob = login_token!(&app, "bob");
    let dave = login_token!(&app, "dave");

    let (status, target) = call(
        &app,
        Method::POST,
        "/api/v1/targets",
        Some(&bob),
        Some(json!({ "name": "Loopback", "kind": "ip", "value": "127.0.0.1" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{target}");
    let target_id = target["id"].as_str().unwrap().to_string();

    // Pending target: scan creation must be refused before any process runs.
    let (status, body) = call(
        &app,
        Method::POST,
        "/api/v1/scans",
        Some(&bob),
        Some(json!({ "target_id": target_id, "ports": "80,443,8080" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("scope_not_approved"));

    // Viewer cannot start scans.
    let expires = (Utc::now() + Duration::days(30)).to_rfc3339();
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("/api/v1/targets/{target_id}/approve"),
        Some(&carol),
        Some(json!({ "expires_at": expires })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &app,
        Method::POST,
        "/api/v1/scans",
        Some(&dave),
        Some(json!({ "target_id": target_id })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Invalid ports are rejected before a job is created.
    let (status, _) = call(
        &app,
        Method::POST,
        "/api/v1/scans",
        Some(&bob),
        Some(json!({ "target_id": target_id, "ports": "80;id" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Approved target: queue a scan (fake Nmap writes fixture XML).
    let (status, job) = call(
        &app,
        Method::POST,
        "/api/v1/scans",
        Some(&bob),
        Some(json!({
            "target_id": target_id, "profile": "service",
            "ports": "443,80,8080", "rate_limit": 50, "timeout_secs": 30
        })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{job}");
    assert_eq!(job["ports"], "80,443,8080");
    assert_eq!(job["status"], "queued");
    let scan_id = job["id"].as_str().unwrap().to_string();

    let done = wait_for_scan(&app, &bob, &scan_id).await;
    assert_eq!(done["status"], "completed", "{done}");
    assert!(done["error"].is_null());
    assert_eq!(done["result"]["scanner"], "nmap");
    assert_eq!(
        done["result"]["hosts"][0]["addresses"][0]["addr"],
        "127.0.0.1"
    );
    assert_eq!(
        done["result"]["hosts"][0]["ports"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(done["result"]["hosts"][0]["ports"][0]["port"], 443);
    assert_eq!(done["result"]["hosts"][0]["ports"][0]["product"], "nginx");
    assert!(
        done.get("raw_evidence").is_none(),
        "raw XML stays out of scan DTOs"
    );

    // Evidence endpoint returns the original XML.
    let (status, evidence) = call(
        &app,
        Method::GET,
        &format!("/api/v1/scans/{scan_id}/evidence"),
        Some(&dave),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{evidence}");
    assert!(evidence["raw_xml"].as_str().unwrap().contains("<nmaprun"));
    assert!(evidence["bytes"].as_u64().unwrap() > 0);

    // List shows the job; viewer can read.
    let (status, list) = call(&app, Method::GET, "/api/v1/scans", Some(&dave), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["id"], scan_id);

    // Audit contains the scan lifecycle.
    let (_, audit_body) = call(
        &app,
        Method::GET,
        "/api/v1/audit?limit=100",
        Some(&alice_tok),
        None,
    )
    .await;
    let actions: Vec<&str> = audit_body
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["action"].as_str().unwrap())
        .collect();
    for expected in ["scan.queued", "scan.started", "scan.completed"] {
        assert!(
            actions.contains(&expected),
            "missing {expected}: {actions:?}"
        );
    }

    // Completed scans cannot be cancelled.
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("/api/v1/scans/{scan_id}/cancel"),
        Some(&bob),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Scope revocation after approval blocks future scan creation.
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("/api/v1/targets/{target_id}/reject"),
        Some(&carol),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &app,
        Method::POST,
        "/api/v1/scans",
        Some(&bob),
        Some(json!({ "target_id": target_id })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn running_scan_can_be_cancelled_quickly() {
    let mut config = Config::for_test_memory();
    config.nmap_path = fake_nmap("sleep").to_string_lossy().to_string();
    let app = app_with(config);
    let (_alice, bob, _carol, target_id) = setup_approved_target(&app).await;

    let (status, job) = call(
        &app,
        Method::POST,
        "/api/v1/scans",
        Some(&bob),
        Some(json!({ "target_id": target_id, "timeout_secs": 60 })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{job}");
    let scan_id = job["id"].as_str().unwrap().to_string();

    // Let the runner move the job to running (fake Nmap sleeps 30s).
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let (status, current) = call(
        &app,
        Method::GET,
        &format!("/api/v1/scans/{scan_id}"),
        Some(&bob),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(current["status"], "running", "{current}");

    let started = std::time::Instant::now();
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("/api/v1/scans/{scan_id}/cancel"),
        Some(&bob),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let done = wait_for_scan(&app, &bob, &scan_id).await;
    assert_eq!(done["status"], "cancelled", "{done}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "cancel must kill the sleeping child promptly, took {:?}",
        started.elapsed()
    );

    // A second cancel on a finished job conflicts.
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("/api/v1/scans/{scan_id}/cancel"),
        Some(&bob),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn scan_failures_are_recorded_without_fabricating_results() {
    let mut config = Config::for_test_memory();
    config.nmap_path = fake_nmap("fail").to_string_lossy().to_string();
    let app = app_with(config);
    let (_alice, bob, _carol, target_id) = setup_approved_target(&app).await;
    let (status, job) = call(
        &app,
        Method::POST,
        "/api/v1/scans",
        Some(&bob),
        Some(json!({ "target_id": target_id, "ports": "80" })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{job}");
    let scan_id = job["id"].as_str().unwrap().to_string();
    let done = wait_for_scan(&app, &bob, &scan_id).await;
    assert_eq!(done["status"], "failed", "{done}");
    assert!(done["result"].is_null());
    let error = done["error"].as_str().unwrap();
    assert!(error.contains("exited with status 2"), "{error}");
    assert!(
        !error.contains("fake nmap error"),
        "stderr detail must not leak to the public error"
    );

    // No evidence exists for a failed run.
    let (status, _) = call(
        &app,
        Method::GET,
        &format!("/api/v1/scans/{scan_id}/evidence"),
        Some(&bob),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn invalid_nmap_xml_fails_the_scan() {
    let mut config = Config::for_test_memory();
    config.nmap_path = fake_nmap("badxml").to_string_lossy().to_string();
    let app = app_with(config);
    let (_alice, bob, _carol, target_id) = setup_approved_target(&app).await;
    let (status, job) = call(
        &app,
        Method::POST,
        "/api/v1/scans",
        Some(&bob),
        Some(json!({ "target_id": target_id, "ports": "80" })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{job}");
    let scan_id = job["id"].as_str().unwrap().to_string();
    let done = wait_for_scan(&app, &bob, &scan_id).await;
    assert_eq!(done["status"], "failed", "{done}");
    assert_eq!(done["error"], "scanner output could not be parsed");
    assert!(done["result"].is_null());
}
