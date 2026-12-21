//! Autonomous AI Red Team Platform - Rust backend library.
//!
//! Milestone 1 scope: authenticated API, workspace-scoped users/roles,
//! target registration, and enforced scope approval. Scanner adapters,
//! findings, graph, AI, and reporting are future phases (see
//! docs/ASSESSMENT.md roadmap) and are intentionally absent here rather
//! than stubbed.

pub mod audit;
pub mod auth;
pub mod config;
pub mod error;
pub mod handlers;
pub mod models;
pub mod nmap;
pub mod scan_runner;
pub mod scope;
pub mod store;
pub mod store_pg;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::routing::{get, post};
use axum::{Json, Router};
use tokio::sync::{watch, Semaphore};
use tower_http::cors::CorsLayer;
use uuid::Uuid;

use crate::auth::{LoginGuard, TokenService};
use crate::config::Config;
use crate::store::Store;

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<dyn Store>,
    pub config: Arc<Config>,
    pub token_service: Arc<TokenService>,
    pub login_guard: Arc<LoginGuard>,
    /// Bounds concurrent Nmap processes (default 1 for the small VM).
    pub scan_semaphore: Arc<Semaphore>,
    /// Cancellation senders for active scans, keyed by job id.
    pub scan_cancels: Arc<Mutex<HashMap<Uuid, watch::Sender<bool>>>>,
}

impl AppState {
    pub fn new(store: Arc<dyn Store>, config: Config) -> Self {
        let token_service = Arc::new(TokenService::new(
            config.jwt_secret.expose(),
            config.token_ttl_minutes,
        ));
        let max_concurrent = config.max_concurrent_scans.max(1);
        AppState {
            store,
            config: Arc::new(config),
            token_service,
            login_guard: Arc::new(LoginGuard::new()),
            scan_semaphore: Arc::new(Semaphore::new(max_concurrent)),
            scan_cancels: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

/// Build the HTTP router. Shared by the binary and integration tests so the
/// tests exercise exactly the routes that run in production.
pub fn build_router(state: AppState) -> Router {
    let mut router = Router::new()
        .route("/health", get(handlers::health))
        .route("/api/v1/auth/register", post(handlers::register))
        .route("/api/v1/auth/login", post(handlers::login))
        .route("/api/v1/auth/me", get(handlers::me))
        .route("/api/v1/users", post(handlers::provision_user))
        .route(
            "/api/v1/targets",
            get(handlers::list_targets).post(handlers::create_target),
        )
        .route(
            "/api/v1/targets/{id}",
            get(handlers::get_target)
                .put(handlers::update_target)
                .delete(handlers::delete_target),
        )
        .route(
            "/api/v1/targets/{id}/scope-preview",
            get(handlers::scope_preview),
        )
        .route(
            "/api/v1/targets/{id}/approve",
            post(handlers::approve_scope),
        )
        .route("/api/v1/targets/{id}/reject", post(handlers::reject_scope))
        .route(
            "/api/v1/scans",
            get(handlers::list_scans).post(handlers::create_scan),
        )
        .route("/api/v1/scans/{id}", get(handlers::get_scan))
        .route("/api/v1/scans/{id}/cancel", post(handlers::cancel_scan))
        .route("/api/v1/scans/{id}/evidence", get(handlers::scan_evidence))
        .route("/api/v1/audit", get(handlers::list_audit));

    if !state.config.cors_origins.is_empty() {
        let origins: Vec<_> = state
            .config
            .cors_origins
            .iter()
            .filter_map(|o| o.parse().ok())
            .collect();
        let cors = CorsLayer::new()
            .allow_origin(origins)
            .allow_methods([
                axum::http::Method::GET,
                axum::http::Method::POST,
                axum::http::Method::PUT,
                axum::http::Method::DELETE,
            ])
            .allow_headers([
                axum::http::header::AUTHORIZATION,
                axum::http::header::CONTENT_TYPE,
            ])
            .allow_credentials(false)
            .max_age(std::time::Duration::from_secs(600));
        router = router.layer(cors);
    }
    router
        .fallback(get(not_found_json))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        .layer(axum::middleware::from_fn(log_requests))
        .with_state(state)
}

async fn log_requests(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let started = std::time::Instant::now();
    let response = next.run(req).await;
    tracing::info!(
        method = %method,
        path = %path,
        status = response.status().as_u16(),
        elapsed_ms = started.elapsed().as_millis() as u64,
        "request"
    );
    response
}

/// JSON 404 fallthrough so unknown paths also return the structured error shape.
pub async fn not_found_json() -> (axum::http::StatusCode, Json<serde_json::Value>) {
    (
        axum::http::StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "error": { "code": "not_found", "message": "route not found" }
        })),
    )
}
