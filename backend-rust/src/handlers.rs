//! HTTP handlers for Milestone 1: health, authentication, admin user
//! provisioning, target registration with scope approval, scope preview,
//! and audit listing. There are deliberately **no scan endpoints** in this
//! milestone: scanner execution is gated on the scope machinery proven here.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;

use crate::audit;
use crate::auth::{
    dummy_password_hash, hash_password, validate_email, validate_password, validate_username,
    AuthUser,
};
use crate::error::AppError;
use crate::models::{
    AuditResponse, AuthzStatus, Role, ScanEvidenceResponse, ScanJobRecord, ScanJobResponse,
    ScanProfile, ScanStatus, TargetRecord, TargetResponse, UserRecord, UserResponse,
    WorkspaceRecord,
};
use crate::nmap;
use crate::scan_runner::spawn_scan;
use crate::scope::{
    evaluate_scannability, normalize_exclusions, normalize_target_value, ScopeEvaluation,
    TargetKind,
};
use crate::store::now;
use crate::AppState;
use tokio::sync::watch;

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterRequest {
    pub email: String,
    pub username: String,
    pub password: String,
    pub workspace_name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    pub identifier: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct LoginResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct MeResponse {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub email: String,
    pub username: String,
    pub role: Role,
    pub is_active: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisionUserRequest {
    pub email: String,
    pub username: String,
    pub password: String,
    pub role: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTargetRequest {
    pub name: String,
    pub kind: String,
    pub value: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub exclusions: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateTargetRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub exclusions: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveScopeRequest {
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateScanRequest {
    pub target_id: Uuid,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub ports: Option<String>,
    #[serde(default)]
    pub rate_limit: Option<i64>,
    #[serde(default)]
    pub timeout_secs: Option<i64>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RejectScopeRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PaginationQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

impl PaginationQuery {
    fn validated(&self) -> Result<(i64, i64), AppError> {
        let limit = self.limit.unwrap_or(50);
        let offset = self.offset.unwrap_or(0);
        if !(1..=200).contains(&limit) {
            return Err(AppError::Validation(
                "limit must be between 1 and 200".to_string(),
            ));
        }
        if offset < 0 {
            return Err(AppError::Validation("offset must be >= 0".to_string()));
        }
        Ok((limit, offset))
    }
}

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: String,
    pub store: String,
    pub database: String,
    pub version: String,
}

#[derive(Debug, Serialize)]
pub struct ScopePreviewResponse {
    pub target: TargetResponse,
    pub evaluation: ScopeEvaluation,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn validation(msg: impl Into<String>) -> AppError {
    AppError::Validation(msg.into())
}

async fn get_target_or_404(
    state: &AppState,
    workspace_id: Uuid,
    id: Uuid,
) -> Result<TargetRecord, AppError> {
    state
        .store
        .target_by_id(workspace_id, id)
        .await?
        .ok_or_else(|| AppError::NotFound("target not found".to_string()))
}

fn validate_target_name(name: &str) -> Result<String, AppError> {
    let n = name.trim();
    if n.is_empty() || n.len() > 200 {
        return Err(validation("target name must be 1-200 characters"));
    }
    Ok(n.to_string())
}

// ---------------------------------------------------------------------------
// Health (unauthenticated, no internal detail beyond store liveness)
// ---------------------------------------------------------------------------

pub async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    let up = state.store.ping().await;
    Json(HealthResponse {
        status: if up {
            "ok".to_string()
        } else {
            "degraded".to_string()
        },
        store: state.config.store_kind.as_str().to_string(),
        database: if up {
            "up".to_string()
        } else {
            "down".to_string()
        },
        version: env!("CARGO_PKG_VERSION").to_string(),
    })
}

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

pub async fn register(
    State(state): State<AppState>,
    Json(req): Json<RegisterRequest>,
) -> Result<impl IntoResponse, AppError> {
    if !state.config.allow_open_registration && state.store.count_users().await? > 0 {
        return Err(AppError::Forbidden(
            "registration is closed; an administrator must provision users".to_string(),
        ));
    }
    let email = validate_email(&req.email)?;
    let username = validate_username(&req.username)?;
    validate_password(&req.password, &username, &email)?;
    let workspace_name = req.workspace_name.trim();
    if workspace_name.is_empty() || workspace_name.len() > 100 {
        return Err(validation("workspace_name must be 1-100 characters"));
    }
    if state.store.user_by_login_id(&email).await?.is_some()
        || state.store.user_by_login_id(&username).await?.is_some()
    {
        return Err(AppError::Conflict(
            "email or username already registered".to_string(),
        ));
    }
    let password_hash = hash_password(&req.password)?;
    let ts = now();
    let workspace = WorkspaceRecord {
        id: Uuid::new_v4(),
        name: workspace_name.to_string(),
        created_at: ts,
    };
    let user = UserRecord {
        id: Uuid::new_v4(),
        workspace_id: workspace.id,
        email,
        username,
        password_hash,
        role: Role::Admin, // bootstrap creator administers their new workspace
        is_active: true,
        created_at: ts,
    };
    state.store.create_workspace(workspace).await?;
    let created = state.store.create_user(user).await?;
    audit::record(
        &state,
        created.workspace_id,
        Some(created.id),
        audit::ACTION_REGISTER,
        None,
        serde_json::json!({ "role": created.role.as_str() }),
    )
    .await;
    Ok((StatusCode::CREATED, Json(UserResponse::from(&created))))
}

pub async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, AppError> {
    let identifier = req.identifier.trim();
    if identifier.is_empty() || req.password.is_empty() {
        return Err(AppError::Unauthorized("invalid credentials".to_string()));
    }
    let ts = now();
    if let Err(retry) = state.login_guard.check(identifier, ts) {
        return Err(AppError::TooManyRequests(format!(
            "too many failed login attempts; retry after {} seconds",
            retry.num_seconds().max(1)
        )));
    }
    let user = state.store.user_by_login_id(identifier).await?;
    // Verify against a dummy hash for unknown accounts to spend comparable
    // time (see auth::dummy_password_hash).
    let password_ok = match &user {
        Some(u) => crate::auth::verify_password(&req.password, &u.password_hash),
        None => crate::auth::verify_password(&req.password, dummy_password_hash()),
    };
    let authenticated = password_ok && user.as_ref().is_some_and(|u| u.is_active);
    if !authenticated {
        state.login_guard.record_failure(identifier, ts);
        if let Some(u) = &user {
            audit::record(
                &state,
                u.workspace_id,
                Some(u.id),
                audit::ACTION_LOGIN_FAILURE,
                None,
                serde_json::json!({}),
            )
            .await;
        }
        return Err(AppError::Unauthorized("invalid credentials".to_string()));
    }
    let user = user.expect("authenticated implies user present");
    state.login_guard.record_success(identifier);
    let (token, expires_at) = state.token_service.issue(&user, ts);
    audit::record(
        &state,
        user.workspace_id,
        Some(user.id),
        audit::ACTION_LOGIN_SUCCESS,
        None,
        serde_json::json!({}),
    )
    .await;
    Ok(Json(LoginResponse {
        access_token: token,
        token_type: "Bearer".to_string(),
        expires_at,
    }))
}

pub async fn me(user: AuthUser) -> Json<MeResponse> {
    Json(MeResponse {
        id: user.id,
        workspace_id: user.workspace_id,
        email: user.email,
        username: user.username,
        role: user.role,
        is_active: true, // extractor rejects inactive accounts
    })
}

pub async fn provision_user(
    State(state): State<AppState>,
    user: AuthUser,
    Json(req): Json<ProvisionUserRequest>,
) -> Result<impl IntoResponse, AppError> {
    if !user.role.can_provision_users() {
        return Err(AppError::Forbidden(
            "only workspace administrators may provision users".to_string(),
        ));
    }
    let role = Role::parse(&req.role)
        .ok_or_else(|| validation("role must be one of admin, security_lead, analyst, viewer"))?;
    let email = validate_email(&req.email)?;
    let username = validate_username(&req.username)?;
    validate_password(&req.password, &username, &email)?;
    if state.store.user_by_login_id(&email).await?.is_some()
        || state.store.user_by_login_id(&username).await?.is_some()
    {
        return Err(AppError::Conflict(
            "email or username already registered".to_string(),
        ));
    }
    let created = state
        .store
        .create_user(UserRecord {
            id: Uuid::new_v4(),
            workspace_id: user.workspace_id,
            email,
            username,
            password_hash: hash_password(&req.password)?,
            role,
            is_active: true,
            created_at: now(),
        })
        .await?;
    audit::record(
        &state,
        user.workspace_id,
        Some(user.id),
        audit::ACTION_USER_PROVISIONED,
        None,
        serde_json::json!({ "role": role.as_str(), "provisioned_user_id": created.id }),
    )
    .await;
    Ok((StatusCode::CREATED, Json(UserResponse::from(&created))))
}

// ---------------------------------------------------------------------------
// Targets & scope
// ---------------------------------------------------------------------------

pub async fn create_target(
    State(state): State<AppState>,
    user: AuthUser,
    Json(req): Json<CreateTargetRequest>,
) -> Result<impl IntoResponse, AppError> {
    if !user.role.can_manage_targets() {
        return Err(AppError::Forbidden(
            "viewers may not create targets".to_string(),
        ));
    }
    let name = validate_target_name(&req.name)?;
    let kind = TargetKind::parse(&req.kind)
        .ok_or_else(|| validation("kind must be one of domain, ip, cidr, url"))?;
    let value = normalize_target_value(kind, &req.value).map_err(validation)?;
    if req.exclusions.len() > 50 {
        return Err(validation("at most 50 exclusions may be set"));
    }
    let exclusions = normalize_exclusions(&req.exclusions).map_err(validation)?;
    if let Some(desc) = &req.description {
        if desc.len() > 5000 {
            return Err(validation("description must be at most 5000 characters"));
        }
    }
    let ts = now();
    let target = TargetRecord {
        id: Uuid::new_v4(),
        workspace_id: user.workspace_id,
        owner_id: user.id,
        name,
        kind,
        value,
        description: req.description,
        authz_status: AuthzStatus::Pending, // never scannable until approved
        approved_by: None,
        approved_at: None,
        expires_at: None,
        exclusions,
        created_at: ts,
        updated_at: ts,
    };
    let created = state.store.create_target(target).await?;
    audit::record(
        &state,
        user.workspace_id,
        Some(user.id),
        audit::ACTION_TARGET_CREATED,
        Some(created.id),
        serde_json::json!({ "kind": created.kind.as_str() }),
    )
    .await;
    Ok((StatusCode::CREATED, Json(TargetResponse::from(&created))))
}

pub async fn list_targets(
    State(state): State<AppState>,
    user: AuthUser,
    Query(pagination): Query<PaginationQuery>,
) -> Result<Json<Vec<TargetResponse>>, AppError> {
    let (limit, offset) = pagination.validated()?;
    let targets = state
        .store
        .list_targets(user.workspace_id, limit, offset)
        .await?;
    Ok(Json(targets.iter().map(TargetResponse::from).collect()))
}

pub async fn get_target(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<TargetResponse>, AppError> {
    let target = get_target_or_404(&state, user.workspace_id, id).await?;
    Ok(Json(TargetResponse::from(&target)))
}

pub async fn scope_preview(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<ScopePreviewResponse>, AppError> {
    let target = get_target_or_404(&state, user.workspace_id, id).await?;
    Ok(Json(ScopePreviewResponse {
        evaluation: evaluate_scannability(&target, now()),
        target: TargetResponse::from(&target),
    }))
}

pub async fn update_target(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateTargetRequest>,
) -> Result<Json<TargetResponse>, AppError> {
    if !user.role.can_manage_targets() {
        return Err(AppError::Forbidden(
            "viewers may not modify targets".to_string(),
        ));
    }
    let mut target = get_target_or_404(&state, user.workspace_id, id).await?;
    if user.id != target.owner_id && !user.role.can_approve_scope() {
        return Err(AppError::Forbidden(
            "only the target owner, an administrator, or a security lead may modify a target"
                .to_string(),
        ));
    }

    if let Some(name) = &req.name {
        target.name = validate_target_name(name)?;
    }
    if let Some(desc) = &req.description {
        if desc.len() > 5000 {
            return Err(validation("description must be at most 5000 characters"));
        }
        target.description = Some(desc.clone());
    }

    let mut scope_changed = false;
    if req.kind.is_some() || req.value.is_some() {
        let new_kind = match &req.kind {
            Some(k) => TargetKind::parse(k)
                .ok_or_else(|| validation("kind must be one of domain, ip, cidr, url"))?,
            None => target.kind,
        };
        let raw_value = req.value.as_deref().unwrap_or(&target.value);
        let new_value = normalize_target_value(new_kind, raw_value).map_err(validation)?;
        if new_kind != target.kind || new_value != target.value {
            scope_changed = true;
        }
        target.kind = new_kind;
        target.value = new_value;
    }
    if let Some(exclusions) = &req.exclusions {
        if exclusions.len() > 50 {
            return Err(validation("at most 50 exclusions may be set"));
        }
        let normalized = normalize_exclusions(exclusions).map_err(validation)?;
        if normalized != target.exclusions {
            scope_changed = true;
        }
        target.exclusions = normalized;
    }

    if scope_changed {
        // Any change to what would be scanned invalidates prior approval.
        target.authz_status = AuthzStatus::Pending;
        target.approved_by = None;
        target.approved_at = None;
        target.expires_at = None;
    }
    target.updated_at = now();
    let updated = state.store.update_target(&target).await?;
    let (action, details) = if scope_changed {
        (
            audit::ACTION_TARGET_SCOPE_CHANGED,
            serde_json::json!({ "kind": updated.kind.as_str(), "reset_to_pending": true }),
        )
    } else {
        (audit::ACTION_TARGET_UPDATED, serde_json::json!({}))
    };
    audit::record(
        &state,
        user.workspace_id,
        Some(user.id),
        action,
        Some(updated.id),
        details,
    )
    .await;
    Ok(Json(TargetResponse::from(&updated)))
}

pub async fn approve_scope(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(req): Json<ApproveScopeRequest>,
) -> Result<Json<TargetResponse>, AppError> {
    if !user.role.can_approve_scope() {
        return Err(AppError::Forbidden(
            "only administrators and security leads may approve scan scope".to_string(),
        ));
    }
    let mut target = get_target_or_404(&state, user.workspace_id, id).await?;
    if user.id == target.owner_id {
        return Err(AppError::Forbidden(
            "approvers cannot approve their own targets (separation of duties); ask another administrator or security lead".to_string(),
        ));
    }
    let ts = now();
    if req.expires_at <= ts {
        return Err(validation("expires_at must be in the future"));
    }
    if req.expires_at > ts + Duration::days(366) {
        return Err(validation("expires_at must be within 366 days of approval"));
    }
    target.authz_status = AuthzStatus::Approved;
    target.approved_by = Some(user.id);
    target.approved_at = Some(ts);
    target.expires_at = Some(req.expires_at);
    target.updated_at = ts;
    let updated = state.store.update_target(&target).await?;
    audit::record(
        &state,
        user.workspace_id,
        Some(user.id),
        audit::ACTION_TARGET_APPROVED,
        Some(updated.id),
        serde_json::json!({ "expires_at": req.expires_at.to_rfc3339() }),
    )
    .await;
    Ok(Json(TargetResponse::from(&updated)))
}

pub async fn reject_scope(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(req): Json<RejectScopeRequest>,
) -> Result<Json<TargetResponse>, AppError> {
    if !user.role.can_approve_scope() {
        return Err(AppError::Forbidden(
            "only administrators and security leads may reject scan scope".to_string(),
        ));
    }
    if let Some(reason) = &req.reason {
        if reason.len() > 500 {
            return Err(validation("reason must be at most 500 characters"));
        }
    }
    let mut target = get_target_or_404(&state, user.workspace_id, id).await?;
    let ts = now();
    target.authz_status = AuthzStatus::Rejected;
    target.approved_by = Some(user.id);
    target.approved_at = Some(ts);
    target.expires_at = None;
    target.updated_at = ts;
    let updated = state.store.update_target(&target).await?;
    audit::record(
        &state,
        user.workspace_id,
        Some(user.id),
        audit::ACTION_TARGET_REJECTED,
        Some(updated.id),
        serde_json::json!({ "reason_present": req.reason.is_some() }),
    )
    .await;
    Ok(Json(TargetResponse::from(&updated)))
}

pub async fn delete_target(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let target = get_target_or_404(&state, user.workspace_id, id).await?;
    if user.id != target.owner_id && user.role != Role::Admin {
        return Err(AppError::Forbidden(
            "only the target owner or a workspace administrator may delete a target".to_string(),
        ));
    }
    if !state.store.delete_target(user.workspace_id, id).await? {
        return Err(AppError::NotFound("target not found".to_string()));
    }
    audit::record(
        &state,
        user.workspace_id,
        Some(user.id),
        audit::ACTION_TARGET_DELETED,
        Some(target.id),
        serde_json::json!({ "kind": target.kind.as_str() }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Scans (Milestone 2: scope-gated Nmap discovery)
// ---------------------------------------------------------------------------

async fn get_scan_or_404(
    state: &AppState,
    workspace_id: Uuid,
    id: Uuid,
) -> Result<ScanJobRecord, AppError> {
    state
        .store
        .scan_by_id(workspace_id, id)
        .await?
        .ok_or_else(|| AppError::NotFound("scan job not found".to_string()))
}

pub async fn create_scan(
    State(state): State<AppState>,
    user: AuthUser,
    Json(req): Json<CreateScanRequest>,
) -> Result<impl IntoResponse, AppError> {
    if !user.role.can_manage_targets() {
        return Err(AppError::Forbidden(
            "viewers may not start scans".to_string(),
        ));
    }
    let target = get_target_or_404(&state, user.workspace_id, req.target_id).await?;
    let evaluation = evaluate_scannability(&target, now());
    if !evaluation.scannable {
        return Err(AppError::Conflict(format!(
            "target is not scannable: {}",
            evaluation.reasons.join(", ")
        )));
    }
    let profile = match req.profile.as_deref() {
        None => ScanProfile::Discovery,
        Some(raw) => ScanProfile::parse(raw)
            .ok_or_else(|| validation("profile must be discovery or service"))?,
    };
    let ports = nmap::parse_ports(req.ports.as_deref().unwrap_or(nmap::DEFAULT_PORTS))
        .map_err(validation)?;
    let rate_limit = req.rate_limit.unwrap_or(100);
    if !(1..=nmap::MAX_RATE_LIMIT).contains(&rate_limit) {
        return Err(validation(format!(
            "rate_limit must be between 1 and {}",
            nmap::MAX_RATE_LIMIT
        )));
    }
    let timeout_secs = req.timeout_secs.unwrap_or(120);
    if !(nmap::MIN_TIMEOUT_SECS..=nmap::MAX_TIMEOUT_SECS).contains(&timeout_secs) {
        return Err(validation(format!(
            "timeout_secs must be between {} and {}",
            nmap::MIN_TIMEOUT_SECS,
            nmap::MAX_TIMEOUT_SECS
        )));
    }
    let job = ScanJobRecord {
        id: Uuid::new_v4(),
        workspace_id: user.workspace_id,
        target_id: target.id,
        owner_id: user.id,
        profile,
        ports: ports.clone(),
        rate_limit,
        timeout_secs,
        status: ScanStatus::Queued,
        error: None,
        result_json: None,
        raw_evidence: None,
        created_at: now(),
        started_at: None,
        finished_at: None,
    };
    let created = state.store.create_scan(job).await?;
    audit::record(
        &state,
        user.workspace_id,
        Some(user.id),
        audit::ACTION_SCAN_QUEUED,
        Some(target.id),
        serde_json::json!({
            "scan_id": created.id,
            "profile": created.profile.as_str(),
            "rate_limit": created.rate_limit,
            "timeout_secs": created.timeout_secs,
        }),
    )
    .await;

    let (tx, rx) = watch::channel(false);
    {
        let mut map = state
            .scan_cancels
            .lock()
            .expect("scan cancel map mutex poisoned");
        map.insert(created.id, tx);
    }
    spawn_scan(state.clone(), user.workspace_id, created.id, rx);
    Ok((StatusCode::ACCEPTED, Json(ScanJobResponse::from(&created))))
}

pub async fn list_scans(
    State(state): State<AppState>,
    user: AuthUser,
    Query(pagination): Query<PaginationQuery>,
) -> Result<Json<Vec<ScanJobResponse>>, AppError> {
    let (limit, offset) = pagination.validated()?;
    let jobs = state
        .store
        .list_scans(user.workspace_id, limit, offset)
        .await?;
    Ok(Json(jobs.iter().map(ScanJobResponse::from).collect()))
}

pub async fn get_scan(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<ScanJobResponse>, AppError> {
    let job = get_scan_or_404(&state, user.workspace_id, id).await?;
    Ok(Json(ScanJobResponse::from(&job)))
}

pub async fn cancel_scan(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<ScanJobResponse>, AppError> {
    let mut job = get_scan_or_404(&state, user.workspace_id, id).await?;
    if user.id != job.owner_id && !user.role.can_approve_scope() {
        return Err(AppError::Forbidden(
            "only the scan owner, an administrator, or a security lead may cancel a scan"
                .to_string(),
        ));
    }
    let previous = job.status;
    match previous {
        ScanStatus::Queued => {
            job.status = ScanStatus::Cancelled;
            job.finished_at = Some(now());
            // Only cancel if the job is still queued. If the runner moved it
            // to running first, fall through to the running path below.
            if state
                .store
                .update_scan_if_status(&job, ScanStatus::Queued)
                .await?
            {
                if let Ok(map) = state.scan_cancels.lock() {
                    if let Some(tx) = map.get(&id) {
                        let _ = tx.send(true);
                    }
                }
                audit::record(
                    &state,
                    user.workspace_id,
                    Some(user.id),
                    audit::ACTION_SCAN_CANCELLED,
                    Some(job.target_id),
                    serde_json::json!({ "scan_id": id, "status_before": previous.as_str() }),
                )
                .await;
                return Ok(Json(ScanJobResponse::from(&job)));
            }
            let current = get_scan_or_404(&state, user.workspace_id, id).await?;
            if current.status != ScanStatus::Running {
                return Err(AppError::Conflict(
                    "scan is not active and cannot be cancelled".to_string(),
                ));
            }
            job = current;
        }
        ScanStatus::Running => {}
        _ => {
            return Err(AppError::Conflict(
                "scan is not active and cannot be cancelled".to_string(),
            ));
        }
    }

    // Running job: signal the runner to kill the child process. The runner
    // records the final cancelled status.
    if let Ok(map) = state.scan_cancels.lock() {
        if let Some(tx) = map.get(&id) {
            let _ = tx.send(true);
        }
    }
    audit::record(
        &state,
        user.workspace_id,
        Some(user.id),
        audit::ACTION_SCAN_CANCELLED,
        Some(job.target_id),
        serde_json::json!({ "scan_id": id, "status_before": previous.as_str() }),
    )
    .await;
    // Return the current record and let the client poll for the final status.
    Ok(Json(ScanJobResponse::from(&job)))
}

pub async fn scan_evidence(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<ScanEvidenceResponse>, AppError> {
    let job = get_scan_or_404(&state, user.workspace_id, id).await?;
    let raw_xml = job
        .raw_evidence
        .ok_or_else(|| AppError::NotFound("no evidence recorded for this scan".to_string()))?;
    Ok(Json(ScanEvidenceResponse {
        scan_id: job.id,
        target_id: job.target_id,
        status: job.status,
        bytes: raw_xml.len(),
        raw_xml,
    }))
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

pub async fn list_audit(
    State(state): State<AppState>,
    user: AuthUser,
    Query(pagination): Query<PaginationQuery>,
) -> Result<Json<Vec<AuditResponse>>, AppError> {
    if !user.role.can_view_audit() {
        return Err(AppError::Forbidden(
            "only administrators and security leads may view audit logs".to_string(),
        ));
    }
    let (limit, offset) = pagination.validated()?;
    let records = state
        .store
        .list_audit(user.workspace_id, limit, offset)
        .await?;
    Ok(Json(records.iter().map(AuditResponse::from).collect()))
}
