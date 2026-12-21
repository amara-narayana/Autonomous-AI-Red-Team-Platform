//! Persisted records and their wire representations.
//!
//! `password_hash` exists only on the store-internal `UserRecord` and is
//! never serialised: API responses use `UserResponse`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::scope::TargetKind;

// ---------------------------------------------------------------------------
// Roles
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Admin,
    SecurityLead,
    Analyst,
    Viewer,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::SecurityLead => "security_lead",
            Role::Analyst => "analyst",
            Role::Viewer => "viewer",
        }
    }

    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "admin" => Some(Role::Admin),
            "security_lead" => Some(Role::SecurityLead),
            "analyst" => Some(Role::Analyst),
            "viewer" => Some(Role::Viewer),
            _ => None,
        }
    }

    /// May create / edit targets (not approve scopes).
    pub fn can_manage_targets(&self) -> bool {
        matches!(self, Role::Admin | Role::SecurityLead | Role::Analyst)
    }

    /// May approve / reject scopes. Approving one's *own* target is refused
    /// separately in the handler (separation of duties).
    pub fn can_approve_scope(&self) -> bool {
        matches!(self, Role::Admin | Role::SecurityLead)
    }

    /// May provision users in their workspace.
    pub fn can_provision_users(&self) -> bool {
        matches!(self, Role::Admin)
    }

    /// May read the audit trail (contains actor metadata).
    pub fn can_view_audit(&self) -> bool {
        matches!(self, Role::Admin | Role::SecurityLead)
    }
}

// ---------------------------------------------------------------------------
// Store-internal records
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct WorkspaceRecord {
    pub id: Uuid,
    pub name: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct UserRecord {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub email: String,
    pub username: String,
    /// Argon2id PHC string. Never serialised to clients.
    pub password_hash: String,
    pub role: Role,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthzStatus {
    Pending,
    Approved,
    Rejected,
}

impl AuthzStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthzStatus::Pending => "pending",
            AuthzStatus::Approved => "approved",
            AuthzStatus::Rejected => "rejected",
        }
    }
    pub fn parse(s: &str) -> Option<AuthzStatus> {
        match s {
            "pending" => Some(AuthzStatus::Pending),
            "approved" => Some(AuthzStatus::Approved),
            "rejected" => Some(AuthzStatus::Rejected),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TargetRecord {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub owner_id: Uuid,
    pub name: String,
    pub kind: TargetKind,
    /// Canonical, validated value (see scope::normalize_target_value).
    pub value: String,
    pub description: Option<String>,
    pub authz_status: AuthzStatus,
    pub approved_by: Option<Uuid>,
    pub approved_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    /// Canonical exclusion strings (domain, IP, or CIDR).
    pub exclusions: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct AuditRecord {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub actor_id: Option<Uuid>,
    pub action: String,
    pub target_id: Option<Uuid>,
    /// Canonical JSON, redacted by construction (handlers never put secrets,
    /// passwords, tokens, or raw target values here).
    pub details: String,
    pub created_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// Scan jobs (Milestone 2: Nmap discovery adapter)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Queued,
    Running,
    Completed,
    Failed,
    Cancelled,
    TimedOut,
}

impl ScanStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            ScanStatus::Queued => "queued",
            ScanStatus::Running => "running",
            ScanStatus::Completed => "completed",
            ScanStatus::Failed => "failed",
            ScanStatus::Cancelled => "cancelled",
            ScanStatus::TimedOut => "timed_out",
        }
    }

    pub fn parse(s: &str) -> Option<ScanStatus> {
        match s {
            "queued" => Some(ScanStatus::Queued),
            "running" => Some(ScanStatus::Running),
            "completed" => Some(ScanStatus::Completed),
            "failed" => Some(ScanStatus::Failed),
            "cancelled" => Some(ScanStatus::Cancelled),
            "timed_out" => Some(ScanStatus::TimedOut),
            _ => None,
        }
    }

    pub fn is_active(&self) -> bool {
        matches!(self, ScanStatus::Queued | ScanStatus::Running)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanProfile {
    /// TCP connect scan of explicit ports. No NSE scripts, no version probes.
    Discovery,
    /// Same as discovery plus light service version detection.
    Service,
}

impl ScanProfile {
    pub fn as_str(&self) -> &'static str {
        match self {
            ScanProfile::Discovery => "discovery",
            ScanProfile::Service => "service",
        }
    }

    pub fn parse(s: &str) -> Option<ScanProfile> {
        match s {
            "discovery" => Some(ScanProfile::Discovery),
            "service" => Some(ScanProfile::Service),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanJobRecord {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub target_id: Uuid,
    pub owner_id: Uuid,
    pub profile: ScanProfile,
    pub ports: String,
    pub rate_limit: i64,
    pub timeout_secs: i64,
    pub status: ScanStatus,
    pub error: Option<String>,
    /// Parsed Nmap result as canonical JSON (never fabricated).
    pub result_json: Option<String>,
    /// Bounded raw XML evidence, kept out of list/detail responses.
    pub raw_evidence: Option<String>,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
}

// ---------------------------------------------------------------------------
// API response DTOs (no password_hash, ever)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct UserResponse {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub email: String,
    pub username: String,
    pub role: Role,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
}

impl From<&UserRecord> for UserResponse {
    fn from(u: &UserRecord) -> Self {
        UserResponse {
            id: u.id,
            workspace_id: u.workspace_id,
            email: u.email.clone(),
            username: u.username.clone(),
            role: u.role,
            is_active: u.is_active,
            created_at: u.created_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct TargetResponse {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub owner_id: Uuid,
    pub name: String,
    pub kind: TargetKind,
    pub value: String,
    pub description: Option<String>,
    pub authz_status: AuthzStatus,
    pub approved_by: Option<Uuid>,
    pub approved_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub exclusions: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<&TargetRecord> for TargetResponse {
    fn from(t: &TargetRecord) -> Self {
        TargetResponse {
            id: t.id,
            workspace_id: t.workspace_id,
            owner_id: t.owner_id,
            name: t.name.clone(),
            kind: t.kind,
            value: t.value.clone(),
            description: t.description.clone(),
            authz_status: t.authz_status,
            approved_by: t.approved_by,
            approved_at: t.approved_at,
            expires_at: t.expires_at,
            exclusions: t.exclusions.clone(),
            created_at: t.created_at,
            updated_at: t.updated_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct AuditResponse {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub actor_id: Option<Uuid>,
    pub action: String,
    pub target_id: Option<Uuid>,
    pub details: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

impl From<&AuditRecord> for AuditResponse {
    fn from(a: &AuditRecord) -> Self {
        AuditResponse {
            id: a.id,
            workspace_id: a.workspace_id,
            actor_id: a.actor_id,
            action: a.action.clone(),
            target_id: a.target_id,
            details: serde_json::from_str(&a.details)
                .unwrap_or(serde_json::Value::Object(Default::default())),
            created_at: a.created_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ScanJobResponse {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub target_id: Uuid,
    pub owner_id: Uuid,
    pub profile: ScanProfile,
    pub ports: String,
    pub rate_limit: i64,
    pub timeout_secs: i64,
    pub status: ScanStatus,
    pub error: Option<String>,
    pub result: Option<serde_json::Value>,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
}

impl From<&ScanJobRecord> for ScanJobResponse {
    fn from(j: &ScanJobRecord) -> Self {
        ScanJobResponse {
            id: j.id,
            workspace_id: j.workspace_id,
            target_id: j.target_id,
            owner_id: j.owner_id,
            profile: j.profile,
            ports: j.ports.clone(),
            rate_limit: j.rate_limit,
            timeout_secs: j.timeout_secs,
            status: j.status,
            error: j.error.clone(),
            result: j
                .result_json
                .as_ref()
                .and_then(|s| serde_json::from_str(s).ok()),
            created_at: j.created_at,
            started_at: j.started_at,
            finished_at: j.finished_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ScanEvidenceResponse {
    pub scan_id: Uuid,
    pub target_id: Uuid,
    pub status: ScanStatus,
    pub raw_xml: String,
    pub bytes: usize,
}
