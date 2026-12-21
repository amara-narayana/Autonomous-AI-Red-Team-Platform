//! Audit-record construction. Details are built from an explicit allow-list
//! of fields by callers; passwords, tokens, and raw target values must never
//! be passed in. A failure to write an audit record is logged but does not
//! fail the primary operation in Milestone 1 (documented limitation: a
//! future phase should make security-critical transitions audit-transactional).

use chrono::Utc;
use uuid::Uuid;

use crate::models::AuditRecord;
use crate::AppState;

pub const ACTION_REGISTER: &str = "auth.register";
pub const ACTION_LOGIN_SUCCESS: &str = "auth.login_success";
pub const ACTION_LOGIN_FAILURE: &str = "auth.login_failure";
pub const ACTION_USER_PROVISIONED: &str = "user.provisioned";
pub const ACTION_TARGET_CREATED: &str = "target.created";
pub const ACTION_TARGET_UPDATED: &str = "target.updated";
pub const ACTION_TARGET_SCOPE_CHANGED: &str = "target.scope_changed_reset_pending";
pub const ACTION_TARGET_APPROVED: &str = "target.scope_approved";
pub const ACTION_TARGET_REJECTED: &str = "target.scope_rejected";
pub const ACTION_TARGET_DELETED: &str = "target.deleted";
pub const ACTION_SCAN_QUEUED: &str = "scan.queued";
pub const ACTION_SCAN_STARTED: &str = "scan.started";
pub const ACTION_SCAN_COMPLETED: &str = "scan.completed";
pub const ACTION_SCAN_FAILED: &str = "scan.failed";
pub const ACTION_SCAN_CANCELLED: &str = "scan.cancelled";

pub async fn record(
    state: &AppState,
    workspace_id: Uuid,
    actor_id: Option<Uuid>,
    action: &str,
    target_id: Option<Uuid>,
    details: serde_json::Value,
) {
    let record = AuditRecord {
        id: Uuid::new_v4(),
        workspace_id,
        actor_id,
        action: action.to_string(),
        target_id,
        details: details.to_string(),
        created_at: Utc::now(),
    };
    if let Err(e) = state.store.create_audit(record).await {
        tracing::error!(error = %e, action = action, "failed to write audit record");
    }
}
