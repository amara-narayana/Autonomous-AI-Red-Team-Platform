//! Storage boundary.
//!
//! Two implementations of [`Store`]:
//! - `PgStore` (src/store_pg.rs): PostgreSQL via SQLx runtime queries.
//! - `MemoryStore` (this file): in-process maps for automated tests and
//!   explicit local development only (`STORE=memory`, never in prod).
//!
//! Every target read/write is workspace-scoped at this layer: handlers pass
//! the caller's workspace id and there is deliberately no unscoped
//! "get target by id" method to accidentally call.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::error::StoreError;
use crate::models::{
    AuditRecord, ScanJobRecord, ScanStatus, TargetRecord, UserRecord, WorkspaceRecord,
};

#[async_trait]
pub trait Store: Send + Sync {
    async fn ping(&self) -> bool;
    async fn count_users(&self) -> Result<i64, StoreError>;

    async fn create_workspace(
        &self,
        workspace: WorkspaceRecord,
    ) -> Result<WorkspaceRecord, StoreError>;
    async fn create_user(&self, user: UserRecord) -> Result<UserRecord, StoreError>;
    async fn user_by_id(&self, id: Uuid) -> Result<Option<UserRecord>, StoreError>;
    /// Lookup by email OR username (login identifier). Case handling: emails
    /// are stored lowercased; usernames are case-insensitive identifiers here,
    /// so callers pass the already-normalised identifier.
    async fn user_by_login_id(&self, identifier: &str) -> Result<Option<UserRecord>, StoreError>;

    async fn create_target(&self, target: TargetRecord) -> Result<TargetRecord, StoreError>;
    async fn target_by_id(
        &self,
        workspace_id: Uuid,
        id: Uuid,
    ) -> Result<Option<TargetRecord>, StoreError>;
    async fn list_targets(
        &self,
        workspace_id: Uuid,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<TargetRecord>, StoreError>;
    async fn update_target(&self, target: &TargetRecord) -> Result<TargetRecord, StoreError>;
    async fn delete_target(&self, workspace_id: Uuid, id: Uuid) -> Result<bool, StoreError>;

    async fn create_audit(&self, record: AuditRecord) -> Result<AuditRecord, StoreError>;
    async fn list_audit(
        &self,
        workspace_id: Uuid,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<AuditRecord>, StoreError>;

    async fn create_scan(&self, job: ScanJobRecord) -> Result<ScanJobRecord, StoreError>;
    async fn scan_by_id(
        &self,
        workspace_id: Uuid,
        id: Uuid,
    ) -> Result<Option<ScanJobRecord>, StoreError>;
    async fn list_scans(
        &self,
        workspace_id: Uuid,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<ScanJobRecord>, StoreError>;
    async fn update_scan(&self, job: &ScanJobRecord) -> Result<ScanJobRecord, StoreError>;
    /// Compare-and-set update: writes `job` only if the stored job in the
    /// workspace currently has status `expected`. Returns whether it wrote.
    async fn update_scan_if_status(
        &self,
        job: &ScanJobRecord,
        expected: ScanStatus,
    ) -> Result<bool, StoreError>;
}

// ---------------------------------------------------------------------------
// In-memory implementation (tests / explicit dev mode)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MemState {
    workspaces: HashMap<Uuid, WorkspaceRecord>,
    users: HashMap<Uuid, UserRecord>,
    targets: HashMap<Uuid, TargetRecord>,
    audit: Vec<AuditRecord>,
    scans: HashMap<Uuid, ScanJobRecord>,
}

pub struct MemoryStore {
    state: RwLock<MemState>,
}

impl MemoryStore {
    pub fn new() -> Self {
        MemoryStore {
            state: RwLock::new(MemState::default()),
        }
    }
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Store for MemoryStore {
    async fn ping(&self) -> bool {
        true
    }

    async fn count_users(&self) -> Result<i64, StoreError> {
        Ok(self.state.read().await.users.len() as i64)
    }

    async fn create_workspace(
        &self,
        workspace: WorkspaceRecord,
    ) -> Result<WorkspaceRecord, StoreError> {
        let mut st = self.state.write().await;
        st.workspaces.insert(workspace.id, workspace.clone());
        Ok(workspace)
    }

    async fn create_user(&self, user: UserRecord) -> Result<UserRecord, StoreError> {
        let mut st = self.state.write().await;
        if st.users.values().any(|u: &UserRecord| {
            u.email == user.email || u.username.eq_ignore_ascii_case(&user.username)
        }) {
            return Err(StoreError::Conflict(
                "email or username already registered".to_string(),
            ));
        }
        st.users.insert(user.id, user.clone());
        Ok(user)
    }

    async fn user_by_id(&self, id: Uuid) -> Result<Option<UserRecord>, StoreError> {
        Ok(self.state.read().await.users.get(&id).cloned())
    }

    async fn user_by_login_id(&self, identifier: &str) -> Result<Option<UserRecord>, StoreError> {
        let id_lower = identifier.to_ascii_lowercase();
        Ok(self
            .state
            .read()
            .await
            .users
            .values()
            .find(|u| u.email == id_lower || u.username.eq_ignore_ascii_case(identifier))
            .cloned())
    }

    async fn create_target(&self, target: TargetRecord) -> Result<TargetRecord, StoreError> {
        let mut st = self.state.write().await;
        if st.targets.values().any(|t| {
            t.workspace_id == target.workspace_id
                && t.kind == target.kind
                && t.value == target.value
        }) {
            return Err(StoreError::Conflict(format!(
                "target {} {} already registered in this workspace",
                target.kind, target.value
            )));
        }
        st.targets.insert(target.id, target.clone());
        Ok(target)
    }

    async fn target_by_id(
        &self,
        workspace_id: Uuid,
        id: Uuid,
    ) -> Result<Option<TargetRecord>, StoreError> {
        Ok(self
            .state
            .read()
            .await
            .targets
            .get(&id)
            .filter(|t| t.workspace_id == workspace_id)
            .cloned())
    }

    async fn list_targets(
        &self,
        workspace_id: Uuid,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<TargetRecord>, StoreError> {
        let st = self.state.read().await;
        let mut items: Vec<TargetRecord> = st
            .targets
            .values()
            .filter(|t| t.workspace_id == workspace_id)
            .cloned()
            .collect();
        items.sort_by_key(|t| t.created_at);
        Ok(items
            .into_iter()
            .skip(offset.max(0) as usize)
            .take(limit.max(0) as usize)
            .collect())
    }

    async fn update_target(&self, target: &TargetRecord) -> Result<TargetRecord, StoreError> {
        let mut st = self.state.write().await;
        // Enforce (workspace, kind, value) uniqueness on updates too.
        if st.targets.values().any(|t| {
            t.id != target.id
                && t.workspace_id == target.workspace_id
                && t.kind == target.kind
                && t.value == target.value
        }) {
            return Err(StoreError::Conflict(format!(
                "target {} {} already registered in this workspace",
                target.kind, target.value
            )));
        }
        let existing = st
            .targets
            .get_mut(&target.id)
            .filter(|t| t.workspace_id == target.workspace_id)
            .ok_or_else(|| StoreError::Conflict("target not found in workspace".to_string()))?;
        *existing = target.clone();
        Ok(target.clone())
    }

    async fn delete_target(&self, workspace_id: Uuid, id: Uuid) -> Result<bool, StoreError> {
        let mut st = self.state.write().await;
        let in_scope = st
            .targets
            .get(&id)
            .map(|t| t.workspace_id == workspace_id)
            .unwrap_or(false);
        if in_scope {
            st.targets.remove(&id);
        }
        Ok(in_scope)
    }

    async fn create_audit(&self, record: AuditRecord) -> Result<AuditRecord, StoreError> {
        let mut st = self.state.write().await;
        st.audit.push(record.clone());
        Ok(record)
    }

    async fn list_audit(
        &self,
        workspace_id: Uuid,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<AuditRecord>, StoreError> {
        let st = self.state.read().await;
        let mut items: Vec<AuditRecord> = st
            .audit
            .iter()
            .filter(|a| a.workspace_id == workspace_id)
            .cloned()
            .collect();
        items.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        Ok(items
            .into_iter()
            .skip(offset.max(0) as usize)
            .take(limit.max(0) as usize)
            .collect())
    }

    async fn create_scan(&self, job: ScanJobRecord) -> Result<ScanJobRecord, StoreError> {
        let mut st = self.state.write().await;
        st.scans.insert(job.id, job.clone());
        Ok(job)
    }

    async fn scan_by_id(
        &self,
        workspace_id: Uuid,
        id: Uuid,
    ) -> Result<Option<ScanJobRecord>, StoreError> {
        Ok(self
            .state
            .read()
            .await
            .scans
            .get(&id)
            .filter(|j| j.workspace_id == workspace_id)
            .cloned())
    }

    async fn list_scans(
        &self,
        workspace_id: Uuid,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<ScanJobRecord>, StoreError> {
        let st = self.state.read().await;
        let mut items: Vec<ScanJobRecord> = st
            .scans
            .values()
            .filter(|j| j.workspace_id == workspace_id)
            .cloned()
            .collect();
        items.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        Ok(items
            .into_iter()
            .skip(offset.max(0) as usize)
            .take(limit.max(0) as usize)
            .collect())
    }

    async fn update_scan(&self, job: &ScanJobRecord) -> Result<ScanJobRecord, StoreError> {
        let mut st = self.state.write().await;
        let existing = st
            .scans
            .get_mut(&job.id)
            .filter(|j| j.workspace_id == job.workspace_id)
            .ok_or_else(|| StoreError::Conflict("scan job not found in workspace".to_string()))?;
        *existing = job.clone();
        Ok(job.clone())
    }

    async fn update_scan_if_status(
        &self,
        job: &ScanJobRecord,
        expected: ScanStatus,
    ) -> Result<bool, StoreError> {
        let mut st = self.state.write().await;
        let Some(existing) = st
            .scans
            .get_mut(&job.id)
            .filter(|j| j.workspace_id == job.workspace_id)
        else {
            return Ok(false);
        };
        if existing.status != expected {
            return Ok(false);
        }
        *existing = job.clone();
        Ok(true)
    }
}

/// Convenience constructor used in tests/main.
pub fn memory_store() -> Arc<dyn Store> {
    Arc::new(MemoryStore::new())
}

pub fn now() -> chrono::DateTime<Utc> {
    Utc::now()
}
