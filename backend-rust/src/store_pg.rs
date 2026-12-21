//! PostgreSQL implementation of [`Store`] using SQLx runtime queries.
//!
//! Runtime (not compile-time-checked) queries are a deliberate choice for
//! this deployment: the backend must compile and unit-test on a small VM
//! without a database present, and `cargo test` must never require a live
//! PostgreSQL. Trade-off documented in docs/ARCHITECTURE.md: SQL strings
//! are reviewed and exercised by the migration + integration test plan,
//! not by the compiler.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::error::StoreError;
use crate::models::{
    AuditRecord, AuthzStatus, Role, ScanJobRecord, ScanProfile, ScanStatus, TargetRecord,
    UserRecord, WorkspaceRecord,
};

use crate::scope::TargetKind;
use crate::store::Store;

pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    pub async fn connect(
        database_url: &str,
        migrate_on_boot: bool,
    ) -> Result<Arc<dyn Store>, StoreError> {
        let pool = PgPoolOptions::new()
            .max_connections(5) // conservative for a ~2.9 GiB VM shared with other tools
            .acquire_timeout(Duration::from_secs(5))
            .connect(database_url)
            .await
            .map_err(|e| {
                StoreError::Database(format!(
                    "cannot connect to PostgreSQL: {}",
                    redact(e.to_string(), database_url)
                ))
            })?;
        if migrate_on_boot {
            sqlx::migrate!("./migrations")
                .run(&pool)
                .await
                .map_err(|e| StoreError::Database(format!("migration failed: {e}")))?;
        }
        Ok(Arc::new(PgStore { pool }))
    }

    pub async fn migrate_only(database_url: &str) -> Result<(), StoreError> {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(database_url)
            .await
            .map_err(|e| StoreError::Database(e.to_string()))?;
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(|e| StoreError::Database(format!("migration failed: {e}")))?;
        pool.close().await;
        Ok(())
    }
}

/// Strip any password contained in a database URL from an error string.
fn redact(msg: String, _database_url: &str) -> String {
    // sqlx error strings do not embed the full URL password in current
    // versions; keep this defensive pass for userinfo-shaped substrings.
    if let Some(start) = msg.find("://") {
        if let Some(at_rel) = msg[start + 3..].find('@') {
            let at = start + 3 + at_rel;
            if let Some(colon_rel) = msg[start + 3..at].find(':') {
                let colon = start + 3 + colon_rel;
                let mut out = msg[..=colon].to_string();
                out.push_str("<redacted>");
                out.push_str(&msg[at..]);
                return out;
            }
        }
    }
    msg
}

fn map_user(row: &sqlx::postgres::PgRow) -> UserRecord {
    let role_str: String = row.get("role");
    UserRecord {
        id: row.get("id"),
        workspace_id: row.get("workspace_id"),
        email: row.get("email"),
        username: row.get("username"),
        password_hash: row.get("password_hash"),
        role: Role::parse(&role_str).unwrap_or(Role::Viewer),
        is_active: row.get("is_active"),
        created_at: row.get("created_at"),
    }
}

fn map_target(row: &sqlx::postgres::PgRow) -> TargetRecord {
    let kind_str: String = row.get("kind");
    let status_str: String = row.get("authz_status");
    let exclusions_json: String = row.get("exclusions");
    TargetRecord {
        id: row.get("id"),
        workspace_id: row.get("workspace_id"),
        owner_id: row.get("owner_id"),
        name: row.get("name"),
        kind: TargetKind::parse(&kind_str).unwrap_or(TargetKind::Domain),
        value: row.get("value"),
        description: row.get("description"),
        authz_status: AuthzStatus::parse(&status_str).unwrap_or(AuthzStatus::Pending),
        approved_by: row.get("approved_by"),
        approved_at: row.get("approved_at"),
        expires_at: row.get("expires_at"),
        exclusions: serde_json::from_str(&exclusions_json).unwrap_or_default(),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

fn map_scan(row: &sqlx::postgres::PgRow) -> ScanJobRecord {
    let profile_str: String = row.get("profile");
    let status_str: String = row.get("status");
    ScanJobRecord {
        id: row.get("id"),
        workspace_id: row.get("workspace_id"),
        target_id: row.get("target_id"),
        owner_id: row.get("owner_id"),
        profile: ScanProfile::parse(&profile_str).unwrap_or(ScanProfile::Discovery),
        ports: row.get("ports"),
        rate_limit: i64::from(row.get::<i32, _>("rate_limit")),
        timeout_secs: i64::from(row.get::<i32, _>("timeout_secs")),
        status: ScanStatus::parse(&status_str).unwrap_or(ScanStatus::Failed),
        error: row.get("error"),
        result_json: row.get("result_json"),
        raw_evidence: row.get("raw_evidence"),
        created_at: row.get("created_at"),
        started_at: row.get("started_at"),
        finished_at: row.get("finished_at"),
    }
}

const USER_COLS: &str =
    "id, workspace_id, email, username, password_hash, role, is_active, created_at";
const TARGET_COLS: &str = "id, workspace_id, owner_id, name, kind, value, description, authz_status, approved_by, approved_at, expires_at, exclusions, created_at, updated_at";
const SCAN_COLS: &str = "id, workspace_id, target_id, owner_id, profile, ports, rate_limit, timeout_secs, status, error, result_json, raw_evidence, created_at, started_at, finished_at";

#[async_trait]
impl Store for PgStore {
    async fn ping(&self) -> bool {
        sqlx::query("SELECT 1").execute(&self.pool).await.is_ok()
    }

    async fn count_users(&self) -> Result<i64, StoreError> {
        let row = sqlx::query("SELECT COUNT(*) AS n FROM users")
            .fetch_one(&self.pool)
            .await
            .map_err(StoreError::from)?;
        Ok(row.get::<i64, _>("n"))
    }

    async fn create_workspace(
        &self,
        workspace: WorkspaceRecord,
    ) -> Result<WorkspaceRecord, StoreError> {
        sqlx::query("INSERT INTO workspaces (id, name, created_at) VALUES ($1, $2, $3)")
            .bind(workspace.id)
            .bind(&workspace.name)
            .bind(workspace.created_at)
            .execute(&self.pool)
            .await
            .map_err(StoreError::from)?;
        Ok(workspace)
    }

    async fn create_user(&self, user: UserRecord) -> Result<UserRecord, StoreError> {
        sqlx::query(
            "INSERT INTO users (id, workspace_id, email, username, password_hash, role, is_active, created_at) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
        )
        .bind(user.id)
        .bind(user.workspace_id)
        .bind(&user.email)
        .bind(&user.username)
        .bind(&user.password_hash)
        .bind(user.role.as_str())
        .bind(user.is_active)
        .bind(user.created_at)
        .execute(&self.pool)
        .await
        .map_err(StoreError::from)?;
        Ok(user)
    }

    async fn user_by_id(&self, id: Uuid) -> Result<Option<UserRecord>, StoreError> {
        let row = sqlx::query(&format!("SELECT {USER_COLS} FROM users WHERE id = $1"))
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::from)?;
        Ok(row.as_ref().map(map_user))
    }

    async fn user_by_login_id(&self, identifier: &str) -> Result<Option<UserRecord>, StoreError> {
        let row = sqlx::query(&format!(
            "SELECT {USER_COLS} FROM users WHERE lower(email) = lower($1) OR lower(username) = lower($1) LIMIT 1"
        ))
        .bind(identifier)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::from)?;
        Ok(row.as_ref().map(map_user))
    }

    async fn create_target(&self, target: TargetRecord) -> Result<TargetRecord, StoreError> {
        sqlx::query(
            "INSERT INTO targets (id, workspace_id, owner_id, name, kind, value, description, authz_status, \
             approved_by, approved_at, expires_at, exclusions, created_at, updated_at) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
        )
        .bind(target.id)
        .bind(target.workspace_id)
        .bind(target.owner_id)
        .bind(&target.name)
        .bind(target.kind.as_str())
        .bind(&target.value)
        .bind(&target.description)
        .bind(target.authz_status.as_str())
        .bind(target.approved_by)
        .bind(target.approved_at)
        .bind(target.expires_at)
        .bind(serde_json::to_string(&target.exclusions).unwrap_or_else(|_| "[]".to_string()))
        .bind(target.created_at)
        .bind(target.updated_at)
        .execute(&self.pool)
        .await
        .map_err(StoreError::from)?;
        Ok(target)
    }

    async fn target_by_id(
        &self,
        workspace_id: Uuid,
        id: Uuid,
    ) -> Result<Option<TargetRecord>, StoreError> {
        let row = sqlx::query(&format!(
            "SELECT {TARGET_COLS} FROM targets WHERE id = $1 AND workspace_id = $2"
        ))
        .bind(id)
        .bind(workspace_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::from)?;
        Ok(row.as_ref().map(map_target))
    }

    async fn list_targets(
        &self,
        workspace_id: Uuid,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<TargetRecord>, StoreError> {
        let rows = sqlx::query(&format!(
            "SELECT {TARGET_COLS} FROM targets WHERE workspace_id = $1 ORDER BY created_at ASC LIMIT $2 OFFSET $3"
        ))
        .bind(workspace_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::from)?;
        Ok(rows.iter().map(map_target).collect())
    }

    async fn update_target(&self, target: &TargetRecord) -> Result<TargetRecord, StoreError> {
        let result = sqlx::query(
            "UPDATE targets SET name=$3, kind=$4, value=$5, description=$6, authz_status=$7, approved_by=$8, \
             approved_at=$9, expires_at=$10, exclusions=$11, updated_at=$12 \
             WHERE id=$1 AND workspace_id=$2",
        )
        .bind(target.id)
        .bind(target.workspace_id)
        .bind(&target.name)
        .bind(target.kind.as_str())
        .bind(&target.value)
        .bind(&target.description)
        .bind(target.authz_status.as_str())
        .bind(target.approved_by)
        .bind(target.approved_at)
        .bind(target.expires_at)
        .bind(serde_json::to_string(&target.exclusions).unwrap_or_else(|_| "[]".to_string()))
        .bind(target.updated_at)
        .execute(&self.pool)
        .await
        .map_err(StoreError::from)?;
        if result.rows_affected() == 0 {
            return Err(StoreError::Conflict(
                "target not found in workspace".to_string(),
            ));
        }
        Ok(target.clone())
    }

    async fn delete_target(&self, workspace_id: Uuid, id: Uuid) -> Result<bool, StoreError> {
        let result = sqlx::query("DELETE FROM targets WHERE id=$1 AND workspace_id=$2")
            .bind(id)
            .bind(workspace_id)
            .execute(&self.pool)
            .await
            .map_err(StoreError::from)?;
        Ok(result.rows_affected() > 0)
    }

    async fn create_audit(&self, record: AuditRecord) -> Result<AuditRecord, StoreError> {
        sqlx::query(
            "INSERT INTO audit_log (id, workspace_id, actor_id, action, target_id, details, created_at) \
             VALUES ($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(record.id)
        .bind(record.workspace_id)
        .bind(record.actor_id)
        .bind(&record.action)
        .bind(record.target_id)
        .bind(&record.details)
        .bind(record.created_at)
        .execute(&self.pool)
        .await
        .map_err(StoreError::from)?;
        Ok(record)
    }

    async fn list_audit(
        &self,
        workspace_id: Uuid,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<AuditRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, workspace_id, actor_id, action, target_id, details, created_at FROM audit_log \
             WHERE workspace_id=$1 ORDER BY created_at DESC LIMIT $2 OFFSET $3",
        )
        .bind(workspace_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::from)?;
        Ok(rows
            .iter()
            .map(|row| AuditRecord {
                id: row.get("id"),
                workspace_id: row.get("workspace_id"),
                actor_id: row.get("actor_id"),
                action: row.get("action"),
                target_id: row.get("target_id"),
                details: row.get("details"),
                created_at: row.get("created_at"),
            })
            .collect())
    }

    async fn create_scan(&self, job: ScanJobRecord) -> Result<ScanJobRecord, StoreError> {
        sqlx::query(
            "INSERT INTO scan_jobs (id, workspace_id, target_id, owner_id, profile, ports, rate_limit, \
             timeout_secs, status, error, result_json, raw_evidence, created_at, started_at, finished_at) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)",
        )
        .bind(job.id)
        .bind(job.workspace_id)
        .bind(job.target_id)
        .bind(job.owner_id)
        .bind(job.profile.as_str())
        .bind(&job.ports)
        .bind(job.rate_limit as i32)
        .bind(job.timeout_secs as i32)
        .bind(job.status.as_str())
        .bind(&job.error)
        .bind(&job.result_json)
        .bind(&job.raw_evidence)
        .bind(job.created_at)
        .bind(job.started_at)
        .bind(job.finished_at)
        .execute(&self.pool)
        .await
        .map_err(StoreError::from)?;
        Ok(job)
    }

    async fn scan_by_id(
        &self,
        workspace_id: Uuid,
        id: Uuid,
    ) -> Result<Option<ScanJobRecord>, StoreError> {
        let row = sqlx::query(&format!(
            "SELECT {SCAN_COLS} FROM scan_jobs WHERE id = $1 AND workspace_id = $2"
        ))
        .bind(id)
        .bind(workspace_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::from)?;
        Ok(row.as_ref().map(map_scan))
    }

    async fn list_scans(
        &self,
        workspace_id: Uuid,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<ScanJobRecord>, StoreError> {
        let rows = sqlx::query(&format!(
            "SELECT {SCAN_COLS} FROM scan_jobs WHERE workspace_id = $1 ORDER BY created_at DESC LIMIT $2 OFFSET $3"
        ))
        .bind(workspace_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::from)?;
        Ok(rows.iter().map(map_scan).collect())
    }

    async fn update_scan(&self, job: &ScanJobRecord) -> Result<ScanJobRecord, StoreError> {
        let result = sqlx::query(
            "UPDATE scan_jobs SET status=$3, error=$4, result_json=$5, raw_evidence=$6, \
             started_at=$7, finished_at=$8 WHERE id=$1 AND workspace_id=$2",
        )
        .bind(job.id)
        .bind(job.workspace_id)
        .bind(job.status.as_str())
        .bind(&job.error)
        .bind(&job.result_json)
        .bind(&job.raw_evidence)
        .bind(job.started_at)
        .bind(job.finished_at)
        .execute(&self.pool)
        .await
        .map_err(StoreError::from)?;
        if result.rows_affected() == 0 {
            return Err(StoreError::Conflict(
                "scan job not found in workspace".to_string(),
            ));
        }
        Ok(job.clone())
    }

    async fn update_scan_if_status(
        &self,
        job: &ScanJobRecord,
        expected: ScanStatus,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE scan_jobs SET status=$4, error=$5, result_json=$6, raw_evidence=$7, \
             started_at=$8, finished_at=$9 WHERE id=$1 AND workspace_id=$2 AND status=$3",
        )
        .bind(job.id)
        .bind(job.workspace_id)
        .bind(expected.as_str())
        .bind(job.status.as_str())
        .bind(&job.error)
        .bind(&job.result_json)
        .bind(&job.raw_evidence)
        .bind(job.started_at)
        .bind(job.finished_at)
        .execute(&self.pool)
        .await
        .map_err(StoreError::from)?;
        Ok(result.rows_affected() > 0)
    }
}
