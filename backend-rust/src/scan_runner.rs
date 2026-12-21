//! Background scan runner.
//!
//! One Tokio task per queued scan. A semaphore bounds concurrent Nmap
//! processes. Scope is re-evaluated immediately before execution so an
//! approval revoked, expired, rejected, or excluded after queueing still
//! blocks the scan.

use tokio::sync::watch;
use uuid::Uuid;

use crate::audit;
use crate::models::{ScanJobRecord, ScanStatus};
use crate::nmap::{run_nmap, RunError};
use crate::scope::evaluate_scannability;
use crate::store::now;
use crate::AppState;
use chrono::Utc;

pub fn spawn_scan(
    state: AppState,
    workspace_id: Uuid,
    job_id: Uuid,
    mut cancel_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        if let Err(e) = run_job(&state, workspace_id, job_id, &mut cancel_rx).await {
            tracing::error!(scan_id = %job_id, error = %e, "scan runner failed");
        }
        if let Ok(mut map) = state.scan_cancels.lock() {
            map.remove(&job_id);
        }
    });
}

async fn wait_for_cancel(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    loop {
        match rx.changed().await {
            Ok(()) => {
                if *rx.borrow() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

async fn run_job(
    state: &AppState,
    workspace_id: Uuid,
    job_id: Uuid,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<(), anyhow::Error> {
    // Wait for a concurrency slot, but leave immediately if cancelled while
    // queued. The cancel handler already marked queued jobs cancelled.
    let permit = {
        let semaphore = state.scan_semaphore.clone();
        tokio::select! {
            permit = semaphore.acquire_owned() => permit.map_err(|e| anyhow::anyhow!("scan semaphore closed: {e}"))?,
            _ = wait_for_cancel(cancel_rx) => return Ok(()),
        }
    };
    let _permit = permit;

    let Some(mut job) = state.store.scan_by_id(workspace_id, job_id).await? else {
        return Ok(());
    };
    if job.status != ScanStatus::Queued || *cancel_rx.borrow() {
        return Ok(());
    }

    // Re-check scope immediately before execution (not only at queue time).
    let Some(target) = state
        .store
        .target_by_id(workspace_id, job.target_id)
        .await?
    else {
        finish_failed(state, &mut job, "target no longer exists").await?;
        return Ok(());
    };
    let evaluation = evaluate_scannability(&target, now());
    if !evaluation.scannable {
        let msg = format!("scope check failed: {}", evaluation.reasons.join(", "));
        finish_failed(state, &mut job, &msg).await?;
        return Ok(());
    }

    // Atomic Queued -> Running transition. If a cancel request won the race,
    // this returns false and no process is started.
    let mut running = job.clone();
    running.status = ScanStatus::Running;
    running.started_at = Some(Utc::now());
    if !state
        .store
        .update_scan_if_status(&running, ScanStatus::Queued)
        .await?
    {
        return Ok(());
    }
    job = running;
    audit::record(
        state,
        workspace_id,
        Some(job.owner_id),
        audit::ACTION_SCAN_STARTED,
        Some(job.target_id),
        serde_json::json!({
            "scan_id": job.id,
            "profile": job.profile.as_str(),
            "timeout_secs": job.timeout_secs,
        }),
    )
    .await;

    let run = run_nmap(
        &state.config.nmap_path,
        job.profile,
        &target.value,
        &job.ports,
        job.rate_limit,
        job.timeout_secs,
        cancel_rx,
    )
    .await;

    let cancelled = *cancel_rx.borrow();
    let (status, error, result_json, raw_evidence, audit_action, details) = if cancelled {
        (
            ScanStatus::Cancelled,
            None,
            None,
            None,
            None,
            serde_json::json!({ "scan_id": job.id }),
        )
    } else {
        match run {
            Ok((parsed, raw_xml)) => {
                let port_count: usize = parsed.hosts.iter().map(|h| h.ports.len()).sum();
                let details = serde_json::json!({
                    "scan_id": job.id,
                    "host_count": parsed.hosts.len(),
                    "port_count": port_count,
                });
                let result_json = serde_json::to_string(&parsed)?;
                (
                    ScanStatus::Completed,
                    None,
                    Some(result_json),
                    Some(raw_xml),
                    Some(audit::ACTION_SCAN_COMPLETED),
                    details,
                )
            }
            Err(RunError::Cancelled) => (
                ScanStatus::Cancelled,
                None,
                None,
                None,
                None,
                serde_json::json!({ "scan_id": job.id }),
            ),
            Err(RunError::Timeout) => (
                ScanStatus::TimedOut,
                Some(format!("scan timed out after {} seconds", job.timeout_secs)),
                None,
                None,
                Some(audit::ACTION_SCAN_FAILED),
                serde_json::json!({
                    "scan_id": job.id,
                    "status": "timed_out",
                    "timeout_secs": job.timeout_secs,
                }),
            ),
            Err(e) => {
                let message = public_error(&e);
                tracing::warn!(scan_id = %job.id, error = %e, "scan failed");
                (
                    ScanStatus::Failed,
                    Some(message),
                    None,
                    None,
                    Some(audit::ACTION_SCAN_FAILED),
                    serde_json::json!({ "scan_id": job.id, "status": "failed" }),
                )
            }
        }
    };

    job.status = status;
    job.error = error;
    job.result_json = result_json;
    job.raw_evidence = raw_evidence;
    job.finished_at = Some(Utc::now());
    state.store.update_scan(&job).await?;
    if let Some(action) = audit_action {
        audit::record(
            state,
            workspace_id,
            Some(job.owner_id),
            action,
            Some(job.target_id),
            details,
        )
        .await;
    }
    Ok(())
}

/// Map internal adapter errors to non-sensitive public messages; the full
/// detail is logged server-side by the caller.
fn public_error(e: &RunError) -> String {
    match e {
        RunError::Spawn(_) => "scanner process could not be started".to_string(),
        RunError::Timeout => "scan timed out".to_string(),
        RunError::Cancelled => "scan was cancelled".to_string(),
        RunError::OutputTooLarge => "scanner output exceeded the size limit".to_string(),
        RunError::Exit { status, .. } => format!(
            "scanner exited with status {}",
            status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "unknown".to_string())
        ),
        RunError::Io(_) => "scanner output could not be read".to_string(),
        RunError::InvalidOutput(_) => "scanner output could not be parsed".to_string(),
    }
}

async fn finish_failed(
    state: &AppState,
    job: &mut ScanJobRecord,
    message: &str,
) -> Result<(), anyhow::Error> {
    job.status = ScanStatus::Failed;
    job.error = Some(message.to_string());
    job.finished_at = Some(Utc::now());
    state.store.update_scan(job).await?;
    audit::record(
        state,
        job.workspace_id,
        Some(job.owner_id),
        audit::ACTION_SCAN_FAILED,
        Some(job.target_id),
        serde_json::json!({ "scan_id": job.id, "status": "failed", "reason": message }),
    )
    .await;
    Ok(())
}
