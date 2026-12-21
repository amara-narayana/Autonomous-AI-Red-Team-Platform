-- Milestone 2 schema: scope-gated Nmap scan jobs with parsed result and
-- bounded raw XML evidence. target_id deliberately has no foreign key so
-- scan records survive target deletion; the scan runner re-reads the target
-- and re-evaluates scannability immediately before execution.

CREATE TABLE scan_jobs (
    id           UUID PRIMARY KEY,
    workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    target_id    UUID NOT NULL,
    owner_id     UUID NOT NULL REFERENCES users(id),
    profile      TEXT NOT NULL CHECK (profile IN ('discovery', 'service')),
    ports        TEXT NOT NULL,
    rate_limit   INTEGER NOT NULL CHECK (rate_limit BETWEEN 1 AND 1000),
    timeout_secs INTEGER NOT NULL CHECK (timeout_secs BETWEEN 5 AND 600),
    status       TEXT NOT NULL
                 CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled', 'timed_out')),
    error        TEXT,
    result_json  TEXT,
    raw_evidence TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at   TIMESTAMPTZ,
    finished_at  TIMESTAMPTZ
);
CREATE INDEX idx_scan_jobs_workspace_time ON scan_jobs(workspace_id, created_at DESC);
CREATE INDEX idx_scan_jobs_target ON scan_jobs(target_id);
