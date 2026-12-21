-- Milestone 1 schema: workspaces, users, targets (with scope/approval fields), audit log.
-- PostgreSQL owns transactional records. Neo4j (future) owns graph relationships only;
-- see docs/ARCHITECTURE.md for the PostgreSQL/Neo4j ownership boundary.
-- Timestamps are TIMESTAMPTZ. JSON-ish columns (exclusions, audit details) are TEXT
-- holding canonical JSON produced by serde_json: this keeps the schema identical for
-- the in-memory test store and avoids dialect-specific types in Milestone 1.

CREATE TABLE workspaces (
    id         UUID PRIMARY KEY,
    name       TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE users (
    id            UUID PRIMARY KEY,
    workspace_id  UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    email         TEXT NOT NULL,
    username      TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('admin', 'security_lead', 'analyst', 'viewer')),
    is_active     BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Case-insensitive uniqueness for login identifiers.
CREATE UNIQUE INDEX idx_users_email_lower ON users (lower(email));
CREATE UNIQUE INDEX idx_users_username_lower ON users (lower(username));

CREATE TABLE targets (
    id           UUID PRIMARY KEY,
    workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    owner_id     UUID NOT NULL REFERENCES users(id),
    name         TEXT NOT NULL,
    kind         TEXT NOT NULL CHECK (kind IN ('domain', 'ip', 'cidr', 'url')),
    value        TEXT NOT NULL,
    description  TEXT,
    authz_status TEXT NOT NULL DEFAULT 'pending'
                 CHECK (authz_status IN ('pending', 'approved', 'rejected')),
    approved_by  UUID REFERENCES users(id),
    approved_at  TIMESTAMPTZ,
    expires_at   TIMESTAMPTZ,
    exclusions   TEXT NOT NULL DEFAULT '[]',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, kind, value)
);
CREATE INDEX idx_targets_workspace ON targets(workspace_id, created_at);

-- No FK from audit_log.target_id to targets(id): audit rows must survive target
-- deletion (an audit trail that disappears with the target is worthless).
CREATE TABLE audit_log (
    id           UUID PRIMARY KEY,
    workspace_id UUID REFERENCES workspaces(id) ON DELETE CASCADE,
    actor_id     UUID REFERENCES users(id) ON DELETE SET NULL,
    action       TEXT NOT NULL,
    target_id    UUID,
    details      TEXT NOT NULL DEFAULT '{}',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_audit_workspace_time ON audit_log(workspace_id, created_at DESC);
