# API (Milestone 1)

Base URL: `http://127.0.0.1:8080` by default (`BIND_ADDR`).

All request and response bodies are JSON. Authenticated endpoints require
`Authorization: Bearer <token>`. Errors use:

```json
{ "error": { "code": "validation_error", "message": "..." } }
```

Codes: `validation_error` (400), `unauthorized` (401), `forbidden` (403),
`not_found` (404), `conflict` (409), `too_many_requests` (429),
`internal_error` (500). Internal errors return a generic message; details are
logged server-side only.

Request bodies are limited to 64 KiB. Unknown JSON fields are rejected with
422. List endpoints accept `limit` (1–200, default 50) and `offset` (≥ 0).

## Health

`GET /health` — no authentication.

```json
{ "status": "ok", "store": "postgres", "database": "up", "version": "0.1.0" }
```

## Authentication

### `POST /api/v1/auth/register`

Creates a workspace and its first user with role `admin`. Allowed while no
users exist, or at any time only if `ALLOW_OPEN_REGISTRATION=true` (forbidden
in `prod`). Returns `201` with a user object. Does not return a token.

Request: `email`, `username`, `password`, `workspace_name`.

Rules: email valid and lowercased; username 3–64 chars of letters, digits,
`.`, `_`, `-`; password at least 12 chars, at most 128 bytes, with a letter and
a digit, not a known weak password, not containing the username. Duplicate
email/username returns `409`.

### `POST /api/v1/auth/login`

Request: `identifier` (email or username), `password`. Returns `200`:

```json
{ "access_token": "...", "token_type": "Bearer", "expires_at": "..." }
```

Wrong credentials return `401` with `invalid credentials`. After 5 failures
for the same identifier within 15 minutes, login returns `429` for 15 minutes.
Unknown accounts spend comparable hashing time via a dummy Argon2id hash.

### `GET /api/v1/auth/me`

Any authenticated user. Returns id, workspace id, email, username, role,
`is_active`.

## Users

### `POST /api/v1/users`

Admin only. Provisions a user in the caller's workspace. Request: `email`,
`username`, `password`, `role` (`admin`, `security_lead`, `analyst`, `viewer`).
Returns `201` with a user object.

## Targets

All target endpoints require authentication and are limited to the caller's
workspace. Cross-workspace ids return `404`.

### `POST /api/v1/targets`

Roles: `admin`, `security_lead`, `analyst`; `viewer` gets `403`.

Request:

```json
{
  "name": "Lab Web",
  "kind": "domain",
  "value": "Example.COM.",
  "description": "optional",
  "exclusions": ["bad.example.com"]
}
```

`kind` is `domain`, `ip`, `cidr`, or `url`. Values are canonicalized (domain
lowercased and trailing dot removed; URL host lowercased and default port
removed). The target starts `pending` with no approval. Duplicate
`(kind, value)` in the same workspace returns `409`.

### `GET /api/v1/targets`

Any authenticated user. Returns the workspace's targets ordered by creation
time.

### `GET /api/v1/targets/{id}`

Any authenticated user in the workspace.

### `PUT /api/v1/targets/{id}`

Roles: target owner, `admin`, or `security_lead`. Other analysts get `403`.
Partial update with any of `name`, `kind`, `value`, `description`,
`exclusions`. If `kind`, `value`, or `exclusions` change, approval is reset to
`pending` and approver/expiry are cleared.

### `DELETE /api/v1/targets/{id}`

Target owner or workspace `admin`. Returns `204`.

### `GET /api/v1/targets/{id}/scope-preview`

Any authenticated user in the workspace. Shows the canonical target and a
pure evaluation of whether it may be scanned now:

```json
{
  "target": { "...": "..." },
  "evaluation": {
    "scannable": false,
    "reasons": ["scope_not_approved"],
    "matched_exclusions": []
  }
}
```

Reason codes: `scope_not_approved`, `scope_rejected`, `scope_expiry_missing`,
`scope_expired`, `excluded_by_active_exclusion`.

### `POST /api/v1/targets/{id}/approve`

Roles: `admin` or `security_lead`, and the caller must not be the target
owner. Request: `{ "expires_at": "2027-01-20T09:01:10Z" }`. The expiry must be
in the future and at most 366 days from approval. Returns the updated target
with `authz_status: "approved"`.

### `POST /api/v1/targets/{id}/reject`

Roles: `admin` or `security_lead`. Optional request body: `{ "reason": "..." }`
(max 500 chars; the reason text itself is not stored in the audit details,
only `reason_present`). Sets status to `rejected` and clears expiry.

## Audit

### `GET /api/v1/audit`

Roles: `admin` or `security_lead`. Returns audit records for the caller's
workspace, newest first. Each record has id, workspace id, actor id, action,
target id, `details` object, and timestamp.

Recorded actions: `auth.register`, `auth.login_success`, `auth.login_failure`
(only when the account exists), `user.provisioned`, `target.created`,
`target.updated`, `target.scope_changed_reset_pending`,
`target.scope_approved`, `target.scope_rejected`, `target.deleted`.

Audit details exclude passwords, tokens, and raw target values.

## Scans (Milestone 2)

Scope-gated Nmap discovery. Every create call re-evaluates scannability at
queue time and again immediately before the process starts. Unapproved,
expired, rejected, excluded, or changed targets are refused with `409`.

### `POST /api/v1/scans`

Roles: `admin`, `security_lead`, `analyst`; `viewer` gets `403`.

Request:

```json
{
  "target_id": "00000000-0000-0000-0000-000000000000",
  "profile": "discovery",
  "ports": "80,443,8080",
  "rate_limit": 100,
  "timeout_secs": 120
}
```

`profile` is `discovery` (TCP connect scan, explicit ports only) or
`service` (`discovery` plus light version detection). `ports` defaults to
`80,443`; only explicit ports are accepted (no `--top-ports`). `rate_limit`
is 1–1000 (default 100). `timeout_secs` is 5–600 (default 120).

Returns `202` with a scan job object (`status: "queued"`).

### `GET /api/v1/scans`

Any authenticated user. Returns workspace scan jobs newest first. Each job
has `id`, `target_id`, `profile`, `ports`, `rate_limit`, `timeout_secs`,
`status`, `error`, `result`, `created_at`, `started_at`, `finished_at`.
Raw XML evidence is not included here.

### `GET /api/v1/scans/{id}`

Any authenticated user in the workspace. Returns one job.

### `POST /api/v1/scans/{id}/cancel`

Scan owner, `admin`, or `security_lead`. Cancels a queued or running scan and
returns the job. A second cancel on a finished scan returns `409`.

### `GET /api/v1/scans/{id}/evidence`

Any authenticated user in the workspace. Returns the bounded raw Nmap XML:

```json
{ "scan_id": "...", "target_id": "...", "status": "completed", "raw_xml": "...", "bytes": 1234 }
```

Returns `404` when no evidence was recorded.

Recorded audit actions: `scan.queued`, `scan.started`, `scan.completed`,
`scan.failed`, `scan.cancelled`.
