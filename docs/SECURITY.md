# Security (Milestone 1)

## Scope

This document covers the implemented Rust backend only. Legacy `backend/` and
`frontend/` code is not hardened and must not be deployed. It had fake
authentication and unscoped scanner execution; see `docs/ASSESSMENT.md`.

## Implemented controls

- **Password storage:** Argon2id (19 MiB, t=2, p=1) with per-password salt;
  hashes are never serialized in API responses.
- **Tokens:** HS256 with a pinned constant header (`alg` negotiation is
  rejected), constant-time signature comparison, `exp` and `iat` checks, and a
  30-minute default TTL (configurable 5–1440 minutes). The database record is
  authoritative for role, workspace, and active status on every request.
- **Password policy:** minimum 12 characters, maximum 128 bytes, at least one
  letter and one digit, common-password denylist, must not contain the
  username.
- **Login abuse control:** 5 failed attempts per identifier in 15 minutes
  causes a 15-minute `429` lockout. Per-process memory only.
- **Authorization:** enforced in handlers and store, not the frontend. Roles
  are `admin`, `security_lead`, `analyst`, `viewer`. Workspace isolation is
  enforced by every target query; cross-workspace ids return `404`.
- **Target ownership:** only the owner or an `admin`/`security_lead` may edit
  a target; only the owner or an `admin` may delete it.
- **Separation of duties:** an approver cannot approve their own target.
- **Scope enforcement:** every target starts pending and is not scannable
  until approved by a different admin/security lead with a future expiry of at
  most 366 days. Any change to kind, value, or exclusions resets to pending.
  Active exclusions block scannability. There is no scan endpoint yet.
- **Input validation:** typed DTOs reject unknown fields; domain, IP, CIDR,
  URL, and exclusion validators reject malformed values, URLs with userinfo or
  fragments, CIDR host bits, and `/0`. Body limit is 64 KiB.
- **Error handling:** internal errors are logged with detail; clients receive
  only a generic message. No stack traces or database errors are returned.
- **CORS:** explicit origins only; `*` is rejected by configuration.
- **Secrets:** environment variables only. `DATABASE_URL` passwords are
  redacted in debug output; `JWT_SECRET` is wrapped so debug prints
  `<redacted>`. No secret defaults in `prod`.
- **Production guards:** `APP_ENV=prod` refuses the in-memory store, open
  registration, non-loopback `BIND_ADDR`, missing/short/placeholder
  `JWT_SECRET`, and requires `STORE=postgres` with `DATABASE_URL`.
- **Audit:** auth and target lifecycle events are recorded with actor,
  workspace, target id, and allow-listed details. Audit rows survive target
  deletion. Audit reads require admin or security lead.
- **Subprocesses:** none are used in this milestone.

## Known limitations

- Audit writes are not in the same transaction as the primary mutation. A
  failed audit insert is logged and does not roll back the action.
- Login lockout is per-process memory. Multiple backend instances would need
  a shared limiter.
- Audit does not record failed logins for non-existent identifiers (there is
  no workspace to attach them to).
- The first-user bootstrap checks user count and inserts outside a
  transaction; concurrent first registrations could race. Keep registration at
  the default closed setting after bootstrap.
- There is no token revocation list; disabling a user (`is_active=false`)
  takes effect on the next request because the user is reloaded from storage,
  but no API to disable users is implemented yet.
- There is no TLS in the process. Bind to loopback and put a TLS reverse proxy
  in front for any non-lab use.
- Target validation is syntactic only; no DNS resolution is done yet. Scanner
  adapters must resolve and re-check addresses at execution time.
- Audit details do not include target values by design; scope changes are
  described by kind and flags only.
- No rate limiting exists beyond login lockout.

## Out-of-scope and forbidden behavior

The platform must never implement credential theft, persistence, malware
deployment, destructive exploitation, unauthorized access, data exfiltration,
database dumping, denial-of-service testing, or arbitrary command execution on
targets. Exploit payloads must not run automatically. These features are
absent by design.
