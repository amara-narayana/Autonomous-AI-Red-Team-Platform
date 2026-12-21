# Testing and Evidence (Milestone 1)

## Automated checks

Run from `backend-rust/`:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
```

Last run on 2026-12-21 on the Kali VM (2 vCPU, 2.9 GiB RAM):

- `cargo fmt --all -- --check`: passed.
- `cargo clippy --all-targets -- -D warnings`: passed.
- `cargo test --workspace`: 17 passed, 0 failed.
  - 11 unit tests in `src/` (password hashing/policy, token tamper/expiry/
    algorithm confusion, login lockout, URL redaction, target/exclusion
    validation, scannability rules).
  - 6 HTTP integration tests in `tests/api.rs` using the in-memory store:
    - `health_reports_memory_store`
    - `auth_and_scope_approval_lifecycle` (includes non-owner edit denial and
      all role/approval/audit paths)
    - `workspace_isolation_hides_other_workspace_targets`
    - `closed_registration_after_bootstrap`
    - `login_lockout_after_repeated_failures`
    - `invalid_targets_and_unauthenticated_access`

These tests use an in-memory store. They do not prove PostgreSQL persistence
by themselves.

## Live PostgreSQL verification

Performed on 2026-12-21 with a temporary user-owned PostgreSQL 18.7 cluster
(no sudo, no system service change, port 55432 on loopback, removed after the
test):

1. `initdb` and `createdb redteam`; ran `redteam-backend migrate`. Result:
   `_sqlx_migrations`, `workspaces`, `users`, `targets`, `audit_log` created.
2. Started `redteam-backend serve` with `STORE=postgres`,
   `ALLOW_OPEN_REGISTRATION=false`, `APP_ENV=dev`.
3. `GET /health` returned `{"status":"ok","store":"postgres","database":"up"}`.
4. Registered `alice` (admin) → `201`, role `admin`, no password hash in the
   response. Second public registration returned `403`.
5. Logged in as `alice`; provisioned `bob` (`analyst`) and `carol`
   (`security_lead`) → both `201`.
6. `bob` created domain target `Example.COM.` with exclusion
   `bad.example.com` → `201`, canonical value `example.com`, status `pending`.
7. Scope preview before approval: `scannable: false`, reason
   `scope_not_approved`.
8. `bob` approval attempt: `403`.
9. `carol` approved with a 30-day expiry → `200`, status `approved`.
   Scope preview then returned `scannable: true`.
10. `bob` changed the value to `other.example.org` → status reset to
    `pending`, approver cleared.
11. Audit endpoint returned the lifecycle actions with no target values,
    passwords, or tokens.
12. Direct SQL after the run: 1 workspace, 3 users, 1 target, 9 audit rows.
    The target row held `other.example.org`, status `pending`, no approver.

Temporary cluster, data directory, and logs were removed after verification.

## What is not tested yet

- Concurrent first-registration race.
- Token use after user deactivation (no deactivation endpoint exists).
- Multi-instance lockout behavior.
- Any scanner adapter, finding pipeline, graph, AI, or reporting feature —
  none exists yet.

## Test policy

Synthetic data is used only in isolated automated tests. No test fixture is
presented as a real scan result. Scanner tests, when adapters are added, must
run only against owned or explicitly authorized lab targets and must record
the actual command output and limitations.
