# Architecture (Milestone 1)

## Context

The Rust backend is one crate (`backend-rust`) split into modules. A crate per
component was deliberately avoided: the Kali VM has 2 vCPUs and about 2.9 GiB
of RAM, so fewer build units keep compilation and memory use practical.
Module boundaries remain explicit and testable in-process.

```
client
  |
  v
Axum router (src/lib.rs)
  |-- auth extractor: HS256 verify -> reload user from store
  |-- handlers (src/handlers.rs)
  |     |-- validation (src/scope.rs, src/auth.rs)
  |     |-- scope evaluation (src/scope.rs, pure)
  |     |-- audit recording (src/audit.rs)
  |     v
  |-- Store trait (src/store.rs)
        |-- PgStore (src/store_pg.rs) -> PostgreSQL 18 via SQLx
        |-- MemoryStore (src/store.rs) -> tests and STORE=memory dev only
```

## Modules

| Module | Responsibility |
|---|---|
| `config.rs` | Environment configuration, secret redaction, prod safety checks |
| `error.rs` | Typed API errors; internal details are logged, not returned |
| `models.rs` | Store records, roles, auth status, response DTOs |
| `scope.rs` | Target/exclusion validation, canonicalization, scannability evaluation |
| `auth.rs` | Argon2id hashing, password policy, HS256 tokens, `AuthUser` extractor, login guard |
| `store.rs` | `Store` trait and in-memory test implementation |
| `store_pg.rs` | PostgreSQL implementation with SQLx runtime queries and migrations |
| `audit.rs` | Audit record construction with fixed action names |
| `handlers.rs` | HTTP request/response logic and authorization checks |
| `lib.rs` | `AppState`, router, middleware |
| `main.rs` | CLI (`serve`, `migrate`, `check-config`), logging, graceful shutdown |

## Key decisions

- **SQLx runtime queries, not compile-time macros.** The project must compile
  and run tests without a live database. Queries are exercised by the live
  PostgreSQL verification described in `docs/TESTING.md`.
- **Workspace scoping in the store.** Target reads require a workspace id and
  there is no unscoped `target_by_id`. Cross-workspace access returns `404`.
- **Pure scope evaluation.** `evaluate_scannability` has no I/O. Scanner
  adapters must call it at execution time and must re-check DNS resolution at
  that moment.
- **No scanner endpoints yet.** Adding a scanner before the scope machinery is
  proven would create a bypass. This milestone stops at that boundary.
- **PostgreSQL is the system of record.** Neo4j is planned for graph
  relationships only, with evidence references back to PostgreSQL. Neo4j is
  not installed or connected in this milestone.
- **Single process, bounded resources.** The PostgreSQL pool is capped at 5
  connections. Request bodies are capped at 64 KiB. There is no Redis, Celery,
  or Docker dependency.

## Database schema (Milestone 1)

Migration: `backend-rust/migrations/20261221000001_init.sql`.

- `workspaces(id, name, created_at)`
- `users(id, workspace_id, email, username, password_hash, role, is_active,
  created_at)` with case-insensitive unique indexes on email and username
- `targets(id, workspace_id, owner_id, name, kind, value, description,
  authz_status, approved_by, approved_at, expires_at, exclusions, created_at,
  updated_at)` with unique `(workspace_id, kind, value)`
- `audit_log(id, workspace_id, actor_id, action, target_id, details,
  created_at)`; no foreign key on `target_id` so audit rows survive deletion

`exclusions` and `details` are JSON stored as `TEXT` so the in-memory store and
PostgreSQL use identical models.

## Planned boundaries (not implemented)

- **Scan orchestrator:** bounded Tokio tasks, concurrency limit, cancellation,
  emergency stop. No Celery/Redis.
- **Scanner adapters:** typed argv arrays, constrained executable paths,
  explicit working directories, timeouts, XML/JSON output, evidence
  redaction. Never shell-string concatenation.
- **PostgreSQL vs Neo4j:** PostgreSQL owns users, targets, approvals, jobs,
  findings, evidence, reports, and audit. Neo4j will own asset/service/
  vulnerability relationships and potential attack paths only. Every graph
  edge must reference evidence in PostgreSQL.
- **AI analysis:** optional, model-independent, rule-based fallback; never
  changes finding status or scope.
