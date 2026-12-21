# Autonomous AI Red Team Platform

A Rust-based security assessment platform for systems that the operator owns or
is explicitly authorized to assess.

**Current status — Milestone 2:** authenticated Rust API, PostgreSQL persistence,
workspace-scoped roles, target registration, scope approval, an audit trail, and a
scope-gated Nmap discovery adapter are implemented and tested. ZAP/API assessment,
finding validation, CVSS, AI analysis, Neo4j attack graph, reporting, and the new
React dashboard are **not implemented yet**. See [`docs/ASSESSMENT.md`](docs/ASSESSMENT.md)
for the gap analysis and roadmap.

> The original Python/FastAPI + React prototype remains in `backend/` and
> `frontend/` for reference only. It is not used by the Rust backend. Do not
> run the two together expecting them to interoperate.

## What works now

- **Authentication:** Argon2id password hashing, HS256 bearer tokens (30 min
  default), login lockout, `deny_unknown_fields` request DTOs.
- **Authorization:** roles `admin`, `security_lead`, `analyst`, `viewer`;
  workspace isolation on every target and audit query; owner/admin/lead checks
  for target changes; separation of duties on scope approval.
- **Targets and scope:** domain, IP, CIDR, and URL targets; canonical
  validation; exclusions; pending → approved/rejected workflow; scope preview
  with machine-readable block reasons; approval expires; changing scope resets
  approval to pending.
- **Audit:** register, login success/failure, user provisioning, target
  create/update/delete, scope approval/rejection, and scope reset.
- **Storage:** PostgreSQL through SQLx migrations (default when `DATABASE_URL`
  is set); an in-memory store exists only for tests and explicit local
  development.
- **No scan endpoints exist yet.** Scope enforcement is proven before any
  scanner adapter is added.

## Quick start

Requirements: stable Rust (≥ 1.75), PostgreSQL 18 optional for persistence,
and no Docker.

```sh
cd backend-rust
export DATABASE_URL='postgres://USER:PASSWORD@127.0.0.1:5432/redteam'
export STORE=postgres
export APP_ENV=dev
export JWT_SECRET="$(openssl rand -hex 32)"
export BIND_ADDR=127.0.0.1:8080

cargo run -- migrate       # apply SQLx migrations
cargo run -- serve         # start the API (same as `cargo run`)
```

Development without PostgreSQL:

```sh
STORE=memory APP_ENV=dev JWT_SECRET="$(openssl rand -hex 32)" cargo run
```

The in-memory store loses all data on restart and is refused in `prod`.

Check the effective configuration without secrets:

```sh
cargo run -- check-config
```

## First-use flow

The first registration creates a workspace and an `admin` user. After that,
public registration is closed by default (`ALLOW_OPEN_REGISTRATION=false`);
an admin provisions `security_lead`, `analyst`, and `viewer` users.

```sh
# 1. Bootstrap admin
curl -sS -X POST http://127.0.0.1:8080/api/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@lab.example.com","username":"alice",
       "password":"Str0ng-and-unique-pw-42","workspace_name":"Lab One"}'

# 2. Login
TOKEN=$(curl -sS -X POST http://127.0.0.1:8080/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"identifier":"alice","password":"Str0ng-and-unique-pw-42"}' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["access_token"])')

# 3. Register a target (starts pending, not scannable)
curl -sS -X POST http://127.0.0.1:8080/api/v1/targets \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"Lab Web","kind":"domain","value":"example.com"}'
```

## Verification

```sh
cd backend-rust
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
```

Last verified on the Kali VM: 17 tests passed (11 unit + 6 HTTP integration).
The PostgreSQL path was also verified live against a temporary user-owned
PostgreSQL 18 instance; see [`docs/TESTING.md`](docs/TESTING.md).

## Repository layout

```
backend-rust/        Rust backend (implemented, Milestone 1)
  migrations/        SQLx PostgreSQL DDL
  src/               config, error, models, auth, scope, store, store_pg,
                     audit, handlers
  tests/api.rs       HTTP integration tests
docs/                assessment, architecture, API, security, scope, testing
backend/             legacy Python/FastAPI prototype (reference only)
frontend/            legacy React prototype (reference only)
```

## Security model

- Every target starts `pending` and is not scannable until a different
  `admin` or `security_lead` approves it with an expiry.
- Changing the target value, kind, or exclusions cancels the approval.
- Active exclusions and expired approvals block scannability.
- Workspace isolation is enforced in the storage layer; cross-workspace
  target access returns `404`.
- No scanner execution exists yet, so there is no path to bypass scope.
- Secrets come from environment variables only and are never serialized.
- See [`docs/SECURITY.md`](docs/SECURITY.md) and
  [`docs/SCOPE-POLICY.md`](docs/SCOPE-POLICY.md).

## Documentation

- [`docs/ASSESSMENT.md`](docs/ASSESSMENT.md) — repository inspection,
  environment, gap analysis, roadmap, approvals
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — backend module design
- [`docs/API.md`](docs/API.md) — implemented endpoints and examples
- [`docs/SECURITY.md`](docs/SECURITY.md) — controls and limitations
- [`docs/SCOPE-POLICY.md`](docs/SCOPE-POLICY.md) — target and scope rules
- [`docs/TESTING.md`](docs/TESTING.md) — test commands and live evidence

## Roadmap (not yet implemented)

1. Nmap adapter with typed argv, allowlist enforcement, XML parsing,
   timeouts, and cancellation.
2. OWASP ZAP adapter (passive baseline first; active scans need separate
   approval; headless and on-demand due to the 2.9 GiB RAM limit).
3. API assessment, finding validation, CVSS v4, rule-based AI fallback,
   Neo4j attack graph (deferred/external), reporting, and the 18-page React
   dashboard.
4. Full documentation set and per-phase live test evidence.

## License

The legacy repository README declared MIT, but no `LICENSE` file is present in
the repository yet.
