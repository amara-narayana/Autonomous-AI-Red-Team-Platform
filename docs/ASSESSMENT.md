# Repository, Environment & Migration Assessment

_Produced 2026-12-21 on the Kali VM before any code changes (Milestone 1 inspection, §5/§27 of the project brief). All measurements below were taken on this machine; nothing here is assumed._

## 1. Existing repository report

- Remote: `github.com/amara-narayana/Autonomous-AI-Red-Team-Platform`, default branch `main`, HEAD `af03c46` (merge of PR #1). History: 4 commits (`7909b31`, `fb6c4de`, `bad71cd`, `8041e6f`, merge `af03c46`). Branch `project-prototype-completion-eb3be` exists remotely.
- Local state at inspection: **no clone existed** on this VM. The repository was cloned read-only into `~/Autonomous-AI-Red-Team-Platform` for inspection; working tree clean on `main`.
- Contents (2,218 lines total, no tests):

  | Area | What exists |
  |---|---|
  | `backend/` | Python FastAPI app (~800 LOC): `auth.py`, `targets.py`, `scans.py`, `vulnerabilities.py`, SQLAlchemy models, Celery+nmap/nikto tasks, Dockerfile, pinned 2023 `requirements.txt` |
  | `frontend/` | React 18 + TS + Vite (~1,100 LOC): Dashboard/Targets/Scans/Vulnerabilities pages, axios services, react-query. Inline styles; no Tailwind |
  | README | Describes Docker Compose, `scanners/`, `database/init.sql`, frontend Dockerfile, LICENSE — **none of which exist** in the repo |
  | `.gitignore` | Starts with a literal ` ``` ` fence line (malformed first line) |

## 2. Existing implementation assessment (verified by reading every file)

Severity-ordered findings. These are properties of the legacy code, not allegations:

1. **Authentication is fake.** `auth.py` issues `fake_token_for_{username}`; `get_current_user` accepts any token with that prefix and returns `None` otherwise (no error). There is no JWT despite `python-jose` being a dependency, no expiry, no revocation.
2. **Most endpoints are unauthenticated.** `GET/PUT/DELETE` on targets, scans, vulnerabilities take no user dependency at all; only `POST` creates depend on `get_current_user`, which can be `None`, after which `current_user.id` would fail. There are no roles, no workspace isolation, no ownership checks.
3. **Hardcoded secrets.** `config.py` defaults: `SECRET_KEY="your-secret-key-change-in-production"`, `POSTGRES_PASSWORD="redteam_password"`. CORS is `allow_origins=["*"]` with credentials. Tables are created via `Base.metadata.create_all` at import (no migrations).
4. **Unscoped scanner execution.** Creating a scan immediately dispatches Celery tasks running `nmap -sV -oX - {host}` / `nikto -h {url}` where `host` is derived from the user-supplied URL by string replacement — no allowlist, no scope/approval, no expiry, no rate limit, no audit, and a leading-dash host could be interpreted as a flag. This violates the platform's own security model.
5. **Fabricated findings.** `process_scan_results` inserts a "Web Server Misconfiguration Detected" vulnerability for *every* nikto scan regardless of output. The vulnerabilities API also accepts arbitrary client-supplied severity/CVSS with no evidence requirement. (Exactly what the brief forbids.)
6. **Frontend is not wired to auth.** `App.tsx` has no login route; `services/api.ts` reads a `token` from localStorage that nothing ever sets. Dashboard counts are computed from API data (not hardcoded), but types mismatch the backend (`Vulnerability.status` does not exist server-side).
7. **No tests, no CI, no migrations, no audit log, no scope model, no cancellation.**

**Disposition:** the Python/React prototype is preserved intact (`backend/`, `frontend/` untouched) as historical reference. It is not a working implementation of the brief (fake auth, fabricated findings), so the Rust backend is built alongside it in `backend-rust/` rather than deleting it. The legacy frontend is **not** compatible with the new Rust API and is scheduled for rewrite in Phase 12; do not run the two together expecting them to interoperate.

## 3. Missing functionality (gap vs. brief)

Everything in brief §6 A–N except a basic CRUD skeleton: real authentication/RBAC, scope enforcement & approvals, audit trail, controlled Nmap/ZAP adapters, API assessment, finding validation/CVSS, AI subsystem (with rule-based fallback), Neo4j attack graph, reporting (HTML/PDF/JSON), the 18-page React dashboard, tests, and the full documentation set. Milestone 1 (below) closes only the backend foundation slice of this gap.

## 4. Environment & resource feasibility (measured)

| Item | Measured value |
|---|---|
| OS | Kali GNU/Linux Rolling 2026.4, kernel 7.2.15+kali-amd64, hostname `amar` |
| CPU | 2 vCPUs |
| RAM | 2.9 GiB total, ~1.8 GiB available at inspection (OpenCode + desktop running; load avg 3.8 initially) |
| Disk | 47 GiB volume, **19 GiB free** (58% used) |
| Rust | rustc/cargo 1.100.1, clippy, rustfmt, rust-analyzer present |
| Node | v24.22.2, npm 12.2.2; npm registry reachable |
| PostgreSQL | **18.7 server installed, cluster `18/main` exists but is DOWN** (nothing on 5432). Client tools present |
| Neo4j | **Not installed** (only `python3-neo4j` client library). No `neo4j` binary/service |
| Nmap | 7.991 installed |
| OWASP ZAP | **Not installed** — only a Kali menu entry and `python3-zapv2` client; no `zaproxy` binary/JAR found |
| Java | OpenJDK 25.0.5 |
| Docker | Not installed (not required by design) |
| Wazuh | `wazuh-agent` **active** — left untouched, per brief |
| Cargo cache | 63 crates pre-cached (tokio/serde/clap/chrono/tracing…). crates.io **is** reachable: an Axum+SQLx probe fetched in ~40 s and compiled in ~80 s with `CARGO_BUILD_JOBS=2`, no OOM, ~1.5 GiB still available afterwards |

Feasibility conclusions:

- **Rust backend + Vite dev server + tuned PostgreSQL can coexist** if builds are capped at 2 jobs, PostgreSQL gets a conservative config (~128–256 MiB `shared_buffers`, few connections — the backend pools 5), and nothing else heavy runs alongside.
- **Neo4j and ZAP must not run concurrently with the rest on 2.9 GiB.** A JVM heap for either is typically ≥1 GiB before doing work. Plan (brief §2/§22): Neo4j deferred/external; ZAP on-demand headless, stopped when idle. Both require operator approval to install/start (brief §26) and are **absent today**.
- Release-profile builds with `debug=0` (set in `backend-rust/Cargo.toml`) reduce link memory; expect multi-minute cold builds, fast incremental ones.
- SQLite CLI exists on the system, but the design uses PostgreSQL (brief) with an in-memory store for tests/dev only — no second SQL dialect to maintain.

## 5. Security & authorization design (Milestone 1)

- **No scan without scope:** targets are created `pending`; only `admin`/`security_lead` may approve, never the target's owner (separation of duties); approval requires an explicit expiry (≤366 days). Editing kind/value/exclusions resets approval to `pending`. `scope-preview` shows the exact canonical value, exclusions, and machine-readable block reasons (`scope_not_approved`, `scope_expired`, `excluded_by_active_exclusion`, …). There is no scan endpoint yet, so there is nothing to bypass.
- **Authn:** Argon2id (19 MiB/t=2/p=1) password hashing; HS256 bearer tokens with pinned header (no `alg` negotiation), constant-time MAC comparison, `exp`/`iat` checks, 30-min default TTL. The DB record is authoritative after verification (role/workspace/`is_active` reloaded per request).
- **Authz:** roles `admin > security_lead > analyst > viewer`; every target query is workspace-scoped in the store layer (there is no unscoped getter); cross-workspace access returns 404. Viewers are read-only. Only the target owner or an `admin`/`security_lead` may edit a target; only the owner or an `admin` may delete it. First-user bootstrap registers a workspace admin; after that, admins provision users (`ALLOW_OPEN_REGISTRATION=false` default, forbidden in prod).
- **Abuse controls:** per-identifier login lockout (5 failures → 15 min, 429), 64 KiB body limit, explicit-origin CORS (wildcard rejected in config), loopback bind by default, prod refuses placeholder/short secrets, in-memory store, and open registration.
- **Audit:** register/login success+failure/provision/target lifecycle/approvals/deletes are recorded with actor, workspace, action, target id; details deliberately exclude target values, passwords, and tokens. Audit reads require admin/lead.
- **Secrets:** env-only (`DATABASE_URL`, `JWT_SECRET ≥32` chars in prod), redacted in logs/`check-config`, never serialised. No `.env` committed; `.gitignore` extended for Rust/env/scan artefacts.

Open limitations (honest list): audit writes are not transactional with the primary mutation yet; login lockout is per-process memory (multi-instance needs a shared limiter); registration form-validation does syn
tactic checks only — DNS resolution/re-validation belongs to a future scanner adapter at execution time; TLS must be terminated by a reverse proxy in front of the loopback bind for any non-lab use.

## 6. Dependency plan (Milestone 1)

Kept minimal for build weight on this VM; each line earns its place: `axum 0.8` + `tokio 1` + `tower-http(cors)`, `serde/serde_json`, `sqlx 0.8` (PostgreSQL, runtime queries so tests need no DB), `async-trait`, `argon2`, `hmac`/`sha2`/`base64` (pinned HS256), `uuid`, `chrono`, `ipnet` (CIDR correctness), `clap`, `thiserror`/`anyhow`, `tracing`/`tracing-subscriber`. Deliberately **excluded**: the `url` crate (pulls ICU/IDNA data — a strict hand-rolled URL validator covers Milestone 1's needs with unit tests), `validator` (domain rules live in `scope.rs`), Docker/Redis/Celery (removed from the target architecture; jobs will be bounded in-process Tokio tasks), and any AI/graph/reporting crates until their phases.

## 7. Migration architecture & roadmap

```
backend/         legacy Python prototype  (preserved, not deleted, not run)
frontend/        legacy React prototype   (preserved; rewrite scheduled Phase 12)
backend-rust/    Rust backend (this milestone)
  migrations/    PostgreSQL DDL (SQLx migrations)
  src/           config, error, models, scope, auth, store, store_pg, audit, handlers
docs/            ASSESSMENT (this), ARCHITECTURE, API, SECURITY, TESTING, README updates
```

| Phase | Deliverable | Status |
|---|---|---|
| 1 | Rust backend foundation: config, PostgreSQL store, health | ✅ code complete; PG path verified live against a temporary user-owned cluster (see §10 and docs/TESTING.md) |
| 2 | AuthN/AuthZ: Argon2id, HS256, RBAC, workspace isolation, owner checks, lockout, audit | ✅ implemented + tested (in-memory and live PostgreSQL) |
| 3 | Target & scope management: kinds, exclusions, approval workflow, preview | ✅ implemented + tested |
| 4 | Nmap adapter (allowlist-only, XML, timeouts/cancel) | ⏳ gated on §8 approval + scope tests on PG |
| 5–6 | ZAP adapter (passive first) / API assessment | ⏳ ZAP not installed — approval + install needed; on-demand only |
| 7–8 | Finding validation engine / AI subsystem (optional, rule-based fallback) | ⏳ |
| 9/11 | Neo4j attack graph & path analysis | ⏳ Neo4j not installed — deferred/external per resource report |
| 10 | CVSS v4 risk engine | ⏳ (never fabricated; evidence-gated) |
| 12 | React dashboard rewrite (18 pages, real API data) | ⏳ |
| 13–15 | Reporting (HTML/PDF/JSON), hardening, full test evidence | ⏳ docs created per-phase as features land, not as empty stubs |

## 8. Approvals required before proceeding (brief §26) — nothing below was done autonomously

1. **Start the system PostgreSQL 18 cluster** (and create the app database/role) if persistent local deployment is wanted. The cluster is still down and was not changed. The `PgStore` path itself was verified separately on a temporary user-owned PostgreSQL 18 cluster (see §10); no sudo or system service change was used.
2. **Install OWASP ZAP and Neo4j** if/when Phases 5/9 are scheduled (system packages + JVM services; resource assessment above says run them on-demand or externally, never alongside everything else).
3. **Any network scan** (even loopback/lab) and any fuzzing/active testing — gated additionally by approved scope in the product itself.
4. **Pushing** the `dev/rust-foundation` branch to GitHub (work is committed locally only).

## 9. Proposed migration architecture (target state, for the roadmap above)

Bounded Tokio job runners replace Celery/Redis (one less resident service on a 2.9 GiB VM); Nmap/ZAP run as constrained subprocesses with argv arrays (never shell strings), timeouts, and cancellation, only for approved, unexpired, non-excluded targets; PostgreSQL is the system of record, Neo4j stores only graph relationships (hosts/services/vulns/paths) with evidence references back to PG; findings carry scanner evidence + confidence and are never promoted by AI opinion; CVSS is stored with vector/source only when metrics are evidenced. Each phase lands with tests run on authorised lab targets only.

## 10. Milestone 1 verification (2026-12-21)

- `cargo fmt --all -- --check`: passed.
- `cargo clippy --all-targets -- -D warnings`: passed (after fixing four style lints and correcting the `tracing-subscriber` dependency from 0.1 to 0.3).
- `cargo test --workspace`: 17 passed, 0 failed (11 unit + 6 HTTP integration against the in-memory store).
- Live PostgreSQL 18.7 verification with a temporary user-owned cluster on loopback port 55432 (no sudo, no system service change): migrations applied; register → login → provision analyst/security lead → create target → pending preview → analyst approval denied (403) → security lead approval → scannable preview → value change resets to pending → audit returned redacted lifecycle records. Direct SQL confirmed 1 workspace, 3 users, 1 target, and 9 audit rows persisted. The temporary cluster and data were removed after the test.
- The owner-edit rule was added after code review: a non-owner analyst attempting to change another analyst's target receives 403 (covered in the integration test).
- Detailed commands and observations: `docs/TESTING.md`; API, architecture, security, and scope documents are in `docs/`.
- No scanner execution was performed or implemented. Nothing was pushed to GitHub.
