# E06-T04 Container and compose

## Metadata
- **Owner:** not assigned and autopilot agent (run 7); **Branch:** `sandbox/main`
- **Parent Plan:** [06-operations.md](../06-operations.md); master index [README](../README.md)
- **Local Specs & ADRs:** [ADR-001](../../adr/001-stack-and-extraction-model.md) D1, D4, D6
- **Prerequisites:** E00-T03 (done)
- **Status:** ready for review (approved by autopilot for the written parts; the Docker acceptance is host-only)

## Objective
Container image (exists: `Dockerfile`, E00-T03), a compose file with the service and its own PostgreSQL 18 database, health probes, pool settings, and a readiness answer within the probe timeout when the database is down.

## Acceptance Criteria
- [x] `docker-compose.yml` in this repository: `iam-db` (`postgres:18`, database `iam_db`, health check `pg_isready`) and `mnd-iam-api` (built from the `Dockerfile`, waits for a healthy database, required secrets fail compose with a message when unset, no value in the file, no published database port). The workspace-level compose file (outside this repository) can `include` it (confirmed by user decision 2026-12-03; that file is not ours to edit).
- [x] Readiness answers within the probe timeout with the database down: `spring.datasource.hikari.connection-timeout=${IAM_DB_CONNECTION_TIMEOUT_MS:3000}` (was Hikari's 30 s); `ReadinessDatabaseDownTest` (closed port) asserts `503` in under 5 s with the property resolved from `application.properties`.
- [x] PostgreSQL test pool (store-api issue #11): test config `minimum-idle=1`, `idle-timeout=10 s`, so cached contexts do not each hold ten connections; `IAM_DB_POOL_SIZE` (default 10) for production.
- [x] Health probes: `HEALTHCHECK` on `/health/liveness` (existing), `/health/readiness` for the orchestrator.
- [ ] **SKIPPED: host-only:** `docker compose up --build` against an empty database with migrations applied, and `docker build` itself (no Docker in the sandbox). The compose file was not parsed by `docker compose config` either; review it on the host first.

## Session Notes & Progress Ledger
### 2026-12-03 (Session 1, autopilot run 7)
- **Changes:** `docker-compose.yml`, `.dockerignore`, `.env.example` (`IAM_DB_CONNECTION_TIMEOUT_MS`, `IAM_DB_POOL_SIZE`), `application.properties`, test `application.properties`, `ReadinessDatabaseDownTest`.
- **Verified:** `./run.sh test-fast health` 6/0/0. Full structure runs after the pool change are recorded in E06-T05's ledger.
- **Decisions (confirmed by user decision 2026-12-03):** the compose file runs the default profile (the image's `prod` needs an https issuer and secrets, which a local run does not have); a 3 s connection timeout also applies to normal requests waiting for a pool connection.
- **Next:** E06-T05.
- **Verified (host):** PASSED on host `./run.sh verify` at `c58e695` (orchestrator, 2026-12-03): 470 run, 0 failures, 0 errors, 0 skipped (incl. BaselineSchemaPostgresTest on PostgreSQL 18 and V014).
- **Verified (host):** `docker compose -f docker-compose.yml config -q` fails without values by design (IAM_DB_PASSWORD, IAM_TOKEN_DIGEST_KEY, IAM_SIGNING_KEY_ENCRYPTION_KEY required) and passes with dummy values (orchestrator, 2026-12-03). `docker compose up` acceptance stays host-only.
