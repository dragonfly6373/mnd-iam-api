# E06-T03 Rate limits and abuse controls

## Metadata
- **Owner:** not assigned and autopilot agent (run 7)
- **Branch:** `sandbox/main`
- **Parent Plan:** [06-operations.md](../06-operations.md); master index [README](../README.md)
- **Canonical References:** [ADR-001](../../adr/001-stack-and-extraction-model.md) D17 (rate limits in PostgreSQL)
- **Local Specs & ADRs:** ADR-001
- **Prerequisites:** E03-T03 (done)
- **Status:** approved (autopilot, user decision 2026-12-02)

## Objective
PostgreSQL-backed per-address limits on the abuse-prone endpoints, in `common.ratelimit`. Lockout semantics stay with the engines that own them (TOTP five failures / 15 minutes, OTP send limits). Exclusions: per-identity limits, per-client limits on the token endpoint, a proxy-aware address (left to the deployment).

## Acceptance Criteria
- [x] Limits hold under concurrency across two instances sharing one database: `RateLimitPostgresTest` (two limiters on one database, 8 threads, 80 hits, limit 25 → exactly 25 admitted; one atomic upsert per hit, window from the database clock).
- [x] Rate-limit hits are `WARNING`: `ratelimit.exceeded rule=… subject=<digest>` (first rejection per window; asserted in `RateLimitFilterTest` and over HTTP); the address is never logged or stored (digest only; asserted).
- [x] Rules (`RateLimitConfiguration`): `token` (POST `/oauth2/token`, `/oauth2/revoke`, 120/min, OAuth error body), `sign-in` (GET `/oauth2/authorization/*`, `/login/oauth2/code/*`, 30/min), `login-steps` (POST `/login/mfa`, `/login/device[/send]`, 30/min), `auth-api` (POST/PUT/DELETE `/auth/**`, 30/min); tunable with `iam.rate-limit.<rule>.limit|window`; `iam.rate-limit.enabled=false` turns it off (tests). `429` with `Retry-After`.
- [x] Migration `V014` (`rate_limit_window`), in `ApplicationPostgresTest`'s list; `RateLimitSweepJob` purges windows older than a day.
- [x] A database failure lets the request through with `WARNING ratelimit.unavailable` (unit test).

## Session Notes & Progress Ledger
### 2026-12-03 (Session 1, autopilot run 7)
- **Changes:** `common.ratelimit.{RateLimiter, RateLimitRule, RateLimitFilter, RateLimitConfiguration, RateLimitSweepJob}`, `V014__rate_limit_windows.sql`, test config `iam.rate-limit.enabled=false`.
- **Verified (scratch `app_test`, PostgreSQL 16):** `RateLimit*Test,ApplicationPostgresTest` 12/0/0; structures architecture 7, common 35, authentication 43, mfa 52, sso 206, rbac 72, all 0 failures. `./run.sh verify` (PostgreSQL 18): SKIPPED: host-only.
- **Decisions (confirmed by user decision 2026-12-03):** (1) the default numbers (120/30/30/30 per minute per address) are my choice; (2) fail-open when the database cannot count; (3) the `429` bodies: OAuth `temporarily_unavailable` for token/revoke (RFC 6749 has no 429 error), envelope code `DOMAIN_CONFLICT` elsewhere (store-api's `TooManyRequestsException` code); (4) the address is `getRemoteAddr()`: behind a proxy the deployment must set `server.forward-headers-strategy` or all callers share one counter; (5) fixed windows (a burst can double at a window edge).
- **Next:** E06-T04.
- **Verified (host):** PASSED on host `./run.sh verify` at `c58e695` (orchestrator, 2026-12-03): 470 run, 0 failures, 0 errors, 0 skipped (incl. BaselineSchemaPostgresTest on PostgreSQL 18 and V014).
