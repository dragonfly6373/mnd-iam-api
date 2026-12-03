# Epic 06: Operations and Hardening

**Status:** CONFIRMED (2026-11-20, by the user through E00-T04) from the [extraction plan](../plans/iam-sso-extraction-plan.md) and [ADR-001](../adr/001-stack-and-extraction-model.md).

## Scope

Cross-cutting work that runs beside E01–E05: configuration and secrets, the error model, abuse controls, deployment, and a security review. It also records whether each source known issue (SAD §14) is kept or fixed here. Master index: [README](README.md).

**Excluded:** production infrastructure outside this repository's container and compose definitions.

**Source evidence:** [IAM SAD](../reference/mnd-store-api/docs/02-1_SAD_IAM_Management.md) §14 issues #7, #8, #10, #11; §15 logging.

## Tasks

- [x] **E06-T01: Configuration and secrets.** **Done and approved** (autopilot run 6, [brief](completed/E06-T01-configuration-and-secrets.md)). Original text: Every required secret (signing-key encryption, MFA encryption, verification HMAC, database, upstream provider secrets, Zalo OA) validated at startup, not at request time (fixes source issue #7); `.env.example` with names only. **Acceptance:** a missing or short secret fails startup with an `ERROR` naming the variable, never its value. Needs E00-T03.
- [x] **E06-T02: Error model.** **Done and approved** (autopilot run 6, [brief](completed/E06-T02-error-model.md)). Original text: API envelope; distinct error codes for `401` and `403` (fixes source issue #8); OAuth2 endpoints keep RFC 6749 error bodies. **Acceptance:** contract tests for each code. Needs E00-T03.
- [x] **E06-T03: Rate limits and abuse controls.** **Done and approved** (autopilot run 7, [brief](completed/E06-T03-rate-limits.md)). Original text: PostgreSQL-backed limits for sign-in, token, OTP, and verification endpoints (OD4-A); lockout semantics. **Acceptance:** limits hold under concurrency across two instances sharing one database; rate-limit hits are `WARNING`. Needs E03-T03.
- [x] **E06-T04: Container and compose.** **Written and approved; `docker compose up` is host-only** (autopilot run 7, [brief](completed/E06-T04-container-and-compose.md)). Original text: Container image; a service and its own PostgreSQL 18 database in the workspace `docker-compose.yml` (currently empty; ADR-001 D6); health probes; PostgreSQL test pool sized to avoid source issue #11; readiness answers within the probe timeout when the database is down (the scaffold waits for Hikari's default 30 s connection timeout, E00-T03 ledger). **Acceptance:** `docker compose up` starts the service against an empty database and migrations apply. Needs E00-T03.
- [ ] **E06-T05: Security review and load test.** **Review done (autopilot run 7, [brief](completed/E06-T05-security-review-and-load-test.md)); load test DEFERRED (host).** Original text: Review of token, key, and secret handling against CONTEXT §1; load test of the token and JWKS endpoints; record results. **Acceptance:** findings tracked to tasks; load-test numbers recorded with the environment. Needs E03-T07.

## Verification Gates

- **Exit:** each SAD §14 issue marked kept or fixed with its task; startup validation and error-code tests pass.

## Session Notes

- **2026-11-20:** epic drafted from the extraction plan. Not started.
- **2026-11-20:** E00-T04 review against ADR-001: E06-T04 names PostgreSQL 18.
- **2026-11-20:** roadmap confirmed by the user (E00-T04). No task activated.
- **Amendment (2026-12-02):** E06-T01 also covers `iam.cors.allowed-origins` (empty by default), `iam.self-registration.enabled` (`false`), `iam.otp.local-sink.enabled` (`false`, refused with `prod`); see the [drift inventory](../docs/STORE_API_IAM_DRIFT_2026-12-02.md).
