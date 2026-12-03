# E06-T01 Configuration and secrets

## Metadata
- **Owner:** not assigned and autopilot agent
- **Branch:** sandbox/main
- **Parent Plan:** [06-operations](../06-operations.md); master index [README](../README.md)
- **Canonical References:** store-api SAD §14 issue #7 (reference snapshot); [drift inventory](../../docs/STORE_API_IAM_DRIFT_2026-12-02.md)
- **Prerequisites:** E00-T03 (approved)
- **Status:** approved (autopilot run 6)

## Objective
Every required secret is validated at startup, not at request time; a missing or short secret fails startup with an `ERROR` naming the variable, never the value. Excluded: Zalo OA credentials (the adapter is not built), Apple secrets (E03-T12).

## Acceptance Criteria
- [x] `common.config.startup.StartupConfigurationVerifier`: `IAM_MFA_ENCRYPTION_SECRET` and `IAM_VERIFICATION_CODE_HMAC_SECRET` at least 32 UTF-8 bytes (set but short stops startup in every profile; blank stops `prod`, `WARNING config.startup.degraded` elsewhere); `IAM_DB_PASSWORD` required with `prod`. All problems reported at once, `ERROR config.startup.problem`, then `CRITICAL config.startup.failed`. `StartupConfigurationVerifierTest` 5/0 (variable named, value never logged, asserted).
- [x] `UpstreamProviderGuard` (authentication): with `prod` an upstream registration without a `client-secret` stops startup (Spring would otherwise register a "none" client). Test added; `authentication` 43/0.
- [x] Already owned and tested elsewhere: issuer (E03-T01), token digest key (E03-T01), signing-key encryption key (E03-T02), CORS origins (E03-T04), dev OTP sink refused with `prod` (E04-T02), `login-test` client and `mock` provider refused with `prod` (E03-T09, ADR-002 D4). `.env.example` comments updated (names only).
- [x] Logging asserted with `LogCapture`; no secret value in any message.

## Session Notes & Progress Ledger
### 2026-12-03 (Session 1, autopilot run 6)
- **Verified:** `./run.sh test-fast common`; `./run.sh test authentication` and `-Dtest='ApplicationPostgresTest,*Startup*'` on scratch `app_test` (PostgreSQL 16): 43/0 and 27/0. `./run.sh verify`: SKIPPED: host-only.
- **Decisions (confirmed by user decision 2026-12-03):** a blank MFA or OTP secret is a `WARNING` outside `prod` (developers can run without MFA; the features answer `503`) instead of a startup failure, because every test and dev context starts without some of them; a short one always fails. The 32-byte minimum is the existing engines' own.
- **Next:** E06-T02.

- **Host verify:** PASSED on host `./run.sh verify` at 659c23e (orchestrator, 2026-12-03): 462 run, 0 failures, 0 errors, 0 skipped (incl. BaselineSchemaPostgresTest on PostgreSQL 18).
