# E06-T05 Security review and load test

## Metadata
- **Owner:** not assigned and autopilot agent (run 7); **Branch:** `sandbox/main`
- **Parent Plan:** [06-operations.md](../06-operations.md); master index [README](../README.md)
- **Canonical References:** [review](../../docs/E06-T05_SECURITY_REVIEW_2026-12-03.md); CONTEXT §1
- **Prerequisites:** E03-T07 (done)
- **Status:** security review ready for review; load test DEFERRED

## Acceptance Criteria
- [x] Review of token, key, and secret handling against CONTEXT §1; findings F1-F6 in the review document and tracked to decisions or tasks (F2 fixed here; F1 needs a deployment/trust decision from the user).
- [ ] Load test of the token and JWKS endpoints with numbers and environment. **DEFERRED: load test (resource check: MemAvailable=3437896 kB, SwapFree=5352 kB, nproc=12, loadavg 7.66, free disk 350G; load above 0.6 x nproc and no load tool installed).** Unticked on purpose; it does not count as passing.

## Session Notes & Progress Ledger
### 2026-12-03 (Session 1, autopilot run 7)
- **Changes:** the review document; redacting `toString` on `OtpChallengeService.Prepared` and `ApiKeyService.Parsed`.
- **Verified:** see the final full-structure run recorded below.
- **Next:** the user's decision on F1 (`server.forward-headers-strategy`); the load test on the host.
- **Verified (scratch `app_test`, PostgreSQL 16) after all run-7 changes:** architecture 7, common 35, health 6, authentication 43, identity 14, mfa 52, apikey 19, sso 206, rbac 72, all 0 failures; `migration` 10 SKIPPED: host-only (`BaselineSchemaPostgresTest` needs Docker). `./run.sh verify` (PostgreSQL 18): SKIPPED: host-only.
- **Verified (host):** PASSED on host `./run.sh verify` at `c58e695` (orchestrator, 2026-12-03): 470 run, 0 failures, 0 errors, 0 skipped (incl. BaselineSchemaPostgresTest on PostgreSQL 18 and V014).
- **Deferred:** load test stays host-only. F1 (forward headers) approved by user decision 2026-12-03; implemented in run 8.

### 2026-12-03 (Session 2, autopilot run 8) — F1 implemented (user decision 2026-12-03)
- **Done:** `common.config.proxy.TrustedProxyForwardedHeaderFilter` + `TrustedProxyConfiguration`; `server.forward-headers-strategy=framework`, `iam.proxy.trusted-addresses` (`IAM_TRUSTED_PROXIES`, empty default, loopback with dev). Tests: filter unit tests 7; `ProxyTrust{Untrusted,Trusted}PostgresTest` (spoofed header ignored / honoured, over HTTP). Verified: test-fast 204/0, authentication 43/0 and the two new tests plus ApplicationPostgresTest on scratch PostgreSQL 16; host verify pending (orchestrator).

### 2026-12-03 (autopilot run 9) — host evidence
- **Verified (host):** PASSED on host `./run.sh verify` at `91b7bfc` (orchestrator, 2026-12-03): 495 run, 0 failures, 0 errors, 0 skipped (incl. BaselineSchemaPostgresTest on PostgreSQL 18 and the two proxy HTTP tests).
