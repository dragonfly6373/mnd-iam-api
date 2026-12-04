# E07-T06 Notification-api client behind a switch (ADR-009)

## Metadata
- **Owner:** not assigned and autopilot agent (run 23)
- **Branch:** `sandbox/main`
- **Parent Plan:** [07-cutover.md](../07-cutover.md); master index [README](../README.md)
- **Canonical References:** [runbook](../../docs/E07-T06_NOTIFICATION_CLIENT_RUNBOOK.md); request `.rules/input/IAM-REQ-2026-12-04-notification-client.md`
- **Local Specs & ADRs:** [ADR-009](../../adr/009-notification-api-exception-to-d0.md), ADR-003 D0, ADR-007, ADR-008
- **Prerequisites:** E04-T02, E04-T03 (done)
- **Status:** approved (autopilot; the decisions N1-N3 and the retry reading are the user's, 2026-12-04)

## Objective
ADR-009; the client and the two adapters (`PhoneOtpDelivery`, `EmailDelivery`) behind `iam.notification.client.enabled` (default OFF); configuration reference and runbook (audience, JWK export, rotation order). Excluded: flipping the switch, removing the old senders (E08), a verified-email lookup, status-read callers.

## Acceptance Criteria
- [x] ADR-009 approved and indexed (D0 exception, switch, timeouts, retry rule, keys).
- [x] Switch OFF = unchanged behaviour: the old adapters and their tests pass; no new required config (`NotificationApiClientTest` OFF cases; `DevOtpSinkTest`, `EmailDeliveryConfigurationTest`, `SmtpEmailDeliveryTest`, `OtpChallengePostgresTest`, `EmailVerificationPostgresTest`, `PhoneVerificationPostgresTest` green).
- [x] ON without URL or key stops startup; ON builds both adapters named `notification_api`.
- [x] Stub-server tests: 202, 202 `deduplicated:true`, 400/409/413/429 no retry, 401/403 `ALERT` no retry, 5xx retried with the same key and body, bound, slow response, refused connection.
- [x] The code, phone, email and key never appear in a log line or an exception message (`assertNotContains`).
- [x] Audience list form with `store-api,notification-api` tested; JWK export and rotation documented; the rotation gap is reported.

## Session Notes & Progress Ledger
### 2026-12-04 (run 23)
- **Verified:** `./run.sh test mfa -Dtest=NotificationApiClientTest,OtpChallengePostgresTest,EmailVerificationPostgresTest,PhoneVerificationPostgresTest,BoundaryTest` against the scratch PostgreSQL (postgres-db): 45 run, 0 failures. `TokenClaimsCustomizerTest` 6/0. Full suite: not run (scoped per testing plan). Host-only: `./run.sh verify`.
- **Changes:** `mfa.service` `NotificationApiClient`, `NotificationPhoneOtpDelivery`, `NotificationEmailDelivery`, `NotificationClientConfiguration`; default methods on `PhoneOtpDelivery`/`EmailDelivery` carrying the identity id; `EmailVerificationService` prefers `notification_api`; properties and `.env.example`; no migration.
- **ASSUMPTIONS (need user confirmation):** timeouts 1 s connect / 4 s total; no verified-email lookup, so no fallback email (question 3); one template `otp.phone` for every purpose (question 8).
- **Next:** E08 (flip, removal) after the service is released and the user approves.

### 2026-12-04 (run 24, intake)
- **Run 23 verified by the orchestrator:** PASSED on host (scoped gate + ApplicationPostgresTest) at e3f58ca (orchestrator, 2026-12-04): scoped gate 32 run, 0 failures (`logs/host-gate-iam-scoped-e3f58ca.log`); ApplicationPostgresTest 6/0 (`logs/host-gate-iam-apppg-e3f58ca.log`). `main` = `sandbox/main` = `e3f58ca`.
- **User decision (run-23 answers, items 1-3, all option a):** build a verified-email lookup for the phone-OTP fallback; no hold gate for rotation (runbook step only); build a startup guard against legacy SMTP with the switch ON. Timeouts, audience name `notification-api`, and the single `otp.phone` template stay ASSUMPTIONs.

### 2026-12-04 (run 24, verified-email lookup, user decision item 1)
- **Changes:** `EmailVerificationRepository.findLatestVerifiedEmail` (latest non-deleted verified `auth_verification` email row; no new data store, no migration); `PhoneOtpDelivery.usesVerifiedEmail()` (default `false`, `true` only in `NotificationPhoneOtpDelivery`); `OtpChallengeService` reads the address in the issuing transaction only for such an adapter and passes it to the five-argument `send`; no fallback email when none is verified. The address is never logged (`Prepared.toString` omits it). Switch OFF: no lookup, behaviour unchanged.
- **Verified:** `./run.sh test mfa -Dtest=OtpVerifiedEmailPostgresTest,OtpChallengePostgresTest,NotificationApiClientTest,BoundaryTest` against postgres-db scratch: 39 run, 0 failures, 0 skipped (new `OtpVerifiedEmailPostgresTest`: verified / unverified / deleted / none / latest-wins and other identity / only the notification adapter asks; `assertNotContains` on the address). Full suite: not run (scoped per testing plan).

### 2026-12-04 (run 24, startup guard, user decision item 3)
- **Changes:** `NotificationClientConfiguration.notificationClientStartupGuard`: with the switch ON and `iam.smtp.host` (`IAM_SMTP_HOST`) non-blank, startup fails (`CRITICAL config.startup.failed reason=legacySmtpConfigured setting=iam.smtp.host`; the exception and log name the variable, never a value). "Legacy SMTP configured" = the host only: it alone creates `SmtpEmailDelivery`; port, credentials, and `IAM_VERIFICATION_FROM` do nothing without it (my reading, not a product choice). Switch OFF: no change (no guard bean).
- **Verified:** `./run.sh test-fast mfa -Dtest=NotificationApiClientTest,BoundaryTest`: 26 run, 0 failures (3 new cases: host set refuses and the secret-looking host is not in a log or message; leftover port/username without host starts; OFF ignores the host). Full suite: not run (scoped per testing plan).

### 2026-12-04 (run 24, docs and markers)
- **Changes:** runbook sections 2 (unset `IAM_SMTP_HOST`), 5 (rotation: raise publish-ahead, export JWKS after publication, update `NOTIFICATION_JWT_JWK_SET` before the period ends; no hold gate), 6; ADR-009 consequences bullet updated (the markers for questions 1-3 are now "CONFIRMED by user decision 2026-12-04"); CLAUDE.md notification bullet; answer addendum `/contracts/notification-notes/IAM-ANSWER-2026-12-04-notification-client-addendum.md` (run-23 answer file untouched).
- **Still ASSUMPTION:** timeouts 1 s / 4 s (runbook section 1), audience name `notification-api`, one `otp.phone` template for every purpose. *(Superseded 2026-12-04, run 25: all three CONFIRMED by user decision (Q14).)*
- **Host-only:** `./run.sh verify` (the orchestrator).

### 2026-12-04 (run 25, evidence and intake)
- **Run 24 verified by the orchestrator:** PASSED on host (scoped gate + ApplicationPostgresTest/BaselineSchemaPostgresTest + OTP Postgres tests) at 2035358 (orchestrator, 2026-12-04): scoped gate 32 run, 0 failures (`logs/host-gate-iam-scoped-2035358.log`); ApplicationPostgresTest/BaselineSchemaPostgresTest 18/0; OTP/verification tests incl. `OtpChallengePostgresTest` 25/0 (run by hand). `main` = `sandbox/main` = `2035358`.
- **User decisions:** Q11 the startup guard checks only `iam.smtp.host`: CONFIRMED by user decision 2026-12-04 (Q11). Q12 in-place ADR-009 correction ACCEPTED, no superseding ADR (Q12). Q14 timeouts `PT1S`/`PT4S`, audience `notification-api`, one `otp.phone` template: CONFIRMED by user decision 2026-12-04 (Q14). Q13 and the gateway items are store-side (information). Docs and markers only; no code change; tests: not run (docs-only).
