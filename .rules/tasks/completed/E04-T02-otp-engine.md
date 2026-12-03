# E04-T02 OTP Engine (stub delivery adapter, outbox)

## Metadata
- **Owner:** not assigned and Claude (autopilot run 4)
- **Branch:** sandbox/main
- **Parent Plan:** [04-mfa-otp-step-up](../04-mfa-otp-step-up.md); master index [README](../README.md)
- **Canonical References:** store-api SAD §9, §9.1 and ADR-029 (reference copies under `.rules/reference/mnd-store-api/`)
- **Local Specs & ADRs:** [ADR-001](../../adr/001-stack-and-extraction-model.md) D17 (database outbox, no broker)
- **Source evidence (read-only, named by this brief):** `../mnd-store-api` `modules/iam/service/OtpChallengeService.java`, `VerificationCodes.java`, `PostgresPhoneSendLock.java`, `PhoneOtpDelivery.java`, `repository/AuthOtpChallengeRepository.java`
- **Prerequisites:** E01-T02, E00-T03 (done)
- **Status:** approved (autopilot run 4, user decision 2026-12-02: E04-T02 = YES, stub / dev sink adapter and an outbox; the real Zalo ZNS adapter stays host-only)

## Objective
`mfa.service.OtpChallengeContract` (`issue`, `verify`) on the store-api engine and the V003 tables (`auth_otp_challenge`): six-digit codes, HMAC-SHA-256 at rest, 5-minute TTL, three attempts, 60-second cooldown, two sends per five minutes and five per day (by phone and by identity, soft-deleted rows counted), a per-phone advisory lock, `PhoneOtpDelivery` port, `DevOtpSink` (development and tests only), and a delivery outbox (`V013 otp_delivery_outbox`). Excluded: the Zalo ZNS adapter and `iam_zalo_oa_token` refresh (credentials; host-only), HTTP routes (callers are E04-T03, E04-T04, E04-T05), phone normalization (E04-T03), the `LOCAL_MAIL` channel value (E01-T04).

## Decisions
- **OD1 (confirmed by user decision 2026-12-03).** The outbox is a delivery ledger with restart safety, not a re-delivery queue. Re-sending a code later would need the code at rest (even encrypted), which CONTEXT §1 forbids without a decision; a failed or timed-out send is a `503`, the challenge is soft-deleted and still counts toward the limits, and the person asks again. A `PENDING` row left by a crash is abandoned by `OtpOutboxSweepJob` (`WARNING mfa.otp.outbox.abandoned`). The epic text "outbox with retry" is therefore only partly met.
- **OD2 (confirmed by user decision 2026-12-03).** The dev sink reports channel `ZALO_ZNS` because V003's CHECK allows only that value; the outbox column `adapter` says `dev_sink`. Store-api's `LOCAL_MAIL` (V062) arrives with E01-T04. The sink is enabled only with `iam.otp.dev-sink.enabled=true` and startup fails with `prod`; optional file `iam.otp.dev-sink.path` is how a developer reads a code.
- **OD3.** `iam.verification.code.hmac-secret` (`IAM_VERIFICATION_CODE_HMAC_SECRET`, at least 32 bytes), store-api's name. Without it, or without a delivery adapter, `issue` and `verify` answer `503`.
- **OD4.** `issue` runs in two transactions with the adapter call between them (five seconds, a virtual thread, no lock held), so a slow provider never holds the phone lock or a connection.

## Acceptance Criteria
- [x] Issue, verify once, replay `409`, expired `410`, wrong identity or purpose `400`; the code is never logged, never stored (only its HMAC), and not in `toString` (`OtpChallengePostgresTest`).
- [x] Three wrong codes kill the challenge (attempts persist although the call fails); `WARNING auth.otp.failed` and `auth.otp.exhausted` on `audit.mfa.otp`.
- [x] Cooldown, burst, and daily limits hold; four simultaneous sends to one phone create one challenge (advisory lock).
- [x] A failed or hanging (5 s) provider is `503`, the row stays for the limits, the outbox says `FAILED` with the failure class; a stale `PENDING` row is abandoned by the sweep.
- [x] Dev sink refused with `prod`, never logs a code (`DevOtpSinkTest`).
- [x] Build: `./run.sh test` per structure on scratch `app_test` (PostgreSQL 16); `./run.sh verify` (PostgreSQL 18): SKIPPED: host-only (verify).

## Session Notes & Progress Ledger
### 2026-12-02 (Session 1, autopilot run 4)
- **Verified:** `OtpChallengePostgresTest` 10, `DevOtpSinkTest` 3; the per-structure runs listed in the E02-T04 ledger pass with it (mfa 29). `AuthorizationServerStartupPostgresTest` prod case now sets `iam.otp.dev-sink.enabled=false` (the test properties enable the sink; with `prod` the sink refuses to start, which is intended).
- **Changes:** `V013`, `mfa.{dto.OtpPurpose/IssuedOtpChallenge/VerifiedOtpChallenge, model.AuthOtpChallenge/OtpDeliveryOutbox, repository.AuthOtpChallengeRepository/OtpDeliveryOutboxRepository, service.OtpChallengeContract/Service, PhoneOtpDelivery, OtpDeliveryUnavailableException, DevOtpSink, OtpOutboxSweepJob}`, `common.exception.TooManyRequestsException`, properties and `.env.example`.
- **Next:** E04-T05 (step-up proofs) if the sources settle P4, else stop.

### 2026-12-03 (orchestrator, host evidence)
- **Verified:** PASSED on host `./run.sh verify` at 5628c49 (orchestrator, 2026-12-03); V013 missing from ApplicationPostgresTest's expected list was fixed by the orchestrator (411 run, 0 failures, 0 errors, 0 skipped, incl. BaselineSchemaPostgresTest on PostgreSQL 18).
