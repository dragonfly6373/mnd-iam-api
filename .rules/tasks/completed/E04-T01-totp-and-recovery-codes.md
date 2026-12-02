# E04-T01 TOTP and Recovery Codes

## Metadata
- **Owner:** not assigned and Claude (autopilot run 3)
- **Branch:** sandbox/main
- **Parent Plan:** [04-mfa-otp-step-up](../04-mfa-otp-step-up.md); master index [README](../README.md)
- **Canonical References:** store-api SAD §12 (reference copy `.rules/reference/mnd-store-api/docs/02-1_SAD_IAM_Management.md`); [route matrix](../../docs/02-4_SAD_REST_Route_Matrix.md)
- **Source evidence (read-only, named by this brief):** `../mnd-store-api` `modules/iam/service/MfaService.java` (metadata keys, AES-GCM format, TOTP loop, lockout, recovery-code hashing), `model/AuthMfaFactor.java` (`metadata` column)
- **Prerequisites:** E03-T03, E03-T08 (done)
- **Status:** approved (autopilot run 4, user decision 2026-12-02): service slice, enrollment routes, and the sign-in step (OD3 = A, ADR-004)

## Objective
`mfa.service.TotpContract`: enrollment, confirmation, recovery codes (ten, 128-bit, SHA-256 hashes), login verification (one TOTP or one recovery code), step-up TOTP check, lockout; routes `POST /auth/mfa/enrollment`, `/enrollment/confirmation`, `/recovery-codes/rotation`. Stored in store-api's exact format (metadata JSON keys, `iv.ciphertext` AES-256-GCM under SHA-256 of `IAM_MFA_ENCRYPTION_SECRET`, recovery hash = Base64url(SHA-256(normalized code))) so factors copied by E07-T02 keep working. Excluded: the MFA step inside the sign-in flow and `amr`/`acr` on tokens (OD3), `POST /auth/mfa`, MFA reset (E04-T06), step-up proofs (E04-T05).

## Decisions
- **OD1.** `iam.mfa.encryption-secret` (`IAM_MFA_ENCRYPTION_SECRET`, at least 32 bytes) keeps store-api's name and derivation; without it enrollment and verification answer `503`.
- **OD2 (parity, recorded).** After five failures the factor is locked for 15 minutes; a failure after the lock expired locks again at once (the failure count only resets on success), as in store-api.
- **OD3 (ANSWERED: option A, user decision 2026-12-02; design in [ADR-004](../../adr/004-sign-in-mfa-step-and-invite-acceptance.md)). Original text:** The MFA step of sign-in (chain 2: after the federated sign-in, an identity with an enabled factor must present a code before the session counts as `mfa`; `amr` claim and `mfa_enabled` semantics at token issue) is a product and security-flow choice the sources do not settle for this issuer (store-api issued its own challenge token). Not built; `TotpContract.verifyLogin` is ready for it. Until then platform permissions rely on `MfaStatusContract.hasEnabledFactor` (ADR-036), not on a per-session MFA proof.
- **OD4.** New common exceptions `UnauthorizedException` (`401`) and `GoneException` (`410`).

## Acceptance Criteria
- [x] Replayed TOTP code and older counters rejected; one step of drift accepted; RFC 6238 vectors (`TotpCodecTest`).
- [x] Concurrent use of one recovery code consumes it once (`TotpServicePostgresTest`).
- [x] Secrets encrypted with AES-GCM; secret, URI, and codes only in the enrollment response, redacted in `toString`, never logged (asserted).
- [x] Five failures lock for 15 minutes (`WARNING auth.mfa.locked`, audit `audit.mfa.factor`); enrollment and rotation are `NOTICE`.
- [x] Enabled factor cannot be re-enrolled (`409`); expired enrollment `410` and replaceable.
- [x] Routes in the matrix and covered by `RestRouteMatrixPostgresTest`.
- [x] TOTP or recovery code as a step in the sign-in flow before the code is issued; `amr` `["fed","otp"]` and `acr` on success; platform codes need the MFA session; wrong code, lockout, CSRF covered (`SignInMfaPostgresTest`, 6 tests).
- [x] Build: full `./run.sh test` on scratch `app_test` (PostgreSQL 16): 375 run, 0 failures, 10 skipped (`BaselineSchemaPostgresTest`, host-only); `./run.sh verify` on PostgreSQL 18: PASSED on host `./run.sh verify` at `d5d6746` (orchestrator, 2026-12-02; PostgreSQL 18 Testcontainers): 375 run, 0 failures, 0 errors, 0 skipped (incl. `BaselineSchemaPostgresTest`); container `./run.sh test-fast` (JDK 25): 171/0.

## Session Notes & Progress Ledger
### 2026-12-02 (Session 1, autopilot run 3)
- **Verified:** `TotpCodecTest` 5, `TotpServicePostgresTest` 10, `RestRouteMatrixPostgresTest` 2 on scratch `app_test` (PostgreSQL 16).
- **Changes:** `mfa.{service.TotpContract/Service/Codec, repository.TotpFactorRepository, dto.TotpEnrollment/RecoveryCodes/TotpConfirmationRequest, api.MfaEnrollmentController}`, `common.exception.{UnauthorizedException, GoneException}`, `iam.mfa.encryption-secret`, `.env.example`, route matrix.
- **Blockers/Decisions:** OD3 needs the user (sign-in flow design); OD2 parity note.
- **Next:** E04-T02 (OTP engine; Zalo ZNS needs provider credentials, a stub adapter and the outbox can be built) or E02-T04.

### 2026-12-02 (autopilot run 4)
- **Verified:** host `JAVA_HOME=openjdk-25.0.2 ./run.sh verify` at `d5d6746` (orchestrator, 2026-12-02; PostgreSQL 18 Testcontainers): 375 run, 0 failures, 0 errors, 0 skipped, incl. `BaselineSchemaPostgresTest`. Container `./run.sh test-fast` (JDK 25): 171/0. Run 3 is merged: `main` = `sandbox/main` = `d5d6746`.

### 2026-12-02 (Session 2, autopilot run 4, user decision 2026-12-02: OD3 = A)
- **Verified:** full `./run.sh test` on scratch `app_test` (PostgreSQL 16, JDK 25): 382 run, 0 failures, 10 skipped (`BaselineSchemaPostgresTest`, host-only). New `SignInMfaPostgresTest` 6, `TokenClaimsServiceTest` +1. `./run.sh verify` (PostgreSQL 18): SKIPPED: host-only (verify).
- **Changes:** `authentication.config.MfaStepGateFilter` (chain 1, before `ExceptionTranslationFilter`, only on the authorization path), `authentication.api.MfaStepController` (`GET/POST /login/mfa`, CSRF on, template `mfa.html`), `SignedInIdentity.withTotp/hasTotp` (`FACTOR_TOTP`), `TokenClaimsContract.accessTokenClaims(id, store, mfaSession)`, `acr` constants, `TokenClaimsCustomizer` (access and ID tokens), `.rules/docs/02-2_SAD_Token_Claims.md`, `testsupport.BrowserSession.submit/csrfToken`, `mfa.service.TotpTestCodes`.
- **ASSUMPTIONs (need user confirmation, ADR-004):** the `acr` values `urn:mnd:iam:acr:fed` / `urn:mnd:iam:acr:mfa`; the session id is kept when the factor is added; `prompt=none` with a pending step is not specially handled (the request is redirected to the MFA page); no mandatory enrollment (D5).
- **Behaviour change:** `platform_permissions` are empty without an MFA session even for an enabled factor (ADR-004 D4); `TokenClaimsPostgresTest` no longer fakes an enabled factor.
- **Next:** E02-T04 (F14 = A).

### 2026-12-03 (orchestrator, host evidence)
- **Verified:** PASSED on host `./run.sh verify` at 5628c49 (orchestrator, 2026-12-03); V013 missing from ApplicationPostgresTest's expected list was fixed by the orchestrator (411 run, 0 failures, 0 errors, 0 skipped, incl. BaselineSchemaPostgresTest on PostgreSQL 18).
