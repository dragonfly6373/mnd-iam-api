# E04-T03 Phone and Email Verification (phone part)

## Metadata
- **Owner:** not assigned and sandbox-autopilot
- **Branch:** sandbox/main
- **Parent Plan:** [04-mfa-otp-step-up](../04-mfa-otp-step-up.md); master index [README](../README.md)
- **Canonical References:** [IAM SAD §9.1](../../reference/mnd-store-api/docs/02-1_SAD_IAM_Management.md), [route matrix](../../docs/02-4_SAD_REST_Route_Matrix.md)
- **Local Specs & ADRs:** [ADR-001](../../adr/001-stack-and-extraction-model.md); store-api ADR-029 (reference)
- **Prerequisites:** E04-T02 (approved), E04-T05 (approved), E03-T07 (approved)
- **Status:** approved (autopilot, run 5). Phone part only; the email part is UNBLOCKED by user decision 2026-12-03 (Q19, [ADR-007](../../adr/007-mail-dependency.md)) and is built in run 12 (see the ledger).

## Objective
Account-phone and contact-phone verification on the OTP engine, with the store-api contract `PhoneVerificationContract` (`request`, `complete`, `findVerified`), routes for a person and a machine lookup for store-api's customer addresses. **Excluded:** email verification by SMTP (needs a mail library that no approved ADR lists; ADR-001 allows only listed libraries): **blocked, needs a new ADR** (mail library, or a delivery port with a host-only adapter) and the SAD §9 values (`IAM_SMTP_HOST`, `IAM_VERIFICATION_FROM`, `IAM_VERIFICATION_HMAC_SECRET`).

## Acceptance Criteria
- [x] Account phone verified once; a wrong code is `400` and counted; a used code is `409`; the same phone as the account phone is `409`; Vietnamese mobiles only (`400` otherwise, nothing sent).
- [x] Replacing a verified account phone needs an `ACCOUNT_PHONE_CHANGE` proof (`X-Step-Up-Token`, target the new E.164 phone): `403 STEP_UP_REQUIRED` without or with a proof for another phone; the proof is checked before the send (`StepUpContract.assertUsable`, new, read-only) and consumed after it, so a rate-limited send keeps it usable (tested with `429`).
- [x] Completion locks the identity row then the phone (advisory lock), soft-deletes the old `phone` row, revokes every trusted device (`TrustedDeviceContract.revokeAll`, `audit.mfa.trusted_device`) and, for a replacement, every token of the identity (`ACCOUNT_PHONE_CHANGED`, E03-T07).
- [x] Ownership by another active identity is reported only at completion (`409`, `WARNING`); a code requested before another account phone was verified cannot replace it (`409`).
- [x] Contact phones may be shared and re-verify without a duplicate row.
- [x] Routes `POST /auth/phone-verification`, `/completion` (person) and `POST /system/phone-verification/lookup` (machine, scope `iam.phone_verification.read`; confirmed by user decision 2026-12-03: route and scope names) in the matrix and covered by `RestRouteMatrixPostgresTest`.
- [x] Logging: `INFO` request; `NOTICE audit.mfa.phone phone.verified` (masked phone); `WARNING phone.rejected reason=…`; code, proof, and unmasked phone never logged (asserted).
- [x] Build: `./run.sh test` architecture 7/0, mfa 44/0, `RestRouteMatrixPostgresTest` 2/0 on scratch `app_test` (PostgreSQL 16). `./run.sh verify` (PostgreSQL 18): SKIPPED: host-only (verify).

## Session Notes & Progress Ledger
### 2026-12-03 (Session 1, autopilot run 5)
- **Changes:** `mfa.{dto.PhoneKind/PhoneVerificationRequest/VerifiedPhone/PhoneVerificationBodies, service.PhoneNumbers/PhoneVerificationContract/PhoneVerificationService/TrustedDeviceContract/TrustedDeviceService, repository.PhoneVerificationRepository/TrustedDeviceRepository, api.PhoneVerificationController}`, `StepUpContract.assertUsable`, `MachineClientContract.SCOPE_PHONE_VERIFICATION_READ`, chain-3 rules, route matrix. No migration (V001, V003, V004 already hold the tables).
- **Decisions (confirmed by user decision 2026-12-03):** (1) tokens are revoked only when a verified account phone is *replaced*, not on the first verification; trusted devices are revoked on both. (2) the lookup route and its scope name. (3) the proof is consumed after the send; a race on one proof can send two codes, both for the phone the proof authorized.
- **Cross-module:** proposal in `/contracts/iam-requests/IAM-REQ-2026-12-03-phone-verification-lookup.md`.
- **Next:** E04-T04 (new-device login).

- **Host verify:** PASSED on host `./run.sh verify` at 12b6c43 (orchestrator, 2026-12-03): 441 run, 0 failures, 0 errors, 0 skipped (incl. BaselineSchemaPostgresTest on PostgreSQL 18).

### 2026-12-03 (autopilot run 12): email part built
- **Decision:** user decision 2026-12-03 (Q19): `spring-boot-starter-mail` approved ([ADR-007](../../adr/007-mail-dependency.md)). Password-reset mail is not built (IAM has no passwords).
- **Built:** `EmailVerificationContract`/`EmailVerificationService` on `auth_verification` (store-api SAD §9 values), routes `POST /auth/email-verification` and `/completion`, port `EmailDelivery` with `SmtpEmailDelivery` (active only with `IAM_SMTP_HOST`; names in `.env.example`) and `DevEmailSink`, `EmailVerificationRepository`; matrix lines added.
- **Verified:** PostgreSQL 16 scratch DB: `EmailVerificationPostgresTest` 5/0/0, `SmtpEmailDeliveryTest` 2/0/0, `EmailDeliveryConfigurationTest` 3/0/0, `RestRouteMatrixPostgresTest`/`RestApiChainPostgresTest` 12/0/0, `test-fast architecture` 7/0/0. A real SMTP send is SKIPPED: host-only (SMTP settings are supplied by the user on the host).
- **ASSUMPTIONS (needs user confirmation):** an address is proof of control, not a unique key (several identities may verify the same address); the code HMAC uses `IAM_VERIFICATION_CODE_HMAC_SECRET`, shared with the OTP engine; at most ten codes per identity per day; a machine lookup for store-api (like the phone one) is not built until store-api asks.

### 2026-12-03 (run 13, host evidence, email part)
- **Host evidence:** PASSED on host `./run.sh verify` at `1b10b65` (orchestrator, 2026-12-03): 558 run, 0 failures, 0 errors.
