# E04-T05 Step-Up Proofs

## Metadata
- **Owner:** not assigned and Claude (autopilot run 4)
- **Branch:** sandbox/main
- **Parent Plan:** [04-mfa-otp-step-up](../04-mfa-otp-step-up.md); master index [README](../README.md); plan decision P4 (A: an IAM consume endpoint)
- **Canonical References:** store-api SAD §12 "Step-up" (reference copy `.rules/reference/mnd-store-api/docs/02-1_SAD_IAM_Management.md`); [route matrix](../../docs/02-4_SAD_REST_Route_Matrix.md)
- **Source evidence (read-only, named by this brief):** `../mnd-store-api` `modules/iam/service/StepUpService.java`
- **Prerequisites:** E04-T02, E03-T06 (done)
- **Status:** approved (autopilot run 4, user decision 2026-12-02: "then E04-T05 step-up proofs can replace `UnavailableStepUpService` if the sources settle it"; the plan's P4 recommendation A and store-api SAD §12 settle the shape)

## Objective
`mfa.service.StepUpContract` implemented by `StepUpService` (replacing the fail-closed `UnavailableStepUpService`): `requestOtp` and `completeOtp` (phone code to the verified account phone), `completeTotp`, `consume`; V005 `auth_step_up_proof`; routes for a person and the downstream consume endpoint. Excluded: phone verification itself (E04-T03: a verified account phone can exist only by data copy until then), `ACCOUNT_PHONE_CHANGE` consumption (E04-T03), phone normalization beyond strict E.164.

## Decisions
- **OD1 (confirmed by user decision 2026-12-03).** Plan P4-A: `POST /system/step-up/consume`, a machine route with scope `iam.step_up.consume` (name chosen here). The caller supplies the person's identity id, as it does in store-api's in-process `consume`; the proof is bound to that identity, so another caller cannot use it. Machine-client registration with the new scope is an operator action (no route, as for the store-directory scope).
- **OD2 (confirmed by user decision 2026-12-03).** Target canonicalization: trimmed text of 1..255 characters; `ACCOUNT_PHONE_CHANGE` needs a strict E.164 target (store-api normalizes local formats; that normalizer arrives with E04-T03).
- **OD3 (confirmed by user decision 2026-12-03).** `consume` has no "restore" variant (store-api's `consumeRestorable`): the only consumer today, platform roles, consumes after all other checks. E04-T03 adds it if account-phone change needs it.
- **OD4.** The verified account phone is read from `auth_verification` (entity type `phone`, verified, not deleted) through a read-only entity in `mfa`; writes are E04-T03.

## Acceptance Criteria
- [x] A proof cannot be used twice or for another identity, action, or target; four simultaneous consumers: exactly one succeeds (`StepUpPostgresTest`).
- [x] Expired, unknown, blank, and null proofs are `403 STEP_UP_REQUIRED` and logged `WARNING` with the reason only.
- [x] TOTP step-up: wrong code `400` (`WARNING`), no factor `409`, recovery codes not accepted (the API takes a TOTP code only).
- [x] Phone step-up through the OTP engine; `409` without a verified phone or if it changed meanwhile; code, phone, proof never logged (asserted); only the hash of the proof is stored.
- [x] Routes in the matrix and covered by `RestRouteMatrixPostgresTest` (machine route needs the scope).
- [x] `NOTICE` on `audit.mfa.step_up` for issued and consumed proofs.
- [x] Build: `./run.sh test` per structure (architecture 7, mfa 35, sso 200; `PlatformRolePostgresTest` 20) on scratch `app_test` (PostgreSQL 16); `./run.sh verify` (PostgreSQL 18): SKIPPED: host-only (verify).

## Session Notes & Progress Ledger
### 2026-12-02 (Session 1, autopilot run 4)
- **Changes:** `mfa.{dto.StepUpMethod/StepUpProof/StepUpOtpRequest/StepUpBodies, model.AuthStepUpProof/AuthVerification, repository.AuthStepUpProofRepository/AuthVerificationRepository, service.StepUpContract/StepUpService, api.StepUpController}` (removed `UnavailableStepUpService` and its test), `common.exception.ForbiddenException(ApiErrorCode, String)`, `MachineClientContract.SCOPE_STEP_UP_CONSUME`, chain-3 rules, route matrix.
- **Cross-module:** `/contracts/iam-requests/IAM-REQ-2026-12-02-step-up-consume.md` tells store-api how to consume a proof (payment refund, store settings).
- **Next:** stop (four tasks done); remaining roadmap items are blocked or need a user decision.

### 2026-12-03 (orchestrator, host evidence)
- **Verified:** PASSED on host `./run.sh verify` at 5628c49 (orchestrator, 2026-12-03); V013 missing from ApplicationPostgresTest's expected list was fixed by the orchestrator (411 run, 0 failures, 0 errors, 0 skipped, incl. BaselineSchemaPostgresTest on PostgreSQL 18).
