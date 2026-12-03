# E04-T06 MFA Reset for a Lost Device

## Metadata
- **Owner:** not assigned and Claude (autopilot run 12)
- **Branch:** sandbox/main
- **Parent Plan:** [04-mfa-otp-step-up](../04-mfa-otp-step-up.md); master index [README](../README.md)
- **Canonical References:** source known issue #6 (no reset path); [route matrix](../../docs/02-4_SAD_REST_Route_Matrix.md)
- **Local Specs & ADRs:** [ADR-004](../../adr/004-sign-in-mfa-step-and-invite-acceptance.md), [ADR-005](../../adr/005-trusted-device-needs-explicit-choice.md)
- **Prerequisites:** E04-T01, E04-T02, E04-T05 (done)
- **Status:** approved (autopilot run 12; decision: user decision 2026-12-03, Q18)

## Objective
`mfa.service.MfaResetContract` with two paths (user decision 2026-12-03, Q18): self-service by a code to the verified account phone, and an administrative reset by platform staff holding `platform.iam.mfa.reset`. A reset removes the TOTP factor and recovery codes (`TotpContract.removeFactors`), revokes every trusted device, revokes all tokens and ends all sessions (`TokenRevocationContract`, reason `MFA_CHANGED` or `ADMIN_ACTION`), and never enables or replaces a factor.

## Decisions
- **OD1 (design).** Self-service is a sign-in page, because a person without their device cannot get a token: `/login/mfa/reset` (link "I lost my device" on `/login/mfa`), `POST /login/mfa/reset/send`, `POST /login/mfa/reset`; CSRF on; the code is an OTP-engine challenge (`STEP_UP` purpose) whose binding carries `mfaReset` and no action, so `StepUpService.completeOtp` refuses it and the reset refuses a step-up challenge. Success ends the session and redirects to `/login?mfaReset`; the person signs in again and enrolls anew.
- **OD2 (ASSUMPTION, needs user confirmation).** Self-service needs a verified account phone and an enabled factor; without a phone only the admin path works (the page says so).
- **OD3 (ASSUMPTION, needs user confirmation).** The admin route `POST /system/iam/identities/{identityId}/mfa-reset` needs a `PLATFORM_ROLE_CHANGE` proof bound to `mfa-reset:<identityId>` (reuses the action; a new `StepUpAction` would need a V005 CHECK migration and depart from the parity snapshot). Self-targeting is refused (`409`, use self-service); a target without an enabled factor is `409` and the proof is not consumed.
- **OD4.** `platform.iam.mfa.reset` is an IAM-only platform code (not in store-api's catalog); `platform-admin` holds it.

## Acceptance Criteria
- [x] A phone code resets the factor, recovery codes, trusted devices, tokens (`iam_token_revocation`), and sessions; no code or phone in logs (`MfaResetPostgresTest`, `SignInMfaPostgresTest`).
- [x] Wrong code resets nothing; a step-up challenge never resets and a reset challenge is never a proof; no factor or no phone is `409`.
- [x] Admin path: permission, proof, self-target, and no-factor refusals; single-use proof; `NOTICE audit.mfa.factor mfa.reset.completed`, `WARNING mfa.reset.rejected`.
- [x] Logging at each step; the rate-limit rule `login-steps` covers the new pages.

## Session Notes & Progress Ledger
### 2026-12-03 (autopilot run 12)
- **Verified:** PostgreSQL 16 scratch database (no Docker): `mfa` structure 59/0/0 (incl. `MfaResetPostgresTest` 7), `authentication` 70/0/0 (incl. the browser reset test), `RestRouteMatrixPostgresTest` 2/0/0, `test-fast architecture` 7/0/0.
- **Changes:** `MfaResetContract`/`MfaResetService`, `MfaResetController`, `MfaResetStepController`, `mfa-reset.html`, `TotpContract.removeFactors`, `StepUpService.completeOtp` guard, `PlatformPermission.PLATFORM_IAM_MFA_RESET`, route matrix line.
- **Next:** none for this task (host `./run.sh verify`).

### 2026-12-03 (run 13, host evidence)
- **Host evidence:** PASSED on host `./run.sh verify` at `1b10b65` (orchestrator, 2026-12-03): 558 run, 0 failures, 0 errors. Full suite on the host; the run 12 scoped evidence above stays as recorded.
