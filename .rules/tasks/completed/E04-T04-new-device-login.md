# E04-T04 New-Device Login and Trusted Devices

## Metadata
- **Owner:** not assigned and sandbox-autopilot
- **Branch:** sandbox/main
- **Parent Plan:** [04-mfa-otp-step-up](../04-mfa-otp-step-up.md); master index [README](../README.md)
- **Canonical References:** [IAM SAD §9.1](../../reference/mnd-store-api/docs/02-1_SAD_IAM_Management.md) (new-device login, device storage, device management), [route matrix](../../docs/02-4_SAD_REST_Route_Matrix.md)
- **Local Specs & ADRs:** [ADR-004](../../adr/004-sign-in-mfa-step-and-invite-acceptance.md) (the gate this extends; not edited), store-api ADR-029 D1, D2, D7 (reference)
- **Prerequisites:** E04-T01, E04-T02, E04-T03 (all approved)
- **Status:** approved (autopilot, run 5)

## Objective
The new-device check in the authorization flow and trusted-device management, on V004 `auth_trusted_device` (no migration). **Excluded:** revocation on a credential reset (this service has no password, OD10; `revokeAll` is the hook for E04-T06 and any future credential reset).

## Acceptance Criteria
- [x] No verified account phone (D1): the person is never asked; an unknown device is registered `UNVERIFIED_LOGIN` and its token is set once as the `IAM_DEVICE` cookie (HttpOnly, SameSite=Lax, Secure on a secure request, path `/oauth2`, 30 days); only the SHA-256 hash is stored; a known device is recognized (browser test).
- [x] Verified account phone: only a `PHONE_OTP` device is trusted; an unknown, expired, revoked, other-identity, or `UNVERIFIED_LOGIN` device is sent to `/login/device` before any code is issued; sending is a `POST` (a page load sends nothing); a wrong code keeps the gate closed; the right one registers the device, sets the cookie, and replays the saved request; revocation brings the step back (browser test).
- [x] TOTP identities skip the device check: the TOTP step runs on every login and satisfies it (D2).
- [x] Trust slides on use (30 days, written at most every 5 minutes); at most 20 active devices, the least recently seen is revoked (under the identity row lock).
- [x] `GET /auth/devices` and `DELETE /auth/devices/{deviceId}` (person; `404` for another identity's device) in the matrix and covered by `RestRouteMatrixPostgresTest`.
- [x] Account-phone change revokes every device (E04-T03, `revokeAll`).
- [x] Logging: `NOTICE audit.mfa.trusted_device` for `device.registered`, `device.revoked`, `trustedDevice.revokedAll`; `WARNING device.rejected` when the account phone changed; tokens, codes, phones never logged (asserted).
- [x] Build (scratch `app_test`, PostgreSQL 16): authentication 42/0, architecture 7/0, sso 200/0, mfa and route matrix green (`TrustedDevicePostgresTest` 7, `SignInDevicePostgresTest` 3, `PhoneVerificationPostgresTest` 7, `RestRouteMatrixPostgresTest` 2). `./run.sh verify` (PostgreSQL 18): SKIPPED: host-only (verify).

## Session Notes & Progress Ledger
### 2026-12-03 (Session 1, autopilot run 5)
- **Changes:** `mfa.{dto.DeviceCheck/IssuedDevice/TrustedDeviceView, repository.TrustedDeviceRepository, service.TrustedDeviceContract/TrustedDeviceService, api.TrustedDeviceController}`; `authentication.{config.DeviceCookie, config.MfaStepGateFilter (device check after the TOTP check), api.DeviceStepController, templates/device.html}`; `AuthorizationServerConfiguration` passes the contract to the gate; chain 2 permits `/login/device[/send]` for a signed-in session; route matrix.
- **Decisions:** (1) **confirmed by user decision 2026-12-03** (B): a TOTP success does **not** register a device (the plan text says "TOTP success also trusts the device"; V004's CHECK admits only `PHONE_OTP` and `UNVERIFIED_LOGIN`, the baseline must stay identical to store-api, and a TOTP-trusted device would skip the phone code if TOTP were later disabled), so TOTP only satisfies the check. (2) the browser carrier is the `IAM_DEVICE` cookie (store-api's `deviceToken` field in a login body has no counterpart here); a native app using the system browser gets the same cookie. (3) `prompt=none` with a pending device step redirects to the page like any request (as for the MFA step). (4) no device label (the column stays empty); only the user agent is kept.
- **Next:** E04-T06 is a product decision (skipped); remaining E04 items blocked (email part of T03, ZNS adapter, T07).

- **Host verify:** PASSED on host `./run.sh verify` at 12b6c43 (orchestrator, 2026-12-03): 441 run, 0 failures, 0 errors, 0 skipped (incl. BaselineSchemaPostgresTest on PostgreSQL 18).

### 2026-12-03 (Session 2, autopilot run 7) — user decision C: explicit device trust
- **Rule (user decision 2026-12-03):** trusting a device requires the user's explicit confirmation. **Conflict recorded:** the plan text and store-api ADR-029 D1/D2 say a device is registered without a choice (unverified when no phone, trusted after the code, "TOTP success also trusts"). The user decision wins; recorded in [ADR-005](../../adr/005-trusted-device-needs-explicit-choice.md) (new ADR; ADR-004 is not edited).
- **Found and changed:** (a) `check` registered an `UNVERIFIED_LOGIN` device for a person with no verified phone; now `NO_CHECK_POSSIBLE`, nothing stored. (b) `completeChallenge` always registered a `PHONE_OTP` device; now it does only with `trustDevice=true`, from an unticked-by-default checkbox on `/login/device`. A code passed without the tick lets this session continue (`MfaStepGateFilter.DEVICE_STEP_PASSED`) and stores nothing; no `IAM_DEVICE` cookie.
- **Changes:** `DeviceCheck` (no token; `REGISTERED` → `NO_CHECK_POSSIBLE`), `TrustedDeviceContract/Service`, `MfaStepGateFilter`, `DeviceStepController`, `device.html`; tests `TrustedDevicePostgresTest` (8), `SignInDevicePostgresTest` (3: no phone → no row/cookie; ticked → row and cookie, revocation; unticked → no row, no cookie, same session passes, new browser asked).
- **Verified (scratch `app_test`, PostgreSQL 16):** `-Dtest='TrustedDevicePostgresTest,SignInDevicePostgresTest'` 11/0/0. Log: `NOTICE audit.mfa.trusted_device device.challenge.passedNotTrusted` asserted.
- **Verified (host):** PASSED on host `./run.sh verify` at `c58e695` (orchestrator, 2026-12-03): 470 run, 0 failures, 0 errors, 0 skipped (incl. BaselineSchemaPostgresTest on PostgreSQL 18 and V014).
