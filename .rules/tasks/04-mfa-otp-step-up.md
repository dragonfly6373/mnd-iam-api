# Epic 04: MFA, OTP, Verification, and Step-Up

**Status:** CONFIRMED (2026-11-20, by the user through E00-T04) from the [extraction plan](../plans/iam-sso-extraction-plan.md) and [ADR-001](../adr/001-stack-and-extraction-model.md). Assumes OD4-A and OD6.

## Scope

The `mfa` domain with the source system's behavior, moved into the authorization flow: TOTP and recovery codes, the OTP engine with Zalo ZNS delivery, phone and email verification, new-device login with trusted devices, and step-up proofs. Master index: [README](README.md).

**Excluded:** SMS or other OTP channels (a later ADR; see the source's [international OTP delivery plan](../reference/mnd-store-api/plans/international-otp-delivery-plan.md)); a notification service (OD7).

**Source evidence:** [IAM SAD](../reference/mnd-store-api/docs/02-1_SAD_IAM_Management.md) §9, §9.1, §12; store-api [ADR-026](../reference/mnd-store-api/adr/026-phone-number-authentication-otp.md) (amended), [ADR-029](../reference/mnd-store-api/adr/029-zalo-otp-verification-step-up.md); store-api `StepUpContract`, `PhoneVerificationContract`.

## Tasks

- [x] **E04-T01: TOTP and recovery codes.** **Done, ready for review** (autopilot run 3 and 4, [brief](completed/E04-T01-totp-and-recovery-codes.md)); the sign-in step and `amr`/`acr` were built in run 4 (OD3 = A, ADR-004). Enrollment, confirmation, recovery-code rotation (SAD §12 values: RFC 6238, one-step drift, counter replay guard, five failures lock 15 minutes, ten 128-bit recovery codes stored as hashes); TOTP as a step in the sign-in flow, using Spring Security 7's multi-factor support where it fits (ADR-001 §1); `amr`/`acr` set on success. **Acceptance:** replayed code rejected; concurrent recovery-code use consumes once; secrets encrypted with AES-GCM; enrollment and lockout logged at their severities. Needs E03-T03.
- [ ] **E04-T02: OTP engine and Zalo ZNS delivery.** **Engine, dev sink, and outbox done (brief approved)** (autopilot run 4, [brief](completed/E04-T02-otp-engine.md)); the ZNS adapter and `iam_zalo_oa_token` refresh need credentials (host-only, open). Original text: `auth_otp_challenge`, `iam_zalo_oa_token` (OA token refresh), purposes `PHONE_VERIFICATION`, `NEW_DEVICE_LOGIN`, `STEP_UP`; HMAC-stored codes; rate limits in PostgreSQL (ADR-029 values, including two sends per five minutes); delivery through a database outbox with retry; a delivery failure or 5 s timeout returns `503`. **Acceptance:** codes never logged; rate limits hold under concurrency; ZNS adapter tested against a stub. Needs E01-T02, E00-T03.
- [ ] **E04-T03: Phone and email verification.** **Phone part done and approved** (autopilot run 5, [brief](completed/E04-T03-phone-verification.md)); the email part is blocked: SMTP needs a mail library no ADR approves. Original text: Account phone (unique across active identities) and contact phones (`entity_type='contact_phone'`); email verification by SMTP (SAD §9 values); an HTTP contract equivalent to `PhoneVerificationContract` for store-api's customer addresses. **Acceptance:** account-phone change revokes trusted devices and tokens (E03-T07); verification consumed once. Needs E04-T02.
- [x] **E04-T04: New-device login and trusted devices.** **Done and approved** (autopilot run 5, [brief](completed/E04-T04-new-device-login.md)). Original text: `auth_trusted_device`; unknown, expired, or revoked device → OTP step in the sign-in flow; ADR-029 D1, D2, D7 (30-day sliding trust; TOTP success also trusts the device; both superseded by [ADR-005](../adr/005-trusted-device-needs-explicit-choice.md): a TOTP success does not trust, and trust needs the user's explicit choice). **Acceptance:** device token returned once and stored as a hash; revocation on account-phone change and credential reset. Needs E04-T01, E04-T02.
- [x] **E04-T05: Step-up proofs.** **Done** (autopilot run 4, [brief](completed/E04-T05-step-up-proofs.md)). Original text: `auth_step_up_proof` for `STORE_SETTINGS_CHANGE` and `PAYMENT_REFUND`: 5-minute, single-use, bound to identity, action, and target; downstream verification per plan decision **P4** (recommended: an IAM consume endpoint). **Acceptance:** a proof cannot be used twice or for another target, including under concurrency; step-up failure is `WARNING`. Needs E04-T02, E03-T06.
- [ ] **E04-T06: MFA reset and disable.** Source known issue #6: no reset path for a lost device with no recovery codes. **Needs a product decision** (who may reset, which proof) before activation. Needs E04-T01.
- [ ] **E04-T07: Identity link by phone OTP** (added 2026-12-02, [drift inventory](../docs/STORE_API_IAM_DRIFT_2026-12-02.md) §2.4). ADR-049 D4, ADR-071; `StepUpAction.IDENTITY_LINK`. Needs E03-T10 (so blocked on OD-Z1), E04-T02, E04-T05. **Amendment to E04-T02:** the OTP local mail sink is dev-only, `iam.otp.local-sink.enabled` default `false`, refused with `prod` (ADR-055 D6).

## Verification Gates

- **Exit (M3):** parity tests for SAD §9.1 and §12; every security event asserted by a log-capture test; no secret or unmasked phone in logs.

## Session Notes

- **2026-11-20:** epic drafted from the extraction plan. Not started.
- **2026-11-20:** E00-T04 review against ADR-001: E04-T01 notes Spring Security 7 multi-factor support.
- **2026-11-20:** roadmap confirmed by the user (E00-T04). No task activated.
- **2026-12-02 (autopilot run 4):** user decision 2026-12-02: E04-T01 OD3 = A (MFA step in the sign-in flow; [ADR-004](../adr/004-sign-in-mfa-step-and-invite-acceptance.md)); E04-T02 = YES: build the OTP engine now in store-api's format with a stub / development-profile sink adapter (codes never logged) and an outbox; the real Zalo ZNS adapter stays a host-only follow-up that needs credentials; E04-T05 may then replace `UnavailableStepUpService` if the sources settle it.
