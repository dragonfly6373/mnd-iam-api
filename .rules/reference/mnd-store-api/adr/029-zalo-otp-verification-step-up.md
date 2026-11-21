# ADR-029: Zalo ZNS OTP for Phone Verification, New-Device Login, and Step-Up

**Status:** APPROVED (2026-11-11). The user directed the scope, approved the E02-T07 brief with the recommended resolutions D1–D7, and added the 2-sends-per-5-minutes limit.
**Date:** 2026-11-11
**Epics:** E02 (IAM); consumers in E06 (storeconfig), E03/E06 customer, E10 payment (reserved)
**Amends:** [ADR-026: Phone Number Authentication & OTP Messaging](./026-phone-number-authentication-otp.md). ADR-026's OTP security values remain in force except where this record changes them. Its passwordless login, account-holder auto-creation, SMS fallback, Redis, and `auth_otp_session`/`auth_identity` phone columns are superseded.
**Related ADRs:** [ADR-002: IAM Module](./002-E02-IAM-Module-Architecture.md), [ADR-028: Store-Scoped Roles](./028-store-scoped-rbac.md)
**Related Tasks:** [E02-T07](../tasks/completed/E02-T07-phone-otp-authentication.md)

---

## 1. Problem

ADR-026 approved phone OTP as a **passwordless login** with SMS fallback and Redis rate limiting. The product need is different. Customers already sign in through the OIDC provider, and OTP is needed to:
- recognize a login from a new device;
- prove control of phone numbers the platform depends on: the account phone, plus shipping, emergency, and notification contacts;
- confirm critical changes, such as payment methods and store settings.

The repo has no Redis, and CONTEXT forbids adding unlisted infrastructure. No SMS provider has been chosen.

## 2. Decisions

1. **One IAM-owned OTP engine** issues 6-digit codes for three purposes: `PHONE_VERIFICATION`, `NEW_DEVICE_LOGIN`, `STEP_UP`. OTP is never a passwordless credential, and login stays OIDC (ADR-002).
2. **Channel:** Zalo ZNS only, with no SMS fallback. A ZNS failure, non-zero `error`, or 5 s timeout returns `503`. The delivery SPI stays open for a future provider through a new ADR.
3. **Storage:**
   - A new `auth_otp_challenge` table holds the code HMAC, purpose, binding, attempts, expiry, and consumption.
   - Verified phones are `auth_verification` rows: `entity_type='phone'` for the account phone, `entity_type='contact_phone'` for contacts.
   - Trusted devices go in a new `auth_trusted_device` table.
   - No columns are added to `auth_identity`.
4. **Phone kinds:**
   - **Account phone:** one per identity, unique across active identities through a partial unique index. It is the only target for `NEW_DEVICE_LOGIN` and `STEP_UP`.
   - **Contact phones:** not unique, because a number may belong to another person. The OTP goes to that number. Owning modules store the number and the IAM verification id.
5. **New-device login:**
   - OIDC login with an unknown, expired, or revoked device token returns `DEVICE_VERIFICATION_PENDING` and a signed challenge.
   - Completion issues the session and a random device token. The token is returned once and stored only as a hash.
   - **D1:** an identity without a verified account phone is allowed in. The device is registered and the response carries `phoneVerificationRequired`.
   - **D2:** an identity with TOTP keeps `MFA_PENDING`. A successful TOTP check also trusts the device, so there is no second OTP.
   - **D7:** devices stay trusted for 30 days, sliding on use. All of an identity's devices are revoked when the account phone changes or credentials are reset.
6. **Step-up:**
   - Completing a `STEP_UP` challenge returns a proof that is valid for 5 minutes, single-use, and bound to the identity, action, and target.
   - Consuming services call `StepUpContract.consume(...)` and reject a missing or invalid proof with `403 STEP_UP_REQUIRED`.
   - Actions are an IAM-owned enum: `ACCOUNT_PHONE_CHANGE`, `STORE_SETTINGS_CHANGE`, and `PAYMENT_METHOD_CHANGE` (reserved until a payment-method edit feature exists).
   - **D4:** region/tax, sales-channel, and reservation-policy writes in `storeconfig` require step-up. Secret API-key principals are exempt, because step-up applies to human IAM sessions only.
7. **Rate limits** are counted from PostgreSQL rows, with no Redis. A violation returns `429`. Section 3 has the values.
8. **D5:** the customer module owns emergency-contact storage, in a separate task. E02-T07 wires only the existing customer address phone (shipping) to the contact-phone contract.
9. **D6:** the Zalo OA `access_token`/`refresh_token` pair is persisted AES-GCM-encrypted in an IAM table. It is refreshed under a row lock, because the refresh token is single-use and rotates, and the environment refresh token is the bootstrap seed. Tokens are never logged.

## 3. Security values

| Control | Value | Source |
|---|---|---|
| Code | 6 digits, `SecureRandom`; HMAC-SHA256 at rest; constant-time compare | ADR-026 |
| Code TTL | 5 min | ADR-026 |
| Wrong attempts | 3 per challenge, then the challenge is dead | ADR-026 |
| Resend cooldown | 60 s per identity + purpose + phone | ADR-026 |
| **Burst limit** | **At most 2 OTP sends in any rolling 5 minutes, per phone number and per identity, across all purposes** | User, 2026-11-11 |
| Daily cap | 5 sends per phone and 5 per identity per rolling 24 h, shared across purposes (**D3**); soft-deleted rows counted | ADR-026 |
| Per-IP velocity | Not implemented in IAM. Endpoints are authenticated, so the identity limits replace it; gateway-level limits are E10 scope | Deviation |
| Single use | Challenges and step-up proofs are consumed once; a replay returns `409`/`403` | ADR-026 |
| Enumeration | Account-phone ownership conflicts are reported only at completion | ADR-026 |

A send must pass every limit. The cooldown, burst, and daily checks run in the same transaction as challenge creation, under a lock keyed on the phone, so concurrent requests cannot exceed a limit.

## 4. Consequences

- `storeconfig` and `customer` call IAM contracts, a dependency direction that already exists. IAM never imports a consumer module.
- Because the daily cap is shared (D3), a user who repeatedly signs in on new devices can exhaust the budget for step-up that day. This is an accepted risk, revisited if support load appears.
- With no SMS fallback, users without Zalo cannot complete phone verification, new-device verification, or step-up. Under D1 they can still sign in, but critical changes are blocked until a second channel is approved.
