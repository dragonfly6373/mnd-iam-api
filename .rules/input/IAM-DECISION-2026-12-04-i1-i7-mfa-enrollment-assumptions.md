# User decisions 2026-12-04 ~10:35 (orchestrator session 15): IAM items I1-I7

Source: the user's answer in the orchestrator chat to "iam module blocked decisions with suggestion options".
All recommended options were APPROVED. The user's wording is quoted where it adds detail.

## I1. Operator MFA setup location (SR-02): Option 3 APPROVED
- mnd-system-webapp builds the operator MFA setup screen on the EXISTING IAM JSON routes
  (`POST /auth/mfa/enrollment`, `POST /auth/mfa/enrollment/confirmation`, `POST /auth/mfa/recovery-codes/rotation`).
- The API gateway routes `/api/auth/mfa/**` to mnd-iam-api (rewrite to `/auth/mfa/**`), like `/api/auth/step-up/**` (D2).
- "Avoids adding HTML templating, session state, or CSRF web page code to `mnd-iam-api` while unblocking the system
  app's MFA setup flow (QR code display, 6-digit TOTP verification, single-view recovery codes, and forced
  re-authentication)."
- mnd-iam-api: no code; record the decision (SR-02 RESOLVED) and the gateway rule in the cutover runbook / route matrix.
- mnd-store-api: record `/api/auth/mfa/**` -> mnd-iam-api in the Epic 20 / E10 gateway route table (was OPEN).

## I2. Zalo Mini App sign-in (ADR-006 D6 / D8): CONFIRMED as written
- D6 (A): identities with authenticator MFA enabled stay refused on the Zalo Mini App exchange and must use the web storefront.
- D8: phone number retrieval through Zalo phone tokens stays out of scope for this slice (future iteration).

## I3. Zalo location route and scope: CONFIRMED
- `POST /system/zalo-mini-app/location` and scope `iam.zalo_location.resolve` are ratified.

## I4. ADR-008 D5 machine vs person token audiences: CONFIRMED
- The extra `store-api` audience (`iam.sso.access-token-extra-audiences=store-api`) is added only to person access tokens.
  Service and POS tokens (`client_kind` machine clients) keep only their own `client_id` audience and are rejected
  (401) on store-api person-only routes.

## I5. Permission name `platform.iam.clients.manage`: CONFIRMED
- Governs provisioning and lifecycle of service, POS and Zalo Mini App clients.

## I6. Step-up action reuse: Option A APPROVED
- MFA reset (`mfa-reset:<id>`) and client provisioning (`client:<id>`) reuse the `PLATFORM_ROLE_CHANGE` step-up proof bound
  to their resource ids; no new step-up action enums, no migration.

## I7. `account_holder` claim documentation: CONFIRMED
- `account_holder` is a `string[]` of UUID strings (already decided in follow-up 4, 2026-12-04). Replace the remaining
  "ASSUMPTION (needs user confirmation)" markers in the IAM claims SAD and the E03-T05 brief.

## Host-only (acknowledged by the user)
1. Live provider testing: real SMS/OAuth sign-ins and SMTP mail verification.
2. Cutover execution: the E07-T02 / E20-T02 IAM cutover runbook.
3. Gateway route rules: `/api/system/iam/**`, `/api/auth/step-up/**` and `/api/auth/mfa/**` -> mnd-iam-api.
