# DECISION 2026-12-05: pending question batch (session 19)

**Decided by:** the user, 2026-12-05 (all recommended options).
**Recorded by:** the orchestrator. Replace every matching "ASSUMPTION (needs user confirmation)" marker with "confirmed by user decision 2026-12-05 (batch)".

## IAM (mnd-iam-api)
1. **ADR-008 D5, CONFIRMED:** machine (client-credentials) tokens carry only their own client id as audience. The extra `store-api` / `notification-api` audiences apply to person tokens only.
2. **ADR-004 D2, CONFIRMED:** the MFA step at sign-in works as built. If the session has no TOTP factor but the identity has one enabled, the filter stops the sign-in, sends the person to `/login/mfa`, then resumes the saved request.
7. **Mini App client id, CONFIRMED:** `market-mini-app` (checklist 6.2 and 10.4, `E07-T04_CLIENT_ONBOARDING.md`, market `VITE_IAM_MINI_APP_CLIENT_ID` default).
8. **Self-registration for browser clients, CONFIRMED:** it stays in configuration only (`IAM_CLIENTS_BROWSER_<n>_SELF_REGISTRATION`). SYS-022 gets no self-registration option. The run-27 assumptions are confirmed too: a client with no setting does not allow registration; the Mini App and dev `login-test` clients have it on; a sign-in that belongs to no client creates nobody.
11. **market-web token renewal, DECIDED (a):** IAM issues refresh tokens to the `market-web` browser client (public client with PKCE, rotating refresh tokens, bound to the client, revoked on sign-out and on reuse detection). Buyer web renews the access token in the background with it. Other browser clients (admin, system) get no refresh token for now (see item 12).
13a. **Store Q11 owner re-send:** store re-sends each active store with a NEW `changedAt`. IAM must treat a repeated `active` push with a later `changedAt` as an owner update (not a duplicate). IAM: verify this with a test; if it is not so, build it and say so.

## Notification (mnd-notification-api)
3. **CONFIRMED:** the VAPID public-key route stays public (`WebPushController`). The key is not secret and browsers need it before subscribing.
4. **CONFIRMED:** contact data (`to`) is masked when a message reaches its final state (SAD section 8).
5. **CONFIRMED:** template catalog keys are the store's event names (`delivered`), not the dotted form of ADR-002 D4 (`order.delivered`).
6. **CONFIRMED:** the release runbook's key-rotation step (RELEASE.md 2.1 step 5) waits **at least 5 minutes** (the longest IAM access-token lifetime) before dropping the old key. Write the number into the runbook.

## System webapp (mnd-system-webapp)
9. **CONFIRMED:** POS clients (`/clients/pos`) stay out of SYS-022 for now.
10. **CONFIRMED:** the MFA reset asks for the typed IAM identity id (`sub`) until SR-05 (identity lookup) is answered.

## Admin webapp (mnd-admin-webapp)
12. On the IAM path (cutover switch ON):
   - **No silent renewal** for the rehearsal: when the access token ends, the person signs in again. Revisit after the rehearsal.
   - **Sign-out revokes at IAM and calls `/connect/logout`** (end-session) once the switch is ON. Build it now behind the switch; with the switch OFF sign-out stays local as today.
   - **Switch ON with no issuer in a dev build is allowed** (dev paste form stays; a production build says sign-in is not configured).
   - **Step-up on a warehouse location-scope change: YES**, as for other role changes. The admin app asks for a step-up proof before saving a staff member's location scope; store-api enforces it on the scope write route.
   - Run-30 assumptions 3 (scope stays `VITE_OIDC_SCOPE`, no audience parameter) and 6 (`hasDeliveryAddress` absent: Ship offered) are confirmed.

## Store (mnd-store-api)
13a. **Q11 re-send with a new `changedAt`: CONFIRMED** (keep as built; IAM verifies the update semantics, item above).
13b. **COD discrepancy, DECIDED (a):** log-only (`payment.cod.settlementDiscrepancy` at CRITICAL, 409) until phase-2 carrier settlement reports. No table now.
13c. **COD refund, DECIDED (a):** an uncertain COD refund stays unknown and the operator settles it; no auto-success.
13d. **Step-up on the warehouse location-scope write: YES** (item 12). Enforce the same step-up rule the store uses for role changes on the location-scope write route; document the purpose and header in an answer note for the admin app.
- The run-55 assumptions (last-seen interval `PT1H`, expiry deletes rows, equal last-seen rows both kept, CRITICAL level for COD mismatch) are confirmed.

## Market (mnd-market-application)
7. `market-mini-app` confirmed (no change needed).
11. Buyer web renews the IAM access token with the `market-web` refresh token (behind `VITE_IAM_SIGN_IN`), once IAM documents the refresh grant in a note.

## Host stack
The orchestrator drafts the missing mnd-dev stack pieces (iam-api and system-webapp services, `iam_db` init, the IAM host server block, the gateway rules) as files for the user's review. Nothing on the host changes without the user's consent.
