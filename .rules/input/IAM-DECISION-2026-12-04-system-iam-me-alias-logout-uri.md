# User decisions 2026-12-04 (orchestrator session 14): "1B 2A 3B"

Source: the user's answer in the orchestrator chat to three mismatches found in the store run-38 answer
(`IAM-NOTE-2026-12-03-system-webapp-iam-me.ANSWER.md`) and the orchestrator review of mnd-system-webapp at 5995fd7.

## D4 (1B). `/iam/me` for the system web app after the IAM cutover: a system-only path served by IAM
- Problem: store-api answers `GET /api/iam/me` for IAM-issued tokens with `mfaEnabled=false`, `phoneVerified=false`,
  `userId=null`, `email=null` (no local rows) and drops `platform.iam.mfa.reset` / `platform.iam.clients.manage`
  (not in store-api's 18-code enum). mnd-system-webapp routes on `me.mfaEnabled`.
- Constraint found: mnd-admin-webapp also calls `GET /api/iam/me`, but with a store-api-issued token from
  `POST /auth/login`. A blanket gateway rule `/api/iam/me` -> IAM would break admin. Rejected for now.
- DECISION: mnd-system-webapp calls `GET /api/system/iam/me`. The existing gateway rule (decision 25)
  `/api/system/iam/**` -> mnd-iam-api with rewrite to `/system/iam/**` carries it, so NO new gateway rule.
  mnd-iam-api adds `GET /system/iam/me` as an alias of `GET /iam/me` (same `CurrentIdentityView`, same
  `hasAuthority(PERSON)` rule, same envelope).
- `GET /api/iam/me` stays on mnd-store-api for store-scoped clients (admin). store-api does NOT add the two
  IAM-only codes and does NOT infer `mfaEnabled` (store options 2 and 3 rejected).
- Later (not now): when mnd-admin-webapp moves to IAM tokens (store E20), revisit a blanket `/api/iam/me` -> IAM rule.
- Until the cutover the system app keeps working against store-api in dev: the system app reads the path from one
  constant; while `VITE_IAM_ROUTES_LIVE` is off it calls `/api/iam/me`, and when on it calls `/api/system/iam/me`
  (see D5), so dev without IAM is not broken.

## D5 (2A). Wire the documented cutover switch `VITE_IAM_ROUTES_LIVE`
- Problem: `RULES.md:273`, Plan 02 and the SYS-021/SYS-022 briefs say the IAM-only screens turn on with
  `VITE_IAM_ROUTES_LIVE=true`, but `iamRoutesLive()` (`src/common/config/env.js`) is never called; `route-table.js`
  hard-codes `unavailable: CUTOVER(...)` for `/security/mfa-reset` and `/security/clients`.
- DECISION: wire it. `unavailable: iamRoutesLive() ? null : CUTOVER(...)` for both routes (and any later IAM-only
  route), and the `/iam/me` path switch of D4. Unit tests cover both flag states. A build-time flag is accepted
  (the cutover deploy rebuilds the app). Docs stay as written; confirm they match.

## D6 (3B). Full sign-out for the system console: revoke + IAM end-session redirect
- Problem: the earlier D1 text assumed sign-out redirects to `/connect/logout`; the code never did (in-app sign-out,
  plus refresh-token revocation from run 6). The IAM SSO session stays open, so the next sign-in on the same browser
  needs no password or MFA.
- DECISION: sign-out = revoke the refresh token -> drop tokens from memory -> clear the query cache -> redirect to
  IAM end-session (`/connect/logout`) with `id_token_hint` and `post_logout_redirect_uri` back to the app root.
  Keep the ID token in memory only (same store as the access token) for the hint. If revocation fails, still redirect.
- Replaces the ASSUMPTION "system sign-out client-side + refresh revocation, no /connect/logout redirect".
- IAM: confirm the `system-web` client has the post-logout redirect URI registered for dev and prod origins
  (it is in the dev sample per SR-01); add it if missing.

## Work routing
- mnd-system-webapp (run 8): D4 client side, D5, D6, plus review findings: StrictMode double `/auth/callback`
  handling in `App.jsx` (services created and `sessionStore.start` called inside `useState` initialiser), and a 401
  on a request whose token was already renewed should retry once after renewal instead of expiring the session.
- mnd-iam-api (next run): `GET /system/iam/me` alias + security matcher + test; confirm post-logout redirect URIs
  for `system-web`.
- mnd-store-api (next run): record the E20 OPEN item for `/iam/me` as RESOLVED by D4 (no store code change); the
  cutover runbook notes that `/api/iam/me` stays on store-api and the system app uses `/api/system/iam/me`.
