# E07-T03: Issuer First (M1) — Switching store-api and the Admin App to `mnd-iam-api`

**Status:** runbook, written by autopilot run 9 from the code and documents of both repositories. Nothing here was run against a real deployment: acceptance is **SKIPPED: host-only** (needs a non-production environment with both services). Prerequisite: the empty-database start ([E07-T02](E07-T02_EMPTY_DATABASE_START.md)) is done and its section 5 check list is green.

Scope: configuration only, in a **non-production** environment first (store-api E20-T02). P6 is resolved (user decision 2026-12-03): no production users, so no subject mapping and no data copy; people sign in again and are provisioned in the empty IAM database.

## 1. Facts both sides rely on

- Issuer: `IAM_ISSUER_URI` of this service (https, no trailing slash with `prod`). `iss` of every token and the `issuer` of `/.well-known/openid-configuration` equal it exactly.
- store-api settings (its ADR-076 D2): `IAM_OIDC_ISSUER_URI` and `IAM_OIDC_AUDIENCE` (`iam.authentication.oidc.issuer-uri` / `.audience`); the decoder exists only when both are set.
- Admin app settings (its `.env.example`): `VITE_OIDC_ISSUER` equals `IAM_OIDC_ISSUER_URI`; `VITE_OIDC_CLIENT_ID` equals `IAM_OIDC_AUDIENCE`; the redirect URI `<origin>/auth/callback` is registered.
- **Access tokens (run 15, settled run 16):** store-api's resource-server path (`STORE_IAM_AUDIENCE`, property `store.iam.resource-server.audience`) checks the access token `aud`. By user decision 2026-12-03 (Q11) IAM adds `store-api` to every person access token (`IAM_ACCESS_TOKEN_EXTRA_AUDIENCES=store-api` in IAM) and the operator sets `STORE_IAM_AUDIENCE=store-api` in store-api; admin, storefront and system web apps then all pass ([ADR-008](../adr/008-access-token-extra-audiences.md)). The ID-token audience below stays the client id.
- The **audience** of an ID token from this service is the `client_id` of the client that asked for it. So `IAM_OIDC_AUDIENCE` = `VITE_OIDC_CLIENT_ID` = the registered client id of the admin app. One audience value serves one client: a second app (system or market web app) needs its own audience, or store-api must accept a list (store-api change, not decided here).
- Tokens are RS256, verified against `GET {issuer}/oauth2/jwks`. Access tokens live 5 minutes for machine clients; refresh rotation applies to browser clients (E03-T04).

## 2. Before the switch

1. **Register the admin app's client** (public client, authorization code + PKCE `S256`, exact `https` redirect URI `<origin>/auth/callback`, scopes `openid email profile`; `ClientPolicy` rejects anything else). **Done in E07-T04 (run 10):** register it from configuration (`IAM_CLIENTS_BROWSER_0_*`, see [E07-T04_CLIENT_ONBOARDING.md](E07-T04_CLIENT_ONBOARDING.md)); the client id is also the token audience.
2. **CORS:** set `iam.cors.allowed-origins` (`IAM_CORS_ALLOWED_ORIGINS`) to the admin app's origin (exact, no wildcard).
3. **Upstream provider:** at least one real upstream (`spring.security.oauth2.client.registration.<id>.*`); the `mock` upstream is refused with `prod`. Without one nobody can sign in. Google needs a client id and secret from the user; Apple (E03-T12) and Zalo web (E03-T13) are optional and need theirs.
4. **First people:** the platform administrator workaround and the store-owner **GAP** of E07-T02 §4 are still open; the sign-in test in §4 below needs only an ordinary identity (`IAM_SELF_REGISTRATION_ENABLED=true`), while the admin app's pages need permissions.
5. **store-api's service client:** register it (E07-T02 step 4) and store its credentials in store-api's secret store. Enable store-api's directory push (`STORE_IAM_DIRECTORY_*`) **before** the switch so the first reconcile replays every store once (its E20-T03); check `PUT /system/store-directory/{storeId}` answers `200`.
6. **Owner reference ordering (user decision 2026-12-03, Q22, RESOLVED).** store-api omits the owner field from the store push until this switch (E07-T03) is active; after it, store-api identities are IAM `sub`s and it sends the owner. Details: [E07-T02](E07-T02_EMPTY_DATABASE_START.md), "Ordering of the owner field". (The run 11 conflict note is superseded.)
7. Write down the current values of the four settings (rollback, §5).

## 3. The switch

Order matters: the issuer must already answer before anything points at it.

1. `GET {issuer}/.well-known/openid-configuration` and `/oauth2/jwks` answer from the network the apps and store-api use.
2. store-api (needs its E20-T01, the JWT resource-server path on the new issuer's JWKS): set `IAM_OIDC_ISSUER_URI={issuer}` and `IAM_OIDC_AUDIENCE={admin client id}`; restart. Expect the decoder to be created (no `auth.oidc.unavailable`).
3. Admin app: set `VITE_OIDC_ISSUER={issuer}` and `VITE_OIDC_CLIENT_ID={admin client id}`; rebuild (Vite variables are compile-time) and deploy.
4. Leave the other apps on the old issuer until E07-T04.

5. API gateway route (user decision 2026-12-03 (decision 25), Option A; the gateway configuration is host-side, with store E20-T02): route `/api/system/iam/**` to mnd-iam-api with a path rewrite to `/system/iam/**`. The admin app keeps one base URL (`/api`) and one token; no CORS entry for the admin origin. The platform-role, MFA-reset and client-provisioning screens (admin TASK-032, 035, 036) wait for this route.
5a. API gateway step-up route (user decision 2026-12-04, D2, decided host step): route `/api/auth/step-up/**` to mnd-iam-api with a path rewrite to `/auth/step-up/**`, so the proofs accepted by `/system/iam/**` are minted by IAM (`/auth/step-up`, `/completion`, `/totp`). mnd-system-webapp keeps calling `/api/auth/step-up*` (no client change); store-api consumes proofs through IAM `POST /system/step-up/consume`, and its own proof table becomes unused. Owner: the cutover runbook with store E20-T02. Not decided: `/api/auth/mfa/**` to IAM (SR-02 option 3 stays OPEN with the user).
5c. API gateway MFA route (user decision 2026-12-04, I1, SR-02 resolved): route `/api/auth/mfa/**` to mnd-iam-api with a path rewrite to `/auth/mfa/**` (`POST /auth/mfa/enrollment`, `/enrollment/confirmation`, `/recovery-codes/rotation`), next to rules 5 and 5a. mnd-system-webapp builds the MFA setup screen on these routes; chain 3 has no CORS, so the browser reaches them only through the gateway. Owner: the cutover runbook with store E20-T02.
5b. No new gateway rule for `/iam/me` (user decision 2026-12-04, D4): the system web app calls `GET /api/system/iam/me`, which rule 5 rewrites to `GET /system/iam/me`, an alias of `GET /iam/me` served by IAM (same view, any signed-in person). `/api/iam/me` stays on store-api for the admin app (store-issued tokens) until admin moves to IAM tokens; revisit a blanket `/api/iam/me` rule then.
5d. **API keys (user decision 2026-12-05, Q15(a); [E07-T08](../tasks/backlog/E07-T08-api-key-migration-created-by.md)):** before `STORE_IAM_REMOTE_API_KEYS_ENABLED` is turned ON in production, store-api's API keys are migrated with each `created_by` mapped to the IAM identity of the same person (staff email). A key whose creator has no IAM identity is reported (count and ids), never imported silently; the operator decides. `isActivePublishableKey` keeps requiring an active IAM creator. Checklist step 8.0.
6. Non-production issuer cutover is a host action (user decision 2026-12-03 (decision 26g)), validated with an IAM-issued staff token against permission-guarded store routes; keep this runbook in step with store E20-T02.

## 4. Acceptance (host-only)

- [ ] A person opens the admin app, is sent to `{issuer}/oauth2/authorize`, signs in through the upstream, returns to `/auth/callback`, and the app holds an ID token with `iss={issuer}` and `aud={admin client id}`.
- [ ] store-api accepts that token (`POST /auth/login` or its E20-T01 path answers `200`, not `401`/`503`) and resolves the identity.
- [ ] A token with a wrong audience or a wrong issuer is refused by store-api (`401`).
- [ ] After `POST /oauth2/revoke` or a logout, the refresh token no longer works (access tokens stay valid up to 5 minutes, plan R3).
- [ ] IAM logs show `NOTICE audit.authentication.login auth.login.succeeded` and no subject or email.
- [ ] Through the gateway: an admin token issued by IAM reaches `GET /api/system/iam/platform-roles` and `POST /api/system/iam/identities/{id}/mfa-reset` (without a step-up proof the answer is `403 STEP_UP_REQUIRED` from IAM, not a gateway or CORS error) (decision 25).

## 5. Rollback

1. Restore the four recorded values: store-api `IAM_OIDC_ISSUER_URI`/`IAM_OIDC_AUDIENCE`, admin app `VITE_OIDC_ISSUER`/`VITE_OIDC_CLIENT_ID`; restart store-api and rebuild the admin app.
2. Disable store-api's directory push if it should stop calling IAM.
3. Data in `iam_db` created meanwhile is discarded with the non-production database; store-api's own IAM tables were never changed, so people sign in again as before. Nothing else is undone.
