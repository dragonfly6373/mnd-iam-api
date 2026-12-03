# E07-T03: Issuer First (M1) — Switching store-api and the Admin App to `mnd-iam-api`

**Status:** runbook, written by autopilot run 9 from the code and documents of both repositories. Nothing here was run against a real deployment: acceptance is **SKIPPED: host-only** (needs a non-production environment with both services). Prerequisite: the empty-database start ([E07-T02](E07-T02_EMPTY_DATABASE_START.md)) is done and its section 5 check list is green.

Scope: configuration only, in a **non-production** environment first (store-api E20-T02). P6 is resolved (user decision 2026-12-03): no production users, so no subject mapping and no data copy; people sign in again and are provisioned in the empty IAM database.

## 1. Facts both sides rely on

- Issuer: `IAM_ISSUER_URI` of this service (https, no trailing slash with `prod`). `iss` of every token and the `issuer` of `/.well-known/openid-configuration` equal it exactly.
- store-api settings (its ADR-076 D2): `IAM_OIDC_ISSUER_URI` and `IAM_OIDC_AUDIENCE` (`iam.authentication.oidc.issuer-uri` / `.audience`); the decoder exists only when both are set.
- Admin app settings (its `.env.example`): `VITE_OIDC_ISSUER` equals `IAM_OIDC_ISSUER_URI`; `VITE_OIDC_CLIENT_ID` equals `IAM_OIDC_AUDIENCE`; the redirect URI `<origin>/auth/callback` is registered.
- The **audience** of an ID token from this service is the `client_id` of the client that asked for it. So `IAM_OIDC_AUDIENCE` = `VITE_OIDC_CLIENT_ID` = the registered client id of the admin app. One audience value serves one client: a second app (system or market web app) needs its own audience, or store-api must accept a list (store-api change, not decided here).
- Tokens are RS256, verified against `GET {issuer}/oauth2/jwks`. Access tokens live 5 minutes for machine clients; refresh rotation applies to browser clients (E03-T04).

## 2. Before the switch

1. **Register the admin app's client** (public client, authorization code + PKCE `S256`, exact `https` redirect URI `<origin>/auth/callback`, scopes `openid email profile`; `ClientPolicy` rejects anything else). **Done in E07-T04 (run 10):** register it from configuration (`IAM_CLIENTS_BROWSER_0_*`, see [E07-T04_CLIENT_ONBOARDING.md](E07-T04_CLIENT_ONBOARDING.md)); the client id is also the token audience.
2. **CORS:** set `iam.cors.allowed-origins` (`IAM_CORS_ALLOWED_ORIGINS`) to the admin app's origin (exact, no wildcard).
3. **Upstream provider:** at least one real upstream (`spring.security.oauth2.client.registration.<id>.*`); the `mock` upstream is refused with `prod`. Without one nobody can sign in. Google needs a client id and secret from the user; Apple (E03-T12) and Zalo web (E03-T13) are optional and need theirs.
4. **First people:** the platform administrator workaround and the store-owner **GAP** of E07-T02 §4 are still open; the sign-in test in §4 below needs only an ordinary identity (`IAM_SELF_REGISTRATION_ENABLED=true`), while the admin app's pages need permissions.
5. **store-api's service client:** register it (E07-T02 step 4) and store its credentials in store-api's secret store. Enable store-api's directory push (`STORE_IAM_DIRECTORY_*`) **before** the switch so the first reconcile replays every store once (its E20-T03); check `PUT /system/store-directory/{storeId}` answers `200`.
6. **Owner reference ordering (run 11, OPEN conflict, see the run 11 note in [07-cutover](../tasks/07-cutover.md)).** store-api's push names the owner by its *local* identity id (store E20-T11); IAM expects the IAM `sub`. They are equal only with a data copy, which P6 excludes. Switch the issuer first (§3) and let the owners sign in once, but do not rely on the owner push to register stores until the user picks a resolution (store-api maps the owner to the IAM `sub`; or IAM accepts another reference; or the push omits the owner and owners are granted through roles or invitations). A `404` from the push is expected until then.
7. Write down the current values of the four settings (rollback, §5).

## 3. The switch

Order matters: the issuer must already answer before anything points at it.

1. `GET {issuer}/.well-known/openid-configuration` and `/oauth2/jwks` answer from the network the apps and store-api use.
2. store-api (needs its E20-T01, the JWT resource-server path on the new issuer's JWKS): set `IAM_OIDC_ISSUER_URI={issuer}` and `IAM_OIDC_AUDIENCE={admin client id}`; restart. Expect the decoder to be created (no `auth.oidc.unavailable`).
3. Admin app: set `VITE_OIDC_ISSUER={issuer}` and `VITE_OIDC_CLIENT_ID={admin client id}`; rebuild (Vite variables are compile-time) and deploy.
4. Leave the other apps on the old issuer until E07-T04.

## 4. Acceptance (host-only)

- [ ] A person opens the admin app, is sent to `{issuer}/oauth2/authorize`, signs in through the upstream, returns to `/auth/callback`, and the app holds an ID token with `iss={issuer}` and `aud={admin client id}`.
- [ ] store-api accepts that token (`POST /auth/login` or its E20-T01 path answers `200`, not `401`/`503`) and resolves the identity.
- [ ] A token with a wrong audience or a wrong issuer is refused by store-api (`401`).
- [ ] After `POST /oauth2/revoke` or a logout, the refresh token no longer works (access tokens stay valid up to 5 minutes, plan R3).
- [ ] IAM logs show `NOTICE audit.authentication.login auth.login.succeeded` and no subject or email.

## 5. Rollback

1. Restore the four recorded values: store-api `IAM_OIDC_ISSUER_URI`/`IAM_OIDC_AUDIENCE`, admin app `VITE_OIDC_ISSUER`/`VITE_OIDC_CLIENT_ID`; restart store-api and rebuild the admin app.
2. Disable store-api's directory push if it should stop calling IAM.
3. Data in `iam_db` created meanwhile is discarded with the non-production database; store-api's own IAM tables were never changed, so people sign in again as before. Nothing else is undone.
