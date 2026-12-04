# E07 Cutover Rehearsal Checklist (non-production stack `mnd-dev`)

**Status:** written by autopilot run 26 under the user decision 2026-12-04 (B1 = a: rehearse the IAM sign-in cutover now on `mnd-dev`; the production date is set by the user after this rehearsal passes). Owner: mnd-iam-api. Built from [E07-T02](E07-T02_EMPTY_DATABASE_START.md), [E07-T03](E07-T03_ISSUER_FIRST.md), [E07-T04](E07-T04_CLIENT_ONBOARDING.md), [E07-T06](E07-T06_NOTIFICATION_CLIENT_RUNBOOK.md) and, read-only, store-api Epic 20 (`20-iam-extraction.md`: E20-T01, T02, T03, T11, O5, O7), the admin, system, and market repositories' `.env.example`/ADRs. **Nothing here was run.** Every step is host-only (this sandbox has no Docker, no `mnd-dev`, no gateway). No host fact is invented: where a source does not settle something it is a numbered **Question** in section 9 and the step says so.

Conventions: *who* = **operator** (the user or whoever runs `mnd-dev`) or **host** (a step the stack does by itself). Settings are given by NAME only; values and secrets come from the deployment's secret store or git-ignored env files, never from chat or the repository. "Rollback" restores the state before that step.

## 0. Scope and what stays OFF

- In: empty `iam_db`, issuer switch for store-api and the admin app, system web app, market web (buyer-web), Zalo Mini App sign-in on a real device, store-directory push with the first reconcile, first platform administrator and store owners, the gateway rules, one `requirePermission` check with an IAM-minted staff token.
- **Stays OFF (user decision 2026-12-04, B2):** `IAM_NOTIFICATION_API_ENABLED` (flipped only after the cutover, E08-T03). So in this rehearsal OTP and email codes do **not** go through mnd-notification-api (Question 9 for what delivers them).
- Out: production, real payments (B3), E20-T05/E07-T05 retirement, store E20-T06 invitations (acceptance in the authorization flow is a later check).

## 1. Prerequisites (all before step 2)

| # | Who | Prerequisite | Expected | Rollback |
|---|---|---|---|---|
| P1 | operator | Images built from the current `main` of mnd-iam-api, mnd-store-api, mnd-admin-webapp, mnd-system-webapp, mnd-market-application. Write each image tag and commit into the evidence block (section 10). Vite variables are compile-time: the three web images are rebuilt in steps 10.1 to 10.3 with the values below, so build them then, not now. | Tags exist and the commits are recorded. | Rebuild the previous tag. |
| P2 | operator | **Zalo Mini App secret key rotation done by the user** (Zalo console). Set the new value as `IAM_ZALO_MINI_APP_SECRET_KEY` (IAM) and in whatever store-api setting currently holds the old key (name not found in the files read; Question 7). Never write it into a file in the repository. | Zalo accepts the new key; the old key no longer works. | None: a rotated key cannot be restored; do P2 first so nothing is set twice. |
| P3 | operator | A Google OAuth client for the IAM upstream: authorized redirect URI `<IAM issuer>/login/oauth2/code/google` (Spring's default). Names in IAM: `SPRING_SECURITY_OAUTH2_CLIENT_REGISTRATION_GOOGLE_CLIENT_ID`, `..._CLIENT_SECRET` (registration id `google`; `scope=openid,email,profile` if the host's Spring does not add it by itself). | The registration id `google` is the stored `provider` of every identity. | Remove the two variables: nobody can sign in. |
| P4 | operator | Decide the profile of IAM on `mnd-dev` (Question 1). This checklist assumes **ASSUMPTION (needs user confirmation): `SPRING_PROFILES_ACTIVE=prod`** (https issuer, no `mock` upstream, secrets required) because the rehearsal should mirror production. | Startup guards active. | n/a |
| P5 | operator | A public host name for the IAM issuer, https, no trailing slash (Question 4). `<ISSUER>` below is its value of `IAM_ISSUER_URI`. | `curl -s <ISSUER>/.well-known/openid-configuration` answers from the network of the apps and store-api (step 4). | n/a |
| P6 | operator | PostgreSQL 16+ with an empty database `iam_db` and its own user. | `\dt` shows no tables. | Drop and recreate `iam_db`. |
| P7 | operator | Record the **current** values for rollback (sections 8 and 10): store-api `IAM_OIDC_ISSUER_URI`, `IAM_OIDC_AUDIENCE`, and the five `STORE_IAM_*`/`STORE_API_ERRORS_AUTH_CODES_ENABLED` settings; each web app's `VITE_OIDC_ISSUER`, `VITE_OIDC_CLIENT_ID`, `VITE_IAM_ROUTES_LIVE`; the gateway's route table. | A text copy outside the repository. | n/a |
| P8 | operator | Client release notice for the 401/403 envelope codes sent to the web apps (store E20-T10: `STORE_API_ERRORS_AUTH_CODES_ENABLED=true` goes ON with the switch, after the notice in `/contracts/backend-notes/`). | Notice sent. | n/a |

## 2. IAM first start (empty database, P6)

Everything in steps 2 to 5 is IAM-only; store-api and the apps are untouched. **Browser clients are registered from configuration here**, so the first administrator can sign in at step 6 (the client routes of step 8 need an administrator).

| # | Who | Command or setting (names) | Expected result | Rollback |
|---|---|---|---|---|
| 2.1 | operator | IAM environment: `SPRING_PROFILES_ACTIVE`, `IAM_DB_URL`, `IAM_DB_USERNAME`, `IAM_DB_PASSWORD`, `IAM_ISSUER_URI`=`<ISSUER>`, `IAM_TOKEN_DIGEST_KEY`, `IAM_SIGNING_KEY_ENCRYPTION_KEY`, `IAM_MFA_ENCRYPTION_SECRET`, `IAM_VERIFICATION_CODE_HMAC_SECRET` (each Base64 or text of at least 32 bytes as `.env.example` says; generate with `openssl rand -base64 32`, store in the secret store). **Keep `IAM_SIGNING_KEY_ENCRYPTION_KEY`**: losing it loses the signing keys. | Variables set; none printed. | Unset. |
| 2.2 | operator | `IAM_TRUSTED_PROXIES` = the gateway's address or CIDR (without it every client shares the proxy's address in the rate limits; the default honours no forwarded header, so the Google redirect URI would be built from the internal host). | Set. | Unset. |
| 2.3 | operator | `IAM_CORS_ALLOWED_ORIGINS` = exact origins, comma-separated: admin, system, market web (plus the Mini App origin, Question 3). No wildcard. | Set. | Unset. |
| 2.4 | operator | Browser clients from configuration (`IAM_CLIENTS_BROWSER_<n>_CLIENT_ID`, `_REDIRECT_URIS`, `_POST_LOGOUT_REDIRECT_URIS`, `_SCOPES`): `0` admin app (`admin-web`, redirect `https://<admin origin>/auth/callback`, post-logout `https://<admin origin>/`), `1` system app (`system-web`, `https://<system origin>/auth/callback`, post-logout `https://<system origin>/`, scopes `profile,email`), `2` market web (`market-web`, `https://<market origin>/auth/callback`, no post-logout URI: ADR-004 defers ending the provider session). Client ids are examples; the id is the token audience and the app's `VITE_OIDC_CLIENT_ID`. **ASSUMPTION (needs user confirmation): ids `admin-web`, `system-web`, `market-web`.** | See 2.7. | Remove the entries (an existing client stays; register a new id to change one). |
| 2.5 | operator | `IAM_ACCESS_TOKEN_EXTRA_AUDIENCES=store-api` (user decision Q11); add `notification-api` after it (`store-api,notification-api`) per the E07-T06 runbook section 3: harmless, ready for E08. | Person access tokens get `aud=[client id, store-api, (notification-api)]`. | Unset. |
| 2.6 | operator | Self-registration ON for the rehearsal: `IAM_SELF_REGISTRATION_ENABLED=true` (buyers and the first people are created at first sign-in). | Set. **Question 2 asks whether it stays ON at production.** | Set `false`. |
| 2.7 | host | Start IAM. | Flyway applies `V001`-`V017` (latest migration of this repository); one RS256 key is generated (`NOTICE audit.sso.signing_key`); default platform roles created; each browser client `NOTICE audit.sso.browser_client`; no `CRITICAL`. `GET <ISSUER>/health/readiness` is `UP`. | Stop IAM; drop `iam_db` (P6). |
| 2.8 | operator | Providers: P3 variables (2.1 list). With `prod`, an upstream without `client-secret` stops startup. | Startup succeeds. | n/a |

## 3. Check the issuer from the network the others use

| # | Who | Command | Expected | Rollback |
|---|---|---|---|---|
| 3.1 | operator | From the store-api container and from a laptop on the web apps' network: `curl -s <ISSUER>/.well-known/openid-configuration` and `curl -s <ISSUER>/oauth2/jwks`. | `issuer` equals `IAM_ISSUER_URI` exactly; JWKS lists one key, public members only. | n/a |
| 3.2 | operator | Send a forged `X-Forwarded-For` from outside the gateway to a rate-limited route (`POST <ISSUER>/oauth2/token` with bad credentials) and see the address in the IAM log. | The rate-limited address is the real client address (F1), not the forged one. | n/a |

## 4. First platform administrator (E07-T02 section 4; P6 workaround, **GAP**)

The code has no route for this: it is the documented operator workaround, with one manual SQL statement. Not tested against a real deployment.

| # | Who | Step | Expected | Rollback |
|---|---|---|---|---|
| 4.1 | operator | The future administrator signs in once at the system (or admin) app login through `google` (needs step 10.2 or 10.1, **or** a plain authorization request from the browser to `<ISSUER>/oauth2/authorize` with the client `system-web`, PKCE `S256`, any state; the shortcut avoids rebuilding the app first). | `NOTICE audit.authentication.login auth.login.succeeded authIdentity=<id>`; the identity exists. | Delete the identity rows (non-production). |
| 4.2 | operator | Read `<id>` from the log line; `INSERT INTO "user" (id, email) VALUES ('<id>', '<email>');` in `iam_db` (staff profile with the same id). | One row. | `DELETE` that row. |
| 4.3 | operator | Set `IAM_RBAC_BOOTSTRAP_PLATFORM_ADMINS=<id>`, set `IAM_SELF_REGISTRATION_ENABLED` back to `false` **only if** buyers are not rehearsed yet (the buyer step 10.3 needs it ON: then leave it ON; Question 2), restart IAM. | `NOTICE rbac.platformRole.granted actor=bootstrap`; no `CRITICAL rbac.platform.startup.failed`. | Unset the variable, restart. |
| 4.4 | operator | The administrator enrolls TOTP: `POST /auth/mfa/enrollment` then `/enrollment/confirmation` with a bearer access token of that person, through the gateway rule `/api/auth/mfa/**` (5.3) or the system app's MFA screen (10.2). Platform permissions are effective only with an enabled factor. | `NOTICE audit.mfa.factor`; `GET /system/iam/me` shows `mfaEnabled=true` and the platform permissions after a new sign-in. | Admin reset `POST /system/iam/identities/{id}/mfa-reset`, or delete the factor row (non-production). |

Order note: 4.4 needs the gateway MFA rule (5.3) or the system app (10.2); do section 5 before 4.4 if the app is not rebuilt yet. Section 6 needs the administrator, so it comes after 4.4 (Question 5).

## 5. Gateway rules (host-side, central gateway of `mnd-dev`)

Operator adds these, in this order, before any client points at IAM. Rule syntax is the gateway's (not in any source read; Question 6 asks where it lives).

| # | Route | Target | Source | Expected | Rollback |
|---|---|---|---|---|---|
| 5.1 | `/api/system/iam/**` | IAM, rewrite to `/system/iam/**` | decision 25 | An IAM admin token reaches `GET /api/system/iam/platform-roles` (also `/api/system/iam/me`, alias of `/iam/me`, D4). | Remove the rule. |
| 5.2 | `/api/auth/step-up/**` | IAM, rewrite to `/auth/step-up/**` | D2 | Proofs accepted by `/system/iam/**` are minted by IAM. | Remove. |
| 5.3 | `/api/auth/mfa/**` | IAM, rewrite to `/auth/mfa/**` | I1, SR-02 | `POST /api/auth/mfa/enrollment` answers from IAM. | Remove. |
| 5.4 | **No** blanket `/api/iam/me` rule | `/api/iam/me` stays on store-api | D4 | Admin keeps using store-issued `/iam/me` until it moves to IAM tokens. | n/a |
| 5.5 | Not decided: `/api/auth/phone-verification/**`, `/api/auth/email-verification/**`, `/api/auth/identity-link/**`, `/api/auth/devices/**` | IAM owns these routes after the cutover (E20-T08, E04-T03/T07), no gateway decision exists | Question 8 | Skipped in this rehearsal unless the user decides. | n/a |
| 5.6 | IAM's own protocol endpoints (`/oauth2/**`, `/.well-known/**`, `/login/**`, `/connect/logout`, `/userinfo`) | published on the issuer host, **not** under `/api` (Question 4) | issuer is a host-level URL | Step 3.1 passes. | n/a |

(Admin and system apps send `/api/system/iam/**`, `/api/auth/step-up*`, `/api/auth/mfa*` with the IAM access token as bearer; chain 3 has no CORS by design, so the browser reaches those routes only through the gateway.)

## 6. Service clients and first stores (needs the administrator of step 4)

The client-provisioning routes exist (E03-T06 operator route; the "no route" wording in E07-T04 section 1 is out of date, corrected there in this run). Each call needs permission `platform.iam.clients.manage` and a `PLATFORM_ROLE_CHANGE` step-up proof for target `client:<clientId>` in header `X-Step-Up-Token`. A proof is single use, 5 minutes: mint one per call with `POST /api/auth/step-up/totp` (`{action:"PLATFORM_ROLE_CHANGE", targetRef:"client:<clientId>", code:"<TOTP>"}`); the system or admin app's client-provisioning screen (admin TASK-036) does this for the operator (Question 5 on how the operator gets a bearer for `curl`).

| # | Who | Step | Expected | Rollback |
|---|---|---|---|---|
| 6.1 | operator | `POST /api/system/iam/clients/service` body `{clientId:"store-api", scopes:["iam.store_directory.write","iam.step_up.consume","iam.phone_verification.read","iam.api_keys.introspect","iam.zalo_location.resolve"]}` | `200`; the secret is in the response **once**; `NOTICE audit.sso.machine_client`. Store the secret in store-api's secret store at once (step 7). | `POST .../clients/store-api/secret` rotates it (same proof rules). |
| 6.2 | operator | `POST /api/system/iam/clients/mini-app` body `{clientId:"<mini app client id>"}` (name: Question 3). | `200`, no secret. | Register a new id (an existing one cannot be changed). |
| 6.3 | operator | POS clients later (`/clients/pos`, `{clientId, storeId}`): not in this rehearsal. | n/a | n/a |
| 6.4 | host | Token check: `POST <ISSUER>/oauth2/token` with HTTP Basic, `grant_type=client_credentials`. | Access token, 5 minutes. | n/a |

## 7. store-api: directory push, then the resource server (E20-T03, E20-T02, E20-T01)

Names are store-api's (`.env.example` there). Order: push first, so the first reconcile replays every store once, before anything points at IAM for tokens.

| # | Who | Setting (names) | Expected | Rollback |
|---|---|---|---|---|
| 7.1 | operator | `STORE_IAM_DIRECTORY_BASE_URL`, `STORE_IAM_DIRECTORY_TOKEN_URI`, `STORE_IAM_DIRECTORY_CLIENT_ID` (`store-api`), `STORE_IAM_DIRECTORY_CLIENT_SECRET` (from 6.1); also the shared machine client `STORE_IAM_MACHINE_BASE_URL`, `_TOKEN_URI`, `_CLIENT_ID`, `_CLIENT_SECRET` (same credentials). | Set. | Unset. |
| 7.2 | operator | `STORE_IAM_DIRECTORY_PUSH_ENABLED=true`; **`STORE_IAM_DIRECTORY_SEND_OWNER` stays unset/false** until step 11 (Q22: no owner until the sign-in switch). Restart store-api. | Reconcile replays every store: IAM answers `200` (then `STALE` for a replay); each store appears in `store_directory`; `NOTICE audit` of the store registration. An ownerless push registers the store only (no roles yet). | `STORE_IAM_DIRECTORY_PUSH_ENABLED=false`. |
| 7.3 | operator | Remote switches (each default OFF), turn ON one by one and test: `STORE_IAM_REMOTE_STEP_UP_ENABLED`, `STORE_IAM_REMOTE_PHONE_LOOKUP_ENABLED`, `STORE_IAM_REMOTE_API_KEYS_ENABLED`. Phone lookup and step-up consume are only exercised if the matching client flow exists (Question 9). | Step-up consume answers `200` for a fresh proof; a reused one `403 STEP_UP_REQUIRED`. | Set `false`. |

## 8. The switch (store-api, admin app)

| # | Who | Setting | Expected | Rollback |
|---|---|---|---|---|
| 8.1 | operator | store-api resource server (E20-T01/T02, decision 26g): `STORE_IAM_RESOURCE_SERVER_ENABLED=true`, `STORE_IAM_ISSUER`=`<ISSUER>`, `STORE_IAM_JWKS_URL`=`<ISSUER>/oauth2/jwks`, `STORE_IAM_AUDIENCE=store-api` (O5), `STORE_API_ERRORS_AUTH_CODES_ENABLED=true` (E20-T10, after P8). Restart store-api. | Decoder created, no `auth.oidc.unavailable`. | Restore the P7 values; restart. |
| 8.2 | operator | If the apps still call store-api `POST /auth/login` with an ID token (admin app: yes, per its identity spec; market web: yes, ADR-004): also `IAM_OIDC_ISSUER_URI`=`<ISSUER>` and `IAM_OIDC_AUDIENCE`=`<one client id>` (store-api accepts **one** audience; ID-token audience = client id). **ORDER CONFLICT / Question 3 (3b).** | See the question. | Restore P7. |
| 8.3 | host | A token with the wrong issuer or audience. | `401` from store-api. | n/a |

## 9. Questions (gaps found)

Numbers are for the user's answers; each has options and a recommendation. None is decided here.

1. **Profile of IAM on `mnd-dev`.** The runbooks say `prod` (https, no `mock`, secrets mandatory) or `dev` (mock upstream, self-registration, localhost CORS, test client). Options: (a) `prod`, real Google upstream; (b) `dev`. *Recommendation (a): the rehearsal should prove the production guards.* Used as ASSUMPTION P4.
2. **Self-registration at production.** The market needs it ON (ADR-004 "Backend configuration"); the staff path must not create staff (it does not). Options: (a) ON at production (buyers self-register; staff still need an invitation or a role grant); (b) ON only for the buyer client. (b) is not built. *Recommendation (a), and step 4.3 keeps it ON.* **ASSUMPTION (needs user confirmation).**
3. **Mini App and market web paths after the switch.** (3a) Market ADR-012 calls store-api `POST /auth/zalo-mini-app`; IAM serves the exchange at `POST /oauth2/token` (`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, `subject_token_type=urn:mnd:iam:token-type:zalo-mini-app-access-token`, `client_id`, optional `phone_token`). No market task in the files read moves to it, and the client id for the Mini App is not named. Options: (a) the Mini App calls IAM directly with an absolute IAM URL (needs its Zalo-served origin in `IAM_CORS_ALLOWED_ORIGINS`, origin unknown until a real device runs); (b) store-api proxies the exchange (store-api change). *Recommendation (a); name the client `market-mini-app`.* **ASSUMPTION.** (3b) Admin and market web send the **ID token** to store-api `POST /auth/login` where `aud` = their own client id, but store-api accepts one `IAM_OIDC_AUDIENCE`: only one app signs in. Options: (a) clients use the IAM **access token** (carries `store-api`, resource-server path E20-T01) and drop `/auth/login` (client change); (b) store-api accepts a list of audiences (store change; E20-T02 rejected this for access tokens, O5); (c) rehearse admin first, others later. *Recommendation (a).*
4. **Where IAM is published.** No source names the issuer URL. Options: (a) own host (`https://iam.<domain>`), gateway or reverse proxy forwards it; (b) a path under the gateway host (not supported: protocol endpoints and `/login` assume the issuer is the root). *Recommendation (a).*
5. **How the operator calls the client routes (6.1, 6.2) the first time.** They need an administrator's bearer token and a TOTP proof; `curl` needs the token. Options: (a) use the admin app's client-provisioning screen (TASK-036; needs `VITE_IAM_ROUTES_LIVE=true`, 10.1 or 10.2); (b) copy the access token from the browser's memory (no storage by design) for one `curl`; (c) a small CLI (new code). *Recommendation (a), with `curl` fallback.* This also fixes the order: administrator (4) before clients (6).
6. **Where the gateway rules live.** "Central API gateway in `mnd-dev`" is not in any file read; the rules in section 5 are written as route/target/rewrite only. The user states file and syntax, or the orchestrator adds them to a store-api/host note. *Recommendation: the host owner records the file path in the evidence block.*
7. **Zalo key rotation window.** Rotating the Mini App secret key breaks store-api's own Zalo verification until its setting has the new key, and until the Mini App is moved to IAM both services need the same key. Options: (a) rotate at the start of the rehearsal, set both; (b) rotate on the day IAM takes over. *Recommendation (a); the store-api setting name was not found in the files read (host fact, not invented).*
8. **Person-facing `/auth/**` routes beyond step-up and MFA** (`phone-verification`, `email-verification`, `identity-link`, `devices`): IAM serves them; only step-up and MFA have gateway decisions (D2, I1). Options: (a) add rules for all four at the cutover, rehearse only the ones whose delivery works; (b) decide later, leave them on store-api. *Recommendation (a); needs a user decision because store-api's own tables stop being the source.*
9. **OTP/email delivery during the rehearsal.** The notification switch is OFF, so IAM sends nothing real: the dev OTP sink and dev email sink are refused with `prod`, and SMTP (`IAM_SMTP_HOST`, `IAM_VERIFICATION_FROM`) is the only real email path. Options: (a) configure SMTP in IAM for the rehearsal (user supplies credentials); (b) rehearse with the `dev` profile (Question 1); (c) skip phone/email verification checks. *Recommendation (c), with TOTP as the step-up method; (a) only if the user wants phone checks.*
10. **First platform administrator needs `INSERT INTO "user"`.** Known GAP of E07-T02 section 4 (a code route would be new work). Options: (a) accept the manual SQL for the rehearsal and production (one person, once); (b) build a bootstrap command or route (needs a decision: a new privileged path). *Recommendation (a).*
11. **Owners after the first reconcile.** Q22: no owner field until the sign-in switch; the code grants `STORE_OWNER` on any `active` push that names an owner while the store has no active `store.roles.manage` holder, even when the push is `STALE`. store-api's documents do not say whether turning `STORE_IAM_DIRECTORY_SEND_OWNER` on re-sends every store. Options: (a) store-api re-runs the reconcile when the owner switch turns on (confirm with store-api); (b) the operator grants owners through the role routes. *Recommendation (a); asked in the store-api note.*
12. **Google redirect URI and forwarded headers.** `{baseUrl}/login/oauth2/code/google` is built from the request; it is right only if `IAM_TRUSTED_PROXIES` covers the proxy. Included in 2.2 and 3.2; no decision needed unless the proxy cannot send `X-Forwarded-*`.

## 10. Per-client sign-in checks

For each, "signs in" = authorize → Google → callback → token, the access token verifies against `<ISSUER>/oauth2/jwks`, the IAM log shows `NOTICE audit.authentication.login auth.login.succeeded` and no subject or email.

| # | Who | Client | Setting (names) | Check | Expected | Rollback |
|---|---|---|---|---|---|---|
| 10.1 | operator | Admin app (`mnd-admin-webapp`) | `VITE_OIDC_ISSUER`=`<ISSUER>`, `VITE_OIDC_CLIENT_ID`=`admin-web`, `VITE_OIDC_SCOPE=openid email profile`; after the gateway rules `VITE_IAM_ROUTES_LIVE=true`; rebuild and deploy. | Sign in; open Platform roles (`/api/system/iam/platform-roles`) and a role grant (needs a step-up proof). | ID token `iss=<ISSUER>`, `aud=admin-web`; the screens answer from IAM; without a proof `403 STEP_UP_REQUIRED` from IAM (not a gateway or CORS error). | Restore the P7 values and rebuild. |
| 10.2 | operator | System app (`mnd-system-webapp`) | `VITE_OIDC_ISSUER`, `VITE_OIDC_CLIENT_ID`=`system-web`, `VITE_OIDC_SCOPE`, `VITE_OIDC_POST_LOGOUT_REDIRECT_URI=https://<system origin>/`, `VITE_IAM_ROUTES_LIVE=true`; rebuild and deploy. | Sign in; `/api/system/iam/me` shows identity and permissions; set up MFA at the MFA screen (`/api/auth/mfa/**`); wait past the access-token lifetime and see the silent renewal (rotating refresh token in memory, D1); sign out (revoke, then `<ISSUER>/connect/logout?...`, D6). | Signed in and out; after logout the refresh token fails; a replayed old refresh token revokes the authorization (`WARNING sso.refresh_token.reuse_detected`). | Restore P7 and rebuild. |
| 10.3 | operator | Market web (`mnd-market-application`, buyer-web) | `VITE_OIDC_ISSUER`, `VITE_OIDC_CLIENT_ID`=`market-web` (both public); rebuild and deploy. | Sign in at checkout; `POST /me/customer` works after sign-in. | Blocked by Question 3 (3b) until the user decides; with option (a) the bearer is the IAM access token. | Restore P7 and rebuild. |
| 10.4 | operator | Mini App on a **real device** | Absolute IAM URL and client id in the Mini App build (names: Question 3); `IAM_ZALO_MINI_APP_ENABLED=true`, `IAM_ZALO_MINI_APP_SECRET_KEY` (P2; `IAM_ZALO_MINI_APP_DEV_STUB_ENABLED` stays `false`, refused with `prod`). | Sign in in Zalo; exchange at `/oauth2/token`. | A 15-minute access token, no refresh token, `amr=["zalo"]`; provider `zalo_mini_app`; an identity with TOTP is refused. | `IAM_ZALO_MINI_APP_ENABLED=false`. |
| 10.5 | operator | Revocation | `POST <ISSUER>/oauth2/revoke` with the client id (no secret) | Refresh token stops working; access tokens stay valid up to 5 minutes (plan R3). | As written. | n/a |

## 11. Store owners and store roles (after 7.2 and 8.1)

| # | Who | Step | Expected | Rollback |
|---|---|---|---|---|
| 11.1 | operator | Each store owner signs in once at the admin app (creates the IAM identity). | Identity exists. | n/a |
| 11.2 | operator | `STORE_IAM_DIRECTORY_SEND_OWNER=true` on store-api (part of the switch, Q22), restart; reconcile (Question 11). The push carries `ownerIdentityId` = the owner's IAM `sub`. An owner who has not signed in yet gets `404`, store-api retries. | `ownership.ownerGranted=true`; `NOTICE rbac.storeRole.granted ... actor=provisioning`; five default roles per store. | `STORE_IAM_DIRECTORY_SEND_OWNER=false`; grant owners through `/iam/stores/{storeId}/roles` meanwhile. |
| 11.3 | operator | The owner's next token (new sign-in) has `store_id` and `store_permissions`. | Claims present. | n/a |

## 12. store-api `requirePermission` check with an IAM-minted staff token (Epic 20 O7)

| # | Who | Step | Expected | Rollback |
|---|---|---|---|---|
| 12.1 | operator | With the store owner's IAM access token (aud contains `store-api`, `store_id`, `store_permissions`): call a store-scoped, permission-guarded route (for example a store settings read) on `/api/...`; then the same call without the permission (a second role) and with an expired token. | Owner `200`; missing permission `403` with code `FORBIDDEN` (E20-T10 on); expired or wrong-issuer token `401` `UNAUTHORIZED`. | Restore P7. |
| 12.2 | operator | A platform route with the administrator's token (TOTP enrolled), then the same with a token of an administrator without a TOTP factor. | First `200`; second refused (platform permissions are not effective without MFA). | n/a |
| 12.3 | operator | After 12.1: `POST <ISSUER>/oauth2/revoke` or `revokeAllForIdentity`; the same token. | Valid up to 5 minutes, then `401` (cutoff). | n/a |

## 13. Whole-rehearsal rollback

Restore P7 in reverse order: web apps (rebuild), gateway rules (remove 5.1-5.3), store-api (`STORE_IAM_RESOURCE_SERVER_ENABLED=false`, `IAM_OIDC_*` old values, `STORE_API_ERRORS_AUTH_CODES_ENABLED` old value, push and remote switches OFF), then stop IAM. `iam_db` is discarded with the non-production database; store-api's own IAM tables were never changed, so people sign in as before. A rotated Zalo key stays rotated.

## 14. Rehearsal PASSED evidence (the user fills this in)

| Field | Value |
|---|---|
| Date and time of the run | |
| Rehearsal run by | |
| Commits / image tags: mnd-iam-api | |
| mnd-store-api | |
| mnd-admin-webapp | |
| mnd-system-webapp | |
| mnd-market-application | |
| Gateway rule file / commit | |

| Step | Result (PASS / FAIL / SKIPPED) | Evidence (log line id, status code; no secret) | Notes |
|---|---|---|---|
| P1-P8 prerequisites | | | |
| 2.7 IAM first start, `/health/readiness` UP | | | |
| 3.1 issuer and JWKS from the apps' network | | | |
| 3.2 forged `X-Forwarded-For` ignored | | | |
| 4 first platform administrator, TOTP enrolled | | | |
| 5.1-5.3 gateway rules live | | | |
| 6.1 store-api service client, 6.4 token | | | |
| 7.2 first reconcile (`200`, then `STALE`) | | | |
| 7.3 step-up consume (and phone/API-key lookups if enabled) | | | |
| 8.1 resource server on; 8.3 wrong issuer/audience `401` | | | |
| 10.1 admin app sign-in and platform roles through the gateway | | | |
| 10.2 system app sign-in, MFA, renewal, sign-out | | | |
| 10.3 market web sign-in | | | |
| 10.4 Mini App on a real device | | | |
| 10.5 revocation | | | |
| 11 store owners granted | | | |
| 12.1 `requirePermission` with an IAM staff token (O7) | | | |
| 12.2 platform route with and without MFA | | | |
| 12.3 revocation cutoff | | | |
| Notification switch still OFF (`IAM_NOTIFICATION_API_ENABLED=false`) | | | |

**Rehearsal PASSED:** [ ] yes, all non-skipped steps PASS and every SKIPPED step has the user's reason. **Signed off by the user (date):** ______. Only then the user sets the production date (B1); the notification flip (E08-T03) comes after the production cutover.
