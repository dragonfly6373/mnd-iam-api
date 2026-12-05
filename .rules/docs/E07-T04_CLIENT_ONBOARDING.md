# E07-T04: Client Onboarding (configuration list per repository)

**Status:** built by autopilot run 10 as far as it goes without a deployment. Nothing here was run against a real environment; the sign-in of each real app is host-only. Sibling repositories were not read: the names below come from `E07-T03_ISSUER_FIRST.md` (admin app, store-api) and from this repository's code; anything else is marked *unknown*.

## 1. How a client gets registered

| Kind | How | Secret |
|---|---|---|
| Web and mobile apps (authorization code + PKCE, refresh) | **Configuration at startup** (`BrowserClientRegistrar`, below) or `BrowserClientContract.registerBrowserClient` | none (public client) |
| Zalo Mini App (token exchange) | `MachineClientContract.registerMiniAppClient` | none |
| store-api and other services | `MachineClientContract.registerServiceClient` | returned once |
| POS terminals | `MachineClientContract.registerPosClient` | returned once |

The last three have no startup path or route: a secret must be shown once to the operator, so they stay an operator call (no platform permission for it is decided). **Remaining gap:** nothing in this repository runs that call for an operator on a deployed instance (no CLI, no route); until a platform permission and route are decided (user), it needs a one-off `jshell`/test harness or a small admin command added later. Browser clients do not have this gap.

**Correction (run 26, 2026-12-04):** the "no route" wording above is out of date. Since E03-T06 (user decision 2026-12-03, Q20) the operator route exists: `POST /system/iam/clients/service|pos|mini-app` and `/system/iam/clients/{clientId}/secret` (permission `platform.iam.clients.manage`, `PLATFORM_ROLE_CHANGE` step-up proof, secret shown once). The rehearsal uses it ([checklist](E07-CUTOVER_REHEARSAL_CHECKLIST.md) section 6).

### Browser clients from configuration

`iam.clients.browser[n]` (environment `IAM_CLIENTS_BROWSER_<n>_…`, listed in `.env.example`):

| Property | Meaning |
|---|---|
| `client-id` | `[a-z0-9][a-z0-9._-]{2,63}`; this is also the token audience |
| `name` | display name (optional) |
| `redirect-uris` | comma-separated exact URIs: `https`, a loopback IP over `http`, a private-use scheme with a dot (`com.mnd.market://callback`); `localhost` only outside `prod`; no wildcard |
| `post-logout-redirect-uris` | same rules; where `/connect/logout` may send the browser back |
| `scopes` | `openid` is always added; `profile`, `email` optional |
| `self-registration` | `true` lets an unknown person create an account at first sign-in through this client; default `false` (user decision 2026-12-04, cutover Q2: only the buyer clients, i.e. the market web client; admin and system clients stay `false`). Needs the master switch `IAM_SELF_REGISTRATION_ENABLED=true` as well. Unlike the other properties it is applied to a client that already exists, at every startup |
| `refresh-tokens` | `true` gives the client the `refresh_token` grant and a rotating refresh token; default `false` = no refresh token (user decision 2026-12-05 (batch), item 11: `market-web`; corrected by decision 2026-12-05 (stack/ADR-103) item 9: `system-web` keeps refresh tokens too (decision 2026-12-04 D1, `IAM_CLIENTS_BROWSER_1_REFRESH_TOKENS=true`); only `admin-web` gets none). Applied to a client that already exists at every startup (absent or `false` takes the grant away). Idle limit `IAM_BROWSER_REFRESH_IDLE_TIMEOUT` (default `PT8H`, confirmed by user decision 2026-12-05 (stack/ADR-103); revisit after the rehearsal) and chain end `IAM_BROWSER_REFRESH_ABSOLUTE_LIFETIME` (default `P7D`, confirmed by user decision 2026-12-05 (stack/ADR-103); revisit after the rehearsal) |

Fixed by the service: public client, PKCE `S256` required, no consent screen, access token 10 minutes; a refresh token only with the `refresh-tokens` setting (8 h idle, rotating; lifetimes confirmed by user decision 2026-12-03 (E); scopes `openid profile email`; the dev `login-test` client uses the same). Idempotent: an existing client id is left as it is; to change one, register a new id. A refused entry (policy) stops startup with `CRITICAL sso.startup.failed`. Every registration is `NOTICE audit.sso.browser_client`.

**Silent renewal (user decisions 2026-12-04 D1 and 2026-12-05 (batch) item 11).** Only a client with `refresh-tokens=true` (`market-web`; `system-web` too while D1 stands, which needs the setting in its configuration entry) renews with its rotating refresh token, held in memory by the SPA only (no `localStorage`/`sessionStorage`; an HTTP-only cookie would need a backend-for-frontend and its own ADR). The refresh token is issued without `offline_access`; the renewal request is `grant_type=refresh_token&client_id=...&refresh_token=...` with no secret. Every renewal returns a new refresh token and the old one stops working; presenting a rotated-out token revokes the whole authorization (`WARNING sso.refresh_token.reuse_detected`), so the SPA must keep exactly one token and serialize renewals. Rotation is enforced for every client by `ClientPolicy` (`reuseRefreshTokens=false`); proven by `BrowserClientPostgresTest` (settings) and `CodeFlowConformancePostgresTest` (behavior, also for a client registered through `BrowserClientContract`). No policy change.

**`market-web` refresh tokens (user decision 2026-12-05 (batch), item 11; note for market: `/contracts/market-notes/IAM-NOTE-2026-12-05-market-web-refresh-token.md`).** Set `IAM_CLIENTS_BROWSER_<n>_REFRESH_TOKENS=true` on the `market-web` entry and on `system-web` (decision 2026-12-05 (stack/ADR-103) item 9), not on `admin-web`. Public client, PKCE, rotating (new token per use, old one dead, reuse of a spent token revokes the whole authorization), bound to the client, ended by `/oauth2/revoke` and `/connect/logout`. Limits (confirmed by user decision 2026-12-05 (stack/ADR-103)): each token idles out after 8 hours, the chain ends 7 days after sign-in (`TokenGeneratorConfiguration.RotatingRefreshTokenGenerator` caps every new token at the code's issue time plus the absolute lifetime). `offline_access` is neither needed nor allowed. Tests: `CodeFlowConformancePostgresTest`, `BrowserClientPostgresTest`, `RotatingRefreshTokenGeneratorTest`, `BrowserClientRegistrarTest`.

**End-session (user decision 2026-12-04, D6).** The system console signs out by: revoking its refresh token (`POST /oauth2/revoke` with `client_id`, no secret), dropping the tokens from memory, clearing its query cache, then redirecting the browser to `GET {issuer}/connect/logout?id_token_hint=<ID token>&client_id=system-web&post_logout_redirect_uri=<app root>&state=…` (the ID token is kept in memory with the access token; a failed revocation still redirects). IAM ends the SSO session, revokes that client's authorizations, and sends the browser back only to a registered post-logout URI (exact match; a hint issued to another client is `400`). `system-web` carries `https://<system origin>/` (production: `IAM_CLIENTS_BROWSER_1_POST_LOGOUT_REDIRECT_URIS`, row above) and, in the `dev` profile, `http://localhost:5199/` (`application-dev.properties`). Conformance for a public PKCE client: `TokenRevocationPostgresTest` (redirect with `state`, other client's hint refused).

Also set `IAM_CORS_ALLOWED_ORIGINS` to each web app's exact origin (browsers call the token, revoke, JWKS, UserInfo, and discovery endpoints).

## 2. Per repository

| Repository | Setting to change | Value | Notes |
|---|---|---|---|
| mnd-iam-api | `IAM_CLIENTS_BROWSER_0_CLIENT_ID`, `_REDIRECT_URIS`, `_POST_LOGOUT_REDIRECT_URIS`, `_SCOPES`, `_SELF_REGISTRATION` | admin app: `admin-web`, `https://<admin origin>/auth/callback`, `https://<admin origin>/`, `profile,email`, `_SELF_REGISTRATION` unset (invitation/provisioning only) | client ids are examples |
| mnd-iam-api | same, index 1 | system web app (SR-01): `system-web`, `https://<system origin>/auth/callback`, post-logout `https://<system origin>/`, scopes `profile,email` (no `offline_access`); `_SELF_REGISTRATION` unset (invitation/provisioning only, cutover Q2); add `<system origin>` to `IAM_CORS_ALLOWED_ORIGINS` | the id is the app's `VITE_OIDC_CLIENT_ID`. The `dev` profile registers `system-web` as entry 0 for `http://localhost:5199` (also a CORS origin) |
| mnd-iam-api | same, index 2 | market web app (buyer web); redirect URI path *unknown*; `IAM_CLIENTS_BROWSER_2_SELF_REGISTRATION=true` (the buyers register themselves, cutover Q2) | |
| mnd-iam-api | same, index 3.. | mobile apps: a private-use scheme (`com.mnd.market://callback`) | the scheme must contain a dot |
| mnd-admin-webapp | `VITE_OIDC_ISSUER`, `VITE_OIDC_CLIENT_ID` | `IAM_ISSUER_URI`, the admin client id | compile-time variables (E07-T03 §3) |
| mnd-system-webapp | `VITE_OIDC_ISSUER`, `VITE_OIDC_CLIENT_ID` | `IAM_ISSUER_URI`, `system-web` | calls `/api` with the access token. Operator values (ADR-008): `IAM_ACCESS_TOKEN_EXTRA_AUDIENCES=store-api` in IAM and `STORE_IAM_AUDIENCE=store-api` in store-api; answers in `processed/SYSTEM-REQ-2026-12-03-register-system-webapp-client.ANSWER.md` |
| mnd-market-application | OIDC settings *unknown* | issuer = `IAM_ISSUER_URI`; client id = the id registered above | not read here |
| mnd-store-api | `STORE_IAM_*` (resource server) | **No `IAM_OIDC_ISSUER_URI` / `IAM_OIDC_AUDIENCE` for IAM (user decision 2026-12-04, cutover Q3b):** the web apps call store-api with the IAM access token; `/auth/login` (ID token, one audience) is not on the IAM path. Superseded row follows. |
| mnd-store-api | `IAM_OIDC_ISSUER_URI`, `IAM_OIDC_AUDIENCE` | issuer; **one** audience per client (E07-T03 §1: a second app needs store-api to accept a list: a store-api change, not decided); the access token additionally carries `store-api` once `IAM_ACCESS_TOKEN_EXTRA_AUDIENCES=store-api` is set in IAM (user decision 2026-12-03 (Q11)); set `STORE_IAM_AUDIENCE=store-api` | |
| store-api (service client) | its secret store | `registerServiceClient` credentials, scopes `iam.store_directory.write`, `iam.step_up.consume`, `iam.phone_verification.read`, `iam.api_keys.introspect`, `iam.zalo_location.resolve` | |
| Mini App | its client id (`market-mini-app`, confirmed by user decision 2026-12-05 (batch)) | `registerMiniAppClient` (route `POST /system/iam/clients/mini-app`, SYS-022 or the manual call); allows self-registration; the Mini App calls IAM directly (cutover Q3a): exchange at `<IAM issuer>/oauth2/token` (ADR-006); its Zalo-served origin goes into `IAM_CORS_ALLOWED_ORIGINS`; request details in `/contracts/market-notes/IAM-NOTE-2026-12-05-mini-app-token-exchange.md` |
| POS terminals | per terminal | `registerPosClient(actor, id, storeId)` | |

## 3. Acceptance (host-only)

- [ ] Each client signs in through the service in a non-production environment (E07-T04 acceptance): authorize → upstream → code → token, with `aud` = the client id.
- [ ] A wrong redirect URI answers `400` with no redirect.
- [ ] The first start with the configuration registers the clients (`NOTICE audit.sso.browser_client`); a second start registers none and logs `sso.browserClient.config.present`.
