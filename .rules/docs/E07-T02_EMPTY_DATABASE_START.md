# E07-T02: Starting `mnd-iam-api` on an Empty Database

**Status:** runbook, drafted by autopilot run 8 under the user's decision of 2026-12-03 (P6 = no production users: the cutover starts from an EMPTY `iam_db`; no data copy, no subject mapping). Written from the code of this repository; steps marked **GAP** have no supported path yet. Nothing here was run against a real deployment (host-only).

## 1. What an empty start means

- Flyway applies `V001`–`V015` to a new `iam_db`. There are no identities, roles, stores, API keys, or clients. Everyone signs in again and is provisioned fresh.
- `mnd-store-api` keeps its own IAM tables until M4 (plan P7). IAM never reads them (ADR-003 D0). Nothing is copied.

## 2. First start (a non-production environment first)

1. Provision PostgreSQL 16+ and an empty database `iam_db`; set `IAM_DB_URL`, `IAM_DB_USERNAME`, `IAM_DB_PASSWORD`.
2. Set the required secrets and settings (names in `.env.example`, values from the deployment's secret store, never committed): `IAM_ISSUER_URI` (https, no trailing slash, with `prod`), `IAM_TOKEN_DIGEST_KEY`, `IAM_SIGNING_KEY_ENCRYPTION_KEY`, `IAM_MFA_ENCRYPTION_SECRET`, `IAM_VERIFICATION_CODE_HMAC_SECRET`, `IAM_TRUSTED_PROXIES` (the reverse proxy in front: without it every client shares the proxy's address in the rate limits), `IAM_CORS_ALLOWED_ORIGINS` (the web apps' exact origins), upstream provider registrations (`SPRING_SECURITY_OAUTH2_CLIENT_REGISTRATION_<ID>_*`; none is configured by default and then nobody can sign in).
3. Start the service. Expected: Flyway applies the migrations; one RS256 signing key is generated into the empty `signing_key` table (`NOTICE audit.sso.signing_key`); default platform roles are created. `GET /health/readiness` answers `UP`; `GET /.well-known/openid-configuration` and `/oauth2/jwks` answer. Keep the signing-key encryption key: losing it loses the keys (a new one is generated only with `IAM_SIGNING_KEY_RECOVER=generate`).
4. Register the clients of the apps (E07-T04) and, for each downstream service, a service client with its scopes (`MachineClientContract`; no HTTP route, a runbook call by an operator): store-api needs `iam.store_directory.write`, `iam.step_up.consume`, `iam.phone_verification.read`, `iam.api_keys.introspect`, and, for the Mini App location, `iam.zalo_location.resolve`.

## 3. Stores

store-api pushes each store's lifecycle to `PUT /system/store-directory/{storeId}` (ADR-003 D5; its E20-T03). With an empty IAM database **store-api must replay every current store once** (the push is idempotent and ordered by `sourceChangedAt`). IAM then knows the stores' ids and statuses.

## 4. First people

- **First platform administrator (user decision 2026-12-05 (C5): Flyway, no manual SQL).** `iam.rbac.bootstrap.platform-admins` (`IAM_RBAC_BOOTSTRAP_PLATFORM_ADMINS`) takes identity ids of *active staff* identities, and startup stops (`CRITICAL rbac.platform.startup.failed`) for an id that does not exist, so it cannot be set first on an empty database. The staff row is written by the repeatable migration `R__platform_admin_bootstrap.sql` (`INSERT INTO "user" (id, email) … ON CONFLICT (id) DO NOTHING`) from the Flyway placeholders `iam_bootstrap_admin_id` and `iam_bootstrap_admin_email`, set by `IAM_BOOTSTRAP_ADMIN_ID` and `IAM_BOOTSTRAP_ADMIN_EMAIL` (no id or email is kept in the repository; empty = nothing is written; a value with a single quote is not supported; the migration runs again only when a value changes, proven by `PlatformAdminBootstrapMigrationPostgresTest`). Sequence: (a) start with `IAM_SELF_REGISTRATION_ENABLED=true` and a buyer client that allows self-registration (`IAM_CLIENTS_BROWSER_<n>_SELF_REGISTRATION=true`; the admin and system clients refuse an unknown person, cutover Q2); (b) the future administrator signs in once through that client, which creates the identity; (c) read its id from the `NOTICE audit.authentication.login auth.login.succeeded … authIdentity=<id>` line; (d) set `IAM_BOOTSTRAP_ADMIN_ID=<id>`, `IAM_BOOTSTRAP_ADMIN_EMAIL=<email>`, and `IAM_RBAC_BOOTSTRAP_PLATFORM_ADMINS=<id>`, restart: Flyway writes the staff row before the startup verifier grants `platform-admin` once (`NOTICE rbac.platformRole.granted … actor=bootstrap`). Never log the email.
- **Store owners and store roles (user decision 2026-12-03, Q14 = B).** No operator step. store-api names the owner in the store push: `PUT /system/store-directory/{storeId}` with `{status, changedAt, ownerIdentityId}`. With `active`, IAM registers the store, creates its five default roles, and grants `STORE_OWNER` to that identity in one transaction (`NOTICE rbac.storeRole.granted … actor=provisioning`); the answer carries `ownership.ownerGranted`. The owner must have signed in once (IAM identity id = access token `sub`); an unknown identity answers `404` and nothing is registered, so store-api retries after the owner's first sign-in. A replay or a different owner in a later push grants nothing (confirmed by user decision 2026-12-03 (E): the owner is the IAM `sub`, later owner changes are ignored; ownership moves through `/iam/stores/{storeId}/roles` and invitations, not through the push). Proposal to store-api: `/contracts/iam-requests/IAM-REQ-2026-12-03-store-owner-in-store-sync.md`.
- **Buyers and Mini App users** need nothing: with `IAM_SELF_REGISTRATION_ENABLED=true` (master switch) an unknown subject is created at first sign-in (no roles) **only through a client that allows it** (user decision 2026-12-04, cutover Q2): the buyer web client (`IAM_CLIENTS_BROWSER_<n>_SELF_REGISTRATION=true`) and the Zalo Mini App client (always). Admin and system clients are invitation or provisioning only; an unknown person there is refused with `WARNING auth.login.failed … detail=clientNotAllowedToRegister`.

## 5. Checks

- [ ] `GET /health/readiness` is `UP`; JWKS lists one key; the discovery document's issuer equals `IAM_ISSUER_URI`.
- [ ] A person signs in through a registered client and the access token verifies against the JWKS.
- [ ] store-api's service client obtains a token and `PUT /system/store-directory/{storeId}` answers `200` (then `STALE` for a replay).
- [ ] The gateway route `/api/system/iam/**` -> mnd-iam-api (rewrite to `/system/iam/**`) is live (user decision 2026-12-03 (decision 25)) and an IAM-issued admin token reaches `/system/iam/platform-roles` through it; no CORS entry for the admin origin.
- [ ] A forged `X-Forwarded-For` from outside the proxy does not change the rate-limited address (F1).
- [ ] Rollback: restore store-api's previous `IAM_OIDC_ISSUER_URI`/`IAM_OIDC_AUDIENCE` and the apps' `VITE_OIDC_ISSUER`/`VITE_OIDC_CLIENT_ID` (E07-T03); IAM data created meanwhile is discarded with the non-production database.

## Ordering of the owner field (user decision 2026-12-03, Q22; supersedes the run 11 conflict note)
Run 28 (user decision 2026-12-05 (batch), 13a, confirmed): the one-off re-send of every active store sends a NEWER `changedAt` with the same `active` status. IAM accepts it as an owner update (outcome `UNCHANGED`, owner granted when the store has no `store.roles.manage` holder, nothing otherwise); proven by `StoreRolePostgresTest`.


Until the IAM sign-in cutover is active (E07-T03 done), store-api OMITS `ownerIdentityId` from `PUT /system/store-directory/{storeId}`: stores register without an owner, and owners get `STORE_OWNER` through the role routes or an invitation once they have signed in to IAM. After the switch, store-api's identities are IAM `sub`s and it sends the owner. IAM keeps the optional field as built; a push with an unknown owner still answers `404` and registers nothing, which after the switch means "the owner has not signed in yet".

## Audience note (run 15)

store-api checks the `aud` of an access token against one value (`STORE_IAM_AUDIENCE`). By user decision 2026-12-03 (Q11) set `IAM_ACCESS_TOKEN_EXTRA_AUDIENCES=store-api` here and `STORE_IAM_AUDIENCE=store-api` in store-api: every person access token then carries `store-api` next to the client id ([claims SAD §11](02-2_SAD_Token_Claims.md), ADR-008). Without the setting, set it to the one client id under test.
