# SAD: Token and UserInfo Claims (contract version 1)

Written in E03-T05 (2026-12-02, autopilot). Implements charter OD3-B: identity, MFA state, platform codes, and one active store's permission codes in a 5-minute access token. Code: `sso.service.TokenClaimsContract`, `sso.config.TokenClaimsCustomizer`, `sso.config.UserInfoMapper`. Tests: `TokenClaimsServiceTest`, `TokenClaimsPostgresTest`.

## 1. Scope

- **Access token of a signed-in person** (grants `authorization_code` and `refresh_token`): the claims below. Machine grants (`client_credentials`) get none of them until E03-T06.
- **ID token:** unchanged (library defaults: `iss`, `sub`, `aud`, `iat`, `exp`, `nonce`, `auth_time` when set). It carries no permissions.
- **UserInfo** (`GET /userinfo`): profile claims by scope (section 4).

## 2. Access-token claims

| Claim | Type | Value |
| --- | --- | --- |
| `iss`, `aud`, `iat`, `nbf`, `exp`, `jti`, `scope` | library | As issued by the authorization server. `exp - iat` = the client's access-token lifetime (5 minutes). |
| `sub` | string | The `auth_identity` id. |
| `claims_version` | number | `1`. Adding a claim does not change it; renaming or removing one, or changing a meaning, does. |
| `amr` | string[] | `["fed"]` (federated sign-in) or `["fed","otp"]` after the MFA step (E04-T01, ADR-004 D3). |
| `acr` | string | `urn:mnd:iam:acr:fed` or, after the MFA step, `urn:mnd:iam:acr:mfa` (this service's own values, confirmed by user decision 2026-12-03; leftover marker removed by user decision 2026-12-05). Also in the ID token. |
| `mfa_enabled` | boolean | The identity has an enabled MFA factor (store-api's `mfaEnabled`). Platform codes are effective only then. |
| `platform_permissions` | string[] | Sorted effective platform codes (E02-T03). Always present; empty without an enabled factor, **without an MFA session (`otp` in `amr`, ADR-004 D4)**, or without a platform role. |
| `account_holder` | string[] | Sorted ids of the identity's active account holders (user decision 2026-12-03, Q23 = A; §9). Always present; empty when the identity has none. |
| `store_id` | string | The active store. Present only when one is active. |
| `store_permissions` | string[] | Sorted codes the identity holds in `store_id`. Present with `store_id`; never empty. |

No email, name, phone, role id, role name, or provider subject is in the token. Values are natural JSON types (strings, booleans, numbers, string arrays) because the authorization store's Jackson allow-list refuses other types (E03-T04 F41).

## 3. Active store and the store switch

- A client names the store with the request parameter `store_id` on the **authorization request** (kept with the authorization) or on a **refresh request** (a store switch: it re-issues the token for that store).
- A refresh without `store_id` uses the authorization request's store, so a switch lasts for one token unless the client sends `store_id` on every refresh. (confirmed by user decision 2026-12-03: persisting the switch needs a hook the library does not give; the alternative is a custom grant converter.)
- No `store_id` anywhere: the identity's only store becomes active; with several stores no store is active (the token has the platform part only) and the client switches with a refresh. (confirmed by user decision 2026-12-03.)
- A `store_id` that is malformed (not `[A-Za-z0-9_.:-]{1,128}`, or repeated) or in which the identity holds no permission is refused with `invalid_request` (`400`), logged at `WARNING sso.claims.store_refused` (identity, never the store id). This also covers a grant revoked since the authorization: the next refresh fails instead of issuing a token without permissions.
- Permissions are resolved again at every issuance (`PermissionResolutionContract`), so a revoked grant leaves new tokens at the next refresh and leaves old ones within 5 minutes (plan R3).

## 4. UserInfo

`sub` always. Scope `profile` adds `name`, `given_name`, `family_name`, `picture` (from the staff `user` profile). Scope `email` adds `email`. A person without a staff profile (a customer) gets `sub` only. No phone number (E04), no roles, no permissions (use the token or `GET /iam/me`). Values are never logged.

## 5. Size budget

An access token is at most **4096 bytes** encoded (RS256, 2048-bit key). `TokenClaimsServiceTest.theLargestPossibleTokenStaysUnderTheByteBudget` signs a token for the largest possible user (all 28 store codes and all 18 platform codes, four account holder ids, the active store only) and fails when the catalog grows past the budget. Plan R2.

## 6. Not in version 1

- **Account holder id** (input §4.2): **decided: added as the additive claim `account_holder` (user decision 2026-12-03, Q23 = A; contract in §9, built in run 12).** The version does not change and no existing claim changes. (Earlier text: omitted until a consumer needs it; store-api's customer and fulfillment authorization is that consumer.)
- Step-up and trusted-device state (E04), API-key principals (E05), machine-client claims such as a POS store binding (E03-T06).
- `GET /iam/me` (E03-T08, with the route).

## 7. Logging

`INFO sso.claims.built` (counts and a flag), `WARNING sso.claims.store_refused`, `INFO sso.claims.rejected` (malformed id), `INFO sso.userinfo.released` (count). Never a token, code list, email, or store id.

## 8. Machine-client access tokens (E03-T06)

Grant `client_credentials`: `sub` = the client id, `scope` as registered, `claims_version` = 1, `client_kind` = `service` or `pos`, and for `pos` the bound `store_id`. No `amr`, `mfa_enabled`, `platform_permissions`, or `store_permissions`: a terminal or service holds no user roles. A request parameter cannot change `client_kind` or `store_id`; both come from the client's registration.

## 9. `account_holder` claim (user decision 2026-12-03, Q23 = A; run 12)

store-api resolves the customer's account holder from `providerIdentities` (E07-T01 proposal §4). IAM's token carries no provider subject, so by **user decision 2026-12-03 (Q23, option A, recommendation approved)** the access token of a person gets the additive claim `account_holder`. `claims_version` stays 1 and no existing claim changes (§2).

- **Element format (decided by user decision 2026-12-04 (follow-up 4), option a).** Each element is a UUID-formatted string (lower-case, 36 characters, as generated by `UUID.randomUUID().toString()`). The column `account_holder.id` stays `text`; no schema change, and a consumer may parse the elements as UUIDs.
- **Value.** A sorted `string[]` of the ids of the identity's active account holders: for each active `provider_identity` of the auth identity, the active `account_holder` row with the same `(provider_id, external_id)` = `(provider, entity_id)` (the lookup of `resolveActiveAccountHolder`, run once per binding). Resolved at every issuance and refresh, so a removed holder leaves new tokens at the next refresh. Always present; `[]` when the identity has none. Code: `identity.service.AccountHolderLookupContract`, `TokenClaimsService`.
- **A list, not a single string (confirmed by user decision 2026-12-04 (I7)).** store-api's principal has several provider identities and its three call sites loop over them, so a list is the faithful shape. A consumer that wants one id takes the only element.
- **Privacy.** Only opaque ids; never the provider subject, `external_id`, or an email. Machine tokens do not carry it (§8). The ID token and UserInfo do not carry it.
- **Logging.** `INFO identity.accountHolder.ids identity=… count=…` (a count only).
- Tests: `TokenClaimsServiceTest` (shape, empty, size budget), `TokenClaimsPostgresTest`.

## 10. Consumer cross-check (run 13, 2026-12-03)

store-api's resource-server path (`IamResourceServerAuthenticator`, E20-T01) was compared with this contract: `sub`, numeric `claims_version` = 1, `client_kind` only on service/POS tokens (store rejects those), `store_id` with non-empty `store_permissions`, `platform_permissions`, and `account_holder` all match. No mismatch. Note: `/contracts/backend-requests/IAM-NOTE-2026-12-03-claims-crosscheck-e20-t01.md`.

## 11. Audience (`aud`) of access tokens (run 15; settled by user decision 2026-12-03 (Q11), run 16)

- **Consequence (before the setting is configured).** With the setting empty, one `STORE_IAM_AUDIENCE` accepts only one client id (set it to that client's registered id).
- **Consumer.** store-api's resource-server path accepts exactly one audience (`IamResourceServerConfiguration`, `store.iam.resource-server.audience`, env `STORE_IAM_RESOURCE_SERVER_AUDIENCE`, falling back to `STORE_IAM_AUDIENCE`) and refuses a token whose `aud` does not contain it (`401`).
- **Consequence.** One `STORE_IAM_AUDIENCE` cannot accept both the admin and the storefront client: whichever client id is set, the other client's tokens are refused. For the dev test with one client, set `STORE_IAM_AUDIENCE` to that client's registered id (admin app: its `VITE_OIDC_CLIENT_ID`). Testing admin and storefront together does not work until the fix below.
- **Decision: user decision 2026-12-03 (Q11 = (a)), [ADR-008](../adr/008-access-token-extra-audiences.md).** The setting `iam.sso.access-token-extra-audiences` (env `IAM_ACCESS_TOKEN_EXTRA_AUDIENCES`, comma-separated, default empty = unchanged) adds each listed audience to every **person** access token (code, refresh, Zalo exchange) after the client id: `aud=["<client id>","store-api"]`. The operator sets `IAM_ACCESS_TOKEN_EXTRA_AUDIENCES=store-api` here and `STORE_IAM_AUDIENCE=store-api` in store-api; every client is then accepted by the one audience check. `claims_version` stays 1. Blank entries fail startup; duplicates collapse. ID tokens and machine tokens (client credentials) are unchanged (machine: confirmed by user decision 2026-12-04 (I4)). Note to store-api: `/contracts/backend-requests/IAM-NOTE-2026-12-03-store-api-audience-built.md`.
- **Not to confuse.** `IAM_OIDC_AUDIENCE` (store-api's older ADR-076 decoder path for ID tokens) is a different setting from the access-token resource-server audience above; both follow the same client-id rule.

## 12. Renewal by browser clients (user decision 2026-12-04, D1)

- A public browser client (`system-web` and the other `BrowserClientRegistrar` clients) renews silently: `grant_type=refresh_token` with `client_id` and no secret (`PublicClientRefresh`), without `offline_access`. Access tokens last 10 minutes, the refresh token 8 hours.
- **Rotation and reuse detection are on for every client** (`ClientPolicy` refuses `reuseRefreshTokens=true`): each renewal issues a new refresh token and records the old digest; presenting an old one revokes the whole authorization (`sso.refresh_token.reuse_detected`, `audit.sso.token` `family_revoked`). Permissions and claims are resolved again at each renewal (§3).
- Storage is the SPA's memory only; a cookie-based store needs a backend-for-frontend and a new ADR. Test: `CodeFlowConformancePostgresTest.aRegisteredBrowserClientRefreshesWithoutASecretRotatesAndReuseRevokesTheFamily`.
