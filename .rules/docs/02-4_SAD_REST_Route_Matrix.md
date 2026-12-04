| `POST` | `/system/zalo-mini-app/location` | machine | scope `iam.zalo_location.resolve` (ADR-006 D9; confirmed by user decision 2026-12-04 (I3): route and scope names); body `{zaloAccessToken, locationToken}`; answers `{latitude, longitude}` (never stored or logged); `400` for a missing field or a refused token, `503` when Zalo or the feature is unavailable |
# REST-API Route Matrix (E03-T08, chain 3)

Chain 3 (`domain.sso.config.RestApiSecurityConfiguration`, `@Order(3)`) serves `/iam/**`, `/keys/**`, `/invites/**`, `/system/**`, `/auth/**`: stateless, CSRF off, bearer access tokens of this issuer (signature against the published keys, issuer, expiry, `claims_version`; an ID token is refused). A person's token must not be older than the identity's revocation cutoff ([spec](02-3_SAD_Revocation_and_Logout.md)). Caller kinds: **secret-key** (an `Authorization: Bearer sk_…` API key, only for `/keys`; a publishable key `pk_…` is authenticated but admitted nowhere), **person** (an access token without `client_kind`) and **machine** (client credentials, `client_kind` set). No credential or a bad one is `401` (a bad one is also `WARNING`); the wrong kind or scope is `403`; any path of these prefixes that is not listed is `403` for an authenticated caller. Permission checks (store and platform codes, escalation guards, step-up) are the services', with the token subject as the actor.

`RestRouteMatrixPostgresTest` parses the table below and keeps it equal to the controllers' mappings and to the chain's rules: update both together.

| Method | Path | Caller | Authority and checks |
| --- | --- | --- | --- |
| `GET` | `/iam/me` | person | own identity, MFA state, permissions (E02-T03); `phoneVerified` is `false` until E04-T03 |
| `GET` | `/system/iam/me` | person | alias of `GET /iam/me`: same view, envelope, and rule; reached as `/api/system/iam/me` through gateway rule 25 (user decision 2026-12-04, D4) |
| `POST` | `/invites` | person | `store.roles.grant` in the invited roles' one store and every invited permission (E02-T04); returns the token once; acceptance is not a route (ADR-004 D6) |
| `GET` | `/iam/stores/{storeId}/roles` | person | `store.roles.manage` or `store.roles.grant` in the store |
| `POST` | `/iam/stores/{storeId}/roles` | person | `store.roles.manage`; permissions a subset of the caller's |
| `PUT` | `/iam/stores/{storeId}/roles/{roleId}` | person | `store.roles.manage`; subset guard |
| `DELETE` | `/iam/stores/{storeId}/roles/{roleId}` | person | `store.roles.manage`; last-owner guard |
| `PUT` | `/iam/stores/{storeId}/roles/{roleId}/users/{userId}` | person | `store.roles.grant`; subset guard |
| `DELETE` | `/iam/stores/{storeId}/roles/{roleId}/users/{userId}` | person | `store.roles.grant`; last-owner guard |
| `GET` | `/iam/stores/{storeId}/api-keys` | person | `store.api_keys.manage` in the store; the caller's own publishable keys, redacted (E05-T03) |
| `POST` | `/iam/stores/{storeId}/api-keys` | person | `store.api_keys.manage`, body `{title}`, header `X-Step-Up-Token` (`STORE_SETTINGS_CHANGE`, target `api-keys:<storeId>`; confirmed by user decision 2026-12-03); creates a publishable key, never a secret one; credential returned once |
| `DELETE` | `/iam/stores/{storeId}/api-keys/{keyId}` | person | the same permission and proof; `404` for a key that is not the caller's publishable key |
| `GET` | `/system/iam/platform-roles` | person | `platform.roles.grant` (effective: active staff, MFA) |
| `POST` | `/system/iam/platform-roles/{roleId}/assignments` | person | `platform.roles.grant` and a `PLATFORM_ROLE_CHANGE` proof in `X-Step-Up-Token` (refused until E04-T05) |
| `DELETE` | `/system/iam/platform-roles/{roleId}/assignments/{userId}` | person | the same |
| `GET` | `/system/iam/platform-permissions` | person | `platform.roles.manage` or `platform.roles.grant` (effective); answers `[{code, description}]` of the whole catalog (22 codes) |
| `POST` | `/system/iam/platform-roles/{roleId}/permissions` | person | `platform.roles.manage` and a `PLATFORM_ROLE_CHANGE` proof in `X-Step-Up-Token` bound to `<roleId>:<permissionCode>`; body `{permission}`; `201` with the role (replay: `201`, no proof consumed); `400` unknown code, `403 permissionNotHeld`, `404` role |
| `DELETE` | `/system/iam/platform-roles/{roleId}/permissions/{permissionCode}` | person | the same; `204`; `404` permission not on the role, `409 templatePermission` (a default role keeps its own template permissions; confirmed by user decision 2026-12-04 (G)), `409 lastManager` |
| `GET` | `/system/iam/platform-roles/audit` | person | `platform.roles.manage` or `platform.roles.grant` (effective); query `roleId`, `userId`, `page` (from 0), `limit` (1..200, default 50); newest first, IDs only |
| `POST` | `/system/iam/identities/{identityId}/mfa-reset` | person | `platform.iam.mfa.reset` (effective: active staff, MFA) and a `PLATFORM_ROLE_CHANGE` proof bound to `mfa-reset:<identityId>` in `X-Step-Up-Token` (confirmed by user decision 2026-12-04 (I6): reuses the action to avoid a V005 CHECK migration); `409` for one's own identity or a target without an enabled factor; `204`; removes the authenticator and recovery codes and revokes tokens, sessions, and trusted devices (E04-T06, user decision 2026-12-03, Q18) |
| `POST` | `/system/iam/clients/service` | person | `platform.iam.clients.manage` (effective; name confirmed by user decision 2026-12-04 (I5)) and a `PLATFORM_ROLE_CHANGE` proof for `client:<clientId>` in `X-Step-Up-Token`; body `{clientId, scopes}` (only the scopes this service defines); `201` with `{clientId, clientSecret}`, the secret shown once (user decision 2026-12-03, Q20) |
| `POST` | `/system/iam/clients/pos` | person | the same; body `{clientId, storeId}`; `404` for a store that is not active |
| `POST` | `/system/iam/clients/mini-app` | person | the same; body `{clientId}`; a public client with no secret |
| `POST` | `/system/iam/clients/{clientId}/secret` | person | the same; replaces the secret of a service or POS client and shows the new one once; `404` for another client |
| `POST` | `/auth/step-up` | person | body `{action, targetRef}`; sends a step-up code to the verified account phone (`409` without one); `429` over the OTP limits, `503` when delivery fails (E04-T05) |
| `POST` | `/auth/step-up/completion` | person | body `{challengeId, code}`; returns the proof `stepUpToken` once (5 minutes, single use) |
| `POST` | `/auth/step-up/totp` | person | body `{action, targetRef, code}`; TOTP instead of a phone code (no recovery codes); `409` without an enabled factor |
| `POST` | `/system/step-up/consume` | machine | scope `iam.step_up.consume` (plan P4-A); body `{authIdentityId, action, targetRef, proof}`; `403 STEP_UP_REQUIRED` for a missing, unknown, expired, used, or mismatched proof |
| `POST` | `/auth/phone-verification` | person | body `{phoneNumber, kind: ACCOUNT or CONTACT}`, header `X-Step-Up-Token` (an `ACCOUNT_PHONE_CHANGE` proof, needed only to replace a verified account phone); sends a code (Zalo); `400` not a Vietnamese mobile, `403 STEP_UP_REQUIRED`, `409` already the account phone, `429`, `503` (E04-T03) |
| `POST` | `/auth/phone-verification/completion` | person | body `{challengeId, code}`; records the phone; an account phone replaces the old one, revokes trusted devices and (for a replacement) all tokens; `409` when another identity owns it |
| `POST` | `/auth/email-verification` | person | body `{email}`; emails a six-digit code (ADR-007); `400` invalid address, `409` already verified, `429` inside the resend interval or over ten a day, `503` without a delivery adapter or the HMAC secret (E04-T03 email part, user decision 2026-12-03, Q19) |
| `POST` | `/auth/email-verification/completion` | person | body `{verificationId, code}`; `400` wrong or unknown (five failures kill the request), `410` expired, `409` already verified; answers `{verificationId, email, verifiedAt}` |
| `POST` | `/system/phone-verification/lookup` | machine | scope `iam.phone_verification.read`; body `{authIdentityId, phoneNumber, kind}`; answers `{verified, phone{verificationId, phoneNumber, kind, verifiedAt}}` |
| `POST` | `/auth/identity-link` | person | body `{zaloAccessToken, phoneToken}`; a Zalo-only Mini App identity proves its phone through Zalo and gets a code at the account phone of the existing holder (`409` with reason message `notAZaloOnlyIdentity`, `holdsRole`, `noPhoneHolder`, `targetHasZalo`; `400 invalidPhoneToken`; `403` a Zalo token that is not the caller's; `503`) (E04-T07) |
| `POST` | `/auth/identity-link/completion` | person | body `{challengeId, code}`; moves the Zalo sign-in to the existing account, soft-deletes the Zalo-only identity, revokes its tokens; `409 phoneHolderChanged`; the client signs in again (E04-T07) |
| `POST` | `/system/api-keys/introspection` | machine | scope `iam.api_keys.introspect` (plan P5-A; confirmed by user decision 2026-12-03: names); body `{credential, source: API_KEY_HEADER or BEARER}`; answers `{active, keyId, type, creatorId, reason, cacheTtlSeconds}` (inactive carries no detail except `invalidApiKeyHeader` for a secret key in `X-API-Key`) (E05-T02) |
| `GET` | `/system/api-keys/{keyId}/active-publishable` | machine | same scope; `{active}` for `isActivePublishableKey` (no authentication of a credential, no `last_used_at`) |
| `POST` | `/keys` | secret-key | body `{title, type: publishable or secret}`; creates a key owned by the calling key's creator; the complete credential `pk_<id>_<secret>` or `sk_<id>_<secret>` appears only in this response (E05-T01) |
| `GET` | `/keys` | secret-key | the creator's keys, revoked ones included, redacted |
| `DELETE` | `/keys/{keyId}` | secret-key | revokes a key of the same creator (`404` otherwise); repeating keeps the first revocation |
| `GET` | `/auth/devices` | person | the caller's active trusted devices (no token, no hash) (E04-T04) |
| `DELETE` | `/auth/devices/{deviceId}` | person | revokes one of the caller's devices; `404` for an unknown or another identity's device |
| `POST` | `/auth/mfa/enrollment` | person | creates a pending TOTP factor; secret and URI returned once (E04-T01); `409` when enabled, `503` without `IAM_MFA_ENCRYPTION_SECRET`; reached as `/api/auth/mfa/**` through the gateway (rewrite to `/auth/mfa/**`; user decision 2026-12-04, I1; also covers the two rows below) |
| `POST` | `/auth/mfa/enrollment/confirmation` | person | body `{factorId, code}`; enables the factor, returns ten recovery codes once; `410` after 10 minutes |
| `POST` | `/auth/mfa/recovery-codes/rotation` | person | needs an enabled factor; returns ten fresh codes once |
| `PUT` | `/system/store-directory/{storeId}` | machine | scope `iam.store_directory.write` (store-api's client, ADR-003 D5); body `{status, changedAt, ownerIdentityId?}` (the owner is optional; with `active` the same request provisions the default roles and grants `STORE_OWNER`, user decision 2026-12-03 Q14 = B) |

## Not routed yet

| Prefix | Owner | Today |
| --- | --- | --- |
| `/keys/**` except the three routes above | E05 | denied (`403`) |
| `/invites/**` except `POST /invites` | E02-T04 | denied; acceptance runs inside `/oauth2/authorize` with `invite_token` |
| `/auth/**` except the routes above (`POST /auth/mfa` sign-in step, device verification) | E04 | denied; an MFA-pending or device-challenge token does not exist yet, and when E04 issues one it must lack `claims_version` or carry a marker this chain refuses |

Operator routes for machine-client provisioning (`MachineClientContract`) and signing-key operations (`SigningKeyContract`) are **not** routed: no platform permission is assigned to them and the 15 platform codes are a parity copy of store-api's (adding one is a store-api change). They stay runbook-only; deciding the permission is open (E03-T06 OD1).

## Error codes (E06-T02)

Envelope `{data, meta, errors[{code, message, field?}]}` on every non-OAuth2 route and on the catch-all chain. Codes by status: `400`, `404`, `405`, `410`, `429`: `VALIDATION_ERROR` (store-api's shape); `401`: `UNAUTHORIZED`; `403`: `FORBIDDEN`, or `STEP_UP_REQUIRED` when a step-up proof is missing or bad; `409`: `DOMAIN_CONFLICT`; `503`: `SERVICE_UNAVAILABLE`; `500`: `INTERNAL_ERROR` (generic message). `UNAUTHORIZED` and `FORBIDDEN` are additions over store-api, which answers both with `VALIDATION_ERROR` (source issue #8; confirmed by user decision 2026-12-03 on the names). The OAuth2 endpoints (`/oauth2/**`, `/userinfo`, `/connect/logout`) keep the RFC 6749/6750 bodies and headers of the authorization-server module; the token endpoint's `503` is `{"error":"temporarily_unavailable"}`.
