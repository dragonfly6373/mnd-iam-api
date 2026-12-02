# Store-API IAM Drift Inventory (2026-12-02)

- **Written by:** autopilot run 1 ("user decision 2026-12-02"), read-only against `/mnd-store-api` (live `sandbox/main` worktree; its git metadata is not readable from here, so the comparison is by file content, not by commit).
- **Baseline of this repository:** store-api `d2e6085`, 54 migrations (`V001`–`V054`); reference snapshot at `6d16d42` ([README](../reference/mnd-store-api/README.md)).
- **State compared:** 81 migrations (`V001`–`V081`), IAM module `com.mnd.store.modules.iam` (195 files), IAM SAD `.rules/specs/02-1_SAD_IAM_Management.md` (614 lines; the snapshot copy has 519), ADRs up to 075.
- **Authority:** evidence of the source system (CONTEXT §2, level 3), not a requirement by itself. Items marked **ASSUMPTION (needs user confirmation)** are conservative defaults.

## 1. Summary

| Area | Drift | Disposition |
| --- | --- | --- |
| Schema of the 22 IAM tables | One change: `V062` widens the `auth_otp_challenge.channel` CHECK to `('ZALO_ZNS','LOCAL_MAIL')` (dev-only sink). All other `V055`–`V081` touch IAM tables only through data grants (`store_role_permission`) or reference `auth_identity` ids from other modules. | New task **E01-T04** (baseline catch-up). |
| Store permission catalog | 20 → 28 codes: `booking.read`, `booking.manage`, `localmarket.read`, `localmarket.manage`, `pricing.manage`, `order.manage`, `store.api_keys.manage`, `promotion.manage`. Manager template gained `order.manage`, `booking.*`, `localmarket.*`; owner holds every code. | **E02-T01** fixtures stale: new task **E02-T05** (catalog refresh). Prerequisite of E07-T02. |
| Platform permission catalog | 15 codes. Beyond this repository's plan: `platform.pricing.manage`, `platform.promotion.manage`, `platform.api_keys.manage`, `platform.localmarket.manage`, `platform.devtools.use` (E02-T21, ADR-045 D4; dev and staging only). | Amend **E02-T02**. |
| Buyer self-registration | ADR-049 D1: an unknown `(provider, subject)` creates `auth_identity` + `provider_identity` + `account_holder` at first sign-in, behind `iam.self-registration.enabled` (default `false`). | Amend **E03-T03** (policy P2; flag default off). |
| Zalo Mini App sign-in | ADR-049 D2/D3, ADR-068, ADR-070: `POST /auth/zalo-mini-app` verifies a Zalo access token (and a single-use phone token) server-side and returns an IAM session bearer; provider `zalo_mini_app`. | New task **E03-T10**, **blocked on a product/security decision** (see §3). |
| Identity link by phone OTP | ADR-049 D4, ADR-071: signed-in Zalo identity links to the existing owner of its verified phone, proven by OTP (`StepUpAction.IDENTITY_LINK`); additive refusal `reason` values. | New task **E04-T07**. |
| Zalo location token | ADR-054: `ZaloMiniAppLocationContract.resolveLocation` (access token + location token → transient lat/long). | New task **E03-T11**, after E03-T10. |
| Publishable key header | ADR-053: `X-API-Key` carries a publishable key only; a person's bearer wins; `Authorization: Bearer pk_…` still works. ADR-072: booking storefront channel check. ADR-038: `store.api_keys.manage`. | Amend **E05-T02** and **E05-T03**. |
| Browser origin allow-list | ADR-040, ADR-048 D3, ADR-053 D5: configured origins (the Mini App origin), allowed headers include `X-API-Key`, `X-Cart-Token`. | Amend **E03-T08** and **E06-T01**. |
| Local dev stack | ADR-055: Keycloak realm `mnd-store` (profile `dev-idp`, port 8180) as a local OIDC issuer; local OTP sink through Mailpit (`IAM_OTP_LOCAL_SINK_ENABLED`, dev profile only). | Amend **E03-T03** (dev upstream may be Keycloak or the ADR-002 mock) and **E04-T02** (sink, dev only). |
| Session bearer in store-api | `IamSessionTokenService` (15-minute IAM session after an OIDC token), `IamBearerAuthenticationFilter`, `OidcJwtDecoderConfiguration`, `authenticateWithApiKeyHeader`, MFA/device challenge tokens. | Covered by the E07-T01 proposal; extend its inventory (see §4). |
| Redis (ADR-073) | Store-api adds a Redis client for booking availability. | **No effect**: IAM stays PostgreSQL-only (OD4). |
| Other modules | ADR-043, 046, 047, 050, 051, 052, 056–067, 069, 072, 074, 075 (booking, local market, pricing, notifications, MCP). They only consume IAM (`auth_identity` ids, permissions). | No IAM work, except the permission codes above. |

## 2. Details

### 2.1 Schema (E01-T04)

- `V062__iam_otp_local_mail_channel.sql`: drops and re-adds `CK_auth_otp_challenge_channel` as `CHECK (channel IN ('ZALO_ZNS','LOCAL_MAIL'))`. `LOCAL_MAIL` is written only under the store-api `dev` profile, so production data never carries it; the snapshot parity (`BaselineSchemaPostgresTest`) will still differ until a forward migration `V010` here applies the same constraint.
- **ASSUMPTION (needs user confirmation):** widen the constraint here as store-api did, so the E07-T02 data copy and the schema parity hold, but do not ship a `LOCAL_MAIL` delivery in prod builds (E04-T02 keeps the sink dev-only).
- The parity snapshot (`src/test/resources/schema-parity/store-api-iam-schema.sql`) must be regenerated at the new store-api commit and the parity test updated deliberately; this needs Docker (host-only).
- `provider_identity.provider` has no CHECK, so `zalo_mini_app` needs no migration.
- Data-only grants `V056`, `V058`, `V061`, `V067`, `V070`, `V071` are not copied (templates are code here, as for `V036`–`V053`); `E07-T02` copies the roles themselves.

### 2.2 Store permission catalog (E02-T05)

- The 8 new codes above, in `StorePermission` (28 codes). `DefaultStoreRoles`: owner = all 28; manager = the baseline set plus `order.manage`, `booking.read`, `booking.manage`, `localmarket.read`, `localmarket.manage`; warehouse, driver, risk-reviewer unchanged. `pricing.manage`, `promotion.manage`, `store.api_keys.manage` go to owner only (ADR-052 D3, ADR-038 D6; see the store-api migrations' comments).
- Why it blocks E07-T02: `StoreRbacStartupVerifier` fails startup on stored codes it does not know, and the copied `store_role_permission` rows already carry the new codes.
- Method (E02-T01's rule): regenerate `src/test/resources/rbac/*.txt` with the script from the source files and record the store-api commit; never edit them by hand.

### 2.3 Platform permission catalog (E02-T02 amendment)

Current `PlatformPermission` codes (15): `platform.roles.manage`, `platform.roles.grant`, `platform.feedback.surveys.manage`, `platform.feedback.ideas.manage`, `platform.sales_channels.manage`, `platform.catalog.read`, `platform.catalog.manage`, `platform.inventory.read`, `platform.inventory.manage`, `platform.customer.field_policy.manage`, `platform.localmarket.manage`, `platform.pricing.manage`, `platform.api_keys.manage`, `platform.promotion.manage`, `platform.devtools.use`. E02-T02 takes this list from the source files at the commit it is built from, not from the 2026-11-20 snapshot. `platform.devtools.use` is a code for the store-api assistant's dev and staging tools (ADR-045 D6); it is carried for parity and has no IAM behavior.

### 2.4 Self-registration, Zalo, and identity link

- ADR-049 D1 (E02-T24): this repository's E01-T02 already has `provisionFederatedIdentity` (idempotent; deactivated → `409`). What is missing is the sign-in policy that calls it for an unknown subject. **ASSUMPTION (needs user confirmation):** E03-T03 implements it behind `iam.self-registration.enabled`, default `false`, and with it off an unknown subject is refused (`auth.login.failed reason=unknownIdentity`), exactly the store-api default.
- ADR-049 D2/D3, ADR-068 D1–D7, ADR-070: the store-api route returns an **IAM session token** (15 minutes, no refresh token) and a device token. In this repository tokens come from the authorization server (ADR-001 D13, D16), with no local session-token scheme. How a Zalo exchange becomes an OAuth2 token (a custom grant, RFC 8693 token exchange, or a session bearer kept outside OAuth2), and the lifetime and renewal model, is a product and security-policy choice the sources do not settle. **SKIPPED (open decision OD-Z1, needs a user decision and probably an ADR).** E03-T10 stays blocked.
- It also needs Zalo credentials (`ZALO_MINI_APP_ID`, `ZALO_MINI_APP_SECRET_KEY`), which are secrets this run cannot supply, and an outbound call to Zalo (allowed: Zalo is not an mnd service, ADR-003 D0).
- ADR-049 D4 / ADR-071 (E02-T26, E02-T31): linking uses the OTP engine (E04-T02) and `StepUpAction.IDENTITY_LINK` (E04-T05); the refusal `reason` values are additive (`holdsRole`, `notAZaloOnlyIdentity`, …; the full list is in ADR-071). It depends on E03-T10, so E04-T07 waits for OD-Z1.

### 2.5 API keys and browser access

- ADR-053 D1–D3, D8 (E02-T27): `X-API-Key` carries a publishable key only; when a person's token is present it wins and the header is ignored (`DEBUG auth.request.api_key_header_ignored`); a secret key in the header is rejected (`401 invalidApiKeyHeader`). This repository's E05-T02 (validation for downstream services) must expose the same decision table, and the downstream filter is a store-api change (E07-T01).
- ADR-072: a booking storefront check on the key's sales channel; store-api side, no IAM change except the channel link already in `api_key` data.
- ADR-038 D6/D8: `store.api_keys.manage` lets a human session manage publishable keys; secret keys keep no store scope (CONTEXT invariant).
- ADR-040/048/053 (browser origins): IAM's own browser-facing endpoints (`/oauth2/token`, JWKS, UserInfo, `/auth/**`) need an origin allow-list and allowed request headers. **ASSUMPTION (needs user confirmation):** the allow-list is a configuration list (`iam.cors.allowed-origins`, empty by default, no wildcard), set per deployment; E03-T08 implements it and E06-T01 documents it.

### 2.6 Dev stack

- ADR-055 D1–D4: a Keycloak container serves realm `mnd-store`; store-api uses it as a local OIDC issuer. For this repository the upstream providers are Google, Apple, Facebook, and Zalo (OD10-C) with the ADR-002 mock for tests; Keycloak is an optional dev upstream, configured in `application-dev.properties` only, and subject to the same `prod` guard as the mock. No new dependency.
- ADR-055 D6 (E02-T29): the OTP local sink is dev-only; E04-T02 mirrors it with `iam.otp.local-sink.enabled` (default `false`) and refuses it with the `prod` profile.

## 3. Open decisions this run skips

| ID | Question | Why skipped | Blocks |
| --- | --- | --- | --- |
| OD-Z1 | How does a Zalo Mini App sign-in obtain a token from this authorization server, and with what lifetime? | Product and security policy; the sources describe the store-api session bearer, not the OAuth2 target. | E03-T10, E04-T07, E03-T11 |
| OD-Z2 | Zalo app credentials and the network path to Zalo for tests. | Secrets and external service. | E03-T10, E03-T11 |

## 4. Store-api side (not edited here)

Collected for the E07-T01 proposal; the requests that block a task are written to `/contracts/iam-requests/` by that task. Items: replace `OidcJwtDecoderConfiguration` and the IAM session-token scheme with JWKS-verified tokens from this issuer; carry `X-API-Key` rules (ADR-053) and the booking channel check (ADR-072) into the downstream filter; keep `ZaloIdentityContract.zaloUserIdOf` working from the copied `provider_identity` rows (`zalo_mini_app`); retire `IamStoreDirectory` in favour of pushing store changes to the `StoreDirectory` port (ADR-003).

## 5. Roadmap changes (plan amendment approved by autopilot, 2026-12-02)

- New: **E01-T04** baseline catch-up (V062 constraint, snapshot at the new commit, host-only parity run); **E02-T05** store permission catalog refresh (before E07-T02); **E03-T10** Zalo Mini App exchange (blocked, OD-Z1/Z2); **E03-T11** Zalo location token (after E03-T10); **E04-T07** identity link by phone OTP (after E03-T10, E04-T02, E04-T05).
- Amended: E02-T02 (catalog of 15 codes), E03-T03 (self-registration flag, Keycloak as optional dev upstream), E03-T08 (origin allow-list), E04-T02 (dev-only local sink), E05-T02/T03 (ADR-053 header rule, `store.api_keys.manage`), E06-T01 (new configuration names), E07-T01 (§4 list), E07-T02 (needs E01-T04 and E02-T05).
- M1 critical path: **unchanged** (E03-T03 → E03-T04 → E07-T02 → E07-T03), except that E07-T02 now also needs E01-T04 and E02-T05, both small.
