# System Architecture Document (SAD): Identity & Access Management Module

## 1. Module Overview

The **Identity & Access Management (IAM)** module provides core authentication, external identity mapping, multi-factor authentication (MFA), role-based access control (RBAC), user profile details, user preferences, and programmatic API key access.

---

## 2. Entity Relationship Diagram (ERD)

```mermaid
erDiagram
    auth_identity {
        string id PK
        jsonb app_metadata
        timestamp created_at
        timestamp updated_at
        timestamp deleted_at
    }

    provider_identity {
        string id PK
        string entity_id
        string provider
        string auth_identity_id FK
        jsonb user_metadata
        jsonb provider_metadata
    }

    auth_mfa_factor {
        string id PK
        string auth_identity_id FK
        string provider
        string status
        jsonb provider_metadata
        jsonb metadata
    }

    auth_mfa_recovery_code {
        string id PK
        string auth_identity_id FK
        string code_hash
    }

    auth_password_reset_token {
        string id PK
        string auth_identity_id FK
        string provider_identity_id FK
        string entity_id
        string token_hash
        timestamp expires_at
    }

    auth_verification {
        string id PK
        string auth_identity_id FK
        string entity_id
        string entity_type
        string code_provider
        timestamp verified_at
        timestamp requested_at
    }

    account_holder {
        string id PK
        string provider_id
        string external_id
        string email
        jsonb data
        jsonb metadata
    }

    api_key {
        string id PK
        string token
        string salt
        string redacted
        string title
        string type
        timestamp last_used_at
        string created_by
    }

    user {
        string id PK
        string first_name
        string last_name
        string email
        string avatar_url
        jsonb metadata
    }

    user_preference {
        string id PK
        string user_id
        string key
        jsonb value
    }

    invite {
        string id PK
        string email
        boolean accepted
        string token
        timestamp expires_at
    }

    user_rbac_role {
        string id PK
        string user_id
        string rbac_role_id
    }

    invite_rbac_role {
        string id PK
        string invite_id
        string rbac_role_id
    }

    %% Relationships
    auth_identity ||--o{ provider_identity : "has"
    auth_identity ||--o{ auth_mfa_factor : "configures"
    auth_identity ||--o{ auth_mfa_recovery_code : "owns"
    auth_identity ||--o{ auth_password_reset_token : "requests"
    auth_identity ||--o{ auth_verification : "triggers"
    provider_identity ||--o{ auth_password_reset_token : "targets"
    user ||--o{ user_preference : "has"

```

---

## 3. Architectural Module Ownership & Integration Flow

IAM is authoritative for authentication principals, provider identities, account-holder mappings, MFA, invitations, API keys, and user profiles. It does not own customer profiles: the customer module stores scalar links to IAM account holders and validates them through an IAM service boundary.

### 3.1 Integration Points

| Interacting Module | Integration Point | Purpose |
| --- | --- | --- |
| Customer | `account_holder` identifiers | Associates a customer with an external account identity without sharing credential storage. |
| Storefront and admin applications | Authentication, profile, invitation, and API-key APIs | Authenticates actors and manages authorized access through application services. |
| All protected modules | Actor IDs, API-key type and status | Resolves principals and enforces authorization; role definitions are external to this schema. |

### 3.2 Module Boundary Rules

- **Credential authority:** Provider credentials and authentication state remain in IAM; customer and order records hold only scalar actor/customer references.
- **RBAC boundary ([ADR-028](../adr/028-store-scoped-rbac.md), implemented by [E02-T09](../tasks/completed/E02-T09-role-authorization-provider.md)):** IAM owns per-store roles (`store_role`, V030), each made of permission codes (`store_role_permission`) from the code-defined `StorePermission` catalog. `user_rbac_role.rbac_role_id` and `invite_rbac_role.rbac_role_id` hold a `store_role.id`; the store is derived from the role. `store_role.store_id` is a scalar reference without an FK, validated through the IAM-owned `IamStoreDirectory` port that storeconfig implements. Consumers check `requirePermission(principal, storeId, permission)` and never see role IDs. Platform (Super Admin) roles are out of scope (ADR-028 Q3).
- **Soft deletion:** Filter deleted principals and child records from active reads. Soft deletion does not revoke external credentials or automatically invalidate dependent scalar references.
- **Secret handling:** Never return token hashes, API tokens, salts, MFA provider secrets, recovery-code hashes, or reset-token hashes in DTOs or logs.
- **API boundaries:** Controllers call IAM services and return DTOs; cross-module code must not write IAM repositories directly.

## 4. Data Model Responsibilities

* **Authentication:** `auth_identity` is the principal. `provider_identity` associates provider/entity identifiers with it. MFA factors and recovery codes are attached to the principal; verification and password-reset records retain request state and expiry.
* **External accounts:** `account_holder` maps `(provider_id, external_id)` to account data and optional email. It is the cross-module identity handle used by customer links.
* **Access and profiles:** `api_key` stores publishable/secret key records and revocation metadata. `user` stores staff profile data; `user_preference` stores JSONB values by user and key; `invite` stores pending invitation tokens and expiry.
* **Role assignments:** `user_rbac_role` and `invite_rbac_role` use composite primary keys on their user/invite and role IDs. Their role references are not database-enforced.

Important database behavior:

- Active account holders are unique by `(provider_id, external_id)`. The active email uniqueness constraint applies to `user` and `invite` separately, not globally across the two tables.
- Provider identities are unique by `(entity_id, provider)` without a `deleted_at IS NULL` predicate. A soft-deleted identity can therefore still block reuse of that pair.
- Active MFA factors are unique by `(auth_identity_id, provider)` only while status is `pending` or `enabled`; disabled factors do not occupy that constraint.
- Active preferences are unique by `(user_id, key)`. The `user_id` column has no FK to `user`, and role assignment IDs also have no FKs.
- API-key `type` is constrained to `publishable` or `secret`. Token uniqueness is unconditional, including soft-deleted rows; revoked and soft-deleted are distinct states.
- Authentication child tables have cascading FKs to `auth_identity`; password-reset records also cascade with their provider identity. This is hard-delete behavior, not a soft-delete cascade.

## 5. End-to-End IAM Lifecycle

1. **Principal creation:** Create an `auth_identity`, then attach provider identities using a stable provider/entity mapping. Do not infer customer profile creation from authentication success.
2. **Verification and recovery:** Create verification/reset records with bounded expiry and rate limits. Store only appropriately protected token material and make successful use one-time at the service boundary.
3. **MFA enrollment:** Register a pending factor, validate possession, then mark it enabled. Issue recovery codes once, persist hashes, and rotate or consume them atomically.
4. **Staff access:** Create or update the separate user profile and attach role IDs only after resolving them through the authorization component. Invitations carry intended roles until accepted.
5. **Programmatic access:** Issue API keys with least privilege; update last-use metadata, and revoke through `revoked_at`/`revoked_by`. Exclude revoked keys from authentication.
6. **Deactivation:** Soft-delete or revoke according to retention requirements, explicitly invalidating active sessions and dependent grants because database soft deletion does not cascade.

## 6. Handling and Resolution Workflows

- **Duplicate provider identity:** Treat the unique `(entity_id, provider)` constraint as a concurrency guard. Because it includes soft-deleted rows, perform a deliberate recovery/reactivation or use a new provider identity rather than silently duplicating it.
- **Expired or replayed reset token:** Reject expired/deleted tokens and atomically consume the token after successful reset; the schema does not itself enforce single use.
- **MFA recovery:** Verify recovery-code hashes with constant-time comparison and mark a code consumed/deleted transactionally. The table has no consumed timestamp or one-time check.
- **Role drift:** Validate role IDs through the authorization owner. The IAM schema cannot prevent dangling or unauthorized role references.
- **API-key revocation:** Check both revocation and deletion state at authentication time; do not rely on `deleted_at` alone.
- **User/preference inconsistency:** Since preferences have no user FK, reject writes for missing or deleted users and provide cleanup/reconciliation for orphan rows.

## 7. Database Migration Script (`V001__identity_and_access_management.sql`)

The authoritative migration is `src/main/resources/db/migration/V001__identity_and_access_management.sql`; the complete database snapshot is `db-schemas.sql`. Applied migrations are forward-only. The excerpt below highlights the principal FK and uniqueness boundaries:

```sql
CREATE TABLE public.provider_identity (
    id text NOT NULL PRIMARY KEY,
    entity_id text NOT NULL,
    provider text NOT NULL,
    auth_identity_id text NOT NULL REFERENCES public.auth_identity(id)
        ON UPDATE CASCADE ON DELETE CASCADE
);

CREATE UNIQUE INDEX "IDX_provider_identity_provider_entity_id"
    ON public.provider_identity (entity_id, provider);
CREATE UNIQUE INDEX "IDX_user_preference_user_id_key_unique"
    ON public.user_preference (user_id, key) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX "IDX_api_key_token_unique" ON public.api_key (token);
```

The migration also defines the auth-child FKs, active-user/invite uniqueness, MFA constraints, token/revocation indexes, and the API-key type check. The role and preference IDs described above intentionally have no FK constraints in the current schema.

## 8. Java JPA Entities and Repositories

The target package is `com.mnd.store.modules.iam`, with `model`, `repository`, `service`, `dto`, and `api` subpackages. The V001 persistence mappings are implemented in `model` and `repository`; login and verification contracts are defined in `dto` and `service`.

As implementation is added:

- Map `jsonb` with the project's Hibernate JSON convention and use `OffsetDateTime` for `timestamp with time zone`.
- Model only database-enforced auth relationships as JPA associations. Keep role IDs, provider-specific external IDs, and user-preference user IDs scalar unless a real FK is introduced by a later migration.
- Query active rows explicitly; do not assume Spring Data filters soft-deleted or revoked records.
- Enforce token expiry, one-time use, MFA state transitions, role validation, and revocation in services and transactions.
- Keep credential material out of entity serialization and API responses; expose purpose-built DTOs only.

`api_key` is mapped using its V001 columns; its `token` field is a digest, `salt` is a per-key random salt, and `type` is limited to `publishable` or `secret`. No new schema relationship or migration is required.

## 9. Login and Verification Contracts

The configured provider policy is a single generic OpenID Connect issuer. Deployment configuration uses `IAM_OIDC_ISSUER_URI` and `IAM_OIDC_AUDIENCE`, exposed as `iam.authentication.oidc.issuer-uri` and `iam.authentication.oidc.audience`. Both values must be set before enabling login. V001 contains no local password credential storage; do not add a password grant or trust a caller-supplied provider subject as proof of authentication.

The IAM contract DTOs are under `com.mnd.store.modules.iam.dto`, with the service boundary in `IamAuthenticationContract`. They define:

| Operation | Request | Response |
| --- | --- | --- |
| `POST /auth/login` | `LoginRequest` with an OIDC ID token | `LoginResponse` with `AUTHENTICATED` or `MFA_PENDING` state and the resolved IAM principal/provider |
| Verified provider subject resolution (service contract) | `ProviderIdentityResolutionRequest` from validated OIDC issuer/subject claims | `ProviderIdentityResolutionResponse` |
| `POST /auth/verification` | `VerificationRequest` with entity ID/type | Verification ID and expiry |
| `POST /auth/verification/completion` | Verification ID and one-time code | Verification timestamp |

The OIDC ID token is a bearer credential: `/auth/login` validates it and returns the resolved principal, but does not return or mint another token. Verification endpoints require the same token in `Authorization: Bearer <id-token>`. Clients must use HTTPS and a maintained OIDC client library. The decoder validates token signature, issuer, configured audience, and expiry before reading `sub`. A token remains replayable until it expires; clients must not log or persist it in plaintext.

The no-new-token behavior above applies only to identities without an enabled local MFA factor. E02-T05 changes login for TOTP-enabled identities: it returns a signed, short-lived `MFA_PENDING` challenge. Only `/auth/mfa` accepts that challenge; successful TOTP or recovery verification returns a short-lived authenticated IAM bearer session. Partial challenges are rejected on other authenticated IAM operations, and the raw OIDC ID token is rejected for protected IAM routes while TOTP is enabled.

Login credential and verification-code request fields are write-only for JSON serialization. Resolution excludes a soft-deleted provider identity or auth identity. V001 has no distinct disabled state; soft deletion is the only supported identity deactivation state. Authentication and verification response DTOs do not expose roles, account-holder mappings, credentials, tokens, or verification codes; downstream security consumers use the separate IAM security DTOs for active role and account-holder context.

Email verification uses configurable SMTP when `IAM_SMTP_HOST` and `IAM_VERIFICATION_FROM` are set. Without an active delivery adapter or a valid `IAM_VERIFICATION_HMAC_SECRET` (at least 32 UTF-8 bytes), verification requests fail with `503`; they are never reported as sent. Codes are six digits, HMAC-SHA256 protected in `auth_verification.metadata`, expire after `IAM_VERIFICATION_CODE_TTL` (default `PT10M`), can be resent after `IAM_VERIFICATION_RESEND_INTERVAL` (default `PT1M`), and are limited to five failed attempts. The stored expiry is fixed at issuance; completion locks the row and consumes it once. Only `entity_type=email` is supported by the current SMTP adapter.

Local TOTP enrollment, evaluation, and transitions are implemented as described in section 12. Protected-route authentication is enforced as described in section 13; role meaning and role-sensitive authorization remain delegated to the authorization contract.

### 9.1 Zalo ZNS OTP and Phone Verification (E02-T07, ADR-029)

`OtpChallengeService` is the single IAM OTP engine. It issues codes for `PHONE_VERIFICATION`, `NEW_DEVICE_LOGIN`, and `STEP_UP`; OTP is never a passwordless credential. Phase 1 (V031) delivers the engine and phone verification; Phase 2 (V032) adds new-device login; Phase 3 (V033) adds step-up; Phase 4 (V034, customer-owned) links customer shipping-address phones.

| Endpoint (full IAM session) | Request | Response |
| --- | --- | --- |
| `POST /auth/phone-verification` | `phoneNumber`, `kind` (`ACCOUNT` or `CONTACT`) | `challengeId`, normalized `phoneNumber`, `kind`, `expiresAt` |
| `POST /auth/phone-verification/completion` | `challengeId`, six-digit `code` | `verificationId`, `phoneNumber`, `kind`, `verifiedAt` |

- **Storage:** each send is an `auth_otp_challenge` row holding the HMAC-SHA256 of the code (`IAM_VERIFICATION_HMAC_SECRET`), its purpose, a JSON binding, the attempt count, expiry, and consumption time. A verified phone is an `auth_verification` row with `code_provider='zalo_zns'`: `entity_type='phone'` for the account phone, which a partial unique index limits to one active identity, and `entity_type='contact_phone'` for shipping, emergency, or notification numbers, which may be shared.
- **Phone input:** input is normalized to E.164. VN `0…`, `84…`, `+84…`, and `0084…` become `+84…`, and only VN mobile prefixes 3/5/7/8/9 are accepted. Only Vietnamese mobiles can be verified, because Zalo is the only channel.
- **Limits** (ADR-029 §3): codes expire after 5 minutes and allow 3 wrong attempts. Sends require a 60 s cooldown per identity, purpose, and phone. **At most 2 sends in any 5 minutes** and 5 in 24 h are allowed, each counted per phone and per identity across purposes. Every row is counted, including superseded and failed sends. A transaction-scoped PostgreSQL advisory lock keyed on the phone serializes sends and completions. Violations return `429`.
- **Outcomes:**
  - A delivery failure returns `503`; the challenge is soft-deleted and still counted.
  - A replay returns `409`; an expired code returns `410`.
  - An account phone owned by another identity is reported only at completion (`409`), so requests do not reveal ownership.
  - Replacing a verified account phone needs an `ACCOUNT_PHONE_CHANGE` step-up proof (see below); without one the request returns `403 STEP_UP_REQUIRED`. A code requested before another account phone was verified cannot replace it (`409`).
- **Contract:** `PhoneVerificationContract.findVerified(authIdentityId, phone, kind)` returns a `VerifiedPhone` (`verificationId`, E.164 `phoneNumber`, `kind`, `verifiedAt`) for the identity's own active verification, or empty for an invalid, unverified, or other-identity number; `isVerified` is its boolean form. Owning modules store the `verificationId` beside their own phone field (Phase 4: `customer_address`; see the [customer spec](02-2_SAD_Customer_Management.md) §4). Emergency and notification contacts have no owner yet (D5); they will use the same contract in a separate customer task.
- **New-device login (Phase 2, V032):** `LoginRequest` accepts an optional `deviceToken` and `deviceLabel`. After OIDC validation:
  - **TOTP enabled:** the identity gets `MFA_PENDING` as before. TOTP runs on every login, so it satisfies the device check (D2).
  - **No verified account phone (D1):** the identity gets `AUTHENTICATED` with `phoneVerificationRequired=true`. An unknown device is registered (`verified_by=UNVERIFIED_LOGIN`) and its `deviceToken` returned once.
  - **Verified account phone:** a device that passed the phone OTP gets `AUTHENTICATED` with an IAM `sessionToken`. Any other device, including one registered before the phone was verified, gets `DEVICE_VERIFICATION_PENDING` and a signed `device_pending` `challengeToken` (`IAM_MFA_CHALLENGE_TTL`).
  - **Completing the check:** the challenge token is accepted only by `POST /auth/device-verification`, which sends a `NEW_DEVICE_LOGIN` code to the account phone and returns a masked number, and by `/auth/device-verification/completion`, which returns the IAM session plus a new device token.
  - **Raw OIDC tokens:** once an identity has a verified account phone, its raw OIDC token is rejected on protected routes (`403`), just as for TOTP identities, so the device check cannot be skipped. The check is a lock-free read.
  - **Device storage:** devices live in `auth_trusted_device`. Only a SHA-256 hash of the 256-bit token is stored. Trust lasts 30 days, sliding on use (D7), with at most 20 active devices per identity; registering more revokes the least recently seen.
  - **Device management:** `GET /auth/devices` lists devices and `DELETE /auth/devices/{id}` revokes one; both need a full session. A password-reset consumption revokes all devices.
- **Step-up (Phase 3, V033, ADR-029 §2.6):** a human IAM session earns a proof before a critical change. API keys cannot step up and are exempt from step-up checks (D4).

  | Endpoint (full IAM session) | Request | Response |
  | --- | --- | --- |
  | `POST /auth/step-up` | `action`, `targetRef` | `challengeId`, `maskedPhone`, `expiresAt` (a `STEP_UP` code goes to the verified account phone; `409` when there is none) |
  | `POST /auth/step-up/completion` | `challengeId`, six-digit `code` | `stepUpToken`, `action`, `targetRef`, `method=PHONE_OTP`, `expiresAt` |
  | `POST /auth/step-up/totp` | `action`, `targetRef`, six-digit TOTP `code` | the same proof with `method=TOTP` (plan decision I6; `409` without an enabled factor, `400` for a wrong code) |

  - **Actions** (`StepUpAction`, IAM-owned): `ACCOUNT_PHONE_CHANGE` (target: the new phone, normalized to E.164), `STORE_SETTINGS_CHANGE` (target: the store id), `PAYMENT_METHOD_CHANGE` (reserved until a payment-method edit feature exists), `PLATFORM_ROLE_CHANGE` (target: `roleId:userId`, E02-T15), and `PAYMENT_REFUND` (target: the payment id; consumed by payment's `PaymentOperatorService` for refunds by a human session, E07-T11, V044).
  - **Proof:** 256 random bits, returned once; `auth_step_up_proof` stores only its SHA-256 hash with the identity, action, target, method, and the OTP challenge id (required for `PHONE_OTP`, absent for `TOTP`). It lives 5 minutes and is single-use.
  - **Consumption:** owning services call `StepUpContract.consume(identityId, action, targetRef, proof)` in their transaction. It locks the proof row, so concurrent consumers succeed exactly once. A missing, unknown, expired, used, or mismatched proof returns `403 STEP_UP_REQUIRED` and is not consumed. Clients send the proof in the `X-Step-Up-Token` header.
  - **TOTP step-up** shares the login factor's replay counter and its 5-failure, 15-minute lockout. Recovery codes are not accepted for step-up. A pending login challenge is left intact.
  - **Account phone change:** `POST /auth/phone-verification` with `kind=ACCOUNT` and `X-Step-Up-Token` consumes the proof when the code to the new number is sent; a rate-limited or undeliverable send keeps the proof usable. Completion soft-deletes the old `phone` row, records the new one, and revokes every trusted device (D7). Account-phone completions lock the identity row, so concurrent replacements leave exactly one account phone.
  - **Store settings (D4, E03-T08/E03-T10, ADR-038 D5):** the staff write `PATCH /stores/{storeId}/settings` needs `store.settings.manage` and consumes one `STORE_SETTINGS_CHANGE` proof (target: the store id) in the same transaction as every change in the request, in storeconfig's `StoreSettingsService`; a failed change rolls the consumption back. Secret-key storeconfig routes (`/sales-channels/**`, `PUT /stores/{id}/reservation-policy`) are exempt. Staff sales-channel writes (E03-T11, `POST /stores/{storeId}/sales-channels`, `PATCH /stores/{storeId}/sales-channels/{channelId}`, in `SalesChannelStaffService`) consume the same action with the acting (path) store as target, one proof per request in the write transaction; the store's default channel and location are set through the settings write above. Region/tax registry writes have no staff route.
- **Zalo ZNS:** `ZaloZnsOtpDelivery` is active only with `IAM_ZALO_ZNS_ENABLED=true`. When enabled, missing settings fail startup. It posts the OTP template with a 5 s timeout. A non-zero Zalo `error` or an HTTP failure becomes `503`, and a rejected access token (`-124`/`-216`) triggers one refresh and retry. `ZaloOaTokenStore` keeps the rotating OA token pair AES-GCM encrypted in `iam_zalo_oa_token`, refreshing it under a row lock in its own transaction. `IAM_ZALO_REFRESH_TOKEN` is only the seed; changing it re-seeds the pair. Codes and tokens are never logged. The endpoint URLs and payload follow the third-party SDK description and must be confirmed in Zalo development mode (`IAM_ZALO_ZNS_DEVELOPMENT_MODE=true`) before production.

## 10. Invitation and Role Contracts

Store roles follow [ADR-028](../adr/028-store-scoped-rbac.md):

- **Permission catalog:** `StorePermission` (`iam.dto`) defines `store.roles.manage`, `store.roles.grant`, `customer.groups.manage`, `fulfillment.warehouse`, `fulfillment.self_delivery`, `fulfillment.risk_clearance`, `feedback.moderate` (E02-T14, ADR-034 D6), `feedback.surveys.manage`, and `feedback.ideas.manage` (E02-T16, ADR-035), `payment.manage` (E07-T11, ADR-038 D9), `payment.read` (E07-T12, ADR-038 D4; `payment.manage` does not imply it), `store.settings.manage` (E03-T10, ADR-038 D4/D5; V047 grants it to existing `owner` and `manager` roles), `order.read`, and `customer.contact.read` (E08-T06-A, ADR-038 D4/D7; V048 grants `order.read` to existing `owner`, `manager`, `warehouse`, and `risk-reviewer` roles and `customer.contact.read` to existing `owner` and `manager` roles), and `store.sales_channels.manage` (E03-T11, ADR-038 D4/D6, a shared-resource write code; V049 grants it to existing `owner` roles only), and `catalog.read` and `catalog.manage` (E04-T08, ADR-038 D4/D6; `catalog.manage` does not imply `catalog.read`; V050 grants `catalog.read` to existing `owner` and `manager` roles and `catalog.manage` to existing `owner` roles only), and `inventory.read` and `inventory.manage` (E04-T09, ADR-038 D4/D6; `inventory.manage` does not imply `inventory.read`; V051 grants `inventory.read` to existing `owner`, `manager`, and `warehouse` roles and `inventory.manage` to existing `owner` roles only), and `customer.read` (E06-T12, ADR-038 D4/D7; the store's related customers, fields beyond the base set per the store's customer field policy; V053 grants it to existing `owner` and `manager` roles). Codes are append-only; a stored unknown code fails startup, so removing one needs a forward migration.
- **Default roles:** `DefaultStoreRoles` defines `owner` (all), `manager` (`store.roles.grant`, `customer.groups.manage`, `fulfillment.*`, `feedback.moderate`, `feedback.surveys.manage`, `feedback.ideas.manage`, `payment.manage`, `payment.read`, `store.settings.manage`, `order.read`, `customer.contact.read`, `catalog.read`, `inventory.read`, `customer.read`), `warehouse` (`fulfillment.warehouse`, `order.read`, `inventory.read`), `driver` (`fulfillment.self_delivery`), and `risk-reviewer` (`fulfillment.risk_clearance`, `order.read`). `StoreRoleProvisioningContract.provisionDefaultRoles(storeId, ownerAuthIdentityId)` copies any missing ones into the store and grants `owner` only while no active user holds `store.roles.manage`. A future store-creation flow must call it in the same transaction. A template change reaches only roles created afterwards, so a permission added to a template needs a forward migration for existing roles; V036 grants `feedback.moderate`, V039 grants `feedback.surveys.manage` and `feedback.ideas.manage`, V044 grants `payment.manage`, V046 grants `payment.read`, and V047 grants `store.settings.manage`, to every active `owner` and `manager` role; V048 grants `order.read` to every active `owner`, `manager`, `warehouse`, and `risk-reviewer` role and `customer.contact.read` to every active `owner` and `manager` role; V049 grants `store.sales_channels.manage` to every active `owner` role only (shared-resource write codes are owner-only by default, ADR-038 D6); V050 grants `catalog.read` to every active `owner` and `manager` role and `catalog.manage` to every active `owner` role only; V051 grants `inventory.read` to every active `owner`, `manager`, and `warehouse` role and `inventory.manage` to every active `owner` role only; V053 grants `customer.read` to every active `owner` and `manager` role.
- **Bootstrap:** `iam.rbac.bootstrap.store-owners` (`IAM_RBAC_BOOTSTRAP_STORE_OWNERS`, comma-separated `storeId:authIdentityId`) is applied at startup in one transaction, idempotently. Grants, role changes, and invitations are written to the `audit.iam.rbac` logger (§15).
- **Startup validation:** `StoreRbacStartupVerifier` runs before the web server starts. It logs each problem at `ERROR` with the value and its source, then one `CRITICAL` `rbac.startup.failed` line, then fails startup, for: a template with an unknown permission; a malformed bootstrap entry or one naming an unknown store or identity; a stored unknown permission code; and a non-blank legacy `customer.authorization.group-admin-role-ids` or `oms.fulfillment.{warehouse,self-delivery,risk-clearance}-role-ids`.
- **Assignment identity:** `user_rbac_role.user_id` is the auth identity ID (`user.id = auth_identity.id`). A grant needs an active `auth_identity`, not a `user` row; a soft-deleted `user` profile holds no permissions.
- **User lookup** (E02-T16, ADR-035 D15): `IamUserLookupContract` is read-only, for feedback's `restricted` result shares. `findActiveUserIdByEmail(email)` returns the ID of the one active `user` whose email matches ignoring case and surrounding whitespace, so it equals that person's `authIdentityId` when they sign in. `isActiveUser(userId)` checks an ID given in a grant path. It returns only the ID, never a name or email. Customers have no `user` row and are never found. A blank, malformed, or over-320-character email gives empty without a query. The V001 unique index on `user.email` is case-sensitive, so two active rows can differ only in case; the lookup then returns empty and logs `ERROR` `iam.userLookup.ambiguous matches= users=` (fails closed; an operator fixes the data). Other outcomes log at `INFO` (`iam.userLookup.resolved user=`, `iam.userLookup.notFound reason=`, `iam.userLookup.userChecked user= active=`), and the email is never logged.
- **Role and grant API** (`StoreRoleController`, under `/iam` because `/stores/**` requires a secret API key; API keys get `403`):

  | Route | Needs in `{storeId}` |
  | --- | --- |
  | `GET /iam/stores/{storeId}/roles` | `store.roles.manage` or `store.roles.grant` |
  | `POST /iam/stores/{storeId}/roles` (`code`, `name`, `description`, `permissions`) | `store.roles.manage` |
  | `PUT /iam/stores/{storeId}/roles/{roleId}` (replaces name, description, permissions; code is immutable) | `store.roles.manage` |
  | `DELETE /iam/stores/{storeId}/roles/{roleId}` (also revokes its grants) | `store.roles.manage` |
  | `PUT` / `DELETE /iam/stores/{storeId}/roles/{roleId}/users/{userId}` | `store.roles.grant` |

- **Escalation guards (§3.6):** a created or updated role's permissions, and a granted or revoked role's permissions, must be a subset of the actor's permissions in that store (`403`). A role ID from another store is `404`. Unknown permission codes are `400`; a duplicate active code is `409`.
- **Last-owner protection:** a revoke, role deletion, or permission removal that would leave the store with no active `store.roles.manage` holder returns `409`. Every change first locks the store's active `store_role` rows (`SELECT … FOR UPDATE`), then checks the actor and re-counts holders, so concurrent changes in one store are serialized.
- **Invitations:** `StoreRoleAuthorizationService` implements `RoleAuthorizationContract`. `authorizeInvitation` requires every role to exist and belong to one store (`400` otherwise), plus `store.roles.grant` and every invited permission in that store (`403`). `validateRoleIds` at acceptance returns `410` if any invited role was deleted. If no implementation bean is configured, invitation issuance and acceptance still return `503`.

`POST /invites` requires a valid OIDC bearer identity and passes issuer authorization through the role contract. It accepts an email, unique role-ID list, and future expiry timestamp. The invitee's 256-bit URL-safe token is returned only in this response; only its SHA-256 digest is persisted in the existing `invite.token` column. DTO string rendering redacts invitation secrets. Expired/accepted invitations can be replaced, and active users or unexpired invitations cannot be invited again for the same email.

`POST /invites/accept` (E02-T18, [ADR-039](../adr/039-invitee-identity-provisioning.md)) authenticates its own bearer token, because the bearer filter skips the route (§13). `IamAuthenticationContract.resolveInvitee` accepts an authenticated IAM session, the OIDC ID token of a provisioned subject (with the raw-token MFA and device rules of §9 and §12), or the OIDC ID token of a subject with **no** `provider_identity` row at all. The token must carry `email` with `email_verified=true`, and that email must match the invite (case-insensitive, trimmed).
- **Status codes (ADR-039 D5; OD1, OD2, 2026-11-19):** `401` for a missing, malformed, expired, or wrongly signed token, an MFA or device challenge, or an API key. `403` with one message (`This identity cannot accept the invitation`) for a missing or unverified email, an email mismatch, or a soft-deleted subject, for provisioned and new subjects alike, so the code does not reveal whether the subject exists. Before E02-T18 a mismatch was `410` and an unverified email `401`. `409` when the same subject was provisioned concurrently. Invite outcomes are unchanged: unknown, expired, or replayed invite `410`; a deleted invited role `410`.
- **New subjects (ADR-039 D3, D4):** under the invite row lock and in the acceptance transaction, `InviteeIdentityProvisioner` creates the `auth_identity` (`app_metadata` = `provisionedVia: "invite"`, `inviteId`, `issuer`; never the email or subject, OD3) and the `provider_identity` (`provider=oidc`, `entity_id=sub`), flushed at once so V001's non-partial unique `(entity_id, provider)` index rejects a concurrent duplicate with `409`. The profile gets `first_name`/`last_name` from the OIDC `given_name`/`family_name` claims when present (OD4). A soft-deleted subject is never revived. Only staff identities are created; never an `account_holder` or customer.
- **Transaction:** acceptance locks the active invite row, rejects expired/replayed/mismatched tokens, revalidates the invited store roles, then (for a new subject) creates the identity, then creates the user profile and activates roles in one database transaction. A failure rolls back identity creation, role activation, and invite consumption. Two concurrent acceptances of one invite yield one success; the other sees a consumed invite (`410`).
- **First login (ADR-039 D6):** `POST /auth/login` is unchanged; a new identity has no verified phone, so it gets `AUTHENTICATED` with `phoneVerificationRequired=true`. Accepted invites are soft-deleted after setting `accepted`; expired invites are rejected on use and soft-deleted when replaced. Pending invitation roles remain separate from active user roles and are soft-deleted when consumed or replaced; they are never returned as active user roles or used by normal protected operations.

`RoleAuthorizationContract` remains the source of invitation authorization. Route authentication does not infer resource ownership from absent schema relationships.

**Status (2026-11-19):** [ADR-039](../adr/039-invitee-identity-provisioning.md) invitee provisioning is implemented by [E02-T18](../tasks/completed/E02-T18-invitee-identity-provisioning.md) (approved 2026-11-19). [ADR-038](../adr/038-admin-client-staff-api-access.md) adds `GET /iam/me` (E02-T17; implemented, approved 2026-11-19: the caller's own stores and permission codes, see §13), further `StorePermission` codes (D4) and `PlatformPermission` codes for shared resources and the customer field policy (D6, D7), and `StepUpAction.PAYMENT_REFUND` (D9), each added by the task that enforces it.

### 10.1 Platform Roles (E02-T15, ADR-036)

Person-based platform roles, separate from store roles ([ADR-036](../adr/036-platform-scoped-roles.md); decisions Q1–Q10 in the [task brief](../tasks/completed/E02-T15-platform-scoped-roles.md), approved 2026-11-17).

- **Catalog:** `PlatformPermission` (`iam.dto`) defines `platform.roles.manage`, `platform.roles.grant`, `platform.feedback.surveys.manage`, `platform.feedback.ideas.manage`, `platform.sales_channels.manage` (E03-T11, ADR-038 D6), `platform.catalog.read` and `platform.catalog.manage` (E04-T08, ADR-038 D6), `platform.inventory.read` and `platform.inventory.manage` (E04-T09, ADR-038 D6), and `platform.customer.field_policy.manage` (E06-T12, ADR-038 D7: set a store's customer field policy, with a `STORE_SETTINGS_CHANGE` step-up per write). `platform-admin` receives each through its startup template sync, with no migration. It is append-only, and a stored unknown code fails startup.
- **Schema ([V042](../../src/main/resources/db/migration/V042__iam_platform_roles.sql)):**
  - `platform_role` (unique active `code`);
  - `platform_role_permission`;
  - `platform_role_assignment (user_id, platform_role_id)`, with partial indexes on `user_id` and `platform_role_id` (`WHERE deleted_at IS NULL`).
  - `user_id` is the auth identity ID, with no foreign key, as for `user_rbac_role`.
  - V042 also widens `CK_auth_step_up_proof_action` with `PLATFORM_ROLE_CHANGE`.
- **Default roles:** `DefaultPlatformRoles` defines `platform-admin` (every code) and `platform-feedback-analyst` (the two feedback codes).
  - At startup, `PlatformRbacStartupVerifier` creates a missing role and adds each template code its role lacks, never removing one, with `NOTICE platform_role.template_synced roleCode= created= added=`.
  - A code appended to the catalog therefore reaches `platform-admin` without a migration.
- **Bootstrap:** `iam.rbac.bootstrap.platform-admins` (`IAM_RBAC_BOOTSTRAP_PLATFORM_ADMINS`) is a comma-separated list of auth identity IDs.
  - Each must be an active staff identity: an active `auth_identity` and an active `user` row.
  - A malformed, unknown, deleted, or non-staff entry, an unknown template code, or a stored unknown code logs one `ERROR` each, then `CRITICAL rbac.platform.startup.failed`, and fails startup.
  - A new grant of `platform-admin` is `NOTICE platform_role.granted … actor=bootstrap source=…`; a replay is silent.
  - An admin without an enabled MFA factor logs `WARNING iam.platform_role.inactive userId= reason=noMfa`.
- **Effective permissions (D6, D8):**
  - `IamSecurityPrincipal.platformPermissions` is resolved per bearer request by `PlatformPermissionResolver`. One read-only query returns the codes held by an identity with an active `user` row. Only when it returns any does a second query look for an enabled MFA factor; without one, nothing is effective.
  - MFA-challenge, device-challenge, and API-key principals carry none.
  - The five-argument principal constructor defaults to no platform permissions.
  - `IamSecurityContract.requirePlatformPermission(principal, permission)` returns `401` without a principal and `403` otherwise, with `WARNING iam.platform_permission.denied permission= kind=identity|apiKey` on `audit.iam.security`.
  - `IamSecurityContract.requireStoreOrPlatformPermission(principal, storeId, storePermission, platformPermission)` (E04-T08 OD8, ADR-038 D6) is the shared-resource check. It returns `SharedResourceAccess.STORE` when the store code is held in the path store, otherwise `PLATFORM` when the platform code is held (MFA required), checked on the principal so an admitted caller writes no denial line. A caller holding neither (including any API key) gets `403` and one `WARNING iam.shared_resource.denied store= permission= platformPermission= kind=` on `audit.iam.security`; no principal is `401`. Catalog (including the E04-T09 inventory routes) and OMS `StockLocationStaffService`/`StockLocationStaffWriteService` use it; `SalesChannelStaffService` still has its own helper (E03-T11 OD6-A).
  - The lookup can use `IDX_platform_role_assignment_user` (checked with `EXPLAIN` on PostgreSQL).
- **API** (`PlatformRoleController`; `/system/**` falls to `IAM_AUTHENTICATED`, so API keys get `403`):

  | Route | Needs |
  | --- | --- |
  | `GET /system/iam/platform-roles` | `platform.roles.grant`; returns each role with its sorted codes and holder user IDs (IDs only) |
  | `POST /system/iam/platform-roles/{roleId}/assignments` (`{userId}`) | `platform.roles.grant` and a `PLATFORM_ROLE_CHANGE` proof for `roleId:userId` in `X-Step-Up-Token` |
  | `DELETE /system/iam/platform-roles/{roleId}/assignments/{userId}` | the same |

- **Guards (D7):**
  - Checks run in this order:
    1. the permission;
    2. a lock on every active `platform_role` row, which serializes changes;
    3. the role exists (`404`);
    4. the role's codes are a subset of the actor's (`403`);
    5. the target is an active staff identity (`404`; customers cannot hold platform roles);
    6. the step-up proof, consumed only after these checks.
  - A grant replay is `200` (`INFO platformRole.grant.replay`) and consumes no proof. Revoking a role the user does not hold is `404`.
  - A revoke that would leave no active staff holder of `platform.roles.manage` is `409`, and the rollback restores the proof. MFA is not counted, so an admin can enrol after being granted.
  - Changes take effect on the next request.
  - Grants and revokes write `NOTICE platform_role.granted|revoked roleCode= userId= actor=identity:<id>` on `audit.iam.platform_role`.

## 11. API-Key Lifecycle Contracts

The `ApiKeyContract` validates bearer API keys and exposes the authenticated key ID, creator identity, and capability type to gateway consumers. Credentials use `pk_<key-id>_<secret>` for publishable keys and `sk_<key-id>_<secret>` for secret keys. The secret is 32 random bytes encoded as URL-safe Base64 without padding. The database `token` column stores only a Base64-encoded SHA-256 digest of the decoded per-key salt concatenated with the secret segment; the salt is 16 random bytes. Including the non-secret key ID in the credential allows the service to load the salt, then verify the digest using constant-time comparison. The prefix and stored type must agree.

| Method | Path | Capability | Contract |
| --- | --- | --- | --- |
| `POST` | `/keys` | Secret API key | Creates a publishable or secret key. Returns its complete credential only in the creation response. |
| `GET` | `/keys` | Secret API key | Lists the caller creator's keys, including revoked keys, with redacted credentials and lifecycle timestamps. |
| `DELETE` | `/keys/{keyId}` | Secret API key | Revokes a key owned by the caller creator; repeated revocation preserves the original revocation metadata. |

Key ownership uses V001's `created_by` scalar: a secret key can manage only keys created by the same active auth identity. Key validation rejects deleted/revoked keys and keys whose creator identity has been deleted, and updates `last_used_at` only after successful validation. Publishable keys remain valid for public-tier request context but cannot perform API-key management; the gateway must also reject publishable-key administrative mutations except for explicitly approved storefront paths such as cart operations. An initial secret management key must be provisioned through a trusted operational process because the management API itself requires a secret key.

The raw credential and salt are never logged or included in listing DTOs. Creation response string rendering redacts the raw credential; clients must capture it securely because it cannot be recovered after creation.

**Approved, not implemented (2026-11-18):** [ADR-038](../adr/038-admin-client-staff-api-access.md) D8: a store permission never allows creating a secret key, because a secret key has no store scope. Sales channels are shared, so publishable keys are managed by holders of `store.api_keys.manage` (default `owner`) or a platform permission, with step-up (E02-T19).

**API-key principal isolation (required contract).** An API key authenticates a *client application*, not a person. Its `IamSecurityPrincipal` must carry the key ID, key type, and creator identity (for key ownership and audit only). It must carry **no provider identities and no store permissions**. `requirePermission` and every resource-ownership check (for example `requireCustomerOwner`) must reject a principal whose `apiKeyId` is set. Publishable keys are public by design, because they are embedded in storefront code; anything a publishable-key principal can do, any anonymous visitor can do. Implemented by [E02-T08](../tasks/completed/E02-T08-api-key-principal-isolation.md) (2026-11-10). `IamSecurityService` builds key principals without any identity or permission lookup. `requirePermission` and `CustomerAuthorizationService.requireCustomerOwner` return `403` for key principals. Consumers that rebuild an `ApiKeyPrincipal` (catalog, pricing, storeconfig) read the creator from `authIdentityId`, which for a key principal means "key owner, not actor".

E03-T05 adds the read-only `ApiKeyContract.isActivePublishableKey(keyId)` bridge for storeconfig's scalar key/channel references. It returns false for unknown, revoked, deleted, non-publishable, or deleted-creator keys, and rejects blank IDs. This lookup does not authenticate a credential and does not update `last_used_at`. Storefront channel consumers must first authenticate the credential through IAM, then pass the resulting principal to storeconfig; IAM does not import storeconfig repositories or own channel assignments.

## 12. MFA and Recovery Contracts

The supported local factor is TOTP (`provider=totp`), using RFC 6238/HMAC-SHA1, six-digit codes, 30-second periods, and a one-step clock-drift window. Enrollment creates a `pending` row that expires after 10 minutes. The setup secret and `otpauth://` URI are returned only by the enrollment response; factor metadata stores the secret encrypted with AES-GCM. `IAM_MFA_ENCRYPTION_SECRET` must contain at least 32 UTF-8 bytes and remain stable across application instances. Re-enrollment replaces an expired pending factor; an already enabled factor cannot be silently replaced.

| Method | Path | Authorization | Contract |
| --- | --- | --- | --- |
| `POST` | `/auth/mfa/enrollment` | Authenticated bearer | Creates a pending TOTP factor and returns its secret/URI once. |
| `POST` | `/auth/mfa/enrollment/confirmation` | Authenticated bearer | Confirms factor possession with a TOTP code, enables the factor, and returns ten recovery codes once. |
| `POST` | `/auth/mfa` | MFA-pending challenge bearer | Accepts exactly one TOTP or recovery code and returns a short-lived authenticated IAM bearer token. |
| `POST` | `/auth/mfa/recovery-codes/rotation` | Authenticated bearer | Invalidates all remaining recovery codes and returns a fresh set once. |

TOTP counters must increase after successful use, preventing code replay. Enrollment and login verification failures are persisted; five failures lock the factor for 15 minutes. Each login challenge is bound to the active factor and the most recently issued challenge ID, expires after five minutes, and is consumed on success. `IAM_SESSION_TTL` (default `PT15M`) and `IAM_MFA_CHALLENGE_TTL` (default `PT5M`) configure upper-bounded token lifetimes. Pending IAM tokens cannot authenticate any other protected IAM operation. Once a factor is enabled, a raw OIDC ID token alone cannot authenticate protected IAM routes; the completed IAM session must be used.

Recovery codes contain 128 random bits and are stored as SHA-256 hashes. Recovery-code rows are locked and soft-deleted in the same transaction as successful use, making each code single-use, including under concurrent requests. DTO string rendering redacts enrollment secrets, challenge/session bearer values, and recovery codes.

Password reset is an OIDC provider handoff, not a local password feature. `PasswordResetContract.issue` is intended for a trusted provider integration; it returns a 256-bit random token for that integration to deliver through its reset flow. IAM stores only its SHA-256 digest, invalidates older active tokens on reissue, and applies `IAM_PASSWORD_RESET_TOKEN_TTL` (default `PT30M`, maximum 24 hours). `consume` locks and expires the token exactly once, returning only the linked provider identity and external entity grant to the trusted integration. That integration remains responsible for changing the credential at the OIDC provider. No unauthenticated token-issuance HTTP route or local password storage is added.

## 13. Security Context and Protected Routes

Spring Security is stateless; sessions, HTTP Basic, form login, and CSRF-backed browser flows are disabled. The bearer filter resolves OIDC/IAM sessions through `IamAuthenticationContract`, API keys through `ApiKeyContract`, and MFA challenges only on `/auth/mfa`. The resulting `IamSecurityPrincipal` is installed in the Spring Security context and contains the active auth identity, active provider identities, `storePermissions` (store ID to permission set), and API-key identity/capability when applicable. `storePermissions` is resolved on each request by one read-only query keyed by the auth identity, without row locks; pending invitation roles and soft-deleted roles, permissions, or grants are excluded. API-key and MFA-pending principals carry no permissions. No `IAM_ROLE:*` authorities are published.

| Route | Required security authority | Additional contract |
| --- | --- | --- |
| `/health`, `/health/**` | Public | Liveness/readiness semantics unchanged. |
| `POST /auth/login` | Public | OIDC token is validated by IAM. |
| `POST /invites/accept` | Public at the route; the bearer filter skips it | E02-T18 (ADR-039 D2): `InviteController` passes the raw bearer value to `IamAuthenticationContract.resolveInvitee` (§10), which accepts an IAM session, a provisioned OIDC subject, or a new OIDC subject; anything else is `401`. Every other route still rejects an unknown subject with `401` in the filter. |
| `POST /auth/mfa` | `MFA_PENDING` | The token must be a valid signed MFA challenge; other routes reject it. |
| `GET /iam/me` | `IAM_AUTHENTICATED` | E02-T17 (ADR-038 D10): explicit matcher. Returns the caller's own `authIdentityId`, `userId` and `email` (null without an active `user` profile, including a soft-deleted one), `phoneVerified`, `mfaEnabled`, `platformPermissions`, and `stores[{storeId, permissions}]`, sorted by store ID and code. Store and platform permissions come from the request's principal, so they equal what `requirePermission`/`requirePlatformPermission` enforce. Stores are listed from active IAM grants without checking that the store exists (OD1). No credential or an MFA/device challenge token is `401`; API keys are `403` at the route. Logs `DEBUG iam.me.requested` and `INFO iam.me.resolved` with counts only; the email is never logged. |
| `/keys`, `/keys/**` | `API_KEY` | `ApiKeyService` additionally requires secret capability and creator ownership for management. |
| `GET /stores/*`, `GET /stores/*/settings`, `PATCH /stores/*/settings` | `IAM_AUTHENTICATED` | E03-T10 (ADR-038 D3/D5): carve-outs before the `/stores/**` secret-key rule; API keys get `403` at the route. Storeconfig's `StoreSettingsService` requires membership of the path store for the reads (`IamSecurityContract.requireStoreMember`: any permission there; denial `WARNING iam.store_membership.denied` on `audit.iam.security`), and `store.settings.manage` plus a `STORE_SETTINGS_CHANGE` step-up proof for the write. Both checks run before the store is looked up, so a non-member gets `403`, never `404`. |
| `GET /stores/*/sales-channels`, `GET /stores/*/sales-channels/*`, `POST /stores/*/sales-channels`, `PATCH /stores/*/sales-channels/*` | `IAM_AUTHENTICATED` | E03-T11 (ADR-038 D3/D6): carve-outs before the `/stores/**` secret-key rule; they match no other `/stores/*` carve-out, and deeper paths (for example `…/sales-channels/*/stock-locations/*`) stay secret-key only. API keys get `403` at the route. Storeconfig's `SalesChannelStaffService` allows reads to a `platform.sales_channels.manage` holder or a member of the path store, and writes to `store.sales_channels.manage` in the path store, else `platform.sales_channels.manage` (any active store), plus a `STORE_SETTINGS_CHANGE` proof for the path store; denial `WARNING salesChannel.staff.access.denied`. Checks run before any lookup (`403`, never `404`). `/sales-channels/**` stays `SECRET_API_KEY`. |
| `GET /stores/*/products`, `GET /stores/*/products/*`, `GET /stores/*/categories`, `GET /stores/*/categories/*`, `GET /stores/*/collections`, `GET /stores/*/collections/*` | `IAM_AUTHENTICATED` | E04-T08 S1 (ADR-038 D3/D6): staff catalog reads in every status. Carve-outs before the `/stores/**` secret-key rule; they match no other `/stores/*` carve-out, and deeper paths stay secret-key only, and writes have their own rows. API keys get `403` at the route. Catalog's `CatalogStaffQueryService` calls `requireStoreOrPlatformPermission` with `catalog.read`/`platform.catalog.read` before any lookup (`403`, never `404`), then requires an active path store (`404`). The storefront `GET /products/**` and `/categories/**` rules are unchanged. |
| `POST /stores/*/categories`, `PATCH\|DELETE /stores/*/categories/*`, `POST /stores/*/collections`, `PATCH\|DELETE /stores/*/collections/*` | `IAM_AUTHENTICATED` | E04-T08 S2 (ADR-038 D3/D6): staff category and collection writes. Carve-outs before the `/stores/**` secret-key rule. API keys get `403` at the route. `CatalogStaffWriteService` calls `requireStoreOrPlatformPermission` with `catalog.manage`/`platform.catalog.manage` before any lookup, then requires an active path store. No step-up (OD3-A). |
| `POST /stores/*/products`, `PATCH\|DELETE /stores/*/products/*`, `POST /stores/*/products/*/variants`, `PATCH\|DELETE /stores/*/products/*/variants/*` | `IAM_AUTHENTICATED` | E04-T08 S3 (ADR-038 D3/D6): staff product and variant writes. Carve-outs before the `/stores/**` secret-key rule; other methods and deeper paths (for example `/stores/*/products/*/variants/*/images`) stay secret-key only. API keys get `403` at the route. `CatalogStaffProductWriteService` calls `requireStoreOrPlatformPermission` with `catalog.manage`/`platform.catalog.manage` before any lookup, then requires an active path store. No step-up (OD3-A). |
| `GET /stores/*/inventory-items`, `GET /stores/*/inventory-items/*`, `GET /stores/*/inventory-levels`, `GET /stores/*/reservations`, `GET /stores/*/stock-locations`, `GET /stores/*/stock-locations/*` | `IAM_AUTHENTICATED` | E04-T09 S1 (ADR-038 D3/D6): staff reads of the shared inventory (catalog `InventoryStaffQueryService`) and stock locations (OMS `StockLocationStaffService`). Carve-outs before the `/stores/**` secret-key rule; other deeper paths stay secret-key only. API keys get `403` at the route. Each service calls `requireStoreOrPlatformPermission` with `inventory.read`/`platform.inventory.read` before any lookup (`403`, never `404`), then requires an active path store (`404`). `GET /inventory` (secret key) is unchanged. |
| `GET /stores/*/inventory-items/*/levels/*/adjustments`; `POST /stores/*/inventory-items`, `/stores/*/inventory-items/*/levels`, `/stores/*/inventory-items/*/levels/*/adjustments`; `PATCH /stores/*/inventory-items/*`, `/stores/*/inventory-items/*/levels/*`; `DELETE /stores/*/inventory-items/*`; `PUT /stores/*/products/*/variants/*/inventory-items` | `IAM_AUTHENTICATED` | E04-T09 S2: staff inventory writes and the adjustment history (catalog `InventoryStaffWriteService`, `InventoryStaffQueryService`). The `GET` needs `inventory.read`/`platform.inventory.read`; the writes need `inventory.manage`/`platform.inventory.manage`, checked before any lookup; no step-up (OD4-A). The `PUT` is the one deeper `/stores/*/products/*/variants/*/…` path opened to bearer sessions (it amends the E04-T08 note). API keys get `403` at the route. |
| `POST /stores/*/stock-locations`, `PATCH /stores/*/stock-locations/*` | `IAM_AUTHENTICATED` | E04-T09 S3 (OD2-A): staff create and update of the shared stock locations (OMS `StockLocationStaffWriteService`), `inventory.manage`/`platform.inventory.manage` before any lookup; no step-up. No `DELETE` or `PUT` route: those stay under the secret-key rule. API keys get `403` at the route. |
| `/sales-channels/**`, `/stores/**`, `POST /promotions`, `GET /inventory/**` | `SECRET_API_KEY` | Store-wide administration. |
| `POST /carts/guest`, `GET /store-context/**` | `PUBLISHABLE_API_KEY` | Public storefront tier. |
| `/carts/**` | `IAM_AUTHENTICATED` or `PUBLISHABLE_API_KEY` | Customer-owned carts require an IAM identity; key principals fail `requireCustomerOwner` (§11). Guest carts use the publishable key plus the guest cart token. |
| `GET /prices` | `PUBLISHABLE_API_KEY` or `IAM_AUTHENTICATED` | Customer-specific price context requires an IAM identity; `PricingApiContextResolver` rejects publishable keys that pass `customerId`. |
| `GET /products/**`, `/categories/**`, `/regions/**` | `API_KEY` or `IAM_AUTHENTICATED` | Read-only catalog/region context. |
| `POST /payments/capture`, `POST /payments/refund` | `IAM_AUTHENTICATED` or `SECRET_API_KEY` | E07-T11 (ADR-038 D9): `PaymentOperatorService` requires `payment.manage` in the collection's store for humans, plus a `PAYMENT_REFUND` proof on refunds; secret keys are store-wide and exempt from step-up, and their recorded actor is the key's creator. |
| `/payment-sessions`, `/payment-sessions/**` | `IAM_AUTHENTICATED` or `SECRET_API_KEY` | E07-T13: `PaymentOperatorService` applies the capture rule (`payment.manage` in the collection's store for humans). Customers and guests authorize through `POST /carts/{cartId}/checkout/authorize` under the `/carts/**` rule. |
| `GET /stores/*/payment-collections/*`, `GET /stores/*/orders/*/payments` | `IAM_AUTHENTICATED` or `SECRET_API_KEY` | E07-T12: carve-out before the `/stores/**` secret-key rule. Payment's `PaymentQueryService` requires `payment.read` in the path store for humans (`403` before any lookup); secret keys read every store; publishable keys get `403` at the route. A collection of another store, or without a store, is `404`. |
| `GET /stores/*/orders`, `GET /stores/*/orders/*`, `GET /stores/*/orders/*/changes` | `IAM_AUTHENTICATED` | E08-T06-A (ADR-038 D3, OD6): exact single-segment patterns placed after the payments rule above, so `/orders/*/payments` keeps its secret-key access; every API key gets `403` at the route. OMS's `OrderStaffQueryService` requires `order.read` in the path store before any lookup (`403`, `WARNING order.staff.read.denied reason=missingPermission`); another store's order and a missing order are both `404`. Contact fields are masked unless the caller also holds `customer.contact.read`; each full view is `NOTICE order.contact.viewed` on `audit.oms.order.access`. |
| `GET /stores/*/customers`, `GET /stores/*/customers/*`, `GET /stores/*/customer-field-policy`; `PUT /stores/*/customer-field-policy` | `IAM_AUTHENTICATED` | E06-T12 (ADR-038 D3/D7, OD6/OD8): exact single-segment patterns before the `/stores/**` secret-key rule; every API key gets `403` at the route, and deeper paths such as `/stores/*/customers/*/addresses` still fall to `/stores/**`. Customer's services require `customer.read` in the path store for the list, detail, and policy read (the policy read also admits `platform.customer.field_policy.manage`); the policy write requires `platform.customer.field_policy.manage` and a `STORE_SETTINGS_CHANGE` step-up proof for the store. Delivered in slices: route rules and codes in S1, policy in S2, customer reads in S3. |
| `/payment-collections/**`, `/payments/**` | `IAM_AUTHENTICATED` | |
| All other routes, including `/auth/**`, `/invites` and other `/invites/**` paths, `/iam/stores/{storeId}/roles/**`, and `/system/iam/platform-roles/**` (E02-T15) | `IAM_AUTHENTICATED` | Store-scoped operations must use `IamSecurityContract.requirePermission(principal, storeId, permission)` with the resource's own store (customer groups: `customer_group.store_id`; fulfillment: the locked order's `store_id`). |

`IamSecurityConfiguration` is the source of truth for this matrix; update both together.

**Browser origins (E10-T04-A, [ADR-040](../adr/040-browser-origin-allow-list.md); implemented 2026-11-19).** The chain calls `.cors(Customizer.withDefaults())`, so Spring Security's `CorsFilter` runs before `IamBearerAuthenticationFilter` and uses the `corsConfigurationSource` bean from `common.config.http.CorsConfigurationSourceConfiguration`. The allow-list is `store.http.cors.allowed-origins` (`STORE_CORS_ALLOWED_ORIGINS`): comma-separated exact `http`/`https` `scheme://host[:port]` entries. `*`, wildcards, `null`, a path or trailing `/`, a query, a fragment, user info, a bad port, or a blank entry fails startup with an `ERROR` line; startup logs the origin count at `INFO`.

- **Listed origin:** a preflight gets `200` before authentication (no bearer check, no `401` log line), with `Access-Control-Allow-Origin` (the request origin), `Allow-Methods: GET,POST,PUT,PATCH,DELETE,OPTIONS`, `Allow-Headers` (the requested subset of `Authorization, Content-Type, Accept, X-Request-Id, X-Step-Up-Token, Idempotency-Key`), `Max-Age: 600`, `Expose-Headers: X-Request-Id`, and no `Allow-Credentials`. An actual request still needs its credential and gets the same origin and exposed-header headers. A method or header outside the policy is a `403` preflight.
- **Unlisted origin (list not empty):** preflight and actual requests get Spring's `403` (`Invalid CORS request`, plain text, no envelope) with no CORS headers, before authentication.
- **Empty list (the default):** no `Access-Control-*` header is ever sent. Spring refuses a preflight with `403`; an actual request with any `Origin` is served as before, so same-origin traffic through a gateway that rewrites `Host` is unaffected.
- Deployed environments serve the API same-origin behind a gateway path (ADR-040 D5) and keep the list empty. Bearer-only, so CSRF stays disabled (D4). Requests without `Origin` (server-to-server callbacks) are not CORS requests.

Missing credentials return `401`; a valid credential without the route or capability authority returns `403`. `requirePermission` returns `401` without a principal and `403` for an API key, a blank store, a different store, or a missing permission. Invitation creation and acceptance remain fail-closed when `RoleAuthorizationContract` is not provided.

`resolveActiveAccountHolder(providerId, externalId)` returns a DTO only for an active exact key match. V001 has no FK or declared mapping from `account_holder.provider_id` to `provider_identity.provider` (or from an account holder to an auth identity). Therefore this contract validates an account-holder key but does not claim that the holder belongs to the current principal. Resource owners must supply the approved association or a trusted domain-level ownership policy before IAM can enforce that relationship. API-key ownership and invitation issuer authorization are enforced by their existing explicit mappings/contracts.

**Authentication hot-path cost (performance contract).** Authenticating a request is a read-only check and must not take or wait for row locks. Implemented by [E02-T10](../tasks/completed/E02-T10-authentication-hot-path-locking.md) (2026-11-10):
- `IamAuthenticationService.authenticatedIdentityId` reads `auth_identity` without a lock, in a read-only transaction.
- `ApiKeyService.authenticate` reads `api_key` without a lock. It records use through `ApiKeyRepository.recordUseIfStale`, a native `UPDATE … WHERE id = (SELECT … FOR UPDATE SKIP LOCKED)`. That writes `last_used_at` (and `updated_at`) at most once per 60 seconds per key, and skips the write rather than wait when another transaction holds the row. `last_used_at` is therefore approximate (±60 s, and possibly skipped under contention); it is not an audit record.
- `AuthController`, `InviteController`, and `ApiKeyController` take the `IamSecurityPrincipal` installed by the bearer filter (`@AuthenticationPrincipal`), so each request is authenticated exactly once. Only `/auth/mfa` (challenge claims) and `/invites/accept` still read the bearer header. Since E02-T18 the filter skips `/invites/accept` entirely, and `resolveInvitee` authenticates it once, read-only and without locks.
- Revocation, key deletion, creator deletion, and identity deletion are re-read on every request and take effect on the next one.

Row locks remain correct and required for state-changing flows: MFA enrollment and completion, verification completion, invitation acceptance, key revocation, and password-reset consumption.

## 14. Known Issues and Remediation Register

Source: IAM code review of 2026-11-10. All 55 IAM tests passed (`./run.sh test iam`), but they do not cover the issues below. IAM persistence tests run on H2 with Hibernate-generated schema, not on PostgreSQL with Flyway.

| # | Severity | Issue | Tracking |
| --- | --- | --- | --- |
| 1 | High | ~~API-key principals inherit the creator's provider identities and roles. Publishable-key callers could pass `requireCustomerOwner` on cart routes and `requireAnyRole` for the key creator.~~ Fixed and approved 2026-11-10. Pricing was already guarded. | [E02-T08](../tasks/completed/E02-T08-api-key-principal-isolation.md) |
| 2 | High | ~~No `RoleAuthorizationContract` implementation, so invitations always return `503` and no role can be granted through the API.~~ Fixed and approved 2026-11-11 by store-scoped roles (ADR-028): role and grant API, invitations, per-request permissions, consumers migrated. | [E02-T09](../tasks/completed/E02-T09-role-authorization-provider.md) |
| 3 | High | ~~A pessimistic row lock and a `last_used_at` write on every authenticated request, plus duplicate authentication in IAM controllers.~~ Fixed and approved 2026-11-10. | [E02-T10](../tasks/completed/E02-T10-authentication-hot-path-locking.md) |
| 4 | Medium | Inconsistent session model. Users without MFA send the raw OIDC ID token to every API. Users with MFA get a 15-minute HMAC session with no refresh. No logout, revocation (`jti`), or signing-key rotation. | Untracked; needs a session-policy decision |
| 5 | Medium | `PasswordResetContract` has no consumer or route. Its purpose under OIDC-only login is undefined. | Untracked |
| 6 | Medium | No MFA disable or reset path. A lost device with exhausted recovery codes needs a manual database fix. | Untracked |
| 7 | Medium | Configuration. The datasource password is a literal in the tracked `application.properties`. `.env.example` omits `IAM_SESSION_HMAC_SECRET`, `IAM_MFA_ENCRYPTION_SECRET`, and `IAM_VERIFICATION_HMAC_SECRET`. Missing secrets fail at request time (`503`) instead of at startup. | Untracked |
| 8 | Low | 401 and 403 responses use `ApiErrorCode.VALIDATION_ERROR`, so clients cannot tell authentication failures from validation errors. | Untracked |
| 9 | Low | ~~Bearer-header parsing is duplicated in three controllers and the filter.~~ Fixed with E02-T10; only `/auth/mfa` and `/invites/accept` still read the header, by design. | [E02-T10](../tasks/completed/E02-T10-authentication-hot-path-locking.md) |
| 10 | Low | Persistence tests use H2 only. Locking and how entities map onto the Flyway-created tables are not checked against PostgreSQL. | Each task above adds PostgreSQL coverage for its slice |
| 11 | Medium (test infrastructure) | The full `./run.sh test-postgres` run exhausts PostgreSQL `max_connections` (100). Each cached Spring test context keeps a Hikari pool (10 by default), so about 47 PostgreSQL tests in storeconfig, pricing, and payment fail with `FATAL: too many clients already`. They pass when run in smaller groups. Found during E02-T10; pre-existing. Likely fix: a small test pool size (for example `spring.datasource.hikari.maximum-pool-size=2` for PostgreSQL tests) or a higher `max_connections` in the Compose service. | Untracked |

## 15. Logging and Audit Events (E02-T13)

IAM follows the [logging plan](../plans/logging-engine-selection-plan.md) §5 and the System SAD §10 audit shape. Values are opaque ids, counts, enums, and reason codes. Never logged: tokens of any kind (session, challenge, device, step-up proof, API key, Zalo OA), OTP or TOTP codes, recovery codes, secrets and their fingerprints, OIDC subjects, emails, API-key titles, device labels or user agents, and full phone numbers.

- **Request context:** `IamBearerAuthenticationFilter` sets `principal` (`identity:<authIdentityId>`, or `apikey:<apiKeyId>` for API keys, never the key creator) for the rest of the filter chain and restores it afterwards. The `INFO` access line, written after the chain returns, does not carry it.
- **`audit.iam.security`** (`IamAudit.SECURITY`):

  | Event | Severity | Written by |
  | --- | --- | --- |
  | `auth.login.failed provider= reason=invalidToken\|missingSubject\|unknownIdentity` | `WARNING` | `IamAuthenticationService.login` |
  | `invite.accept.rejected status=401 reason=missingToken\|invalidToken\|invalidSession\|missingSubject`, `… status=403 reason=deletedIdentity identity=` | `WARNING` | `IamAuthenticationService.resolveInvitee` (E02-T18). Client rejections go on the class logger at `INFO`: `invite.accept.rejected status=403 reason=emailNotVerified` (`IamAuthenticationService`), `… reason=emailMismatch invite=` (`InvitationService`), `… status=409 reason=subjectProvisionedConcurrently` (`InviteeIdentityProvisioner`). |
  | `auth.mfa.failed identity= factor= method= failures=` and `… reason=locked lockedUntil=` | `WARNING` | `MfaService.complete` |
  | `auth.mfa.locked identity= factor= context=login\|stepUp\|enrollment failures= lockedUntil=` | `WARNING` | `MfaService` (5th failure) |
  | `auth.otp.failed identity= purpose= challenge= attempts=`, `auth.otp.exhausted …` | `WARNING` | `OtpChallengeService.verify`, `DeviceVerificationService` (`reason=otherLogin`) |
  | `stepUp.rejected identity= action= reason=missing\|invalidTarget\|unknown\|consumed\|expired\|mismatch\|invalidCode` | `WARNING` | `StepUpService` |
  | `iam.platform_permission.denied permission= kind=identity\|apiKey` | `WARNING` | `IamSecurityService.requirePlatformPermission` (E02-T15) |
  | `iam.shared_resource.denied store= permission= platformPermission= kind=identity\|apiKey` | `WARNING` | `IamSecurityService.requireStoreOrPlatformPermission` (E04-T08) |
  | `iam.route.denied method= path=` (request URI; the `principal` context names the caller) | `WARNING` | `IamSecurityConfiguration` access-denied handler, for every route-level `403` (E07-T11) |
  | `stepUp.proof.issued identity= proof= action= method= target=` (phone target masked) | `NOTICE` | `StepUpService` |
  | `stepUp.proof.consumed`, `stepUp.proof.restored … reason=otpNotSent` | `NOTICE` | `StepUpService`, `PhoneVerificationService` |
  | `device.trusted identity= device= verifiedBy= evicted=`, `device.revoked … reason=user` | `NOTICE` | `TrustedDeviceService` |
  | `account.phone.verified identity= verification= phone=***123`, `account.phone.changed … devicesRevoked=` | `NOTICE` | `PhoneVerificationService.complete` |
  | `apiKey.created` / `apiKey.revoked key= type= owner= actor=` | `NOTICE` | `ApiKeyService` (a repeated revoke is `INFO` `apiKey.revoke.replay`) |
  | `mfa.enrolled`, `mfa.recoveryCode.used`, `mfa.recoveryCodes.rotated` | `NOTICE` | `MfaService` |
  | `passwordReset.issued`, `passwordReset.consumed … devicesRevoked=` | `NOTICE` | `PasswordResetService` |
  | `iam.identity.provisioned via=invite authIdentityId= invite=` | `NOTICE` | `InvitationService.accept` for a new subject (E02-T18, ADR-039 D8), next to `invite.accepted` on `audit.iam.rbac`; never the email, subject, or names |

- **`audit.iam.rbac`** (`IamAudit.RBAC`), all `NOTICE`: `storeRole.created`, `storeRole.updated`, `storeRole.deleted`, `storeRole.granted`, `storeRole.revoked`, `storeRole.bootstrap`, `invite.issued invite= roles= expiresAt= actor=`, `invite.accepted invite= user= grantedRoles= alreadyHeld=`. The `store-role.*` names used before E02-T13 are gone.
- **`audit.iam.platform_role`** (`IamAudit.PLATFORM_ROLE`, E02-T15), all `NOTICE`: `platform_role.granted roleCode= userId= actor=identity:<id>|bootstrap`, `platform_role.revoked roleCode= userId= actor=`, `platform_role.template_synced roleCode= created= added=`.
- **Class loggers:**
  - `WARNING`:
    - `auth.request.rejected kind=bearer|apiKey|mfaChallenge|deviceChallenge reason=` for a rejected credential on an ordinary request. It is not audited, and it is not throttled.
    - `otp.issue.rateLimited` and `verification.rateLimited`.
    - Zalo ZNS and OA degradations: challenge id, Zalo error code, or exception class only; never the phone.
  - `INFO`: routine success, and `4xx` rejections with a reason code. The one exception is `403` permission denials (`auth.permission.denied`), which are also `INFO`.
  - `NOTICE`: `zalo.oa.token.seeded reason=initial|changed`.
  - `CRITICAL`: `rbac.startup.failed`, `rbac.platform.startup.failed` (E02-T15).
  - `WARNING` (E02-T15): `iam.platform_role.inactive userId= reason=noMfa` at startup.
  - `ALERT`: the rotated Zalo OA token was not stored (set a new `IAM_ZALO_REFRESH_TOKEN`).
- **Known gap:** audit lines are written at the save point, not after commit (System SAD §10.2).
