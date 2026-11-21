# ADR 002: E02 Identity & Access Management Module Architecture

## Date
2026-10-31

## Context

The Identity & Access Management (IAM) module is a foundational, cross-cutting service that provides:
- **Authentication & Authorization:** Principal identity resolution, credential validation, session token issuance, and multi-factor authentication (MFA)
- **External Identity Mapping:** OAuth 2.0 / OpenID Connect (OIDC) provider integration and account linking
- **API Key Management:** Publishable and secret API keys for programmatic access and channel administration
- **User Profiles & Preferences:** Staff/account-holder profile data, role assignments (RBAC), and user preferences (JSONB storage)
- **Invitations & Verification:** Email-based invitations with expiry and verification workflows for password reset, MFA enrollment, and email verification

The module must maintain strict cryptographic and audit boundaries, enforce rate limiting on sensitive operations, and provide clean service contracts for cross-module consumers (Customer, Cart, Order, Payment, etc.). Key decisions needed:

1. **Token & Secret Storage Strategy** – How to store, validate, and rotate sensitive material
2. **MFA Implementation & Recovery** – TOTP-based MFA with recovery codes and enrollment flow
3. **Session & Challenge Token Lifecycle** – In-memory vs. persistent storage, expiry handling
4. **Cross-Module Identity Contracts** – Clean service boundaries and DTO-first design
5. **Soft-Delete & Audit Semantics** – Handling principal deactivation, cascade behavior, and audit trails

## Decision

### 1. Token & Secret Storage Strategy (Hashed + Salt)

**Policy:** Store hashes with salt for API tokens, password-reset tokens, and recovery codes; never persist plaintext secrets.

**Implementation:**
- **API Key Storage:**
  - Table: `api_key` with columns: `token` (hashed), `salt`, `redacted` (masked/truncated for display)
  - On key generation: SHA-256 hash the token with a random salt; store hash in `token` column
  - On validation: Re-hash incoming token with stored salt and compare constant-time with stored hash
  - Unique constraint on `token` hash (including soft-deleted rows to prevent reuse)
  - API-key `type` enum: `publishable` (public, limited scopes) or `secret` (admin, unrestricted)
  - `revoked_at` and `revoked_by` for explicit revocation; read checks include `revoked_at IS NULL`
  - `last_used_at` tracks most recent authentication for audit/rotation decisions

- **Password-Reset Token Storage:**
  - Table: `auth_password_reset_token` with `token_hash`, `expires_at`, one-time use
  - Generate: URL-safe Base64-encoded random 32+ bytes; store SHA-256 hash
  - On reset: Validate hash match and expiry; atomically mark used by setting `deleted_at` (soft-delete) after consume
  - Tokens are single-use by design; no `consumed_at` column needed
  - Link to both `auth_identity` (who requested) and `provider_identity` (which provider, e.g., OIDC)

- **MFA Recovery Codes:**
  - Table: `auth_mfa_recovery_code` with `code_hash`, optional `deleted_at`
  - Generated as 10 codes during MFA enrollment; issued once, never rotatable
  - Store hashes; validate with constant-time comparison; mark consumed by soft-delete after use
  - No explicit one-time check; database uniqueness and soft-delete enforce single use
  - No `attempts` or `failure_count` on recovery codes; these are tracked on the MFA factor itself

- **MFA TOTP Secret Storage:**
  - Table: `auth_mfa_factor.provider_metadata` (JSONB) stores: `encryptedSecret`, `lastCounter`, `failureCount`
  - Encrypt TOTP secret using AES-256-GCM with a master key (application configuration, not committed)
  - Master key rotation is deferred; current implementation uses single static key per deployment
  - Decrypt only during enrollment confirmation and MFA challenge verification
  - `lastCounter` prevents replay attacks and enforces forward-only TOTP acceptance

**Consequences:**
- No plaintext token storage; all secrets hashed at rest
- Constant-time comparison prevents timing attacks
- Soft-delete on consumption prevents accidental reuse
- Encryption key management is external (deploy-time configuration)

### 2. MFA Implementation & Recovery (TOTP + Recovery Codes)

**Policy:** Time-based One-Time Password (TOTP) using RFC 6238, with mandatory recovery codes issued at enrollment.

**MFA Lifecycle:**

**Enrollment (2-step confirmation):**
1. **Initiate:** POST `/auth/mfa/enroll` → generate TOTP secret, encrypt it, store in `auth_mfa_factor` with status=`pending`
2. **Return:** `MfaEnrollmentResponse` containing:
   - Base32-encoded plaintext secret (or QR-code URI) for user's authenticator app
   - `temporaryChallenge` (session-scoped identifier) for confirmation step
3. **Confirm:** POST `/auth/mfa/enroll/confirm` with `temporaryChallenge`, user-provided TOTP code
   - Decrypt stored secret, validate 6-digit code against current/adjacent time windows (±30s)
   - On success: Generate and encrypt 10 recovery codes (6-8 alphanumeric each); mark factor status=`enabled`
   - Return: `MfaRecoveryCodesResponse` with plaintext codes (display once, user responsibility to store)
   - On failure: Increment `failureCount` on `provider_metadata`; reject enrollment after 5 failures; require re-initiation

**During Login (challenge-response):**
1. Authentication validates OIDC JWT → resolves provider identity → checks if MFA is enabled
2. If enabled: Start MFA challenge via `mfaContract.startLogin(authIdentityId, email?)`
   - Generate random `challengeId` (20 bytes, Base64-encoded)
   - Store temporarily (in-memory or short-lived cache/database) with identity reference and 10-minute expiry
   - Return `MfaCompletionResponse` with `challengeId`
3. User calls POST `/auth/mfa/complete` with `challengeId`, 6-digit TOTP code or recovery code
   - Validate `challengeId` exists and is not expired
   - Decrypt TOTP secret; validate code against ±30s window OR verify recovery code (hash match, soft-delete after use)
   - On success: Invalidate `challengeId`, return session token
   - On failure: Increment failure count; lock challenge after 5 failures (require new login)

**Key Parameters:**
- TOTP time step: 30 seconds (RFC 6238 default)
- Acceptable time window: ±1 step (±30 seconds)
- Recovery code count: 10 codes
- Recovery code format: 6-8 characters alphanumeric
- Max enrollment failures: 5 (per MFA initiation)
- Max MFA-challenge failures: 5 (per challenge)
- Challenge TTL: 10 minutes

**Consequences:**
- User must store recovery codes securely (they are single-use, not rotatable)
- Recovery codes allow account access if authenticator device is lost
- No backup MFA methods (SMS, email, security questions) in scope
- Enrollment failure after 5 attempts requires user to restart; no auto-recovery path

### 3. Session & Challenge Token Lifecycle (In-Memory Cache)

**Policy:** Session tokens persist in JWT (stateless); MFA challenges stored in-memory with optional database fallback for durability.

**Session Token Issuance:**
- Issued by `IamSessionTokenService` upon successful login or password reset
- Token format: Signed JWT containing:
  - `sub` (subject): `auth_identity` ID
  - `actor_type`: `user`, `api_key`, or `account_holder`
  - `api_key_type`: (only if actor_type=`api_key`) `publishable` or `secret`
  - `iat` (issued at): creation timestamp
  - `exp` (expiry): current_time + TTL (default 1 hour, configurable per key/actor)
  - `jti` (JWT ID): optional token ID for revocation tracking
- Token expiry handling:
  - No revocation list (blacklist) for stateless tokens
  - For API keys: Check `revoked_at` and `deleted_at` at validation time (DAO read)
  - For user sessions: Validate `exp` claim; no explicit server-side blacklist in v1
  - Password change does not automatically invalidate existing sessions; users may invalidate all sessions via settings

**MFA Challenge Token Storage:**
- On MFA challenge generation: Store `(challengeId, authIdentityId, email?, expiresAt, failureCount=0)` in-memory
- Optional database persistence to `auth_mfa_challenge` (deferred, not in v001)
- Challenge validation does not consume the JWT; JWT expiry is independent
- Challenge invalidation: After successful MFA response, delete challenge from cache

**Challenge TTL & Expiry:**
- Default TTL: 10 minutes
- Expired challenges are silently rejected
- Background cleanup of expired in-memory entries: Optional (can coexist with stale entry overhead)

**API Key Session Tokens:**
- Issued on successful API-key validation; token includes `api_key_id` and `type` (publishable/secret)
- Session TTL defaults to 24 hours (longer than user sessions for automation)
- Secret keys have broader scopes (admin operations); publishable keys are scoped by channel/location

**Consequences:**
- Stateless JWT reduces database queries; MFA challenges are in-memory and not persisted
- No real-time revocation for user sessions (acceptable for 1-hour TTL)
- API-key revocation is enforced at validation (DAO lookup); creates a read dependency on every API-key auth
- Challenge cache requires memory; scale with concurrent MFA attempts (expected <1% of active users)

### 4. Cross-Module Identity Contracts (Service Boundaries)

**Policy:** All cross-module IAM work flows through explicit contracts; no direct repository access from foreign modules.

**Published Service Contracts:**

1. **`IamAuthenticationContract`** (Service: `IamAuthenticationService`)
   - `login(LoginRequest) → LoginResponse` – Validate OIDC JWT, resolve identity, start MFA if enabled
   - `resolveVerifiedIdentity(ProviderIdentityResolutionRequest) → ProviderIdentityResolutionResponse` – Map provider/entity_id to auth_identity
   - Consumers: AuthController (for web/mobile login)

2. **`IamSecurityContract`** (Service: `IamSecurityService`)
   - `validateToken(String bearerToken) → AccountHolderContext` – Decode JWT, validate signature/expiry, resolve actor (user/API-key/account-holder)
   - `validateAccountHolder(String accountHolderId) → AccountHolder` – Verify account-holder is active (not soft-deleted)
   - Consumers: All modules for request interception and principal resolution

3. **`MfaContract`** (Service: `MfaService`)
   - `startLogin(String authIdentityId, String? email) → String? challengeToken` – Begin MFA challenge (or null if MFA disabled)
   - `completeMfa(String challengeId, String code) → MfaCompletionResponse` – Verify TOTP or recovery code
   - Consumers: AuthController, IamAuthenticationService

4. **`ApiKeyContract`** (Service: `ApiKeyService`)
   - `issueApiKey(ApiKeyRequest) → ApiKeyResponse` – Create publishable/secret key
   - `revokeApiKey(String apiKeyId, String revokedBy) → void` – Mark key revoked
   - `validateApiKey(String tokenPlaintext) → ApiKeyValidationResponse` – Authenticate API key (hash validation + revocation check)
   - Consumers: ApiKeyController, IamSecurityService

5. **`InvitationContract`** (Service: `InvitationService`)
   - `createInvite(InviteRequest) → InviteResponse` – Create invitation with role assignments and expiry
   - `acceptInvite(String inviteToken) → InvitationAcceptanceResponse` – Activate invited user, assign roles
   - Consumers: Admin controllers (not merchant-scoped in v001)

6. **`PasswordResetContract`** (Service: `PasswordResetService`)
   - `requestReset(String email, String provider) → PasswordResetTokenResponse` – Create reset token, send via email (external)
   - `completeReset(String resetToken, String newPassword) → void` – Validate token, atomically update password/identity
   - Consumers: AuthController

**DTO Design Rules:**
- Never return JPA entities; use dedicated DTOs
- Never expose hashes, salts, encrypted secrets, MFA recovery codes, or token material
- Include only serializable fields (no transient or sensitive state)
- Use explicit `accountHolderId` (not provider identity) for cross-module linking

**Service Layer Isolation:**
- Controllers call IAM services and return HTTP responses
- Services call repositories and manage transactions
- Repositories are marked `@Repository` and never accessed directly from foreign modules
- No circular dependencies; foreign modules must not invoke IAM repositories

**Consequences:**
- Cross-module work always goes through service contracts
- Tight coupling to IAM APIs; version changes require contract updates
- Centralized audit logging in service methods
- Clear boundaries simplify testing and isolation

### 5. Soft-Delete & Audit Semantics (Logical Deletion)

**Policy:** Use soft-delete (`deleted_at` timestamp) for principals and credentials; hard-delete for temporary records (tokens, challenges).

**Soft-Delete Rules:**

**Principals & Credentials (soft-delete):**
- `auth_identity`, `provider_identity`, `user`, `api_key`, `auth_mfa_factor`, `account_holder` use `deleted_at IS NULL` filters
- Soft-delete does not cascade to dependent tables (no `ON DELETE SET deleted_at`); explicit cleanup is required
- Revocation is distinct from deletion:
  - `api_key.revoked_at` marks key revoked but not deleted (owner can see history)
  - `api_key.deleted_at` marks administratively purged (compliance/privacy)
- Active account-holder uniqueness: `UNIQUE(provider_id, external_id) WHERE deleted_at IS NULL`
- Active provider identity uniqueness: `UNIQUE(entity_id, provider)` without `deleted_at` filter (soft-deleted identity still blocks reuse)

**Hard-Delete (Temporary Records):**
- `auth_password_reset_token`, `auth_verification`, `auth_mfa_recovery_code` (when consumed), and MFA challenges are soft-deleted or cleared on consume
- Temporary failure records: No retention; auto-expire after TTL

**Audit Trail:**
- Soft-delete allows historical queries: `SELECT * FROM auth_identity WHERE deleted_at IS NOT NULL` for compliance
- `updated_at` tracks modification (including soft-delete)
- Service logs record who deleted/revoked and when (external audit trail, not in schema)

**Cascading Implications:**
- Soft-deleting an `auth_identity` does not delete `provider_identity` records; explicit cleanup required
- Deleting an `auth_identity` cascades to child authentication records (password-reset, MFA factors, verification, recovery codes)
- Dependent modules (Customer, Order) hold only `accountHolderId` references; soft-delete of account-holder does not cascade to customer records

**Consequences:**
- Active queries must always include `deleted_at IS NULL` filters to avoid returning deactivated principals
- Soft-deleted identities still block provider_identity reuse (prevents account takeover)
- Cleanup of deactivated customer/order records is external responsibility (no orphan detection in schema)
- Audit trail persists indefinitely; GDPR compliance requires explicit purge policies

### 6. Rate Limiting & Abuse Prevention (Placeholder for Future Implementation)

**Policy:** Rate limit sensitive operations (password reset, MFA enrollment, login attempts) to prevent brute force and account enumeration.

**Operations to Rate-Limit (future implementation):**
- Password reset request: 5 requests per email per hour
- MFA enrollment attempt: 5 failures per auth_identity per 30 minutes
- MFA challenge: 5 failures per challenge
- Login attempt: 10 failures per provider/entity_id per hour

**Enforcement Location:** Service layer (IamAuthenticationService, MfaService, PasswordResetService) or middleware

**Storage:** Optional external rate-limit store (Redis, Memcached); current implementation defers

**Consequences:**
- Does not gate API key validation to preserve performance
- Requires coordinator (Redis, etc.) for multi-instance deployments
- Placeholder; not yet implemented in code

---

## Rationale

1. **Token & Secret Storage:** Hashing with salt prevents plaintext exposure in database dumps; constant-time comparison mitigates timing attacks. Soft-delete allows audit trails while enabling reuse prevention.

2. **MFA Implementation:** TOTP is industry-standard, device-agnostic, and offline-capable. Recovery codes provide account access if device is lost. In-memory challenges scale to high concurrent load without a secondary store.

3. **Session Lifecycle:** Stateless JWT reduces database queries and scales horizontally. MFA challenges are in-memory (low cardinality, auto-expire). API-key validation includes a DAO lookup to respect revocation.

4. **Service Contracts:** Clean boundaries simplify testing, reduce coupling, and enable independent module evolution. DTO-first design protects internals from external visibility.

5. **Soft-Delete & Audit:** Logical deletion preserves history for compliance and debugging. Audit trail persists in logs and database updates. Hard-delete on temporary records keeps schema compact.

---

## Consequences

**Positive:**
- Cryptographic security for stored secrets; no plaintext in database
- TOTP + recovery codes provide robust MFA without SMS/email dependency
- Stateless JWT scales horizontally; in-memory challenges avoid database bottlenecks
- Clean service contracts enable independent module updates and testing
- Soft-delete allows compliance audits and historical analysis

**Negative:**
- MFA challenges are in-memory; server restart loses active challenges (users must re-login)
- No real-time user session revocation (1-hour TTL acceptable but may not suit all use cases)
- API-key validation requires a database read on every request (potential bottleneck at scale; consider caching)
- Soft-delete requires explicit `deleted_at IS NULL` filters on all active reads (easy to miss; consider database view for common queries)
- Rate limiting is placeholder; not yet enforced (abuse potential until implemented)

**Implementation Burden:**
- Encryption key management (AES-256-GCM for TOTP secrets)
- TOTP library integration (e.g., JJWT, Apache Commons Codec)
- Constant-time comparison (use `MessageDigest.isEqual()` or similar)
- JWT signing and validation (Spring Security OAuth2 Resource Server)
- MFA challenge cache (in-memory `ConcurrentHashMap` or Spring Cache)

---

## Implementation Status

**Implemented (as of 2026-10-31):**
- `auth_identity`, `provider_identity`, `auth_mfa_factor`, `auth_mfa_recovery_code`, `auth_password_reset_token`, `auth_verification`, `api_key`, `account_holder`, `user`, `user_preference`, `invite` JPA entities and repositories
- `IamAuthenticationService` with OIDC JWT validation and provider identity resolution
- `MfaService` with TOTP enrollment and validation (AES-256-GCM secret encryption)
- `IamSessionTokenService` for JWT issuance
- `ApiKeyService` for key generation and validation (SHA-256 hashing)
- `PasswordResetService` for token generation and reset flow
- `IamSecurityService` for token validation and principal resolution
- Controllers: `AuthController`, `ApiKeyController`, `InviteController`

**Deferred:**
- Rate limiting enforcement (architecture decided, implementation TBD)
- MFA challenge persistence (in-memory only; database fallback not yet implemented)
- Session invalidation API (logout, revoke all sessions)
- RBAC enforcement (role IDs stored; authorization component TBD)
- Email sending (external responsibility; verified by test mocking)

---

## Approved By
User approval: 2026-10-31 (IAM architecture finalized: token_storage=hashed_with_salt, mfa_method=totp_with_recovery_codes, session_storage=stateless_jwt_with_inmemory_challenges, service_contracts=explicit_boundary, soft_delete=with_audit_trail)
