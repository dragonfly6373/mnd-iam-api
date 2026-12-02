# INPUT (not authority): IAM & SSO Microservice SADD

- **Received:** 2026-11-20, pasted by the user in chat (origin: a NotebookLM notebook with 7 sources, share link `notebooklm.link.google/PiTwsVMTanmi`, which requires Google sign-in).
- **Status:** PROCESSED (2026-11-20) in E00-T01 ([brief](../tasks/completed/E00-T01-process-iam-sso-sadd.md)); see the [processing summary](../docs/IAM_SSO_SADD_PROCESSING_SUMMARY.md). Kept because ADR-001 links to it (roadmap conflict decision CD1). **Not authority:** use the charter, [ADR-001](../adr/001-stack-and-extraction-model.md), and the [plan](../plans/iam-sso-extraction-plan.md).
- The text below is kept as received. Diagram and table layout was flattened by the paste and is lightly re-wrapped; wording is unchanged.

---

## System Architecture Design Document (SADD) & Functional Requirements: Centralized IAM & Single Sign-On (SSO) Microservice (com.mnd.iam)

### 1. System Architecture Overview & Microservice Extraction Strategy

The platform architecture transitions from a modular monolith into a decoupled, microservice-based domain topology. As part of this architectural evolution, the Identity & Access Management (IAM) domain—formerly designated as Module I (com.mnd.store.modules.iam) within the com.mnd.store engine—is formally extracted into an autonomous, dedicated microservice server under the package root com.mnd.iam.

This standalone microservice operates as the central authority for security, identity verification, authorization, and multi-tenant access governance across the entire enterprise ecosystem.

```text
                                +----------------------------------+
                                |  Market Web App (Customer SPA)   |
                                |  Admin Web App (Merchant Portal) |
                                |  System Web App (Super Admin)    |
                                |  Mobile App & Kivy POS Terminals |
                                +-----------------+----------------+
                                                  |
                                    OAuth2 / OIDC | Authentication & SSO
                                                  v
                                +----------------------------------+
                                |    Centralized IAM & SSO         |
                                |   Microservice (`com.mnd.iam`)  |
                                |  - Spring Authorization Server   |
                                |  - JWKS Endpoint & OIDC Claims  |
                                |  - Multi-Tenant RBAC & MFA       |
                                +-----------------+----------------+
                                                  |
                                                  | JWKS Public Key Dist /
                                                  | Token Verification
                                                  v
                                +----------------------------------+
                                |           API Gateway            |
                                |  - Stateless JWT Validation      |
                                |  - Context Injection (User/Tenant|
                                +--------+----------------+--------+
                                         |                |
                          Proxied HTTP   |                | Proxied HTTP
                                         v                v
                       +-------------------+   +--------------------+
                       | Commerce Engine   |   | Standalone         |
                       | (`com.mnd.store`) |   | Notification Svc   |
                       +-------------------+   +--------------------+
```

#### 1.1 Core Strategic Objectives

- **Centralized Single Sign-On (SSO):** Provides unified identity federation across all client frontends (market-webapp, admin-webapp, system-webapp, mobile clients, and Raspberry Pi Kiosk POS terminals), allowing users to authenticate once and access authorized resources across all platform domains.
- **OpenID Connect (OIDC) & OAuth2 Compliance:** Acts as an enterprise-grade OAuth2 Authorization Server and OIDC Identity Provider (IdP) supporting Authorization Code Flow with PKCE, Client Credentials, Refresh Token Rotation, and JSON Web Key Sets (JWKS).
- **Domain & Database Isolation:** Completely decouples user credential data, MFA factors, API keys, and RBAC grants into a dedicated database schema (iam_db), removing all direct table joins between commerce transactions and user authentication data.
- **Stateless Downstream Verification:** Distributes RSA-256 / Ed25519 public keys via JWKS (/.well-known/jwks.json), enabling the API Gateway and downstream microservices (com.mnd.store, com.mnd.notification) to validate JWT signatures statelessly in sub-millisecond time without synchronous HTTP callouts to the IAM server.

#### 1.2 Extracted Entity Boundaries

The standalone IAM microservice assumes total ownership over 14 core security and identity persistence tables previously residing within com.mnd.store.modules.iam:

1. account_holder: Global anchor linking user security credentials with customer profiles and merchant staff records.
2. user: Core human identity details, primary email, display name, account status, and soft-delete flags.
3. auth_identity: Local credential records storing hashed authentication values and salt metadata.
4. provider_identity: Social authentication bindings (Google, Apple ID, Facebook, Zalo).
5. api_key: Secret and publishable API keys for server-to-server and storefront client authentication.
6. user_rbac_role: Join table mapping user accounts to global and tenant-scoped security roles.
7. invite: Staff onboarding invitations generated by store owners or administrators.
8. invite_rbac_role: Preset role grants associated with pending staff onboarding invites.
9. auth_mfa_factor: Multi-factor authentication factors (TOTP secret keys, WebAuthn credentials).
10. auth_mfa_recovery_code: Single-use backup emergency recovery codes for MFA reset.
11. auth_recovery_token: Cryptographically secure tokens for password recovery workflows.
12. auth_verification: Phone number and email verification state containers.
13. user_preference: User-level locale, UI theme, notification channels, and security settings.
14. iam_token_blacklist: Distributed token invalidation registry for immediate session revocation.

### 2. Technology Stack & Execution Model

The standalone IAM server (com.mnd.iam) is built on modern Java infrastructure to deliver micro-second auth latency and high concurrent throughput.

| Architectural Layer | Technology Selection | Operational Value |
| --- | --- | --- |
| Runtime & Language | Java 21 LTS (OpenJDK) | Native Virtual Threads (Project Loom) enabling non-blocking execution for concurrent auth requests. |
| Core Framework | Spring Boot 3.4+ | Production-grade microservice runtime with minimal memory footprint and fast boot sequence. |
| Auth & OIDC Server | Spring Authorization Server 1.4+ | Standardized implementation of OAuth2.1 and OpenID Connect 1.0 protocols. |
| Security Engine | Spring Security 6.4+ | Fine-grained security filter chains, CORS governance, and method-level access control. |
| Persistence Layer | PostgreSQL 16+ | ACID-compliant storage for credential ledgers, RBAC mappings, and audit trails. |
| Migration Tool | Flyway | Strict versioned SQL schema evolution tracking. |
| Caching & Invalidation | Redis 7.2+ | Sub-millisecond session state management, rate-limiting counters, and token revocation blacklists. |
| Asynchronous Events | Redis Streams | Event distribution for user creation, security alerts, and SMS OTP dispatch triggers. |

#### 2.1 Internal 5-Layer Slice Architecture

The com.mnd.iam microservice implements a strict internal package structure enforcing clean separation of concerns:

```text
com.mnd.iam/
├── Application.java
├── common/
│   ├── api/                     # Standardized API response envelope and error models
│   ├── config/                  # Security, Authorization Server, CORS, and Redis configs
│   ├── exception/               # Custom security and identity exceptions
│   └── util/                    # Cryptographic helpers, RSA key pair generation
├── health/
│   └── HealthController.java    # Actuator readiness/liveness probes
└── domain/
    ├── authentication/          # Login, credential validation, and token issuance
    │   ├── api/ dto/ model/ repository/ service/
    ├── sso/                     # OAuth2/OIDC Authorization Server, JWKS, Discovery
    │   ├── api/ dto/ service/
    ├── identity/                # Account holder, user profile, and preferences
    │   ├── api/ dto/ model/ repository/ service/
    ├── rbac/                    # Roles, permissions, and tenant scope assignment
    │   ├── api/ dto/ model/ repository/ service/
    ├── mfa/                     # TOTP setup, recovery codes, SMS OTP triggers
    │   ├── api/ dto/ model/ repository/ service/
    └── apikey/                  # Publishable and Secret API key rotation & validation
        ├── api/ dto/ model/ repository/ service/
```

### 3. Database Architecture & Schema Migration (V25__iam_standalone_schema.sql)

The standalone IAM service operates on an isolated database instance or schema (iam_db). All cross-domain foreign keys referencing external tables (such as customer.id or store.id) are stored as plain UUIDs to preserve absolute database decoupling.

```sql
/*
 * FILENAME: V25__iam_standalone_schema.sql
 * SERVICE: com.mnd.iam
 * PURPOSE: Standalone Database Migration DDL for Centralized IAM & SSO Microservice.
 */

-- =============================================================================
-- 1. ACCOUNT HOLDER & CORE USER IDENTITIES
-- =============================================================================

CREATE TABLE account_holder (
    id UUID PRIMARY KEY,
    type VARCHAR(30) NOT NULL CHECK (type IN ('CUSTOMER', 'STORE_STAFF', 'SYSTEM_ADMIN')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE "user" (
    id UUID PRIMARY KEY,
    account_holder_id UUID NOT NULL REFERENCES account_holder(id) ON DELETE CASCADE,
    email VARCHAR(255) UNIQUE NOT NULL,
    phone_number VARCHAR(30) UNIQUE,
    first_name VARCHAR(100),
    last_name VARCHAR(100),
    avatar_url TEXT,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    is_email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    is_phone_verified BOOLEAN NOT NULL DEFAULT FALSE,
    mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE auth_identity (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
    credential_hash_data VARCHAR(255) NOT NULL,
    salt_value_data VARCHAR(255),
    credential_updated_at TIMESTAMPTZ,
    failed_login_attempts INT NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE provider_identity (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
    provider_name VARCHAR(50) NOT NULL CHECK (provider_name IN ('GOOGLE', 'APPLE', 'FACEBOOK', 'ZALO')),
    provider_subject_id VARCHAR(255) NOT NULL,
    provider_email VARCHAR(255),
    provider_metadata JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uk_provider_subject UNIQUE (provider_name, provider_subject_id)
);

-- =============================================================================
-- 2. ROLE-BASED ACCESS CONTROL (RBAC) & INVITES
-- =============================================================================

CREATE TABLE user_rbac_role (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
    role_name VARCHAR(50) NOT NULL CHECK (role_name IN ('ROLE_SUPER_ADMIN', 'ROLE_STORE_ADMIN', 'ROLE_MERCHANT', 'ROLE_INVENTORY_SPECIALIST', 'ROLE_CUSTOMER_SUPPORT', 'ROLE_CUSTOMER')),
    store_id UUID, -- NULL for platform-wide roles; populated for store-scoped staff
    granted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    granted_by UUID
);

CREATE TABLE invite (
    id UUID PRIMARY KEY,
    email VARCHAR(255) NOT NULL,
    store_id UUID NOT NULL,
    invite_token VARCHAR(255) UNIQUE NOT NULL,
    status VARCHAR(30) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'ACCEPTED', 'EXPIRED', 'REVOKED')),
    expires_at TIMESTAMPTZ NOT NULL,
    created_by UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE invite_rbac_role (
    id UUID PRIMARY KEY,
    invite_id UUID NOT NULL REFERENCES invite(id) ON DELETE CASCADE,
    role_name VARCHAR(50) NOT NULL
);

-- =============================================================================
-- 3. API KEYS & SECURITY TOKENS
-- =============================================================================

CREATE TABLE api_key (
    id UUID PRIMARY KEY,
    key_prefix_code VARCHAR(12) NOT NULL,
    key_digest_value VARCHAR(255) NOT NULL,
    key_type VARCHAR(20) NOT NULL CHECK (key_type IN ('PUBLISHABLE', 'SECRET')),
    store_id UUID,
    sales_channel_id UUID,
    title VARCHAR(100) NOT NULL,
    is_revoked BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE auth_mfa_factor (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
    factor_type VARCHAR(30) NOT NULL CHECK (factor_type IN ('TOTP', 'SMS_OTP', 'WEBAUTHN')),
    factor_seed_data TEXT NOT NULL,
    is_verified BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE auth_mfa_recovery_code (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
    code_digest_value VARCHAR(255) NOT NULL,
    is_used BOOLEAN NOT NULL DEFAULT FALSE,
    used_at TIMESTAMPTZ
);

CREATE TABLE auth_recovery_token (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
    token_digest_value VARCHAR(255) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    is_used BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE auth_verification (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
    verification_type VARCHAR(30) NOT NULL CHECK (verification_type IN ('EMAIL', 'PHONE_SMS')),
    code_digest_value VARCHAR(255) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    is_verified BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE user_preference (
    user_id UUID PRIMARY KEY REFERENCES "user"(id) ON DELETE CASCADE,
    preferred_locale VARCHAR(10) DEFAULT 'vi-VN',
    preferred_currency VARCHAR(10) DEFAULT 'VND',
    theme VARCHAR(20) DEFAULT 'LIGHT',
    notification_channels JSONB,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE iam_token_blacklist (
    jti VARCHAR(255) PRIMARY KEY,
    user_id UUID NOT NULL,
    revoked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL
);

-- =============================================================================
-- 4. PERFORMANCE INDEXES
-- =============================================================================

CREATE INDEX idx_user_email ON "user"(email);
CREATE INDEX idx_user_phone ON "user"(phone_number);
CREATE INDEX idx_user_rbac_user_store ON user_rbac_role(user_id, store_id);
CREATE INDEX idx_api_key_prefix ON api_key(key_prefix_code);
CREATE INDEX idx_invite_token ON invite(invite_token);
CREATE INDEX idx_iam_token_blacklist_expires ON iam_token_blacklist(expires_at);
```

### 4. Centralized Authentication, OAuth2/OIDC, & SSO Workflow Protocols

The com.mnd.iam microservice implements complete OAuth2.1 and OpenID Connect 1.0 protocols using Spring Authorization Server.

#### 4.1 OIDC Endpoints Specification

| Standard Path | HTTP Method | Auth Requirement | Purpose |
| --- | --- | --- | --- |
| /.well-known/openid-configuration | GET | Public | OIDC Discovery Metadata Document detailing authorization, token, and JWKS URIs. |
| /.well-known/jwks.json | GET | Public | Public JSON Web Key Set (JWKS) containing active RSA/Ed25519 verification keys. |
| /oauth2/authorize | GET | Session Cookie | OAuth2 Authorization Code endpoint supporting PKCE for SPAs and mobile apps. |
| /oauth2/token | POST | Basic / Public | Token issuance endpoint (authorization_code, refresh_token, client_credentials). |
| /oauth2/userinfo | GET / POST | Bearer Token | OIDC UserInfo endpoint returning standard claims (sub, email, name, roles). |
| /oauth2/revoke | POST | Bearer Token | Token revocation endpoint adding token JTIs to Redis blacklist. |
| /auth/logout | POST | Bearer Token | Centralized Single Log-Out (SLO) terminating user sessions across all connected SPAs. |

#### 4.2 Standardized Token Claims & SSO Architecture

When com.mnd.iam issues an access token, it signs the token payload using the private key corresponding to the published JWKS certificate. Downstream services parse this payload statelessly to verify subject identity (sub), user email, account holder ID, tenant scope context (store_id), global security roles, and domain management permissions.

### 5. Security Perimeter & Multi-Factor Governance

#### 5.1 API Key Governance Architecture

- **Publishable API Keys:** Issued for public storefront clients (market-webapp, mobile apps). Bound strictly to a store_id and a sales_channel_id. Allowed only on read-only endpoints and cart construction.
- **Secret API Keys:** Issued for server-to-server integrations and POS terminals. Encrypted in api_key using digest verification. Secret keys bypass standard user JWT sessions but are scoped to specific store boundaries.

#### 5.2 Multi-Factor Authentication & Phone Verification

1. **TOTP Enrollment:** Users generate an RFC 6238 TOTP seed data rendered as a QR code. Enrollment requires entering a valid 6-digit code.
2. **SMS Dispatch:** When logging in via phone number or triggering step-up authentication, com.mnd.iam generates a 6-digit numeric verification code, writes a digest to auth_verification, and publishes an event to Redis Stream stream.notification.events. The standalone com.mnd.notification service picks up this event and delivers the SMS via primary telecom gateways.

### 6. Gateway Stateless Token Validation & Downstream Integration

To maintain zero synchronous network latency during API processing, the API Gateway caches public keys fetched from GET /.well-known/jwks.json.

### 7. Updated Epics & Tasks Management Plan

The extraction of IAM into a standalone microservice updates Epic 2 and introduces Epic 17 in the Master Management Plan:

**Epic 2 (Refactored): IAM Microservice Client & Gateway Integration**
- Task 2.1: Remove local modules.iam JPA entities and repositories from com.mnd.store.
- Task 2.2: Implement Gateway Security Filter using JWT security libraries to statelessly validate tokens against com.mnd.iam JWKS endpoint.
- Task 2.3: Implement Security Context Injector passing user and tenant headers to downstream controllers.

**Epic 17 (New): Centralized IAM & Single Sign-On (SSO) Microservice Deployment**
- Task 17.1: Initialize com.mnd.iam standalone Spring Boot 3.4+ project with Spring Authorization Server.
- Task 17.2: Execute Flyway schema migration V25__iam_standalone_schema.sql for iam_db.
- Task 17.3: Implement OAuth2/OIDC endpoints (/oauth2/authorize, /oauth2/token, /oauth2/userinfo, /.well-known/jwks.json).
- Task 17.4: Implement MFA (TOTP & SMS OTP) and Social Provider federation (Google, Apple, Facebook, Zalo).
- Task 17.5: Implement Redis token revocation blacklist and Single Log-Out (SLO) endpoint.
