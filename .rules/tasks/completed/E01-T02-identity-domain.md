# E01-T02 Identity Domain

## Metadata
- **Owner:** not assigned and Claude Code
- **Branch:** `main` (no commits yet)
- **Parent Plan:** [01 Identity Core](../01-identity-core.md); master index [README](../README.md)
- **Canonical References:** [Baseline schema SAD](../../docs/02-1_SAD_Identity_Schema.md); [source IAM SAD](../../reference/mnd-store-api/docs/02-1_SAD_IAM_Management.md) §3–§6, §9, §13 (evidence)
- **Local Specs & ADRs:** [ADR-001](../../adr/001-stack-and-extraction-model.md) D12, D15, D18
- **Source evidence (read-only, store-api `d2e6085`):** `modules/iam/model/{AccountHolder, AuthIdentity, ProviderIdentity, User, UserPreference}`; their repositories; `common/persistence/{AuditedSoftDeleteEntity, AuditTimestampListener, SoftDeleteRepository}`; `IamAuthenticationService.resolveVerifiedIdentity`; `IamSecurityService.resolveActiveAccountHolder`; `IamUserLookupContract`; `InviteeIdentityProvisioner`
- **Prerequisites:** E01-T01 (ready for review; schema in place)
- **Status:** approved (autopilot, user decision 2026-12-02)

## Objective

The `identity` domain (`com.mnd.iam.domain.identity`) over the baseline tables `account_holder`, `auth_identity`, `provider_identity`, `"user"`, and `user_preference`: JPA entities, repositories, DTOs, and service contracts with the source system's semantics, plus the shared soft-delete and audit-timestamp base in `common.persistence`.

Contracts:
- **`IdentityResolutionContract`:**
  - `resolveVerifiedIdentity(provider, entityId)` returns an active provider identity whose auth identity is also active (source `resolveVerifiedIdentity`), or empty. The caller, sign-in (E03-T03), turns empty into `401`.
  - `resolveActiveAccountHolder(providerId, externalId)`, equal to the source.
  - `provisionFederatedIdentity(provider, entityId, provenance)` creates an auth identity and its provider identity, or returns the existing active pair. It refuses to reuse a soft-deleted pair (source SAD §6), and a concurrent duplicate is `409`.
- **`UserLookupContract`:** `findActiveUserIdByEmail` (ignoring case and whitespace; fails closed on case duplicates) and `isActiveUser`, equal to the source `IamUserLookupContract`.
- **`UserPreferenceContract`:** list, get, put (JSON values), and remove the preferences of an active user. Writes for a missing or deleted user are rejected (source SAD §6).

**Excluded:** HTTP routes (they need E03-T08, so Jakarta Validation's ADR waits for the first route task); creating `user` profiles (invitations, E02-T04); deactivation with session revocation (E03-T07); sign-in itself (E03-T03).

## Findings
- **F17. Source provider identities are `provider = "oidc"` with `entity_id` = the external issuer's `sub`; no issuer is stored.** Customers link through `account_holder (provider_id, external_id)` = `(provider, entity_id)`. With federation here (`google`, `apple`, …), the existing `oidc` rows need a mapping at cutover: plan P6 and E07-T02/T03 must decide it. No change in this task.
- **Ids** are `UUID.randomUUID().toString()` in `text` columns in the source; kept.

## Decisions (taken in this task)
- **D1. Optional, not exceptions, for "not found".** `resolveVerifiedIdentity` returns `Optional`; the `401` belongs to the sign-in flow. Same lookup as the source.
- **D2. Provisioning semantics (plan P2, exact match):** an active `(provider, entityId)` returns the existing identity (idempotent, `INFO`). A soft-deleted one is refused with `409`, logged as `WARNING` on `audit.identity.provisioning`, because a deleted identity is never silently revived. A unique-index race is `409` (`INFO`), as in the source invitee provisioner. A new identity is `NOTICE` on `audit.identity.provisioning`. Provenance metadata holds no email, subject, or names (source OD3).
- **D3. Preference keys** are 1–255 characters; values must be valid JSON. Writes need an active user. Removal is a soft delete; putting a removed key again creates a new row, because the source unique index covers active rows only.
- **D4. No Lombok** (ADR-001 D9): explicit accessors and intent-revealing methods.

## Acceptance Criteria
- [x] Entities validate against the Flyway schema (`ddl-auto=validate`) on PostgreSQL 18.
- [x] Repository and service tests on PostgreSQL cover: soft-delete filtering on every active read; a provider identity with a deleted auth identity does not resolve; account-holder resolution (blank input, active, deleted); provisioning new, existing, and soft-deleted (`409`); case-insensitive email lookup failing closed on duplicates; preference writes rejected for missing or deleted users; JSON validation; remove-then-put.
- [x] Concurrency: two concurrent provisions of the same subject give exactly one identity; the other call gets `409` when it raced past the check (observed 10 of 10 rounds) or the winner's identity otherwise; never two identities and no orphaned `auth_identity` (source SAD §6).
- [x] The boundary test passes; DTOs expose no entity, credential, subject, or email beyond the contract.
- [x] Logging: each public service method logs entry at `DEBUG` and its outcome at its severity. Provisioning `NOTICE` and refusal `WARNING` are asserted by log-capture tests. No email, subject, or external id is logged unmasked.

## Implementation Steps
- [x] Read the source evidence listed above (2026-11-20).
- [x] Hypothesis: the source entity mappings validate unchanged against the copied schema under `validate`; check with the first PostgreSQL context test.
- [x] `common.persistence` base; entities and repositories; context test.
- [x] Services and DTOs; unit-level and PostgreSQL tests; concurrency test.
- [x] Full gate; ledger, epic, `CLAUDE.md` architecture notes.

## Session Notes & Progress Ledger
### 2026-11-20 (Session 1)
- **Verified:** read-only source reading as listed; findings F17 and the id format recorded.
- **Next:** persistence base, entities, repositories.

### 2026-11-20 (Session 1, implementation)
- **Verified (JDK 25, Docker, `postgres:18-alpine`):**
  - Hypothesis check: with the five entities added, `./mvnw -B test -Dtest=ApplicationPostgresTest` started the context under `ddl-auto=validate`: 5 tests pass, no schema-validation error.
  - `./mvnw -B test -Dtest='IdentityDomainPostgresTest*'`: **14 tests pass**. Covered: verified-identity resolution (active; deleted binding, deleted identity, other provider, and blank input all empty); account holders (exact active key; other provider; blank; deleted; `data` defaults to `{}`); provisioning (new identity with `NOTICE` on `audit.identity.provisioning` and provenance without the subject; existing identity is idempotent at `INFO`; deactivated binding or identity gives `409` with `WARNING` on the audit logger; blank input refused); the concurrency race (10 rounds × 2 threads: one identity each round, the loser got `409` in all 10, no orphaned `auth_identity`); user lookup (case and whitespace; fail-closed on case duplicates with `ERROR`; deleted, malformed, and blank inputs); preferences (put, get, list sorted, replace, remove, re-put after removal makes a new row; missing or deleted user is `404`; invalid JSON including empty, blank, and trailing tokens, plus a missing value and bad keys, are `400`). `assertNotContains` checks that no subject, external id, email, or preference value is logged.
  - `LoggingModelTest`: 5 tests pass, including the new `LogSafe` test (control characters replaced; ids capped at 64 characters).
  - `./mvnw -B verify`: BUILD SUCCESS, **63 tests, 0 failures, 0 errors, 0 skipped**, plus the new `LogSafe` test run separately (5/5). `BoundaryTest` passes on the new domain code.
- **References Consulted:** as listed in Metadata (read-only).
- **Changes:** `common/logging/LogSafe`; `common/persistence/{Auditable, SoftDeletable, AuditTimestampListener, AuditedSoftDeleteEntity, SoftDeleteRepository}`; `domain/identity/model/{AccountHolder, AuthIdentity, ProviderIdentity, User, UserPreference}`; `domain/identity/repository/*` (5); `domain/identity/dto/{VerifiedIdentity, AccountHolderContext, IdentityProvenance, ProvisionedIdentity, UserPreferenceView}`; `domain/identity/service/{IdentityResolutionContract, IdentityResolutionService, UserLookupContract, UserLookupService, UserPreferenceContract, UserPreferenceService}` (implementations package-private); tests `testsupport/{RequiresDocker, PostgresTestConfiguration}`, `domain/identity/service/IdentityDomainPostgresTest`, `LoggingModelTest` (+1); `CLAUDE.md` architecture; extraction plan P6 (F17).
- **Blockers/Decisions:** D1–D4 as recorded. F17 is passed to plan P6 (subject continuity) for E07. Jakarta Validation is still not needed; its ADR waits for the first route task.
- **Next:** user review; then E01-T03 (store directory port; plan decision P1) on the user's approval.

### 2026-12-02 (Autopilot review, run 1)
- **Decision:** approved under the "user decision 2026-12-02" autopilot rule (pre-approved gates, branch `sandbox/main` only).
- **Verified:** all criteria ticked; identity PostgreSQL tests (including the provisioning race) pass in `./run.sh test` with the PostgreSQL group on a scratch database of the sandbox server (PostgreSQL 16.15 at postgres-db, `-Diam.test.postgres.url`): 222 tests, 0 failures; 16 skipped in that run, of which `ApplicationPostgresTest` (6) was then converted to the shared configuration and passed 6/6. Host-only pending: `BaselineSchemaPostgresTest` (10, needs `pg_dump` in a container) and a PostgreSQL 18 run (`./run.sh verify`).
- **Next:** none; the brief moves to `completed/`.
