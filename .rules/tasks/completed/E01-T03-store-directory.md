# E01-T03 Store Directory Port

## Metadata
- **Owner:** not assigned and Claude Code
- **Branch:** `main` (no commits yet)
- **Parent Plan:** [01 Identity Core](../01-identity-core.md); [extraction plan](../../plans/iam-sso-extraction-plan.md) P1; master index [README](../README.md)
- **Canonical References:** [schema SAD](../../docs/02-1_SAD_Identity_Schema.md); source IAM SAD §3.2 (RBAC boundary, evidence)
- **Local Specs & ADRs:** [ADR-001](../../adr/001-stack-and-extraction-model.md); [ADR-003](../../adr/003-store-directory.md) (APPROVED 2026-11-20)
- **Source evidence (read-only, store-api `d2e6085`):** `modules/iam/service/IamStoreDirectory`, `StoreRoleProvisioningService`, `StoreRbacStartupVerifier`; `modules/storeconfig/service/StoreDirectoryService`; storeconfig controllers `StoreSettingsController`, `StoreContextController`, `StoreReservationPolicyController`
- **Prerequisites:** E01-T02 (ready for review)
- **Status:** done (approved by the user 2026-11-21)

## Objective

The `rbac`-owned port `StoreDirectory.isActiveStore(storeId)`, with the source semantics, and its implementation chosen in ADR-003. With the recommended D1-B, that means migration `V007__store_directory.sql`, the `StoreDirectoryContract` that applies ordered and idempotent lifecycle changes, and PostgreSQL tests.

**Excluded:** the machine endpoint for store-api's pushes (needs E03-T06 and E03-T08; ADR-003 D5); store-api's outbox producer (proposal in E07-T01); role provisioning (E02-T01).

## Findings (2026-11-20)
- **F18.** The source calls `isActiveStore` only on write and startup paths (role provisioning; bootstrap entries). No store-api route lets a service check a store: `GET /stores/{id}` is members only and `403` for API keys; `/store-context/{id}` needs a channel-bound publishable key. The plan's P1-A therefore needs a new store-api endpoint and a credential, and it would make IAM and store-api depend on each other, including at IAM startup. Details in ADR-003 §1.

## Decisions
- **ADR-003 Q1 (answered 2026-11-20):** D1-B, under the user's rule D0: "iam-api do not call to any other api. store-api must call to iam-api".
- **D7 (added in implementation):** a change more than 5 minutes ahead of IAM's clock is rejected, so one wrong clock cannot freeze a store's status.

## Acceptance Criteria (for D1-B)
- [x] `V007` applies; `BaselineSchemaPostgresTest` parity stays green (no baseline table changed).
- [x] `isActiveStore`: blank → false; unknown → false; active → true; deactivated → false; reactivated → true.
- [x] `applyChange` applies only changes newer than the stored `source_changed_at`; equal or older ones are ignored (replay-safe); two concurrent first pushes of one store give one row and the newer status.
- [x] Logging: a status change is `NOTICE` on `audit.rbac.store_directory` (log-capture test); a stale change is `INFO`; a check is `DEBUG`; ids go through `LogSafe.id`.
- [x] The boundary test passes; `./mvnw -B verify` passes.

## Implementation Steps
- [x] Read the source evidence (2026-11-20); finding F18; ADR-003 drafted.
- [x] Record the user's answer to ADR-003 Q1; adjust the acceptance criteria if A or C.
- [x] Migration, port, contract, and service; PostgreSQL tests.
- [x] Update E02-T01, E03-T06, E07-T01, E07-T02 per ADR-003 §3; plan P1; ledger.

## Session Notes & Progress Ledger
### 2026-11-20 (Session 1)
- **Verified:** read-only source reading as listed; no code written.
- **Changes:** this brief; ADR-003 (PROPOSED) and its index entry.
- **Blockers/Decisions:** ADR-003 Q1.
- **Next:** the user answers Q1.

### 2026-11-20 – 2026-11-21 (Session 2)
- **Decision:** the user answered ADR-003 Q1: "iam-api do not call to any other api. store-api must call to iam-api". Recorded as D0 (scope: mnd services; external identity providers and Zalo ZNS stay allowed) and D1-B; ADR-003 APPROVED. D7 (future-time guard) added.
- **Changes:** `src/main/resources/db/migration/V007__store_directory.sql`; `src/main/java/com/mnd/iam/domain/rbac/` (`service/StoreDirectory`, `service/StoreDirectoryContract`, `service/StoreDirectoryService`, `repository/StoreDirectoryRepository` (JdbcClient: `INSERT … ON CONFLICT … WHERE … RETURNING`), `dto/StoreStatus`, `dto/StoreDirectoryChange`); `src/test/java/com/mnd/iam/domain/rbac/service/StoreDirectoryPostgresTest.java` (7 tests); `BaselineSchemaPostgresTest` now allows this repository's migrations from V007 (parity still covers only the 22 baseline tables). Docs: ADR-003, ADR index, epics 01/02/03/07, plan P1, roadmap README, schema SAD §1, `CLAUDE.md`.
- **Verified:** `JAVA_HOME=/usr/lib/jvm/java-25-openjdk ./mvnw -B verify` → `Tests run: 71, Failures: 0, Errors: 0, Skipped: 0`, BUILD SUCCESS (2026-11-21, rerun after resuming); `StoreDirectoryPostgresTest` 7/7, `BaselineSchemaPostgresTest` 10/10, `BoundaryTest` 7/7.
- **Deviation:** one constructor only in `StoreDirectoryService` (Spring could not choose between two); it uses `Clock.systemUTC()`.
- **Known limitation:** when two first pushes for one store race, the losing statement's audit line reports `previousStatus=null`, because its CTE snapshot predates the winner's commit. The stored row and outcomes are correct (tested); only that log field is incomplete.
- **Next:** user review of E01-T03 (and of E01 as a whole); then activate E02-T01 or E03-T01 on approval.

### 2026-11-21 (Retirement)
- **Approved** by the user ("1": approve E01-T03). Brief moved from `active/` to `completed/`; links in ADR-003 and epic 01 updated.
- **Next:** the user chooses E02-T01 or E03-T01.
