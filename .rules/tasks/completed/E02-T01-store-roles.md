# E02-T01 Store Roles and the Store Permission Catalog

## Metadata
- **Owner:** not assigned and Claude Code
- **Branch:** `main` (no commits yet)
- **Parent Plan:** [02 Authorization](../02-authorization.md); [extraction plan](../../plans/iam-sso-extraction-plan.md) M3; master index [README](../README.md)
- **Canonical References:** [schema SAD](../../docs/02-1_SAD_Identity_Schema.md); source [IAM SAD](../../reference/mnd-store-api/docs/02-1_SAD_IAM_Management.md) §3.2, §10, §15 (evidence)
- **Local Specs & ADRs:** [ADR-001](../../adr/001-stack-and-extraction-model.md) D12, D13, D21; [ADR-003](../../adr/003-store-directory.md) D0, D4, D6
- **Source evidence (read-only, store-api `d2e6085`):** store-api [ADR-028](../../reference/mnd-store-api/adr/028-store-scoped-rbac.md) §3, §3.6, §3.7; [ADR-038](../../reference/mnd-store-api/adr/038-admin-client-staff-api-access.md) D4; `modules/iam/dto/StorePermission`, `service/DefaultStoreRoles`, `service/StoreRoleProvisioningContract`, `service/StoreRoleProvisioningService`, `service/StoreRoleService`, `service/StoreRbacStartupVerifier`, `api/StoreRoleController`
- **Prerequisites:** E01-T01 (ready for review: `store_role`, `store_role_permission`, `user_rbac_role` exist in V001/V002); E01-T02 (ready for review: identity contracts); E01-T03 (approved: `StoreDirectory`, `StoreDirectoryContract`, V007). **Routes** need E03-T08 (not started).
- **Status:** approved (autopilot, user decision 2026-12-02); service slice and routes done

## Objective

The store-scoped half of the `rbac` domain (`com.mnd.iam.domain.rbac`), with the source system's behavior:

1. `StorePermission`: the 20 codes of store-api's enum at `d2e6085`, copied verbatim and append-only.
2. `DefaultStoreRoles`: the five templates (`owner`, `manager`, `warehouse`, `driver`, `risk-reviewer`) with the source's permission sets.
3. `StoreRoleProvisioningContract.provisionDefaultRoles`: checks the identity, registers the store as active in the store directory in the same transaction (ADR-003 D6), copies the missing default roles, and grants `owner` only while no active user holds `store.roles.manage`. Idempotent.
4. The role and grant service: list, create, update, and delete roles; grant and revoke. It keeps the escalation guards and last-owner protection (store-api ADR-028 §3.6) and serializes changes per store with `SELECT … FOR UPDATE` on the store's active roles.
5. An internal, store-scoped permission check for the acting user (`requireAny(actor, store, codes…)`) that runs before any role lookup.
6. A startup verifier that rejects templates with unknown codes and stored unknown codes.
7. The HTTP routes `/iam/stores/{storeId}/roles/**`, after E03-T08 (see OD3).

**Excluded:**
- the public multi-store permission resolution and `GET /iam/me` (E02-T03);
- platform roles (E02-T02);
- invitations and `RoleAuthorizationContract` (E02-T04);
- permissions in tokens (E03-T05);
- the store-api machine client that calls provisioning (E03-T06, E07-T01);
- the data copy of existing roles and grants (E07-T02).

No new migration is expected: V001, V002, and V007 already hold the tables.

## Findings (2026-11-21)
- **F19. Identity check.** The source's provisioning and grant check the **auth identity** (`auth_identity` active, `user_rbac_role.user_id` = `auth_identity.id`; source SAD §10 "Assignment identity"). This repository's identity contracts offer only `UserLookupContract.isActiveUser` (a `user` row) and the resolution of provider identities. `rbac` may not read identity's repositories, so the identity domain needs a small contract addition (OD4).
- **F20. Provisioning has no store timestamp.** ADR-003 D3/D6 apply directory changes in `source_changed_at` order. The source signature `provisionDefaultRoles(storeId, ownerAuthIdentityId)` carries no timestamp, so registering the store needs one from the caller (OD1).
- **F21. Source startup checks that do not apply here.** The source verifier also rejects the legacy `customer.authorization.*` and `oms.fulfillment.*-role-ids` properties. Those belong to store-api's other modules, not to IAM. It also applies `iam.rbac.bootstrap.store-owners` (OD2).
- **F22. No security chain yet.** E03-T08 (the REST chain, ADR-001 D13) is not started, so no route can authenticate a caller. The services take an explicit `actorId`, as the source's do. Only the controller waits (OD3).
- **F23. Write master.** Under ADR-001 D21, store-api stays the write master for roles until the switch (E07-T05). Code from this task carries production writes only after that switch, so it is not exposed to production traffic before then.

## Decisions

**Answered 2026-11-21:** the user approved the brief and every recommendation ("approved"): OD1-A, OD2-B, OD3-A, OD4-A.

- **OD1. Provisioning signature and the directory registration (F20).**
  - **A.** `provisionDefaultRoles(storeId, ownerAuthIdentityId, storeChangedAt)`. In one transaction it calls `StoreDirectoryContract.applyChange(storeId, ACTIVE, storeChangedAt)` (D3 ordering and the D7 clock guard apply), then re-checks `StoreDirectory.isActiveStore`. If a newer `deactivated` entry wins, the call returns `404` as in the source.
  - **B.** Use IAM's clock as `changedAt`. This can reorder against store-api's later pushes.
  - **C.** Keep the source signature and require a prior directory push. This contradicts D6.
  - **Recommendation: A.**
- **OD2. `iam.rbac.bootstrap.store-owners` (F21).**
  - **A.** Port it: at startup, each `storeId:authIdentityId` entry is provisioned. Its store must already be active in the directory, which is empty until store-api pushes or the data copy runs.
  - **B.** Do not port it. Provisioning calls from store-api and the E07-T02 copy replace it. Tests and dev use the contract directly.
  - The source's legacy-property checks are dropped in both cases.
  - **Recommendation: B.** It was the source's stopgap for "no store-creation API" (ADR-028 Q3), which IAM now has through provisioning.
- **OD3. Routes and E03-T08 (F22).**
  - **A.** Deliver the services, contracts, and tests now and record that slice as ready for review. The task stays open (`blocked` on E03-T08) until `StoreRoleController` and its MockMvc tests land under the same ID, as the epic's ordering note says.
  - **B.** Move the routes to a new task, E02-T05.
  - **Recommendation: A.** It keeps the epic's IDs unchanged.
- **OD4. Auth-identity check (F19).**
  - **A.** Add `boolean isActiveAuthIdentity(String authIdentityId)` to identity's `UserLookupContract`. Blank → false. It logs at `INFO`, like `isActiveUser`.
  - **B.** A new identity contract for this one method.
  - **Recommendation: A.**

## Acceptance Criteria
- [x] **Catalog parity:** `StorePermission` codes equal, in order, the fixture `src/test/resources/rbac/store-permissions.txt`, which is copied from store-api `StorePermission` at `d2e6085` with the commit in its header. `fromCode` of an unknown or blank code is empty.
- [x] **Template parity:** the default templates equal the fixture `src/test/resources/rbac/default-store-roles.txt` (copied from `DefaultStoreRoles` at `d2e6085`). `owner` holds every code.
- [x] **Provisioning:**
  - It registers the store and creates the five roles with their permissions.
  - A re-run creates nothing and grants nothing.
  - `owner` is not granted again while any active holder of `store.roles.manage` exists.
  - An unknown or deleted identity gives `404`.
  - A store whose directory entry is a newer `deactivated` gives `404`.
  - Two concurrent first provisionings of one store give one set of roles (PostgreSQL test).
- [x] **Role and grant service:**
  - A non-member, or a member without the needed code, gets `403` before the target role or user is looked up. Only the store's role lock comes first, as in the source.
  - A role from another store gives `404`.
  - An unknown permission code gives `400`.
  - A duplicate active code gives `409`.
  - A role's `code` cannot be changed.
  - Deleting a role revokes its grants.
  - A replayed grant is a no-op logged at `INFO`.
- [x] **Escalation guards:** a created or updated role, and a granted or revoked role, must hold only permissions the actor holds in that store (`403`).
- [x] **Last-owner protection:**
  - A revoke, a role deletion, or a permission removal that would leave no active `store.roles.manage` holder gives `409`.
  - Two concurrent revokes of the last two owners leave exactly one owner (PostgreSQL test of the row lock).
- [x] **Soft delete:** deleted roles, permission rows, and grants are excluded from every read and every count. Re-adding a removed permission or re-granting a revoked role restores its row.
- [x] **Startup verifier:** a template with an unknown code, or a stored unknown `store_role_permission.permission`, logs `ERROR` with the value and its source, then one `CRITICAL` `rbac.startup.failed` line, then fails startup (test with a seeded bad row).
- [x] **Routes (OD3):** `/iam/stores/{storeId}/roles/**` follow the source SAD §10 route table. API-key principals get `403`. Delivered with E03-T08 (2026-12-02, autopilot run 3): `rbac.api.StoreRoleController`; route matrix in [02-4](../../docs/02-4_SAD_REST_Route_Matrix.md). API keys: the whole prefix is person-only; keys do not exist until E05.
- [x] **Gates:** `BoundaryTest` passes, and `rbac` uses identity only through its contract. `BaselineSchemaPostgresTest` stays green, and no baseline table changes. `./mvnw -B verify` passes.
- [x] **Logging:**
  - Role created, updated, or deleted, and grant or revoke, log `NOTICE` on `audit.rbac.store_role` with store, role, role code, user, and actor ids through `LogSafe.id` (log-capture tests).
  - Rejections (`400`/`403`/`404`/`409`) log at `INFO` with a reason.
  - Provisioning success logs at `INFO`, and its grants log at `NOTICE`.
  - Lists log at `INFO` with counts only. The source logs them at `DEBUG`; CONTEXT §1 asks for routine success at `INFO`.
  - The verifier failure logs at `CRITICAL`.
  - No email or other personal data is logged.

## Implementation Steps
- [x] Read the source evidence and this repository's identity and `rbac` slices (2026-11-21); findings F19–F23.
- [x] Record the user's answers to OD1–OD4 and adjust the criteria (all recommended; no criterion changes).
- [x] **Hypothesis:** V001, V002, and V007 suffice, so no new migration is needed. **Check:** a PostgreSQL test provisions a store on a schema with only V001–V007 applied.
- [x] Copy the fixtures from store-api `d2e6085`. Add `StorePermission` and `DefaultStoreRoles` with their parity tests (fast group).
- [x] Entities and repositories for `store_role`, `store_role_permission`, and `user_rbac_role` (with a lock query and a holder count). Add the OD4 identity contract method.
- [x] Provisioning service and its PostgreSQL tests, including concurrency.
- [x] Role and grant service: the actor check, guards, last-owner lock, and their tests.
- [x] Startup verifier and its test.
- [x] Run `./mvnw -B verify`. Update the schema SAD, epic 02, ADR index integration matrix (`StoreRoleProvisioningContract`), `CLAUDE.md` tree, and this ledger.
- [x] After E03-T08: `StoreRoleController` and the route matrix (tests: `RestApiChainPostgresTest`, `RestRouteMatrixPostgresTest`; MockMvc replaced by real-HTTP tests).

## Session Notes & Progress Ledger
### 2026-11-21 (Session 1)
- **Verified:** read-only reading only; no code or build run. `git status`: branch `main`, no commits, every file untracked. store-api `HEAD` is `d2e6085`, the same commit as the E01-T01 baseline.
- **References Consulted:**
  - `CONTEXT.md`, the roadmap README, epic 02, ADR index, ADR-003, and the E01-T03 brief;
  - store-api ADR-028 and source SAD §3.2 and §10;
  - V001 (`user_rbac_role`), V002;
  - this repository's `rbac` and identity service contracts, and `AuditLoggers`;
  - source `StorePermission`, `DefaultStoreRoles`, `StoreRoleProvisioningContract`, `StoreRoleProvisioningService`, and `StoreRoleService` (grant, list, guards), plus the outline of `StoreRbacStartupVerifier`.
- **Changes:** this brief; activation notes in epic 02 and the roadmap README.
- **Blockers/Decisions:** OD1–OD4. Routes blocked on E03-T08.
- **Next:** the user approves the brief and answers OD1–OD4; then the fixtures and catalog parity tests.

### 2026-11-21 (Session 2)
- **Decision:** the user approved the brief and every recommendation ("approved"): OD1-A, OD2-B, OD3-A, OD4-A.
- **Changes:**
  - Fixtures, generated by a script from store-api `d2e6085`: `src/test/resources/rbac/store-permissions.txt` (20 codes) and `default-store-roles.txt` (5 templates).
  - `common/exception/ForbiddenException` (`403`, `VALIDATION_ERROR`, as in store-api).
  - Identity: `UserLookupContract.isActiveAuthIdentity` and `AuthIdentityRepository.existsByIdAndDeletedAtIsNull` (OD4).
  - `domain/rbac`:
    - `dto`: `StorePermission`, `StoreRoleCreateRequest`, `StoreRoleUpdateRequest`, `StoreRoleView`, `StoreRoleGrantView`, `StoreRoleProvisioningResult`;
    - `model`: `StoreRole`, `StoreRolePermission(Id)`, `UserRbacRole(Id)`;
    - `repository`: `StoreRoleRepository`, `StoreRolePermissionRepository`, `UserRbacRoleRepository`, and `StoreDirectoryRepository.lockStatus`;
    - `service`: `DefaultStoreRoleTemplate`, `DefaultStoreRoles`, `StorePermissionResolver`, `StoreRoleProvisioningContract` and its service, `StoreRoleContract` and its service, `StoreRbacStartupVerifier`.
  - Tests: `StorePermissionParityTest` (2), `DefaultStoreRolesParityTest` (2), `StoreRolePostgresTest` (19), `StoreRbacStartupVerifierPostgresTest` (4).
  - Docs: schema SAD (two quirk rows), ADR index integration matrix (3 contracts), `CLAUDE.md`, epic 02, roadmap README.
  - No migration: the hypothesis held, and V001, V002, and V007 were enough.
- **Verified:**
  - `JAVA_HOME=/usr/lib/jvm/java-25-openjdk ./mvnw -B verify` gave `Tests run: 98, Failures: 0, Errors: 0, Skipped: 0`, BUILD SUCCESS. Docker was available, so the PostgreSQL group ran.
  - `BoundaryTest` 7/7 and `BaselineSchemaPostgresTest` 10/10.
  - Mutation check: with the store-role lock removed from `revokeRole`, `twoOwnersRevokingEachOtherAtOnceLeaveExactlyOne` failed in 3 of 3 runs. The lock was then restored.
- **Deviations:**
  - The DTO field rules (code pattern, lengths, non-null permissions) are checked in `StoreRoleService` (`400`). store-api uses Bean Validation, but that starter is not in the build (ADR-001). When the controller lands, it relies on these checks.
  - Lists log at `INFO` instead of the source's `DEBUG` (CONTEXT §1).
  - Log events are named `rbac.storeRole.*` on `audit.rbac.store_role` (CONTEXT §1 `audit.<domain>.<topic>`), where the source uses `storeRole.*` on `audit.iam.rbac`.
- **Kept source semantics, noted for E02-T03:**
  - The store-scoped actor check and the holder count do not exclude a soft-deleted `user` profile or auth identity, matching store-api's `findPermissionCodesHeld` and `countActiveHolders`.
  - Only the multi-store resolution excludes soft-deleted profiles (source `findStorePermissionsHeld`, E02-T03).
- **Next:** the user reviews the service slice. The routes (`StoreRoleController` with MockMvc tests) follow after E03-T08 under this ID.

### 2026-11-21 (Review)
- **Verified** by the user ("verified"): the service slice is accepted. The task stays open, and the brief stays in `active/`, until the routes land after E03-T08 (OD3-A).
- **Next:** a fresh session starts the next task. The routes come back under this ID after E03-T08.

### 2026-12-02 (Autopilot review, run 1)
- **Decision:** the service slice is approved ("user decision 2026-12-02", autopilot); the brief stays in `active/` with the route criterion open, as the 2026-11-21 review recorded (OD3-A). It moves to `completed/` after E03-T08 and `StoreRoleController`.
- **Verified:** `./run.sh test` with the PostgreSQL group on a scratch database (PostgreSQL 16.15 at postgres-db): 222 tests, 0 failures, including `StoreRolePostgresTest`, `StoreRbacStartupVerifierPostgresTest`, and `StoreDirectoryPostgresTest`. Not run here: `BaselineSchemaPostgresTest` (host-only).
- **Next:** E03-T08, then the routes under this ID.

### 2026-12-02 (orchestrator evidence)
- **Verified:** PASSED on host `./run.sh verify` at 2bee045 (orchestrator, 2026-12-02): 293 run, 0 failures, 0 errors, 0 skipped on PostgreSQL 18 (Testcontainers), including BaselineSchemaPostgresTest and the V009-V011 schema parity. Covers the PostgreSQL tests of this brief on PostgreSQL 18.

### 2026-12-02 (autopilot run 3, routes)
- **Verified:** `StoreRoleController` (`/iam/stores/{storeId}/roles/**`) behind chain 3 (E03-T08); `RestApiChainPostgresTest` (list, create, 403 without permission) and `RestRouteMatrixPostgresTest` pass on scratch `app_test` (PostgreSQL 16). Host-only: `./run.sh verify`.
- **Decision:** task approved by autopilot and archived.
