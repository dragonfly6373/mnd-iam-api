# Epic 02: Authorization (Store and Platform Roles)

**Status:** CONFIRMED (2026-11-20, by the user through E00-T04) from the [extraction plan](../plans/iam-sso-extraction-plan.md) and [ADR-001](../adr/001-stack-and-extraction-model.md). Assumes OD2-A.

## Scope

The `rbac` domain with the source system's behavior: per-store roles made of `StorePermission` codes, platform roles made of `platform.*` codes, grants, invitations, and the permission resolution that `requirePermission` and `GET /iam/me` rely on. Master index: [README](README.md).

**Excluded:** putting permissions into tokens (E03-T05); the downstream check itself (store-api, E07-T01).

**Ordering (E00-T04):** each task delivers its service contracts first; its HTTP routes need the REST-API security chain (E03-T08, ADR-001 D13), so routes are finished after E03-T08.

**Source evidence:** store-api [ADR-028](../reference/mnd-store-api/adr/028-store-scoped-rbac.md), [ADR-036](../reference/mnd-store-api/adr/036-platform-scoped-roles.md), [ADR-038](../reference/mnd-store-api/adr/038-admin-client-staff-api-access.md) D4/D10, [ADR-039](../reference/mnd-store-api/adr/039-invitee-identity-provisioning.md); [IAM SAD](../reference/mnd-store-api/docs/02-1_SAD_IAM_Management.md) §3.2, §10, §13; store-api `StorePermission` and `PlatformPermission` enums.

## Tasks

- [x] **E02-T01: Store roles and the store permission catalog** ([brief](completed/E02-T01-store-roles.md)). `store_role`, `store_role_permission`, `user_rbac_role` behavior; the `StorePermission` codes copied verbatim; default role templates; provisioning checks the store through `StoreDirectory` and, when store-api asks for a store's default roles, registers that store as active in the same request ([ADR-003](../adr/003-store-directory.md) D6); role and grant API `/iam/stores/{storeId}/roles/**`. **Acceptance:** codes match the source enum exactly (test reads a fixture copied from it); role changes log `NOTICE` on `audit.rbac.*`; a non-member gets `403` before any lookup. Needs E01-T02, E01-T03; routes need E03-T08.
- [x] **E02-T02: Platform roles.** **Service slice done** (approved 2026-12-02, autopilot; [brief](completed/E02-T02-platform-roles.md); routes wait for E03-T08). `platform_role`, `platform_role_assignment`, `platform_role_permission`; `platform.*` codes; effective only with MFA (ADR-036); template sync; `/system/iam/platform-roles/**`. **Acceptance:** platform codes are not effective for a session without MFA; tests for template sync idempotency. Needs E01-T02; routes need E03-T08.
- [x] **E02-T03: Permission resolution and `GET /iam/me`.** **Resolution contract done** (approved 2026-12-02, autopilot; [brief](completed/E02-T03-permission-resolution.md); the route and its view wait for E03-T08). A read-only, lock-free query that returns store permissions per store and platform permissions for an identity (SAD §13 hot-path contract); `GET /iam/me` with the source response shape (F13). **Acceptance:** for a fixture data set, results equal the source system's; pending invitation roles and soft-deleted roles, permissions, or grants are excluded; API-key principals get `403`; logs carry counts only. Needs E02-T01, E02-T02; route needs E03-T08.
- [x] **E02-T04: Invitations and invitee provisioning.** **Done** (approved by autopilot run 4, user decision 2026-12-02: F14 = A; [brief](completed/E02-T04-invitations.md), [ADR-004](../adr/004-sign-in-mfa-step-and-invite-acceptance.md)); `POST /invites` plus acceptance inside `/oauth2/authorize` with `invite_token`; `POST /invites/accept` is not built (confirmed by user decision 2026-12-03). Original text: `invite`, `invite_rbac_role`, `/invites`, `/invites/accept` per ADR-039. Acceptance inside the authorization flow lets a brand-new invitee sign up and accept in one step (F14). **Acceptance:** single acceptance under concurrency (row lock); expired and revoked invites rejected; `NOTICE` audit on acceptance. Needs E02-T03, E03-T03, E03-T08.
- [x] **E02-T05: Store permission catalog refresh** **Done** (approved 2026-12-02, autopilot; [brief](completed/E02-T05-store-permission-catalog-refresh.md)) (added 2026-12-02, [drift inventory](../docs/STORE_API_IAM_DRIFT_2026-12-02.md) §2.2). `StorePermission` 20 → 28 codes (`booking.read`, `booking.manage`, `localmarket.read`, `localmarket.manage`, `pricing.manage`, `order.manage`, `store.api_keys.manage`, `promotion.manage`) and the manager/owner templates, by regenerating `src/test/resources/rbac/*.txt` from store-api's source files (record the commit). Needs E02-T01. Prerequisite of E07-T02 (the startup verifier rejects unknown stored codes). **Amendment to E02-T02:** the platform catalog has 15 codes (§2.3), read from the source at build time.

## Verification Gates

- **Exit:** permission-resolution parity test passes against the fixture; the admin app's route rules (permission codes from `GET /iam/me`) work unchanged against this service in a non-production environment.

## Session Notes

- **2026-11-20:** epic drafted from the extraction plan. Not started.
- **2026-11-20:** E00-T04 review against ADR-001: HTTP routes now depend on E03-T08.
- **2026-11-20:** roadmap confirmed by the user (E00-T04). No task activated.
- **2026-11-21:** ADR-003 approved: E02-T01 validates store ids through the `StoreDirectory` port and registers the store on provisioning (D6). IAM never calls store-api (D0).
- **2026-11-21:** E02-T01 activated ([brief](completed/E02-T01-store-roles.md)); waiting for approval and OD1–OD4. Routes stay blocked on E03-T08.
- **2026-11-21:** E02-T01 approved (OD1-A, OD2-B, OD3-A, OD4-A). The service slice is built and ready for review (`./mvnw -B verify`: 98 tests, 0 skipped). The task checkbox stays open until the routes land after E03-T08.
- **2026-12-02:** autopilot run 1 ("user decision 2026-12-02") approved the E02-T01 service slice (already verified by the user on 2026-11-21; its PostgreSQL tests pass again on a scratch database). The brief stays in `active/` because the routes (OD3-A) wait for E03-T08, as recorded in the brief.
- **2026-12-02:** E02-T05 done and approved (autopilot): 28-code store catalog, regenerated fixtures, generator script `tools/rbac-parity/generate-store-roles-fixtures.sh`.
- **2026-12-02 (autopilot run 2):** E02-T02 service slice done and approved: 15-code platform catalog and 2 templates with parity fixtures, resolution (MFA-gated), role service with step-up port (fail-closed until E04-T05), startup sync and `iam.rbac.bootstrap.platform-admins` (confirmed by user decision 2026-12-03). Routes wait for E03-T08.
- **2026-12-02 (autopilot run 2):** E02-T03 resolution contract done and approved; `GET /iam/me` view with the route (E03-T08, confirmed by user decision 2026-12-03).
- **2026-12-02 (autopilot run 4):** user decision 2026-12-02: F14 (E02-T04) = option A: a brand-new invitee accepts inside the authorization flow (`/oauth2/authorize` carrying the invite token; [ADR-004](../adr/004-sign-in-mfa-step-and-invite-acceptance.md)).
- **2026-12-03 (autopilot run 12, user decision 2026-12-03, Q21 and Q18):** new platform permission `platform.workflows.operate` (retry, resume and cancel of stalled store saga executions in store-api `modules.system`, `workflow_execution`) is added to the platform catalog and the `platform-admin` template; store-api adds the same code on its side (catalog parity note). New audited platform permission `platform.iam.mfa.reset` (E04-T06, Q18) for the administrative MFA reset. Catalog: 15 → 18 codes with `platform.iam.clients.manage` (user decision 2026-12-03, Q20; name an ASSUMPTION, needs user confirmation). Built in run 12 (see E02-T02's ledger).
