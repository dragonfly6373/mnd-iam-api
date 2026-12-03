# Epic 01: Identity Core

**Status:** CONFIRMED (2026-11-20, by the user through E00-T04) from the [extraction plan](../plans/iam-sso-extraction-plan.md) and [ADR-001](../adr/001-stack-and-extraction-model.md). Assumes OD2-A and OD10-C.

## Scope

The `iam_db` baseline schema and the `identity` domain: account holders, auth identities, provider identities, user profiles, and preferences, with the source system's identifiers and semantics. Master index: [README](README.md).

**Excluded:** roles and grants (E02), sign-in flows and tokens (E03), MFA and verification (E04), API keys (E05), data copy from store-api (E07-T02).

**Source evidence:** [IAM SAD](../reference/mnd-store-api/docs/02-1_SAD_IAM_Management.md) §2 ERD, §3–§6, §7 migration, §8 entities; store-api migrations V001 (IAM), V030 (store roles), and the ADR-029 and ADR-036 migrations, read through these paths only.

## Tasks

- [x] **E01-T01: Baseline schema.** **Done** (approved 2026-12-02, autopilot) ([brief](completed/E01-T01-baseline-schema.md)); schema identical to store-api's (`d2e6085`), [schema SAD](../docs/02-1_SAD_Identity_Schema.md).   Write `V001`… migrations that reproduce the source system's applied IAM tables (the 22 of F1): `text` ids, column types, constraints, partial unique indexes, cascades, and the known quirks (provider-identity uniqueness that includes soft-deleted rows, preferences without a user FK). Each deviation is listed with its reason. **Acceptance:** migrations apply on PostgreSQL from empty; a schema diff against store-api's IAM tables (names, types, nullability, constraints, indexes) is recorded and contains only listed deviations; no Hibernate DDL. Needs E00-T03.
- [x] **E01-T02: Identity domain.** **Done** (approved 2026-12-02, autopilot) ([brief](completed/E01-T02-identity-domain.md)); 14 PostgreSQL tests incl. the provisioning race. Entities, repositories, and services for `account_holder`, `auth_identity`, `provider_identity`, `user`, `user_preference`; service contracts equivalent to the source's `resolveActiveAccountHolder` and verified provider-subject resolution (SAD §9, §13). Soft-delete filtering on active reads; DTOs never expose credentials. **Acceptance:** PostgreSQL repository tests for each uniqueness rule and soft-delete case; concurrency test for duplicate provider identity (SAD §6); every public service function logs per CONTEXT §1, with masked email and phone. Needs E01-T01.
- [x] **E01-T03: Store directory port.** **Done** (approved 2026-11-21; [brief](completed/E01-T03-store-directory.md)). Replace the in-process `IamStoreDirectory` (implemented by store-api's storeconfig today) with the `rbac` port `StoreDirectory` over a local `store_directory` table that store-api pushes to ([ADR-003](../adr/003-store-directory.md) D1-B; IAM never calls store-api, D0). **Acceptance:** blank, unknown, and deactivated store ids are not active; changes apply only when newer (replay-safe, concurrency-safe); status changes are `NOTICE` on `audit.rbac.store_directory`; decision recorded in ADR-003. Needs E01-T02.
- [x] **E01-T04: Baseline catch-up to store-api `V081`** (added 2026-12-02, [drift inventory](../docs/STORE_API_IAM_DRIFT_2026-12-02.md) §2.1). Forward migration (next free version, `V011` or later) applying store-api's `V062` (`auth_otp_challenge.channel` CHECK `('ZALO_ZNS','LOCAL_MAIL')`); regenerate the schema-parity snapshot at the current store-api commit and update `BaselineSchemaPostgresTest` deliberately (host-only: Docker and `pg_dump`). **confirmed by user decision 2026-12-03:** widen the constraint, keep the sink dev-only. Needs E01-T01. Prerequisite of E07-T02. **Done in run 9 (autopilot):** `V015__otp_challenge_local_mail_channel.sql` (only store-api `V062` changes IAM schema among V062–V090; the others are data grants or other modules); snapshot line for `CK_auth_otp_challenge_channel` patched by hand to the pg_dump form already used by the neighbouring constraints, header notes it; `BaselineSchemaPostgresTest.otpChannelAcceptsTheTwoStoreApiValuesOnly` added; `ApplicationPostgresTest` list has `015` (6/0/0 on scratch PostgreSQL). **SKIPPED: host-only (Docker, `pg_dump`):** `BaselineSchemaPostgresTest` and a regeneration of the snapshot by `tools/schema-parity/dump-store-api-iam-schema.sh` at the real store-api commit (the commit is unreadable from the sandbox). confirmed by user decision 2026-12-03 (E): the hand-patched snapshot equals the regenerated dump; if the host parity test differs, regenerate. **Host evidence (orchestrator, 2026-12-03):** PASSED on host `./run.sh verify` at 958b59c (510 run, 0 failures, 1 error = the unrelated `PlatformRolePostgresTest` race flake, 0 skipped): `BaselineSchemaPostgresTest` 11/0/0 with V015, including the hand-patched snapshot line (the ASSUMPTION that the hand patch equals the dump held on the host). Regeneration at the real store-api commit remains unread.

## Verification Gates

- **Exit:** schema diff recorded and reviewed; identity contracts tested on PostgreSQL; boundary test passes (no foreign repository use).

## Session Notes

- **2026-11-20:** epic drafted from the extraction plan. Not started.
- **2026-11-20:** roadmap confirmed by the user (E00-T04). No task activated.
- **2026-11-20:** E01-T01 done, ready for review: V001–V006 generated from store-api, `pg_dump` parity identical, 10 PostgreSQL behavior tests; `./mvnw -B verify` 49 tests pass.
- **2026-11-20:** E01-T02 ready for review: identity entities, repositories, and the resolution, user-lookup, and preference contracts; `./mvnw -B verify` 63 tests pass. Finding F17 (source `provider = "oidc"`) passed to plan P6.
- **2026-11-20:** E01-T03 activated; finding F18: no store-api route lets a service check a store, and IAM calling store-api would make the two depend on each other. ADR-003 proposes a local store directory pushed by store-api (B) instead of P1-A.
- **2026-11-21:** ADR-003 approved by the user (D0: iam-api calls no other mnd service; D1-B). E01-T03 ready for review: `V007__store_directory.sql`, port `StoreDirectory`, contract `StoreDirectoryContract`; 7 PostgreSQL tests; `./mvnw -B verify` 71 tests pass. All E01 tasks are ready for review.
- **2026-11-21:** E01-T03 approved by the user; brief moved to `completed/`. E01-T01 and E01-T02 still ready for review.
