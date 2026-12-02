# E01-T01 Baseline Schema

## Metadata
- **Owner:** not assigned and Claude Code
- **Branch:** `main` (no commits yet)
- **Parent Plan:** [01 Identity Core](../01-identity-core.md); [extraction plan](../../plans/iam-sso-extraction-plan.md); master index [README](../README.md)
- **Canonical References:** [Baseline schema SAD](../../docs/02-1_SAD_Identity_Schema.md) (this repository); [IAM SAD](../../reference/mnd-store-api/docs/02-1_SAD_IAM_Management.md) §2–§7 (source evidence); `CONTEXT.md` §1 (migrations, identifiers)
- **Local Specs & ADRs:** [ADR-001](../../adr/001-stack-and-extraction-model.md) D6, D15
- **Source evidence (read-only):** `../mnd-store-api/src/main/resources/db/migration` at commit `d2e6085`: V001 (12 tables + `user`), V030 (store roles), V031 (OTP, account-phone index, Zalo OA token), V032 (trusted devices), V033 (step-up proofs), V042 (platform roles; step-up action check), V044 (step-up action check); data-only grants V036, V039, V044, V046–V051, V053
- **Prerequisites:** E00-T03 scaffold (ready for review; `./mvnw -B verify` passes); ADR-001 approved
- **Status:** approved (autopilot, user decision 2026-12-02)

## Objective

Flyway migrations `V001`–`V006` in `src/main/resources/db/migration` that recreate the 22 IAM tables of store-api, in their final applied shape: `text` ids, column types, defaults, constraints, partial and unconditional indexes, foreign keys, and the known quirks. A recorded schema diff against store-api proves parity; every deviation is listed with its reason.

**Excluded:** JPA entities and repositories (E01-T02); authorization-server, session, and revocation tables (E03); role templates and grants as data (E02-T01, code-defined); copying data (E07-T02).

## Decisions (taken in this task; reversible until a migration is applied anywhere)
- **D1. Unqualified table names.** The source writes `public.<table>`. The copies drop the prefix, so Flyway's configured schema applies if `iam_db` ever uses a schema other than `public`. Names of tables, constraints, and indexes are otherwise identical.
- **D2. Same grouping as the source.** One migration per source migration, in source order: V001 ← V001, V002 ← V030, V003 ← V031, V004 ← V032, V005 ← V033 with the final `CK_auth_step_up_proof_action` (V042 + V044), V006 ← V042 without its step-up `ALTER`s. Each file names its source.
- **D3. No data-only migrations.** The grant inserts (V036 … V053) only patch roles that already exist; `iam_db` starts empty, new roles get their codes from the code-defined templates (E02-T01), and copied roles arrive with their permissions (E07-T02).
- **D4. Quirks kept.** For data and behavior parity, these are copied as they are and noted in the [schema SAD](../../docs/02-1_SAD_Identity_Schema.md) §2: `provider_identity` uniqueness includes soft-deleted rows; `IDX_invite_deleted_at` and `IDX_user_deleted_at` index `deleted_at IS NOT NULL`; `user_rbac_role`/`invite_rbac_role` use `varchar(255)` and `CURRENT_TIMESTAMP`; `user_preference.user_id` and the role-assignment ids have no foreign key.

## Acceptance Criteria
- [x] `V001`–`V006` apply on an empty PostgreSQL 18 database through Flyway (application startup and a PostgreSQL test).
- [x] Schema parity: the 22 tables dumped from store-api's migrations and from these migrations (`pg_dump --schema-only`, same PostgreSQL 18) are identical apart from the listed deviations; the diff and command are recorded in this ledger.
- [x] Behavior checks on PostgreSQL for the constraints later tasks rely on: partial uniqueness of active account holders, users, invites, preferences, MFA factors (pending/enabled only), account phones; unconditional uniqueness of provider identities and API-key tokens; the step-up `action`/`method` checks; cascades from `auth_identity`.
- [x] Hibernate stays `validate`; no entity is added; the boundary and unit tests still pass.
- [x] Logging: no new runtime code; Flyway's startup lines are unchanged in severity (not applicable beyond that).

## Implementation Steps
- [x] Read the source migrations listed above (2026-11-20).
- [x] Hypothesis: copying the source DDL with only D1/D2 changes yields an identical `pg_dump` of the 22 tables; check by applying both sets to two throwaway databases and diffing.
- [x] Generate the migrations from the source files (no hand retyping); add headers naming the source.
- [x] Add the PostgreSQL behavior test; run focused and full gates.
- [x] Record the diff; update the epic, `CLAUDE.md` if commands change, and this ledger.

## Session Notes & Progress Ledger
### 2026-11-20 (Session 1)
- **Verified:** read-only inventory of store-api's 54 migrations: only V001, V030–V033, V042 create IAM tables (22, matching F1); V042 and V044 redefine `CK_auth_step_up_proof_action`; V036, V039, V044, V046–V051, V053 insert grants; no other migration alters or references an IAM table.
- **Next:** generate the migrations and run the parity check.

### 2026-11-20 (Session 1, implementation)
- **Verified:**
  - Parity: all 54 store-api migrations (`d2e6085`) applied with `psql -v ON_ERROR_STOP=1` to database `store_src`, and `V001`–`V006` here to `iam_dst`, in one throwaway `postgres:18-alpine` container; `pg_dump --schema-only --no-owner --no-privileges` of the 22 tables, without the version and `\restrict` lines: **identical, 1,060 lines each, empty `diff`**. `iam_dst` has exactly 22 tables. Container removed.
  - `tools/schema-parity/dump-store-api-iam-schema.sh ../mnd-store-api/src/main/resources/db/migration d2e6085` regenerated the snapshot; it matched the manual dump.
  - `./mvnw -B test -Dtest=BaselineSchemaPostgresTest`: 10 tests pass (migrations apply; schema parity; active uniqueness of account holders, users, invites; provider identity and API-key token uniqueness including soft-deleted rows; MFA factor uniqueness for pending/enabled only; account-phone uniqueness vs repeatable contact phones; API-key type check; step-up action and method checks; cascades from `auth_identity`).
  - Discriminating check: changing one snapshot line (`api_key.token` to `varchar(255)`) made the parity test fail at "schema line 46"; the file was restored and compared with `cmp`.
  - `JAVA_HOME=/usr/lib/jvm/java-25-openjdk ./mvnw -B verify`: BUILD SUCCESS, **49 tests, 0 failures, 0 errors, 0 skipped**. Flyway's "No migrations found" warning is gone.
- **References Consulted:** store-api migrations V001, V030–V033, V036, V039, V042, V044, V046–V051, V053 (read-only); reference IAM SAD §2–§6.
- **Changes:** `src/main/resources/db/migration/V001`–`V006` (generated; `.gitkeep` removed); `src/test/java/com/mnd/iam/migration/BaselineSchemaPostgresTest.java`; `src/test/resources/schema-parity/{iam-tables.txt, store-api-iam-schema.sql}`; `tools/schema-parity/dump-store-api-iam-schema.sh`; `ApplicationPostgresTest` now expects the six applied versions; new `.rules/docs/02-1_SAD_Identity_Schema.md`; `CLAUDE.md`, `CONTEXT.md` §3 tree; epic and roadmap status.
- **Blockers/Decisions:** D1–D4 taken as recorded above; nothing applied to any shared database. The reference snapshot in `.rules/reference/mnd-store-api` is from `6d16d42`; the migrations were read at `d2e6085` (newer).
- **Next:** user review; then E01-T02 (identity domain) on the user's approval.

### 2026-12-02 (Autopilot review, run 1)
- **Decision:** approved under the "user decision 2026-12-02" autopilot rule (pre-approved gates, branch `sandbox/main` only).
- **Verified:** all criteria ticked. `./run.sh test` with the PostgreSQL group on a scratch database of the sandbox server (PostgreSQL 16.15 at postgres-db, `-Diam.test.postgres.url`): 222 tests, 0 failures; 16 skipped in that run, of which `ApplicationPostgresTest` (6) was then converted to the shared configuration and passed 6/6. Host-only pending: `BaselineSchemaPostgresTest` (10, needs `pg_dump` in a container) and a PostgreSQL 18 run (`./run.sh verify`). The schema-parity criterion was verified on the host on 2026-11-20 (ledger above) and is re-run there after this run.
- **Next:** none; the brief moves to `completed/`.
