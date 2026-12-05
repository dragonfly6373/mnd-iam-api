# E07-T08 API-key migration from store-api with `created_by` mapping

## Metadata
- **Owner:** not assigned and autopilot agent (run 32, brief only)
- **Branch:** `sandbox/main`
- **Parent Plan:** [07-cutover.md](../07-cutover.md); master index [README](../README.md)
- **Canonical References:** [rehearsal checklist](../../docs/E07-CUTOVER_REHEARSAL_CHECKLIST.md) section 9 item 15 and step 8, [E07-T03 runbook](../../docs/E07-T03_ISSUER_FIRST.md), [schema SAD](../../docs/02-1_SAD_Identity_Schema.md)
- **Local Specs & ADRs:** [ADR-003](../../adr/003-store-directory.md) D0 (this service never calls store-api; the tool reads a file or staging table, not store-api's database), decision `.rules/input/IAM-DECISION-2026-12-05-q14-q15-token-lifetime-api-key-creator.md` (Q15(a))
- **Prerequisites:** E05-T01, E05-T02 (done); a first platform administrator and the staff invitations of E07-T02 (done on the host for the rehearsal)
- **Status:** backlog (brief ready; the tool is not built, see "Why not built in run 32")

## Objective
A migration tool for production that brings store-api's `api_key` rows into `mnd-iam-api`'s `api_key` table (identical schema, same salted digest, so every issued key keeps working) and maps each row's `created_by` to the IAM identity of the same person. The IAM rule is unchanged: `ApiKeyContract.isActivePublishableKey` requires an ACTIVE IAM creator (user decision 2026-12-05, Q15(a)). A key whose creator has no IAM identity is **never imported silently**.

Excluded: any change to `ApiKeyService`, the introspection routes, or the rule; any HTTP route; any call to store-api; changing the store-api schema.

## What the two schemas allow (checked in this run)
- `api_key.created_by` is `text NOT NULL` with no foreign key. In IAM it is read as an `auth_identity.id` (`ApiKeyService.isActivePublishableKey` calls `isActiveAuthIdentity(created_by)`). A store-api value is a store-api `auth_identity.id`, which after the cutover (P6, empty IAM database) matches nothing in IAM.
- **Not a reliable mapping key: `provider_identity (provider, entity_id)`.** store-api stores every OIDC identity as `provider = "oidc"` with the old issuer's `sub` (plan P6, E01-T02 F17); IAM stores the upstream registration id (`google`, `apple`, ...) and a new subject from the new issuer. The pairs do not correspond.
- **Reliable mapping key: the staff email.** In both schemas a staff `user` row has `id = auth_identity.id` (IAM: `UserProfileService.createStaffProfile` stores the profile under the identity id) and an `email`. IAM's staff profile exists only after an invitation acceptance (the invite's email must be a verified ID-token email, E02-T04) or the bootstrap administrator. So: store-api creator id -> store-api `user.email` -> IAM `user.email` (compare `lower(trim(email))`, as `UserRepository.findActiveIdsByEmailIgnoreCase` does) -> IAM `user.id` = `auth_identity.id`, which must be active (`deleted_at IS NULL`).
- Exactly one active IAM match maps. Zero matches (the person never signed in or was never invited) and several matches (the email index is case-sensitive, so duplicates are possible) do **not** map.

## Behaviour
Input (no connection between the two databases):
1. `store_api_key` rows: store-api's `api_key` rows loaded into a **staging** table of the IAM database (for example schema `migration`, same columns), not straight into the live `api_key` table. This changes the rehearsal's step 1 for the production run: copy `api_key` into staging with the same `pg_dump --data-only --on-conflict-do-nothing` command.
2. A creator map: a CSV `store_user_id,email` exported from store-api's `user` table (`deleted_at IS NULL`), loaded into a second staging table. Only ids and emails; no hashes.

Per key, the tool decides one of: `already-present` (id exists in `api_key`; left alone), `mapped` (insert with the IAM identity id as `created_by`), `already-iam` (the `created_by` already is an active IAM identity id, for example a key created in IAM; insert as is), `unmapped:<reason>` with reason `noStoreUser`, `noIamIdentity`, `ambiguousEmail`, `iamIdentityInactive`.

Output and exit status:
- A report: counts per decision, and for every unmapped key its **id**, type, and reason. Never a token, salt, digest, full email or secret. (`redacted` is not printed either, to keep the report free of key material.)
- Exit `0` only when no key is unmapped. Exit `2` when any key is unmapped and the operator did not pass `--skip-unmapped`; in that case **nothing is written** (all or nothing, one transaction).
- `--skip-unmapped`: imports the mapped keys, leaves the unmapped ones out (still listed in the report, exit `0`). The operator then re-creates such a key under an IAM operator, or has its creator sign in (invitation) and re-runs the tool.
- `--dry-run`: the same decisions and report, no write, the same exit status as the real run.
- Idempotent: a re-run skips `already-present` keys and imports newly mappable ones (for example after a creator has signed in). Revoked or deleted source rows are carried over with their `revoked_at`/`deleted_at` and are reported only as counts (a revoked key never needs a live creator).

## Acceptance Criteria
- [ ] Dry-run on a fixture reports mapped, already-present, already-iam and each unmapped reason, writes nothing, and exits with the same status as the real run.
- [ ] A fixture with one unmapped key: exit `2`, no row inserted (including the mapped keys); with `--skip-unmapped`: exit `0`, mapped keys inserted, the unmapped one absent and listed by id.
- [ ] A second run changes nothing (idempotent); after the creator's IAM identity appears, the previously skipped key is imported.
- [ ] Ambiguous email (two active IAM users) and an inactive IAM identity are `unmapped`, never guessed.
- [ ] After import, `ApiKeyContract.authenticate` accepts a copied key with its original credential and `isActivePublishableKey` answers true for a mapped publishable key (reuse the E05 digest vectors).
- [ ] The report and the tool's logs contain no token, salt, digest, secret or full email (assert on the captured output).
- [ ] Logging: the importing step logs at `NOTICE` (a script prints one summary line; if built as Java it uses `audit.apikey.key`).

## Implementation Steps
- [ ] Choose the form (decision below), create `tools/api-key-migration/` following `tools/schema-parity/`.
- [ ] Staging DDL and the decision query in plain SQL; the wrapper only loads the CSV and prints the report.
- [ ] Tests against the sandbox PostgreSQL scratch database (`DB_HOST=postgres-db`), then the host.
- [ ] Add the run to the cutover runbook as a precondition of the API-key switch.

## Decisions Needed
- **OD1.** Form of the tool. A: shell plus `psql` and SQL under `tools/` (no new dependency, runs next to the host's database). B: a Java service method. *Recommendation A.* ASSUMPTION (needs user confirmation).
- **OD2.** Whether a copied key whose creator is unmapped may instead be re-owned to a named operator (the platform administrator). *Recommendation: no automatic re-ownership; the operator decides per key (the user's decision says the operator decides).*
- **OD3.** Revoked or soft-deleted source keys are carried over without a creator check. ASSUMPTION (needs user confirmation).

## Why not built in run 32
The tool is small, but its inputs are a design choice the sources do not settle (how the store-api `user` emails reach the IAM host: a CSV export step the operator runs on store-api, and a staging schema that changes rehearsal step 1) and it needs PostgreSQL behaviour tests on the host. The user allowed leaving the brief ready. Not built; no code changed.

## Session Notes & Progress Ledger
### 2026-12-05 (run 32)
- **Verified:** documents only; no tests run (nothing built). Checked `ApiKeyService.isActivePublishableKey`, `UserProfileService`, `UserRepository`, V001 `api_key` / `user` / `provider_identity` columns.
- **References Consulted:** checklist section 9 item 15, the decision file, plan P6.
- **Changes:** this brief; checklist step 8.0 and item 15; `07-cutover.md` task E07-T08.
- **Next:** user confirms OD1-OD3, then build and test.
