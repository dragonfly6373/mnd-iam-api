# API-key migration (E07-T08)

Brings store-api's `api_key` rows into iam_db's `api_key` table with the same salted digest (every issued key keeps
working) and maps each `created_by` to the IAM identity of the same person. IAM keeps requiring an **active** creator
for a publishable key (user decision 2026-12-05, Q15(a)), so a key whose creator has no IAM identity is never imported
silently. The tool never connects to store-api (ADR-003 D0): the operator exports two CSV files there and gives them to this tool.

Mapping: store-api `user.id` equals its `auth_identity.id` (checked in `InvitationService` / `User.initializeFromInvitation` at the
sibling checkout, 2026-12-05) and IAM stores a staff profile under the identity id too. The mapping key is the staff email,
compared as `lower(btrim(email))`; the provider subject is not usable (store-api stores every OIDC identity as `oidc`).
Exactly one active IAM user (`user.deleted_at` and `auth_identity.deleted_at` both null) maps.

## 1. Export on the store-api database (operator, read-only)

Run against the store-api database. The key file holds digests and salts: keep it private (`chmod 600`) and delete it after the run.

```bash
psql "$STORE_API_DB_URL" -c "\copy (SELECT id, token, salt, redacted, title, type, last_used_at, created_by, created_at, revoked_by, revoked_at, updated_at, deleted_at FROM api_key ORDER BY id) TO 'api_key.csv' WITH (FORMAT csv, HEADER true)"
psql "$STORE_API_DB_URL" -c "\copy (SELECT id AS store_user_id, email FROM \"user\" WHERE deleted_at IS NULL ORDER BY id) TO 'user_emails.csv' WITH (FORMAT csv, HEADER true)"
```

File names may use only letters, digits, `_ . / -`.

## 2. Run against iam_db

Connection through `PGHOST`, `PGPORT`, `PGUSER`, `PGPASSWORD`, `PGDATABASE` (the IAM database; the user needs
`CREATE` on it for the `migration` staging schema and `INSERT` on `api_key`). `PSQL=/path/to/psql` overrides the client.

```bash
tools/api-key-migration/migrate-api-keys.sh --dry-run --keys-csv api_key.csv --users-csv user_emails.csv   # report only
tools/api-key-migration/migrate-api-keys.sh --keys-csv api_key.csv --users-csv user_emails.csv             # exit 2 when a key is unmapped
tools/api-key-migration/migrate-api-keys.sh --skip-unmapped --keys-csv api_key.csv --users-csv user_emails.csv
```

Staging first: a real run loads the CSV files into `migration.store_api_key` and `migration.store_user_email` and keeps them there
(the same transaction as the import); a dry run and an exit-2 run roll everything back, staging included. If the operator
loads the staging tables another way (`--init-staging` creates them empty; then `pg_dump --data-only --on-conflict-do-nothing` of store-api's
`api_key` into `migration.store_api_key`, and `user_emails.csv` into `migration.store_user_email`), run with `--from-staging`.
Drop the staging schema after the cutover: `--drop-staging` (it holds digests).

Decision per key: `already-present` (id exists; left alone), `carried-over` (revoked or soft-deleted in store-api: copied with its
`revoked_at`/`deleted_at` and its old `created_by`, no creator check; OD3), `already-iam` (`created_by` already is an active IAM
identity id; copied as is), `mapped` (copied with the IAM identity id), `unmapped` with a reason: `noStoreUser` (the creator id is not
in the user export), `noIamIdentity` (nobody with that email in IAM: not invited and not signed in), `ambiguousEmail` (two or more active matches),
`iamIdentityInactive` (matching IAM rows exist, none active).

Output: one `REPORT` line with counts, one `UNMAPPED id=<key id> type=<publishable|secret> reason=<reason>` line per unmapped key,
and one summary line `NOTICE api-key-migration dryRun=… skipUnmapped=… imported=N skipped=N exit=C`. No token, salt, digest, `redacted` value,
or email is printed (database errors use terse verbosity).

| Exit | Meaning |
|---|---|
| `0` | Done, or a dry run without a blocker. |
| `2` | An active key is unmapped and `--skip-unmapped` is absent. Nothing written. |
| `1` | Usage or database error. Nothing written. |

For each unmapped key the operator decides (no automatic re-owning, user decision 2026-12-05): re-create it under an IAM operator,
or invite the creator (the staff invitation with the same email) so they sign in, then re-run with `--from-staging` (or the CSV files again).
A re-run is idempotent: present keys are skipped (`ON CONFLICT (id) DO NOTHING`), newly mappable keys are imported.

## 3. Test (one command, disposable database)

```bash
PGHOST=<host> PGPORT=5432 PGUSER=<user that may CREATE DATABASE> PGPASSWORD=<password> PGMAINT=<an existing database> \
  tools/api-key-migration/test.sh        # needs psql on the PATH, or PSQL=/path/to/psql
```

It creates `iam_t08_<pid>`, applies `V001`, runs 34 checks (mapped, case-insensitive and trimmed email, unmapped with exit 2 and nothing written,
ambiguous email, inactive identity, revoked and soft-deleted keys, dry run, `--skip-unmapped`, idempotence, a creator appearing later, no secret or email
in the output), prints `ALL PASSED` or the failures, and drops the database.
