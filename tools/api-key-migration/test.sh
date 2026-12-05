#!/usr/bin/env bash
# Script test of migrate-api-keys.sh (E07-T08). Creates a disposable database, applies the IAM baseline schema V001,
# runs the scenarios, and drops the database. Needs a PostgreSQL user that may CREATE DATABASE and a psql client.
#
#   PGHOST=... PGPORT=5432 PGUSER=... PGPASSWORD=... [PGMAINT=<existing db to connect to first>] [PSQL=/path/to/psql] \
#     tools/api-key-migration/test.sh
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
psql_bin=${PSQL:-psql}
maint=${PGMAINT:-${PGDATABASE:-postgres}}
db=iam_t08_$$
work=$(mktemp -d)
fails=0
cleanup() { PGDATABASE=$maint "$psql_bin" -X -q -c "DROP DATABASE IF EXISTS $db WITH (FORCE)" >/dev/null 2>&1; rm -rf "$work"; }
trap cleanup EXIT
q() { PGDATABASE=$db "$psql_bin" -X -q -At -v ON_ERROR_STOP=1 "$@"; }
check() { # name expected actual
  if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected [$2] got [$3]"; fails=$((fails+1)); fi
}
run() { # args...; sets $code and $out
  PGDATABASE=$db "$here/migrate-api-keys.sh" "$@" > "$work/out.txt" 2>&1; code=$?
}

PGDATABASE=$maint "$psql_bin" -X -q -v ON_ERROR_STOP=1 -c "CREATE DATABASE $db" || { echo "cannot create database"; exit 1; }
q -f "$root/src/main/resources/db/migration/V001__identity_and_access_management.sql" >/dev/null || { echo "cannot apply V001"; exit 1; }

# IAM side: identities and staff profiles.
q <<'SQL'
INSERT INTO auth_identity (id, deleted_at) VALUES
  ('iam-alice', NULL), ('iam-bob1', NULL), ('iam-bob2', NULL), ('iam-carol', now()), ('iam-erin', NULL), ('iam-ivy', NULL);
INSERT INTO "user" (id, email, deleted_at) VALUES
  ('iam-alice', 'Alice@Example.com', NULL),
  ('iam-bob1', 'bob@example.com', NULL),
  ('iam-bob2', 'BOB@example.com', NULL),
  ('iam-carol', 'carol@example.com', NULL),
  ('iam-erin', 'erin@example.com', now()),
  ('iam-ivy', 'ivy@example.com', NULL);
INSERT INTO api_key (id, token, salt, redacted, title, type, created_by)
  VALUES ('K4', 'TOKEN-OLD-4', 'SALT-OLD-4', 'pk_K4_********', 'old', 'publishable', 'iam-ivy');
SQL

# store-api side (CSV as the export commands in the README produce them).
cat > "$work/users.csv" <<'CSV'
store_user_id,email
su-alice,  ALICE@example.com
su-bob,bob@example.com
su-carol,carol@example.com
su-dave,dave@example.com
su-erin,erin@example.com
CSV
{
  echo "id,token,salt,redacted,title,type,last_used_at,created_by,created_at,revoked_by,revoked_at,updated_at,deleted_at"
  k() { echo "$1,TOKEN-$1,SALT-$1,pk_$1_********,title $1,$2,,$3,2026-01-01T00:00:00+00,${4:-},${5:-},2026-01-02T00:00:00+00,${6:-}"; }
  k K1 publishable su-alice          # mapped (case and spaces in the email)
  k K2 secret iam-ivy                # already an active IAM identity id
  k K3 secret su-nobody su-nobody 2026-02-01T00:00:00+00   # revoked: carried over (OD3)
  k K4 publishable su-alice          # already present
  k K5 publishable su-bob            # ambiguous email
  k K6 publishable su-carol          # IAM identity inactive
  k K7 publishable su-dave           # no IAM identity yet
  k K8 secret su-ghost               # no store user
  k K9 publishable su-erin           # IAM user soft-deleted
  k K10 publishable su-ghost "" "" 2026-03-01T00:00:00+00   # soft-deleted: carried over
} > "$work/keys.csv"
count() { q -c "SELECT count(*) FROM api_key"; }
schema_present() { q -c "SELECT to_regnamespace('migration') IS NOT NULL"; }
FLAGS=(--keys-csv "$work/keys.csv" --users-csv "$work/users.csv")

run --dry-run "${FLAGS[@]}"
check "dry-run with unmapped keys exits 2" 2 "$code"
check "dry-run writes nothing" 1 "$(count)"
check "dry-run leaves no staging" f "$(schema_present)"
grep -q 'REPORT keys=10 already-present=1 carried-over=2 already-iam=1 mapped=1 unmapped=5' "$work/out.txt"; check "report counts" 0 $?
for pair in K5:ambiguousEmail K6:iamIdentityInactive K7:noIamIdentity K8:noStoreUser K9:iamIdentityInactive; do
  grep -q "UNMAPPED id=${pair%%:*} type=[a-z]* reason=${pair##*:}\$" "$work/out.txt"; check "report lists ${pair%%:*} ${pair##*:}" 0 $?
done

run "${FLAGS[@]}"
check "real run with unmapped keys and no flag exits 2" 2 "$code"
check "exit 2 writes nothing" 1 "$(count)"
check "exit 2 leaves no staging" f "$(schema_present)"

run --dry-run --skip-unmapped "${FLAGS[@]}"
check "dry-run with --skip-unmapped exits 0" 0 "$code"
check "dry-run with --skip-unmapped writes nothing" 1 "$(count)"

run --skip-unmapped "${FLAGS[@]}"
check "--skip-unmapped exits 0" 0 "$code"
check "imported keys" "K1,K10,K2,K3,K4" "$(q -c "SELECT string_agg(id, ',' ORDER BY id) FROM api_key")"
check "mapped key owned by the IAM identity (case-insensitive, trimmed)" iam-alice "$(q -c "SELECT created_by FROM api_key WHERE id='K1'")"
check "already-iam key unchanged" iam-ivy "$(q -c "SELECT created_by FROM api_key WHERE id='K2'")"
check "revoked key carried over with revoked_at" t "$(q -c "SELECT revoked_at IS NOT NULL FROM api_key WHERE id='K3'")"
check "soft-deleted key carried over" t "$(q -c "SELECT deleted_at IS NOT NULL FROM api_key WHERE id='K10'")"
check "present key untouched" TOKEN-OLD-4 "$(q -c "SELECT token FROM api_key WHERE id='K4'")"
check "digest and salt copied verbatim" "TOKEN-K1/SALT-K1" "$(q -c "SELECT token||'/'||salt FROM api_key WHERE id='K1'")"
check "summary line" 1 "$(grep -c '^NOTICE api-key-migration dryRun=off skipUnmapped=on imported=4 skipped=5 exit=0$' "$work/out.txt")"
grep -q 'UNMAPPED id=K7 ' "$work/out.txt"; check "skipped key still listed" 0 $?
check "no secret or email in the output" 0 "$(grep -ciE 'TOKEN-|SALT-|@|pk_K' "$work/out.txt")"

run --skip-unmapped "${FLAGS[@]}"
check "second run exits 0" 0 "$code"
check "second run imports nothing" 5 "$(count)"
check "second run summary" 1 "$(grep -c '^NOTICE .*imported=0 skipped=5' "$work/out.txt")"

# The creator signs in later: staged data stays, the skipped key becomes importable.
q -c "INSERT INTO auth_identity (id) VALUES ('iam-dave'); INSERT INTO \"user\" (id, email) VALUES ('iam-dave', 'Dave@example.com')" >/dev/null
run --skip-unmapped --from-staging
check "re-run from staging exits 0" 0 "$code"
check "newly mappable key imported" iam-dave "$(q -c "SELECT created_by FROM api_key WHERE id='K7'")"
check "still-unmapped keys stay out" 0 "$(q -c "SELECT count(*) FROM api_key WHERE id IN ('K5','K6','K8','K9')")"

run --from-staging
check "from-staging without the flag still exits 2 for the rest" 2 "$code"

run --drop-staging
check "drop-staging" f "$(schema_present)"
run --from-staging
check "from-staging without tables exits 1" 1 "$code"

if [ "$fails" -eq 0 ]; then echo "ALL PASSED"; else echo "$fails FAILED"; exit 1; fi
