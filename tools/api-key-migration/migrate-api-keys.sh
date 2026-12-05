#!/usr/bin/env bash
# E07-T08: imports store-api's api_key rows into iam_db's api_key table, mapping created_by to the IAM identity
# of the same person by staff email. Reads staging tables (schema "migration"); never touches store-api.
#
#   migrate-api-keys.sh [--dry-run] [--skip-unmapped] (--keys-csv F --users-csv F | --from-staging)
#   migrate-api-keys.sh --init-staging | --drop-staging
#
# Connection: the usual PGHOST/PGPORT/PGUSER/PGPASSWORD/PGDATABASE variables (the IAM database). PSQL overrides the client.
# Exit: 0 done (or dry run without a blocker), 2 an active key is unmapped and --skip-unmapped is absent (nothing
# written), 1 usage or database error. One transaction; the output never contains a token, salt, digest or email.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
psql_bin=${PSQL:-psql}
dry=off; skip=off; keys=""; users=""; mode=""
while [ $# -gt 0 ]; do
  case $1 in
    --dry-run) dry=on ;;
    --skip-unmapped) skip=on ;;
    --keys-csv) keys=${2:?--keys-csv needs a file}; shift ;;
    --users-csv) users=${2:?--users-csv needs a file}; shift ;;
    --from-staging) mode=staging ;;
    --init-staging) mode=init ;;
    --drop-staging) mode=drop ;;
    -h|--help) sed -n 2,12p "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 1 ;;
  esac
  shift
done
psql_run() { "$psql_bin" -X -q -v ON_ERROR_STOP=1 -v VERBOSITY=terse "$@"; }

case $mode in
  init) psql_run -1 -f "$here/stage.sql"; echo "NOTICE api-key-migration staging tables ready (schema migration)"; exit 0 ;;
  drop) psql_run -c 'DROP SCHEMA IF EXISTS migration CASCADE'; echo "NOTICE api-key-migration staging schema dropped"; exit 0 ;;
esac
if [ -n "$keys$users" ]; then
  [ -n "$keys" ] && [ -n "$users" ] || { echo "--keys-csv and --users-csv go together" >&2; exit 1; }
  [ -z "$mode" ] || { echo "use either the CSV files or --from-staging" >&2; exit 1; }
  for f in "$keys" "$users"; do
    [ -r "$f" ] || { echo "cannot read $f" >&2; exit 1; }
    case $f in *[!A-Za-z0-9_./-]*) echo "file names may only use letters, digits, _ . / -" >&2; exit 1 ;; esac
  done
  mode=csv
fi
[ -n "$mode" ] || { echo "give --keys-csv and --users-csv, or --from-staging" >&2; exit 1; }

script=$(mktemp)
out=$(mktemp)
trap 'rm -f "$script" "$out"' EXIT
{
  echo "BEGIN;"
  echo "\\ir $here/stage.sql"
  if [ "$mode" = csv ]; then
    echo "TRUNCATE migration.store_api_key, migration.store_user_email;"
    echo "\\copy migration.store_api_key (id, token, salt, redacted, title, type, last_used_at, created_by, created_at, revoked_by, revoked_at, updated_at, deleted_at) from '$keys' with (format csv, header true)"
    echo "\\copy migration.store_user_email (store_user_id, email) from '$users' with (format csv, header true)"
  fi
  echo "\\ir $here/decide.sql"
  echo "\\ir $here/report-and-apply.sql"
} > "$script"

if [ "$mode" = staging ]; then
  have=$(psql_run -At -c "SELECT to_regclass('migration.store_api_key') IS NOT NULL AND to_regclass('migration.store_user_email') IS NOT NULL") || exit 1
  [ "$have" = t ] || { echo "staging tables missing: run --init-staging and load them first" >&2; exit 1; }
fi

psql_run -v dry_run="$dry" -v skip_unmapped="$skip" -f "$script" > "$out" || { echo "database error (see above)" >&2; exit 1; }
grep -v '^EXIT=' "$out"
code=$(grep '^EXIT=' "$out" | tail -1 | cut -d= -f2)
summary=$(grep '^SUMMARY' "$out" | sed 's/^SUMMARY //')
echo "NOTICE api-key-migration $summary exit=${code:-1}"
exit "${code:-1}"
