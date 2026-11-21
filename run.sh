#!/usr/bin/env bash
# Build, test, and dev launcher for mnd-iam-api, adapted from mnd-store-api/run.sh.
# Differences: JDK 25 and the Maven wrapper (ADR-001 D1, D5); PostgreSQL tests use Testcontainers
# (tag "postgres"), so no Compose database is needed; `dev` supplies the variables this service
# refuses to start without (E03-T01).
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

export JAVA_HOME="${JAVA_HOME:-/data/tools/java/openjdk-25.0.2}"
export PATH="$JAVA_HOME/bin:$PATH"

usage() {
  printf '%s\n' \
    'Usage: ./run.sh <command> [Maven options...]' \
    '' \
    'Commands:' \
    '  install   Build, test, and install into the local Maven repository' \
    '  package   Build and test the jar (target/mnd-iam-api-<version>.jar)' \
    '  verify    Build and run every test: the full gate (needs Docker for the postgres group)' \
    '  test [structure] [Maven options...]           All tests, or one structure' \
    '  test-fast [structure] [Maven options...]      Without the postgres group; no Docker' \
    '  test-postgres [structure] [Maven options...]  Only the postgres group (Testcontainers, PostgreSQL 18)' \
    '  Structures: identity, authentication, sso, rbac, mfa, apikey, common, health, architecture, migration' \
    '  dev       Start the service with Spring Boot (dev profile, port IAM_HTTP_PORT or 8081)' \
    '  schema-parity <store-api migration dir> <store-api commit>  Regenerate the store-api schema snapshot' \
    '  help      Show this help' \
    '' \
    'dev reads a git-ignored .env if present (names in .env.example). IAM_DB_PASSWORD must be set.' \
    'When unset, IAM_ISSUER_URI defaults to http://localhost:<port>, and IAM_TOKEN_DIGEST_KEY gets a' \
    'random key for this run only (authorizations do not survive a restart); so does' \
    'IAM_SIGNING_KEY_ENCRYPTION_KEY, with IAM_SIGNING_KEY_RECOVER=generate (a new signing key each run).' \
    '' \
    'Without Docker, postgres-group tests are reported as SKIPPED, never as passed.' \
    '' \
    'Examples:' \
    '  ./run.sh package -DskipTests' \
    '  ./run.sh test -Dtest=BoundaryTest' \
    '  ./run.sh test sso' \
    '  ./run.sh test-fast' \
    '  ./run.sh test-postgres rbac' \
    '  ./run.sh dev -Dspring-boot.run.arguments=--server.port=8082'
}

require_jdk() {
  if [[ ! -x "$JAVA_HOME/bin/java" ]]; then
    printf 'JAVA_HOME=%s has no bin/java. Install JDK 25 or set JAVA_HOME (ADR-001 D1).\n' "$JAVA_HOME" >&2
    exit 1
  fi
}

test_selector_for() {
  local test_structure="$1"
  case "$test_structure" in
    common|health|architecture|migration)
      printf '**/%s/**/*Test' "$test_structure"
      ;;
    identity|authentication|sso|rbac|mfa|apikey)
      printf '**/domain/%s/**/*Test' "$test_structure"
      ;;
    *)
      return 1
      ;;
  esac
}

# Turns a leading structure argument into -Dtest=...; prints the remaining arguments NUL-separated.
with_structure() {
  if [[ -n "${1:-}" && "$1" != -* ]]; then
    local test_structure="$1" test_selector
    shift
    if ! test_selector="$(test_selector_for "$test_structure")"; then
      printf 'Unknown test structure: %s\n\n' "$test_structure" >&2
      usage >&2
      exit 2
    fi
    # A structure without tests yet (for example mfa) is not a failure.
    set -- "-Dtest=$test_selector" "-Dsurefire.failIfNoSpecifiedTests=false" "$@"
  fi
  if (( $# > 0 )); then
    printf '%s\0' "$@"
  fi
}

# Exports KEY=VALUE lines of a dotenv file without executing it. Variables already set in the
# environment win. Values are never printed.
load_env_file() {
  local file="$1" line key value
  [[ -f "$file" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
    line="${line#export }"
    if [[ ! "$line" =~ ^[[:space:]]*([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
      printf 'Ignoring a malformed line in %s\n' "$file" >&2
      continue
    fi
    key="${BASH_REMATCH[1]}"
    value="${BASH_REMATCH[2]}"
    if [[ "$value" =~ ^\"(.*)\"$ || "$value" =~ ^\'(.*)\'$ ]]; then
      value="${BASH_REMATCH[1]}"
    fi
    # An empty value in .env means "not set" (as in .env.example).
    if [[ -z "${!key+x}" && -n "$value" ]]; then
      export "$key=$value"
    fi
  done <"$file"
}

warn_without_docker() {
  if ! docker info >/dev/null 2>&1; then
    printf 'WARNING: Docker is not available; postgres-group tests will be SKIPPED, not passed.\n' >&2
  fi
}

run_tests() {
  local -a args=()
  local parsed
  parsed="$(with_structure "$@" | tr '\0' '\n')" || exit $?
  if [[ -n "$parsed" ]]; then
    mapfile -t args <<<"$parsed"
  fi
  exec ./mvnw -B test "${args[@]}"
}

command="${1:-help}"
if (( $# > 0 )); then
  shift
fi

case "$command" in
  install|package|verify)
    require_jdk
    [[ "$command" == package && " $* " == *" -DskipTests "* ]] || warn_without_docker
    exec ./mvnw -B "$command" "$@"
    ;;
  test)
    require_jdk
    warn_without_docker
    run_tests "$@"
    ;;
  test-fast)
    require_jdk
    run_tests "$@" -DexcludedGroups=postgres
    ;;
  test-postgres)
    require_jdk
    warn_without_docker
    run_tests "$@" -Dgroups=postgres
    ;;
  dev)
    require_jdk
    load_env_file .env
    if [[ -z "${IAM_DB_PASSWORD:-}" ]]; then
      printf 'IAM_DB_PASSWORD is not set (in the environment or .env); see .env.example.\n' >&2
      exit 1
    fi
    export IAM_ISSUER_URI="${IAM_ISSUER_URI:-http://localhost:${IAM_HTTP_PORT:-8081}}"
    if [[ -z "${IAM_TOKEN_DIGEST_KEY:-}" ]]; then
      IAM_TOKEN_DIGEST_KEY="$(openssl rand -base64 32)"
      export IAM_TOKEN_DIGEST_KEY
      printf 'IAM_TOKEN_DIGEST_KEY not set: using a random key for this run only.\n' >&2
    fi
    if [[ -z "${IAM_SIGNING_KEY_ENCRYPTION_KEY:-}" ]]; then
      # Keys stored by an earlier run cannot be decrypted with a new KEK: replace the active one.
      IAM_SIGNING_KEY_ENCRYPTION_KEY="$(openssl rand -base64 32)"
      export IAM_SIGNING_KEY_ENCRYPTION_KEY
      export IAM_SIGNING_KEY_RECOVER="${IAM_SIGNING_KEY_RECOVER:-generate}"
      printf 'IAM_SIGNING_KEY_ENCRYPTION_KEY not set: using a random key for this run only (recover=generate).\n' >&2
    fi
    exec ./mvnw spring-boot:run -Dspring-boot.run.profiles=dev "$@"
    ;;
  schema-parity)
    exec tools/schema-parity/dump-store-api-iam-schema.sh "$@"
    ;;
  help|-h|--help)
    usage
    ;;
  *)
    printf 'Unknown command: %s\n\n' "$command" >&2
    usage >&2
    exit 2
    ;;
esac
