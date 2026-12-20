#!/usr/bin/env bash
# ABBA evidence with independent pristine DBs. Never targets a deployment.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true && test "${GITHUB_EVENT_NAME:-}" = pull_request
root="$1" project="$2" postgres="$3"
[[ "$project" =~ ^lab-smoke-[0-9]+-[0-9]+-[0-9]+$ && "$postgres" =~ ^[a-f0-9]{12,64}$ ]]
test "$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' "$postgres")" = "$project"
test "$(docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}}' "$postgres")" = postgres
test "$(docker network inspect --format '{{.Internal}}' "${project}_data")" = true
db() {
  local name="$1"; shift
  [[ "$name" =~ ^(postgres|lab_audit_[ab][12])$ ]]
  docker exec -i "$postgres" sh -ec 'export PGPASSWORD="$(cat /run/secrets/pg_root_password)"; d="$1"; shift; exec psql -XqAt -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d "$d" "$@"' sh "$name" "$@"
}
legacy=49ea01ca1503d7b894fafaa444095978a1537311
legacy_path=backend/src/resource_login.sql
if ! git -C "$root" cat-file -e "$legacy:$legacy_path" 2>/dev/null; then
  git -C "$root" fetch --no-tags --depth=1 https://github.com/HSOS6Miyabi/lab-resource-manager.git "$legacy"
fi
test "$(git -C "$root" rev-parse "$legacy:$legacy_path")" = e70de3379fb3f0c7bc8f8cb183cf1378958299a8
test "$(git -C "$root" rev-parse "$legacy:backend/src/schema.sql")" = 8405f9f90531e9e27ff4667177b50b0522502e56
test "$(git -C "$root" hash-object "$root/$legacy_path")" = 07f370ae8483540253cc79f75a2c9e3651e5a8c9
test "$(git -C "$root" hash-object "$root/backend/src/log_hypertables.sql")" = 4cf68b784935cdf0b4573a16c7bb8119caa68265
for name in lab_audit_a1 lab_audit_b1 lab_audit_b2 lab_audit_a2; do
  db postgres -c "CREATE DATABASE $name WITH TEMPLATE template0 OWNER lab_app"
  db "$name" -c 'CREATE EXTENSION timescaledb'
  {
    printf '%s\n' 'BEGIN;' 'SET LOCAL ROLE lab_app;'
    # The legacy trigger is defined in legacy schema.sql; the typed
    # counterpart installs the same responsibility in resource_login.sql.
    # Mixing legacy resource_login with typed schema silently loses it.
    case "$name" in
      lab_audit_a*) git -C "$root" show "$legacy:backend/src/schema.sql";;
      lab_audit_b*) cat "$root/backend/src/schema.sql";;
    esac
    for schema in resource_catalog_index.sql passkeys.sql group_directory.sql directory_wake.sql posix_ids.sql lab_admin.sql; do
      cat "$root/backend/src/$schema"
    done
    cat "$root/sso/schema.sql" "$root/backend/src/samba_sid.sql"
    case "$name" in
      lab_audit_a*) git -C "$root" show "$legacy:$legacy_path";;
      lab_audit_b*) cat "$root/$legacy_path";;
    esac
    cat "$root/backend/src/log_hypertables.sql"
    printf '%s\n' 'COMMIT;'
  } | db "$name"
  case "$name" in lab_audit_a*) typed=false;; lab_audit_b*) typed=true;; esac
  db "$name" -v "typed=$typed" < "$root/backend/tests/audit_actions_perf_seed.sql"
  test "$(db "$name" -c 'SELECT (SELECT count(*) FROM resource_login_events)=3000 AND (SELECT count(*) FROM audit)=5400')" = t
done
for name in lab_audit_a1 lab_audit_b1 lab_audit_b2 lab_audit_a2; do
  case "$name" in
    lab_audit_a*) typed=false;;
    lab_audit_b*) typed=true;;
  esac
  echo "AUDIT_ABBA trial=$name typed=$typed portal=2400 receipts=3000"
  db "$name" -v "typed=$typed" < "$root/backend/tests/audit_actions_perf_run.sql"
done
echo 'PASS: independent ABBA Timescale audit timings; first query denotes fresh connection, not OS-cold.'
