#!/usr/bin/env bash
# Report-only matched-clone timings. Never usable against a deployment.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true && test "${GITHUB_EVENT_NAME:-}" = pull_request
root="$1" project="$2" postgres="$3"
[[ "$project" =~ ^lab-smoke-[0-9]+-[0-9]+-[0-9]+$ && "$postgres" =~ ^[a-f0-9]{12,64}$ ]]
test "$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' "$postgres")" = "$project"
test "$(docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}}' "$postgres")" = postgres
test "$(docker network inspect --format '{{.Internal}}' "${project}_data")" = true
db() {
  local name="$1"; shift
  [[ "$name" =~ ^(postgres|lab|lab_perf_seed|lab_perf_[ab][12])$ ]]
  docker exec -i "$postgres" sh -ec 'export PGPASSWORD="$(cat /run/secrets/pg_root_password)"; d="$1"; shift; exec psql -XqAt -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d "$d" "$@"' sh "$name" "$@"
}
# Use separate pristine DBs initialized with the same exact runtime DDL and
# synthetic seed (not a copy of a connected TimescaleDB template).
test "$(db postgres -c "SELECT count(*) FROM pg_stat_activity WHERE datname='lab' AND backend_type='client backend'")" = 0
legacy=0129e3c1a194f8f94688777f9664552cf050270a
if ! git -C "$root" cat-file -e "$legacy:backend/src/log_hypertables.sql" 2>/dev/null; then
  git -C "$root" fetch --no-tags --depth=1 https://github.com/HSOS6Miyabi/lab-resource-manager.git "$legacy"
fi
test "$(git -C "$root" rev-parse "$legacy:backend/src/log_hypertables.sql")" = 4cf68b784935cdf0b4573a16c7bb8119caa68265
for name in lab_perf_a1 lab_perf_b1 lab_perf_b2 lab_perf_a2; do
  db postgres -c "CREATE DATABASE $name WITH TEMPLATE template0 OWNER lab_app"
  db "$name" -c 'CREATE EXTENSION timescaledb'
  {
    printf '%s\n' 'BEGIN;' 'SET LOCAL ROLE lab_app;'
    for schema in schema.sql resource_catalog_index.sql passkeys.sql group_directory.sql directory_wake.sql posix_ids.sql lab_admin.sql; do
      cat "$root/backend/src/$schema"
    done
    cat "$root/sso/schema.sql" "$root/backend/src/samba_sid.sql" "$root/backend/src/resource_login.sql"
    case "$name" in
      lab_perf_a*) variant=old; git -C "$root" show "$legacy:backend/src/log_hypertables.sql";;
      lab_perf_b*) variant=new; cat "$root/backend/src/log_hypertables.sql";;
    esac
    printf '%s\n' 'COMMIT;'
  } | db "$name"
  case "$name" in lab_perf_a*) variant=old;; lab_perf_b*) variant=new;; esac
  db "$name" < "$root/backend/tests/compact_receipts_perf_seed.sql"
  db "$name" -c 'ANALYZE public.login_event_keys'
  test "$(db "$name" -c "SELECT count(*) FROM resource_login_events WHERE username='compact_fixture_user'")" = 3000
  test "$(db "$name" -c 'SELECT count(*) FROM login_event_keys WHERE event_id IS NOT NULL')" = 250
  echo "matched_DB_variant=$variant db=$name identical_seed=3000 keyed=250"
  db "$name" -v "variant=$variant" < "$root/backend/tests/compact_receipts_perf_run.sql"
done
echo 'PASS: ABBA independent PostgreSQL/Timescale databases using identical pinned schema and seed, fresh sessions and warmed runs.'
