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
# Original Compose API is stopped before here and the provider smoke has exited.
test "$(db postgres -c "SELECT count(*) FROM pg_stat_activity WHERE datname='lab' AND backend_type='client backend'")" = 0
# TimescaleDB's own 2.29.1 template test stops the source scheduler without
# setting restoring mode. Preserve exact trigger semantics and do it only
# for these two disposable sources, not for a cluster or live service.
db lab -c 'SELECT _timescaledb_functions.stop_background_workers()'
db postgres -c 'CREATE DATABASE lab_perf_seed TEMPLATE lab'
db lab_perf_seed < "$root/backend/tests/compact_receipts_perf_seed.sql"
db lab_perf_seed -c 'SELECT _timescaledb_functions.stop_background_workers()'
for name in lab_perf_a1 lab_perf_b1 lab_perf_b2 lab_perf_a2; do
  db postgres -c "CREATE DATABASE $name TEMPLATE lab_perf_seed"
  db "$name" -c 'SELECT _timescaledb_functions.stop_background_workers()'
  case "$name" in
    lab_perf_a*) variant=old; db "$name" < "$root/backend/tests/compact_receipts_perf_old.sql";;
    lab_perf_b*) variant=new;;
  esac
  # Same physical mirror normalization, confined to these cloned fixture DBs.
  db "$name" -c 'VACUUM (FULL,ANALYZE) public.login_event_keys'
  echo "matched_clone_variant=$variant db=$name"
  db "$name" -v "variant=$variant" < "$root/backend/tests/compact_receipts_perf_run.sql"
done
echo 'PASS: ABBA matched independent PostgreSQL/Timescale clones; report physical storage separately.'
