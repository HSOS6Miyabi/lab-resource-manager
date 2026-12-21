#!/usr/bin/env bash
# Test-only: disposable GitHub runner container, Unix socket, synthetic roles/rows.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "${GITHUB_REF:-}" = refs/heads/review/lab-compact-receipts-native-wvm-20261221
test "${GITHUB_EVENT_NAME:-}" = push
root="$(cd "$(dirname "$0")/.." && pwd)"
test "$(git -C "$root" rev-parse HEAD:backend/src/log_hypertables.sql)" = 4cf68b784935cdf0b4573a16c7bb8119caa68265
test "$(git -C "$root" rev-parse HEAD:backend/src/schema.sql)" = 8405f9f90531e9e27ff4667177b50b0522502e56
test "$(git -C "$root" rev-parse HEAD:backend/src/password_policy.sql)" = 66e3851f0528b21a13105c3a2f96abd87fa49810
test "$(git -C "$root" rev-parse HEAD:backend/src/resource_login.sql)" = e70de3379fb3f0c7bc8f8cb183cf1378958299a8
test "$(git -C "$root" rev-parse HEAD:backend/tests/compact_receipts_candidate.sql)" = e5ced80a32e82099cc5e36fa5eb484a98ef1b5d7
image='timescale/timescaledb:2.29.1-pg17@sha256:981e3016a2810fec47515e3828ad70ae97b84f4c9ef63d032180b54f61566fd6'
name="lrm-receipt-fixture-${GITHUB_RUN_ID:?}-${GITHUB_RUN_ATTEMPT:?}"
[[ "$name" =~ ^lrm-receipt-fixture-[0-9]+-[0-9]+$ ]]
fixture_pw="$(openssl rand -hex 24)"
cid="$(docker run -d --name "$name" --label "lrm.fixture=$name" --network none --cpus 4 --memory 8g --shm-size 512m -e POSTGRES_PASSWORD="$fixture_pw" "$image" -c shared_preload_libraries=timescaledb,pg_stat_statements -c pg_stat_statements.track=all)"
unset fixture_pw
trap 'if test "$(docker inspect --format "{{index .Config.Labels \"lrm.fixture\"}}" "$cid" 2>/dev/null)" = "$name"; then docker rm -fv "$cid" >/dev/null; fi' EXIT
test "$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$cid")" = none
test "$(docker inspect --format '{{.HostConfig.Privileged}}' "$cid")" = false
db() {
  local database="$1"; shift
  [[ "$database" =~ ^(postgres|lab_contract|lab_perf_[ab][1234])$ ]]
  docker exec -i "$cid" psql -XqAt -v ON_ERROR_STOP=1 -U postgres -d "$database" "$@"
}
for i in $(seq 1 90); do
  if db postgres -c 'SELECT 1' >/dev/null 2>&1 && test "$(docker exec "$cid" pg_isready -U postgres -d postgres -h /var/run/postgresql 2>/dev/null | grep -c 'accepting connections')" = 1; then
    # The official init server may briefly answer before init finishes.
    if docker logs "$cid" 2>&1 | grep -q 'PostgreSQL init process complete'; then break; fi
  fi
  if [[ "$i" = 90 ]]; then echo 'fixture postgres did not become ready'; exit 1; fi
  sleep 1
done
db postgres -c 'CREATE ROLE lab_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE'
db postgres -c 'CREATE ROLE lab_provider NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE'
echo "fixture_pg=$(db postgres -c 'SHOW server_version')"
init_db() {
  local database="$1" variant="$2"
  [[ "$database" =~ ^(lab_contract|lab_perf_[ab][1234])$ ]]
  db postgres -c "CREATE DATABASE $database WITH TEMPLATE template0 OWNER lab_app"
  db "$database" -c 'CREATE EXTENSION timescaledb; CREATE EXTENSION pg_stat_statements; REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT USAGE, CREATE ON SCHEMA public TO lab_app'
  {
    printf '%s\n' 'BEGIN;' 'SET LOCAL ROLE lab_app;'
    for schema in schema.sql password_policy.sql resource_catalog_index.sql passkeys.sql group_directory.sql directory_wake.sql posix_ids.sql lab_admin.sql; do
      cat "$root/backend/src/$schema"
    done
    cat "$root/sso/schema.sql" "$root/backend/src/samba_sid.sql" "$root/backend/src/resource_login.sql"
    if [[ "$variant" = old ]]; then cat "$root/backend/src/log_hypertables.sql"; else cat "$root/backend/tests/compact_receipts_candidate.sql"; fi
    printf '%s\n' 'COMMIT;'
  } | db "$database"
  test "$(db "$database" -c "SELECT count(*) FROM timescaledb_information.hypertables WHERE hypertable_schema='public' AND hypertable_name IN ('audit','resource_login_events')")" = 2
}
init_db lab_contract new
{
  cat "$root/backend/tests/compact_receipts_before.sql" "$root/backend/tests/compact_receipts_candidate.sql" "$root/backend/tests/compact_receipts_after.sql" "$root/backend/tests/compact_receipts_candidate.sql" "$root/backend/tests/compact_receipts_size.sql"
} | db lab_contract
echo 'PASS: current-base compact receipt migration, repeat apply, ordinary replay/retention parity, and synthetic prevalence sizes'
for item in lab_perf_a1 lab_perf_b1 lab_perf_b2 lab_perf_a2 lab_perf_b3 lab_perf_a3 lab_perf_a4 lab_perf_b4; do
  variant=old
  [[ "$item" = lab_perf_b* ]] && variant=new
  init_db "$item" "$variant"
  db "$item" < "$root/backend/tests/compact_receipts_perf_seed.sql"
  db "$item" -c 'ANALYZE public.login_event_keys'
  test "$(db "$item" -c "SELECT count(*) FROM resource_login_events WHERE username='compact_fixture_user'")" = 3000
  test "$(db "$item" -c 'SELECT count(*) FROM login_event_keys WHERE event_id IS NOT NULL')" = 250
  echo "trial=$item variant=$variant seed=3000 keyed=250 total_mirror_bytes=$(db "$item" -c "SELECT pg_total_relation_size('login_event_keys')")"
  db "$item" -c 'SELECT pg_stat_statements_reset(0,(SELECT oid FROM pg_database WHERE datname=current_database()),0)' >/dev/null
  db "$item" -v "variant=$variant" < "$root/backend/tests/compact_receipts_perf_run.sql"
  db "$item" <<'SQL'
WITH categorized AS (
 SELECT CASE
   WHEN query LIKE 'WITH written AS (%' THEN 'receipt_batch_insert'
   WHEN query LIKE 'INSERT INTO resource_login_events(%' THEN 'ordinary_replay'
   WHEN query LIKE 'SELECT count(*)%FROM resource_history%' THEN 'history_report'
   WHEN query LIKE 'DELETE FROM audit WHERE login_event_id=%' THEN 'audit_delete'
   WHEN query LIKE 'DELETE FROM resource_login_events WHERE id=%' THEN 'receipt_delete'
   ELSE NULL END AS operation, calls,total_exec_time,wal_bytes,shared_blks_hit,shared_blks_read
 FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database())
)
SELECT 'PGSTAT', current_database(),operation,sum(calls),round(sum(total_exec_time)::numeric,4),sum(wal_bytes),sum(shared_blks_hit),sum(shared_blks_read)
FROM categorized WHERE operation IS NOT NULL GROUP BY operation ORDER BY operation;
SQL
  test "$(db "$item" -c 'SELECT count(*) FROM resource_login_events')" = 3000
  test "$(db "$item" -c 'SELECT count(*) FROM login_event_keys')" = 3000
done
echo 'PASS: current-b1840bd identical seeds, ABBA+BAAB isolated Timescale receipt timings and aggregate PGSTAT'
