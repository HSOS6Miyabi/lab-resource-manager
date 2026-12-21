#!/usr/bin/env bash
# Real additive SQL gate: disposable PR Compose project only; never publishes.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true && test "${GITHUB_EVENT_NAME:-}" = pull_request
root="$1" project="$2" postgres="$3"
[[ "$project" =~ ^lab-smoke-[0-9]+-[0-9]+-[0-9]+$ && "$postgres" =~ ^[a-f0-9]{12,64}$ ]]
test "$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' "$postgres")" = "$project"
test "$(docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}}' "$postgres")" = postgres
test "$(docker network inspect --format '{{.Internal}}' "${project}_data")" = true
db() {
  local name="$1"; shift
  [[ "$name" =~ ^(postgres|lrm_wvm_policy_ci)$ ]]
  docker exec -i "$postgres" sh -ec 'export PGPASSWORD="$(cat /run/secrets/pg_root_password)"; d="$1"; shift; exec psql -XqAt -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d "$d" "$@"' sh "$name" "$@"
}
# The containing Compose fixture trap owns all DB/container state. The new DB
# is unique within that fresh fixture; CREATE fails instead of reusing anything.
db postgres -c 'CREATE DATABASE lrm_wvm_policy_ci OWNER lab_app TEMPLATE template0'
db lrm_wvm_policy_ci -c 'CREATE EXTENSION timescaledb'
tmp="$(docker exec "$postgres" mktemp -d /tmp/lrm-password-ci.XXXXXXXX)"
[[ "$tmp" =~ ^/tmp/lrm-password-ci\.[A-Za-z0-9]+$ ]]
docker exec "$postgres" mkdir "$tmp/src" "$tmp/tests"
for file in src/schema.sql src/password_policy.sql tests/password_policy_pg.sql; do
  docker cp "$root/backend/$file" "$postgres:$tmp/$file"
  test "$(sha256sum "$root/backend/$file" | awk '{print $1}')" = "$(docker exec "$postgres" sha256sum "$tmp/$file" | awk '{print $1}')"
done
db lrm_wvm_policy_ci -c 'SET ROLE lab_app' -f "$tmp/src/schema.sql"
db lrm_wvm_policy_ci -c 'SET ROLE lab_app' -v LAB_PASSWORD_POLICY_FIXTURE=1 -f "$tmp/tests/password_policy_pg.sql"
test "$(db lrm_wvm_policy_ci -c "SELECT NOT EXISTS(SELECT FROM information_schema.columns WHERE table_schema='public' AND table_name='users' AND column_name='password_last_changed_at') AND NOT EXISTS(SELECT FROM public.users WHERE username='synthetic_legacy_policy_fixture')")" = t
echo 'PASS: actual TimescaleDB local password-policy native SQL; repeated migration, fixed UTC deadline, original legacy row and rollback checks.'
