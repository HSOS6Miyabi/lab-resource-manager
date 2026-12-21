#!/usr/bin/env bash
# Exact old-provider upgrade and matched storage tests on a fresh CI-only DB.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true && test "${GITHUB_EVENT_NAME:-}" = pull_request
root="$1" project="$2" postgres="$3" image="$4"
[[ "$project" =~ ^lab-smoke-[0-9]+-[0-9]+-[0-9]+$ && "$postgres" =~ ^[a-f0-9]{12,64}$ && "$image" =~ ^sha256:[a-f0-9]{64}$ ]]
test "$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' "$postgres")" = "$project"
test "$(docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}}' "$postgres")" = postgres
network="${project}_data"
test "$(docker network inspect --format '{{.Internal}}' "$network")" = true

old=94a5126a3de0b304d17b15784c9e0c2792c15ddd
if ! git -C "$root" cat-file -e "$old:sso/provider/provider.sql" 2>/dev/null; then
  git -C "$root" fetch --no-tags --depth=1 https://github.com/HSOS6Miyabi/lab-resource-manager.git "$old"
fi
test "$(git -C "$root" rev-parse "$old:sso/provider/provider.sql")" = 133b7c9bfa32bebf9081a1eaf08981fe24560bf2
test "$(git -C "$root" rev-parse "$old:sso/provider/management.js")" = c09fdbbf2148cb48cea11c349e95b08259c3ccca
temp="$(mktemp -d "${RUNNER_TEMP:-/tmp}/provider-bytea-ci.XXXXXXXX")"
trap 'rm -rf -- "$temp"' EXIT
git -C "$root" show "$old:sso/provider/management.js" > "$temp/legacy_management.mjs"

db() {
  local name="$1"; shift
  [[ "$name" =~ ^(postgres|lab_provider_bytes)$ ]]
  docker exec -i "$postgres" sh -ec 'export PGPASSWORD="$(cat /run/secrets/pg_root_password)"; d="$1"; shift; exec psql -XqAt -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d "$d" "$@"' sh "$name" "$@"
}
tools() {
  local script="$1" mode="$2" hash="${3:-}"
  case "$script" in provider_payload_roundtrip.mjs|provider_payload_abba.mjs) ;; *) return 42;; esac
  docker run --rm --network "$network" --read-only --cap-drop ALL --security-opt no-new-privileges \
    --workdir /opt/provider --env LAB_BYTEA_FIXTURE=project-ci-only --env "LAB_BYTEA_PHASE=$mode" \
    --env "LAB_BYTEA_BEFORE_SHA=$hash" \
    --mount "type=bind,src=$temp/legacy_management.mjs,dst=/opt/provider/legacy_management.mjs,readonly" \
    --mount "type=bind,src=$root/e2e/$script,dst=/opt/provider/$script,readonly" \
    --entrypoint /usr/local/bin/node "$image" "$script"
}
candidate_sql() {
  docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --entrypoint /bin/cat "$image" /opt/provider/provider.sql
}

db postgres -c 'CREATE DATABASE lab_provider_bytes WITH TEMPLATE template0 OWNER lab_app'
db lab_provider_bytes <<'SQL'
CREATE EXTENSION timescaledb;
GRANT CONNECT ON DATABASE lab_provider_bytes TO lab_provider,lab_provider_ci;
GRANT USAGE ON SCHEMA public TO lab_provider,lab_provider_ci;
SQL
{
  printf '%s\n' 'BEGIN;' 'SET LOCAL ROLE lab_app;'
  # Mirror the real backend startup: local password observation is a provider view dependency.
  for schema in schema.sql password_policy.sql resource_catalog_index.sql passkeys.sql group_directory.sql directory_wake.sql posix_ids.sql lab_admin.sql; do
    cat "$root/backend/src/$schema"
  done
  cat "$root/sso/schema.sql" "$root/backend/src/samba_sid.sql" "$root/backend/src/resource_login.sql" \
      "$root/backend/src/log_hypertables.sql" "$root/services/src/api/schema.sql" "$root/deploy/directory_profiles.sql"
  printf '%s\n' 'COMMIT;'
} | db lab_provider_bytes
if [[ "$(db lab_provider_bytes -c "SELECT to_regclass('public.portal_local_password_status') IS NOT NULL")" != t ]]; then
  echo 'FAIL: disposable provider payload fixture is missing the real backend password policy migration.' >&2
  exit 1
fi
git -C "$root" show "$old:sso/provider/provider.sql" | db lab_provider_bytes
db lab_provider_bytes <<'SQL'
INSERT INTO departments(id,name) VALUES(930001,'Synthetic provider storage department');
INSERT INTO users(id,username,real_name,department_id) VALUES(930001,'provider_fixture_actor','Fixture Actor',930001);
INSERT INTO resources(id,name,kind) VALUES
  (930011,'Synthetic enabled OIDC','application'),(930012,'Synthetic enabled SAML','application'),
  (930013,'Synthetic invalid storage control','application');
SQL
old_digest="$(tools provider_payload_roundtrip.mjs before)"
[[ "$old_digest" =~ ^[a-f0-9]{64}$ ]]
# A valid Base64 string too short for the old envelope must abort the exact
# transaction. This disposable control is removed only after strict rejection.
db lab_provider_bytes -c "INSERT INTO provider_overrides VALUES(930013,'https://invalid-payload.example.test',1,'YQ==')"
rc=0
failure="$(candidate_sql | db lab_provider_bytes 2>&1)" || rc=$?
[[ "$rc" -eq 3 ]]
if ! grep -F 'Invalid stored provider ciphertext encoding' <<<"$failure" >/dev/null; then
  echo 'FAIL: candidate provider SQL returned a different error than the expected fixture ciphertext rejection.' >&2
  exit 1
fi
test "$(db lab_provider_bytes -c "SELECT (SELECT atttypid='text'::regtype FROM pg_attribute WHERE attrelid='public.provider_overrides'::regclass AND attname='payload' AND NOT attisdropped) AND (SELECT count(*)=3 FROM provider_overrides)")" = t
db lab_provider_bytes -c 'DELETE FROM provider_overrides WHERE resource_id=930013'
candidate_sql | db lab_provider_bytes
candidate_sql | db lab_provider_bytes
test "$(db lab_provider_bytes -c "SELECT
    (SELECT atttypid='bytea'::regtype FROM pg_attribute WHERE attrelid='public.provider_overrides'::regclass AND attname='payload' AND NOT attisdropped)
    AND (SELECT count(*)=2 FROM provider_overrides)
    AND NOT has_table_privilege('lab_provider_ci','provider_overrides','SELECT')
    AND NOT has_table_privilege('lab_provider','provider_override_storage_readable','SELECT')
    AND EXISTS (SELECT FROM pg_class WHERE oid='provider_override_storage_readable'::regclass AND reloptions @> ARRAY['security_invoker=true'])
    AND NOT EXISTS(SELECT FROM information_schema.columns WHERE table_name='provider_override_storage_readable' AND column_name IN ('payload','issuer'))")" = t

tools provider_payload_roundtrip.mjs after "$old_digest"
test "$(db lab_provider_bytes -c "SELECT (SELECT count(*)=4 FROM provider_changes)
    AND (SELECT count(*)=1 FROM users WHERE id=930001 AND department_id=930001)
    AND (SELECT count(*)=3 FROM resources WHERE id BETWEEN 930011 AND 930013)")" = t
for i in a1 b1 b2 a2; do
  db lab_provider_bytes -c "CREATE SCHEMA provider_bytes_$i AUTHORIZATION lab_provider"
done
tools provider_payload_abba.mjs benchmark
echo 'PASS: provider ciphertext native storage migration/rollback and ABBA on disposable TimescaleDB only.'
