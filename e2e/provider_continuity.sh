#!/usr/bin/env bash
# Real OIDC/SAML over the test-only Compose database. Never run against deployments.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true && test "${GITHUB_EVENT_NAME:-}" = pull_request
root="$1" project="$2" postgres="$3" image="$4"
[[ "$project" =~ ^lab-smoke-[0-9]+-[0-9]+-[0-9]+$ && "$postgres" =~ ^[a-f0-9]{12,64}$ && "$image" =~ ^sha256:[a-f0-9]{64}$ ]]
test "$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' "$postgres")" = "$project"
test "$(docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}}' "$postgres")" = postgres
network="${project}_data"
test "$(docker network inspect --format '{{.Internal}}' "$network")" = true

db() {
  docker exec -i "$postgres" sh -ec 'export PGPASSWORD="$(cat /run/secrets/pg_root_password)"; exec psql -X -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d lab'
}

# checkout intentionally uses no publication credentials. This is a public,
# immutable predecessor in the same authorized repository, not a release path.
old=c3ccffcd8adca79269e6ed7d9865347c3f27382e
if ! git -C "$root" cat-file -e "$old:sso/provider/provider.sql" 2>/dev/null; then
  git -C "$root" fetch --no-tags --depth=1 https://github.com/HSOS6Miyabi/lab-resource-manager.git "$old"
fi
test "$(git -C "$root" rev-parse "$old:sso/provider/provider.sql")" = 263bac9f75a687e0af28696e32c3a0cf7bd0669f
db <<'SQL'
CREATE ROLE lab_provider LOGIN PASSWORD 'synthetic-provider-only-5001';
CREATE ROLE lab_provider_ci LOGIN PASSWORD 'synthetic-control-only-5002';
GRANT CONNECT ON DATABASE lab TO lab_provider,lab_provider_ci;
GRANT USAGE ON SCHEMA public TO lab_provider,lab_provider_ci;
SQL
# The real provider needs the directory contact-only email policy. API
# startup does not install it. Use the unmodified project schema as its owner
# before preparing the old provider on this disposable database.
test "$(git -C "$root" hash-object "$root/deploy/directory_profiles.sql")" = 52ec12cd5aa643c5ea858c33c6adbffe2a901f75
{ printf 'SET ROLE lab_app;\n'; cat "$root/deploy/directory_profiles.sql"; } | db
git -C "$root" show "$old:sso/provider/provider.sql" | db
db < "$root/e2e/provider_continuity.sql"
# Exercise the independently installed provider SQL exactly as packaged.
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --entrypoint /bin/cat "$image" /opt/provider/provider.sql | db
db < "$root/e2e/provider_group_reserve.sql"

docker run --rm --network "$network" --read-only --cap-drop ALL --security-opt no-new-privileges \
    --workdir /opt/provider --env LAB_PROVIDER_CI_FIXTURE=exact-c3-upgrade --tmpfs /tmp:size=32m,mode=1777 \
    --entrypoint /usr/local/bin/node "$image" --test accounts.test.js oidc.test.js saml.test.js continuity.test.js
