#!/usr/bin/env bash
# Real rejection test: entirely disposable Compose project, no other service.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true && test "${GITHUB_EVENT_NAME:-}" = pull_request
root="$1" project="$2" postgres="$3" api="$4"
[[ "$project" =~ ^lab-smoke-[0-9]+-[0-9]+-[0-9]+$ && "$postgres" =~ ^[a-f0-9]{12,64}$ && "$api" =~ ^[a-f0-9]{12,64}$ ]]
for pair in "$postgres:postgres" "$api:api"; do
  cid="${pair%:*}"; svc="${pair##*:}"
  test "$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' "$cid")" = "$project"
  test "$(docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}}' "$cid")" = "$svc"
done
test "$(docker network inspect --format '{{.Internal}}' "${project}_data")" = true
db() {
  local name="$1"; shift
  [[ "$name" =~ ^(postgres|lab|lab_reject_plain)$ ]]
  docker exec -i "$postgres" sh -ec 'export PGPASSWORD="$(cat /run/secrets/pg_root_password)"; d="$1"; shift; exec psql -XqAt -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d "$d" "$@"' sh "$name" "$@"
}
# Exercise the positive SQL as the same least-privilege login role the API
# uses. It must not require access to protected server settings.
test "$(db lab -c "SELECT NOT pg_has_role('lab_app','pg_read_all_settings','MEMBER')
 AND NOT (SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname='lab_app')")" = t
test "$( { printf '%s\n' 'SET ROLE lab_app;'; cat "$root/backend/src/timescale_required.sql"; } | db lab )" = t
test "$(docker exec "$api" /bin/cat /opt/provider/timescale_required.sql | sha256sum | awk '{print $1}')" = \
     "$(sha256sum "$root/backend/src/timescale_required.sql" | awk '{print $1}')"
db postgres -c 'CREATE DATABASE lab_reject_plain OWNER lab_app TEMPLATE template0'
test "$( { printf '%s\n' 'SET ROLE lab_app;'; cat "$root/backend/src/timescale_required.sql"; } | db lab_reject_plain )" = f
# The same unprivileged role and built executable booted the working app;
# only the synthetic DB name changes. Guard must precede DDL/binding.
rc=0
result="$(timeout 15s docker exec "$api" sh -ec '
  pw="$(cat /run/secrets/db_password)"
  export DATABASE_URL="postgresql://lab_app:$pw@postgres:5432/lab_reject_plain"
  unset pw
  exec /usr/local/bin/lab-resource-manager' 2>&1)" || rc=$?
[[ "$rc" -ne 0 && "$rc" -ne 124 ]]
grep -F 'TimescaleDB 2.18' <<<"$result" >/dev/null
test "$(db lab_reject_plain -c "SELECT to_regclass('public.users') IS NULL
 AND to_regclass('public.service_tokens') IS NULL AND to_regclass('public.audit') IS NULL
 AND to_regclass('public.provider_state') IS NULL")" = t
# Run the packaged provider guard against that real DB with the native Node
# PostgreSQL driver. The already-tested provider main invokes this same guard
# before opening routes/read-write state; no test-only API endpoint.
timeout 15s docker exec --workdir /opt/provider "$api" sh -ec '
  pw="$(cat /run/secrets/db_password)"
  export DATABASE_URL="postgresql://lab_app:$pw@postgres:5432/lab_reject_plain"
  unset pw
  exec /usr/local/bin/node --input-type=module -e "$1"' sh '
    import { Pool } from "pg";
    import { requireTimescaleRuntime } from "./runtime-db.js";
    const db = new Pool({connectionString: process.env.DATABASE_URL, max: 1, connectionTimeoutMillis: 3000});
    let refused = false;
    try {
      await requireTimescaleRuntime(db);
    } catch (error) {
      refused = error instanceof Error && error.message.includes("Provider database requires preloaded TimescaleDB 2.18+");
    } finally {
      await db.end();
    }
    if (!refused) throw new Error("Provider must refuse plain PostgreSQL");
  '
echo 'PASS: actual API and native provider DB gate both reject plain PostgreSQL with no application tables written.'
