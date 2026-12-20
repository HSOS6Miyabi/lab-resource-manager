#!/usr/bin/env bash
# Disposable Compose database only. Called after the existing provider smoke.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true && test "${GITHUB_EVENT_NAME:-}" = pull_request
root="$1" project="$2" postgres="$3"
[[ "$project" =~ ^lab-smoke-[0-9]+-[0-9]+-[0-9]+$ && "$postgres" =~ ^[a-f0-9]{12,64}$ ]]
test "$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' "$postgres")" = "$project"
test "$(docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}}' "$postgres")" = postgres
test "$(docker network inspect --format '{{.Internal}}' "${project}_data")" = true
{
  cat "$root/backend/tests/compact_receipts_before.sql"
  cat "$root/backend/src/log_hypertables.sql"
  cat "$root/backend/tests/compact_receipts_after.sql"
  cat "$root/backend/src/log_hypertables.sql"
  cat "$root/backend/tests/compact_receipts_size.sql"
} | docker exec -i "$postgres" sh -ec 'export PGPASSWORD="$(cat /run/secrets/pg_root_password)"; exec psql -X -qAt -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d lab'
printf '%s\n' 'PASS: compact receipt SQL on isolated PostgreSQL/Timescale, reapply, replay, retention and measured sizes.'
