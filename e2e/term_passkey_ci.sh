#!/usr/bin/env bash
# Existing PR job only: everything listening runs inside the same loopback-only
# namespace. Dependency downloads finish before either service is started.
set -euo pipefail
: "${TESTED_IMAGE_ID:?}" "${GITHUB_SHA:?}" "${RUNNER_TEMP:?}"
[[ "$TESTED_IMAGE_ID" =~ ^sha256:[0-9a-f]{64}$ && "$GITHUB_SHA" =~ ^[0-9a-f]{40}$ ]]
[[ "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]]
ts='timescale/timescaledb:2.29.1-pg17@sha256:981e3016a2810fec47515e3828ad70ae97b84f4c9ef63d032180b54f61566fd6'
uid=$(id -u); gid=$(id -g)
tmp=$(mktemp -d "$RUNNER_TEMP/lab-r03.XXXXXXXX")
label="r03-${GITHUB_RUN_ID:-0}-${GITHUB_RUN_ATTEMPT:-0}-$$"
runner="lab-$label-runner"; pg="lab-$label-pg"
base="lab-$label-base"; image="lab-$label-image"
cleanup() {
  local rc=$?
  trap - EXIT
  for c in "$pg" "$runner"; do
    if [[ "$(docker inspect --format '{{index .Config.Labels "lab.fixture"}}' "$c" 2>/dev/null || true)" == "$label" ]]; then
      docker rm -fv "$c" >/dev/null
    fi
  done
  docker image rm "$image" "$base" >/dev/null 2>&1 || true
  rm -rf -- "$tmp"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
umask 077
marker="lab-passkey-$(openssl rand -hex 12)"
openssl rand -hex 24 > "$tmp/app"
openssl rand -hex 24 > "$tmp/root"
printf '%s\n%s\n' "$(cat "$tmp/app")" "$marker" > "$tmp/proof"
# The official PG entrypoint lowers privilege before init. Only disposable
# generated inputs are exposed to the container, not the runner's credentials.
chmod 0444 "$tmp/app" "$tmp/root"
printf '#!/bin/sh\nset -eu\npsql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname lab -c "COMMENT ON DATABASE lab IS '\''%s'\'';"\n' "$marker" > "$tmp/20-mark.sh"
chmod 0444 "$tmp/20-mark.sh"
docker image tag "$TESTED_IMAGE_ID" "$base"
printf 'FROM %s\nUSER 0\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 chromium libnss3-tools openssl postgresql-client git && rm -rf /var/lib/apt/lists/*\nUSER 10001:10001\n' "$base" |
  docker build --pull=false --platform linux/amd64 -t "$image" -
docker pull "$ts"
mkdir -m 700 "$tmp/browser"
docker run --detach --pull never --name "$runner" --label "lab.fixture=$label" --network none \
  --cap-drop ALL --security-opt no-new-privileges --shm-size 256m \
  --user "$uid:$gid" --env "LAB_TEST_SHA=$GITHUB_SHA" --env HOME=/tmp \
  --mount "type=bind,source=$PWD,target=/repo,readonly" \
  --mount "type=bind,source=$tmp/proof,target=/proof,readonly" \
  --mount "type=bind,source=$tmp/browser,target=/browser" \
  --workdir /repo --entrypoint /usr/bin/sleep "$image" 600 >/dev/null
# Confirm the final image's provider-stage Node and the exact frontend lock
# installed by the prior npm CI step, under the runner UID and read-only mount.
docker exec --workdir /repo/frontend "$runner" /usr/local/bin/node -e '
  const lock=require("./package-lock.json"), path=require("node:path");
  if (Number(process.versions.node.split(".")[0]) !== 24) throw Error("expected inherited Node 24");
  const name="playwright/package.json", expected=lock.packages["node_modules/playwright"].version;
  if (require(name).version!==expected || !require.resolve(name).startsWith(path.resolve("node_modules")+"/"))
    throw Error("locked Playwright missing from the read-only frontend mount");
  console.log("Native R03 runtime: Node "+process.versions.node+"; Playwright "+expected);
'
docker exec "$runner" chromium --version
docker run --detach --pull never --name "$pg" --label "lab.fixture=$label" --network "container:$runner" \
  --security-opt no-new-privileges --env POSTGRES_DB=lab --env POSTGRES_USER=postgres \
  --env POSTGRES_PASSWORD_FILE=/run/secrets/pg_root_password --env 'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256' \
  --mount "type=bind,source=$tmp/root,target=/run/secrets/pg_root_password,readonly" \
  --mount "type=bind,source=$tmp/app,target=/run/secrets/db_password,readonly" \
  --mount "type=bind,source=$PWD/deploy/pg-init.sh,target=/docker-entrypoint-initdb.d/10-lab.sh,readonly" \
  --mount "type=bind,source=$tmp/20-mark.sh,target=/docker-entrypoint-initdb.d/20-mark.sh,readonly" \
  "$ts" postgres -c listen_addresses=127.0.0.1 -c timescaledb.telemetry_level=off >/dev/null
ready=0
for _ in {1..120}; do
  if docker exec "$pg" pg_isready -q -h 127.0.0.1 -U postgres -d lab; then ready=1;break;fi
  sleep 1
done
[[ "$ready" == 1 ]]
# Test the actual PostgreSQL runtime UID, not Docker's root user.
docker exec --user postgres "$pg" sh -ec '
  for f in /run/secrets/db_password /run/secrets/pg_root_password /docker-entrypoint-initdb.d/10-lab.sh /docker-entrypoint-initdb.d/20-mark.sh; do
    test -r "$f" && test ! -w "$f"
  done
'
# Use hosted Chrome's sandbox in the fixture's loopback namespace. Only the
# temporary browser home and WebSocket endpoint are shared with the launcher.
pid=$(docker inspect -f '{{.State.Pid}}' "$runner")
[[ "$pid" =~ ^[1-9][0-9]+$ && "$pid" != 1 ]]
chrome=$(command -v google-chrome)
sudo nsenter --target "$pid" --net -- /usr/bin/setpriv --reuid="$uid" --regid="$gid" --clear-groups \
  /usr/bin/env -i PATH=/usr/bin:/bin HOME="$tmp/browser" CHROME="$chrome" \
  "$(command -v node)" frontend/tests/term-chrome-server.mjs &
launcher=$!
docker exec "$runner" python3 -B /repo/e2e/term_passkey_linux.py \
  --checkout /repo --api /usr/local/bin/lab-resource-manager \
  --dist /usr/share/nginx/html --pg-proof /proof
wait "$launcher"

# Reuse the same offline runner and pinned TimescaleDB fixture, but a fresh
# independent database for admin-avatar coverage after the previous journey.
# No existing service DB is reused; the app role stays non-superuser.
for c in "$pg" "$runner"; do
  [[ "$(docker inspect --format '{{index .Config.Labels "lab.fixture"}}' "$c")" == "$label" ]]
done
docker exec --user postgres "$pg" psql -X -v ON_ERROR_STOP=1 -U postgres -d postgres \
  -c 'CREATE DATABASE lab_acceptance OWNER lab_app'
docker exec --user postgres "$pg" psql -X -v ON_ERROR_STOP=1 -U postgres -d lab_acceptance \
  -c 'CREATE EXTENSION IF NOT EXISTS timescaledb' \
  -c 'REVOKE ALL ON DATABASE lab_acceptance FROM PUBLIC' \
  -c 'GRANT CONNECT, TEMPORARY ON DATABASE lab_acceptance TO lab_app'
# TimescaleDB's template can already contain the extension. Verify the exact
# pinned fixture version either way before starting the HTTP acceptance test.
[[ "$(docker exec --user postgres "$pg" psql -X -At -v ON_ERROR_STOP=1 -U postgres -d lab_acceptance -c "SELECT extversion FROM pg_extension WHERE extname = 'timescaledb'")" == '2.29.1' ]]
docker exec "$runner" sh -ec '
  IFS= read -r pw < /proof
  test "${#pw}" -eq 48
  case "$pw" in *[!0-9a-f]*) exit 1;; esac
  export LAB_E2E_EPHEMERAL=1
  export DATABASE_URL="postgresql://lab_app:$pw@127.0.0.1:5432/lab_acceptance"
  unset pw
  exec python3 -B /repo/backend/tests/admin_avatar_e2e.py /usr/local/bin/lab-resource-manager
'

# Separate acceptance DB for the existing POSIX administrator and UTC term policy.
# This is still the exact same disposable, network-none PR fixture.
for c in "$pg" "$runner"; do
  [[ "$(docker inspect --format '{{index .Config.Labels "lab.fixture"}}' "$c")" == "$label" ]]
done
docker exec --user postgres "$pg" psql -X -v ON_ERROR_STOP=1 -U postgres -d postgres \
  -c 'CREATE DATABASE lab_posix_acceptance OWNER lab_app'
docker exec --user postgres "$pg" psql -X -v ON_ERROR_STOP=1 -U postgres -d lab_posix_acceptance \
  -c 'CREATE EXTENSION IF NOT EXISTS timescaledb' \
  -c 'REVOKE ALL ON DATABASE lab_posix_acceptance FROM PUBLIC' \
  -c 'GRANT CONNECT, TEMPORARY ON DATABASE lab_posix_acceptance TO lab_app'
[[ "$(docker exec --user postgres "$pg" psql -X -At -v ON_ERROR_STOP=1 -U postgres -d lab_posix_acceptance -c "SELECT extversion FROM pg_extension WHERE extname = 'timescaledb'")" == '2.29.1' ]]
docker exec "$runner" sh -ec '
  IFS= read -r pw < /proof
  test "${#pw}" -eq 48
  case "$pw" in *[!0-9a-f]*) exit 1;; esac
  export LAB_E2E_EPHEMERAL=1
  export DATABASE_URL="postgresql://lab_app:$pw@127.0.0.1:5432/lab_posix_acceptance"
  unset pw
  exec python3 -B /repo/backend/tests/posix_admin_grants_e2e.py /usr/local/bin/lab-resource-manager
'
