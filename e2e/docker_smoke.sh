#!/usr/bin/env bash
# Run the released Compose entry point on a fresh project, with synthetic data only.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
fixture="$(mktemp -d "${RUNNER_TEMP:-/tmp}/lab-docker-smoke.XXXXXXXX")"
export LAB_IMAGE="${LAB_IMAGE:-kenvix/lab-resource-manager:latest}"
export LAB_HTTP_PORT=18080 PUBLIC_ORIGIN=http://127.0.0.1:18080 PUBLIC_BASE_PATH=/ PUBLIC_SITES='[]' LAB_COOKIE_SECURE=false
project="lab-smoke-${GITHUB_RUN_ID:-0}-${GITHUB_RUN_ATTEMPT:-0}-$$"
compose=(docker compose --project-directory "$fixture" -p "$project" -f "$fixture/compose.yaml")

cleanup() {
  local rc=$?
  trap - EXIT
  if [[ -f "$fixture/compose.yaml" ]]; then
    if ((rc != 0)); then
      "${compose[@]}" ps --all || true
      # This namespace always contains disposable synthetic data.
      "${compose[@]}" logs --no-color --tail 50 api | grep -E 'Error:|DatabaseError|SQLSTATE' | head -20 || true
    fi
    "${compose[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
  fi
  rm -rf -- "$fixture"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cp "$root"/deploy/{compose.yaml,init.sh,pg-init.sh} "$fixture/"
sh "$fixture/init.sh" >/dev/null
expected="$(docker image inspect --format '{{.Id}}' "$LAB_IMAGE")"
"${compose[@]}" config --quiet
"${compose[@]}" pull postgres
"${compose[@]}" up -d --no-build --pull never --wait --wait-timeout 180
for service in api web; do
  cid="$("${compose[@]}" ps -q "$service")"
  test -n "$cid"
  test "$(docker inspect --format '{{.Image}}' "$cid")" = "$expected"
done

python3 - "$fixture/.secrets/bootstrap-token" "$PUBLIC_ORIGIN" <<'PY'
import http.cookiejar
import json
from pathlib import Path
import re
import secrets
import sys
import urllib.parse
import urllib.request

token = Path(sys.argv[1]).read_text().strip()
origin = sys.argv[2]
assert len(token) == 64 and urllib.parse.urlsplit(origin).hostname == "127.0.0.1"
browser = urllib.request.build_opener(urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

def get(path):
    with browser.open(origin + path, timeout=8) as res:
        return res.read(), res.headers.get_content_type()

def api(path, data=None):
    params = {} if data is None else {
        "data":json.dumps(data).encode(), "headers":{"Content-Type":"application/json","Origin":origin}}
    request = urllib.request.Request(origin + "/api/v1" + path, **params)
    with browser.open(request, timeout=8) as res:
        return json.load(res)

shell, kind = get("/")
assert kind == "text/html" and b'id="app"' in shell
bundle = re.search(rb'<script[^>]+src="(?:\./|/)?(assets/[^"]+\.js)"', shell)
assert bundle is not None, "web image did not serve a compiled bundle"
contents, kind = get("/" + bundle[1].decode("ascii"))
assert contents and kind in {"application/javascript", "text/javascript"}
assert api("/setup")["initialized"] is False
password = secrets.token_urlsafe(18) + "aB3!"
api("/setup", {"bootstrap_token":token, "username":"imageqa", "real_name":"Synthetic Container QA",
               "email":"qa@example.invalid", "password":password})
session = api("/auth/login", {"username":"imageqa", "password":password})
assert session["role"] == "admin" and api("/me")["username"] == "imageqa"
assert api("/setup")["initialized"] is True
print("PASS: PostgreSQL/API/Web boots; both services use tested image; gateway serves built SPA; setup, login, and authenticated reads work.")
PY

# This supplemental check deliberately does not run on any publishing invocation.
if [[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_EVENT_NAME:-}" == pull_request ]]; then
  bash "$root/e2e/provider_continuity.sh" "$root" "$project" "$("${compose[@]}" ps -q postgres)" "$expected"
  bash "$root/e2e/audit_actions.sh" "$root" "$project" "$("${compose[@]}" ps -q postgres)"
  "${compose[@]}" stop -t 15 api
  bash "$root/e2e/audit_actions_perf.sh" "$root" "$project" "$("${compose[@]}" ps -q postgres)"
fi
