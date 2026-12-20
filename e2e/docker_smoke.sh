#!/usr/bin/env bash
# Run the released Compose entry point on a fresh project, with synthetic data only.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
fixture="$(mktemp -d "${RUNNER_TEMP:-/tmp}/lab-docker-smoke.XXXXXXXX")"
export LAB_IMAGE="${LAB_IMAGE:-kenvix/lab-resource-manager:latest}"
export LAB_HTTP_PORT=18080 PUBLIC_ORIGIN=http://127.0.0.1:18080 PUBLIC_BASE_PATH=/ PUBLIC_SITES='[]' LAB_COOKIE_SECURE=false
project="lab-smoke-${GITHUB_RUN_ID:-0}-${GITHUB_RUN_ATTEMPT:-0}-$$"
capture=
compose=(docker compose --project-directory "$fixture" -p "$project" -f "$fixture/compose.yaml")

cleanup() {
  local rc=$?
  trap - EXIT
  if [[ "$capture" =~ ^[a-f0-9]{64}$ ]]; then docker rm -f "$capture" >/dev/null 2>&1 || true; fi
  if [[ -f "$fixture/compose.yaml" ]]; then
    if ((rc != 0)); then "${compose[@]}" ps --all || true; fi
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

# Test one actual email-verification flow only in this disposable PR project.
if [[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_EVENT_NAME:-}" == pull_request ]]; then
  target="$("${compose[@]}" ps -q api)"
  [[ "$target" =~ ^[a-f0-9]{12,64}$ ]]
  test "$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' "$target")" = "$project"
  capture="$(docker run -d --network "container:$target" --read-only --cap-drop ALL \
    --security-opt no-new-privileges --label "lab.smoke.project=$project" \
    --mount "type=bind,src=$root/e2e/proof_mail_capture.cjs,dst=/proof_mail_capture.cjs,readonly" \
    --entrypoint /usr/local/bin/node "$LAB_IMAGE" /proof_mail_capture.cjs)"
  [[ "$capture" =~ ^[a-f0-9]{64}$ ]]
  coproc LAB_PROOF_READY { exec docker logs --follow "$capture" 2>&1; }
  ready_pid="${LAB_PROOF_READY_PID:-}"
  ready_fd="${LAB_PROOF_READY[0]:-}"
  ready_line=
  if [[ -n "$ready_fd" ]]; then IFS= read -ru "$ready_fd" -t 10 ready_line || true; fi
  if [[ "$ready_pid" =~ ^[0-9]+$ ]]; then
    kill "$ready_pid" 2>/dev/null || true
    wait "$ready_pid" 2>/dev/null || true
  fi
  if [[ "$ready_line" != synthetic_mail_ready ]]; then
    printf '%s\n' 'Synthetic SMTP event listener did not become ready' >&2
    docker logs --tail 12 "$capture" 2>&1 || true
    exit 43
  fi
fi

python3 - "$fixture/.secrets/bootstrap-token" "$PUBLIC_ORIGIN" "$capture" <<'PY'
import email
import email.policy
import http.cookiejar
import json
from pathlib import Path
import re
import secrets
import subprocess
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

def api(path, data=None, method=None, opener=browser):
    params = {} if data is None else {
        "data":json.dumps(data).encode(), "headers":{"Content-Type":"application/json","Origin":origin}}
    request = urllib.request.Request(origin + "/api/v1" + path, method=method, **params)
    with opener.open(request, timeout=8) as res:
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
if sys.argv[3]:
    capture=sys.argv[3]
    api("/admin/settings/smtp",{"host":"127.0.0.1","port":32187,"mode":"local_capture","from":"lab@example.invalid"},method="PUT")
    api("/admin/settings/notifications",{"email_verification":True},method="PUT")
    assert api("/me/email",{"email":"qa-verified@example.invalid"})["ok"] is True
    message = subprocess.check_output(["docker","exec",capture,"/usr/local/bin/node","-e",
        "fetch('http://127.0.0.1:32188/next').then(async r=>{if(!r.ok) throw Error('synthetic mail missing'); process.stdout.write(await r.text())}).catch(()=>process.exit(2))"],timeout=8)
    parsed=email.message_from_bytes(message,policy=email.policy.default)
    text=parsed.get_body(preferencelist=("plain",)).get_content() if parsed.is_multipart() else parsed.get_content()
    signed=re.search(r"#verify_email=([a-f0-9]{146,2048})",text).group(1)
    anon=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    assert api("/auth/verify-email",{"token":signed},opener=anon)["ok"] is True
    assert api("/me")["email"]=="qa-verified@example.invalid"
    try:
        api("/auth/verify-email",{"token":signed},opener=anon)
    except urllib.error.HTTPError as e:
        assert e.code==422
    else:
        raise AssertionError("previous email proof reused")
    print("PASS: real isolated SMTP and anonymous portal email confirmation; explicit replay rejected.")

PY

if [[ -n "$capture" ]]; then
  postgres="$("${compose[@]}" ps -q postgres)"
  [[ "$postgres" =~ ^[a-f0-9]{12,64}$ ]]
  test "$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' "$postgres")" = "$project"
  test "$(docker exec -i "$postgres" sh -ec 'export PGPASSWORD="$(cat /run/secrets/pg_root_password)"; exec psql -XqAt -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d lab' <<'SQL_CHECK'
SELECT NOT EXISTS(SELECT 1 FROM service_tokens WHERE purpose<>'reset')
 AND NOT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public'
   AND ((table_name='applications' AND column_name='email_receipt')
      OR (table_name='service_application_emails' AND column_name IN ('digest','until'))));
SQL_CHECK
)" = t
  echo 'PASS: exact migrated database has no email assertion digest/nonce or disabled legacy verification columns.'
fi

# This supplemental check deliberately does not run on any publishing invocation.
if [[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_EVENT_NAME:-}" == pull_request ]]; then
  bash "$root/e2e/provider_continuity.sh" "$root" "$project" "$("${compose[@]}" ps -q postgres)" "$expected"
fi
