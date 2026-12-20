#!/usr/bin/env bash
# Run the released Compose entry point on a fresh project, with synthetic data only.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
fixture="$(mktemp -d "${RUNNER_TEMP:-/tmp}/lab-docker-smoke.XXXXXXXX")"
export LAB_IMAGE="${LAB_IMAGE:-kenvix/lab-resource-manager:latest}"
export LAB_HTTP_PORT=18080 PUBLIC_ORIGIN=http://127.0.0.1:18080 PUBLIC_BASE_PATH=/ PUBLIC_SITES='[]' LAB_COOKIE_SECURE=false
project="lab-smoke-${GITHUB_RUN_ID:-0}-${GITHUB_RUN_ATTEMPT:-0}-$$"
capture=
target=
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

# Exercise email verification only in this disposable PR project.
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

# SQL evidence is only against the same disposable project as the fixture SMTP.
postgres=
if [[ -n "$capture" ]]; then
  postgres="$("${compose[@]}" ps -q postgres)"
  [[ "$postgres" =~ ^[a-f0-9]{12,64}$ ]]
  test "$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' "$postgres")" = "$project"
  test "$(docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}}' "$postgres")" = postgres
fi
python3 - "$fixture/.secrets/bootstrap-token" "$PUBLIC_ORIGIN" "$capture" "$postgres" "$target" <<'PY'
from concurrent.futures import ThreadPoolExecutor
import email
import email.policy
import http.cookiejar
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
import uuid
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
    def captured_mail():
        message = subprocess.check_output(["docker","exec",capture,"/usr/local/bin/node","-e",
            "fetch('http://127.0.0.1:32188/next').then(async r=>{if(!r.ok) throw Error('synthetic mail missing'); process.stdout.write(await r.text())}).catch(()=>process.exit(2))"],timeout=8)
        parsed = email.message_from_bytes(message,policy=email.policy.default)
        return parsed.get_body(preferencelist=("plain",)).get_content() if parsed.is_multipart() else parsed.get_content()

    def anonymous():
        return urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def expect_422(path, payload):
        try:
            api(path,payload,opener=anonymous())
        except urllib.error.HTTPError as exc:
            assert exc.code == 422, (path, exc.code)
        else:
            raise AssertionError(f"{path}: expected HTTP 422 for the synthetic negative case")

    assert api("/me/email",{"email":"qa-verified@example.invalid"})["ok"] is True
    signed=re.search(r"#verify_email=([a-f0-9]{146,2048})",captured_mail()).group(1)
    assert api("/auth/verify-email",{"token":signed},opener=anonymous())["ok"] is True
    assert api("/me")["email"]=="qa-verified@example.invalid"
    expect_422("/auth/verify-email", {"token":signed})
    print("PASS: real isolated SMTP and anonymous portal email confirmation; explicit replay rejected.")

    def fixture_sql(statement):
        command = 'export PGPASSWORD="$(cat /run/secrets/pg_root_password)"; exec psql -XqAt -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d lab -c "$1"'
        return subprocess.check_output(["docker","exec",sys.argv[4],"sh","-ec",command,"sh",statement],
                                       timeout=8,encoding="utf-8").strip()

    api("/admin/settings",{"invite_email_policy":"before"},method="PATCH")
    department = api("/admin/departments",{"name":"Synthetic mail verification department"})["id"]
    lab = api("/admin/labs",{"name":"Synthetic mail verification group","department_id":department})["id"]
    invitation = api("/admin/invitations",{"department_id":department,"valid_days":2})
    invite_id = int(invitation["id"])
    mailbox = "invite-assertion@example.invalid"
    sequence_and_state = f"""SELECT json_build_array(
      (SELECT json_build_array(last_value,is_called) FROM applications_id_seq),
      (SELECT uses FROM invitations WHERE id={invite_id}),
      (SELECT count(*) FROM applications),
      (SELECT count(*) FROM service_tokens),
      (SELECT count(*) FROM service_application_emails))"""
    before = json.loads(fixture_sql(sequence_and_state))
    assert before[1:] == [0,0,0,0], "mail smoke must start from a fresh project"
    assert api("/public/invitations/email",{"token":invitation["token"],"email":mailbox},opener=anonymous())["ok"] is True
    link = re.search(r"#apply=([a-f0-9]{64})&proof=([a-f0-9]{146,2048})",captured_mail())
    assert link and link[1] == invitation["token"]
    assert json.loads(fixture_sql(sequence_and_state)) == before, "issuance created business/verification state or allocated application IDs"

    request = {"invite_token":link[1],"email_proof":link[2],"real_name":"Synthetic Applicant",
               "email":mailbox,"student_level":"graduate","lab_id":lab,"expires_on":None,
               "reason":"Synthetic mail verification fixture"}
    expect_422("/applications",dict(request,email="wrong-assertion@example.invalid"))
    expect_422("/auth/verify-email",{"token":link[2]})
    def submit(_):
        try:
            result = api("/applications",request,opener=anonymous())
        except urllib.error.HTTPError as exc:
            return exc.code
        assert result == {"ok":True,"status":"submitted"}
        return 200

    with ThreadPoolExecutor(max_workers=2) as runner:
        assert sorted(runner.map(submit,range(2))) == [200,422]
    rows = json.loads(fixture_sql(f"""SELECT json_build_array(
      (SELECT uses FROM invitations WHERE id={invite_id}),
      (SELECT count(*) FROM applications),
      (SELECT min(id) FROM applications WHERE invitation_id={invite_id}
         AND lower(snapshot->>'email')='invite-assertion@example.invalid'
         AND email_confirmation_issued_at IS NOT NULL))"""))
    assert rows[:2] == [1,1] and isinstance(rows[2],int)
    assert api(f"/admin/applications/{rows[2]}/reject",{"reason":"Synthetic replay control"})["ok"] is True
    expect_422("/applications",request)
    assert fixture_sql(f"SELECT status FROM applications WHERE id={rows[2]}") == "rejected"
    final = json.loads(fixture_sql(sequence_and_state))
    assert final[1:] == [1,1,0,0], "a second application or verification row was written"
    print("PASS: invite email issuance is datastore- and sequence-free; wrong email/purpose rejected, one concurrent application, rejected-application replay blocked.")


    # Protect the fixture from touching anything outside its verified disposable
    # API/PG containers. Real HTTP creates and deletes a single synthetic file.
    resource = int(api("/admin/resources",
       {"name":"Synthetic blob cleanup", "kind":"server", "department_ids":[department]})["id"])
    attach = urllib.request.Request(origin + f"/api/v1/resources/{resource}/attachments?name=cleanup.txt",
        data=b"synthetic attachment eligible for removal", method="POST",
        headers={"Content-Type":"application/octet-stream","Origin":origin})
    with browser.open(attach,timeout=8) as response:
        key=uuid.UUID(json.load(response)["id"])
    def file_present():
        command = 'test -f "${LAB_STORAGE_ROOT:-/var/lib/lab/blobs}/$1"'
        result=subprocess.run(["docker","exec",sys.argv[5],"sh","-ec",command,"sh",key.hex],
            timeout=8, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        assert result.returncode in (0,1), "fixture container storage path unavailable"
        return result.returncode == 0
    assert file_present(), "real attachment was not written to the isolated default file store"
    # The old oldest-20 scan stalled indefinitely behind rows whose store could
    # not open. Deliberately invalid synthetic store config, not a real secret.
    broken=int(fixture_sql("INSERT INTO service_stores(sealed) VALUES(decode('00','hex')) RETURNING id"))
    fixture_sql(f"""INSERT INTO service_gc(id,profile_id,created_at)
       SELECT gen_random_uuid(),{broken},now()-interval '1 day' FROM generate_series(1,24)""")
    assert api(f"/attachments/{key}",{},method="DELETE")=={"ok":True}
    # Only the QA runner checks completion, before the old 60s cadence.
    started=time.monotonic()
    while time.monotonic()-started<10:
        state=json.loads(fixture_sql(f"""SELECT json_build_array(
           (SELECT count(*) FROM service_gc WHERE profile_id={broken} AND attempts>0),
           NOT EXISTS(SELECT FROM service_gc WHERE id='{key}'::uuid))"""))
        if state == [24,True] and not file_present():
            break
        time.sleep(0.1)
    else:
        raise AssertionError("committed attachment delete did not drain past broken profiles")
    assert fixture_sql(f"SELECT count(*) FROM service_gc WHERE profile_id={broken}") == "24"
    print("PASS: committed HTTP attachment delete wakes durable GC, removes physical bytes promptly, and backs off faulty older stores without starvation.")

PY

if [[ -n "$capture" ]]; then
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
  bash "$root/e2e/timescale_runtime_gate.sh" "$root" "$project" "$("${compose[@]}" ps -q postgres)" "$("${compose[@]}" ps -q api)"
  bash "$root/e2e/provider_continuity.sh" "$root" "$project" "$("${compose[@]}" ps -q postgres)" "$expected"
  bash "$root/e2e/provider_payload_bytes.sh" "$root" "$project" "$("${compose[@]}" ps -q postgres)" "$expected"
fi
