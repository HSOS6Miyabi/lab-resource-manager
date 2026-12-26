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
if [[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_EVENT_NAME:-}" == pull_request ]]; then
  # Statistics are available solely in this disposable isolated test project.
  cat > "$fixture/pgstat-compose.yaml" <<'YAML'
services:
  postgres:
    command: ["postgres", "-c", "shared_preload_libraries=timescaledb,pg_stat_statements", "-c", "timescaledb.telemetry_level=off"]
YAML
  compose+=(-f "$fixture/pgstat-compose.yaml")
fi
expected="$(docker image inspect --format '{{.Id}}' "$LAB_IMAGE")"
docker run --rm --network none --read-only --user 0 --entrypoint /bin/sh "$expected" -ec '
  test -x /usr/local/bin/lab-directory-editor
  if command -v python || command -v python3; then exit 1; fi
  files=$(find / -xdev \( -name "*.py" -o -name "*.pyc" -o -name "*.pyo" -o -name "libpython*.so*" -o -name "__pycache__" \) -print -quit)
  test -z "$files"
'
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
python3 - "$fixture/.secrets/bootstrap-token" "$PUBLIC_ORIGIN" "$capture" "$postgres" "$target" "$root" <<'PY'
from concurrent.futures import ThreadPoolExecutor
import datetime as dt
import email
import email.policy
import http.cookiejar
import json
import os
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
# Ordinary avatar-policy settings must persist without affecting current login or other options.
original_options = api("/me/options")
original_resources = api("/me/resources?page=1&page_size=10")
assert original_options["avatar_policy"] == "none" and api("/me")["has_avatar"] is False
for mode in ("recommended", "required", "none"):
    api("/admin/settings/avatar-policy", {"avatar_policy": mode}, method="PATCH")
    current_options = api("/me/options")
    assert current_options == {**original_options, "avatar_policy": mode}
    assert api("/admin/settings")["avatar_policy"] == mode
    assert api("/me")["has_avatar"] is False
    resources = api("/me/resources?page=1&page_size=10")
    assert (resources["items"], resources["total"]) == (original_resources["items"], original_resources["total"])
try:
    api("/admin/settings/avatar-policy", {"avatar_policy": "invalid"}, method="PATCH")
except urllib.error.HTTPError as exc:
    assert exc.code == 422, exc.code
else:
    raise AssertionError("Invalid avatar policy accepted")
assert api("/me/options") == original_options
print("PASS: real isolated PostgreSQL avatar policy default, all three persistent settings, invalid value rejected, other options and established user unchanged.")

if sys.argv[3]:
    capture=sys.argv[3]
    try:
        api("/admin/settings",{"invite_email_policy":"required"},method="PATCH")
    except urllib.error.HTTPError as exc:
        assert exc.code == 422
    else:
        raise AssertionError("Required email verification needs SMTP")
    api("/admin/settings/smtp",{"host":"127.0.0.1","port":32187,"mode":"local_capture","from":"lab@example.invalid"},method="PUT")
    api("/admin/settings/notifications",{"email_verification":True},method="PUT")
    api("/admin/settings",{"invite_email_policy":"required"},method="PATCH")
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

    def fixture_sql(statement):
        command = 'export PGPASSWORD="$(cat /run/secrets/pg_root_password)"; exec psql -XqAt -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d lab -c "$1"'
        return subprocess.check_output(["docker","exec",sys.argv[4],"sh","-ec",command,"sh",statement],
                                       timeout=8,encoding="utf-8").strip()

    fixture_sql("UPDATE users SET require_verified_email=true WHERE username='imageqa'")
    pending = urllib.request.build_opener(urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    login = api("/auth/login", {"username":"qa@example.invalid","password":password}, opener=pending)
    assert login["verification_required"] and api("/me",opener=pending)["verification_required"]
    try:
        api("/me/resources",opener=pending)
    except urllib.error.HTTPError as exc:
        assert exc.code == 403
    else:
        raise AssertionError("Resources accessible before required email confirmation")
    assert api("/me/email",{"email":"qa-verified@example.invalid"},opener=pending)["ok"] is True
    signed=re.search(r"#verify_email=([a-f0-9]{146,2048})",captured_mail()).group(1)
    assert api("/auth/verify-email",{"token":signed},opener=anonymous())["ok"] is True
    assert api("/me")["email"]=="qa-verified@example.invalid"
    assert not api("/me",opener=pending)["verification_required"]
    assert "items" in api("/me/resources",opener=pending)
    api("/auth/logout",{},opener=pending)
    fixture_sql("UPDATE users SET require_verified_email=false WHERE username='imageqa'")
    expect_422("/auth/verify-email", {"token":signed})
    print("PASS: real isolated SMTP and anonymous portal email confirmation; explicit replay rejected.")

    def check_email_alias():
        address = "qa-verified@example.invalid"
        isolated = urllib.request.build_opener(urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        assert fixture_sql("UPDATE users SET email_verified=false WHERE username='imageqa' RETURNING email_verified") == "f"
        try:
            signed_in = api("/auth/login", {"username":address.upper(), "password":password}, opener=isolated)
            assert signed_in["username"]=="imageqa" and not signed_in["email_verified"]
            api("/auth/logout", {}, opener=isolated)
            fixture_sql("UPDATE users SET directory_contact_only=true WHERE username='imageqa'")
            try:
                api("/auth/login", {"username":address, "password":password}, opener=isolated)
            except urllib.error.HTTPError as exc:
                assert exc.code==401
            else:
                raise AssertionError("Shared address accepted")
        finally:
            fixture_sql("UPDATE users SET directory_contact_only=false,email_verified=true WHERE username='imageqa'")

    check_email_alias()

    def imageqa_session_count():
        return int(fixture_sql("SELECT count(*) FROM sessions WHERE user_id=(SELECT id FROM users WHERE username='imageqa')"))

    def isolated_imageqa_login(remember_me, expected_seconds):
        isolated = urllib.request.build_opener(urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        payload = {"username":"imageqa", "password":password}
        if remember_me:
            payload["remember_me"] = True
        request = urllib.request.Request(origin + "/api/v1/auth/login", data=json.dumps(payload).encode(),
            headers={"Content-Type":"application/json", "Origin":origin})
        before = imageqa_session_count()
        with isolated.open(request, timeout=8) as response:
            assert json.load(response)["role"] == "admin"
            set_cookie = response.headers.get("Set-Cookie", "")
        max_age = re.search(r"(?:^|;\s*)Max-Age=(\d+)(?:;|$)", set_cookie)
        assert max_age and int(max_age.group(1)) == expected_seconds, "Unexpected session lifetime"
        assert imageqa_session_count() == before + 1
        seconds_left = float(fixture_sql("SELECT extract(epoch FROM (expires_at-statement_timestamp())) FROM sessions WHERE user_id=(SELECT id FROM users WHERE username='imageqa') ORDER BY expires_at DESC LIMIT 1"))
        assert expected_seconds - 10 <= seconds_left <= expected_seconds, (expected_seconds, seconds_left)
        assert api("/auth/logout", {}, method="POST", opener=isolated) == {"ok":True}
        assert imageqa_session_count() == before

    isolated_imageqa_login(False, 43200)
    isolated_imageqa_login(True, 2592000)
    print("PASS: isolated password logins set 12-hour and 30-day cookie/database expirations; logout removes each session.")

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


    # Validate the product endpoints and pg_stat_statements only in this new
    # fixture database, with synthetic resource/user/action input and no real logs.
    fixture_sql("CREATE EXTENSION IF NOT EXISTS pg_stat_statements")
    assert set(fixture_sql("SHOW shared_preload_libraries").replace(" ","").split(",")) == {"timescaledb","pg_stat_statements"}
    other_dept=int(api("/admin/departments",{"name":"Log range foreign department"})["id"])
    other_lab=int(api("/admin/labs",{"name":"Log range foreign group","department_id":other_dept})["id"])
    test_password=secrets.token_urlsafe(18)+"Qa8!"
    def log_user(username, dept, group=None, role="member"):
        payload={"username":username,"password":test_password,"real_name":username,
                 "email":username+"@example.invalid","department_id":dept,"role":role}
        if group is not None: payload["lab_id"]=group
        ident=int(api("/admin/users",payload)["id"])
        client=urllib.request.build_opener(urllib.request.ProxyHandler({}),
                       urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        api("/auth/login",{"username":username,"password":test_password},opener=client)
        return ident,client
    test_member, member_client=log_user("lograngeown",department,lab)
    other_member, foreign_client=log_user("lograngeother",other_dept,other_lab)
    _, local_department_client=log_user("lograngeadmin",department,role="department_admin")
    first_resource=int(api("/admin/resources",{"name":"Range Window Resource A",
        "kind":"application","department_ids":[department]})["id"])
    second_resource=int(api("/admin/resources",{"name":"Range Window Resource B",
        "kind":"application","department_ids":[other_dept]})["id"])
    anchor=dt.datetime.now(dt.timezone.utc).replace(microsecond=0)-dt.timedelta(days=8)
    latest=anchor+dt.timedelta(seconds=1)
    def stamp(value):
        # The API must normalize different UTC offsets to the same instants.
        return value.astimezone(dt.timezone(dt.timedelta(hours=8))).isoformat()
    fixture_sql(f"""UPDATE users SET resource_log_scope_since='{stamp(anchor-dt.timedelta(days=1))}'
        WHERE id IN ({test_member},{other_member});
        UPDATE resource_departments SET resource_log_associated_since='{stamp(anchor-dt.timedelta(days=1))}'
        WHERE resource_id IN ({first_resource},{second_resource})""")
    times=[anchor-dt.timedelta(seconds=1),anchor,latest,latest+dt.timedelta(seconds=1)]
    inserted=[]
    for index, moment in enumerate(times):
        who,res,dep,group=(other_member,second_resource,other_dept,other_lab) if index==2 else (test_member,first_resource,department,lab)
        inserted.append(int(fixture_sql(f"""INSERT INTO resource_login_events
          (recorded_at,occurred_at,first_occurred_at,user_id,username,user_department_id,user_lab_id,
           resource_id,resource_name,resource_kind,source,kind,result,service)
          SELECT '{stamp(moment-dt.timedelta(seconds=1))}','{stamp(moment)}',
           '{stamp(moment-dt.timedelta(seconds=1))}',u.id,u.username,{dep},{group},r.id,r.name,
           'application','sso_gate','authorization','allowed','oidc'
          FROM users u CROSS JOIN resources r WHERE u.id={who} AND r.id={res} RETURNING id""")))
    def log_view(path, filters, client=browser):
        return api(path+"?"+urllib.parse.urlencode(filters),opener=client)
    from_to={"filter.from":stamp(anchor),"filter.to":stamp(latest)}
    props={"filter.source":"oidc","filter.kind":"authorization","filter.result":"allowed",
           "sort":"occurred_at","order":"asc","q":"Range Window",**from_to}
    admin_logs="/admin/resource-login-logs"
    mine_logs="/me/resource-login-logs"
    # IDs of portal projections and positive resource receipts are separate
    # sequences and the existing UI ID filter searches both absolute values.
    default_read=log_view(admin_logs,{"filter.id":inserted[1],"filter.source":"oidc"})
    assert default_read["total"] == 0, "a historical OIDC receipt slipped into the seven-day default"
    assert dt.datetime.fromisoformat(default_read["time_range"]["from"]) > anchor
    public=log_view(admin_logs,props)
    assert public["total"] == 2 and [row["id"] for row in public["items"]]==inserted[1:3]
    assert log_view(admin_logs,dict(props,page=2,page_size=1))["items"][0]["id"]==inserted[2]
    local=log_view(admin_logs,props,local_department_client)
    assert local["total"]==1 and local["items"][0]["id"]==inserted[1]
    assert log_view(mine_logs,props,member_client)["total"]==1
    assert log_view(mine_logs,dict(props,**{"filter.resource_id":first_resource}),foreign_client)["total"] == 0
    # The same positive filter matches a normal resource receipt and also
    # the negative projection of a portal receipt without crossing viewer scopes.
    exact_positive=log_view(admin_logs,dict(props,**{"filter.id":inserted[1]}))
    assert exact_positive["total"]==1 and [row["id"] for row in exact_positive["items"]]==[inserted[1]]
    assert log_view(mine_logs,dict(props,**{"filter.id":inserted[1]}),foreign_client)["total"]==0
    portal_receipt=int(fixture_sql(f"""SELECT id FROM audit WHERE actor_id={test_member}
        AND action='auth.login' ORDER BY occurred_at DESC,id DESC LIMIT 1"""))
    portal_filters={"filter.id":portal_receipt,"filter.source":"portal","page":1,"page_size":1}
    exact_portal=log_view(mine_logs,portal_filters,member_client)
    assert exact_portal["total"]==1 and [row["id"] for row in exact_portal["items"]]==[-portal_receipt]
    assert log_view(mine_logs,dict(portal_filters,page=2),member_client)["total"]==1
    assert log_view(mine_logs,dict(portal_filters,page=2),member_client)["items"]==[]
    assert log_view(mine_logs,portal_filters,foreign_client)["total"]==0
    print("PASS: positive and projected negative receipt IDs retain exact filtering, viewer scope and pagination.")

    # Audit mirror preserves authorization and exact same UTC endpoint inclusion.
    ap={"filter.action":"app.check.allowed","filter.category":"gate","sort":"occurred_at","order":"desc",**from_to}
    audit=log_view("/admin/audit",ap)
    scoped_audit=log_view("/admin/audit",ap,local_department_client)
    assert audit["total"]==2 and scoped_audit["total"]==1
    assert [x["department_id"] for x in audit["items"]]==[other_dept,department]
    for path in ("/admin/audit",admin_logs,mine_logs):
        try:
            log_view(path,{"filter.from":stamp(latest),"filter.to":stamp(anchor)},
                     member_client if path==mine_logs else browser)
        except urllib.error.HTTPError as exc:
            assert exc.code==422
        else:
            raise AssertionError("backwards time range accepted: "+path)
    def stats():
        # Only numerical aggregates; never print the normalized statement or its params.
        return json.loads(fixture_sql("""SELECT json_build_array(coalesce(sum(calls),0)::bigint,
          round(coalesce(sum(total_exec_time),0)::numeric,3),
          coalesce(sum(shared_blks_hit+shared_blks_read),0)::bigint)
          FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database())
          AND userid=(SELECT oid FROM pg_roles WHERE rolname='lab_app')
          AND (query LIKE 'WITH viewer AS MATERIALIZED%history AS NOT MATERIALIZED%'
            OR (query LIKE 'WITH filtered AS MATERIALIZED%' AND query LIKE '%audit_history%'))"""))
    prior=stats()
    for _ in range(8):
        assert log_view(admin_logs,props)["total"]==2
        assert log_view("/admin/audit",ap)["total"]==2
    post=stats()
    assert post[0]-prior[0]==16
    print("PASS: UTC closed log boundaries, historical override, counts/paging and department/member isolation; fixture pgstat calls=%d exec_ms=%.3f buffers=%d"
          %(post[0]-prior[0],float(post[1])-float(prior[1]),post[2]-prior[2]))

    # Keep the precision sample outside both the earlier time range and its
    # fixed 16-query pg_stat_statements measurement. Use only this fixture's rows.
    minute=anchor.replace(second=0,microsecond=0)-dt.timedelta(minutes=2)
    end_second=minute+dt.timedelta(seconds=59)
    tail=end_second+dt.timedelta(microseconds=999999)
    precision_other,_=log_user("precisionother",department,lab)
    precision_resource=int(api("/admin/resources",{"name":"Precision Alternate Target",
        "kind":"application","department_ids":[department]})["id"])

    def precision_receipt(moment,who=test_member,res=first_resource,result="allowed"):
        assert who in (test_member,precision_other) and res in (first_resource,precision_resource)
        assert result in ("allowed","denied")
        receipt=int(fixture_sql(f"""INSERT INTO resource_login_events
          (recorded_at,occurred_at,first_occurred_at,user_id,username,user_department_id,user_lab_id,
           resource_id,resource_name,resource_kind,source,kind,result,service)
          SELECT '{stamp(moment-dt.timedelta(seconds=1))}','{stamp(moment)}',
           '{stamp(moment-dt.timedelta(seconds=1))}',u.id,u.username,{department},{lab},r.id,r.name,
           'application','sso_gate','authorization','{result}','oidc'
          FROM users u CROSS JOIN resources r WHERE u.id={who} AND r.id={res} RETURNING id"""))
        audit_id=int(fixture_sql(f"SELECT id FROM audit WHERE login_event_id={receipt}"))
        return receipt,audit_id

    on_minute=[precision_receipt(end_second+dt.timedelta(microseconds=delta))
               for delta in (0,1,999000,999500,999999)]
    precision_receipt(minute+dt.timedelta(minutes=1))  # next minute is excluded
    inside=end_second+dt.timedelta(microseconds=999500)
    precision_receipt(inside,who=precision_other)      # same time, wrong actor
    precision_receipt(inside,res=precision_resource) # same time, wrong target
    precision_receipt(inside,result="denied")        # same time, wrong result/action

    # These are the same filter fields the audit grid submits. The ISO bound
    # uses the UI's six-digit contract; compare actual receipt-backed audit IDs.
    audit_precision={"filter.from":stamp(minute),"filter.to":stamp(tail),
       "filter.actor_display":"lograngeown","filter.target_name":"Range Window Resource A",
       "filter.action_label":"应用授权检查通过","sort":"occurred_at","order":"asc"}
    audit_rows=log_view("/admin/audit",audit_precision)
    assert audit_rows["total"]==5 and [row["id"] for row in audit_rows["items"]]==[x[1] for x in on_minute]
    audit_tail=log_view("/admin/audit",dict(audit_precision,page=2,page_size=3))
    assert audit_tail["total"]==5 and [row["id"] for row in audit_tail["items"]]==[x[1] for x in on_minute[3:]]

    # Resource login does not expand a user-selected explicit second. The
    # exact instant remains inclusive but even the next microsecond is out.
    login_precision={"filter.from":stamp(minute),"filter.to":stamp(end_second),
       "filter.username":"lograngeown","filter.resource_id":first_resource,
       "filter.result":"allowed","sort":"occurred_at","order":"asc"}
    for endpoint,client in ((admin_logs,browser),(mine_logs,member_client)):
        exact=log_view(endpoint,login_precision,client)
        assert exact["total"]==1 and [row["id"] for row in exact["items"]]==[on_minute[0][0]]
    print("PASS: audit end minute preserves final PostgreSQL microseconds; resource login explicit second stays exact.")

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


    # Exercise the exact queue migration block against a preexisting legacy
    # relation with data. This shadows the app table in this psql transaction
    # only; the app never sees an intermediate schema and no fixture change
    # survives ROLLBACK.
    root=Path(sys.argv[6])
    repository_ddl=(root/"services/src/api/schema.sql").read_text()
    a=repository_ddl.index("ALTER TABLE service_gc ADD COLUMN IF NOT EXISTS next_attempt_at")
    b=repository_ddl.index("CREATE TABLE IF NOT EXISTS service_application_emails",a)
    queue_migration=repository_ddl[a:b]
    assert queue_migration.count("$service_gc_wake$")==2
    test_key=uuid.uuid4()
    preserved=json.loads(fixture_sql(f"""BEGIN;
      CREATE TEMP TABLE service_gc (id uuid PRIMARY KEY,profile_id bigint NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now());
      INSERT INTO service_gc(id,profile_id,created_at) VALUES ('{test_key}',{broken},'2020-01-01T00:00:00Z');
      {queue_migration}
      {queue_migration}
      SELECT json_build_array(id::text,profile_id,created_at='2020-01-01T00:00:00Z'::timestamptz,
        lease_token IS NULL, next_attempt_at<=now(),attempts,
        (SELECT count(*) FROM pg_trigger WHERE tgrelid='service_gc'::regclass
          AND tgname='service_gc_wake' AND NOT tgisinternal))
      FROM service_gc;
      ROLLBACK;"""))
    assert preserved==[str(test_key),broken,True,True,True,0,1]
    print("PASS: original queued object metadata survived actual additive SQL on PostgreSQL; immediate eligibility and repeated migration preserve one trigger.")

    if os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("GITHUB_EVENT_NAME") == "pull_request":
        # Only the authenticated synthetic admin and newly created fixture user.
        username = "passwordpolicyci"
        fixture_passwords = ["Aa9!" + secrets.token_urlsafe(18) for _ in range(3)]
        old_password, new_password, newest_password = fixture_passwords
        term = (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=90)).isoformat()
        policy_member = int(api("/admin/users", {"username":username,"real_name":"Synthetic Password Policy",
            "email":"passwordpolicyci@example.invalid","password":old_password,
            "department_id":department,"lab_id":lab,"expires_on":term})["id"])
        config = "/admin/settings/password-policy"
        member_policy = f"/admin/users/{policy_member}/password-policy"
        assert api(config)["password_max_age_days"] is None
        state = api(member_policy)
        assert state["policy_authority"] == "local" and state["password_force_change"] is False
        def policy_browser():
            return urllib.request.build_opener(urllib.request.ProxyHandler({}),
                urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        first, second, fresh = policy_browser(), policy_browser(), policy_browser()
        def policy_login(opener, password):
            result=api("/auth/login",{"username":username,"password":password},opener=opener)
            assert result["expires_on"] == term
            return result
        def expected_status(path, status, opener, code=None):
            try:
                api(path, opener=opener)
            except urllib.error.HTTPError as exc:
                assert exc.code == status
                if code is not None: assert json.load(exc)["error"]["code"] == code
            else:
                raise AssertionError("Synthetic password-policy response differed from expected status")
        for opener in (first, second):
            assert policy_login(opener, old_password)["password_change_required"] is False
            assert api("/me",opener=opener)["password_change_required"] is False
        api(member_policy,{"password_force_change":True,"password_age_override_days":None},method="PUT")
        state=policy_login(fresh, old_password)
        assert state["password_change_required"] is True and state["password_change_reason"] == "required"
        for opener in (first,second,fresh):
            assert api("/me",opener=opener)["password_change_reason"] == "required"
            expected_status("/me/resources",403,opener,"password_change_required")
        assert api("/me/password",{"current_password":old_password,"new_password":new_password},opener=fresh)["ok"]
        for opener in (first,second,fresh): expected_status("/me",401,opener)
        assert policy_login(first,new_password)["password_change_required"] is False
        assert api(member_policy)["password_force_change"] is False
        api(config,{"password_max_age_days":1},method="PUT")
        fixture_sql(f"UPDATE users SET password_last_changed_at=statement_timestamp()-interval '24 hours' WHERE id={policy_member} AND username='passwordpolicyci'")
        state=api("/me",opener=first)
        assert state["password_change_required"] is True and state["password_change_reason"] == "expired"
        assert state["password_expires_at"] and state["expires_on"] == term
        assert api("/me/password",{"current_password":new_password,"new_password":newest_password},opener=first)["ok"]
        assert policy_login(first,newest_password)["password_change_required"] is False
        api(member_policy,{"password_force_change":False,"password_age_override_days":0},method="PUT")
        assert api("/me",opener=first)["password_change_required"] is False
        fixture_sql(f"UPDATE users SET password_last_changed_at=statement_timestamp()-interval '24 hours' WHERE id={policy_member} AND username='passwordpolicyci'")
        assert api("/me",opener=first)["password_change_required"] is False
        api(config,{"password_max_age_days":None},method="PUT")
        assert api(f"/admin/users/{policy_member}")["expires_on"] == term
        print("PASS: actual portal synthetic local password policy, explicit force, current session state, verified self-change, prior sessions invalidated, age expiry, exemption and account term preserved.")

        # Same guarded PR-only Compose fixture. Keep normal and restricted
        # cookies in different browser jars and permit no production endpoint.
        expired = (dt.datetime.now(dt.timezone.utc).date() - dt.timedelta(days=1)).isoformat()
        fixture_sql(f"UPDATE users SET expires_on='{expired}', email_verified=true, student_level='graduate' WHERE id={policy_member} AND username='passwordpolicyci'")
        recovery, no_session = policy_browser(), policy_browser()
        def denied_post(path, payload, client):
            try:
                api(path, payload, opener=client)
            except urllib.error.HTTPError as exc:
                assert exc.code == 401, (path, exc.code)
            else:
                raise AssertionError(f"{path}: synthetic expired/invalid identity unexpectedly accepted")
        valid_input = {"username":username, "password":newest_password}
        denied_post("/auth/login", valid_input, no_session)
        denied_post("/account-term/login", {**valid_input,"password":"Synthetic-invalid-only"}, no_session)
        expected_status("/account-term/status", 401, no_session)
        expected_status("/account-term/renewals", 401, no_session)
        expected_status("/account-term/renewals", 401, browser)
        expected_status("/me", 401, first)
        existing = fixture_sql(f"SELECT count(*) FROM sessions WHERE user_id={policy_member}")
        assert api("/account-term/login", valid_input, opener=recovery) == {"expires_on":expired,"status":"expired"}
        assert api("/account-term/status", opener=recovery)["expires_on"] == expired
        assert fixture_sql(f"SELECT count(*) FROM sessions WHERE user_id={policy_member}") == existing
        for path in ["/me","/me/resources","/me/applications","/me/ssh-keys","/admin/users"]:
            expected_status(path, 401, recovery)
        # This is the existing guarded disposable CI DB. One own historic
        # approved/rejected record and one different synthetic owner demonstrate
        # the read-only endpoint without changing either account's actual term.
        own_approved = fixture_sql(f"""INSERT INTO applications(kind,owner_id,snapshot,status,decision_term,decided_at)
          VALUES('renewal',{policy_member},jsonb_build_object('expires_on','{expired}'),'approved',
          jsonb_build_object('expires_on',NULL::text),now()) RETURNING id""")
        own_rejected = fixture_sql(f"""INSERT INTO applications(kind,owner_id,snapshot,status,decided_at)
          VALUES('renewal',{policy_member},jsonb_build_object('expires_on','{term}'),'rejected',now()) RETURNING id""")
        foreign_renewal = fixture_sql(f"""INSERT INTO applications(kind,owner_id,snapshot,status,decision_reason,decided_at)
          VALUES('renewal',{other_member},jsonb_build_object('expires_on','{term}'),'rejected','Synthetic foreign private reason',now()) RETURNING id""")
        history = api("/account-term/renewals", opener=recovery)
        assert history["pending"] is False
        assert [row["id"] for row in history["items"]] == [own_rejected,own_approved]
        assert all(set(row)=={"id","status","submitted_at","decided_at","requested_term_recorded","requested_expires_on","decision_term_recorded","decision_expires_on"} for row in history["items"])
        assert history["items"][0]["status"] == "rejected" and history["items"][0]["decision_term_recorded"] is False
        assert history["items"][1]["status"] == "approved" and history["items"][1]["decision_term_recorded"] is True
        assert history["items"][1]["decision_expires_on"] is None
        assert foreign_renewal not in [row["id"] for row in history["items"]]
        response = api("/account-term/renew", {"reason":"Synthetic term recovery","expires_on":term}, opener=recovery)
        assert response["status"] == "pending"
        history = api("/account-term/renewals", opener=recovery)
        assert history["pending"] is True
        assert [row["id"] for row in history["items"]] == [str(response["id"]),own_rejected,own_approved]
        assert history["items"][0]["status"] == "pending" and history["items"][0]["requested_expires_on"] == term
        assert history["items"][0]["decided_at"] is None
        # Even an older pending record remains authoritative when it is
        # outside the bounded recent list. These are disposable fixture rows.
        assert fixture_sql(f"""WITH inserted AS (
            INSERT INTO applications(kind,owner_id,snapshot,status,decided_at)
            SELECT 'renewal',{policy_member},jsonb_build_object('expires_on','{term}'),'rejected',now()
            FROM generate_series(1,21) RETURNING id
            ) SELECT count(*) FROM inserted""") == "21"
        bounded = api("/account-term/renewals", opener=recovery)
        assert bounded["pending"] is True and len(bounded["items"]) == 20
        assert all(row["status"] == "rejected" for row in bounded["items"])
        bounded_ids = [int(row["id"]) for row in bounded["items"]]
        assert bounded_ids == sorted(set(bounded_ids), reverse=True)
        assert fixture_sql(f"SELECT expires_on::text FROM users WHERE id={policy_member}") == expired
        assert api("/account-term/logout", {}, opener=recovery)["ok"]
        expected_status("/account-term/status", 401, recovery)
        expected_status("/account-term/renewals", 401, recovery)
        api(member_policy,{"password_force_change":True,"password_age_override_days":0},method="PUT")
        denied_post("/account-term/login", valid_input, no_session)
        api(member_policy,{"password_force_change":False,"password_age_override_days":0},method="PUT")
        assert api("/account-term/login", valid_input, opener=recovery)["status"] == "expired"
        fixture_sql(f"UPDATE users SET state='disabled' WHERE id={policy_member} AND username='passwordpolicyci'")
        expected_status("/account-term/status", 401, recovery)
        expected_status("/account-term/renewals", 401, recovery)
        denied_post("/account-term/login", valid_input, no_session)
        fixture_sql(f"UPDATE users SET state='active' WHERE id={policy_member} AND username='passwordpolicyci'")
        expected_status("/account-term/status", 401, recovery)
        print("PASS: isolated expired account recovery status/renewal, no normal session, sensitive routes denied, password policy and revocation preserved.")
        # A generation cannot be revived by setting an old date or old alias
        # back. Ordinary sessions remain governed by their existing policy.
        for first_value, restored_value in [
            (f"expires_on='{term}'", f"expires_on='{expired}'"),
            ("email='synthetic-changed@example.invalid'", "email='passwordpolicyci@example.invalid'"),
            ("password_force_change=true", "password_force_change=false"),
        ]:
            assert api("/account-term/login", valid_input, opener=recovery)["status"] == "expired"
            fixture_sql(f"UPDATE users SET {first_value} WHERE id={policy_member} AND username='passwordpolicyci'")
            expected_status("/account-term/status", 401, recovery)
            expected_status("/account-term/renewals", 401, recovery)
            fixture_sql(f"UPDATE users SET {restored_value} WHERE id={policy_member} AND username='passwordpolicyci'")
            expected_status("/account-term/status", 401, recovery)
            expected_status("/account-term/renewals", 401, recovery)
        print("PASS: isolated restricted generations stay revoked after restoration of the prior expiry, email, or force setting.")

# Exercise personal API keys, scoped automation and MCP against synthetic users.
automation_department = int(api("/admin/departments", {"name":"Synthetic automation department"})["id"])
automation_lab = int(api("/admin/labs", {"name":"Synthetic automation group", "department_id":automation_department})["id"])
automation_resource = int(api("/admin/resources", {"name":"Synthetic automation visible resource",
    "kind":"application", "department_ids":[automation_department]})["id"])
automation_password = secrets.token_urlsafe(18) + "Qa7!"
automation_member = api("/admin/users", {"username":"automationqa", "password":automation_password,
    "real_name":"Synthetic Automation Member", "email":"automationqa@example.invalid",
    "department_id":automation_department, "lab_id":automation_lab, "role":"member", "resource_ids":[automation_resource]})
member_browser = urllib.request.build_opener(urllib.request.ProxyHandler({}),
    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
member_session = api("/auth/login", {"username":"automationqa", "password":automation_password}, opener=member_browser)
assert member_session["role"] == "member" and api("/me", opener=member_browser)["username"] == "automationqa"

admin_key = api("/me/api-keys", {"name":"Synthetic automation admin", "days":2,
    "scopes":["resources", "applications", "reject"]})
assert admin_key["key"].startswith("lrm_") and len(admin_key["key"]) == 68
admin_key_rows = api("/me/api-keys")["items"]
assert any(row["id"] == admin_key["id"] and row["name"] == "Synthetic automation admin"
           and row["scopes"] == ["applications", "reject", "resources"] for row in admin_key_rows)
assert admin_key["key"] not in json.dumps(admin_key_rows) and all("key" not in row for row in admin_key_rows)

def bearer_api(path, secret, payload):
    request = urllib.request.Request(origin + "/api/v1" + path, data=json.dumps(payload).encode(), method="POST",
        headers={"Content-Type":"application/json", "Origin":origin, "Authorization":"Bearer " + secret})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=8) as response:
        return json.load(response)

def bearer_status(path, secret, payload, expected):
    try:
        bearer_api(path, secret, payload)
    except urllib.error.HTTPError as exc:
        assert exc.code == expected, (path, exc.code, expected)
    else:
        raise AssertionError(f"{path}: expected HTTP {expected}")

spec = api("/openapi.json")
assert spec["openapi"] == "3.1.0" and spec["components"]["securitySchemes"]["personalKey"]["scheme"] == "bearer"
assert {spec["paths"][f"/automation/{tool}"]["post"]["operationId"] for tool in
        ("resources", "applications", "approve", "reject")} == {"resources", "applications", "approve", "reject"}
admin_resources = bearer_api("/automation/resources", admin_key["key"], {"page":1, "page_size":10})
assert admin_resources == api("/me/resources?page=1&page_size=10")
initialized = bearer_api("/mcp", admin_key["key"], {"jsonrpc":"2.0", "id":1, "method":"initialize",
    "params":{"protocolVersion":"2025-11-25"}})
assert initialized["result"]["protocolVersion"] == "2025-11-25"
admin_tools = bearer_api("/mcp", admin_key["key"], {"jsonrpc":"2.0", "id":2, "method":"tools/list"})
assert {tool["name"] for tool in admin_tools["result"]["tools"]} == {"resources", "applications", "reject"}
resource_call = bearer_api("/mcp", admin_key["key"], {"jsonrpc":"2.0", "id":3, "method":"tools/call",
    "params":{"name":"resources", "arguments":{"page":1, "page_size":10}}})
assert resource_call["result"]["structuredContent"] == admin_resources

member_key = api("/me/api-keys", {"name":"Synthetic resource reader", "days":2, "scopes":["resources"]},
                 opener=member_browser)
assert member_key["key"].startswith("lrm_") and len(member_key["key"]) == 68
member_key_rows = api("/me/api-keys", opener=member_browser)["items"]
assert len(member_key_rows) == 1 and member_key_rows[0]["id"] == member_key["id"]
assert member_key["key"] not in json.dumps(member_key_rows) and all("key" not in row for row in member_key_rows)
member_resources = api("/me/resources?page=1&page_size=10", opener=member_browser)
assert member_resources["total"] >= 1 and any(item["id"] == automation_resource for item in member_resources["items"])
try:
    api("/me/api-keys", {"name":"Synthetic invalid admin scope", "days":2, "scopes":["applications"]},
        opener=member_browser)
except urllib.error.HTTPError as exc:
    assert exc.code == 403, exc.code
else:
    raise AssertionError("ordinary member issued an administrative API key")
assert bearer_api("/automation/resources", member_key["key"], {"page":1, "page_size":10}) == api(
    "/me/resources?page=1&page_size=10", opener=member_browser)
for denied_tool in ("applications", "approve", "reject"):
    bearer_status("/automation/" + denied_tool, member_key["key"], {"id":1, "reason":"Synthetic denied call"}, 403)
member_tools = bearer_api("/mcp", member_key["key"], {"jsonrpc":"2.0", "id":4, "method":"tools/list"})
assert [tool["name"] for tool in member_tools["result"]["tools"]] == ["resources"]
member_denied = bearer_api("/mcp", member_key["key"], {"jsonrpc":"2.0", "id":5, "method":"tools/call",
    "params":{"name":"applications", "arguments":{}}})
assert member_denied["error"]["code"] == -32602 and member_denied["error"]["message"] == "Tool unavailable"

api("/admin/settings", {"invite_email_policy":"self"}, method="PATCH")
automation_invitation = api("/admin/invitations", {"department_id":automation_department, "valid_days":2})
application_payload = {"invite_token":automation_invitation["token"], "real_name":"Synthetic Automation Applicant",
    "email":"automation-applicant@example.invalid", "student_level":"graduate", "lab_id":automation_lab,
    "expires_on":None, "reason":"Synthetic API key approval test"}
anonymous_browser = urllib.request.build_opener(urllib.request.ProxyHandler({}))
assert api("/applications", application_payload, opener=anonymous_browser) == {"ok":True, "status":"submitted"}
approval_page = bearer_api("/automation/applications", admin_key["key"], {"page":1, "page_size":50})
matches = [row for row in approval_page["items"] if row.get("snapshot", {}).get("email") == application_payload["email"]]
assert approval_page["total"] >= 1 and len(matches) == 1 and matches[0]["status"] == "pending"
assert bearer_api("/automation/reject", admin_key["key"], {"id":matches[0]["id"],
    "reason":"Synthetic API key rejection"}) == {"ok":True}
after_rejection = bearer_api("/automation/applications", admin_key["key"], {"page":1, "page_size":50})
rejected = [row for row in after_rejection["items"] if row.get("snapshot", {}).get("email") == application_payload["email"]]
assert len(rejected) == 1 and rejected[0]["status"] == "rejected"

# Supplement the existing synthetic rejection with an approved application and
# normal scoped-administrator lifecycle. No production users or API keys.
scoped_password = secrets.token_urlsafe(18) + "Qa9!"
scoped_name = "automationscopedqa"
scoped_id = int(api("/admin/users", {"username":scoped_name, "password":scoped_password,
    "real_name":"Synthetic Automation Department Admin", "email":"automationscopedqa@example.invalid",
    "department_id":automation_department, "role":"department_admin"})["id"])
scoped_browser = urllib.request.build_opener(urllib.request.ProxyHandler({}),
    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
assert api("/auth/login", {"username":scoped_name, "password":scoped_password}, opener=scoped_browser)["role"] == "department_admin"
scoped_key = api("/me/api-keys", {"name":"Synthetic scoped approval", "days":2,
    "scopes":["resources", "applications", "approve"]}, opener=scoped_browser)
new_invitation = api("/admin/invitations", {"department_id":automation_department, "valid_days":2})
positive_payload = {**application_payload, "invite_token":new_invitation["token"],
    "real_name":"Synthetic Automation Approved Applicant", "email":"automation-approved@example.invalid"}
assert api("/applications", positive_payload, opener=anonymous_browser) == {"ok":True, "status":"submitted"}
scoped_page = bearer_api("/automation/applications", scoped_key["key"], {"page":1, "page_size":50})
positive_rows = [row for row in scoped_page["items"] if row.get("snapshot", {}).get("email") == positive_payload["email"]]
assert len(positive_rows) == 1 and positive_rows[0]["status"] == "pending"
positive_id = positive_rows[0]["id"]
approved_password = secrets.token_urlsafe(18) + "Qa8!"
approved = bearer_api("/automation/approve", scoped_key["key"], {"id":positive_id,
    "username":"automationapprovedqa", "password":approved_password, "resource_ids":[automation_resource]})
assert approved["id"] == positive_id and approved["status"] == "approved"
account = api("/admin/users/" + str(approved["user_id"]))
assert account["username"] == "automationapprovedqa" and account["department_id"] == automation_department
assert automation_resource in account["resource_ids"]
approved_rows = bearer_api("/automation/applications", scoped_key["key"], {"page":1, "page_size":50})["items"]
assert any(row["id"] == positive_id and row["status"] == "approved" for row in approved_rows)
assert api("/admin/users/" + str(scoped_id), {"role":"member"}, method="PATCH")["role"] == "member"
assert api("/auth/login", {"username":scoped_name, "password":scoped_password}, opener=scoped_browser)["role"] == "member"
assert all(row["id"] != scoped_key["id"] for row in api("/me/api-keys", opener=scoped_browser)["items"])
bearer_status("/automation/resources", scoped_key["key"], {"page":1}, 401)
# Verify the positive role-change lifecycle through the ordinary account UI/API.
new_member_key = api("/me/api-keys", {"name":"Synthetic after role change", "days":2,
    "scopes":["resources"]}, opener=scoped_browser)
assert bearer_api("/automation/resources", new_member_key["key"], {"page":1, "page_size":10}) == api(
    "/me/resources?page=1&page_size=10", opener=scoped_browser)
api("/me/api-keys/" + str(new_member_key["id"]), {}, method="DELETE", opener=scoped_browser)
print("PASS: synthetic scoped API-key approval, committed account/grant and approval state, normal role change and new member-key lifecycle.")

api("/me/api-keys/" + str(admin_key["id"]), {}, method="DELETE")
api("/me/api-keys/" + str(member_key["id"]), {}, method="DELETE", opener=member_browser)
assert all(row["id"] != admin_key["id"] for row in api("/me/api-keys")["items"])
assert api("/me/api-keys", opener=member_browser)["items"] == []
bearer_status("/automation/resources", admin_key["key"], {"page":1}, 401)
bearer_status("/automation/resources", member_key["key"], {"page":1}, 401)
print("PASS: personal key issuance/list/revocation, one-time key secrecy, member scope denial, resources parity, OpenAPI, MCP and API-key application rejection.")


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
  bash "$root/e2e/password_policy_native_gate.sh" "$root" "$project" "$("${compose[@]}" ps -q postgres)"
  bash "$root/e2e/provider_continuity.sh" "$root" "$project" "$("${compose[@]}" ps -q postgres)" "$expected"
  bash "$root/e2e/provider_payload_bytes.sh" "$root" "$project" "$("${compose[@]}" ps -q postgres)" "$expected"
fi
