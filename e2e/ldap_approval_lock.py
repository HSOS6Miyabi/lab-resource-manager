"""Diagnostic only: genuine HTTPS not required for loopback portal; LDAP TLS is strict.
The private test endpoint delays then closes before LDAP bind completion. It changes no directory.
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import http.cookiejar
import json
import os
import re
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

def gate():
    release = threading.Event()
    signal.signal(signal.SIGUSR1, lambda *_: release.set())
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain("/qa/server.pem", "/qa/server.key")
    with socket.socket() as listener:
        listener.bind(("0.0.0.0", 1636))  # Container internal network; no published port.
        listener.listen(1)
        listener.settimeout(300)
        Path("/tmp/listening").touch()
        sock, _ = listener.accept()
        with sock:
            sock.settimeout(4)
            with tls.wrap_socket(sock, server_side=True):
                Path("/tmp/tls-accepted").touch()
                # Do not read or log the LDAP request, identities or credentials.
                if not release.wait(9):
                    raise RuntimeError("diagnostic fixture was not released")

def journey(work, project, image):
    if not (work.name.startswith("lab-ldap-lock-qa.") and
            re.fullmatch(r"lab-ldap-lock-qa-[0-9-]+", project) and
            re.fullmatch(r"sha256:[0-9a-f]{64}", image)):
        raise ValueError("refuse non-disposable project")
    compose = ["docker", "compose", "--project-directory", str(work), "-p", project,
               "-f", str(work/"compose.yaml"), "-f", str(work/"compose.lock.yaml")]
    origin = "http://127.0.0.1:18097"

    def command(*args, env=None, timeout=6):
        return subprocess.check_output((*compose, *args), env=env, timeout=timeout, text=True).strip()

    def client():
        return urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                           urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def call(agent, method, path, body=None, status=200):
        request = urllib.request.Request(origin+"/api/v1"+path, method=method,
                    data=None if body is None else json.dumps(body).encode(), headers={
                        "Origin":origin, "Content-Type":"application/json",
                    })
        try:
            with agent.open(request, timeout=18) as res:
                result, actual = json.load(res),res.status
        except urllib.error.HTTPError as err:
            with err:
                result, actual = json.load(err),err.code
        assert actual == status, (method, path, actual, status)
        return result

    def sql(query):
        return command("exec","-T","postgres","sh","-ec",
            'export PGPASSWORD="$(cat /run/secrets/db_password)"; '
            'exec psql -XqAt -v ON_ERROR_STOP=1 -h 127.0.0.1 -U lab_app -d lab -c "$1"', "sh", query)

    def wait_for(predicate, message, seconds):
        end = time.monotonic()+seconds
        while time.monotonic() < end:
            if predicate():
                return
            time.sleep(.12)
        raise AssertionError(message)

    def owned(service):
        cid = command("ps","-q",service)
        assert re.fullmatch(r"[0-9a-f]{64}",cid), "no exact fixture container"
        template = ('{{index .Config.Labels "com.docker.compose.project"}}/'
                    '{{index .Config.Labels "com.docker.compose.service"}}/{{.Image}}')
        assert subprocess.check_output(("docker","inspect","--format",template,cid),
            timeout=4,text=True).strip() == f"{project}/{service}/{image}"
        return cid

    ldap = owned("slow-ldap")
    pw = secrets.token_urlsafe(22)+"Aa9!"
    boot = (work/".secrets/bootstrap-token").read_text().strip()
    assert re.fullmatch(r"[0-9a-f]{64}",boot)
    root, alice, bob, anonymous = (client() for _ in range(4))
    assert not call(root,"GET","/setup")["initialized"]
    call(root,"POST","/setup",dict(bootstrap_token=boot,username="lockowner",password=pw,
                                   real_name="Synthetic Owner",email="lockowner@example.invalid"))
    assert call(root,"POST","/auth/login",dict(username="lockowner",password=pw))["role"]=="admin"
    call(root,"PATCH","/admin/settings",{"invite_email_policy":"self"})
    dep_a,dep_b = (int(call(root,"POST","/admin/departments",{"name":name})["id"])
                  for name in ["Synthetic approval A","Synthetic grants B"])
    lab_a = int(call(root,"POST","/admin/labs",{"name":"Synthetic A Lab","department_id":dep_a})["id"])

    def add(name, department, role):
        return int(call(root,"POST","/admin/users",dict(username=name,password=pw,role=role,
            real_name=name,email=name+"@example.invalid",department_id=department))["id"])

    add("lockadmina",dep_a,"department_admin"); add("lockadminb",dep_b,"department_admin")
    member_b = add("lockmemberb",dep_b,"member")
    for actor,name in [(alice,"lockadmina"),(bob,"lockadminb")]:
        assert call(actor,"POST","/auth/login",dict(username=name,password=pw))["role"]=="department_admin"
    resource_b = int(call(root,"POST","/admin/resources",dict(name="Synthetic B Server",
                     kind="server",department_ids=[dep_b]))["id"])
    invite = call(root,"POST","/admin/invitations",{"department_id":dep_a,"valid_days":2})
    assert call(anonymous,"POST","/applications",dict(invite_token=invite["token"],
        real_name="Synthetic Slow Directory",email="locknew@example.invalid", student_level="graduate",
        lab_id=lab_a,expires_on=None,reason="Synthetic directory delay"))["status"] == "submitted"
    app = int(sql(f"SELECT id FROM applications WHERE department_id={dep_a} AND status='pending'"))
    # Match the existing automatic directory route's requirement, with a disposable synthetic GID.
    assert sql("INSERT INTO directory_groups(gid_number,name,provenance) "
               "VALUES(5210,'users','imported') RETURNING gid_number")=="5210"
    approval=f"/admin/applications/{app}/approve"
    defaults=f"/admin/applications/{app}/defaults"
    grants=f"/admin/users/{member_b}/grants"
    assert call(bob,"GET",defaults,status=404)["error"]["code"]=="not_found"
    assert len(call(alice,"GET",defaults)["username"])>0
    assert call(bob,"PUT",grants,{"resource_ids":[]})["ok"]

    env={**os.environ,"LAB_LOCK_TEST_LIFECYCLE":"enabled"}
    command("up","-d","--no-deps","--no-build","--pull","never","--force-recreate",
            "--wait","--wait-timeout","90","api","web",env=env,timeout=110)
    owned("api"); owned("web")
    assert owned("slow-ldap")==ldap
    assert call(alice,"GET","/me")["username"]=="lockadmina"
    assert call(bob,"GET","/me")["username"]=="lockadminb"

    # Relation between the exact waiter and holder, not inference from durations.
    blocking = """SELECT EXISTS(
      SELECT 1 FROM pg_locks w JOIN pg_locks h
       ON w.locktype=h.locktype AND w.database=h.database
          AND w.classid=h.classid AND w.objid=h.objid AND w.objsubid=h.objsubid
      WHERE w.locktype='advisory' AND w.database=(SELECT oid FROM pg_database WHERE datname=current_database())
        AND w.classid=0 AND w.objid=6810379 AND w.objsubid=1 AND NOT w.granted AND h.granted
        AND h.pid=ANY(pg_blocking_pids(w.pid)))"""
    state = f"""SELECT json_build_array(
        (SELECT status FROM applications WHERE id={app}),
        (SELECT count(*) FROM users WHERE username='locknew'),
        (SELECT count(*) FROM audit WHERE action='application.approved' AND target='{app}'),
        (SELECT count(*) FROM user_grants WHERE user_id={member_b} AND resource_id={resource_b}))"""
    def snapshot():
        return json.loads(sql(state))

    assert snapshot()==["pending",0,0,0]
    with ThreadPoolExecutor(max_workers=2) as pool:
        a=pool.submit(call,alice,"POST",approval,{"username":"locknew","password":pw},502)
        try:
            def tls_accepted():
                check=subprocess.run((*compose,"exec","-T","slow-ldap","test","-f","/tmp/tls-accepted"),
                                     timeout=3, check=False, stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                return check.returncode==0
            wait_for(tls_accepted,"the real portal did not complete the fixture TLS handshake",8)
            b=pool.submit(call,bob,"PUT",grants,{"resource_ids":[resource_b]})
            wait_for(lambda:sql(blocking)=="t","no shared authorization lock blocked for the separate department",5)
            assert not a.done() and not b.done(), "observed no simultaneous live waiter"
            assert snapshot()==["pending",0,0,0], "incomplete operation became visible"
            print("PASS: the A-approval completed certificate-checked TLS; PostgreSQL proves it blocks the authorized B grant on the same advisory lock.",flush=True)
        finally:
            subprocess.run(("docker","kill","--signal","USR1",ldap),timeout=4,check=False,
                           stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        assert a.result(timeout=16)["error"]["code"]=="directory"
        assert b.result(timeout=8)["ok"]
    assert snapshot()==["pending",0,0,1], "LDAP-failed approval did not roll back, or B grant failed to commit"
    print("PASS: upstream LDAPS failure produced the real directory 502; A stayed pending without account or approval audit, while B committed exactly its own grant.",flush=True)

if __name__ == "__main__":
    if sys.argv[1:] == ["tls"]:
        gate()
    else:
        journey(Path(sys.argv[1]).resolve(),sys.argv[2],sys.argv[3])
