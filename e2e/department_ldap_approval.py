"""Native private LDAP fixture: verified TLS failure, then actual LDAP/Samba create and readback."""
from concurrent.futures import ThreadPoolExecutor
import datetime as dt
from pathlib import Path
import http.cookiejar
import json
import os
import tempfile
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
import urllib.parse
import urllib.request

def gate():
    release = threading.Event()
    terminate = threading.Event()
    signal.signal(signal.SIGUSR1, lambda *_: release.set())
    signal.signal(signal.SIGTERM, lambda *_: (release.set(), terminate.set()))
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
                if not release.wait(11):
                    raise RuntimeError("diagnostic fixture was not released")
    if not terminate.is_set():
        serve_real_ldap(terminate)

def serve_real_ldap(stop):
    import ldap
    base = "dc=fixture,dc=invalid"
    root = "cn=fixture-root," + base
    editor = "cn=editor,dc=directory-editor"
    pw = secrets.token_urlsafe(24)
    uri = "ldaps://slow-ldap:1637"
    with tempfile.TemporaryDirectory(prefix="dept-qa-ldap-", dir="/tmp") as directory:
        path = Path(directory)
        (path/"db").mkdir()
        cfg = path/"slapd.conf"
        # Normal upstream schemas. Only the synthetic Apple names used by the
        # portal are provided locally; no schema or access rule is installed.
        cfg.write_text("\n".join([
          *[f"include /etc/ldap/schema/{name}.schema" for name in
            ("core", "cosine", "inetorgperson", "nis")],
          "include /usr/share/doc/samba/examples/LDAP/samba.schema",
          "attributetype ( 1.3.6.1.4.1.55555.42.1 NAME 'apple-generateduid' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 SINGLE-VALUE )",
          "attributetype ( 1.3.6.1.4.1.55555.42.2 NAME 'authAuthority' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
          "objectclass ( 1.3.6.1.4.1.55555.42.3 NAME 'apple-user' SUP top AUXILIARY MAY ( apple-generateduid $ authAuthority ) )",
          "attributetype ( 1.3.6.1.4.1.24552.500.1.1.1.13 NAME 'sshPublicKey' EQUALITY octetStringMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.40 )",
          "objectclass ( 1.3.6.1.4.1.24552.500.1.2.0 NAME 'ldapPublicKey' SUP top AUXILIARY MAY sshPublicKey )",
          f"pidfile {path}/pid", f"argsfile {path}/args",
          "modulepath /usr/lib/ldap", "moduleload back_mdb", "moduleload back_null", "moduleload smbk5pwd",
          "TLSCertificateFile /qa/server.pem", "TLSCertificateKeyFile /qa/server.key",
          "TLSCACertificateFile /qa/ca.pem", "TLSProtocolMin 3.3", "security simple_bind=128",
          "database mdb", f"suffix {base}", f"rootdn {root}", f"rootpw {pw}",
          "maxsize 33554432", f"directory {path}/db",
          f'access to attrs=userPassword by dn.exact="{editor}" write by self write by anonymous auth by * none',
          "access to attrs=sambaNTPassword,sambaLMPassword by * none",
          f'access to * by dn.exact="{editor}" write by self read by * none',
          "overlay smbk5pwd", "smbk5pwd-enable samba", "smbk5pwd-enable shadow",
          "database null", 'suffix "dc=directory-editor"', f'rootdn "{editor}"',
          "rootpw "+Path("/qa/editor").read_text().strip(), "access to * by * none", ""
        ]))
        cfg.chmod(0o600)
        child = subprocess.Popen(["/usr/sbin/slapd","-d","0","-f",str(cfg),"-h","ldaps://0.0.0.0:1637/"],
                                 stdout=subprocess.DEVNULL)
        try:
            ldap.set_option(ldap.OPT_X_TLS_CACERTFILE, "/qa/ca.pem")
            ldap.set_option(ldap.OPT_X_TLS_REQUIRE_CERT, ldap.OPT_X_TLS_DEMAND)
            conn = ldap.initialize(uri)
            conn.protocol_version=ldap.VERSION3
            conn.network_timeout=1
            for _ in range(40):
                if child.poll() is not None:
                    raise RuntimeError("synthetic slapd did not start")
                try:
                    conn.simple_bind_s(root,pw)
                    break
                except ldap.SERVER_DOWN:
                    time.sleep(.1)
            else:
                raise RuntimeError("certificate-checked synthetic slapd was not ready")
            def add(dn, **attrs):
                conn.add_s(dn,[(k,[v.encode() for v in vals]) for k,vals in attrs.items()])
            add(base,objectClass=["domain"],dc=["fixture"])
            for name in ("users","groups"):
                add(f"cn={name},{base}",objectClass=["organizationalRole"],cn=[name])
            add(f"cn=users,cn=groups,{base}",objectClass=["posixGroup","sambaGroupMapping"],
                cn=["users"],gidNumber=["5210"],sambaSID=["S-1-5-21-111-222-333-513"],sambaGroupType=["2"])
            def check_password_fields():
                for account in ("locknew", "locknewb"):
                    result = conn.search_s(f"uid={account},cn=users,{base}", ldap.SCOPE_BASE,
                        "(&(userPassword=*)(sambaNTPassword=*)(sambaPwdLastSet=*)(shadowLastChange=*))", ["1.1"])
                    assert len(result)==1 and not result[0][1]
            Path("/tmp/real-ldap-ready").touch()
            reset_request = Path("/tmp/ppolicy-force-reset")
            while not stop.wait(.1):
                if Path("/tmp/verify-provisioning").exists() and not Path("/tmp/provisioning-ok").exists():
                    check_password_fields()
                    Path("/tmp/provisioning-ok").touch()
                if reset_request.exists():
                    check_password_fields()
                    conn.unbind_s()
                    username, reset_password = reset_request.read_text().splitlines()
                    # Keep the same database. Activate mandatory changes only after
                    # provisioning and the ordinary owner password change.
                    child.terminate()
                    child.wait(timeout=5)
                    cfg.write_text(cfg.read_text().replace("moduleload smbk5pwd", "moduleload ppolicy")
                        .replace("overlay smbk5pwd\nsmbk5pwd-enable samba\nsmbk5pwd-enable shadow",
                                 f"overlay ppolicy\nppolicy_default cn=policy,{base}\nppolicy_hash_cleartext"))
                    child = subprocess.Popen(child.args,stdout=subprocess.DEVNULL)
                    conn = ldap.initialize(uri)
                    conn.protocol_version = ldap.VERSION3
                    conn.network_timeout = 1
                    for _ in range(60):
                        try:
                            conn.simple_bind_s(root,pw)
                            break
                        except ldap.SERVER_DOWN:
                            time.sleep(.1)
                    else:
                        raise RuntimeError("policy directory did not start")
                    add(f"cn=policy,{base}",objectClass=["organizationalRole","pwdPolicy"],cn=["policy"],
                        pwdAttribute=["userPassword"],pwdAllowUserChange=["TRUE"],pwdSafeModify=["TRUE"],
                        pwdMustChange=["TRUE"],pwdMaxAge=["0"],pwdMinAge=["0"],pwdMinLength=["12"],
                        pwdGraceAuthNLimit=["0"])
                    conn.modify_s(f"uid={username},cn=users,{base}",[
                        (ldap.MOD_REPLACE,"userPassword",[reset_password.encode()])
                    ])
                    conn.unbind_s()
                    Path("/tmp/ppolicy-force-reset-done").touch()
                    stop.wait(120)
                    break
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=2)

def verify_directory_term_offline(*, origin, project, call, sql, client,
                                  username, user_id, fixture_password):
    url = urllib.parse.urlsplit(origin)
    assert os.environ.get("GITHUB_ACTIONS") == "true"
    assert os.environ.get("GITHUB_EVENT_NAME") == "pull_request"
    assert (url.scheme, url.hostname, url.port) == ("http", "127.0.0.1", 18097)
    assert re.fullmatch(r"lab-dept-ldap-qa-[0-9-]+", project)
    assert username == "locknew" and type(user_id) is int and user_id > 0
    account = f"id={user_id} AND username='locknew' AND directory_managed AND password_hash IS NULL"
    assert sql(f"SELECT count(*) FROM users WHERE {account} AND state='active' AND expires_on IS NULL") == "1"
    proof = {"username": username, "password": fixture_password}
    normal, recovery = client(), client()
    def sessions():
        return sql(f"""SELECT json_build_array(
          (SELECT count(*) FROM sessions WHERE user_id={user_id}),
          (SELECT count(*) FROM portal_term_recovery_sessions WHERE user_id={user_id}))""")
    before = sessions()
    # The original approval fixture has LDAPS provisioning, not the normal
    # login UDS bridge. Never infer authentication from provisioning success.
    assert call(normal, "POST", "/auth/login", proof, status=503)["error"]["code"] == "directory_offline"
    call(recovery, "POST", "/account-term/login", proof, status=401)
    expired = (dt.datetime.now(dt.timezone.utc).date() - dt.timedelta(days=1)).isoformat()
    sql(f"UPDATE users SET expires_on=DATE '{expired}' WHERE {account}")
    call(normal, "POST", "/auth/login", proof, status=401)
    assert call(recovery, "POST", "/account-term/login", proof, status=503)["error"]["code"] == "directory_offline"
    call(recovery, "GET", "/account-term/status", status=401)
    call(recovery, "POST", "/account-term/renew",
         {"reason": "Synthetic offline non-mutation check", "expires_on": None}, status=401)
    assert sessions() == before
    assert sql(f"SELECT expires_on::text FROM users WHERE {account}") == expired
    print("PASS: isolated directory provisioning works, but without login authority neither normal nor restricted authentication creates a session.", flush=True)


def journey(work, project, image, ldap_image):
    if not (work.name.startswith("lab-dept-ldap-qa.") and
            re.fullmatch(r"lab-dept-ldap-qa-[0-9-]+", project) and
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

    def call(agent, method, path, body=None, status=200, *, key=None):
        request = urllib.request.Request(origin+"/api/v1"+path, method=method,
                    data=None if body is None else json.dumps(body).encode(), headers={
                        "Origin":origin, "Content-Type":"application/json",
                        **({"Authorization":"Bearer "+key} if key else {}),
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
        expected = ldap_image if service=="slow-ldap" else image
        assert subprocess.check_output(("docker","inspect","--format",template,cid),
            timeout=4,text=True).strip() == f"{project}/{service}/{expected}"
        return cid

    ldap = owned("slow-ldap")
    pw = secrets.token_urlsafe(22)+"Aa9!"
    boot = (work/".secrets/bootstrap-token").read_text().strip()
    assert re.fullmatch(r"[0-9a-f]{64}",boot)
    root, alice, alice2, bob, bob_revoke, anonymous = (client() for _ in range(6))
    assert not call(root,"GET","/setup")["initialized"]
    call(root,"POST","/setup",dict(bootstrap_token=boot,username="lockowner",password=pw,
                                   real_name="Synthetic Owner",email="lockowner@example.invalid"))
    assert call(root,"POST","/auth/login",dict(username="lockowner",password=pw))["role"]=="admin"
    call(root,"PATCH","/admin/settings",{"invite_email_policy":"self"})
    sid = {"prefix":"S-1-5-21-111-222-333","locked":False}
    assert call(root,"PUT","/admin/system/samba-sid",{"prefix":sid["prefix"]}) == sid
    assert call(root,"GET","/admin/system/samba-sid") == sid
    dep_a,dep_b = (int(call(root,"POST","/admin/departments",{"name":name})["id"])
                  for name in ["Synthetic approval A","Synthetic grants B"])
    lab_a,lab_b = (int(call(root,"POST","/admin/labs",{"name":name,"department_id":department})["id"])
                   for name,department in [("Synthetic A Lab",dep_a),("Synthetic B Lab",dep_b)])

    def add(name, department, role):
        return int(call(root,"POST","/admin/users",dict(username=name,password=pw,role=role,
            real_name=name,email=name+"@example.invalid",department_id=department))["id"])

    add("lockadmina",dep_a,"department_admin"); add("lockadmina2",dep_a,"department_admin")
    add("lockadminb",dep_b,"department_admin")
    member_a,member_b = add("lockmembera",dep_a,"member"),add("lockmemberb",dep_b,"member")
    for actor,name in [(alice,"lockadmina"),(alice2,"lockadmina2"),(bob,"lockadminb"),(bob_revoke,"lockadminb")]:
        assert call(actor,"POST","/auth/login",dict(username=name,password=pw))["role"]=="department_admin"
    shared = int(call(root,"POST","/admin/resources",dict(name="Synthetic Shared Server",
                     kind="server",department_ids=[dep_a,dep_b]))["id"])
    group_a,group_b,group_shared=(int(call(root,"POST","/admin/groups",dict(name=name,department_ids=deps))["id"])
        for name,deps in [("Synthetic A group",[dep_a]),("Synthetic B group",[dep_b]),
                          ("Synthetic Shared group",[dep_a,dep_b])])
    def apply(department,lab,name):
        invite = call(root,"POST","/admin/invitations",{"department_id":department,"valid_days":2})
        email = name+"@example.invalid"
        assert call(anonymous,"POST","/applications",dict(invite_token=invite["token"],
            real_name="Synthetic LDAP applicant",email=email,student_level="graduate",
            lab_id=lab,expires_on=None,reason="Synthetic directory timing"))["status"]=="submitted"
        return int(sql(f"SELECT id FROM applications WHERE department_id={department} AND snapshot->>'email'='{email}'"))
    app,app_b=apply(dep_a,lab_a,"locknew"),apply(dep_b,lab_b,"locknewb")
    # Match the existing automatic directory route's requirement, with a disposable synthetic GID.
    assert sql("INSERT INTO directory_groups(gid_number,name,provenance) "
               "VALUES(5210,'users','imported') RETURNING gid_number")=="5210"
    approval=f"/admin/applications/{app}/approve"
    defaults=f"/admin/applications/{app}/defaults"
    grants_a,grants_b=(f"/admin/users/{member}/grants" for member in (member_a,member_b))
    assert call(bob,"GET",defaults,status=404)["error"]["code"]=="not_found"
    assert len(call(alice,"GET",defaults)["username"])>0
    for wrong in (group_a,group_shared):
        assert call(bob,"PUT",grants_b,{"resource_ids":[shared],"group_ids":[wrong]},403)["error"]["code"]=="forbidden"
    assert call(bob,"PUT",grants_b,{"resource_ids":[],"group_ids":[]})["ok"]

    def restart(port):
        env={**os.environ,"LAB_LOCK_TEST_LIFECYCLE":"enabled","LAB_LOCK_TEST_LDAP_PORT":str(port)}
        command("up","-d","--no-deps","--no-build","--pull","never","--force-recreate",
                "--wait","--wait-timeout","90","api","web",env=env,timeout=110)
        owned("api"); owned("web")
        assert owned("slow-ldap")==ldap

    def exists(path):
        check=subprocess.run((*compose,"exec","-T","slow-ldap","test","-f",path),
                             timeout=3,check=False,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        return check.returncode==0

    def fixture_input(path, value):
        subprocess.run((*compose,"exec","-T","slow-ldap","python3","-c",
            "from pathlib import Path; import sys; Path(sys.argv[1]).write_text(sys.stdin.read())",path),
            input=value,text=True,timeout=4,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

    def directory_editor(request):
        result = subprocess.run((*compose,"exec","-T","api","/usr/local/bin/lab-directory-editor"),
            input=json.dumps(request),text=True,timeout=18,check=True,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        return json.loads(result.stdout)

    restart(1636)
    assert call(alice,"GET","/me")["username"]=="lockadmina"
    assert call(bob,"GET","/me")["username"]=="lockadminb"

    # Signed local globals still need the old exclusive key, but the approver
    # must have only the old key in shared mode (no allocator lock upgrade).
    global_waiters = """SELECT count(*) FROM pg_locks w WHERE w.locktype='advisory'
      AND w.database=(SELECT oid FROM pg_database WHERE datname=current_database())
      AND w.classid=0 AND w.objid=6810379 AND w.objsubid=1 AND w.mode='ExclusiveLock' AND NOT w.granted
      AND EXISTS(SELECT 1 FROM pg_locks h
        WHERE h.locktype=w.locktype AND h.database=w.database AND h.classid=w.classid
          AND h.objid=w.objid AND h.objsubid=w.objsubid AND h.mode='ShareLock'
          AND h.granted AND h.pid=ANY(pg_blocking_pids(w.pid)))"""
    department_waiter = """SELECT EXISTS(SELECT 1 FROM pg_stat_activity w
      JOIN pg_locks h ON h.pid=ANY(pg_blocking_pids(w.pid))
      WHERE w.datname=current_database() AND w.usename=current_user
        AND w.wait_event_type='Lock' AND w.query LIKE 'SELECT id FROM departments WHERE id=% FOR NO KEY UPDATE'
        AND h.locktype='advisory' AND h.classid=0 AND h.objid=6810379 AND h.objsubid=1
        AND h.mode='ShareLock' AND h.granted)"""
    state = f"""SELECT json_build_array(
        (SELECT status FROM applications WHERE id={app}),
        (SELECT count(*) FROM users WHERE username='locknew'),
        (SELECT count(*) FROM audit WHERE action='application.approved' AND target='{app}'),
        (SELECT uid_next FROM lab_posix_cursors WHERE id=1),
        (SELECT count(*) FROM lab_posix_used_numbers WHERE kind='uid'))"""
    before = json.loads(sql(state))
    assert before[:3]==["pending",0,0]
    assert sql("""SELECT pg_get_functiondef('allocate_lab_posix_number(text)'::regprocedure)
                        LIKE '%pg_advisory_xact_lock(6810379)%'
             AND pg_get_functiondef('allocate_lab_department_uid()'::regprocedure)
                        LIKE '%pg_advisory_xact_lock_shared(6810379)%'""")=="t"
    def grant_state(member,group):
        return json.loads(sql(f"""SELECT json_build_array(
            (SELECT count(*) FROM user_grants WHERE user_id={member} AND resource_id={shared}),
            (SELECT count(*) FROM group_members WHERE user_id={member} AND group_id={group}))"""))
    def approval_payload(lab,name,group):
        return dict(username=name,password=pw,expires_on=None,resource_ids=[shared],group_ids=[group],
                    profile=dict(real_name="Synthetic LDAP applicant",email=name+"@example.invalid",
                     student_level="graduate",lab_id=lab,reason="Synthetic directory timing"))

    with ThreadPoolExecutor(max_workers=5) as pool:
        a=pool.submit(call,alice,"POST",approval,approval_payload(lab_a,"locknew",group_a),502)
        try:
            wait_for(lambda:exists("/tmp/tls-accepted"),"actual portal did not complete trusted fixture TLS",8)
            b=pool.submit(call,bob,"PUT",grants_b,{"resource_ids":[shared],"group_ids":[group_b]})
            assert b.result(timeout=4)["ok"] and not a.done(),"B must commit while A remains held"
            assert grant_state(member_b,group_b)==[1,1]
            same=pool.submit(call,alice2,"PUT",grants_a,{"resource_ids":[shared],"group_ids":[group_a]})
            wait_for(lambda:sql(department_waiter)=="t","A same-department write did not wait on department lane",3)
            revoke=pool.submit(call,bob_revoke,"PUT",grants_b,{"resource_ids":[],"group_ids":[]})
            wait_for(lambda:int(sql(global_waiters))>=1,"B revocation did not request the original exclusive lock",3)
            mutation=pool.submit(call,root,"PATCH",f"/admin/resources/{shared}",{"description":"Protected global change"})
            wait_for(lambda:int(sql(global_waiters))>=2,"global mutation did not require the existing exclusive lock",3)
            assert not any(f.done() for f in (a,same,revoke,mutation))
            assert json.loads(sql(state))[:3]==before[:3],"incomplete application/identity/audit became visible"
            assert grant_state(member_b,group_b)==[1,1],"pending revocation made partial changes"
            print("PASS: verified LDAPS hold permits B's actual resource+group form before release; same department, revocation and global mutation serialize.",flush=True)
        finally:
            subprocess.run(("docker","kill","--signal","USR1",ldap),timeout=4,check=False,
                           stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        assert a.result(timeout=16)["error"]["code"]=="directory"
        for follow in (same,revoke,mutation):
            assert follow.result(timeout=8)["ok"]
    assert json.loads(sql(state))==before,"failed LDAP rolled visible state, cursor or use registry forward"
    assert grant_state(member_a,group_a)==[1,1] and grant_state(member_b,group_b)==[0,0]
    print("PASS: real 502 left A pending, without identity/audit or UID reservation; approved A2 and B revocation completed after release.",flush=True)

    wait_for(lambda:exists("/tmp/real-ldap-ready"),"private real LDAP did not become ready",10)
    restart(1637)
    with ThreadPoolExecutor(max_workers=2) as pool:
        one=pool.submit(call,alice,"POST",approval,approval_payload(lab_a,"locknew",group_a))
        two=pool.submit(call,bob,"POST",f"/admin/applications/{app_b}/approve",approval_payload(lab_b,"locknewb",group_b))
        for reply in (one.result(timeout=16),two.result(timeout=16)):
            assert reply["ok"] and reply["status"]=="approved" and reply["directory_status"]=="provisioned"
    assert sql(f"""SELECT
      (SELECT count(*)=2 AND count(DISTINCT uid_number)=2
         AND bool_and(directory_managed AND smb_state='initialized' AND password_hash IS NULL)
         FROM users WHERE username IN ('locknew','locknewb'))
      AND (SELECT count(*)=2 FROM audit WHERE action='application.approved' AND target IN ('{app}','{app_b}'))
      AND (SELECT count(*)=2 FROM user_grants g JOIN applications a ON a.owner_id=g.user_id
          WHERE a.id IN ({app},{app_b}) AND g.resource_id={shared} AND g.origin_department_id=a.department_id)
      AND (SELECT count(*)=2 FROM group_members g JOIN applications a ON a.owner_id=g.user_id
          JOIN resource_groups rg ON rg.id=g.group_id WHERE a.id IN ({app},{app_b}) AND rg.department_id=a.department_id)
      AND (SELECT count(*)={int(before[4])+2} FROM lab_posix_used_numbers WHERE kind='uid')""")=="t"
    print("PASS: actual certificate-checked slapd initialized both SMB identities with distinct reserved UIDs, accurate audit and department grants.",flush=True)
    fixture_input("/tmp/verify-provisioning","ready")
    wait_for(lambda:exists("/tmp/provisioning-ok"),"Missing POSIX or Samba password attributes",10)
    for service in ("api","web","slow-ldap"):
        owned(service)
    pg = command("ps","-q","postgres")
    assert re.fullmatch(r"[0-9a-f]{64}", pg)
    pg_labels = ('{{index .Config.Labels "com.docker.compose.project"}}/'
                 '{{index .Config.Labels "com.docker.compose.service"}}')
    assert subprocess.check_output(("docker","inspect","--format",pg_labels,pg),
        timeout=4,text=True).strip() == f"{project}/postgres"
    member = int(sql("SELECT id FROM users WHERE username='locknew' AND directory_managed AND password_hash IS NULL"))
    verify_directory_term_offline(origin=origin, project=project, call=call, sql=sql, client=client,
                                   username="locknew", user_id=member, fixture_password=pw)
    # Exercise the image's real UDS client and LDAP bind after the offline case.
    extra = work/"compose.identity-test.yaml"
    extra.write_text("""services:
  api:
    environment:
      LAB_IDENTITY_SOCKET: /tmp/identity-test/service.sock
      LAB_IDENTITY_TOKEN_FILE: /run/secrets/identity-test
      LAB_IDENTITY_CA: /run/directory-ca.pem
      LAB_IDENTITY_PASSWORD_CHANGE_MODE: directory-managed-smb
    volumes:
      - ./.secrets/identity-test:/run/secrets/identity-test:ro
""")
    compose.extend(["-f",str(extra)])
    restart(1637)
    command("exec","-T","api","mkdir","-m","700","/tmp/identity-test")
    command("exec","-T","-d","api","/usr/local/bin/lab-identity")
    wait_for(lambda:command("exec","-T","api","sh","-c","if test -S /tmp/identity-test/service.sock; then echo yes; fi")=="yes","identity socket",10)
    login = dict(username="locknew",password=pw)
    restricted = client()
    call(restricted,"POST","/auth/login",login,status=401)
    assert call(restricted,"POST","/account-term/login",login)["status"]=="expired"
    call(restricted,"GET","/me/resources",status=401)
    future = (dt.datetime.now(dt.timezone.utc).date()+dt.timedelta(days=30)).isoformat()
    request = call(restricted,"POST","/account-term/renew",dict(expires_on=future,reason="Directory renewal"))
    assert request["status"]=="pending"
    keys = [call(actor,"POST","/me/api-keys",dict(name="Synthetic renewal",days=1,
            scopes=["applications","approve"])) for actor in (alice,bob)]
    payload = dict(id=request["id"], expires_on=future)
    call(client(),"POST","/automation/approve",payload,status=404,key=keys[1]["key"])
    assert call(client(),"POST","/automation/approve",payload,key=keys[0]["key"])["ok"]
    call(restricted,"GET","/account-term/status",status=401)
    normal = client()
    assert call(normal,"POST","/auth/login",login)["id"]==member
    assert any(row["id"]==shared for row in call(normal,"GET","/me/resources")["items"])

    uid = int(sql("SELECT uid_number FROM users WHERE username='locknew' AND directory_managed"))
    directory_user = directory_editor({"kind":"user","op":"read","name":"locknew","number":uid})
    assert directory_user["name"]=="locknew" and directory_user["revision"]
    assert directory_user["fields"]["uidNumber"]==str(uid)
    phone = "+1 202 555 0199"
    assert directory_editor({"kind":"user","op":"write","name":"locknew","number":uid,
        "revision":directory_user["revision"],"changes":{"telephoneNumber":phone}})=={"ok":True}
    stale = directory_editor({"kind":"user","op":"write","name":"locknew","number":uid,
        "revision":directory_user["revision"],"changes":{"title":"Stale synthetic value"}})
    assert stale=={"error":"conflict"}, stale
    directory_user = directory_editor({"kind":"user","op":"read","name":"locknew","number":uid})
    assert directory_user["fields"]["telephoneNumber"]==phone
    assert directory_user["fields"]["title"]==""
    directory_group = directory_editor({"kind":"group","op":"read","name":"users","number":5210})
    assert directory_group["fields"]["gidNumber"]=="5210"
    assert directory_group["fields"]["sambaSID"]=="S-1-5-21-111-222-333-513"

    target = {"kind":"user","name":"locknew","number":uid}
    assert directory_editor(dict(target,op="photo",jpeg="ffd8fffe00044142ffd9"))=={"ok":True}
    shell = directory_user["fields"]["loginShell"]
    key = "ssh-ed25519 SyntheticFixture"
    sync = dict(target,op="sync_login",shell=shell,keys=[key],expected=[])
    assert directory_editor(sync)["ssh_public_keys"]=="applied"
    assert directory_editor(dict(target,op="read"))["fields"]["sshPublicKey"]==[key]
    assert directory_editor(dict(sync,keys=[],expected=["stale"]))=={"error":"conflict"}
    assert directory_editor(dict(sync,keys=[],expected=[key]))["ssh_public_keys"]=="applied"

    locknewb_row = json.loads(sql("SELECT json_build_array(id,uid_number) FROM users "
        "WHERE username='locknewb' AND directory_managed"))
    locknewb_id, locknewb_uid = map(int,locknewb_row)
    locknewb_directory = directory_editor({"kind":"user","op":"read","name":"locknewb",
        "number":locknewb_uid})
    admin_password = secrets.token_urlsafe(22)+"Aa9!"
    assert call(root,"POST",f"/admin/users/{locknewb_id}/reset-password",
        {"revision":locknewb_directory["revision"],"new_password":admin_password})["ok"]
    call(client(),"POST","/auth/login",dict(username="locknewb",password=pw),status=401)
    assert call(client(),"POST","/auth/login",dict(username="locknewb",password=admin_password))["id"]==locknewb_id

    changed = secrets.token_urlsafe(22)+"Aa9!"
    assert call(normal,"POST","/me/password",dict(current_password=pw,new_password=changed))["ok"]
    call(normal,"GET","/me",status=401)
    call(normal,"POST","/auth/login",login,status=401)
    assert call(normal,"POST","/auth/login",dict(username="locknew",password=changed))["id"]==member
    reset_password = secrets.token_urlsafe(22)+"Aa9!"
    fixture_input("/tmp/ppolicy-force-reset",f"locknew\n{reset_password}\n")
    wait_for(lambda:exists("/tmp/ppolicy-force-reset-done"),"OpenLDAP ppolicy reset did not complete",20)
    forced = client()
    session_count = sql(f"SELECT count(*) FROM sessions WHERE user_id={member}")
    assert call(forced,"POST","/auth/login",dict(username="locknew",password=reset_password),403)["error"]["code"]=="directory_password_change_required"
    call(forced,"GET","/me",status=401)
    assert sql(f"SELECT count(*) FROM sessions WHERE user_id={member}")==session_count
    replacement = secrets.token_urlsafe(22)+"Aa9!"
    assert call(forced,"POST","/auth/directory-reset",dict(username="locknew",
        current_password=reset_password,new_password=replacement))["ok"]
    call(client(),"POST","/auth/login",dict(username="locknew",password=reset_password),status=401)
    assert call(client(),"POST","/auth/login",dict(username="locknew",password=replacement))["id"]==member
    print("PASS: LDAPS bind, expired renewal, approval, resource access, directory password change and sign-in.",flush=True)
    print("PASS: OpenLDAP ppolicy change-after-reset returned 403 without a session; directory reset replaced the temporary password and restored sign-in.",flush=True)

if __name__ == "__main__":
    if sys.argv[1:] == ["tls"]:
        gate()
    else:
        journey(Path(sys.argv[1]).resolve(),sys.argv[2],sys.argv[3],sys.argv[4])
