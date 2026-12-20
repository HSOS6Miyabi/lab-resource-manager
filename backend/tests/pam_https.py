#!/usr/bin/env python3
"""Real verifier with real HTTPS and a fresh PostgreSQL. All usernames, CA and passwords synthetic."""
import json, os, pathlib, socket, ssl, subprocess, tempfile, urllib.error, urllib.request
import core_e2e as check

def run_tls(root, bootstrap):
    admin=check.Client(root)
    pw="SyntheticPAM!9247"
    admin.call("POST","/setup",dict(bootstrap_token=bootstrap,username="pamadmin",password=pw,real_name="合成管理员",email="admin@example.test"))
    admin.call("POST","/auth/login",dict(username="pamadmin",password=pw))
    server=admin.call("POST","/admin/resources",dict(kind="server",name="仅合成计算机"))["id"]
    other=admin.call("POST","/admin/resources",dict(kind="server",name="仅合成计算机二"))["id"]
    token=admin.call("POST",f"/admin/resources/{server}/host-token",{})["token"]
    token2=admin.call("POST",f"/admin/resources/{other}/host-token",{})["token"]
    admin.call("PATCH","/admin/settings",{"linux_home_template":"/srv/pam-check/%u"})
    u=admin.call("POST","/admin/users",dict(username="pamstudent",password=pw,real_name="合成学生",email="student@example.test"))
    assert u["home_directory"]=="/srv/pam-check/pamstudent"
    identity=dict(username=u["username"],uid_number=u["uid_number"],gid_number=u["gid_number"])
    admin.call("PUT",f"/admin/users/{u['id']}/grants",{"resource_ids":[server]})
    client=ssl.create_default_context(cafile=os.environ["LAB_TEST_WEB_CERT"]); base="https://"+os.environ["LAB_TEST_WEB_ADDR"]+"/api/v1"
    def request(path, body, status, bearer=token, ctx=client):
        headers={"Content-Type":"application/json","Authorization":"Bearer "+bearer}
        req=urllib.request.Request(base+path,data=None if body is None else json.dumps(body).encode(),headers=headers)
        try: resp=urllib.request.urlopen(req,context=ctx,timeout=12)
        except urllib.error.HTTPError as e: resp=e
        with resp:
            data=json.load(resp)
            assert resp.getcode()==status,(path,status,resp.getcode(),data)
            assert resp.headers.get("Set-Cookie") is None
            return data
    pg=pathlib.Path(__file__).resolve().parent.parent.parent/"e2e"/".runtime"/"apt"/"pgroot"/"usr"/"lib"/"postgresql"/"17"/"bin"/"psql"
    def fixture(sql):
        import shutil,urllib.parse
        assert os.environ.get("LAB_E2E_EPHEMERAL")=="1"
        db=urllib.parse.urlsplit(os.environ["DATABASE_URL"]); env={**os.environ,"PGHOST":db.hostname,"PGPORT":str(db.port),"PGUSER":db.username,"PGDATABASE":db.path[1:],"PGPASSWORD":urllib.parse.unquote(db.password)}
        psql=os.environ.get("LAB_TEST_PSQL") or (str(pg) if pg.exists() else shutil.which("psql"))
        subprocess.run([psql,"-X","-q","-v","ON_ERROR_STOP=1","-c",sql],env=env,check=True,stdout=subprocess.DEVNULL)
    fixture("""INSERT INTO directory_groups(name,gid_number,member_uids) VALUES ('researchers',33202,'["pamstudent"]'),('unrelated',33203,'[]')""")
    inv=request("/host/grants",None,200)["users"][0]; assert inv["unix_groups"]==[{"name":"researchers","gid_number":33202},{"name":"lab-u-"+str(u["gid_number"]),"gid_number":u["gid_number"]}]
    fixture("UPDATE users SET expires_on=CURRENT_DATE-1 WHERE username='pamstudent'")
    request("/host/pam/account",identity,401);fixture("UPDATE users SET expires_on=NULL WHERE username='pamstudent'")
    creds={**identity,"password":pw}
    assert request("/host/grants",None,200)["users"][0]["shell"].startswith("/")
    assert request("/host/pam/account",identity,200)=={"ok":True}; receipt=request("/host/pam/auth",creds,200);assert receipt=={"ok":True,"user_id":u["id"],"resource_id":server,"credential_epoch":inv["credential_epoch"]}
    bad=request("/host/pam/auth",{**creds,"password":"NotThisPassword!100"},401)
    assert bad==request("/host/pam/auth",{**creds,"username":"absentaccount"},401)==request("/host/pam/auth",{**creds,"uid_number":u["uid_number"]+7},401)==request("/host/pam/auth",creds,401,bearer=token2)
    assert bad==request("/host/pam/account",{**identity,"gid_number":u["gid_number"]+1},401)==request("/host/pam/account",identity,401,bearer="1"*64)
    assert request("/setup",None,200)["initialized"]
    check.Client(root).call("POST","/host/pam/auth",creds,403,{"Authorization":"Bearer "+token,"Origin":root})
    admin.call("POST","/host/pam/account",identity,401)
    try: request("/host/grants",None,200,ctx=ssl.create_default_context())
    except urllib.error.URLError as e: assert isinstance(e.reason,ssl.SSLCertVerificationError)
    else: raise AssertionError("Untrusted cert accepted")
    admin.call("PUT",f"/admin/users/{u['id']}/grants",{"resource_ids":[]});assert request("/host/pam/account",identity,401)==bad
    admin.call("PUT",f"/admin/users/{u['id']}/grants",{"resource_ids":[server]})
    token_path=f"/admin/resources/{server}/host-token"
    meta=admin.call("GET",token_path)
    assert meta["configured"] and meta["active"] and meta["version"] and meta["name"]=="仅合成计算机"
    assert {"token","token_digest"}.isdisjoint(meta)
    assert admin.call("POST",token_path,{},409)["error"]["code"]=="resource_token_confirmation_required"
    assert admin.call("POST",token_path,{"confirm_name":meta["name"]+" ","expected_version":meta["version"]},409)["error"]["code"]=="resource_token_confirmation_required"
    assert admin.call("POST",token_path,{"confirm_name":meta["name"],"expected_version":meta["version"]+"0"},409)["error"]["code"]=="resource_token_state_changed"
    assert request("/host/pam/auth",creds,200)==receipt
    confirm={"confirm_name":meta["name"],"expected_version":meta["version"]}
    rotated=admin.call("POST",token_path,confirm)["token"]
    assert request("/host/pam/auth",creds,401)==bad
    assert admin.call("POST",token_path,confirm,409)["error"]["code"]=="resource_token_state_changed"
    assert request("/host/pam/auth",creds,200,bearer=rotated)==receipt
    user=check.Client(root);user.call("POST","/auth/login",{"username":u["username"],"password":pw});user.call("POST","/me/password",{"current_password":pw,"new_password":"NewSyntheTic!67"}); assert request("/host/pam/auth",creds,401,bearer=rotated)==bad
    newcreds={**creds,"password":"NewSyntheTic!67"}; renewed=request("/host/pam/auth",newcreds,200,bearer=rotated); assert renewed["credential_epoch"]>receipt["credential_epoch"] and request("/host/grants",None,200,bearer=rotated)["users"][0]["credential_epoch"]==renewed["credential_epoch"]
    fixture("UPDATE users SET directory_managed=true WHERE username='pamstudent'")
    assert request("/host/pam/auth",newcreds,503,bearer=rotated)["error"]["code"]=="host_authentication_unavailable"
    fixture("UPDATE users SET directory_managed=false WHERE username='pamstudent'")
    admin.call("PATCH",f"/admin/users/{u['id']}",{"state":"disabled"});assert request("/host/pam/auth",creds,401,bearer=rotated)==bad
    for i in range(21):
        if i<20: request("/host/pam/auth",{**creds,"username":"throttleduser"},401,bearer=rotated)
        else: request("/host/pam/auth",{**creds,"username":"throttleduser"},429,bearer=rotated)
    logs=admin.call("GET","/admin/audit?filter.action=host.pam.allowed&sort=id"); log=json.dumps(logs)
    assert logs["total"]>0 and pw not in log and token not in log and "NotThisPassword" not in log
    print("PASS: genuine TLS certificate chain+host verification, local Argon2 password and live account grants, false credential/UID/GID/foreign host/disabled/rotation/revocation denials, no session, portal sessions rejected, no secrets in audit.")
if __name__=="__main__":
    with tempfile.TemporaryDirectory(prefix="lab-pam-synthetic-tls-") as tmp:
        files=pathlib.Path(tmp);cert=files/"server.pem";key=files/"server.key"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost,IP:127.0.0.1","-keyout",str(key),"-out",str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);key.chmod(0o600)
        with socket.socket() as sock: sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        os.environ.update(LAB_TEST_WEB_ADDR=f"127.0.0.1:{port}",LAB_TEST_WEB_CERT=str(cert),LAB_TEST_WEB_KEY=str(key));check.run=run_tls;check.main()
