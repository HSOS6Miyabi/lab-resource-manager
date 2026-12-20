#!/usr/bin/env python3
"""Resource-login API with real disposable PostgreSQL and a certificate-checked PAM TLS listener."""
import datetime as dt
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

import core_e2e as check
from core_e2e import Client

ADMIN = "/admin/resource-login-logs"
MINE = "/me/resource-login-logs"
SETTINGS = "/admin/settings/resource-login-retention"
AUTH = "/host/pam/auth"
REPORT = "/host/pam/login-events"


def acceptance(root, bootstrap):
    admin, dept_a, dept_b, lab_a, alice, bob, carol = [Client(root) for _ in range(7)]
    pw = secrets.token_urlsafe(18) + "QAa7!"
    admin.call("POST","/setup",dict(bootstrap_token=bootstrap,username="logroot",password=pw,
                                   real_name="Test Administrator",email="root@example.invalid"))

    def login(client,username):
        return client.call("POST","/auth/login",{"username":username,"password":pw})

    login(admin,"logroot")
    a,b = [admin.call("POST","/admin/departments",{"name":"Dept "+x})["id"] for x in "AB"]
    la,lb,lc = [admin.call("POST","/admin/labs",{"name":"Lab "+x,"department_id":dep})["id"]
                for x,dep in zip("ABC",[a,a,b])]

    def user(username, dep, lab=None, role="member"):
        query=dict(username=username,password=pw,real_name=username,email=username+"@example.invalid",
                   department_id=dep,role=role)
        if lab is not None: query["lab_id"]=lab
        return admin.call("POST","/admin/users",query)

    user("logadmina",a,role="department_admin");user("logadminb",b,role="department_admin")
    manager=user("loglaba",a,la)
    admin.call("PUT",f"/admin/users/{manager['id']}/lab-administrator",{"enabled":True})
    ua,ub,uc = [user(name,dep,lab) for name,dep,lab in
                [("logalice",a,la),("logbob",a,lb),("logcarol",b,lc)]]
    for client,username in [(dept_a,"logadmina"),(dept_b,"logadminb"),(lab_a,"loglaba"),
                            (alice,"logalice"),(bob,"logbob"),(carol,"logcarol")]:
        login(client,username)

    def resource(name,kind,departments):
        return admin.call("POST","/admin/resources",dict(name=name,kind=kind,department_ids=departments))["id"]

    server_a = resource("Server Alpha","server",[a])
    server_b = resource("Server Beta","server",[b])
    app_a = resource("App Alpha","application",[a])
    t_a = admin.call("POST",f"/admin/resources/{server_a}/host-token",{})["token"]
    t_b = admin.call("POST",f"/admin/resources/{server_b}/host-token",{})["token"]
    app_token=admin.call("POST",f"/admin/sso/apps/{app_a}/gate-token",{})["token"]
    for ident,ids in [(ua,[server_a,app_a]),(ub,[server_a]),(uc,[server_b])]:
        admin.call("PUT",f"/admin/users/{ident['id']}/grants",{"resource_ids":ids})

    assert os.environ.get("LAB_E2E_EPHEMERAL")=="1"
    db=urllib.parse.urlsplit(os.environ["DATABASE_URL"])
    assert db.hostname=="127.0.0.1"
    env=dict(os.environ,PGHOST=db.hostname,PGPORT=str(db.port),PGUSER=db.username,PGDATABASE=db.path[1:],
             PGPASSWORD=urllib.parse.unquote(db.password))
    psql=os.environ.get("LAB_TEST_PSQL","psql")
    def sql(statement):
        return subprocess.run([psql,"-XqAt","-v","ON_ERROR_STOP=1","-c",statement],env=env,
                              check=True,text=True,capture_output=True).stdout.strip()

    endpoint="https://"+os.environ["LAB_TEST_WEB_ADDR"]+"/api/v1"
    context=ssl.create_default_context(cafile=os.environ["LAB_TEST_WEB_CERT"])
    def host(path, payload, status=200, bearer=t_a):
        request=urllib.request.Request(endpoint+path,data=json.dumps(payload).encode(),
             headers={"Content-Type":"application/json","Authorization":"Bearer "+bearer})
        try: response=urllib.request.urlopen(request,context=context,timeout=8)
        except urllib.error.HTTPError as err: response=err
        with response:
            raw=response.read()
            assert response.status==status,(path,status,response.status,raw[:300])
            return json.loads(raw)

    def principal(row):
        return {name:row[name] for name in ("username","uid_number","gid_number")}
    def stamp(delta=dt.timedelta()):
        return (dt.datetime.now(dt.timezone.utc)+delta).isoformat()
    occurred=stamp()
    def report(user,time=occurred,ip="2001:db8::10"):
        return dict(**principal(user),event_id=secrets.token_hex(16),service="sshd",
                    occurred_at=time,source_ip=ip)

    correct=principal(ua)
    host(AUTH,{**correct,"password":pw})
    host(AUTH,{**correct,"password":"SyntheticWrong!123"},401)
    host(AUTH,{**correct,"username":"this-raw-name-must-not-appear","password":pw},401)
    host("/host/pam/account",correct)
    report_a=report(ua)
    # Do not require the grant still to exist when reporting an earlier
    # successful session: grant revocation is not permission to erase history.
    admin.call("PUT",f"/admin/users/{ua['id']}/grants",{"resource_ids":[app_a]})
    assert host(REPORT,report_a)=={"ok":True,"duplicate":False}
    canonical=report_a["event_id"]
    uuid="-".join((canonical[:8],canonical[8:12],canonical[12:16],canonical[16:20],canonical[20:]))
    assert host(REPORT,{**report_a,"event_id":uuid})=={"ok":True,"duplicate":True}
    host(REPORT,{**report_a,"resource_id":server_b},422)
    host(REPORT,{**report_a,"password":"NeverStore!42"},422)
    host(REPORT,{**report_a,"occurred_at":stamp(dt.timedelta(hours=-25))},422)
    host(REPORT,{**report_a,"occurred_at":stamp(dt.timedelta(seconds=90))},422)
    host(REPORT,{**report_a,"event_id":"caller supplied id with spaces"},422)
    host(REPORT,{**report_a,"source_ip":"not an IP"},422)
    for service in ("pam","sso_gate","foo;bar","a"*49):
        host(REPORT,{**report_a,"service":service},422)
    host(REPORT,{**report_a,"gid_number":ua["gid_number"]+90},403)
    host(REPORT,report_a,401,bearer="1"*64)
    check.Client(root).call("POST",REPORT,report_a,403,
                           {"Authorization":"Bearer "+t_a,"Origin":root})
    host_token_path=f"/admin/resources/{server_a}/host-token"
    before=admin.call("GET",host_token_path)
    assert before["active"] and before["configured"] and before["version"]
    assert admin.call("POST",host_token_path,{},409)["error"]["code"]=="resource_token_confirmation_required"
    Client(root).call("GET","/host/grants",extra={"Authorization":"Bearer "+t_a})
    rotation={"confirm_name":before["name"],"expected_version":before["version"]}
    rotated=admin.call("POST",host_token_path,rotation)["token"]
    assert admin.call("POST",host_token_path,rotation,409)["error"]["code"]=="resource_token_state_changed"
    host(REPORT,report_a,401)
    assert host(REPORT,report_a,bearer=rotated)["duplicate"]
    assert not host(REPORT,{**report(ub,ip="192.0.2.4"),"service":"sshd-lab"},bearer=rotated)["duplicate"]
    assert not host(REPORT,report(uc,ip=None),bearer=t_b)["duplicate"]

    # Exercise the actual application gate without sending network traffic to
    # any external IdP. Only the disposable DB receives the linked identity.
    issuer="https://fixture-idp.example.invalid"
    sql(f"""UPDATE oidc_provider SET enabled=true,issuer='{issuer}' WHERE id=1;
       INSERT INTO oidc_subject_link(issuer,subject,user_id) VALUES('{issuer}','opaque-subject',{ua['id']});""")
    headers={"Authorization":"Bearer "+app_token}
    Client(root).call("POST","/sso/grants/check",{"issuer":issuer,"subject":"opaque-subject"},extra=headers)
    Client(root).call("POST","/sso/grants/check",{"issuer":issuer,"subject":"no-link-to-store"},403,headers)

    # Current same-site checks consume the effective gate immediately after rotation.
    app_token_path=f"/admin/sso/apps/{app_a}/gate-token"
    app_meta=admin.call("GET",f"/admin/sso/apps/{app_a}/status")
    assert app_meta["active"] and app_meta["gate_issued"] and app_meta["version"]
    assert {"token","token_hash"}.isdisjoint(app_meta)
    assert admin.call("POST",app_token_path,{},409)["error"]["code"]=="resource_token_confirmation_required"
    app_rotation={"confirm_name":app_meta["name"],"expected_version":app_meta["version"]}
    rejected={**app_rotation,"confirm_name":app_meta["name"]+" "}
    assert admin.call("POST",app_token_path,rejected,409)["error"]["code"]=="resource_token_confirmation_required"
    alice.call("GET","/sso/gateway/authorize",code=204,extra=headers)
    new_app=admin.call("POST",app_token_path,app_rotation)["token"]
    assert admin.call("POST",app_token_path,app_rotation,409)["error"]["code"]=="resource_token_state_changed"
    alice.call("GET","/sso/gateway/authorize",code=403,extra=headers)
    alice.call("GET","/sso/gateway/authorize",code=204,extra={"Authorization":"Bearer "+new_app})
    headers={"Authorization":"Bearer "+new_app}

    def get(client,path=ADMIN,**filters):
        return client.call("GET",path+("?" + urllib.parse.urlencode(filters) if filters else ""))

    def wait_for_checks():
        for _ in range(35):
            rows=get(admin)["items"]
            if len(rows)>=9: return rows
            time.sleep(.1)
        raise AssertionError("Asynchronous verifier records missing")

    rows=wait_for_checks()
    events=[row for row in rows if row["kind"]=="session"]
    assert len(events)==3 and {r["resource_id"] for r in events}=={server_a,server_b}
    assert [r["kind"] for r in rows if r["source"]=="sso_gate"]==["authorization","authorization"]
    assert {r["result"] for r in rows if r["source"]=="sso_gate"}=={"allowed","denied"}
    assert {r["result"] for r in rows if r["kind"]=="authentication"}=={"allowed","denied"}
    assert all(row["result"]=="success" for row in events)
    assert {r["user_id"] for r in rows if r["user_id"] is None}=={None}
    safe=json.dumps(rows)
    for secret in [pw,t_a,t_b,app_token,new_app,"opaque-subject","no-link-to-store","this-raw-name-must-not-appear",canonical]:
        assert secret not in safe
    assert all({"event_id","user_department_id","user_lab_id","token","password"}.isdisjoint(row) for row in rows)
    print("PASS: real HTTPS host receipt, exact resource token+UID/GID, validated and deduped event, no credentials/unknown identity, PAM and application permission checks never labeled sessions.")

    def identities(client,path=ADMIN,**filters):
        return {event["user_id"] for event in get(client,path,**filters)["items"]}

    assert identities(admin)=={ua["id"],ub["id"],uc["id"],None}
    assert identities(dept_a)=={ua["id"],ub["id"]}
    assert identities(dept_b)=={uc["id"]}
    assert identities(lab_a)=={ua["id"]}
    assert identities(alice,MINE)=={ua["id"]}
    alice.call("GET",ADMIN,code=403)
    Client(root).call("GET",MINE,code=401)
    alice.call("GET",SETTINGS,code=403)
    dept_a.call("PUT",SETTINGS,{"days":1},403)
    fixed={"filter.kind":"session","filter.resource_id":server_a,"filter.from":occurred,"filter.to":occurred}
    first=get(admin,sort="occurred_at",order="asc",page_size=1,page=1,**fixed)
    second=get(admin,sort="occurred_at",order="asc",page_size=1,page=2,**fixed)
    assert first["total"]==second["total"]==2 and first["items"][0]["id"]>second["items"][0]["id"]
    assert identities(admin,**{"filter.source_ip":"2001:0db8::10","filter.username":"ALICE"})=={ua["id"]}
    assert identities(lab_a,**{"filter.user_id":ub["id"]})==set()
    assert identities(admin,**{"filter.service":"sshd-lab"})=={ub["id"]}
    admin.call("GET",ADMIN+"?sort=password_hash",code=422)
    admin.call("GET",ADMIN+"?filter.from=not_a_date",code=422)
    admin.call("GET",ADMIN+"?filter.event_id=irrelevant",code=422)
    admin.call("DELETE",ADMIN,{},405)
    admin.call("PATCH",f"/admin/users/{ub['id']}",{"department_id":b,"lab_id":lc})
    assert ub["id"] not in identities(dept_a) and ub["id"] not in identities(dept_b)
    login(bob,"logbob"); assert identities(bob,MINE)=={ub["id"]}
    # The client reports a session opened before the transfer after the account
    # has moved; host and UID/GID still attest the event but not its current scope.
    assert not host(REPORT,report(ub,time=occurred),bearer=t_b)["duplicate"]
    assert ub["id"] not in identities(dept_b)
    assert get(bob,MINE)["total"]==2
    admin.call("PATCH",f"/admin/resources/{server_a}",{"department_ids":[b]})
    assert identities(dept_a,**{"filter.resource_id":server_a})==set()
    assert identities(admin,**{"filter.resource_id":server_a})=={ua["id"],ub["id"],None}
    admin.call("PATCH",f"/admin/resources/{server_a}",{"department_ids":[a,b]})
    assert identities(dept_a,**{"filter.resource_id":server_a})==set()
    print("PASS: admin/department/actual lab/me scope and history intersection; moved user keeps their own history; stable paging, typed combined filters, no destructive route.")

    # A storage failure must not affect correct authentication.
    admin.call("PUT",f"/admin/users/{ua['id']}/grants",{"resource_ids":[app_a]})
    sql("ALTER TABLE resource_login_events ADD CONSTRAINT fixture_failed_sink CHECK(false) NOT VALID")
    Client(root).call("POST","/sso/grants/check",{"issuer":issuer,"subject":"opaque-subject"},extra=headers)
    assert login(alice,"logalice")["username"]=="logalice"
    time.sleep(.2)
    sql("ALTER TABLE resource_login_events DROP CONSTRAINT fixture_failed_sink")
    print("PASS: simulated log-storage failure does not deny successful authorization/login.")

    assert admin.call("GET",SETTINGS)["days"]==90
    for bad_days in [0,3651,2.5,"90",None]:
        admin.call("PUT",SETTINGS,{"days":bad_days},422)
    assert admin.call("PUT",SETTINGS,{"days":1})["days"]==1
    # Backdate two synthetic rows inside the disposable database. The actual
    # scheduled cleanup should remove only the old receipts, not other audit events.
    sql("""INSERT INTO resource_login_events
      (occurred_at,resource_id,resource_name,resource_kind,source,kind,result,service)
      VALUES (now()-interval '3 days',999999,'Expired fixture','server','pam','authorization','denied','pam'),
             (now()-interval '2 hours',888888,'Recent fixture','server','pam','authorization','denied','pam');
      INSERT INTO audit(occurred_at,action_code,target) VALUES
      (now()-interval '3 days',public.audit_action_code('host.pam.allowed'),'exp-old-audit'),
      (now()-interval '3 days',public.audit_action_code('other.audit.event'),'other-old-audit');""")
    for _ in range(85):
        if sql("SELECT count(*) FROM resource_login_events WHERE resource_id=999999")=="0": break
        time.sleep(1)
    else: raise AssertionError("Scheduled retention did not clean old receipt")
    assert sql("SELECT count(*) FROM resource_login_events WHERE resource_id=888888")=="1"
    for _ in range(6):
        if sql("SELECT count(*) FROM audit WHERE target='exp-old-audit'")=="0": break
        time.sleep(.2)
    else: raise AssertionError("Legacy authentication audit not pruned")
    assert sql("SELECT count(*) FROM audit WHERE target='other-old-audit'")=="1"
    print("PASS: actual timed retention prunes old resource receipts and legacy PAM logs, never unrelated audit.")


if __name__=="__main__":
    with tempfile.TemporaryDirectory(prefix="lab-resource-log-tls-") as where:
        key,cert=Path(where)/"key.pem",Path(where)/"cert.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                       "-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost,IP:127.0.0.1",
                       "-keyout",str(key),"-out",str(cert)],check=True,capture_output=True)
        key.chmod(0o600)
        with socket.socket() as sock:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        os.environ.update(LAB_TEST_WEB_ADDR=f"127.0.0.1:{port}",LAB_TEST_WEB_CERT=str(cert),
                          LAB_TEST_WEB_KEY=str(key))
        check.run=acceptance
        check.main()
