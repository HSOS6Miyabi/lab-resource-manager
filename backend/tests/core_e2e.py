#!/usr/bin/env python3
"""Isolated end-to-end contract checks against an actual PostgreSQL-backed server, no mock users."""
import ssl, concurrent.futures, datetime as dt, http.cookiejar, json, os, pathlib, shutil, socket, subprocess, sys, tempfile, time, urllib.error, urllib.parse, urllib.request
from contextlib import contextmanager

class Client:
 def __init__(self, root):
  self.base=root
  handlers=[urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())]
  if root.startswith("https://") and os.getenv("LAB_TEST_WEB_CERT"):
   handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=os.environ["LAB_TEST_WEB_CERT"])))
  self.http=urllib.request.build_opener(*handlers)
 def call(self,m,p,body=None, code=200, extra=None):
  hdr={"Content-Type":"application/json", **(extra or {})}
  data=None if body is None else json.dumps(body).encode()
  req=urllib.request.Request(self.base+"/api/v1"+p,method=m,data=data,headers=hdr)
  try: resp=self.http.open(req,timeout=20)
  except urllib.error.HTTPError as ex: resp=ex
  with resp:
   raw=resp.read(); status=resp.getcode()
   assert status==code,(m,p,code,status,raw[:280])
   return json.loads(raw) if raw else {}
def run(root,bt):
 a=Client(root);u=Client(root);p=Client(root)
 exp=(dt.date.today()+dt.timedelta(days=90)).isoformat();future=(dt.date.today()+dt.timedelta(days=180)).isoformat()
 ap="SyntHetic!2468";pw="Xy12!abcDE34"
 setup=dict(bootstrap_token=bt,username="testadmin",real_name="实验室管理员",email="admin@example.test",password=ap)
 assert not a.call("GET","/setup")["initialized"]
 a.call("POST","/setup",{**setup,"bootstrap_token":"wrong"},403);a.call("POST","/setup",setup);a.call("POST","/setup",setup,409)
 assert a.call("POST","/auth/login",dict(username="testadmin",password=ap))["role"]=="admin"
 da=a.call("POST","/admin/departments",{"name":"合成甲部门","display_order":30})["id"]
 db=a.call("POST","/admin/departments",{"name":"合成乙部门","display_order":10})["id"]
 dc=a.call("POST","/admin/departments",{"name":"合成丙部门"})["id"]
 departments=a.call("GET","/admin/departments")["items"]
 assert [x["id"] for x in departments]==[db,da,dc]
 assert {x["id"]:x["display_order"] for x in departments}=={da:30,db:10,dc:100}
 a.call("PATCH",f"/admin/departments/{da}",{"display_order":5})
 departments=a.call("GET","/admin/departments")["items"]
 assert [x["id"] for x in departments]==[da,db,dc]
 assert next(x["display_order"] for x in departments if x["id"]==da)==5
 assert a.call("GET","/admin/departments?filter.name="+urllib.parse.quote("甲")+"&sort=name")["total"]==1
 r=a.call("POST","/admin/users",{"username":"depadmin","email":"dep@example.test","real_name":"甲部门管理","password":pw,"role":"department_admin","department_id":da});did=r["id"]
 assert r["department_name"]=="合成甲部门"
 dclient=Client(root);dclient.call("POST","/auth/login",{"username":"depadmin","password":pw});assert dclient.call("GET","/me")["department_id"]==da
 for route in ["/admin/departments","/admin/settings","/admin/sso/config"]:
  dclient.call("GET",route,code=403)
 dclient.call("PATCH",f"/admin/departments/{da}",{"name":"不应写入"},403)
 a.call("PATCH",f"/admin/users/{did}",{"department_id":None},422)
 pref=a.call("PATCH","/me/preferences",{"preferred_department_id":da});assert pref["department_id"] is None and pref["preferred_department_id"]==da
 assert [e["id"] for e in a.call("GET",f"/admin/users?filter.department_id={da}")["items"]]==[did]
 global_admins=a.call("GET","/admin/users?filter.department_id=global_admin")["items"]
 assert [x["username"] for x in global_admins]==["testadmin"]
 assert global_admins[0]["role"]=="admin" and global_admins[0]["department_id"] is None and global_admins[0]["preferred_department_id"]==da
 assert dclient.call("GET","/admin/users?filter.department_id=global_admin")["items"]==[]
 a.call("DELETE",f"/admin/departments/{da}",{},409)
 dclient.call("PATCH","/me/preferences",{"preferred_department_id":db},403)
 lab=dclient.call("POST","/admin/labs",{"name":"王老师"})["id"];other=dclient.call("POST","/admin/labs",{"name":"李老师"})["id"]
 foreign_lab=a.call("POST","/admin/labs",{"name":"乙课题组","department_id":db})["id"]
 res=a.call("POST","/admin/resources",dict(department_ids=[da],kind="server",name="Linux A",instructions="ssh member@synthetic.example"))["id"]
 hidden=a.call("POST","/admin/resources",dict(department_ids=[da],kind="server",name="Hidden B",instructions="not for first user"))["id"]
 foreign=a.call("POST","/admin/resources",dict(kind="server",name="乙设备",department_id=db))["id"]
 assert not dclient.call("GET",f"/admin/resources?filter.department_id={db}")["items"]
 dclient.call("PATCH",f"/admin/resources/{foreign}",{"name":"跨部门"},403)
 shared=a.call("POST","/admin/resources",{"department_ids":[da,db],"name":"共享应用","kind":"application"})["id"];unc=a.call("POST","/admin/resources",{"department_ids":[],"name":"未分配","kind":"application"})["id"]
 assert shared in [o["id"] for o in dclient.call("GET","/admin/resources")["items"]] and unc not in [o["id"] for o in dclient.call("GET","/admin/resources")["items"]]
 assert set(next(v for v in a.call("GET","/admin/resources")["items"] if v["id"]==shared)["department_ids"])=={da,db}
 dclient.call("POST","/admin/resources",{"name":"越界","kind":"application"},403)
 dclient.call("POST",f"/admin/resources/{res}/host-token",{},403)
 dclient.call("PATCH",f"/admin/resources/{shared}",{"name":"试图改共享资源"},403)
 group=dclient.call("POST","/admin/groups",dict(name="Alpha",resource_ids=[res]))["id"]
 dclient.call("PATCH",f"/admin/groups/{group}",{"resource_ids":[foreign]},403)
 dclient.call("PATCH",f"/admin/groups/{group}",{"resource_ids":[unc]},403)

 iv=dclient.call("POST","/admin/invitations",{});inv=iv["token"];assert iv["department_id"]==da
 assert p.call("POST","/public/invitations/resolve",{"token":inv})["department_name"]=="合成甲部门"
 missing=p.call("POST","/public/invitations/resolve",{"token":"a"*64},410);assert missing["error"]["code"]=="invite_invalid"
 assert not any("token" in z or "digest" in z for z in dclient.call("GET","/admin/invitations")["items"])
 dclient.call("POST","/admin/invitations",{"department_id":db},403)
 foreign_inv=a.call("POST","/admin/invitations",{"department_id":db})
 dclient.call("DELETE",f"/admin/invitations/{foreign_inv['id']}",{},404)
 x=dict(real_name="李田所",email="person@example.test",student_level="graduate",student_number="A00123",enrollment_year=2024,lab_id=lab,expires_on=exp,reason="合成项目")
 p.call("POST","/applications",x,403);p.call("POST","/applications",{**x,"invite_token":inv,"department_id":db},422);p.call("POST","/applications",{**x,"invite_token":inv,"lab_id":foreign_lab},422);p.call("POST","/applications",{**x,"invite_token":inv,"enrollment_year":"oops"},422);p.call("POST","/applications",{**x,"invite_token":inv});p.call("POST","/applications",{**x,"invite_token":inv})
 a.call("DELETE",f"/admin/invitations/{iv['id']}",{});p.call("POST","/public/invitations/resolve",{"token":inv},410)
 apps=a.call("GET","/admin/applications?filter.status=pending&filter.student_number=A00123&page_size=1&sort=enrollment_year&order=asc");assert apps["total"]==1;aid=apps["items"][0]["id"]
 defaults=a.call("GET",f"/admin/applications/{aid}/defaults");assert defaults["username"]=="litiansuo" and len(defaults["password"])==12
 out=dclient.call("POST",f"/admin/applications/{aid}/approve",dict(username="litiansuo",password=pw,group_ids=[group]));uid=out["user_id"]
 a.call("POST",f"/admin/applications/{aid}/approve",dict(username="litiansuo",password=pw),409)
 assert a.call("GET",f"/admin/users/{uid}")["department_id"]==da
 dclient.call("PATCH",f"/admin/users/{uid}",{"department_id":db},403)
 dclient.call("PATCH",f"/admin/users/{uid}",{"role":"admin"},403)
 buser=a.call("POST","/admin/users",dict(username="bpoint",email="buser@example.test",real_name="乙成员",password=pw,department_id=db));bid=buser["id"]
 bclient=Client(root);bclient.call("POST","/auth/login",{"username":"bpoint","password":pw})
 a.call("PUT",f"/admin/users/{bid}/grants",{"resource_ids":[shared]})
 dclient.call("PUT",f"/admin/users/{uid}/grants",{"resource_ids":[shared]})
 assert shared in [z["id"] for z in bclient.call("GET","/me/resources")["items"]]
 a.call("PATCH",f"/admin/resources/{shared}",{"department_ids":[db]})
 assert shared in [z["id"] for z in bclient.call("GET","/me/resources")["items"]] and shared not in a.call("GET",f"/admin/users/{uid}")["resource_ids"]
 a.call("PATCH",f"/admin/resources/{shared}",{"department_ids":[da,db]})
 assert shared not in a.call("GET",f"/admin/users/{uid}")["resource_ids"]
 assert [z["id"] for z in a.call("GET","/admin/resources?filter.department_id=unassigned")["items"]]==[unc]
 assert not dclient.call("GET","/admin/resources?filter.department_id=unassigned")["items"]
 a.call("PUT",f"/admin/users/{uid}/grants",{"resource_ids":[unc]},403)

 p.call("POST","/applications",{**x,"lab_id":foreign_lab,"invite_token":foreign_inv["token"],"email":"other@example.test"})
 aid_b=a.call("GET",f"/admin/applications?filter.department_id={db}")["items"][0]["id"]
 assert a.call("GET",f"/admin/applications/{aid_b}/defaults")["username"]=="litiansuo2"
 dclient.call("GET",f"/admin/applications/{aid_b}/defaults",code=404)
 dclient.call("POST",f"/admin/applications/{aid_b}/reject",{"reason":"越界"},404)
 a.call("POST",f"/admin/applications/{aid_b}/reject",{"reason":"合成回归"})

 info=u.call("POST","/auth/login",dict(username="litiansuo",password=pw));assert info["student_number"]=="A00123" and info["enrollment_year"]==2024 and info["uid_number"]==info["gid_number"] and not info["suggest_password_change"]
 p.call("GET","/me/resources",code=401); u.call("GET","/admin/users",code=403);u.call("PATCH","/me",{"role":"admin"},422)
 assert [r["id"] for r in u.call("GET","/me/resources")["items"]]==[res]
 assert u.call("GET","/me/resources?filter.name=Hidden")["total"]==0
 u.call("PATCH","/me",{"shell":"/bin/zombie"},422);u.call("PATCH","/me",{"shell":"/bin/sh"});assert u.call("GET","/me")["effective_shell"]=="/bin/sh"
 u.call("POST","/me/ssh-keys",{"label":"not a pubkey","public_key":"not-a-public-key"},422)
 t=a.call("POST",f"/admin/resources/{res}/host-token",{})["token"];host=Client(root)
 assert host.call("GET","/host/grants",extra={"Authorization":"Bearer "+t})["users"][0]["uid_number"]==info["uid_number"]
 def homes(): return host.call("GET","/host/grants",extra={"Authorization":"Bearer "+t})
 old=homes()["users"][0];assert old["home_directory"]=="/home/litiansuo" and old["home_source"]=="directory" and old["unix_groups"]==[dict(name="lab-u-"+str(info["gid_number"]),gid_number=info["gid_number"])]
 a.call("PATCH","/admin/settings",{"linux_home_template":"/srv/lab-homes"});assert a.call("GET","/admin/settings")["linux_home_template"]=="/srv/lab-homes/{username}"
 assert homes()["users"][0]["home_directory"]=="/srv/lab-homes/litiansuo" and homes()["users"][0]["home_source"]=="global"
 a.call("PATCH",f"/admin/resources/{res}",{"linux_home_template":"/data/host/%u"});assert homes()["home_policy"]=="/data/host/{username}" and homes()["users"][0]["home_directory"]=="/data/host/litiansuo" and homes()["users"][0]["home_source"]=="server"
 assert homes()["users"][0]["directory_home"]==old["home_directory"] and u.call("GET","/me")["home_directory"]==old["home_directory"]
 a.call("PATCH",f"/admin/resources/{shared}",{"linux_home_template":"/srv/app"},422);a.call("PATCH","/admin/settings",{"linux_home_template":"/srv/../etc"},422);dclient.call("PATCH",f"/admin/resources/{res}",{"linux_home_template":"/srv/evil"},403)
 a.call("PATCH",f"/admin/resources/{res}",{"linux_home_template":None});assert homes()["users"][0]["home_source"]=="global"
 a.call("PATCH","/admin/settings",{"linux_home_template":None});assert homes()["users"][0]["home_source"]=="directory" and homes()["home_policy"] is None
 a.call("PUT",f"/admin/groups/{group}/grants",{"resource_ids":[]});assert u.call("GET","/me/resources")["items"]==[] and host.call("GET","/host/grants",extra={"Authorization":"Bearer "+t})["users"]==[]
 a.call("PUT",f"/admin/users/{uid}/grants",{"resource_ids":[hidden]});assert u.call("GET","/me/resources")["items"][0]["id"]==hidden
 renewal=u.call("POST","/me/renewals",{**x,"lab_id":other,"expires_on":future,"student_number":"B00042","reason":"延期合成场景"});rid=renewal["id"]
 assert a.call("GET",f"/admin/applications/{rid}/defaults")=={"kind":"renewal"}
 a.call("POST",f"/admin/applications/{rid}/approve",{});history=u.call("GET","/me/applications?sort=id&order=asc")["items"]
 assert [e["snapshot"]["student_number"] for e in history]==["A00123","B00042"] and u.call("GET","/me")["expires_on"]==future
 a.call("GET","/admin/users?sort=nope",code=422);assert a.call("GET","/admin/users?sort=id&filter.role=member&filter.enrollment_year=2024")["total"]==1
 # Administrator edits optional student details without rewriting old application snapshots.
 before=a.call("GET",f"/admin/users/{uid}")
 out=a.call("PATCH",f"/admin/users/{uid}",{"student_number":"a000Z7","enrollment_year":2026,"student_level":"undergraduate","lab_id":lab})
 assert out["student_number"]=="a000Z7" and out["enrollment_year"]==2026 and out["lab_id"]==lab
 assert history[0]["snapshot"]["student_number"]=="A00123"
 a.call("PATCH",f"/admin/users/{uid}",{"enrollment_year":12},422)
 a.call("PATCH","/me",{"real_name":"wrong"},403,{"Origin":"https://unrelated.example"})
 u.call("POST","/me/password",{"current_password":pw,"new_password":"SecondPass!2468"});u.call("GET","/me",code=401)
 u.call("POST","/auth/login",{"username":"litiansuo","password":pw},401)
 u.call("POST","/auth/login",{"username":"litiansuo","password":"SecondPass!2468"})
 # Data-plane negative test in an explicitly disposable fixture. Change only the synthetic user.
 pg=pathlib.Path(__file__).resolve().parents[2]/"e2e"/".runtime"/"apt"/"pgroot"/"usr"/"lib"/"postgresql"/"17"/"bin"/"psql"
 pgexec=os.environ.get("LAB_TEST_PSQL") or (str(pg) if pg.exists() else shutil.which("psql"))
 assert pgexec,"psql is required for expiry/immutable database acceptance"
 def fixture_sql(sql,success=True):
  # Connection secrets stay in the ephemeral process environment, never in argv or output.
  u=urllib.parse.urlsplit(os.environ["DATABASE_URL"]); env={**os.environ,"PGHOST":u.hostname,"PGPORT":str(u.port),"PGUSER":u.username,"PGDATABASE":u.path[1:],"PGPASSWORD":urllib.parse.unquote(u.password)}
  result=subprocess.run([pgexec,"-X","-q","-A","-t","-v","ON_ERROR_STOP=1","-c",sql],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
  assert (result.returncode==0)==success
  return result.stdout.decode().strip()
 # The current allocator has independent UID and GID namespaces.
 # Reserve the next GID with an imported group, then verify the independent cursors.
 cursor="SELECT next_uid::text||':'||next_gid::text FROM read_lab_posix_cursors()"
 want_uid,imported_gid=map(int,fixture_sql(cursor).split(":"))
 fixture_sql(f"INSERT INTO directory_groups(gid_number,name) VALUES({imported_gid},'fixture-imported-group')")
 still_uid,next_free_gid=map(int,fixture_sql(cursor).split(":"))
 assert still_uid==want_uid and next_free_gid>imported_gid
 made=a.call("POST","/admin/users",dict(username="benchmember",password="BenchPass!2468",real_name="Synthetic fixture member",email="edu@example.test"))
 assert (made["uid_number"],made["gid_number"])==(want_uid,next_free_gid)
 a.call("PUT",f"/admin/users/{made['id']}/grants",{"resource_ids":[unc]})
 assert a.call("GET",f"/admin/users/{made['id']}")["resource_ids"]==[unc]
 fixture_sql("INSERT INTO users(username,real_name,uid_number,gid_number,migrated,directory_managed,directory_state) VALUES('ldapperson','LDAP fixture',900001,900001,true,true,'imported')")
 managed=a.call("GET","/admin/users?filter.username=ldapperson")["items"][0]
 assert managed["suggest_password_change"]
 changed=a.call("PATCH",f"/admin/users/{managed['id']}",{"shell":"/bin/sh"})
 assert changed["directory_profile_sync"]=="pending"
 fixture_sql(f"UPDATE invitations SET expires_at=now()-interval '1 second' WHERE id={foreign_inv['id']}")
 assert p.call("POST","/public/invitations/resolve",{"token":foreign_inv["token"]},410)["error"]["code"]=="invite_expired"
 fixture_sql(f"UPDATE applications SET snapshot='{{}}'::jsonb WHERE id={aid}",False)
 fixture_sql(f"UPDATE users SET expires_on=CURRENT_DATE-1 WHERE id={uid}")
 u.call("GET","/me",code=401)
 fixture_sql(f"UPDATE users SET expires_on=CURRENT_DATE+30 WHERE id={uid}")
 a.call("PATCH",f"/admin/users/{uid}",{"state":"disabled"});u.call("GET","/me",code=401);u.call("POST","/auth/login",{"username":"litiansuo","password":"SecondPass!2468"},401)
 # Moving the user is a global-only explicit operation. It must clear previous grants and sessions.
 a.call("PATCH",f"/admin/users/{uid}",{"state":"active"})
 moved=a.call("PATCH",f"/admin/users/{uid}",{"department_id":db})
 assert moved["department_id"]==db and not a.call("GET",f"/admin/users/{uid}")["resource_ids"]
 dclient.call("GET",f"/admin/users/{uid}",code=404)
 a.call("DELETE",f"/admin/users/{uid}",{});assert not a.call("GET","/admin/users?filter.username=litiansuo")["items"]
 promoted=a.call("PATCH",f"/admin/users/{did}",{"role":"admin"})
 assert promoted["department_id"] is None and promoted["preferred_department_id"] is None
 newglobal=Client(root);newglobal.call("POST","/auth/login",{"username":"depadmin","password":pw});newglobal.call("PATCH","/me/preferences",{"preferred_department_id":da})
 a.call("PATCH",f"/admin/users/{did}",{"role":"department_admin"},422)
 downgraded=a.call("PATCH",f"/admin/users/{did}",{"role":"member"})
 assert downgraded["department_id"] is None and downgraded["preferred_department_id"] is None
 assert a.call("GET","/admin/audit?filter.action=application.approved")["total"]==2
 a.call("POST","/auth/logout",{});a.call("GET","/admin/users",code=401)
 print("PASS: real PostgreSQL and HTTP bootstrap/login, approvals and snapshots, alphanumeric IDs, compound filters, grant/revoke visibility, host allowlist, session revocation and audit.")
def main():
 assert os.environ.get("LAB_E2E_EPHEMERAL")=="1" and os.environ.get("DATABASE_URL"),"Use e2e/with-postgres.sh to provision disposable PostgreSQL"
 with socket.socket() as sock:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
 root=f"http://127.0.0.1:{port}";from secrets import token_hex
 with tempfile.TemporaryDirectory(prefix="lab-backend-e2e-") as d:
  key=pathlib.Path(d)/"master";key.write_bytes(os.urandom(32));key.chmod(0o600)
  token=token_hex(32);env={**os.environ,"LAB_BOOTSTRAP_TOKEN":token,"LAB_COOKIE_SECURE":"false","PUBLIC_ORIGIN":root,"BIND_ADDR":f"127.0.0.1:{port}","LAB_MASTER_KEY_FILE":str(key),"LAB_STORAGE_ROOT":d+"/blobs"}
  tls=os.environ.get("LAB_TEST_WEB_ADDR")
  if tls:
   env.update(PUBLIC_ORIGIN="https://"+tls,LAB_COOKIE_SECURE="true")
  with open(d+"/server.log","w+b") as slog:
   proc=subprocess.Popen([sys.argv[1]],env=env,stdout=slog,stderr=slog)
   try:
    for _ in range(150):
     if proc.poll() is not None:
      slog.seek(0);raise AssertionError("backend exited: "+slog.read(2000).decode())
     try:
      with urllib.request.urlopen(root+"/healthz",timeout=1) as C:
       if C.status==200:break
     except OSError:time.sleep(.1)
    else: raise AssertionError("Health timeout")
    if tls:
     from shared_https import ingress
     with ingress(d,root,tls):
      run("https://"+tls,token)
    else:
     run(root,token)
   finally:
    proc.terminate();proc.wait(timeout=10)
   # Start the same binary against the same PG data after the first process exits.
   if run.__name__=="run":
    reopened=subprocess.Popen([sys.argv[1]],env=env,stdout=slog,stderr=slog)
    try:
     for _ in range(150):
      try:
       if Client(root).call("GET","/setup")["initialized"]:break
      except OSError:time.sleep(.1)
     else:raise AssertionError("restart readiness timeout")
     again=Client(root);again.call("POST","/auth/login",{"username":"testadmin","password":"SyntHetic!2468"})
     assert again.call("GET","/admin/applications?filter.status=approved")["total"]==2
     print("PASS: idempotent process restart reuses the database, retained approvals and authentication.")
    finally:reopened.terminate();reopened.wait(timeout=10)
if __name__=="__main__":main()
