#!/usr/bin/env python3
"""A single real PostgreSQL + Rust process, statically trusted proxy metadata, and local SMTP sink."""
import datetime as dt, json, os, pathlib, sys, urllib.error, urllib.parse, urllib.request
import core_e2e as check
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[2]/"e2e"))
from mailfixture import Sink, token_link

def run_multisite(root, bootstrap):
    primary_host=urllib.parse.urlsplit(root).netloc
    secondary_host="second.example.test"
    LAB="X-Lab-Public-Base-Path"
    a={"Host":primary_host,LAB:"/lab","Origin":root}
    b={"Host":secondary_host,LAB:"/","Origin":"https://"+secondary_host}
    c={**b,LAB:"/teams/lab"}
    def api(method,path,headers,body=None,status=200):
        req=urllib.request.Request(root+"/api/v1"+path,data=None if body is None else json.dumps(body).encode(),method=method,headers={"Content-Type":"application/json",**headers})
        try: resp=urllib.request.urlopen(req,timeout=15)
        except urllib.error.HTTPError as e: resp=e
        with resp:
            data=json.load(resp)
            assert resp.status==status,(method,path,status,resp.status,data.get("error"))
            return data,resp.headers
    get=lambda p,h,st=200: api("GET",p,h,status=st)[0]
    post=lambda p,h,d,st=200: api("POST",p,h,d,st)[0]
    get("/setup",{"Host":primary_host},421)
    for forged in [
        {**a,LAB:"/"},
        {**a,LAB:"/lab/"},
        {**a,LAB:"/lab/../other"},
        {**a,LAB:"/lab%2f"},
        {**a,"Host":"unknown.example.test","X-Forwarded-Host":primary_host},
        {**b,"Host":"unrelated.example.test","Forwarded":f'host={secondary_host}'},
    ]: assert get("/setup",forged,421)["error"]["code"]=="unrecognized_public_site"
    cred={"username":"siteadmin","password":"Synthetic!MultiSite77"}
    setup={**cred,"bootstrap_token":bootstrap,"real_name":"合成管理员","email":"siteadmin@example.invalid"}
    post("/setup",{**a,"Origin":b["Origin"]},setup,403)
    post("/setup",a,setup);assert get("/setup",b)["initialized"] is True
    def login(profile,path,secure):
        out,hd=api("POST","/auth/login",profile,cred)
        set_cookie=hd["Set-Cookie"]
        assert f"Path={path};" in set_cookie and "Domain=" not in set_cookie
        assert ("; Secure" in set_cookie)==secure and "; HttpOnly" in set_cookie
        cookie=set_cookie.split(";")[0]
        return {**profile,"Cookie":cookie},out["id"]
    aa,uid=login(a,"/lab/",False);bb,bid=login(b,"/",True);cc,cid=login(c,"/teams/lab/",True)
    assert uid==bid==cid
    assert get("/me",aa)["username"]==get("/me",bb)["username"]==get("/me",cc)["username"]
    def replay(dst,src):
        return {**dst,"Cookie":dst["Cookie"].split("=")[0]+"="+src["Cookie"].split("=")[1]}
    # The server binds the token to its site independently from browser cookie protections.
    get("/me",replay(bb,aa),401);get("/me",replay(cc,bb),401);get("/me",replay(aa,cc),401)
    get("/me",{**aa,"Cookie":aa["Cookie"]+"; "+aa["Cookie"]},401)
    post("/auth/logout",replay(bb,aa),{});get("/me",aa)
    out,hd=api("POST","/auth/logout",bb,{})
    assert "Path=/;" in hd["Set-Cookie"] and "Max-Age=0" in hd["Set-Cookie"]
    get("/me",bb,401);get("/me",aa);get("/me",cc)
    post("/admin/departments",{**aa,"Origin":b["Origin"]},{"name":"不应写入"},403)
    dep=post("/admin/departments",aa,{"name":"合成多入口部门"})["id"]
    labs=post("/admin/labs",cc,{"name":"合成负责人","department_id":dep})
    iv1=post("/admin/invitations",aa,{"department_id":dep})
    iv2=post("/admin/invitations",cc,{"department_id":dep})
    assert iv1["url"]==root+"/lab/#apply="+iv1["token"]
    assert iv2["url"]=="https://"+secondary_host+"/teams/lab/#apply="+iv2["token"]
    assert post("/public/invitations/resolve",c,{"token":iv1["token"]})["department_id"]==dep
    with Sink() as mail:
        api("PUT","/admin/settings/smtp",aa,{"host":"127.0.0.1","port":mail.server_address[1],"from":"lab@example.invalid","mode":"local_capture"})
        post("/applications",c,{"invite_token":iv2["token"],"real_name":"合成学生","email":"applicant@example.invalid","lab_id":labs["id"],"expires_on":(dt.date.today()+dt.timedelta(days=10)).isoformat(),"reason":"合成多入口验收","student_level":"graduate"})
        msg=mail.match("applicant@example.invalid","验证你的邮箱")
        url=token_link(msg,root+"/lab");assert url.startswith(root+"/lab/#verify_email=")
    print("PASS: shared database at primary subpath and second-domain root, a third same-host prefix, consistent origin separation, path-specific browser cookies, different-session logout/replay guards, ingress-local invitation links and canonical-only SMTP link.")
if __name__=="__main__":
    os.environ["PUBLIC_BASE_PATH"]="/lab/"
    os.environ["PUBLIC_SITES"]='[{"origin":"https://second.example.test"},{"origin":"https://second.example.test","base_path":"/teams/lab"}]'
    check.run=run_multisite
    check.main()

