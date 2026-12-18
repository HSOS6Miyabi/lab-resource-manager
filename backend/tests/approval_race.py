#!/usr/bin/env python3
"""Concurrent approvals for two departments using the same default login; real PostgreSQL required."""
import concurrent.futures, datetime as dt, json, threading, urllib.request, urllib.error
import core_e2e as check

def run_race(root, bt):
    admin=check.Client(root)
    pw="RaceTest!2468"
    admin.call("POST","/setup",dict(bootstrap_token=bt,username="raceadmin",password=pw,email="admin@example.test",real_name="测试管理员"))
    admin.call("POST","/auth/login",dict(username="raceadmin",password=pw))
    public=check.Client(root); expires=(dt.date.today()+dt.timedelta(days=30)).isoformat()
    records=[]
    for letter in ["A","B"]:
        dep=admin.call("POST","/admin/departments",dict(name="碰撞部门"+letter))["id"]
        lab=admin.call("POST","/admin/labs",dict(name="负责人"+letter,department_id=dep))["id"]
        invite=admin.call("POST","/admin/invitations",dict(department_id=dep))
        public.call("POST","/applications",dict(invite_token=invite["token"],real_name="王明",email=f"app-{letter.lower()}@example.test",lab_id=lab,student_level="graduate",expires_on=expires,reason="合成并发测试"))
        aid=admin.call("GET",f"/admin/applications?filter.department_id={dep}")["items"][0]["id"]
        assert admin.call("GET",f"/admin/applications/{aid}/defaults")["username"]=="wangming"
        records.append(aid)
    cookie=next(iter(next(h.cookiejar for h in admin.http.handlers if hasattr(h,"cookiejar"))))
    lock=threading.Barrier(2)
    def submit(id):
        payload=json.dumps({"username":"wangming","password":pw}).encode()
        req=urllib.request.Request(f"{root}/api/v1/admin/applications/{id}/approve",method="POST",data=payload,headers={"Content-Type":"application/json","Cookie":cookie.name+"="+cookie.value})
        lock.wait(timeout=10)
        try:r=urllib.request.urlopen(req,timeout=25)
        except urllib.error.HTTPError as e:r=e
        with r:return id,r.getcode(),json.load(r)
    with concurrent.futures.ThreadPoolExecutor(2) as ex:result=list(ex.map(submit, records))
    assert sorted(v[1] for v in result)==[200,409],result
    loser=next(v for v in result if v[1]==409)
    assert loser[2]["error"]["code"]=="username_taken"
    assert admin.call("GET",f"/admin/applications/{loser[0]}/defaults")["username"]=="wangming2"
    admin.call("POST",f"/admin/applications/{loser[0]}/approve",{"username":"wangming2","password":pw})
    assert admin.call("GET","/admin/applications?filter.status=approved")["total"]==2
    print("PASS: concurrent departmental approvals with identical usernames; exactly one first commit, stale suggestion safely rejected and retry assigned suffixed global login.")

if __name__=="__main__":
    check.run=run_race;check.main()

