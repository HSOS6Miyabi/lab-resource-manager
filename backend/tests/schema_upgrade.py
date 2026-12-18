#!/usr/bin/env python3
"""Upgrade a snapshot of this project's previous working PostgreSQL schema (synthetic records only)."""
import hashlib, os, pathlib, re, secrets, shutil, subprocess, urllib.parse
import core_e2e as check
def main():
    assert os.environ.get("LAB_E2E_EPHEMERAL")=="1"
    root=pathlib.Path(__file__).resolve().parent
    pg=os.environ.get("LAB_TEST_PSQL") or shutil.which("psql") or str(root.parents[1]/"e2e"/".runtime"/"apt"/"pgroot"/"usr"/"lib"/"postgresql"/"17"/"bin"/"psql")
    u=urllib.parse.urlsplit(os.environ["DATABASE_URL"]); env={**os.environ,"PGHOST":u.hostname,"PGPORT":str(u.port),"PGUSER":u.username,"PGDATABASE":u.path[1:],"PGPASSWORD":urllib.parse.unquote(u.password)}
    t=secrets.token_hex(32)
    salt=hashlib.sha256(t.encode()).hexdigest()
    seed=(root/"pg_pre_department.sql").read_text()+f"""
INSERT INTO users(username,real_name,role,email) VALUES ('originaladmin','旧版管理员','admin','orig-admin@example.test'),('originalmember','旧版成员','member','orig-member@example.test');
UPDATE users SET uid_number=1000031,gid_number=1000031 WHERE id=2;
INSERT INTO users(username,real_name,role,email,migrated,uid_number,gid_number) VALUES ('orphangroup','真实目录缺组的合成账号','member','imported@example.test',true,1000032,1000032),('collisiongroup','命名冲突','member','collision@example.test',false,1000033,1000033);
INSERT INTO directory_groups(name,gid_number) VALUES ('lab-u-1000033',1000044);
INSERT INTO resources(name,kind)VALUES('旧版资源','server');
INSERT INTO resource_groups(name)VALUES('旧版权限组');
INSERT INTO group_members VALUES (2,1);INSERT INTO group_grants VALUES (1,1);
INSERT INTO applications(kind,owner_id,snapshot,status) VALUES('new',2,'{{"real_name":"旧姓名","student_number":"A0007"}}','approved');
INSERT INTO sessions VALUES(decode('{salt}','hex'),1,now()+interval '1 day');
"""
    subprocess.run([pg,"-X","-q","-v","ON_ERROR_STOP=1"],env=env,input=seed.encode(),stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True)
    def verify(api,unused):
        adm=check.Client(api)
        def get(path):return adm.call("GET",path,extra={"Cookie":"lab_session="+t})
        assert get("/me")["role"]=="admin" and get("/me")["department_id"] is None
        assert get("/admin/departments")["total"]==0
        assert get("/admin/users/2")["group_ids"]==[1]
        assert get("/admin/groups")["items"][0]["resource_ids"]==[1]
        assert get("/admin/applications")["items"][0]["snapshot"]["student_number"]=="A0007"
        assert get("/admin/resources")["items"][0]["department_ids"]==[]
        samba=get("/admin/system/samba-sid")
        assert re.fullmatch(r"S-1-5-21-(?:[1-9][0-9]{0,9}-){2}[1-9][0-9]{0,9}", samba["prefix"]), samba
        assert all(0 < int(x) <= 2**32 - 1 for x in samba["prefix"].split("-")[4:])
        assert samba["locked"] is False
        assert get("/admin/system/samba-sid")==samba
        assert get("/admin/users/2")["uid_number"]==1000031
        q=subprocess.run([pg,"-X","-qAt","-v","ON_ERROR_STOP=1","-c","SELECT count(*) FROM effective_grants WHERE user_id=2 AND resource_id=1"],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True)
        assert q.stdout.strip()==b"1"
        q=subprocess.run([pg,"-X","-qAt","-v","ON_ERROR_STOP=1","-c","SELECT gid_number||':'||name||':'||provenance FROM directory_groups ORDER BY gid_number"],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True)
        assert q.stdout.decode().strip().splitlines()==["1000031:lab-u-1000031:portal","1000044:lab-u-1000033:imported"]
        print("PASS: previous-working-schema SQL upgrade preserves existing account/session, unassigned group grant edge, resource, original immutable application, and initializes a stable Samba SID prefix.")
    check.run=verify;check.main()
if __name__=="__main__":main()
