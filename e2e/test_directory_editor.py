import json,ldap,os,secrets,subprocess,time,re
from pathlib import Path
def start():
    p=Path('/tmp/test.conf')
    key=secrets.token_urlsafe(32)
    cfg=Path('/config/editor.conf').read_text()
    cfg=re.sub('^rootpw .*$', 'rootpw '+key,cfg,count=1,flags=re.M)
    cfg=re.sub('^ppolicy_default .*$', '',cfg,flags=re.M)
    p.write_text(cfg)
    base=re.search('^suffix "(.+)"',cfg,re.M)[1]
    proc=subprocess.Popen(['slapd','-f',str(p),'-h','ldaps://directory.lab.internal:1389','-d','0'])
    url='ldaps://directory.lab.internal:1389'
    ldap.set_option(ldap.OPT_X_TLS_CACERTFILE,'/config/ca.pem')
    conn=ldap.initialize(url)
    for i in range(60):
        try:
            conn.simple_bind_s('uid=root,cn=users,'+base,key)
            break
        except ldap.SERVER_DOWN: time.sleep(.1)
    def add(dn,**kwargs):
        conn.add_s(dn,[(k,[x.encode() for x in (v if isinstance(v,list) else [v])]) for k,v in kwargs.items()])
    add(base,objectClass=['top','domain'],dc=base.split(',')[0][3:])
    for kind in ['users','groups']:
        add('cn='+kind+','+base,objectClass='organizationalRole',cn=kind)
    user='uid=demo,cn=users,'+base
    sid='S-1-5-21-12345-12345-12345-'
    add(user,objectClass=['inetOrgPerson','posixAccount','sambaSamAccount'],uid='demo',sn='Demo',cn='Demo',uidNumber='10022',gidNumber='10012',homeDirectory='/home/demo',sambaSID=sid+'2001')
    add('cn=sample,cn=groups,'+base,cn='sample',gidNumber='10012',objectClass=['posixGroup','sambaGroupMapping'],sambaGroupType='2',sambaSID=sid+'2002')
    editor=ldap.initialize(url)
    editor.simple_bind_s('cn=editor,dc=directory-editor',Path('/run/secrets/directory_editor').read_text().strip())
    pw=secrets.token_urlsafe(32)
    editor.passwd_s(user,None,pw)
    attrs=conn.search_s(user,ldap.SCOPE_BASE,'(objectClass=*)',['sambaNTPassword','sambaPwdLastSet','userPassword'])[0][1]
    print("Generated directory attributes:",list(attrs))
    assert 'sambaNTPassword' in attrs and 'userPassword' in attrs
    check=ldap.initialize(url)
    check.simple_bind_s(user,pw)
    print('Test password accepted')
    return proc,editor,user,base

def execute(base,req):
    env=os.environ.copy()
    env['LAB_IDENTITY_TARGET_URI']='ldaps://directory.lab.internal:1389'
    env['LAB_IDENTITY_BASE']=base
    result=subprocess.run(['/usr/local/bin/lab-directory-editor'],input=json.dumps(req),
                          text=True,capture_output=True,check=True,env=env)
    return json.loads(result.stdout)

if __name__=='__main__':
    proc,c,_,base=start()
    try:
        req=dict(kind="user",name="newdemo",number=10050)
        password=secrets.token_urlsafe(30)
        changes=dict(uidNumber="10050",gidNumber="10012",loginShell="/bin/bash",
                     homeDirectory="/home/newdemo",sn="Demo")
        receipt=execute(base,dict(req,op="create",rid_base=2000,real_name="New Demo",email="demo@example.invalid",password=password,changes=changes))
        row=execute(base,dict(req,op="read"))
        assert receipt["smb"]=="initialized"
        assert row["fields"]["sambaSID"]=="S-1-5-21-12345-12345-12345-22100"
        assert row["fields"]["sambaPrimaryGroupSID"]=="S-1-5-21-12345-12345-12345-2002"
        assert row["fields"]["gidNumber"]=="10012"
        assert (row["fields"]["sn"],row["fields"]["givenName"]) == ("Demo","New")
        for level, label in [("teacher","教师"),("contractor","外包人员"),("other","其他"),("","")]:
            execute(base,dict(req,op="profile",profile={"displayName":"张斌","student_level":level}))
            fields=execute(base,dict(req,op="read"))["fields"]
            assert (fields["displayName"],fields["sn"],fields["givenName"],fields["employeeType"]) == ("张斌","张","斌",label)
        assert row["status"]["shadowLastChange"]==[str(int(time.time()//86400))]
        assert row["status"]["apple-generateduid"] and row["status"]["shadowExpire"]==["-1"]
        assert row["fields"]["shadowWarning"]=="7" and row["fields"]["gecos"]=="New Demo"
        assert not any(k.lower().endswith("password") for k in row["status"])
        execute(base,dict(req,op="profile",profile={"departmentNumber":"2025","employeeNumber":"2025001","mail":"new@example.invalid"}))
        row=execute(base,dict(req,op="read"))
        assert row["status"]["departmentNumber"]==["2025"] and row["status"]["employeeNumber"]==["2025001"]
        assert row["status"]["mail"]==["new@example.invalid"]
        client=ldap.initialize("ldaps://directory.lab.internal:1389")
        client.simple_bind_s(row["dn"],password)
        replacement=secrets.token_urlsafe(30)
        client.passwd_s(None,password,replacement)
        assert execute(base,dict(req,op="read"))["status"]["shadowLastChange"]==[str(int(time.time()//86400))]
        client.simple_bind_s(row["dn"],replacement)
        revision=execute(base,dict(req,op="read"))["revision"]
        assert execute(base,dict(req,op="password",revision=revision,password=password))["ok"]
        client.simple_bind_s(row["dn"],password)
        row=execute(base,dict(req,op="read"))
        assert execute(base,dict(req,op="write",revision=row["revision"],changes={"loginShell":"/bin/sh"}))["ok"]
        assert execute(base,dict(req,op="read"))["fields"]["loginShell"]=="/bin/sh"
        login = dict(req, op="sync_login", shell="/bin/bash", keys=[], expected=[])
        assert execute(base,login)["shell"] == "applied"
        assert execute(base,dict(req,op="read"))["fields"]["loginShell"] == "/bin/bash"
        assert execute(base,dict(login, keys=["new"], expected=["stale"])) == {"error":"conflict"}
        assert execute(base,dict(req,op="delete"))["ok"]
        assert execute(base,dict(req,op="read")) == {"error":"conflict"}
        print("User lifecycle passed")
    finally:
        proc.terminate()
        proc.wait()
