import ldap,os,secrets,subprocess,time,re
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
if __name__=='__main__':
    import directory_editor as editor
    proc,c,_,base=start()
    req=dict(kind="user",name="newdemo",number=10050)
    password=secrets.token_urlsafe(30)
    changes=dict(uidNumber="10050",gidNumber="10012",loginShell="/bin/bash",
                 homeDirectory="/home/newdemo",sn="Demo")
    receipt=editor.execute(c,base,dict(req,op="create",rid_base=2000,real_name="New Demo",email="demo@example.invalid",password=password,changes=changes))
    row=editor.execute(c,base,dict(req,op="read"))
    assert receipt["smb"]=="initialized"
    assert row["fields"]["sambaSID"]=="S-1-5-21-12345-12345-12345-22100"
    assert row["fields"]["sambaPrimaryGroupSID"]=="S-1-5-21-12345-12345-12345-2002"
    assert row["fields"]["gidNumber"]=="10012"
    assert (row["fields"]["sn"],row["fields"]["givenName"]) == ("Demo","New")
    for display, surname, given in [("张斌","张","斌"),("欧阳明","欧阳","明"),
                                    ("Alice Mary Smith","Smith","Alice Mary"),
                                    ("Ludwig van Beethoven","van Beethoven","Ludwig"),
                                    ("Smith, Jane","Smith","Jane"),("Jiahui","Jiahui","")]:
        assert editor.name_fields(display) == {"displayName":display,"sn":surname,"givenName":given}
    for level, label in [("teacher","教师"),("contractor","外包人员"),("other","其他"),("","")]:
        editor.execute(c,base,dict(req,op="profile",profile={"displayName":"张斌","student_level":level}))
        fields=editor.execute(c,base,dict(req,op="read"))["fields"]
        assert (fields["displayName"],fields["sn"],fields["givenName"],fields["employeeType"]) == ("张斌","张","斌",label)
    assert row["status"]["shadowLastChange"]==[str(int(time.time()//86400))]
    assert row["status"]["apple-generateduid"] and row["status"]["shadowExpire"]==["-1"]
    assert row["fields"]["shadowWarning"]=="7" and row["fields"]["gecos"]=="New Demo"
    assert not any(k.lower().endswith("password") for k in row["status"])
    editor.execute(c,base,dict(req,op="profile",profile={"departmentNumber":"2025","employeeNumber":"2025001","mail":"new@example.invalid"}))
    row=editor.execute(c,base,dict(req,op="read"))
    assert row["status"]["departmentNumber"]==["2025"] and row["status"]["employeeNumber"]==["2025001"]
    assert row["status"]["mail"]==["new@example.invalid"]
    client=ldap.initialize("ldaps://directory.lab.internal:1389")
    client.simple_bind_s(row["dn"],password)
    replacement=secrets.token_urlsafe(30)
    client.passwd_s(None,password,replacement)
    assert editor.execute(c,base,dict(req,op="read"))["status"]["shadowLastChange"]==[str(int(time.time()//86400))]
    client.simple_bind_s(row["dn"],replacement)
    editor.execute(c,base,dict(req,op="password",revision=editor.execute(c,base,dict(req,op="read"))["revision"],password=password))
    client.simple_bind_s(row["dn"],password)
    row=editor.execute(c,base,dict(req,op="read"))
    editor.execute(c,base,dict(req,op="write",revision=row["revision"],changes={"loginShell":"/bin/sh"}))
    assert editor.execute(c,base,dict(req,op="read"))["fields"]["loginShell"]=="/bin/sh"
    login = dict(req, op="sync_login", shell="/bin/bash", keys=[], expected=[])
    assert editor.execute(c,base,login)["shell"] == "applied"
    assert editor.execute(c,base,dict(req,op="read"))["fields"]["loginShell"] == "/bin/bash"
    try:
        editor.execute(c,base,dict(login, keys=["new"], expected=["stale"]))
    except editor.Conflict:
        pass
    else:
        raise AssertionError("unexpected directory key changes must require review")
    editor.execute(c,base,dict(req,op="delete"))
    try:
        editor.execute(c,base,dict(req,op="read"))
    except editor.Conflict:
        print("User lifecycle passed")
    else:
        raise AssertionError()
    proc.terminate()
    proc.wait()
