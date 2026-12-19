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
    proc,*_=start()
    proc.terminate()
    proc.wait()
