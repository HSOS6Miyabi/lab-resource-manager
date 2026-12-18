"""Dedicated Rust TLS verifier on isolated PostgreSQL; no actual OS PAM policy changes."""
import datetime
import json
import os
import secrets
from pathlib import Path
import ssl
import subprocess
import tempfile
import urllib.error
import urllib.request
from urllib.parse import urlsplit

def verified(base,ca):
    context=ssl.create_default_context(cafile=ca)
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kw):return None
    op=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context),NoRedirect())
    def request(path,bearer=None,form=None):
        header={"Accept":"application/json"}
        if bearer:header["Authorization"]="Bearer "+bearer
        raw=None
        if form is not None:
            header['Content-Type']='application/json';raw=json.dumps(form).encode()
        try:
            with op.open(urllib.request.Request(base+path,headers=header,data=raw),timeout=7) as r:return r.status,r.read(8192)
        except urllib.error.HTTPError as e:return e.code,e.read(8192)
    return request

def glibc_nss(module,feed,user,*,gone=None):
    """Pass authentic TLS feed into a process-private lease (not a production cache writer)."""
    with tempfile.TemporaryDirectory(prefix='qa-lab-pam-nss-',dir='/tmp') as tmp:
        folder=Path(tmp);(folder/'libnss_lab.so.2').symlink_to(Path(module).resolve(strict=True))
        lease=folder/'lease.json'
        ev={**os.environ,'LD_LIBRARY_PATH':str(folder),'LAB_NSS_FIXTURE_CACHE':str(lease),'LC_ALL':'C'}
        members=[{'name':x['username'],'uid':x['uid_number'],'gid':x['gid_number'],'home':x['home_directory'],'shell':x['shell'],'groups':x['unix_groups']} for x in feed['users']]
        e=int(datetime.datetime.fromisoformat(feed['expires_at']).timestamp())
        def write(expires):
            staging=folder/'staging.json';staging.write_text(json.dumps({'expires_at':expires,'members':members}));staging.chmod(0o600);staging.replace(lease)
        def get(database,value):
            return subprocess.run(['/usr/bin/getent','-s','lab',database,str(value)],env=ev,capture_output=True,text=True,timeout=8)
        write(e)
        if gone:
            g=get('passwd',gone)
            assert g.returncode==2 and not g.stdout, 'getent found a user removed by the real TLS grant endpoint'
            return
        x=next(c for c in members if c['name']==user['username'])
        group=next(g for g in x['groups'] if g['gid_number']==x['gid'])
        match=f"{x['name']}:x:{x['uid']}:{x['gid']}::{x['home']}:{x['shell']}"
        assert get('passwd',x['name']).stdout.strip()==match
        assert get('passwd',x['uid']).stdout.strip()==match
        assert get('group',x['gid']).stdout.startswith(f"{group['name']}:x:{x['gid']}:")
        assert str(x['gid']) in get('initgroups',x['name']).stdout.split()[1:]
        write(int(datetime.datetime.now(datetime.timezone.utc).timestamp())-2)
        assert get('passwd',x['name']).returncode==2

def run(i,d):
    base,ca,other_ca=i['pam_tls']
    assert urlsplit(base).hostname=='127.0.0.1'
    req=verified(base,ca);assert req('/api/v1/setup')[0]==404
    primary=d['a_id'];other=d['b_id'];j=i['jout'];a=i['admin'];u=d['fallback'];pw=i['dept_password']
    authentication='/api/v1/host/pam/auth';account='/api/v1/host/pam/account'
    subject={k:u[k] for k in ('username','uid_number','gid_number')}
    good={**subject,'password':pw}
    cases={}
    def tested(name,path,token,payload,expect):
        status,data=req(path,token,payload)
        assert status==expect,f'{name} expected HTTP {expect}, got {status}'
        assert pw.encode() not in data and len(data)<8192
        cases[name]=status
        return data
    g=json.loads(tested('trusted CA & scoped host grants','/api/v1/host/grants',primary,None,200))
    assert g['resource_id']==d['host1'] and u['username'] in [x['username'] for x in g['users']]
    nss=os.getenv('LAB_NSS_FIXTURE_MODULE')
    if nss:
        glibc_nss(nss,g,u)
        cases['actual glibc getent from dedicated TLS feed']='PASS (private fixture lease)'

    initial=json.loads(tested('correct password',authentication,primary,good,200))
    assert initial['ok'] is True
    if 'credential_epoch' in initial:
        assert initial['user_id']==u['id'] and initial['resource_id']==d['host1'] and isinstance(initial['credential_epoch'],int)

    tested('PAM account phase without password',account,primary,subject,200)
    tested('wrong password',authentication,primary,{**subject,'password':'Definitely-wrong1!'},401)
    tested('valid credentials on unauthorized host',authentication,other,good,401)
    tested('unauthorized host account denied',account,other,subject,401)
    tested('invalid host token',authentication,'0'*64,good,401)
    tested('UID mismatch',authentication,primary,{**good,'uid_number':u['uid_number']+1},401)
    tested('GID mismatch',authentication,primary,{**good,'gid_number':u['gid_number']+1},401)
    tested('no password accepted on account route',account,primary,good,401)
    def cert_fail(name,q):
        try:q(authentication,primary,good)
        except urllib.error.URLError as e:
            assert isinstance(e.reason,ssl.SSLCertVerificationError);cases[name]='TLS verification refused'
        else:raise AssertionError('Untrusted certificate accepted: '+name)
    cert_fail('untrusted CA',verified(base,other_ca))
    cert_fail('wrong certificate hostname',verified(base.replace('127.0.0.1','localhost'),ca))
    # No credential sent to unencrypted/ordinary web listeners even in this synthetic test.
    r=i['anon'].request.post(i['base']+authentication, data={},headers={'Content-Type':'application/json'})
    assert r.status==404
    cases['ordinary portal explicitly not an authenticator']=404
    current=good
    if 'credential_epoch' in initial:
        changed='Qa-Linux!'+secrets.token_hex(8)
        j(d['member_context'],'POST','/me/password',{'current_password':pw,'new_password':changed})
        tested('old password fails after genuine password change',authentication,primary,good,401)
        current={**subject,'password':changed}
        refreshed=json.loads(tested('new password advances credential epoch',authentication,primary,current,200))
        assert refreshed['credential_epoch']>initial['credential_epoch']
    j(a,'PATCH',f'/admin/users/{u["id"]}',{'state':'disabled'})
    tested('disabled account denied',authentication,primary,current,401)
    tested('disabled account phase denied',account,primary,subject,401)
    j(a,'PATCH',f'/admin/users/{u["id"]}',{'state':'active'})
    j(a,'PUT',f'/admin/users/{u["id"]}/grants',{'resource_ids':[d['host1']],'group_ids':[]})
    tested('reactivated fresh grant',account,primary,subject,200)
    j(a,'PUT',f'/admin/users/{u["id"]}/grants',{'resource_ids':[],'group_ids':[]})
    tested('revoked host grant denies new sessions',authentication,primary,current,401)
    if nss:
        fresh=json.loads(tested('fresh TLS grant lease after revoke','/api/v1/host/grants',primary,None,200))
        glibc_nss(nss,fresh,u,gone=u['username'])
        cases['revocation from live host feed no longer resolves through getent']='PASS'

    raw=json.dumps(j(a,'GET','/admin/audit'));assert pw not in raw and primary not in raw
    (i['out']/'pam-tls-receipt.json').write_text(json.dumps({'status':'PASS','backend':'actual dedicated Rust listener / PostgreSQL. Loopback and synthetic CA, synthetic user only.','cases':cases,'not_tested':['physical host sshd','OS PAM account/session','NSS deployment']},ensure_ascii=False,indent=2)+'\n')
