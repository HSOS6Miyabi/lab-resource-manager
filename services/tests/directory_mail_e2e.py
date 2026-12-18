#!/usr/bin/env python3
"""Only inside with-postgres.sh + identity/tests/live_directory.py --run.
Exercise the production UDS adapter; never fall back to an unprotected transport.
Creates no real users, no relayed email. Does not print tokens or passwords."""
import http.cookiejar, json, os, secrets, socket, stat, subprocess, sys, tempfile, time
from pathlib import Path
from urllib import request, error, parse
from contextlib import ExitStack
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'e2e'))
from mailfixture import Sink, token_link
def need(ok, summary):
    if not ok: raise RuntimeError(summary)
def fresh_port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
class API:
    def __init__(self,base):
        self.base=base;self.opener=request.build_opener(request.ProxyHandler({}),request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def call(self,path,payload=None,method=None,expected=200):
        method=method or ('POST' if payload is not None else 'GET')
        body=json.dumps(payload).encode() if payload is not None else None
        req=request.Request(self.base+'/api/v1'+path,data=body,method=method,headers={'Origin':self.base,'Content-Type':'application/json'})
        try:res=self.opener.open(req,timeout=32)
        except error.HTTPError as e:res=e
        with res:
            need(res.status==expected, f'{method} {path}: expected {expected}, received {res.status}')
            return json.loads(res.read(65536))
def main():
    db=parse.urlsplit(os.getenv('DATABASE_URL',''))
    need(os.environ.get('LAB_E2E_EPHEMERAL')=='1' and db.hostname=='127.0.0.1' and db.path=='/lab_acceptance','refusing non-test database')
    need(os.environ.get('LAB_TEST_IDENTITY_USERNAME')=='alice' and os.environ.get('LAB_TEST_IDENTITY_UID_NUMBER')=='14001' and os.environ.get('LAB_TEST_IDENTITY_EMAIL')=='alice@example.invalid' and os.environ.get('LAB_TEST_IDENTITY_SOURCE')=='pilot','refusing non-synthetic identity')
    sock=Path(os.environ['LAB_IDENTITY_SOCKET']).resolve()
    need(sock.is_socket() and any(x.startswith('lab-directory-') for x in sock.parts),'requires the ephemeral identity UDS fixture')
    pwdfile=Path(os.environ['LAB_TEST_IDENTITY_PASSWORD_FILE']).resolve()
    need(stat.S_IMODE(pwdfile.stat().st_mode)==0o600 and pwdfile.is_relative_to(next(x for x in sock.parents if x.name.startswith('lab-directory-'))),'refusing non-fixture secrets')
    old=pwdfile.read_text().strip();np='Dir1!'+secrets.token_urlsafe(24)
    binary=Path(os.getenv('LAB_API_BIN',ROOT/'backend/target/debug/lab-resource-manager')).resolve()
    need(binary.is_file(),'build the lab API binary with services enabled')
    with tempfile.TemporaryDirectory(prefix='lab-recovery-') as t,Sink() as sink,ExitStack() as stack:
        p=Path(t);key=p/'master';key.write_bytes(secrets.token_bytes(32));key.chmod(0o600)
        port=fresh_port();base=f'http://127.0.0.1:{port}';bt=secrets.token_hex(30);adminpw='Admin1!'+secrets.token_urlsafe(24)
        env={**os.environ,'LAB_BOOTSTRAP_TOKEN':bt,'LAB_MASTER_KEY_FILE':str(key),'LAB_STORAGE_ROOT':str(p/'blobs'),'LAB_COOKIE_SECURE':'false','BIND_ADDR':f'127.0.0.1:{port}','PUBLIC_ORIGIN':base}
        env.pop('LAB_BOOTSTRAP_TOKEN_FILE',None)
        api=subprocess.Popen([str(binary)],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        def stop():
            api.terminate()
            try:api.wait(timeout=5)
            except subprocess.TimeoutExpired:api.kill();api.wait()
        stack.callback(stop)
        admin=API(base);anon=API(base);member=API(base)
        for _ in range(150):
            need(api.poll() is None,'isolated API exited')
            try:
                if admin.call('/setup')['initialized'] is False:break
                raise RuntimeError('refusing initialized database')
            except error.URLError:time.sleep(.1)
        else: raise RuntimeError('isolated API did not become ready')
        admin.call('/setup',{'username':'synthetic_admin','real_name':'测试管理员','email':'admin@example.invalid','password':adminpw,'bootstrap_token':bt})
        admin.call('/auth/login',{'username':'synthetic_admin','password':adminpw})
        admin.call('/admin/settings/smtp',{'host':'127.0.0.1','port':sink.server_address[1],'from':'lab@example.invalid','mode':'local_capture'},'PUT')
        plan=admin.call('/admin/directory/preflight',{'source_id':'pilot'})
        need(plan['apply_enabled'] is True,'fixture preflight must authorize this synthetic import')
        admin.call('/admin/directory/apply',{'plan_id':plan['plan_id']})
        u=member.call('/auth/login',{'username':'alice','password':old})
        need(u['uid_number']==14001 and u['migrated'],'imported identity/UID or old-password login did not match')
        member.call('/me/email',{'email':'alice@example.invalid'})
        verify=token_link(sink.match('alice@example.invalid','验证你的邮箱'),base).split('#verify_email=')[1]
        anon.call('/auth/verify-email',{'token':verify})
        anon.call('/auth/forgot-password',{'email':'alice@example.invalid'})
        reset=token_link(sink.match('alice@example.invalid','重置你的密码'),base).split('#reset_password=')[1]
        anon.call('/auth/reset-password',{'token':reset,'password':np})
        anon.call('/auth/reset-password',{'token':reset,'password':np},expected=422)
        member.call('/me',expected=401)
        fresh=API(base);fresh.call('/auth/login',{'username':'alice','password':old},expected=401)
        u=fresh.call('/auth/login',{'username':'alice','password':np})
        need(u['uid_number']==14001 and u['smb_state']=='unverified' and not u['suggest_password_change'],'directory recovery incorrectly claimed SMB, changed UID, or did not update verified reset indicator')
        print('PASS: same-run OpenLDAP TLS + protected UDS + PostgreSQL + Rust HTTP + SMTP capture; import, old-password login, mailbox ownership, single-use reset, session invalidation, old-password rejection and new-password LDAP bind. No SMB/RDP claim.')
if __name__=='__main__':main()
