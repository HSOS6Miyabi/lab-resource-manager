"""Two exact HTTPS site profiles on real Nginx/Rust/PostgreSQL, no external DNS."""
from __future__ import annotations
import argparse, base64, datetime, hashlib, http.client, json, os, re, secrets, shutil, ssl, subprocess, tempfile, time, urllib.request
from pathlib import Path
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright, expect
from mailfixture import Sink, body
from native_runner import free_port

ROOT=Path(__file__).resolve().parent.parent
SITE_A="localhost";SITE_B="127.0.0.1";ELSE="other.lab-qa.invalid"
def digest(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def tls(t):
    crt=t/'qa-cert.pem';key=t/'qa-key.pem'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
        '-subj','/CN=Lab private eligibility fixture','-addext',f'subjectAltName=DNS:{SITE_A},DNS:{ELSE},IP:127.0.0.1'+(f',DNS:{SITE_B}' if SITE_B!='127.0.0.1' else ''),
        '-addext','basicConstraints=critical,CA:TRUE','-keyout',str(key),'-out',str(crt)],capture_output=True,check=True)
    x=subprocess.run(['openssl','x509','-in',str(crt),'-pubkey','-noout'],capture_output=True,check=True).stdout
    der=subprocess.run(['openssl','pkey','-pubin','-outform','der'],input=x,capture_output=True,check=True).stdout
    return crt,key,base64.b64encode(hashlib.sha256(der).digest()).decode()

def shot(p,d,title,steps,w):
    # CSS/pixel mask AND physically blank sensitive native-dialog inputs before painting.
    secret=':is(input,textarea):is([type=password],[name*=password i],[name*=token i],[name*=secret i],[name=invitation_link])'
    p.evaluate("""sel=>{window.__mask=new Map();for(const e of document.querySelectorAll(sel)){window.__mask.set(e,e.value);e.value='';e.dataset.qaSecret='1'}}""",secret)
    try:
        dims=p.evaluate("()=>[document.documentElement.clientWidth,document.documentElement.scrollWidth]")
        assert dims[0]==w and dims[1]<=w+1
        name=f'{len(steps)+1:03d}-{title}.png';target=d/name
        p.screenshot(path=str(target),full_page=True,animations='disabled',mask=[p.locator(secret)],mask_color='#666',style='[data-qa-secret]{color:transparent!important;-webkit-text-fill-color:transparent!important;text-shadow:none!important;background:#666!important}')
        steps.append({'step':title,'path':name,'sha256':digest(target),'viewport':dims[0],'document':dims[1]})
    finally:p.evaluate("""()=>{for(const [e,v] of window.__mask){e.value=v;delete e.dataset.qaSecret}delete window.__mask}""")

def full_journey(a,t,base,second,cert,pin,primary,port,root_token,mail):
    result=[];cases=[];assets=[]
    prefix=a.prefix.rstrip('/')
    def raw(host,path,method='GET',headers=None,content=None):
        c=http.client.HTTPSConnection('127.0.0.1',port,context=ssl.create_default_context(cafile=str(cert)),timeout=8)
        try:
            c.request(method,path,body=content,headers={'Host':host,**(headers or {})})
            rr=c.getresponse()
            return rr.status,dict(rr.getheaders()),rr.read(134217728)
        finally:c.close()
    ha=f'{SITE_A}:{port}';hb=f'{SITE_B}:{port}'
    if prefix:
        code,h,_=raw(ha,prefix+'?a=z%2F%2B&b=%E4%B8%AD')
        assert code==308 and h['Location']==prefix+'/?a=z%2F%2B&b=%E4%B8%AD'
        for url in ['/api/v1/setup','/assets/not-ours.js','/another-app/','/lab-other/api/v1/setup']:
            assert raw(ha,url)[0]==404,'mount intercepted unrelated path '+url
        assert raw(hb,prefix+'/api/v1/setup')[0]==404
    assert raw(f'{ELSE}:{port}',prefix+'/')[0]==421
    for h,path in [(ha,prefix+'/'),(hb,'/')]:
        response=raw(h,path);assert response[0]==200 and b'<html' in response[2],f'nginx auto target served unexpected static response: {response[0]}'
    assert raw(f'{SITE_A}:{port+1}',prefix+'/')[0]==421
    for host,pre,fo in [(ha,prefix,'/'),(hb,'',prefix or '/invalid')]:
        assert raw(host,pre+'/api/v1/setup',headers={'X-Lab-Public-Base-Path':fo,'X-Forwarded-Host':f'{ELSE}:{port}','X-Forwarded-Prefix':'/wrong'})[0]==200
        assert raw(host,pre+'/api/v1/host/pam/account','POST',{'Content-Type':'application/json'},'{"username":"fixture","uid_number":1001,"gid_number":1001}')[0]==401
    cases.extend(['exact Host and runtime path profiles','overwrite synthetic incoming proxy headers','PAM requires a host token at both HTTPS entrances'])
    if prefix:cases+=['canonical slash preserves encoded query','reject unrelated prefixes/path']
    adminpw='Qa-Prefix!'+secrets.token_hex(8)
    newpw='Qa-New-Prefix!'+secrets.token_hex(8)
    with sync_playwright() as p:
        aliases=[f'--host-resolver-rules=MAP {SITE_A} 127.0.0.1,MAP {SITE_B} 127.0.0.1,EXCLUDE localhost'] if a.named_hosts else []
        browser=p.chromium.launch(executable_path=os.environ['LAB_CHROME'],headless=True,
          args=['--disable-dev-shm-usage','--no-proxy-server','--ignore-certificate-errors-spki-list='+pin,
            '--disable-quic',*aliases])
        def ctx():
            b=browser.new_context(viewport={'width':a.width,'height':850},has_touch=a.width<600,is_mobile=a.width<600,
                locale='zh-CN',timezone_id='UTC',reduced_motion='reduce')
            b.set_default_timeout(8000);return b
        c=ctx();pa=c.new_page();pb=c.new_page();clean=ctx();anon=clean.new_page()
        def goto(page,which,route=''):
            url=which+'/#/'+route
            if page.url==url:page.reload()
            else:page.goto(url)
            page.wait_for_load_state('networkidle'); expect(page.locator('#main')).to_be_visible()
        def req(page,which,m,path,data=None):
            url=which+'/api/v1'+path
            value=page.evaluate("""async ({url,m,data})=>{let r=await fetch(url,{method:m,credentials:'same-origin',headers: {'Content-Type':'application/json'}, ...(data===null?{}:{body:JSON.stringify(data)})});let x=null;try{x=await r.json()}catch{}return [r.status,x]}""",dict(url=url,m=m,data=data))
            return value
        def j(page,which,m,path,data=None):
            status,value=req(page,which,m,path,data)
            assert status<300,f'API {m} {path} got {status}'
            return value
        def fill(page,form,values):
            for k,v in values.items():
                f=page.locator(f'form[data-f="{form}"] [name="{k}"]').first
                if f.evaluate('e=>e.tagName')=='SELECT':f.select_option(str(v))
                else:f.fill(str(v))
        def submit(page,form):page.get_by_test_id('submit-'+form).click()
        def login(page,which,name,pw):
            goto(page,which,'login');fill(page,'login',{'username':name,'password':pw});submit(page,'login');expect(page.get_by_test_id('submit-login')).to_have_count(0)
        def mail_link(to,subject,route):
            e=mail.match(to,subject)
            found=re.search(r'https?://[^\s<>"\']+/#[a-z_]+=[a-zA-Z0-9_-]+',body(e))
            assert found and found[0].startswith(primary+'/#'+route+'='),'mail failed to use configured canonical primary origin/base'
            return found[0]
        try:
            for page,site in ((pa,base),(pb,second),(anon,second)):
                page.on('response',lambda r:assets.append((r.urlsplit if hasattr(r,'urlsplit') else r.url,r.status)))
                res=page.goto(site+'/')
                assert res.status==200 and 'text/html' in res.headers.get('content-type','')
                expect(page.locator('#main')).to_be_visible()
                live=page.locator('script[type=module][src]').first
                s=live.get_attribute('src')
                assert s and s.startswith('./assets/'),'artifact did not use relative static assets'
                resolved=live.evaluate('x=>x.src')
                assert resolved.startswith(site+'/assets/'),'module not loaded on current public prefix'
            goto(pa,base,'setup')
            shot(pa,t,'primary-prefixed-setup',result,a.width)
            fill(pa,'setup',{'bootstrap_token':root_token,'real_name':'合成管理员','username':'prefix_admin','email':'prefix-admin@example.invalid','password':adminpw})
            submit(pa,'setup');expect(pa.locator('form[data-f=login]')).to_be_visible()
            login(pa,base,'prefix_admin',adminpw)
            shot(pa,t,'primary-authenticated',result,a.width)
            assert req(pb,second,'GET','/me')[0]==401,'browser sent site A session automatically to B'
            # These tabs opened before bootstrap; reload their own site to refresh its boot state.
            pb.reload();anon.reload()
            login(pb,second,'prefix_admin',adminpw)
            shot(pb,t,'secondary-root-same-account',result,a.width)
            assert j(pa,base,'GET','/me')['id']==j(pb,second,'GET','/me')['id']
            a_cookie=[x for x in c.cookies() if x['domain']==SITE_A and x['httpOnly']]
            b_cookie=[x for x in c.cookies() if x['domain']==SITE_B and x['httpOnly']]
            assert len(a_cookie)==len(b_cookie)==1
            assert a_cookie[0]['path'] in {prefix+'/',prefix or '/'} and b_cookie[0]['path']=='/'
            assert a_cookie[0]['secure'] and b_cookie[0]['secure'] and a_cookie[0]['value']!=b_cookie[0]['value']
            cases+=['both public profiles use same PG identity','independent browser session cookies with correct Host/Path/Secure']
            # Negative exact cross-site Origin guard on a synthetic valid same-site session.
            fail=raw(ha,prefix+'/api/v1/me/preferences','PATCH',{'Origin':'https://'+hb,'Content-Type':'application/json',
                'Cookie':a_cookie[0]['name']+'='+a_cookie[0]['value']},json.dumps({'preferred_department_id':None}))[0]
            assert fail in (400,403),'mutation accepted unexpected origin'
            cases+=['CSRF checks active profile origin']
            j(pb,second,'PUT','/admin/settings/smtp',{'host':'127.0.0.1','port':mail.server_address[1],'mode':'local_capture','from':'lab@example.invalid'})
            dep=j(pa,base,'POST','/admin/departments',{'name':'子路径验收部门'})['id']
            lab=j(pa,base,'POST','/admin/labs',{'name':'多域合成课题组','department_id':dep})['id']
            server=j(pa,base,'POST','/admin/resources',{'name':'多域合成服务器','kind':'server','department_ids':[dep]})['id']
            goto(pb,second,'admin/users')
            invite=pb.locator('form[data-f=invite-copy]')
            invite.locator('[name=invite_department]').select_option(str(dep))
            c.grant_permissions(['clipboard-read','clipboard-write'],origin=second)
            submit(pb,'invite-copy')
            pb.wait_for_function('async()=> (await navigator.clipboard.readText()).includes("/#apply=")')
            link=pb.evaluate('async()=> await navigator.clipboard.readText()')
            assert link.startswith(second+'/#apply=') and re.fullmatch('[0-9a-f]{64}',urlsplit(link).fragment.partition('=')[2])
            shot(pb,t,'secondary-copy-app-invite',result,a.width)
            assert not clean.cookies()
            anon.goto(link)
            expect(anon.locator('form[data-f=apply]')).to_be_visible()
            expiry=(datetime.date.today()+datetime.timedelta(days=90)).isoformat()
            who='prefix-member@example.invalid'
            fill(anon,'apply',{'real_name':'跨站合成成员','email':who,'lab_id':lab,'expires_on':expiry,'student_level':'graduate','student_number':'A00123','enrollment_year':'2024','reason':'两站同一数据库合成验收'})
            submit(anon,'apply');expect(anon.locator('h1')).to_contain_text('申请已提交')
            shot(anon,t,'secondary-invited-application-submitted',result,a.width)
            first=next(x for x in j(pa,base,'GET','/admin/applications')['items'] if x['snapshot']['email']==who)
            userpw='Qa-Invitation!'+secrets.token_hex(8)
            j(pb,second,'POST',f'/admin/applications/{first["id"]}/approve',{'username':'prefix_member','password':userpw,'resource_ids':[server],'group_ids':[]})
            verify=mail_link(who,'验证你的邮箱','verify_email')
            mail.absent(who,'你的实验室账号已开通')
            anon.goto(verify)
            anon.get_by_test_id('submit-verify').wait_for();submit(anon,'verify')
            initial=mail.match(who,'你的实验室账号已开通')
            assert userpw in body(initial) and primary in body(initial)
            shot(anon,t,'canonical-mail-verification-at-prefix',result,a.width)
            ma=ctx().new_page();login(ma,base,'prefix_member',userpw)
            assert [r['id'] for r in j(ma,base,'GET','/me/resources')['items']]==[server]
            goto(ma,base,'profile')
            png=ma.evaluate("""()=>{const c=document.createElement('canvas');c.width=560;c.height=420;const g=c.getContext('2d');g.fillStyle='#0d6253';g.fillRect(0,0,560,420);g.fillStyle='#f4d62c';g.fillRect(90,60,250,270);return c.toDataURL().split(',')[1]}""")
            ma.locator('#avatar-input').set_input_files({'name':'fixture-swatch.png','mimeType':'image/png','buffer':base64.b64decode(png)})
            expect(ma.locator('#avatar-crop')).to_be_visible()
            with ma.expect_response(lambda r:r.request.method=='PUT' and r.url.startswith(base+'/api/v1/me/avatar'),timeout=30000) as put:ma.locator('[data-a=avatar-save]').click()
            assert put.value.ok and put.value.request.headers['content-type']=='image/avif'
            expect(ma.get_by_alt_text('当前头像')).to_be_visible()
            assert ma.get_by_alt_text('当前头像').evaluate('x=>x.naturalWidth')==256
            shot(ma,t,'prefixed-wasm-avatar-upload-and-read',result,a.width)
            goto(anon,second,'forgot');fill(anon,'forgot',{'email':who});submit(anon,'forgot')
            reset=mail_link(who,'重置你的密码','reset_password')
            anon.goto(reset);anon.get_by_test_id('submit-reset').wait_for();fill(anon,'reset',{'new_password':newpw});submit(anon,'reset')
            expect(anon.locator('form[data-f=login]')).to_be_visible()
            assert req(ma,base,'GET','/me')[0]==401
            login(anon,second,'prefix_member',newpw)
            assert j(anon,second,'GET','/me')['username']=='prefix_member'
            shot(anon,t,'secondary-login-after-canonical-reset',result,a.width)
            cases+=['secondary users screen copies an invite for the current address','anonymous secondary invite submits into shared database',
                'verification and reset mail always use primary canonical address','prefixed JS/WASM avatar with prefixed API requests',
                'password reset invalidates prior authenticated member session']
        finally:browser.close()
    return cases,result

def main():
    global SITE_A,SITE_B
    p=argparse.ArgumentParser();p.add_argument('--prefix',choices=['/','/lab','/team/lab'],required=True)
    p.add_argument('--width',type=int,choices=[360,390,1440],default=390);p.add_argument('--out',type=Path,required=True)
    p.add_argument('--dist',type=Path,required=True);p.add_argument('--api',type=Path,required=True);p.add_argument('--named-hosts',action='store_true');a=p.parse_args()
    if a.named_hosts:SITE_A,SITE_B='a.lab-qa.invalid','b.lab-qa.invalid'
    assert os.environ.get('LAB_E2E_EPHEMERAL')=='1' and '127.0.0.1:' in os.environ['DATABASE_URL']
    assert (a.dist/'index.html').is_file() and a.api.is_file()
    a.out.mkdir(parents=True,exist_ok=False)
    with tempfile.TemporaryDirectory(prefix='lab-dual-ingress-') as temp,Sink() as mail:
        t=Path(temp);front=t/'dist';shutil.copytree(a.dist,front);binary=t/'lab-resource-manager';shutil.copy2(a.api,binary)
        key=t/'master';key.write_text(secrets.token_hex(32));key.chmod(0o600)
        storage=t/'storage';storage.mkdir(mode=0o700); token=secrets.token_hex(32)
        port=free_port();ap=free_port();hp=free_port();assert len({port,ap,hp})==3
        crt,tlskey,pin=tls(t);prefix=a.prefix.rstrip('/')
        origin=f'https://{SITE_A}:{port}';second=f'https://{SITE_B}:{port}';first=origin+prefix
        common={**os.environ,'PUBLIC_ORIGIN':origin,'PUBLIC_BASE_PATH':a.prefix,'PUBLIC_SITES':json.dumps([{'origin':second,'base_path':''}])}
        conf=t/'nginx.conf'
        ngenv={**common,'LAB_UI_UPSTREAM':f'127.0.0.1:{ap}','LAB_UI_ROOT':str(front),'LAB_UI_RUNTIME_DIR':str(t),
          'LAB_UI_MIME_TYPES':os.environ['LAB_NGINX_MIME'],'LAB_UI_LISTEN':f'127.0.0.1:{port}','LAB_UI_HEALTH_LISTEN':f'127.0.0.1:{hp}',
          'LAB_UI_TLS_CERT_FILE':str(crt),'LAB_UI_TLS_KEY_FILE':str(tlskey)}
        conf.write_bytes(subprocess.check_output(['sh',str(ROOT/'deploy/render-ingress.sh')],env=ngenv))
        with (t/'server.log').open('wb') as log:
            en={**common,'BIND_ADDR':f'127.0.0.1:{ap}','LAB_COOKIE_SECURE':'true',
              'LAB_MASTER_KEY_FILE':str(key),'LAB_BOOTSTRAP_TOKEN':token,'LAB_STORAGE_ROOT':str(storage)}
            api=subprocess.Popen([str(binary)],env=en,stdout=log,stderr=log); nginx=None
            try:
                for i in range(150):
                    if api.poll() is not None:raise RuntimeError(f'synthetic API refused site config, code {api.returncode}')
                    try:
                        with urllib.request.urlopen(f'http://127.0.0.1:{ap}/healthz',timeout=1) as h:
                            if h.status==200:break
                    except OSError:time.sleep(.1)
                else:raise RuntimeError('API not ready')
                call=[os.environ['LAB_NGINX'],'-p',str(t),'-c',str(conf)]
                subprocess.run(call+['-t'],check=True,stdout=log,stderr=log)
                nginx=subprocess.Popen(call+['-g','daemon off; master_process off;'],stdout=log,stderr=log)
                for i in range(50):
                    if nginx.poll() is not None:raise RuntimeError(f'gateway failed config, code {nginx.returncode}')
                    try:
                        with urllib.request.urlopen(f'http://127.0.0.1:{hp}/healthz',timeout=1) as r:
                            if r.status==200:break
                    except OSError:time.sleep(.1)
                else:raise RuntimeError('gateway ready endpoint failed')
                cases,steps=full_journey(a,a.out,first,second,crt,pin,first,port,token,mail)
                (a.out/'receipt.json').write_text(json.dumps({'cases':cases,'steps':steps,'mounts':[a.prefix,'/'],'binary_sha256':digest(binary),'static_sha256':digest(front/'index.html'),'ingress_renderer_sha256':digest(ROOT/'deploy/render-ingress.sh'),'host_mode':'private synthetic DNS aliases' if a.named_hosts else 'distinct localhost authorities','tls':'Private synthetic CA, exact selected SPKI pin in Chrome, same test cert CA verified by local HTTP client. Never applies to third-party sites.'},ensure_ascii=False,indent=2)+'\n')
            finally:
                for process in (nginx,api):
                    if process and process.poll() is None:
                        process.terminate()
                        try:process.wait(5)
                        except subprocess.TimeoutExpired:process.kill();process.wait()
if __name__=='__main__':main()
