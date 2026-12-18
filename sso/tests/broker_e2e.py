"""Start isolated Keycloak and Rust against one disposable PostgreSQL cluster, on loopback only.
Never run on real deployment. No credentials, codes, assertions, or tokens in results."""
from __future__ import annotations
import base64, hashlib, contextlib, datetime, ipaddress, json, os, secrets, signal, socket, subprocess, tempfile, time, threading
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import urlencode,urlparse,parse_qs
import httpx
from playwright.sync_api import sync_playwright
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from onelogin.saml2.auth import OneLogin_Saml2_Auth
from onelogin.saml2.idp_metadata_parser import OneLogin_Saml2_IdPMetadataParser
from onelogin.saml2.constants import OneLogin_Saml2_Constants as SA
ROOT=Path(__file__).resolve().parents[2]
def port():
 with socket.socket() as s:s.bind(("127.0.0.1",0));return s.getsockname()[1]
def edge(stack,host,prefix,api_port):
 """Minimal fixed profile ingress, forwards only to the ephemeral loopback API."""
 class Handler(BaseHTTPRequestHandler):
  def log_message(self,*args):pass
  def relay(self):
   if self.headers.get('Host')!=f'{host}:{self.server.server_port}':self.send_error(421);return
   path=self.path
   if not path.startswith(prefix+'/'):self.send_error(404);return
   data=self.rfile.read(int(self.headers.get('Content-Length') or '0'))
   skip={'host','connection','content-length','x-lab-public-base-path'}
   headers={k:v for k,v in self.headers.items() if k.casefold() not in skip and not k.casefold().startswith('x-forwarded-')}
   headers['Host']=f'{host}:{self.server.server_port}'
   headers['X-Lab-Public-Base-Path']=prefix or '/'
   backend=HTTPConnection('127.0.0.1',api_port,timeout=15)
   try:
    backend.request(self.command,path[len(prefix):],data,headers);response=backend.getresponse();body=response.read()
    try:
     self.send_response(response.status)
     for k,v in response.getheaders():
      if k.casefold() not in {'connection','server','date','content-length','transfer-encoding'}:self.send_header(k,v)
     self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
    except (BrokenPipeError,ConnectionResetError):pass
   finally:backend.close()
  do_GET=do_POST=do_PUT=do_PATCH=relay
 server=ThreadingHTTPServer((host,0), Handler);stack.callback(server.server_close)
 threading.Thread(target=server.serve_forever,daemon=True).start();stack.callback(server.shutdown)
 return f'http://{host}:{server.server_port}'
def capture_cookie(resp,needle):
 for h in resp.headers.get_list('set-cookie'):
  value=SimpleCookie()
  value.load(h)
  for label,m in value.items():
   if needle in label:return label,m.value,m['path']
 raise AssertionError("Expected fixture cookie was not set")

def checked(resp,*codes):
 if resp.status_code not in codes and resp.request.url.path=='/admin/realms':
  print("Synthetic realm import diagnostic:",resp.text[:140],flush=True)
 if resp.status_code not in codes: raise RuntimeError(f'{resp.request.method} {resp.request.url.path} status={resp.status_code} expected={codes}')
 return resp
def wait(client,url,proc,n=150):
 for _ in range(n):
  if proc.poll() is not None:raise RuntimeError(f'{proc.args[0]} exited code {proc.returncode}')
  try:
   if client.get(url,timeout=1).is_success:return
  except httpx.HTTPError:pass
  time.sleep(.4)
 raise RuntimeError("Local readiness timeout: "+urlparse(url).path)
def terminate(p):
 if p.poll() is None:
  os.killpg(p.pid,signal.SIGTERM)
  try:p.wait(8)
  except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait()
def keycert():
 key=rsa.generate_private_key(65537,2048)
 name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Synthetic lab SP")]);now=datetime.datetime.now(datetime.timezone.utc)
 cert=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=5)).not_valid_after(now+datetime.timedelta(days=2)).sign(key,hashes.SHA256())
 return key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode(),cert.public_bytes(serialization.Encoding.PEM).decode()
def idp_login(browser, authurl, user, password, callback):
 if any(not ipaddress.ip_address(urlparse(u).hostname).is_loopback for u in [authurl,callback]):raise RuntimeError("Fixture is localhost only")
 with browser.new_context() as ctx:
  page=ctx.new_page();page.goto(authurl,wait_until='domcontentloaded')
  if os.environ.get("LAB_SSO_EVIDENCE_DIR"):
   dest=Path(os.environ["LAB_SSO_EVIDENCE_DIR"]);dest.mkdir(mode=0o700,parents=True,exist_ok=True)
   region=page.locator('main');region=region if region.count() else page.locator('body')
   # Before filling any credentials. No query strings, cookies, codes or assertions in images.
   label='saml' if '/saml' in urlparse(authurl).path else ('oauth' if '/oauth/' in urlparse(callback).path else 'oidc')
   region.screenshot(path=str(dest/(label+'-broker-login.png')))
  page.locator('#username').fill(user);page.locator('#password').fill(password)
  # Playwright routing callbacks do not intercept every request after a 302.
  # Record the browser request instead. The RP here has no binding cookie; the
  # other SP endpoint is an unused loopback port, so no external data is sent.
  with page.expect_request(lambda r:r.url==callback or r.url.startswith(callback+'?'),timeout=15000) as event:
   page.locator('#kc-login').click(no_wait_after=True)
  r=event.value
  return {'url':r.url,'method':r.method,'data':r.post_data or ''}
def main():
 assert os.environ.get("LAB_E2E_EPHEMERAL")=="1"
 dsn=urlparse(os.environ["DATABASE_URL"]);assert dsn.hostname=="127.0.0.1"
 kc=Path(os.environ["KC_BIN"]);bin=Path(os.environ["LAB_API_BIN"])
 assert kc.is_file() and bin.is_file()
 with tempfile.TemporaryDirectory(prefix="lab6-oidc-saml-") as temp,contextlib.ExitStack() as stack:
  td=Path(temp);mkey=td/'master-key';mkey.write_text(secrets.token_hex(32));mkey.chmod(0o600);(td/'storage').mkdir(mode=0o700)
  kp,ap,sp=port(),port(),port();api=f'http://127.0.0.1:{ap}';broker=f'http://127.0.0.1:{kp}';issuer=broker+'/realms/fixture';spbase=f'http://127.0.0.1:{sp}'
  many=os.environ.get('LAB_SSO_MULTISITE')=='1'
  profiles=[(edge(stack,'127.0.0.2','/dept/lab',ap),'/dept/lab'),(edge(stack,'127.0.0.3','',ap),''),(edge(stack,'127.0.0.4','/lab',ap),'/lab')] if many else [(api,'')]
  roots=[origin+prefix+'/' for origin,prefix in profiles]
  bases=[root+'api/v1' for root in roots]
  base=bases[0];callbacks=[b+'/auth/oidc/callback' for b in bases]
  admin_name='qaadmin';admin_pw='Test!'+secrets.token_urlsafe(16)+'8a';user_name='examplemember';user_pw='Test!'+secrets.token_urlsafe(16)+'8a';boot=secrets.token_hex(32);kc_admin=secrets.token_hex(24)
  psql=os.getenv('PG_BIN',str(ROOT/'e2e/.runtime/apt/pgroot/usr/lib/postgresql/17/bin'))+'/psql'
  subprocess.run([psql,'-Xq','-v','ON_ERROR_STOP=1','-d','lab_acceptance','-c','CREATE SCHEMA keycloak_fixture'],check=True,env={**os.environ,'PGUSER':dsn.username,'PGPASSWORD':dsn.password,'PGHOST':'127.0.0.1','PGPORT':str(dsn.port)})
  kcenv={**os.environ,'KC_DB':'postgres','KC_DB_URL':f'jdbc:postgresql://127.0.0.1:{dsn.port}{dsn.path}','KC_DB_USERNAME':dsn.username,'KC_DB_PASSWORD':dsn.password,'KC_DB_SCHEMA':'keycloak_fixture','KC_BOOTSTRAP_ADMIN_USERNAME':'synthetic-kc-admin','KC_BOOTSTRAP_ADMIN_PASSWORD':kc_admin,'JAVA_OPTS_APPEND':'-Xmx420m -Xms80m -XX:ActiveProcessorCount=2'}
  api_env={**os.environ,'PUBLIC_ORIGIN':api,'BIND_ADDR':f'127.0.0.1:{ap}','LAB_COOKIE_SECURE':'false','LAB_MASTER_KEY_FILE':str(mkey),'LAB_STORAGE_ROOT':str(td/'storage'),'LAB_BOOTSTRAP_TOKEN':boot}
  api_env.pop('PUBLIC_BASE_PATH',None);api_env.pop('PUBLIC_SITES',None)
  if many:
   api_env.update(PUBLIC_ORIGIN=profiles[0][0],PUBLIC_BASE_PATH=profiles[0][1],
    PUBLIC_SITES=json.dumps([{'origin':o,'base_path':p or '/'} for o,p in profiles[1:]]))
  kp_log=stack.enter_context((td/'kc.log').open('wb'));ap_log=stack.enter_context((td/'api.log').open('wb'))
  kp_proc=subprocess.Popen([str(kc),'start-dev','--http-host','127.0.0.1','--http-port',str(kp),'--hostname',broker,'--cache','local'],env=kcenv,stdout=kp_log,stderr=kp_log,start_new_session=True);stack.callback(terminate,kp_proc)
  ap_proc=subprocess.Popen([str(bin)],env=api_env,stdout=ap_log,stderr=ap_log,start_new_session=True);stack.callback(terminate,ap_proc)
  a=stack.enter_context(httpx.Client(trust_env=False,timeout=12))
  pw=stack.enter_context(sync_playwright());browser=pw.chromium.launch(executable_path=os.getenv("LAB_CHROME") or None,headless=True,args=['--disable-dev-shm-usage']);stack.callback(browser.close)
  try:
   wait(a,roots[0]+'healthz',ap_proc);wait(a,broker+'/realms/master/.well-known/openid-configuration',kp_proc)
  except Exception:
   print('Local API startup:',(td/'api.log').read_text(errors='replace')[-1200:].replace(dsn.password,'[redacted]').replace(boot,'[redacted]'));print('Broker startup diagnostics:');print((td/'kc.log').read_text(errors='replace')[-2200:].replace(dsn.password,'[redacted]').replace(kc_admin,'[redacted]'));raise
  kt=checked(a.post(broker+'/realms/master/protocol/openid-connect/token',data={'client_id':'admin-cli','grant_type':'password','username':'synthetic-kc-admin','password':kc_admin}),200).json()['access_token']
  auth={'Authorization':'Bearer '+kt}
  checked(a.post(broker+'/admin/realms',headers=auth,json={'realm':'fixture','enabled':True,'sslRequired':'none','registrationAllowed':False,'loginWithEmailAllowed':False,'attributes':{'allowedProtocolMapperTypesForClientAdministrators':'oidc-audience-mapper,saml-user-property-mapper'}}),201)
  ar=broker+'/admin/realms/fixture'
  # Unique fake person, solely for this isolated realm.
  ru=checked(a.post(ar+'/users',headers=auth,json={'username':user_name,'enabled':True,'firstName':'Example','lastName':'Member','email':'example@example.invalid','emailVerified':True,'credentials':[{'type':'password','value':user_pw,'temporary':False}]}),201)
  sub=ru.headers['location'].rsplit('/',1)[1]
  checked(a.post(base+'/setup',json={'bootstrap_token':boot,'username':admin_name,'password':admin_pw,'real_name':'QA','email':'qa@example.invalid'}),200)
  admin_login=checked(a.post(base+'/auth/login',json={'username':admin_name,'password':admin_pw}),200)
  cookie_names=[capture_cookie(admin_login,'lab_session')[0]]
  department=checked(a.post(base+'/admin/departments',json={'name':'Synthetic SSO department'}),200).json()['id']
  member=checked(a.post(base+'/admin/users',json={'username':user_name,'password':user_pw,'real_name':'Example','email':'example@example.invalid','department_id':department}),200).json()['id']
  def resource(n):return checked(a.post(base+'/admin/resources',json={'kind':'application','name':n,'department_ids':[department]}),200).json()['id']
  rid=resource('Synthetic OIDC');sid=resource('Synthetic SAML')
  def export(i,data):return checked(a.post(base+f'/admin/sso/apps/{i}/client-export',json=data),200).json()
  reg=export(rid,{'protocol':'oidc','callback_url':callbacks[0]})
  assert reg['redirectUris']==callbacks[:1]
  reg['redirectUris']=callbacks  # Portal's exact callback profile list, not an external app rewrite.
  checked(a.post(ar+'/clients',headers=auth,json=reg),201)
  checked(a.put(base+'/admin/sso/config',json={'enabled':True,'issuer':issuer,'client_id':reg['clientId'],'client_secret':reg['secret']}),200)
  status=checked(a.get(base+'/admin/sso/config'),200).json();assert 'client_secret' not in status and status['client_secret_set']
  assert status['redirect_uri']==callbacks[0] and set(status['redirect_uris'])==set(callbacks)
  for n in range(1,len(bases)):
   admin_login=checked(a.post(bases[n]+'/auth/login',json={'username':admin_name,'password':admin_pw}),200)
   cookie_names.append(capture_cookie(admin_login,'lab_session')[0])
   assert checked(a.get(bases[n]+'/admin/sso/config'),200).json()['redirect_uri']==callbacks[n]
  # Real service account has only the realm's built-in create-client role; never realm-admin.
  svc='lab-test-provisioner';ss=secrets.token_urlsafe(32)
  servicerep={'clientId':svc,'enabled':True,'protocol':'openid-connect','publicClient':False,'secret':ss,'serviceAccountsEnabled':True,'standardFlowEnabled':False,'implicitFlowEnabled':False,'directAccessGrantsEnabled':False}
  own=checked(a.post(ar+'/clients',headers=auth,json=servicerep),201).headers['location']
  service_user=checked(a.get(own+'/service-account-user',headers=auth),200).json()['id']
  management=checked(a.get(ar+'/clients',headers=auth,params={'clientId':'realm-management'}),200).json()[0]['id']
  role=checked(a.get(ar+'/clients/'+management+'/roles/create-client',headers=auth),200).json()
  checked(a.post(ar+'/users/'+service_user+'/role-mappings/clients/'+management,headers=auth,json=[role]),204)
  # Bootstrap only this brand-new isolated lab realm: permit the two built-in
  # mapping types used by our audited templates for authenticated registrations.
  # The running Rust service has NO permission to edit a policy.
  policies=checked(a.get(ar+'/components',headers=auth,params={'type':'org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy'}),200).json()
  selected=[x for x in policies if x['providerId']=='allowed-protocol-mappers' and x.get('subType')=='authenticated']
  assert len(selected)==1,[(x['providerId'],x.get('subType')) for x in policies]
  policy=selected[0];allow=policy['config'].setdefault('allowed-protocol-mapper-types',[])
  for mapper in ['oidc-audience-mapper','saml-user-property-mapper']:
   if mapper not in allow:allow.append(mapper)
  checked(a.put(ar+'/components/'+policy['id'],headers=auth,json=policy),204)
  checked(a.put(base+'/admin/sso/broker',json={'enabled':True,'service_client_id':svc,'service_client_secret':ss}),200)
  view=checked(a.get(base+'/admin/sso/broker'),200).json();assert view['issuer']==issuer and view['secret_set'] and 'service_client_secret' not in view
  def managed(i,d,expected=200):
   return checked(a.post(base+f'/admin/sso/apps/{i}/register',json=d),expected).json()
  scoped=checked(a.post(issuer+'/protocol/openid-connect/token',auth=(svc,ss),data={'grant_type':'client_credentials'}),200).json()['access_token']
  rawclaims=scoped.split('.')[1];roles=__import__('json').loads(base64.urlsafe_b64decode(rawclaims+'='*(-len(rawclaims)%4))).get('resource_access',{}).get('realm-management',{}).get('roles',[])
  assert roles==['create-client'],f'unexpected provisioner realm-management roles: {roles}'
  managed(rid,{'protocol':'oidc','callback_url':base+'/auth/oidc/callback'},409) # outsider's existing client is not overwritten.
  def browser_login(linked,n=0):
   b=bases[n];other_site=(n+1)%len(bases)
   with httpx.Client(trust_env=False) as member_client:
    started=checked(member_client.get(b+'/auth/oidc/start'),303);loc=started.headers['location']
    intent=parse_qs(urlparse(loc).query);assert intent['code_challenge_method']==['S256'] and intent['redirect_uri']==[callbacks[n]]
    flow_name,flow_key,path=capture_cookie(started,'lab_oidc')
    assert path==profiles[n][1]+'/' and 'httponly' in started.headers['set-cookie'].lower()
    result=idp_login(browser,loc,user_name,user_pw,callbacks[n]);back=result['url'];assert back.startswith(callbacks[n]+'?')
    # Neither a different browser nor another registered public profile may consume this state.
    with httpx.Client(trust_env=False) as other:checked(other.get(back),401)
    if many:
     with httpx.Client(trust_env=False) as wrong_site:
      wrong_name,_,_=capture_cookie(checked(wrong_site.get(bases[other_site]+'/auth/oidc/start'),303),'lab_oidc')
      assert wrong_name!=flow_name
      newback=callbacks[other_site]+'?'+urlparse(back).query
      checked(wrong_site.get(newback,headers={'Cookie':wrong_name+'='+flow_key}),401)
    outcome=member_client.get(back+'&next=//untrusted.invalid')
    checked(outcome,303 if linked else 403)
    checked(member_client.get(back),401)
    if linked:
     assert outcome.headers['location']==roots[n]
     name,content,path=capture_cookie(outcome,'lab_session')
     assert path==profiles[n][1]+'/'
     me=checked(member_client.get(b+'/me'),200).json();assert me['id']==member and me['role']=='member'
     if many:
      checked(member_client.get(bases[other_site]+'/me'),401)
      # A manually forwarded cookie is still rejected by the backend session profile binding.
      with httpx.Client(trust_env=False) as other:
       checked(other.get(bases[other_site]+'/me',headers={'Cookie':cookie_names[other_site]+'='+content}),401)
     return name+'='+content
  browser_login(False)
  checked(a.post(base+'/admin/sso/links',json={'subject':sub,'user_id':member}),200)
  member_token=browser_login(True)
  if many:
   for n in range(1,len(bases)):browser_login(True,n)
   with httpx.Client(trust_env=False) as denied:
    s0=checked(denied.get(base+'/auth/oidc/start'),303)
    state=parse_qs(urlparse(s0.headers['location']).query)['state'][0]
    err=checked(denied.get(callbacks[0],params={'error':'access_denied','state':state,'next':'//untrusted.invalid'}),401)
    assert 'location' not in err.headers and err.headers.get('referrer-policy')=='no-referrer'
   print('PASS three real site profiles sharing one API/PG: exact root/subpath/nested callbacks, path-scoped cookies, successful resume, denial and cross-profile isolation',flush=True)
  print('PASS real Keycloak OIDC login + PKCE + same-browser binding + replay rejection + explicit linked subject',flush=True)
  # Pure OAuth2 authorization code + S256 PKCE: do not use OAuth as an authentication assertion.
  oid=resource('Synthetic OAuth API');oauth_cb=spbase+'/independent/oauth/callback'
  def status(i): return checked(a.get(base+f'/admin/sso/apps/{i}/status'),200).json()
  assert status(oid)=={'gate_issued':False,'registration_receipts':[]}
  creation={'protocol':'oauth2','callback_url':oauth_cb}
  result=managed(oid,creation);assert result['status']=='created'
  assert status(oid)=={'gate_issued':False,'registration_receipts':[{'protocol':'oauth2','registered':True}]}
  oauth={'clientId':result['client_id'],'secret':result['client_secret']}
  again=managed(oid,creation);assert again=={'status':'already_registered','client_id':oauth['clientId']}
  managed(oid,{**creation,'callback_url':spbase+'/another/callback'},409)
  verifier=secrets.token_urlsafe(48);challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
  st=secrets.token_urlsafe(24);params={'client_id':oauth['clientId'],'response_type':'code','redirect_uri':oauth_cb,'state':st,'code_challenge':challenge,'code_challenge_method':'S256'}
  cap=idp_login(browser,issuer+'/protocol/openid-connect/auth?'+urlencode(params),user_name,user_pw,oauth_cb)
  q=parse_qs(urlparse(cap['url']).query);assert q['state']==[st];code=q['code'][0]
  clientauth=(oauth['clientId'],oauth['secret'])
  tok=checked(a.post(issuer+'/protocol/openid-connect/token',auth=clientauth,data={'grant_type':'authorization_code','code':code,'redirect_uri':oauth_cb,'code_verifier':verifier}),200).json()
  assert 'access_token' in tok and 'id_token' not in tok
  introspection=checked(a.post(issuer+'/protocol/openid-connect/token/introspect',auth=clientauth,data={'token':tok['access_token']}),200).json()
  assert introspection.get('active'), 'inactive at introspection for the designated resource audience'
  assert introspection.get('client_id')==oauth['clientId'],'introspection client mismatch'
  assert introspection.get('sub')==sub,'introspection subject mismatch'
  print('PASS real Keycloak pure OAuth2 code + S256 PKCE, introspection reports bound subject; no ID token',flush=True)
  private,cert=keycert();entity=spbase+'/independent/app/metadata';acs=spbase+'/independent/app/acs'
  saml=managed(sid,{'protocol':'saml','entity_id':entity,'callback_url':acs,'sp_certificate':cert});assert saml=={'status':'created','client_id':entity}
  print('PASS portal provisioning under dedicated create-client role; exact retries idempotent, unrelated clients and different specs not overwritten',flush=True)
  meta=checked(a.get(issuer+'/protocol/saml/descriptor'),200).text
  parsed=OneLogin_Saml2_IdPMetadataParser.parse(meta)['idp'];assert parsed['entityId']==issuer
  info={'strict':True,'debug':False,'sp':{'entityId':entity,'assertionConsumerService':{'url':acs,'binding':SA.BINDING_HTTP_POST},'NameIDFormat':SA.NAMEID_PERSISTENT,'x509cert':cert,'privateKey':private},'idp':parsed,'security':{'authnRequestsSigned':True,'wantAssertionsSigned':True,'wantMessagesSigned':True,'wantXMLValidation':True,'rejectUnsolicitedResponsesWithInResponseTo':True,'signatureAlgorithm':SA.RSA_SHA256,'digestAlgorithm':SA.SHA256}}
  req={'https':'off','http_host':'127.0.0.1:'+str(sp),'server_port':str(sp),'script_name':urlparse(acs).path,'get_data':{},'post_data':{}}
  spauth=OneLogin_Saml2_Auth(req,old_settings=info);login_url=spauth.login();requestid=spauth.get_last_request_id()
  captured=idp_login(browser,login_url,user_name,user_pw,acs);assert captured['url']==acs and captured['method']=='POST'
  assertion=parse_qs(captured['data'])['SAMLResponse'][0]
  req['post_data']={'SAMLResponse':assertion};spauth=OneLogin_Saml2_Auth(req,old_settings=info)
  spauth.process_response(request_id=requestid)
  if spauth.get_errors():raise RuntimeError('SAML verification failed: '+str(spauth.get_errors())+' '+str(spauth.get_last_error_reason()))
  assert spauth.is_authenticated() and spauth.get_attributes().get('lab_subject')==[sub]
  print('PASS real Keycloak signed SAML request and signed assertion/response, request ID/recipient/audience verification',flush=True)
  keys={i:checked(a.post(base+f'/admin/sso/apps/{i}/gate-token',json={}),200).json()['token'] for i in [rid,sid]}
  with httpx.Client(trust_env=False) as service:
   def grant(i,code):return checked(service.post(base+'/sso/grants/check',headers={'Authorization':'Bearer '+keys[i]},json={'issuer':issuer,'subject':sub}),code)
   grant(rid,403);grant(sid,403)
   checked(a.put(base+f'/admin/users/{member}/grants',json={'resource_ids':[rid]}),200);grant(rid,200);grant(sid,403)
   checked(a.put(base+f'/admin/users/{member}/grants',json={'resource_ids':[sid]}),200);grant(rid,403);grant(sid,200)
   checked(a.put(base+f'/admin/users/{member}/grants',json={'resource_ids':[]}),200);grant(rid,403);grant(sid,403)
   group=checked(a.post(base+'/admin/groups',json={'name':'Synthetic gated group','department_id':department,'user_ids':[member],'resource_ids':[rid]}),200).json()['id']
   grant(rid,200);grant(sid,403)
   checked(a.patch(base+f'/admin/groups/{group}',json={'user_ids':[]}),200);grant(rid,403)
   def proxy(i,code):
    return checked(service.get(base+'/sso/gateway/authorize',headers={'Authorization':'Bearer '+keys[i],'Cookie':member_token}),code)
   proxy(rid,403);checked(a.put(base+f'/admin/users/{member}/grants',json={'resource_ids':[rid]}),200);rr=proxy(rid,204);assert rr.headers.get('x-lab-user')==user_name;proxy(sid,403)
   if many:
    checked(service.get(bases[1]+'/sso/gateway/authorize',headers={'Authorization':'Bearer '+keys[rid],'Cookie':cookie_names[1]+'='+member_token.split('=',1)[1]}),401)
   checked(a.put(base+f'/admin/users/{member}/grants',json={'resource_ids':[]}),200);proxy(rid,403)
  print('PASS PostgreSQL-backed application-specific grant enforcement, and revocation for both resources',flush=True)
if __name__=='__main__':main()
