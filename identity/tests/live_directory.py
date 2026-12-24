#!/usr/bin/env python3
"""Rootless, real LDAPS integration using only disposable local MDB and synthetic identities."""
import argparse, base64, contextlib, hashlib, http.client, json, os, pathlib, secrets, shutil, socket, ssl, subprocess, sys, tempfile, time
from urllib.request import build_opener,ProxyHandler,Request
from urllib.error import HTTPError
ROOT=pathlib.Path(__file__).resolve().parents[1]; SFX='dc=lab,dc=example'
def private(p,b):
 p.write_bytes(b);p.chmod(0o600)
def port():
 with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def check_run(cmd,**kw):
 r=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=(subprocess.STDOUT if '--exact' in cmd else subprocess.DEVNULL),**kw)
 if r.returncode:
  if '--exact' in cmd:
   for line in r.stdout.decode(errors='replace').splitlines():
    if line.startswith('synthetic ') or 'panicked at' in line or line.strip().startswith(('left:','right:')):print('synthetic test:',line)
  raise RuntimeError('isolated operation not confirmed (rc='+str(r.returncode)+'): '+pathlib.Path(cmd[0]).name)
 return r.stdout
def get(uri,method='GET',payload=None,token=None,uds=None):
 body=json.dumps(payload).encode() if payload is not None else None
 heads={'content-type':'application/json'}
 if token is not None:heads['authorization']='Bearer '+token
 if uds:
  conn=http.client.HTTPConnection('localhost',timeout=5);s=socket.socket(socket.AF_UNIX);s.connect(str(uds));conn.sock=s
  conn.request(method,uri,body=body,headers=heads);res=conn.getresponse();d=res.read();code=res.status;conn.close()
 else:
  req=Request(uri,method=method,data=body,headers=heads)
  try:
   with build_opener(ProxyHandler({})).open(req,timeout=8) as res:code=res.status;d=res.read()
  except HTTPError as e:code=e.code;d=e.read()
 return code,json.loads(d) if d else None
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--package-root',type=pathlib.Path,default=pathlib.Path('/'));ap.add_argument('--sidecar',type=pathlib.Path,default=ROOT/'target/debug/lab-identity');ap.add_argument('--bind-test-bin',type=pathlib.Path,help='exercise password handler directly when the platform cannot bind Unix sockets; never sends passwords over TCP HTTP');ap.add_argument('--run',nargs=argparse.REMAINDER,help='normal UDS-capable host only: run integration command with restricted fixture env before import');a=ap.parse_args()
 if a.run is not None and (not a.run or a.bind_test_bin):ap.error('--run requires a command and real UDS (no --bind-test-bin)')
 dist=a.package_root;bindir=dist/'usr/bin';sbin=dist/'usr/sbin';lib=dist/'usr/lib/x86_64-linux-gnu';schema=dist/'etc/ldap/schema'
 samba=dist/'usr/share/doc/samba/examples/LDAP/samba.schema'
 sr=dist/'usr/lib/ldap'
 with tempfile.TemporaryDirectory(prefix='lab-directory-') as td,contextlib.ExitStack() as stack:
  tmp=pathlib.Path(td);(tmp/'db').mkdir();(tmp/'stage').mkdir();(tmp/'ipc').mkdir();(tmp/'ipc').chmod(0o750)
  key=tmp/'key.pem';crt=tmp/'cert.pem'
  check_run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-keyout',str(key),'-out',str(crt)])
  provisionpw=secrets.token_urlsafe(18);prov_dn='cn=provisioner,'+SFX;provfile=tmp/'provision.secret';private(provfile,provisionpw.encode());rootpw=secrets.token_urlsafe(18); uidpw=secrets.token_urlsafe(18);newpw=secrets.token_urlsafe(18)
  rolefiles={}; roleentries=[]
  for role in ('profile','reset'):
   name='cn='+role+'writer,'+SFX;pw=secrets.token_urlsafe(24);path=tmp/(role+'.secret');private(path,pw.encode())
   rolefiles[role]=(name,pw,path)
  profile_dn=rolefiles['profile'][0];reset_dn=rolefiles['reset'][0]
  sshschema=tmp/'lab-ssh.schema';sshschema.write_text("attributetype ( 1.3.6.1.4.1.24552.500.1.1.1.13 NAME 'sshPublicKey' DESC 'OpenSSH public key' EQUALITY octetStringMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.40 )\nobjectclass ( 1.3.6.1.4.1.24552.500.1.2.0 NAME 'ldapPublicKey' SUP top AUXILIARY MAY sshPublicKey )\n")
  pubkeys=[]
  for i in range(2):
   pk=tmp/f'synthetic-key-{i}';check_run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(pk),'-C',f'fixture-{i}']);pubkeys.append(pk.with_suffix('.pub').read_text().strip())
  def verifier(p):
   salt=secrets.token_bytes(8);return b'{SSHA}'+base64.b64encode(hashlib.sha1(p.encode()+salt).digest()+salt)
  cred=tmp/'cred';private(cred,rootpw.encode())
  conf=tmp/'slapd.conf';port1=port();appport=port();uri=f'ldaps://127.0.0.1:{port1}';app=f'http://127.0.0.1:{appport}'; admin='cn=fixture-admin,'+SFX
  private(conf,('\n'.join([f'include {schema}/{x}.schema' for x in ['core','cosine','inetorgperson','nis']]+[f'include {samba}',f'include {sshschema}',f'pidfile {tmp}/slapd.pid',f'argsfile {tmp}/slapd.args',f'modulepath {sr}','moduleload back_mdb',f'TLSCertificateFile {crt}',f'TLSCertificateKeyFile {key}','database mdb','maxsize 16777216',f'suffix "{SFX}"',f'rootdn "{admin}"','rootpw '+verifier(rootpw).decode(),f'directory {tmp}/db',f'access to dn.children="cn=users,{SFX}" attrs=userPassword by dn.exact="{reset_dn}" write by dn.exact="{prov_dn}" write by self write by anonymous auth by * none','access to attrs=userPassword by anonymous auth by * none',f'access to dn.children="cn=users,{SFX}" attrs=sshPublicKey,loginShell,objectClass by dn.exact="{profile_dn}" write by dn.exact="{prov_dn}" write by users read by * none' ,'access to attrs=sambaNTPassword by * none',f'access to dn.subtree="cn=users,{SFX}" by dn.exact="{prov_dn}" write by users read by * none',f'access to dn.subtree="cn=groups,{SFX}" by dn.exact="{prov_dn}" write by users read by * none','access to * by users read by * none','']) ).encode())
  ev={**os.environ,'LD_LIBRARY_PATH':str(lib),'LDAPTLS_REQCERT':'demand','LDAPTLS_CACERT':str(crt),'HOME':td}
  debug=tmp/'ldapdiag';log=stack.enter_context(open(debug,'wb'));dc=subprocess.Popen([str(sbin/'slapd'),'-f',str(conf),'-h',uri+'/', '-d','0'],env=ev,stdout=subprocess.DEVNULL,stderr=log)
  def reap(p):
   if p.poll() is None:p.terminate()
   try:p.wait(timeout=5)
   except subprocess.TimeoutExpired:p.kill();p.wait()
  stack.callback(reap,dc)
  for i in range(80):
   if dc.poll() is not None:raise RuntimeError('local slapd did not start (check schemas and extracted .so dependencies)')
   try:
    with socket.create_connection(('127.0.0.1',port1),timeout=.1):break
   except OSError:time.sleep(.05)
  raw=(ROOT/'fixtures/lab.example.ldif').read_bytes()
  import re
  raw=re.sub(rb'userPassword: [^\n]+',b'userPassword: '+verifier(uidpw),raw)
  raw+=b'userPassword: '+verifier(uidpw)+b'\nobjectClass: sambaSamAccount\nsambaSID: S-1-5-21-111-222-333-1802\nsambaNTPassword: 003C81DE3211828725533BEDC5086451\n'
  # Include the authoritative domain object, not a guessed SID derived from
  # account names or POSIX IDs. The destination initially has no such record.
  raw+=b'\ndn: sambaDomainName=LABFIXTURE,'+SFX.encode()+b'\nobjectClass: sambaDomain\nsambaDomainName: LABFIXTURE\nsambaSID: S-1-5-21-111-222-333\nsambaNextRid: 3001\n'
  # A real target directory is initialized with suffix and people/groups containers.
  # The migrator only grants add permissions beneath these known parents.
  bootstrap=raw.split(b'\ndn: cn=research,')[0]+b'\n\ndn: '+prov_dn.encode()+b'\nobjectClass: organizationalRole\nobjectClass: simpleSecurityObject\ncn: provisioner\nuserPassword: '+verifier(provisionpw)+b'\n'
  for name,pw,path in rolefiles.values():
   bootstrap+=b'\ndn: '+name.encode()+b'\nobjectClass: organizationalRole\nobjectClass: simpleSecurityObject\ncn: '+name.split(',',1)[0][3:].encode()+b'\nuserPassword: '+verifier(pw)+b'\n'
  check_run([str(bindir/'ldapadd'),'-x','-H',uri,'-D',admin,'-y',str(cred)],input=bootstrap,env=ev)
  private(tmp/'stage/pilot.ldif',raw);private(tmp/'target.ldif',bootstrap)
  token=secrets.token_urlsafe(40)
  env={**ev,'LAB_IDENTITY_LDAPADD':str(bindir/'ldapadd'),'LAB_IDENTITY_LDAPSEARCH':str(bindir/'ldapsearch'),'LAB_IDENTITY_TOKEN':token,'LAB_IDENTITY_BIND':f'127.0.0.1:{appport}','LAB_IDENTITY_STAGE':str(tmp/'stage'),'LAB_IDENTITY_TARGET_SNAPSHOT':str(tmp/'target.ldif'),'LAB_IDENTITY_BASE':SFX,'LAB_IDENTITY_CLI':str(ROOT/'tests'/'reference'/'ldif_import.py'),'LAB_IDENTITY_TARGET_URI':uri,'LAB_IDENTITY_BIND_DN':admin,'LAB_IDENTITY_CA':str(crt),'LAB_IDENTITY_PASSWORD_FILE':str(cred),'LAB_IDENTITY_SOCKET':str(tmp/'ipc/auth.sock'),'LAB_IDENTITY_PASSWORD_CHANGE_MODE':'ldap-only'}
  for role,(name,pw,path) in rolefiles.items():
   env['LAB_IDENTITY_'+role.upper()+'_DN']=name;env['LAB_IDENTITY_'+role.upper()+'_PASSWORD_FILE']=str(path)
  recoverytoken=secrets.token_urlsafe(43);env['LAB_IDENTITY_RECOVERY_TOKEN']=recoverytoken
  private(tmp/'main.token',token.encode());private(tmp/'recovery.token',recoverytoken.encode())
  private(tmp/'synthetic-member-password',uidpw.encode())
  env['LAB_IDENTITY_PROVISION_PASSWORD_FILE']=str(provfile);env['LAB_IDENTITY_PROVISION_DN']=prov_dn
  env.update(LAB_IDENTITY_PROVISION_UID_MIN='10000', LAB_IDENTITY_PROVISION_UID_MAX='2000000000',
             LAB_IDENTITY_USERS_DN='cn=users,'+SFX, LAB_IDENTITY_GROUPS_DN='cn=groups,'+SFX,
             LAB_IDENTITY_ALLOWED_HOME_ROOTS='/home', LAB_IDENTITY_ALLOWED_SHELLS='/bin/sh')
  if a.bind_test_bin: env.pop('LAB_IDENTITY_SOCKET')
  server=subprocess.Popen([str(a.sidecar)],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE);stack.callback(reap,server)
  for i in range(80):
   if server.poll() is not None:raise RuntimeError('sidecar stopped: '+server.stderr.read(512).decode(errors='replace'))
   try:
    if get(app+'/healthz')[0]==200:break
   except OSError:time.sleep(.05)
  if a.run:
   # Start with an EMPTY destination: caller must preflight/apply through its
   # actual product interface. Do not export fixture directory admin credentials.
   safe_env={**os.environ,'LAB_IDENTITY_SOCKET':str(tmp/'ipc/auth.sock'),'LAB_IDENTITY_TOKEN_FILE':str(tmp/'main.token'),'LAB_IDENTITY_RECOVERY_TOKEN_FILE':str(tmp/'recovery.token'),'LAB_TEST_IDENTITY_SOURCE':'pilot','LAB_TEST_IDENTITY_USERNAME':'alice','LAB_TEST_IDENTITY_UID_NUMBER':'14001','LAB_TEST_IDENTITY_EMAIL':'alice@example.invalid','LAB_TEST_IDENTITY_PASSWORD_FILE':str(tmp/'synthetic-member-password')}
   subprocess.run(a.run,env=safe_env,check=True,timeout=600);return
  preview=lambda src='pilot',tok=token:get(app+'/v1/preflight','POST',{'source_id':src},tok)
  apply=lambda pid:get(app+'/v1/apply','POST',{'plan_id':pid},token)
  def expect(x,n,why):
   if x[0]!=n:raise RuntimeError(why+': '+str(x[0])+' '+str((x[1]or{}).get('error','')))
   return x[1]
  expect(preview(tok='wrong'),401,'unauth');expect(preview('../not-allowed'),400,'path');
  # Client-facing TCP can never take credentials; private UDS only.
  expect(get(app+'/v1/bind','POST',{'username':'alice','password':'synthetic'},token),404,'no_TCP_passwords')
  pre=expect(preview(),200,'preview'); assert pre['apply_enabled'] and len(pre['manifest']['users'])==2
  assert raw[raw.index(b'sambaNTPassword: ')+17:raw.index(b'sambaNTPassword: ')+33].decode() not in json.dumps(pre)
  private(tmp/'stage/pilot.ldif',raw+b'\n# altered synthetic fixture\n')
  expect(apply(pre['plan_id']),422,'stale_source_binding')
  private(tmp/'stage/pilot.ldif',raw);pre=expect(preview(),200,'preview')
  # Reject known incomplete records before writing. Production does not
  # retry uncertain writes, and verifies each identity after atomic commit.
  bad=raw.replace(b'cn: Bo Example\nsn: Example\n',b'cn: Bo Example\n')
  private(tmp/'stage/bad.ldif',bad);expect(preview('bad'),422,'rejected_incomplete_schema')
  done=expect(apply(pre['plan_id']),200,'atomic_real_import');assert done['summary']['adds']==4
  expect(apply(pre['plan_id']),409,'one_shot')
  if a.bind_test_bin:
   filename=tmp/'only-local-synthetic.json';private(filename,json.dumps({'uri':uri,'ca':str(crt),'old':uidpw,'new':newpw,'recovered':secrets.token_urlsafe(25),'keys':pubkeys}).encode())
   check_run([str(a.bind_test_bin.resolve()),'--exact','real_bind_and_change_handler','--ignored'],env={**env,'LAB_TEST_ONLY_SECRET_FILE':str(filename),'LAB_IDENTITY_PASSWORD_CHANGE_MODE':'ldap-only','LAB_IDENTITY_PROVISION_PASSWORD_FILE':str(provfile),'LAB_IDENTITY_PROVISION_DN':prov_dn})
  else:
   bs=lambda user,pw:get('/v1/bind','POST',{'username':user,'password':pw},token,tmp/'ipc/auth.sock')
   expect(bs('alice',uidpw),200,'original_password_LDAPS_bind');expect(bs('alice','synthetic-wrong'),401,'invalid');expect(bs('missing','synthetic-wrong'),401,'unknown')
   change=lambda pw,new:get('/v1/change-password','POST',{'username':'alice','current_password':pw,'new_password':new},token,tmp/'ipc/auth.sock')
   expect(change('synthetic-wrong',newpw),401,'wrong_old');expect(change(uidpw,newpw),200,'RFC3062_modify');expect(bs('alice',newpw),200,'new_password');expect(bs('alice',uidpw),401,'old_password_invalidated')
  # These are exact authoritative LDAPS readbacks, not proofs of a live SMB
  # login. Keep even synthetic password-verifier values out of test evidence.
  def attributes(dn,*fields):
   out=check_run([str(bindir/'ldapsearch'),'-LLL','-o','ldif-wrap=no','-x','-H',uri,
                  '-D',admin,'-y',str(cred),'-b',dn,'-s','base','(objectClass=*)',*fields],env=ev)
   values={}
   for value in out.splitlines():
    name,split,val=value.partition(b': ')
    if split:
     values.setdefault(name.lower(),[]).append(val)
   assert values.get(b'dn')==[dn.encode()],'exact fixture entry expected'
   return values
  # The UID must satisfy the site policy; the separately allocated managed
  # primary GID need not satisfy the UID-only floor. Exercise the actual UDS.
  verified_split_provision=[]
  if not a.bind_test_bin:
   def provision(values):return get('/v1/provision','POST',values,token,tmp/'ipc/auth.sock')
   user={'id':'synthetic-split-ids','username':'splitids','uid_number':16032,'gid_number':9000,
         'real_name':'Split IDs','email':'splitids@example.invalid','shell':'/bin/sh',
         'initial_password':secrets.token_urlsafe(24)}
   changed_password=secrets.token_urlsafe(24)
   udn='uid=splitids,cn=users,'+SFX
   gdn='cn=lab-u-9000,cn=groups,'+SFX
   created=expect(provision(user),200,'separate_UID_and_primary_GID')
   assert created['idempotent'] is False and created['primary_group']=={'name':'lab-u-9000','gid_number':9000}
   before_u=attributes(udn,'uidNumber','gidNumber','description')
   before_g=attributes(gdn,'cn','gidNumber','description','memberUid')
   assert before_u[b'uidnumber']==[b'16032'] and before_u[b'gidnumber']==[b'9000']
   assert before_u[b'description']==[b'LabResourceManager:id=synthetic-split-ids:active']
   assert before_g[b'cn']==[b'lab-u-9000'] and before_g[b'gidnumber']==[b'9000']
   assert before_g[b'description']==[b'LabResourceManager:id=synthetic-split-ids'] and b'memberuid' not in before_g
   retry=expect(provision(dict(user,initial_password=changed_password)),200,'separate_IDs_idempotent')
   assert retry['idempotent'] is True and retry['primary_group']==created['primary_group']
   expect(bs('splitids',user['initial_password']),200,'idempotent_provision_preserves_original_password')
   expect(bs('splitids',changed_password),401,'retry_does_not_reset_password')
   outside=attributes('cn=research,cn=groups,'+SFX,'gidNumber','description','memberUid')
   for name,uid,gid in [('sameuid',16032,9001),('sameprivategid',16033,9000),('externalgid',16034,14000)]:
    reply=expect(provision(dict(user,id='synthetic-'+name,username=name,uid_number=uid,gid_number=gid)),409,'allocated_UID_or_GID_is_not_reused')
    assert reply['error']=='identity_collision'
   for uid,gid in [(9999,9002),(16035,999),(16036,65534),(16037,2_000_000_001)]:
    reply=expect(provision(dict(user,uid_number=uid,gid_number=gid)),422,'hard_range_and_site_UID_policy')
    assert reply['error']=='invalid_provision_request'
   assert attributes(udn,'uidNumber','gidNumber','description')==before_u
   assert attributes(gdn,'cn','gidNumber','description','memberUid')==before_g
   assert attributes('cn=research,cn=groups,'+SFX,'gidNumber','description','memberUid')==outside
   refused=check_run([str(bindir/'ldapsearch'),'-LLL','-x','-H',uri,'-D',admin,'-y',str(cred),
                      '-b',SFX,'(|(uid=sameuid)(uid=sameprivategid)(uid=externalgid)(cn=lab-u-9001))','1.1'],env=ev)
   assert not refused.strip(),'a rejected provisioning request must not leave any LDAP entry'
   verified_split_provision=['distinctPrivateUIDGID','privateGroupOwnershipAndExternalGroupConflict','separateIDRetryNoPasswordReset','privateIDBounds']
  alice=attributes('uid=alice,cn=users,'+SFX,'uidNumber','gidNumber',
                   'sambaSID','sambaPrimaryGroupSID','sambaNTPassword')
  assert alice[b'uidnumber']==[b'14001'] and alice[b'gidnumber']==[b'14000']
  assert alice[b'sambasid']==[b'S-1-5-21-111-222-333-1801']
  assert alice[b'sambantpassword']==[b'17EC710CA587856FC14DAB51EFA3B696']
  research=attributes('cn=research,cn=groups,'+SFX,'objectClass','gidNumber',
                      'sambaSID','sambaGroupType','memberUid')
  assert b'sambaGroupMapping' in research[b'objectclass']
  assert research[b'sambasid']==[b'S-1-5-21-111-222-333-1800']
  assert research[b'sambagrouptype']==[b'2']
  assert alice[b'sambaprimarygroupsid']==research[b'sambasid']
  assert research[b'gidnumber']==alice[b'gidnumber'] and set(research[b'memberuid'])=={b'alice',b'bo'}
  bo=attributes('uid=bo,cn=users,'+SFX,'uidNumber','gidNumber','sambaSID','sambaPrimaryGroupSID')
  assert bo[b'uidnumber']==[b'14002'] and bo[b'gidnumber']==research[b'gidnumber']
  assert bo[b'sambasid']==[b'S-1-5-21-111-222-333-1802']
  assert b'sambaprimarygroupsid' not in bo,'no primary group SID should be invented from gidNumber'
  domain=attributes('sambaDomainName=LABFIXTURE,'+SFX,'objectClass','sambaDomainName','sambaSID','sambaNextRid')
  assert b'sambaDomain' in domain[b'objectclass'] and domain[b'sambadomainname']==[b'LABFIXTURE']
  assert domain[b'sambasid']==[b'S-1-5-21-111-222-333'] and domain[b'sambanextrid']==[b'3001']
  assert {full[0].rsplit(b'-',1)[0] for full in (alice[b'sambasid'],bo[b'sambasid'], research[b'sambasid'])}==set(domain[b'sambasid'])

  print(json.dumps({'ok':True,'slapd':'real-loopback-LDAPS','schema':'Debian OpenLDAP POSIX + upstream Samba','added_entries':4,'identities':2,'preserved':['uid','uidNumber','gidNumber','primaryGroup','memberUid','sambaDomain name, SID and next RID provenance','Samba account sambaSID','Samba group sambaSID / sambaGroupType','sambaPrimaryGroupSID matches Samba group','missing sambaPrimaryGroupSID stays missing','opaque_sambaNTPassword'],'credential_transport':('direct-handler-only; UDS not exercised' if a.bind_test_bin else 'UDS end-to-end'),'passed':['bearerAuth','boundedSourceID','sourceSealMismatch','preflightSchemaFailure','transactionAndReadback','oneShotPlan','unixOnlyPasswordEndpoint','originalPasswordBind','uniformInvalidCredentials','ownerPasswordModify','invalidatedOldPassword']+verified_split_provision+(['delegatedPOSIXProvision','idempotentNoReset','unrelatedIdConflict'] if a.bind_test_bin else [])+(['profileReadback','keyBaselineMismatchPreservesKeys','wrongUidRejected','dedicatedRecoveryBearer','mailRecoveryLDAPRebind','nativeRfc5805Txn','nativeLiveDnAndUidConflict'] if a.bind_test_bin else []),'not_exercised':['Synology DSM','SMB logon','Windows RDP','Linux sshd session']},separators=(',',':')))
if __name__=='__main__':main()
