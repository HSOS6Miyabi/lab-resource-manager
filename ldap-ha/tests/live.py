#!/usr/bin/env python3
"""Two isolated real OpenLDAP slapd processes over LDAPS, real Rust gate, synthetic users only."""
import argparse, base64, contextlib, ctypes, hashlib, json, os, pathlib, secrets, socket, ssl, subprocess, tempfile, time, select, socketserver, threading
P=pathlib.Path
def freeport():
 with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def secret(p,v):p.write_text(v);p.chmod(0o600)
def hashed(v):
 salt=os.urandom(12);return '{SSHA}'+base64.b64encode(hashlib.sha1(v.encode()+salt).digest()+salt).decode()
def eventually(f,desc,seconds=16):
 end=time.monotonic()+seconds
 while time.monotonic()<end:
  if f():return
  time.sleep(.1)
 raise AssertionError(desc)
class Wire(socketserver.ThreadingTCPServer):
 """Test-only switch for the consumer's replication transport; no TLS termination."""
 allow_reuse_address=True;daemon_threads=True
 def __init__(self,target):
  self.target=target;self.online=threading.Event();self.online.set();self.lock=threading.Lock();self.active=set()
  super().__init__(('127.0.0.1',0),Pipe)
 def isolate(self):
  self.online.clear()
  with self.lock:
   for s in self.active:
    with contextlib.suppress(OSError):s.shutdown(socket.SHUT_RDWR)
 def close(self):self.isolate();self.shutdown();self.server_close()
class Pipe(socketserver.BaseRequestHandler):
 def handle(self):
  srv=self.server
  try:
   if not srv.online.is_set():return
   with socket.create_connection(srv.target,timeout=.6) as upstream:
    peers=(self.request,upstream)
    with srv.lock:
     if not srv.online.is_set():return
     srv.active.update(peers)
    try:
     while srv.online.is_set():
      rd,_,_=select.select(peers,[],[],.3)
      for src in rd:
       chunk=src.recv(65536)
       if not chunk:return
       (upstream if src is self.request else self.request).sendall(chunk)
    finally:
     with srv.lock:srv.active.difference_update(peers)
  except OSError:pass
def pam_account(connector,td,account="alice"):
 # Real Linux-PAM account processing; temporary config passed to PAM API,
 # never write /etc/pam.d or change the machine's login policy.
 t=P(td);pamdir=t/'pam';pamdir.mkdir(exist_ok=True)
 (pamdir/'lab-ha-e2e').write_text("account requisite pam_exec.so quiet "+" ".join(map(str,connector))+"\n")
 lib=ctypes.CDLL("libpam.so.0")
 convtype=ctypes.CFUNCTYPE(ctypes.c_int,ctypes.c_int,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p)
 class Conv(ctypes.Structure):_fields_=[('conv',convtype),('data',ctypes.c_void_p)]
 @convtype
 def reject_prompt(n,m,r,d):return 19
 conv=Conv(reject_prompt,None);h=ctypes.c_void_p()
 lib.pam_start_confdir.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.POINTER(Conv),ctypes.c_char_p,ctypes.POINTER(ctypes.c_void_p)]
 lib.pam_acct_mgmt.argtypes=[ctypes.c_void_p,ctypes.c_int];lib.pam_end.argtypes=[ctypes.c_void_p,ctypes.c_int]
 n=lib.pam_start_confdir(b'lab-ha-e2e',account.encode(),ctypes.byref(conv),os.fsencode(pamdir),ctypes.byref(h));assert n==0,('pam_start_confdir',n)
 try:
  n=lib.pam_acct_mgmt(h,0)
  return n
 finally:lib.pam_end(h,n)
def run():
 a=argparse.ArgumentParser();a.add_argument('--root',default='/');a.add_argument('--binary',required=True);a.add_argument('--with-pam',action='store_true',help='require usable system pam_exec; no host files changed');a=a.parse_args()
 b=str(P(a.binary).resolve());pkg=P(a.root);cli=pkg/'usr/bin';sbin=pkg/'usr/sbin';base='dc=lab,dc=example';admin='cn=directory-admin,'+base;alice='uid=alice,cn=users,'+base
 rc=[];ports=set()
 while len(ports)<4:ports.add(freeport())
 pp,cp,gp,hp=tuple(ports);puri,curi,guri=[f'ldaps://127.0.0.1:{x}' for x in [pp,cp,gp]]
 with tempfile.TemporaryDirectory(prefix='lab-ldap-ha-') as td,contextlib.ExitStack() as stack:
  t=P(td); crt=t/'cert.pem';key=t/'key.pem'
  subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-keyout',str(key),'-out',str(crt)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
  ep={**os.environ,'LD_LIBRARY_PATH':str(pkg/'usr/lib/x86_64-linux-gnu'),'LDAPTLS_REQCERT':'demand','LDAPTLS_REQSAN':'demand','LDAPTLS_CACERT':str(crt),'BASE_DN':base,'TLS_CA':str(crt),'TLS_CERT':str(crt),'TLS_KEY':str(key),'PRIMARY_URI':puri,'REPLICA_PROBE_URI':curi,'SCHEMA_PATH':str(pkg/'etc/ldap/schema'),'MODULE_PATH':str(pkg/'usr/lib/ldap'),'PROVIDER_ROOT_HASH_FILE':str(t/'root.hash'),'REPL_SECRET_FILE':str(t/'repl.secret'),'LDAPSEARCH':str(cli/'ldapsearch'),'GATE_ADDR':f'127.0.0.1:{gp}','HEALTH_PORT':str(hp),'GRACE_SECONDS':'7','POLL_MS':'200','HOME':td}
  creds={n:secrets.token_urlsafe(36) for n in ('root','repl','alice','nss','wrong')}
  for n,v in creds.items():secret(t/(n+'.secret'),v)
  secret(t/'root.hash',hashed(creds['root']))
  wire=Wire(('127.0.0.1',pp));threading.Thread(target=wire.serve_forever,daemon=True).start();stack.callback(wire.close)
  def render(role):
   d=t/role;d.mkdir();(d/'mdb').mkdir();cfg=d/'slapd.conf'
   subprocess.run([b,'render',role,str(cfg)],check=True,env={**ep,'PRIMARY_URI':f'ldaps://127.0.0.1:{wire.server_address[1]}' if role=='consumer' else puri,'MDB_DIR':str(d/'mdb'),'RUN_DIR':str(d)})
   return cfg
  cfgp=render('provider');cfgc=render('consumer')
  # This wrapper only points to extracted test packages; shipped PAM uses /usr/bin/ldapsearch.
  wrapper=t/'ldapsearch-wrapper';wrapper.write_text(f'#!/bin/sh\nLD_LIBRARY_PATH={pkg}/usr/lib/x86_64-linux-gnu exec {cli}/ldapsearch "$@"\n');wrapper.chmod(0o700)
  def host(primary=puri,backup=guri):
   return subprocess.run([b,'host-account',primary,backup,base,str(crt),str(t/'nss.secret'),'rsc-node-01',str(wrapper)],env={**ep,'PAM_TYPE':'account','PAM_USER':'alice'},capture_output=True,timeout=8).returncode
  if a.with_pam and pam_account(['/usr/bin/true'],td)!=0:raise RuntimeError('pam_exec capability gate: even /usr/bin/true rejected; no PAM PASS claimed')
  def pam():return pam_account([b,'host-account',puri,guri,base,crt,t/'nss.secret','rsc-node-01',wrapper],td)
  def stop(p):
   if p.poll() is None:p.terminate()
   try:p.wait(timeout=4)
   except subprocess.TimeoutExpired:p.kill();p.wait()
  def spawn(cmd,env=ep):
   p=subprocess.Popen(list(map(str,cmd)),env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=None if list(cmd)[0]==b else subprocess.DEVNULL);stack.callback(stop,p);return p
  def dc(cfg,uri):
   return spawn([sbin/'slapd','-f',cfg,'-h',uri+'/', '-d','0'])
  def ldap(tool,uri,args=(),who=None,pw=None,data=None):
   cmd=[str(cli/tool),'-x','-o','nettimeout=1','-H',uri]
   if who:cmd+=['-D',who,'-y',str(t/(pw+'.secret'))]
   cmd+=list(args)
   return subprocess.run(cmd,env=ep,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=5)
  def good(r,context):
   if r.returncode:raise RuntimeError(context+' rc='+str(r.returncode)+' '+r.stderr[:160])
  def health():
   try:
    with socket.create_connection(('127.0.0.1',hp),timeout=.3) as s:return s.recv(100).decode().strip()
   except OSError:return ''
  parent=dc(cfgp,puri)
  eventually(lambda:ldap('ldapwhoami',puri,who=admin,pw='root').returncode==0,'provider up')
  seed=f"""dn: {base}
objectClass: domain
dc: lab

dn: cn=replicator,{base}
objectClass: organizationalRole
objectClass: simpleSecurityObject
cn: replicator
userPassword: {hashed(creds['repl'])}

dn: cn=nss-lookup,{base}
objectClass: organizationalRole
objectClass: simpleSecurityObject
cn: nss-lookup
userPassword: {hashed(creds['nss'])}

dn: cn=policy,{base}
objectClass: organizationalRole
objectClass: pwdPolicy
cn: policy
pwdAttribute: userPassword
pwdLockout: TRUE
pwdMaxFailure: 0

dn: cn=users,{base}
objectClass: organizationalRole
cn: users

dn: {alice}
objectClass: inetOrgPerson
objectClass: posixAccount
uid: alice
cn: Alice Test
sn: Test
uidNumber: 12001
gidNumber: 12001
homeDirectory: /home/alice
loginShell: /bin/bash
description: lrmEnabled
description: rsc-node-01
userPassword: {hashed(creds['alice'])}
"""
  good(ldap('ldapadd',puri,who=admin,pw='root',data=seed),'seed')
  child=dc(cfgc,curi);gate=spawn([b,'gate'])
  eventually(lambda:health()=='ready in_sync','replicated CSN + gate in sync')
  good(ldap('ldapwhoami',guri,who=alice,pw='alice'),'replicated bind');rc+=['consumer_bind_via_gate']
  assert ldap('ldapwhoami',guri,who=alice,pw='wrong').returncode==49;rc+=['wrong_password_rejected']
  sel=['-LLL','-b',base,'(&(uid=alice)(description=lrmEnabled)(description=rsc-node-01))','uidNumber']
  found=ldap('ldapsearch',guri,sel,'cn=nss-lookup,'+base,'nss');good(found,'posix lookup');assert '12001' in found.stdout;rc+=['resource_filter_and_uid'];assert host()==0;rc+=['online_pam_account_helper_allows_scoped_user']
  if a.with_pam:assert pam()==0;rc+=['actual_libpam_account_phase_allows']
  attrs=ldap('ldapsearch',guri,['-LLL','-b',alice,'-s','base','userPassword'],'cn=nss-lookup,'+base,'nss');good(attrs,'hidden verifier');assert 'userPassword:' not in attrs.stdout;rc+=['lookup_cannot_read_verifier']
  repl_write=f"dn: {alice}\nchangetype: modify\nreplace: sn\nsn: must-not-write\n"
  assert ldap('ldapmodify',puri,who='cn=replicator,'+base,pw='repl',data=repl_write).returncode==50;rc+=['replicator_no_primary_write']
  assert ldap('ldapmodify',guri,who=alice,pw='alice',data=repl_write).returncode in (10,50,53);rc+=['consumer_rejects_writes']
  # Refusing auth on a reachable provider is an application decision, not a network outage.
  good(ldap('ldapmodify',puri,['-e','relax'],admin,'root',f'dn: {alice}\nchangetype: modify\nadd: pwdAccountLockedTime\npwdAccountLockedTime: 000001010000Z\n'),'lock')
  assert ldap('ldapwhoami',puri,who=alice,pw='alice').returncode==49
  eventually(lambda:ldap('ldapwhoami',guri,who=alice,pw='alice').returncode==49,'replicated permanent lock')
  rc+=['primary_and_consumer_reject_locked_account'];assert host()!=0;rc+=['pam_helper_rejects_locked_user']
  if a.with_pam:assert pam()!=0;rc+=['actual_libpam_account_phase_rejects_locked']
  good(ldap('ldapmodify',puri,['-e','relax'],admin,'root',f'dn: {alice}\nchangetype: modify\ndelete: pwdAccountLockedTime\n'),'unlock')
  eventually(lambda:ldap('ldapwhoami',guri,who=alice,pw='alice').returncode==0,'unlock propagated')
  wire.isolate()
  good(ldap('ldapmodify',puri,[],admin,'root',f'dn: {alice}\nchangetype: modify\ndelete: description\ndescription: rsc-node-01\n'),'revoke entitlement')
  eventually(lambda:health()=='closed watermark_mismatch','stale but responsive replica must be fenced',5)
  assert ldap('ldapwhoami',curi,who=alice,pw='alice').returncode==0 and ldap('ldapwhoami',guri,who=alice,pw='alice').returncode!=0
  rc+=['responsive_lagging_consumer_fenced'];wire.online.set()
  def revoked():
   r=ldap('ldapsearch',guri,sel,'cn=nss-lookup,'+base,'nss');return r.returncode==0 and 'uidNumber:' not in r.stdout
  eventually(revoked,'replicated entitlement removal')
  rc+=['replicated_resource_revoke'];assert host()!=0
  # On an authoritative refusal, prove the client never contacts a 2nd endpoint.
  with socket.socket() as forbidden:
   forbidden.bind(('127.0.0.1',0));forbidden.listen();forbidden.settimeout(.3)
   assert host(backup='ldaps://127.0.0.1:'+str(forbidden.getsockname()[1]))!=0
   try:forbidden.accept();raise AssertionError('primary refusal retried backup')
   except TimeoutError:pass
  rc+=['authoritative_rejection_never_contacted_backup']
  good(ldap('ldapmodify',puri,[],admin,'root',f'dn: {alice}\nchangetype: modify\nadd: description\ndescription: rsc-node-01\n'),'grant fixture for outage')
  eventually(lambda:host(curi,guri)==0,'fixture entitlement replicated')
  eventually(lambda:health()=='ready in_sync','synced before outage')
  tls=ssl.create_default_context(cafile=str(crt));held=tls.wrap_socket(socket.create_connection(('127.0.0.1',gp)),server_hostname='localhost');stack.callback(held.close)
  time.sleep(.7); parent.kill();parent.wait();eventually(lambda:health()=='ready bounded_outage','bounded failover')
  good(ldap('ldapwhoami',guri,who=alice,pw='alice'),'timely fallback');rc+=['primary_outage_short_grace'];assert host()==0;rc+=['online_account_check_uses_fresh_backup_when_primary_unreachable']
  eventually(lambda:health().startswith('closed '),'lease closes',9)
  assert ldap('ldapwhoami',guri,who=alice,pw='alice').returncode!=0
  held.settimeout(.75)
  try:closed=held.recv(1)==b''
  except (ConnectionResetError,ssl.SSLEOFError):closed=True
  assert closed and host()!=0 and (not a.with_pam or pam()!=0);rc+=['stale_replica_denies_new_and_existing_sessions','no_offline_host_authorization']
  stop(gate);gate=spawn([b,'gate']);time.sleep(.5);assert not health().startswith('ready ');rc+=['no_grace_after_gate_restart']
  parent=dc(cfgp,puri)
  try:eventually(lambda:health()=='ready in_sync','primary recovery',25)
  except AssertionError:
   for u in [puri,curi]:
    info=ldap('ldapsearch',u,['-LLL','-b',base,'-s','base','contextCSN']);print('watermark:',info.stdout.strip(),info.stderr[:150],flush=True)
   raise
  good(ldap('ldapwhoami',guri,who=alice,pw='alice'),'recovery');rc+=['automatic_recovery_with_matching_csn']
  print(json.dumps({'passed':rc,'actual':'2x stock slapd over TLS + real Rust TLS passthrough gate','not_exercised':['actual SSSD service and full sshd login','Docker daemon','existing DSM or production directory',* ([] if a.with_pam else ['system pam_exec invocation'])]},ensure_ascii=False))
if __name__=='__main__':run()
