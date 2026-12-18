"""Isolated GitHub-hosted runner only; every credential and identity is synthetic.
Create file ACL before native migration; new Samba reads migrated LDAP directly.
The ephemeral POSIX uid/gid mappings are provided locally, not tested NSS."""
import base64, gzip, hashlib, json, os, pathlib, re, secrets, shutil, signal, socket, subprocess as sp, tempfile, time, urllib.request
from contextlib import ExitStack
P=pathlib.Path
repo=P.cwd()
os.umask(0o077)
assert os.getuid()==0 and os.environ.get('LAB_ACCEPTANCE_HOST')=='github-hosted' and {name for _,name in socket.if_nameindex()}=={'lo'},'requires an isolated loopback-only disposable runner'
BASE='dc=lab,dc=example'; DOM='S-1-5-21-111-222-333'; DN='cn=fixture-admin,'+BASE
ALICE=DOM+'-1801'; BO=DOM+'-1802'; GRP=DOM+'-1800'
uri='ldaps://127.0.0.1:1636'; url='http://127.0.0.1:39172'; unc='//127.0.0.1/lab'
def execute(args,data=None,deny=None,hide=False):
 p=sp.run(list(map(str,args)),input=data,stdout=sp.PIPE,stderr=sp.STDOUT,timeout=25)
 if deny:
  assert p.returncode and deny.encode() in p.stdout, str(args[0])+' expected '+deny+'; observed '+str(p.returncode)+' '+','.join(re.findall(r'NT_STATUS_[A-Z_]+',p.stdout.decode(errors='replace')))
 elif p.returncode:
  print('failure program',args[0],'rc',p.returncode)
  if not hide: print(p.stdout.decode(errors='replace')[-1300:])
  raise RuntimeError('fixture command failed')
 return p.stdout
def private(path, data):
 path.write_bytes(data);path.chmod(0o600)
def start(stack,args,log):
 f=stack.enter_context(open(log,'ab'))
 proc=sp.Popen(list(map(str,args)),stdin=sp.DEVNULL,stdout=f,stderr=f,start_new_session=True)
 def stop():
  if proc.poll() is None:
   os.killpg(proc.pid,signal.SIGTERM)
   try:proc.wait(timeout=10)
   except sp.TimeoutExpired:os.killpg(proc.pid,signal.SIGKILL);proc.wait()
 stack.callback(stop)
 return proc,stop
def ready(port,p):
 for _ in range(100):
  if p.poll() is not None:raise RuntimeError('server exited '+str(port)+' '+str(p.returncode))
  try:
   with socket.create_connection(('127.0.0.1',port),.2):return
  except OSError:time.sleep(.1)
 raise RuntimeError('server not ready '+str(port))
def password():return secrets.token_urlsafe(25)
def ssha(p):
 salt=os.urandom(8);return '{SSHA}'+base64.b64encode(hashlib.sha1(p.encode()+salt).digest()+salt).decode()
def nt(p):return execute(['openssl','dgst','-provider','legacy','-md4','-binary'],p.encode('utf-16le')).hex().upper()
def account(name,p,uid,sid):
 return f'''dn: uid={name},cn=users,{BASE}
objectClass: top
objectClass: inetOrgPerson
objectClass: posixAccount
objectClass: sambaSamAccount
cn: Synthetic {name}
sn: Fixture
uid: {name}
uidNumber: {uid}
gidNumber: 14000
homeDirectory: /home/{name}
loginShell: /bin/sh
userPassword: {ssha(p)}
sambaNTPassword: {nt(p)}
sambaSID: {sid}
sambaPrimaryGroupSID: {GRP}
sambaPwdLastSet: 1700000000
sambaAcctFlags: [U          ]
'''
def api(op,payload):
 req=urllib.request.Request(url+'/v1/'+op,data=json.dumps(payload).encode(),headers={'content-type':'application/json','authorization':'Bearer '+os.environ['LAB_IDENTITY_TOKEN']})
 return json.loads(urllib.request.urlopen(req,timeout=30).read())
def main():
 assert os.environ.get('CI','') in ('true','')
 print('runtime:',execute(['smbd','--version']).decode().strip(), execute(['smbclient','--version']).decode().strip())
 with tempfile.TemporaryDirectory(prefix='lab-smb-') as td,ExitStack() as stack:
  root=P(td);root.chmod(0o711); share=root/'share';share.mkdir(mode=0o755);share.chmod(0o755)
  execute(['groupadd','--gid','14000','lfresearch'])
  for name,uid in [('lfalice','14001'),('lfbo','14002')]:execute(['useradd','--uid',uid,'--gid','14000','--no-create-home','--shell','/usr/sbin/nologin',name])
  pa,pb,ldap_pw=password(),password(),password()
  creds={}
  for name,p in [('lfalice',pa),('lfbo',pb),('wrong',password())]:
   f=root/('auth-'+name);private(f,('username = '+('lfalice' if name=='wrong' else name)+'\npassword = '+p+'\ndomain = LABFIXTURE\n').encode());creds[name]=f
  def smb(name,cmd,deny=None):return execute(['smbclient',unc,'-m','SMB3','-A',creds[name],'-c',cmd],deny=deny)
  def acl(opts=None):return execute(['smbcacls',unc,'legacy.bin','--numeric','-A',creds['lfalice']]+(opts or [])).decode()
  def smbconf(kind):
   d=root/kind;d.mkdir()
   for k in ['lock','state','cache','private','pid','ncalrpc']: (d/k).mkdir()
   conf=d/'smb.conf'
   conf.write_text(f'''[global]
server role = standalone server
workgroup = LABFIXTURE
netbios name = LABFIXTURE
security = user
map to guest = Never
interfaces = lo
bind interfaces only = yes
smb ports = 445
server min protocol = SMB2
disable netbios = yes
log file = {d}/samba.log
log level = 1
load printers = no
printing = bsd
printcap name = /dev/null
lock directory = {d}/lock
state directory = {d}/state
cache directory = {d}/cache
private dir = {d}/private
pid directory = {d}/pid
ncalrpc dir = {d}/ncalrpc
'''+('passdb backend = tdbsam\n' if kind=='old' else f'''passdb backend = ldapsam:{uri}
ldap suffix = {BASE}
ldap user suffix = cn=users
ldap group suffix = cn=groups
ldap admin dn = {DN}
ldap ssl = off
''')+f'''[lab]
path = {share}
read only = no
guest ok = no
vfs objects = acl_xattr
acl_xattr:ignore system acls = yes
acl_xattr:security_acl_name = user.NTACL
'''+('admin users = lfalice\n' if kind=='old' else ''))
   execute(['net','-s',conf,'setlocalsid',DOM])
   return conf
  def daemon(conf):
   p,stop=start(stack,['smbd','--foreground','--no-process-group','--debug-stdout','-d','2','-s',conf],root/'smbd.log')
   try: ready(445,p)
   except Exception:
    print('isolated Samba startup log:',(root/'smbd.log').read_text(errors='replace')[-5000:])
    raise
   return stop
  old=smbconf('old')
  execute(['smbpasswd','-c',old,'-a','-s','lfalice'],(pa+'\n'+pa+'\n').encode())
  execute(['pdbedit','-s',old,'-r','-u','lfalice','-U',ALICE])
  assert ALICE in execute(['pdbedit','-s',old,'-Lv','-u','lfalice']).decode()
  baseline=b'old synthetic SMB content\n'; seed=root/'seed';seed.write_bytes(baseline)
  stop=daemon(old);smb('lfalice','put '+str(seed)+' legacy.bin');print('old file POSIX mode',oct((share/'legacy.bin').stat().st_mode & 0o777));acl(['-S',f'REVISION:1,OWNER:S-1-22-1-0,GROUP:S-1-22-2-0,ACL:S-1-22-1-0:ALLOWED/0x0/FULL,ACL:{ALICE}:ALLOWED/0x0/FULL'])
  before=acl();assert 'ACL:'+ALICE+':' in before and BO not in before
  protected=share/'legacy.bin';inode=protected.stat().st_ino;old_x=hashlib.sha256(os.getxattr(protected,'user.NTACL')).hexdigest()
  stop();print('PASS old tdbsam server: file ACL already contained exact legacy user SID:',ALICE)
  etc=P(stack.enter_context(tempfile.TemporaryDirectory(prefix='lf-',dir='/etc/ldap')))
  db=P(stack.enter_context(tempfile.TemporaryDirectory(prefix='lf-',dir='/var/lib/ldap')))
  rundir=P('/run/slapd');rundir.mkdir(exist_ok=True);stage=root/'stage';stage.mkdir()
  key=etc/'key.pem';crt=etc/'cert.pem';execute(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-keyout',key,'-out',crt],hide=True)
  schema=next(iter(sorted(P('/usr/share/doc/samba').glob('**/samba.schema*'))),None);assert schema,'Samba LDAP schema unavailable'
  f=etc/'samba.schema';f.write_bytes(gzip.decompress(schema.read_bytes()) if schema.name.endswith('.gz') else schema.read_bytes());schema=f
  lconf=etc/'fixture.conf';private(lconf,('\n'.join('include /etc/ldap/schema/'+x+'.schema' for x in ['core','cosine','inetorgperson','nis'])+f'''
include {schema}
pidfile {rundir}/lf-slapd.pid
argsfile {rundir}/lf-slapd.args
modulepath /usr/lib/ldap
moduleload back_mdb
TLSCertificateFile {crt}
TLSCertificateKeyFile {key}
database mdb
maxsize 16777216
suffix "{BASE}"
rootdn "{DN}"
rootpw {ssha(ldap_pw)}
directory {db}
access to * by * none
''').encode())
  os.environ.update(LDAPTLS_CACERT=str(crt),LDAPTLS_REQCERT='demand')
  execute(['slaptest','-u','-f',lconf])
  ld,_=start(stack,['slapd','-f',lconf,'-h',uri+'/','-d','256'],root/'slapd.log')
  try: ready(1636,ld)
  except Exception:
   print('isolated LDAP startup log:',(root/'slapd.log').read_text(errors='replace')[-3000:])
   raise
  cred=root/'bind';private(cred,ldap_pw.encode())
  template=(repo/'identity/fixtures/lab.example.ldif').read_text(); bootstrap=template.split('\ndn: cn=research,')[0].rstrip()+'\n'
  execute(['ldapadd','-x','-H',uri,'-D',DN,'-y',cred],bootstrap.encode(),hide=True)
  group=template.split('\ndn: cn=research,')[1].split('\ndn: uid=alice,')[0]
  group=('dn: cn=research,'+group).replace('memberUid: alice','memberUid: lfalice').replace('memberUid: bo','memberUid: lfbo')
  domain=f'dn: sambaDomainName=LABFIXTURE,{BASE}\nobjectClass: sambaDomain\nsambaDomainName: LABFIXTURE\nsambaSID: {DOM}\nsambaNextRid: 3001\n'
  source='\n\n'.join(s.strip() for s in [bootstrap,group,account('lfalice',pa,14001,ALICE),account('lfbo',pb,14002,BO),domain])+'\n'
  private(stage/'smb.ldif',source.encode()); snapshot=root/'snapshot.ldif';private(snapshot,bootstrap.encode())
  os.environ.update(LAB_IDENTITY_BIND='127.0.0.1:39172',LAB_IDENTITY_TOKEN=password()+password(),LAB_IDENTITY_STAGE=str(stage),LAB_IDENTITY_TARGET_SNAPSHOT=str(snapshot),LAB_IDENTITY_BASE=BASE,LAB_IDENTITY_TARGET_URI=uri,LAB_IDENTITY_BIND_DN=DN,LAB_IDENTITY_CA=str(crt),LAB_IDENTITY_PASSWORD_FILE=str(cred))
  side,_=start(stack,[repo/'identity/target/debug/lab-identity'],root/'identity.log');ready(39172,side)
  pre=api('preflight',{'source_id':'smb'});assert pre['apply_enabled'] and len(pre['manifest']['users'])==2
  out=api('apply',{'plan_id':pre['plan_id']});assert out['summary']['adds']==4
  print('PASS product native sidecar /v1/preflight and /v1/apply: four new LDAP records')
  new=smbconf('new')
  execute(['smbpasswd','-c',new,'-W'],(ldap_pw+'\n'+ldap_pw+'\n').encode(),hide=True)
  info=execute(['pdbedit','-s',new,'-Lv','-u','lfalice']).decode()
  assert re.search(r'User SID:\s*'+re.escape(ALICE)+r'\s',info) and re.search(r'Primary Group SID:\s*'+re.escape(GRP)+r'\s',info)
  info=execute(['pdbedit','-s',new,'-Lv','-u','lfbo']).decode();assert re.search(r'User SID:\s*'+re.escape(BO)+r'\s',info)
  os.chmod(share,0o755)
  stop=daemon(new)
  assert before==acl();assert old_x==hashlib.sha256(os.getxattr(protected,'user.NTACL')).hexdigest()
  print('PASS migrated credentials permit exact ACL read; oid, SID, xattr match; backing mode',oct(protected.stat().st_mode & 0o777))
  dest=root/'download';smb('lfalice','get legacy.bin '+str(dest));assert dest.read_bytes()==baseline
  print('PASS replacement clean ldapsam passdb: original password SMB session, exact user/group SID, unchanged original ACL (descriptor + xattr) and old file read')
  smb('wrong','ls',deny='NT_STATUS_LOGON_FAILURE');smb('lfbo','ls')
  smb('lfbo','get legacy.bin '+str(root/'denied'),deny='NT_STATUS_ACCESS_DENIED')
  payload=root/'write';payload.write_bytes(os.urandom(128))
  smb('lfbo','put '+str(payload)+' legacy.bin',deny='NT_STATUS_ACCESS_DENIED')
  assert protected.read_bytes()==baseline
  smb('lfalice','put '+str(payload)+' legacy.bin');smb('lfalice','get legacy.bin '+str(dest));assert dest.read_bytes()==payload.read_bytes() and protected.stat().st_ino==inode
  print('PASS migrated authorized account read/writes same inode; wrong password rejected; authenticated second account denied both operations')
  stop();stop=daemon(new);assert before==acl();smb('lfalice','get legacy.bin '+str(dest));assert dest.read_bytes()==payload.read_bytes()
  acl(['-D',f'ACL:{ALICE}:ALLOWED/0x0/FULL'])
  smb('lfalice','ls');smb('lfalice','get legacy.bin '+str(dest),deny='NT_STATUS_ACCESS_DENIED');smb('lfalice','put '+str(payload)+' legacy.bin',deny='NT_STATUS_ACCESS_DENIED')
  print('PASS smbd restart retained exact old ACL, credential and data; removing ACL grant denied both operations on fresh authenticated sessions')
if __name__=='__main__':main()
