"""Isolated GitHub-hosted runner only; every credential and identity is synthetic.
Create file ACL before native migration; new Samba reads migrated LDAP directly.
Old server uses local POSIX accounts; replacement resolves migrated users/groups
via glibc NSS/nslcd with certificate-verified LDAP."""
import base64, gzip, hashlib, http.client, json, os, pathlib, re, secrets, shutil, signal, socket, subprocess as sp, tempfile, time, urllib.request
from contextlib import ExitStack
P=pathlib.Path
repo=P.cwd()
os.umask(0o077)
assert os.getuid()==0 and os.environ.get('LAB_ACCEPTANCE_HOST')=='github-hosted' and {name for _,name in socket.if_nameindex()}=={'lo'},'requires an isolated loopback-only disposable runner'
BASE='dc=lab,dc=example'; DOM='S-1-5-21-111-222-333'; DN='cn=fixture-admin,'+BASE
ALICE=DOM+'-1801'; BO=DOM+'-1802'; GRP=DOM+'-1800'; STORAGE=DOM+'-1820'; OWNER=DOM+'-1803'
STORAGE_DN='cn=lfstorage,cn=groups,'+BASE
PORTAL_DN='ou=portal-groups,cn=groups,'+BASE
GROUP_WRITER='cn=fixture-group-writer,'+BASE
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
def group_api(sock,payload,status=200):
 c=http.client.HTTPConnection('localhost',timeout=18)
 with socket.socket(socket.AF_UNIX) as s:
  s.connect(str(sock));c.sock=s
  c.request('POST','/v1/group-sync',body=json.dumps(payload),headers={'content-type':'application/json','authorization':'Bearer '+os.environ['LAB_IDENTITY_TOKEN']})
  r=c.getresponse();d=json.loads(r.read())
  assert r.status==status,(r.status,d.get('error'))
  c.close()
 return d
def main():
 assert os.environ.get('CI','') in ('true','')
 print('runtime:',execute(['smbd','--version']).decode().strip(), execute(['smbclient','--version']).decode().strip())
 with tempfile.TemporaryDirectory(prefix='lab-smb-') as td,ExitStack() as stack:
  root=P(td);root.chmod(0o711); share=root/'share';share.mkdir(mode=0o755);share.chmod(0o755)
  execute(['groupadd','--gid','14000','lfresearch'])
  execute(['groupadd','--gid','14020','lfstorage'])
  for name,uid in [('lfalice','14001'),('lfbo','14002'),('lfowner','14003')]:execute(['useradd','--uid',uid,'--gid','14000','--no-create-home','--shell','/usr/sbin/nologin',name])
  execute(['gpasswd','-a','lfalice','lfstorage'])
  def ids(user):return set(map(int,execute(['id','-G',user]).split()))
  assert ids('lfalice')=={14000,14020} and ids('lfbo')=={14000}
  pa,pb,po,ldap_pw,group_pw=(password() for _ in range(5))
  creds={}
  for name,p in [('lfalice',pa),('lfbo',pb),('lfowner',po),('wrong',password())]:
   f=root/('auth-'+name);private(f,('username = '+('lfalice' if name=='wrong' else name)+'\npassword = '+p+'\ndomain = LABFIXTURE\n').encode());creds[name]=f
  def smb(name,cmd,deny=None):return execute(['smbclient',unc,'-m','SMB3','-A',creds[name],'-c',cmd],deny=deny)
  def acl(opts=None):return execute(['smbcacls',unc,'legacy.bin','--numeric','-A',creds['lfowner']]+(opts or [])).decode()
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
ldapsam:trusted = no
''')+f'''[lab]
path = {share}
read only = no
guest ok = no
vfs objects = acl_xattr
acl_xattr:ignore system acls = yes
acl_xattr:security_acl_name = user.NTACL
admin users = lfowner
''')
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
  for name,sid,p in [('lfalice',ALICE,pa),('lfbo',BO,pb),('lfowner',OWNER,po)]:
   execute(['smbpasswd','-c',old,'-a','-s',name],(p+'\n'+p+'\n').encode())
   execute(['pdbedit','-s',old,'-r','-u',name,'-U',sid])
  for g,sid in [('lfresearch',GRP),('lfstorage',STORAGE)]:
   execute(['net','-s',old,'groupmap','add','ntgroup='+g,'unixgroup='+g,'sid='+sid,'type=domain'])
  assert STORAGE in execute(['net','-s',old,'groupmap','list']).decode()
  baseline=b'old synthetic SMB content\n'; seed=root/'seed';seed.write_bytes(baseline)
  stop=daemon(old);smb('lfowner','put '+str(seed)+' legacy.bin');print('old file POSIX mode',oct((share/'legacy.bin').stat().st_mode & 0o777));acl(['-S',f'REVISION:1,OWNER:S-1-22-1-0,GROUP:S-1-22-2-0,ACL:S-1-22-1-0:ALLOWED/0x0/FULL,ACL:{STORAGE}:ALLOWED/0x0/CHANGE'])
  before=acl();assert 'ACL:'+STORAGE+':' in before and all(sid not in before for sid in [ALICE,BO])
  protected=share/'legacy.bin';inode=protected.stat().st_ino;old_x=hashlib.sha256(os.getxattr(protected,'user.NTACL')).hexdigest()
  dest=root/'download';smb('lfalice','get legacy.bin '+str(dest));assert dest.read_bytes()==baseline
  smb('lfbo','ls');smb('lfbo','get legacy.bin '+str(dest),deny='NT_STATUS_ACCESS_DENIED')
  stop();print('PASS old tdbsam: member used an existing file ACL with only the supplemental group SID grant:',STORAGE)
  for n in ['lfalice','lfbo','lfowner']:execute(['userdel',n])
  for g in ['lfstorage','lfresearch']:execute(['groupdel',g])
  etc=P(stack.enter_context(tempfile.TemporaryDirectory(prefix='lf-',dir='/etc/ldap')))
  db=P(stack.enter_context(tempfile.TemporaryDirectory(prefix='lf-',dir='/var/lib/ldap')))
  rundir=P('/run/slapd');rundir.mkdir(exist_ok=True);stage=root/'stage';stage.mkdir()
  key=etc/'key.pem';crt=etc/'cert.pem';execute(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-keyout',key,'-out',crt],hide=True)
  schema=next(iter(sorted(P('/usr/share/doc/samba').glob('**/samba.schema*'))),None);assert schema,'Samba LDAP schema unavailable'
  f=etc/'samba.schema';f.write_bytes(gzip.decompress(schema.read_bytes()) if schema.name.endswith('.gz') else schema.read_bytes());schema=f
  etc.chmod(0o755);crt.chmod(0o644)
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
access to attrs=userPassword,sambaNTPassword by anonymous auth by * none
access to dn.subtree="{PORTAL_DN}" by dn.exact="{GROUP_WRITER}" write by * read
access to attrs=entry,objectClass,uid,uidNumber,gidNumber,cn,memberUid,homeDirectory,loginShell,gecos,description by * read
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
  bootstrap+='\n'+f'dn: {PORTAL_DN}\nobjectClass: organizationalUnit\nou: portal-groups\n'
  bootstrap+='\n'+f'dn: {GROUP_WRITER}\nobjectClass: organizationalRole\nobjectClass: simpleSecurityObject\ncn: fixture-group-writer\nuserPassword: {ssha(group_pw)}\n'
  def ldap(command,args=(),data=None):return execute([command,'-x','-H',uri,'-D',DN,'-y',cred,*args],data,hide=True)
  ldap('ldapadd',data=bootstrap.encode())
  primary=f'dn: cn=lfresearch,cn=groups,{BASE}\nobjectClass: posixGroup\nobjectClass: sambaGroupMapping\ncn: lfresearch\ndisplayName: lfresearch\ngidNumber: 14000\nsambaSID: {GRP}\nsambaGroupType: 2\n'
  supplemental=f'dn: {STORAGE_DN}\nobjectClass: posixGroup\nobjectClass: sambaGroupMapping\ncn: lfstorage\ndisplayName: lfstorage\ngidNumber: 14020\nsambaSID: {STORAGE}\nsambaGroupType: 2\nmemberUid: lfalice\n'
  domain=f'dn: sambaDomainName=LABFIXTURE,{BASE}\nobjectClass: sambaDomain\nsambaDomainName: LABFIXTURE\nsambaSID: {DOM}\nsambaNextRid: 3001\n'
  # Do not stage fixture service credentials: only import identity entries.
  source='\n\n'.join(s.strip() for s in [primary,supplemental,account('lfalice',pa,14001,ALICE),account('lfbo',pb,14002,BO),account('lfowner',po,14003,OWNER),domain])+'\n'
  private(stage/'smb.ldif',source.encode()); snapshot=root/'snapshot.ldif';private(snapshot,bootstrap.encode())
  group_cred=root/'group-writer';private(group_cred,group_pw.encode())
  ipc=root/'ipc';ipc.mkdir();sock=ipc/'auth.sock'
  os.environ.update(LAB_IDENTITY_BIND='127.0.0.1:39172',LAB_IDENTITY_TOKEN=password()+password(),LAB_IDENTITY_STAGE=str(stage),LAB_IDENTITY_TARGET_SNAPSHOT=str(snapshot),LAB_IDENTITY_BASE=BASE,LAB_IDENTITY_TARGET_URI=uri,LAB_IDENTITY_BIND_DN=DN,LAB_IDENTITY_CA=str(crt),LAB_IDENTITY_PASSWORD_FILE=str(cred),LAB_IDENTITY_SOCKET=str(sock),LAB_IDENTITY_GROUP_CONTAINER_DN=PORTAL_DN,LAB_IDENTITY_GROUP_DN=GROUP_WRITER,LAB_IDENTITY_GROUP_PASSWORD_FILE=str(group_cred))
  side,_=start(stack,[repo/'identity/target/debug/lab-identity'],root/'identity.log');ready(39172,side)
  pre=api('preflight',{'source_id':'smb'});assert pre['apply_enabled'] and len(pre['manifest']['users'])==3
  out=api('apply',{'plan_id':pre['plan_id']});assert out['summary']['adds']==6
  print('PASS native preflight/transaction/readback of three users, two Samba groups and a Samba domain')
  projection={'group_id':77,'revision':1,'gid_number':14500,'members':[{'username':'lfbo','uid_number':14002}]}
  assert group_api(sock,projection)['ldap']=='applied'
  group_api(sock,dict(projection,group_id=78,gid_number=14020),409)
  def entry(dn):
   return ldap('ldapsearch',['-LLL','-b',dn,'-s','base','(objectClass=*)','objectClass','gidNumber','memberUid','sambaSID','sambaGroupType']).decode()
  legacy=entry(STORAGE_DN);portal=entry('cn=lab-g-77,'+PORTAL_DN)
  assert all(x in legacy for x in ('objectClass: sambaGroupMapping','gidNumber: 14020','memberUid: lfalice','sambaSID: '+STORAGE))
  assert all(x in portal for x in ('objectClass: posixGroup','gidNumber: 14500','memberUid: lfbo')) and not re.search(r'samba',portal,re.I)
  print('PASS portal projection is a separate POSIX-only group; refuses to take over imported GID and has no Samba groupMapping or SID')
  nss=P('/etc/nsswitch.conf');nss_original=nss.read_text();stack.callback(nss.write_text,nss_original)
  nslcd=P('/etc/nslcd.conf')
  nss.write_text(re.sub(r'^(passwd|group|initgroups):.*$',lambda m:m[1]+': files ldap',nss_original,flags=re.M))
  private(nslcd,(f'uid nslcd\ngid nslcd\nuri {uri}\nbase {BASE}\nbase passwd cn=users,{BASE}\nbase group cn=groups,{BASE}\nscope sub\ntls_reqcert demand\ntls_cacertfile {crt}\nnss_initgroups_ignoreusers ALLLOCAL\n').encode())
  ndir=P('/run/nslcd');ndir.mkdir(exist_ok=True);shutil.chown(ndir,user='nslcd',group='nslcd')
  ns,_=start(stack,['nslcd','-d'],root/'nslcd.log')
  for _ in range(50):
   if ns.poll() is not None:raise RuntimeError((root/'nslcd.log').read_text()[-2000:])
   if (ndir/'socket').is_socket():break
   time.sleep(.1)
  records=execute(['getent','-s','ldap','group','lfstorage']).decode().strip().split(':')
  assert records[2:]==['14020','lfalice'],records
  assert ids('lfalice')=={14000,14020} and ids('lfbo')=={14000,14500}
  print('PASS real LDAP NSS: member uid 14001 has separate supplementary GID 14020; nonmember only has POSIX portal GID 14500 besides primary 14000')
  new=smbconf('new')
  execute(['smbpasswd','-c',new,'-W'],(ldap_pw+'\n'+ldap_pw+'\n').encode(),hide=True)
  info=execute(['pdbedit','-s',new,'-Lv','-u','lfalice']).decode()
  assert re.search(r'User SID:\s*'+re.escape(ALICE)+r'\s',info) and re.search(r'Primary Group SID:\s*'+re.escape(GRP)+r'\s',info)
  info=execute(['pdbedit','-s',new,'-Lv','-u','lfbo']).decode();assert re.search(r'User SID:\s*'+re.escape(BO)+r'\s',info)
  groupmap=execute(['net','-s',new,'groupmap','list']).decode().splitlines()
  assert any(STORAGE in l and 'lfstorage' in l for l in groupmap),groupmap
  assert any(GRP in l and 'lfresearch' in l for l in groupmap) and not any('lab-g-77' in l for l in groupmap),groupmap
  print('PASS net groupmap and pdbedit: exact distinct legacy primary and supplemental Samba SIDs; no projection group falsely mapped')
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
  ldap('ldapmodify',data=(f'dn: {STORAGE_DN}\nchangetype: modify\ndelete: memberUid\nmemberUid: lfalice\n').encode())
  assert execute(['getent','-s','ldap','group','lfstorage']).decode().strip().split(':')[2:]==['14020','']
  assert ids('lfalice')=={14000} and 'memberUid:' not in entry(STORAGE_DN)
  execute(['net','-s',new,'cache','flush'])
  def revoked():
   smb('lfalice','ls')
   smb('lfalice','get legacy.bin '+str(dest),deny='NT_STATUS_ACCESS_DENIED')
   smb('lfalice','put '+str(payload)+' legacy.bin',deny='NT_STATUS_ACCESS_DENIED')
   assert before==acl() and old_x==hashlib.sha256(os.getxattr(protected,'user.NTACL')).hexdigest()
   assert protected.stat().st_ino==inode and protected.read_bytes()==payload.read_bytes()
  revoked()
  stop();stop=daemon(new);revoked()
  print('PASS after LDAPS memberUid removal, NSS refresh & Samba cache flush, same old credentials still log in but group read/write both deny on fresh sessions, before and after smbd restart; file ACL unchanged')
if __name__=='__main__':main()
