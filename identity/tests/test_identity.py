import asyncio,base64,contextlib,datetime,importlib.util,io,json,os,pathlib,stat,subprocess,sys,tempfile,time,types,unittest
from unittest import mock
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'/'reference'))
import ldif_import as m
import lab_host as h
RAW=(ROOT/'fixtures/lab.example.ldif').read_bytes()
SUFFIX='dc=lab,dc=example'
EMPTY=b''
def plan(src=RAW,existing=EMPTY):return m.parse(src,existing,SUFFIX)
def until(s):return datetime.datetime.fromtimestamp(s,datetime.timezone.utc).isoformat()
def sample(now=None):
 now=now or time.time()
 return {'resource_id':'gpu01','expires_at':until(now+50),'users':[{'id':'u11','username':'alice','uid_number':14001,'gid_number':14000,'ssh_public_keys':[]}]}
class Migration(unittest.TestCase):
 def test_preview_and_opaque_preservation(self):
  staged,r=plan()
  self.assertEqual(r['counts'],{'users':2,'groups':1,'ldap_verifiers':1,'smb_verifiers':1})
  self.assertEqual(r['warnings'],{'missing_ldap_verifier':1,'missing_smb_verifier':1})
  staged2,r2=plan(m.wire(staged));self.assertEqual(r,r2)
  self.assertEqual([(v.dn,v.attrs) for v in staged],[(v.dn,v.attrs) for v in staged2])
  self.assertNotIn('17EC',repr(staged))
 def test_manifest_private(self):
  staged,_=plan();x=m.manifest(staged);rows=x['users'];self.assertEqual(rows[0]['uid_number'],14001)
  self.assertEqual(x['groups'][0]['member_uids'],['alice','bo'])
  self.assertNotIn('samba',json.dumps(x));self.assertNotIn('SSHA',json.dumps(x))
 def wrong(self,raw,code,tar=b''):
  with self.assertRaises(m.Fault) as err:plan(raw,tar)
  self.assertEqual(err.exception.code,code)
 def test_collision(self):
  self.wrong(RAW.replace(b'uidNumber: 14002',b'uidNumber: 14001'),'duplicate_uidnumber')
 def test_name_case_collision(self):
  self.wrong(RAW.replace(b'uid: bo',b'uid: ALICE'),'duplicate_uid')
 def test_duplicate_group(self):
  self.wrong(RAW+b'\ndn: cn=other,cn=groups,dc=lab,dc=example\nobjectClass: posixGroup\ncn: other\ngidNumber: 14000\n','duplicate_group_gid')
 def test_sids(self):
  self.wrong(RAW.replace(b'333-1801',b'333-1800'),'duplicate_sambasid')
 def test_primary_and_members(self):
  self.wrong(RAW.replace(b'memberUid: bo',b'memberUid: unknown'),'memberuid_unknown')
  self.wrong(RAW.replace(b'uidNumber: 14002\ngidNumber: 14000',b'uidNumber: 14002\ngidNumber: 14100'),'primary_group_missing')
 def test_nosecret_in_codes(self):
  self.wrong(RAW.replace(b'{SSHA}',b'plaintext'),'unsupported_or_cleartext_password')
  self.wrong(RAW.replace(b'sambaNTPassword: 17EC',b'sambaNTPassword: oops'),'invalid_nt_verifier')
 def test_unknown_mapping_fails_closed(self):
  self.wrong(RAW+b'unknownPolicy: x\n','attribute_mapping_required')
 def test_outside_and_changes_and_url_rejected(self):
  self.wrong(RAW.replace(b'dn: uid=alice,cn=users,dc=lab,dc=example',b'dn: uid=alice,dc=different,dc=example'),'outside_base')
  self.wrong(RAW.replace(b'uid: alice',b'uid:< file:///ref'),'external_value_forbidden')
  self.wrong(RAW.replace(b'uid: alice',b'changetype: delete'),'unsupported_change_or_control')
 def test_folds(self):
  self.assertEqual(plan()[0][-1].attrs,plan(RAW.replace(b'mail: bo@example.invalid',b'mail: bo@exam\n ple.invalid'))[0][-1].attrs)
 def test_target_no_merge(self):
  self.wrong(RAW,'destination_dn_exists',RAW)
 def test_private_input_and_output(self):
  with tempfile.TemporaryDirectory() as t:
   f=pathlib.Path(t)/'input';f.write_bytes(RAW);f.chmod(0o644)
   with self.assertRaises(m.Fault):m.read_private(f)
   f.chmod(0o600);res=subprocess.run([sys.executable,str(ROOT/'tests'/'reference'/'ldif_import.py'),'preflight','--source',str(f),'--base',SUFFIX],capture_output=True)
   self.assertEqual(res.returncode,0);self.assertNotIn(b'17EC',res.stdout+res.stderr);self.assertNotIn(b'ssha',res.stdout.lower());self.assertNotIn(b'alice',res.stdout)
 def test_ldap_wire_uses_atomic_tls_only(self):
  with tempfile.TemporaryDirectory() as d:
   def file(n,data):
    p=pathlib.Path(d)/n;p.write_bytes(data);p.chmod(0o600);return str(p)
   i=file('src',RAW);t=file('target',b'');token=file('pw',b'***synthetic-of-course***');cert=file('ca',b'mock')
   args=['apply','--source',i,'--base',SUFFIX,'--target-snapshot',t,'--target-uri','ldaps://directory.example.invalid','--ca',cert,'--bind-dn','cn=writer,'+SUFFIX,'--bind-password-file',token]
   def fake_run(cmd,**kw):
    if cmd[0].endswith('ldapsearch') and cmd[-1]!='1.1':kw['stdout'].write(m.wire(plan()[0]))
    return types.SimpleNamespace(returncode=0)
   with mock.patch('subprocess.run',side_effect=fake_run) as call,contextlib.redirect_stdout(io.StringIO()) as out:
    self.assertEqual(m.main(args),0)
    a,k=next(v for v in call.call_args_list if v[0][0][0].endswith('ldapadd'));self.assertIn('!txn=commit',a[0]);self.assertNotIn('***synthetic-of-course***',repr(a[0]));self.assertEqual(k['env']['LDAPTLS_REQCERT'],'demand');self.assertNotIn(b'17EC',out.getvalue().encode())
   args[args.index('--target-uri')+1]='ldap://directory.example.invalid'
   with contextlib.redirect_stdout(io.StringIO()):self.assertEqual(m.main(args),2)
class Host(unittest.TestCase):
 def test_grant(self):
  now=time.time();data=sample(now);cache={'fetched_at':now,'data':data};conf={'resource_id':'gpu01'}
  acct=lambda n:types.SimpleNamespace(pw_uid=14001,pw_gid=14000)
  self.assertEqual(h.select(conf,cache,'alice',acct,now)['id'],'u11')
  self.assertIsNone(h.select(conf,cache,'bo',acct,now));self.assertIsNone(h.select(conf,cache,'root',acct,now))
  self.assertIsNone(h.select(conf,cache,'alice',lambda n:types.SimpleNamespace(pw_uid=14002,pw_gid=14000),now))
  with self.assertRaises(ValueError):h.select({'resource_id':'gpu02'},cache,'alice',acct,now)
  with self.assertRaises(ValueError):h.select(conf,cache,'alice',acct,now+60)
 def test_revoke(self):
  now=time.time();obj=sample(now);obj['users']=[]
  self.assertIsNone(h.select({'resource_id':'gpu01'},{'fetched_at':now,'data':obj},'alice',lambda _:types.SimpleNamespace(pw_uid=14001,pw_gid=14000),now))
 def test_characters_and_key(self):
  alg=b'ssh-ed25519';wire=len(alg).to_bytes(4,'big')+alg+(32).to_bytes(4,'big')+bytes(32)
  line='ssh-ed25519 '+base64.b64encode(wire).decode()
  self.assertEqual(h.keyline(line+' Alice lab'),line)
  self.assertIsNone(h.keyline('command="something" '+line));self.assertIsNone(h.keyline(line+'\n'+line));self.assertIsNone(h.keyline('ssh-rsa '+line.split()[1]))
 def test_invalid_grant(self):
  now=time.time();x=sample(now);x['users'][0]['uid_number']=0
  with self.assertRaises(ValueError):h.validate(x,'gpu01',now)
  x=sample(now);x['expires_at']=until(now+301)
  with self.assertRaises(ValueError):h.validate(x,'gpu01',now)
 def test_fetch_local_tls(self):
  # Handshakes only against ephemeral localhost and a synthetic CA.
  with tempfile.TemporaryDirectory() as t:
   key=t+'/key.pem';crt=t+'/cert.pem'
   p=subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-keyout',key,'-out',crt],capture_output=True)
   self.assertEqual(p.returncode,0)
   async def run():
    import ssl
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(crt,key)
    async def serve(r,w):
     raw=await r.readuntil(b'\r\n\r\n')
     self.assertIn(b'Bearer SyntheticToken1234567',raw)
     body=json.dumps(sample()).encode()
     w.write(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: '+str(len(body)).encode()+b'\r\nConnection: close\r\n\r\n'+body);await w.drain();w.close();await w.wait_closed()
    serv=await asyncio.start_server(serve,'127.0.0.1',0,ssl=ctx)
    async with serv:
     port=serv.sockets[0].getsockname()[1]
     url=f'https://127.0.0.1:{port}/api/v1/host/grants'
     obj=await h.fetch(url,'SyntheticToken1234567',crt);self.assertEqual(h.validate(obj,'gpu01')['users'][0]['username'],'alice')
     with self.assertRaises(ssl.SSLCertVerificationError):await h.fetch(url,'SyntheticToken1234567',None)
   asyncio.run(run())
if __name__=='__main__':unittest.main()
