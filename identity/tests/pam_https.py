#!/usr/bin/env python3
"""Actual Linux-PAM conversation and verified HTTPS, synthetic localhost only."""
import argparse,ctypes as c,gzip,http.server,json,os,pathlib,pwd,secrets,socket,ssl,subprocess,tempfile,threading,time
def main():
 ap=argparse.ArgumentParser();ap.add_argument('pam_module',type=pathlib.Path);a=ap.parse_args()
 m=a.pam_module.resolve(strict=True)
 assert os.geteuid()>=1000
 u=pwd.getpwuid(os.geteuid())
 password=secrets.token_urlsafe(24);token=secrets.token_urlsafe(36)
 state={'grant':True,'id_correct':True,'calls':[],'mode':'ok'}
 class Handler(http.server.BaseHTTPRequestHandler):
  def log_message(self,*args):pass
  def do_POST(self):
   assert self.headers.get('Accept-Encoding')=='gzip, br' and 'Content-Encoding' not in self.headers
   body=json.loads(self.rfile.read(int(self.headers.get('Content-Length',0))))
   authorized=self.headers.get('Authorization')=='Bearer '+token
   auth=self.path=='/api/v1/host/pam/auth'
   account=self.path=='/api/v1/host/pam/account'
   valid=set(body)==({'username','uid_number','gid_number','password'} if auth else {'username','uid_number','gid_number'})
   valid=valid and (auth or account) and body.get('username')==u.pw_name and body.get('uid_number')==u.pw_uid and body.get('gid_number')==u.pw_gid and (not auth or body.get('password')==password)
   ok=bool(valid and authorized and state['grant'] and state['id_correct'])
   state['calls'].append(('auth' if auth else 'account',ok, len(body)))
   mode=self.server.mode if self.server.mode is not None else state['mode']
   self.server.count+=1
   if mode=='stall': time.sleep(3);return
   code={'ok':200 if ok else 401,'down':503,'502':502,'504':504,'forbidden':403,'redirect':302,'bad':200,'denied_body':200,'stall_body':200,'gzip_ok':200,'500':500}[mode]
   payload=json.dumps({'ok':ok,**({'user_id':123,'credential_epoch':2,'resource_id':456} if auth and ok else {})}).encode()
   if mode=="bad":payload=b"html"
   if mode=="denied_body":payload=b'{"ok":false}'
   self.send_response(code)
   if code==302:self.send_header('Location','https://127.0.0.1:'+str(self.server.server_port)+'/wrong-target')
   if mode=='gzip_ok':
    payload=gzip.compress(payload)
    self.send_header('Content-Encoding','gzip')
   self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(payload)));self.end_headers()
   if mode=='stall_body':time.sleep(3);return
   self.wfile.write(payload)
 with tempfile.TemporaryDirectory(prefix='lab-pam-https-',dir='/tmp') as td:
  d=pathlib.Path(td);cert=d/'cert.pem';key=d/'key.pem';tok=d/'token';config=d/'host.json';policy=d/'pam';policy.mkdir()
  def gen(crt,k):
   subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1','-keyout',str(k),'-out',str(crt)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  ca=d/'ca.pem';gen(ca,d/'ca.key');gen(d/'bad.pem',d/'bad.key')
  def openssl(*x):
   subprocess.run(['openssl',*map(str,x)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  ext=d/'tls.ext';ext.write_text('subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n')
  openssl('req','-new','-newkey','rsa:2048','-nodes','-subj','/CN=localhost','-keyout',key,'-out',d/'request.csr')
  openssl('x509','-req','-in',d/'request.csr','-CA',ca,'-CAkey',d/'ca.key','-set_serial','01','-days','1','-extfile',ext,'-out',cert)
  tok.write_text(token);tok.chmod(0o600)
  (policy/'fixture').write_text(f'auth requisite {m} fixture-config={config}\naccount requisite {m} fixture-config={config}\n')
  class DelayedTls(http.server.ThreadingHTTPServer):
   def process_request_thread(self,sock,addr):
    # Delay TLS setup, not the response, to catch a separate subsecond connect cap.
    delay=self.tls_delay
    if delay:time.sleep(delay)
    try: sock.do_handshake()
    except OSError:self.shutdown_request(sock);return
    super().process_request_thread(sock,addr)
  server=DelayedTls(('127.0.0.1',0),Handler)
  server.tls_delay=0
  backup=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
  server.mode=None;backup.mode='ok';server.count=backup.count=0
  ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
  server.socket=ctx.wrap_socket(server.socket,server_side=True,do_handshake_on_connect=False)
  backup.socket=ctx.wrap_socket(backup.socket,server_side=True)
  worker=threading.Thread(target=backup.serve_forever,daemon=True);worker.start()
  thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
  def write_ca(ca,alter=None):
   cfg={'endpoint':f'https://127.0.0.1:{server.server_port}/api/v1/host/grants','token_file':str(tok),'ca_file':str(ca),'pam_service':'fixture','pam_https_enabled':True}
   if alter:cfg.update(alter)
   config.write_text(json.dumps(cfg));config.chmod(0o600)
  write_ca(ca)
  pam=c.CDLL('libpam.so.0');libc=c.CDLL(None);hooks=c.CDLL(str(m))
  hooks.lab_pam_fixture_result.restype=c.c_int
  class Msg(c.Structure):_fields_=[('style',c.c_int),('string',c.c_char_p)]
  class Resp(c.Structure):_fields_=[('response',c.c_void_p),('code',c.c_int)]
  cbtype=c.CFUNCTYPE(c.c_int,c.c_int,c.POINTER(c.POINTER(Msg)),c.POINTER(c.POINTER(Resp)),c.c_void_p)
  class Conv(c.Structure):_fields_=[('conv',cbtype),('data',c.c_void_p)]
  libc.calloc.argtypes=[c.c_size_t,c.c_size_t];libc.calloc.restype=c.c_void_p
  libc.strdup.argtypes=[c.c_char_p];libc.strdup.restype=c.c_void_p
  libc.free.argtypes=[c.c_void_p]
  pam.pam_start_confdir.argtypes=[c.c_char_p,c.c_char_p,c.POINTER(Conv),c.c_char_p,c.POINTER(c.c_void_p)]
  for n in ['pam_authenticate','pam_acct_mgmt','pam_end']:
   getattr(pam,n).argtypes=[c.c_void_p,c.c_int];getattr(pam,n).restype=c.c_int
  pam.pam_getenv.argtypes=[c.c_void_p,c.c_char_p];pam.pam_getenv.restype=c.c_char_p
  marker=None
  def execute(func,wanted):
   nonlocal marker
   prompts=[]
   @cbtype
   def cb(num,msgs,replies,arg):
    if num!=1 or msgs[0].contents.style!=1:return 19
    prompts.append(1)
    arr=c.cast(libc.calloc(1,c.sizeof(Resp)),c.POINTER(Resp))
    arr[0].response=libc.strdup(wanted.encode());replies[0]=arr
    return 0
   convo=Conv(cb,None);handler=c.c_void_p()
   rc=pam.pam_start_confdir(b'fixture',u.pw_name.encode(),c.byref(convo),str(policy).encode(),c.byref(handler));assert rc==0,rc
   try:
    result=getattr(pam,func)(handler,0)
    marker=pam.pam_getenv(handler,b'MOEPAM_AUTH' if func=='pam_authenticate' else b'MOEPAM_ACCOUNT')
    return (result,len(prompts),hooks.lab_pam_fixture_result())
   finally:pam.pam_end(handler,0)
  try:
   existing=(policy/'fixture').read_text()
   (policy/'fixture').write_text('auth required pam_permit.so\naccount required pam_permit.so\n')
   positive_control=execute('pam_authenticate',password)[0]
   (policy/'fixture').write_text(existing)
   def proof(func,p,rc,n):
    actual,num,hook=execute(func,p)
    if rc!=0: assert marker is None, 'failed PAM phase exported interactive success'
    elif json.loads(config.read_text()).get('tty_diagnostics',True):
     import re
     assert marker and re.fullmatch(rb'(?:502|503|504|timeout|network|reply|-):(?:502|503|504|timeout|network|reply|-):(?:reply|-):[0-9]{1,6}',marker)
    else: assert marker is None
    assert hook==rc and num==n,(actual,num,hook,n,rc)
    if positive_control==0:assert actual==rc,(actual,rc)
    else:assert positive_control==4 and actual==4,(actual,positive_control)
   proof('pam_authenticate',password,0,1)
   proof('pam_acct_mgmt',password,0,0)
   proof('pam_authenticate','wrong password',7,1)
   write_ca(ca,{'tty_diagnostics':False});proof('pam_authenticate',password,0,1);write_ca(ca)
   state['grant']=False
   proof('pam_authenticate',password,7,1)
   proof('pam_acct_mgmt',password,7,0)
   state['grant']=True;state['id_correct']=False
   proof('pam_authenticate',password,7,1)
   state['id_correct']=True;state['mode']='down'
   proof('pam_acct_mgmt',password,9,0)
   state['mode']='redirect';before=len(state['calls'])
   proof('pam_authenticate',password,9,1);assert len(state['calls'])==before+1
   state['mode']='ok';before=len(state['calls']);write_ca(d/'bad.pem')
   proof('pam_authenticate',password,9,1);assert len(state['calls'])==before
   write_ca(ca,{'pam_https_enabled':False})
   proof('pam_authenticate',password,9,0);assert len(state['calls'])==before
   uri=lambda port:f'https://127.0.0.1:{port}/api/v1/host/grants'
   failover={'fallback_endpoints':[uri(backup.server_port)]};write_ca(ca,failover)
   times={}
   def timed(name,func,p,expected,prompts,lower=0,upper=1500):
    start=time.monotonic();proof(func,p,expected,prompts);ms=round(1000*(time.monotonic()-start));times[name]=ms
    assert lower<=ms<upper,(name,ms,lower,upper)
   server.mode='ok';server.tls_delay=.85;n=backup.count
   timed('cold_tls','pam_authenticate',password,0,1,780,1800)
   assert backup.count==n;server.tls_delay=0
   server.mode='gzip_ok'
   proof('pam_authenticate',password,0,1);proof('pam_acct_mgmt',password,0,0)
   for mode in ('502','down','504','stall'):
    server.mode=mode
    for fn,pr in [('pam_authenticate',1),('pam_acct_mgmt',0)]:
     n=backup.count
     timed(mode+'_'+fn,fn,password,0,pr,*((1800,2800) if mode=='stall' else (0,1500)))
     assert backup.count==n+1
     expected_token={'down':'503','stall':'timeout'}.get(mode,mode)
     assert marker.startswith((expected_token+':reply:-:').encode()),mode
   for mode,expected in [('forbidden',7),('redirect',9),('500',9),('bad',9),('denied_body',7)]:
    n=backup.count;server.mode=mode;proof('pam_authenticate',password,expected,1);assert backup.count==n
   n=backup.count;server.mode='stall_body';timed('stall_after_ok_headers','pam_authenticate',password,9,1,1800,2800);assert backup.count==n
   server.mode='ok';n=backup.count;proof('pam_authenticate','invalid',7,1);assert backup.count==n
   # Both the primary and cert-valid backup would permit access; hostname mismatch must still be final.
   bad_name=uri(server.server_port).replace('127.0.0.1','localhost');write_ca(ca,dict(failover,endpoint=bad_name))
   n=backup.count;proof('pam_authenticate',password,9,1);assert backup.count==n
   with socket.socket() as refused: # reserve a non-listening port
    refused.bind(('127.0.0.1',0));write_ca(ca,dict(failover,endpoint=uri(refused.getsockname()[1])))
    n=backup.count;timed('refused','pam_authenticate',password,0,1);assert backup.count==n+1
   # Three exclusive addresses for the three attempts: the serialized deadline, not 3x timeout, wins.
   server.mode=backup.mode='stall';third=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler);third.count=0;third.mode='stall'
   third.socket=ctx.wrap_socket(third.socket,server_side=True)
   last=threading.Thread(target=third.serve_forever,daemon=True);last.start()
   try:
    write_ca(ca,{'fallback_endpoints':[uri(backup.server_port),uri(third.server_port)]})
    timed('all_stall','pam_authenticate',password,9,1,4750,5750);assert third.count==1
   finally:third.shutdown();third.server_close();last.join()
   before=(server.count,backup.count);write_ca(ca,{'fallback_endpoints':['http://untrusted.invalid/api/v1/host/grants']})
   proof('pam_authenticate',password,9,0);assert before==(server.count,backup.count)
   print(json.dumps({'gateway_failover':'pass','milliseconds':times,'negative_checks':['explicit denial including 200 ok:false and wrong password','redirect','500','invalid payload','cert hostname mismatch','insecure config before sending','no open access if all stall']}))
   print(json.dumps({'module_hooks':'PASS','pam_top_level':('pass' if positive_control==0 else 'system error 4 also with distro pam_permit positive control'),'entrypoint':'actual libpam pam_start_confdir', 'backend':'localhost HTTPS synthetic response fixture', 'verified':['PAM echo-off conversation','exact real NSS username/UID/GID','scoped host token','authorized success','wrong password denial','explicit revoke denial','account phase without password','UID/GID mismatch denial','503 and redirect fail closed','invalid CA never receives HTTP','module disabled by default'],'not_verified':['portal API->LDAP UDS', 'sshd login', 'real hosts']}))
  finally:server.shutdown();server.server_close();thread.join();backup.shutdown();backup.server_close();worker.join()
if __name__=='__main__':main()
