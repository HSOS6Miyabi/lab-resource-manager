#!/usr/bin/env python3
"""Run the frozen #36 synthetic lifecycle; use a loopback-only Linux sandbox."""
import argparse, contextlib, functools, http.client, http.server, json, os, pathlib, secrets
import shutil, socket, ssl, subprocess, sys, tempfile, threading, time
import urllib.request

ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "TZ": "UTC"}

BRIDGE = """
import readline from 'node:readline';
import {pathToFileURL} from 'node:url';
const lines = readline.createInterface({input:process.stdin})[Symbol.asyncIterator]();
const receive = async()=>JSON.parse((await lines.next()).value);
const config=await receive();
const ask=async(op,value)=>{
  process.stdout.write(JSON.stringify({op,value})+'\\n');
  const r=await receive();
  if(!r.ok)throw new Error('Synthetic fixture callback failed: '+op);
  return r.value;
};
console.log=()=>{};
function category(e,stage) {
  const message = typeof e?.message === 'string' ? e.message.slice(0,4096) : '';
  if (stage === 'load-runner') {
    return e?.name === 'SyntaxError' ? 'script-syntax' : 'script-load';
  }
  if (e?.name === 'AssertionError') return 'assertion';
  if (stage === 'chromium-launch' || stage === 'browser-context') {
    if (/No usable sandbox|Failed to move to new namespace|zygote.*(?:Operation not permitted|Check failed)|SUID sandbox helper|sandbox_host_linux|sandbox_linux/i.test(message)) return 'chromium-sandbox';
    if (/error while loading shared libraries|executable doesn't exist|ENOENT|EACCES/i.test(message)) return 'chromium-runtime';
  }
  if (/\\bERR_CERT_[A-Z_]+\\b|\\bERR_SSL_[A-Z_]+\\b/.test(message)) return 'chromium-tls';
  if (e?.name === 'TimeoutError' || /\\bTimeout \\d+ms exceeded\\b/.test(message)) return 'timeout';
  if (/Unexpected options HTTP \\d+/.test(message)) return 'unexpected-http';
  if (/Fixture RP mismatch|(?:^|\\s)(NotAllowedError|SecurityError|InvalidStateError|AbortError|NotSupportedError):/.test(message)) return 'webauthn-ceremony';
  if (/Synthetic fixture callback failed/.test(message)) return 'fixture-callback';
  return 'unexpected';
}
const allowedStages=new Set(['contract','disposable-db-guard','chromium-launch','browser-context','strict-document','secure-webauthn-context','virtual-authenticator','baseline-password','register-old','register-current','delete-old','deleted-key-rejection','surviving-key','expire-member','expired-normal-rejection','restricted-passkey','restricted-route-and-cookie','restricted-renewal','disabled-session-rejection','restored-restricted-login']);
let stage='load-runner', cleanupFailed=false;
try {
  const {realTermPasskeyLifecycle}=await import(pathToFileURL(config.runner));
  await realTermPasskeyLifecycle({...config,
    stage: name => {if (!allowedStages.has(name)) throw Error('invalid fixture stage'); stage=name;},
    cleanupFailed: () => {cleanupFailed=true;},
    assertSameDisposableProject: a=>ask('guard',a),
    expireSyntheticMember: a=>ask('expire',a),
    disableSyntheticMember: a=>ask('disable',a),
    enableSyntheticMember: a=>ask('enable',a),
    readSyntheticSessionCounts: a=>ask('counts',a)});
  if (cleanupFailed) {stage='browser-cleanup'; throw Error('cleanup failed');}
  process.stdout.write('{"op":"done"}\\n');
} catch(e) {
  console.error('Synthetic R03 runner failed: stage='+stage+' class='+category(e,stage));
  process.exitCode=1;
}
process.stdin.destroy();
"""

def req(ok, label):
    if not ok:
        raise RuntimeError(label)

def run(args, env=ENV, data=None):
    p = subprocess.run([str(x) for x in args], input=data, capture_output=True,
                       text=True, env=env, timeout=80)
    req(p.returncode == 0, f"fixture tool {pathlib.Path(args[0]).name} failed ({p.returncode})")
    return p.stdout.strip()

def confined():
    req(sys.platform == "linux" and os.getuid() != 0, "requires unprivileged Linux")
    interfaces = {line.split(":",1)[0].strip() for line in pathlib.Path("/proc/net/dev").read_text().splitlines()[2:] if ":" in line}
    req(interfaces == {"lo"}, "requires loopback-only network namespace")

def tool(name):
    path = shutil.which(name, path=ENV["PATH"])
    req(path is not None, f"missing required Linux tool: {name}")
    # Debian pg_wrapper selects the PostgreSQL client from the invoked basename.
    return pathlib.Path(path).absolute()

def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]

def tls(tmp):
    ca=tmp/"ca.pem"; leaf=tmp/"localhost.pem"; home=tmp/"chrome" if not pathlib.Path("/browser").is_dir() else pathlib.Path("/browser")
    db=home/".pki/nssdb"; db.mkdir(parents=True,mode=0o700)
    (tmp/"extension").write_text("subjectAltName=DNS:localhost\n"
        "basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n")
    openssl=tool("openssl")
    run([openssl,"req","-x509","-nodes","-newkey","rsa:2048","-days","1","-subj",
         "/CN=Isolated Lab synthetic R03 CA","-addext","basicConstraints=critical,CA:TRUE,pathlen:0",
         "-addext","keyUsage=critical,keyCertSign,cRLSign","-addext","subjectKeyIdentifier=hash",
         "-keyout",tmp/"ca.key","-out",ca])
    run([openssl,"req","-nodes","-newkey","rsa:2048","-subj","/CN=localhost","-out",tmp/"leaf.csr","-keyout",tmp/"leaf.key"])
    run([openssl,"x509","-req","-in",tmp/"leaf.csr","-CA",ca,"-CAkey",tmp/"ca.key",
         "-set_serial","1","-days","1","-extfile",tmp/"extension","-out",leaf])
    run([openssl,"verify","-x509_strict","-purpose","sslserver","-verify_hostname","localhost","-CAfile",ca,leaf])
    run([tool("certutil"),"-N","--empty-password","-d",f"sql:{db}"])
    run([tool("certutil"),"-A","-n","Lab synthetic R03 CA","-t","C,,","-i",ca,"-d",f"sql:{db}"])
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(leaf,tmp/"leaf.key")
    return ca, context, home

def health(origin, ca, proc, apiport):
    direct=f"http://127.0.0.1:{apiport}/healthz"
    tls=origin+"/healthz"
    def probe(url, opener, label, budget):
        deadline=time.monotonic()+budget
        last="not-listening"
        while time.monotonic()<deadline:
            status=proc.poll()
            if status is not None:
                raise RuntimeError(f"API exited before {label} (exit {status})")
            try:
                with opener.open(url,timeout=2) as r:
                    if r.status==200 and json.loads(r.read(1024))=={"status":"ok"}:
                        print(f"PASS {label}",flush=True)
                        return
                    last=f"unexpected-health-response-{r.status}"
            except urllib.error.HTTPError as e:
                last=f"http-{e.code}"
                e.close()
            except urllib.error.URLError as e:
                if isinstance(e.reason,ssl.SSLCertVerificationError):
                    raise RuntimeError(f"{label} certificate verification failed (code {e.reason.verify_code})") from None
                last=type(e.reason).__name__
            except (TimeoutError, OSError) as e:
                last=type(e).__name__
            except ValueError:
                last="malformed-health-json"
            time.sleep(.25)
        raise RuntimeError(f"{label} timed out (last classification: {last})")
    # Match the formal Compose readiness budget without treating it as HTTPS success.
    local=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    probe(direct,local,"real API loopback readiness",75)
    context=ssl.create_default_context(cafile=ca)
    context.verify_flags |= ssl.VERIFY_X509_STRICT
    strict=urllib.request.build_opener(urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=context))
    probe(tls,strict,"strict loopback HTTPS health",8)

class S(http.server.ThreadingHTTPServer):
    daemon_threads=True

class Proxy(http.server.SimpleHTTPRequestHandler):
    def __init__(self,*args,apiport,directory,**kw):
        self.apiport=apiport
        super().__init__(*args,directory=str(directory),**kw)
    def log_message(self,*args):
        pass
    def api(self):
        n=int(self.headers.get("Content-Length","0"))
        req(0<=n<=65536,"invalid fixture request body")
        stripped={"connection","proxy-connection","transfer-encoding","x-lab-public-base-path"}
        headers={k:v for k,v in self.headers.items() if k.lower() not in stripped}
        headers["X-Lab-Public-Base-Path"]="/"
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1",self.apiport,timeout=12)) as c:
            c.request(self.command,self.path,body=self.rfile.read(n) if n else None,headers=headers)
            r=c.getresponse(); b=r.read()
            self.send_response(r.status)
            for k,v in r.getheaders():
                if k.lower() not in stripped|{"server","date","content-length"}:
                    self.send_header(k,v)
            self.send_header("Content-Length",str(len(b)))
            self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path.startswith("/api/v1/") or self.path=="/healthz":return self.api()
        return super().do_GET()
    do_POST=do_PATCH=do_DELETE=api

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--checkout",type=pathlib.Path)
    p.add_argument("--api",type=pathlib.Path)
    p.add_argument("--dist",type=pathlib.Path)
    p.add_argument("--pg-proof",type=pathlib.Path)
    p.add_argument("--tls-preflight",action="store_true")
    a=p.parse_args(); confined()
    with tempfile.TemporaryDirectory(prefix="lrm-r03-") as td, contextlib.ExitStack() as cleanup:
        tmp=pathlib.Path(td)
        ca,tlsctx,home=tls(tmp)
        if a.tls_preflight:
            print("PASS synthetic localhost certificate hostname and isolated NSS import")
            return
        req(all((a.checkout,a.api,a.dist,a.pg_proof)), "supply --checkout/--api/--dist/--pg-proof")
        root=a.checkout.resolve(strict=True)
        req(run([tool("git"),"-C",root,"rev-parse","HEAD"]) == os.environ.get("LAB_TEST_SHA"), "wrong checkout revision")
        runner=root/"frontend/tests/term-passkey-native.mjs"
        req(runner.is_file(), "missing tracked Chromium fixture")
        req((a.dist/"index.html").is_file() and a.api.is_file(), "need exact prebuilt SPA and API")
        import re
        import stat
        proofstat=a.pg_proof.stat()
        req(stat.S_ISREG(proofstat.st_mode) and proofstat.st_uid==os.getuid() and not proofstat.st_mode&0o077,
            "invalid private disposable PG proof file")
        dbpass,marker=a.pg_proof.read_text().splitlines()
        req(re.fullmatch(r"[0-9a-f]{48}",dbpass) and re.fullmatch(r"lab-passkey-[0-9a-f]{24}",marker),
            "invalid disposable PG proof format")
        sys.path.insert(0,str(root/"backend/tests"))
        from core_e2e import Client
        os.environ["LAB_TEST_WEB_CERT"]=str(ca)
        os.environ["NO_PROXY"]="localhost,127.0.0.1"
        pgport=5432
        def sql(query):
            return run([tool("psql"),"-XqAt","-v","ON_ERROR_STOP=1","-h","127.0.0.1",
                        "-p",str(pgport),"-U","lab_app","-d","lab"],
                       dict(ENV,PGPASSWORD=dbpass),query+"\n")
        def same_db():
            return sql("SELECT current_database()||':'||current_user||':'||"
                       "shobj_description(oid,'pg_database')||':'||host(inet_server_addr())||':'||"
                       "(SELECT rolsuper::text FROM pg_roles WHERE rolname=current_user) "
                       "FROM pg_database WHERE datname=current_database();")=="lab:lab_app:"+marker+":127.0.0.1:false"
        req(same_db(),"unexpected isolated DB identity")
        apiport=port()
        server=S(("127.0.0.1",0),functools.partial(Proxy,apiport=apiport,directory=a.dist.resolve()))
        server.socket=tlsctx.wrap_socket(server.socket,server_side=True)
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        cleanup.callback(lambda:(server.shutdown(),server.server_close(),t.join(2)))
        origin=f"https://localhost:{server.server_port}"
        (tmp/"storage").mkdir(mode=0o700)
        (tmp/"master").write_bytes(secrets.token_bytes(32))
        token=secrets.token_hex(32)
        env=dict(ENV,DATABASE_URL=f"postgresql://lab_app:{dbpass}@127.0.0.1:{pgport}/lab",
                 BIND_ADDR=f"127.0.0.1:{apiport}",PUBLIC_ORIGIN=origin,PUBLIC_BASE_PATH="/",
                 PUBLIC_SITES="[]",LAB_COOKIE_SECURE="true",LAB_BOOTSTRAP_TOKEN=token,
                 LAB_MASTER_KEY_FILE=str(tmp/"master"),LAB_STORAGE_ROOT=str(tmp/"storage"))
        api_log=cleanup.enter_context((tmp/"api.log").open("wb"))
        proc=subprocess.Popen([a.api.resolve()],env=env,stdout=api_log,stderr=api_log)
        def stop(p):
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=8)
                except subprocess.TimeoutExpired:p.kill();p.wait()
        cleanup.callback(stop,proc)
        health(origin,ca,proc,apiport)
        # Only generated synthetic identities via the real setup and admin routes.
        admin=Client(origin); pw=secrets.token_hex(16)+"Zp8!"
        uname="termpasskeyfixture"+str(secrets.randbelow(10**12))
        admin.call("POST","/setup",dict(bootstrap_token=token,username="termrunneradmin",
            real_name="Synthetic supervisor",email="admin@example.invalid",password=pw))
        admin.call("POST","/auth/login",dict(username="termrunneradmin",password=pw))
        uid=admin.call("POST","/admin/users",dict(username=uname,real_name="Synthetic member",
            email="member@example.invalid",password=pw,role="member"))["id"]
        req(type(uid) is int and uid>0,"fixture must establish exactly one synthetic member")
        where=f"id={uid} AND username='{uname}' AND role='member' AND NOT migrated AND NOT directory_managed"
        project=f"lab-passkey-0-0-{os.getpid()}"
        bridge=tmp/"bridge.mjs";bridge.write_text(BRIDGE)
        chromium_env=dict(ENV,HOME=str(home),XDG_CONFIG_HOME=str(home/".config"))
        def callback(op,value):
            if op=="guard":
                req(proc.poll() is None and value in (None,{"origin":origin,"prefix":"","project":project}),
                    "wrong constrained launcher")
                return same_db()
            req(value == uname and sql(f"SELECT count(*) FROM users WHERE {where};")=="1",
                "wrong synthetic member")
            if op=="expire":
                return sql(f"UPDATE users SET expires_on=(now() AT TIME ZONE 'UTC')::date-1 WHERE {where} RETURNING expires_on::text;")
            if op in ("disable","enable"):
                wanted="disabled" if op=="disable" else "active"
                current=admin.call("PATCH",f"/admin/users/{uid}",{"state":wanted})
                req(current["state"]==wanted,"real administrator state change not confirmed")
                return True
            if op=="counts":
                row=sql(f"SELECT (SELECT count(*) FROM sessions WHERE user_id={uid}),"
                        f"(SELECT count(*) FROM portal_term_recovery_sessions WHERE user_id={uid});")
                normal,restricted=map(int,row.split("|"));return {"ordinary":normal,"restricted":restricted}
            raise RuntimeError("unrecognized synthetic callback")
        endpoint=None
        if home==pathlib.Path("/browser"):
            (home/"ready").touch()
            for _ in range(300):
                if (home/"ws").exists():break
                time.sleep(.1)
            endpoint=(home/"ws").read_text().strip()
            req(urllib.parse.urlsplit(endpoint).hostname in ("localhost","127.0.0.1","::1"),"browser must be local")
        config=dict(endpoint=endpoint,runner=str(runner),origin=origin,prefix="",project=project,username=uname,password=pw,
            chromiumExecutable=str(tool("chromium")),chromiumEnv=chromium_env)
        node=subprocess.Popen([tool("node"),bridge],env=chromium_env,text=True,
            stdin=subprocess.PIPE,stdout=subprocess.PIPE)
        cleanup.callback(stop,node)
        timer=threading.Timer(160,stop,args=(node,));timer.daemon=True;timer.start()
        cleanup.callback(timer.cancel)
        def send(value):node.stdin.write(json.dumps(value)+"\n");node.stdin.flush()
        send(config); done=False
        for line in node.stdout:
            msg=json.loads(line)
            if msg["op"]=="done":done=True;break
            try:send({"ok":True,"value":callback(msg["op"],msg.get("value"))})
            except Exception as e:
                send({"ok":False});raise RuntimeError("synthetic callback failed: "+msg["op"]) from e
        if endpoint: (home/"finished").touch()
        req(node.wait(timeout=8)==0 and done,"native browser lifecycle did not complete")
        print("PASS exact R03 real Rust, TimescaleDB, strict TLS and Chromium")

if __name__=="__main__":
    try: main()
    except Exception as exc:
        print(f"R03 launcher stopped ({type(exc).__name__}): {exc}",file=sys.stderr)
        sys.exit(1)
