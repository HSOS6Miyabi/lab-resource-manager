"""Run the real Rust HTTP server and built SPA behind a disposable loopback origin.
Never mount production files, contact a third-party identity provider, or bind non-loopback by default."""
import argparse, functools, hashlib, http.client, http.server, json, mimetypes, os, secrets, socket, subprocess, shutil, sys, tempfile, threading, time, urllib.request
from pathlib import Path
from contextlib import ExitStack
from journey import run
ROOT=Path(__file__).resolve().parent.parent

def free_port():
    with socket.socket() as s: s.bind(("127.0.0.1",0));return s.getsockname()[1]

class Proxy(http.server.SimpleHTTPRequestHandler):
    def __init__(self,*args,apiport,directory,**kwargs): self.apiport=apiport;super().__init__(*args,directory=str(directory),**kwargs)
    def end_headers(self):
        if self.path=="/" or self.path.startswith(("/assets/","/index.html")):
            self.send_header("Content-Security-Policy","default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'")
        super().end_headers()
    def log_message(self,*args): pass
    def api(self):
        c=http.client.HTTPConnection('127.0.0.1',self.apiport,timeout=8)
        try:
            n=int(self.headers.get("Content-Length","0"));assert 0<=n<=32*1024*1024
            body=self.rfile.read(n) if n else None
            if self.command=="PUT" and self.path.split("?")[0]=="/api/v1/me/avatar":
                self.server.avatar_digest=(hashlib.sha256(body or b"").digest(),n)
            c.request(self.command,self.path,body=body,headers={k:v for k,v in self.headers.items() if k.lower() not in {'connection','proxy-connection','transfer-encoding','x-lab-public-base-path'}} | {'X-Lab-Public-Base-Path':'/'})
            r=c.getresponse();b=r.read();self.send_response(r.status)
            for k,v in r.getheaders():
                if k.lower() not in {'connection','transfer-encoding','content-length','server','date'}:self.send_header(k,v)
            self.send_header('Content-Length',str(len(b)));self.end_headers()
            try:self.wfile.write(b)
            except (BrokenPipeError,ConnectionResetError):pass
        finally:c.close()
    def do_GET(self):
        if self.path.startswith('/api/') or self.path=='/healthz':return self.api()
        return super().do_GET()
    do_POST=api;do_PATCH=api;do_PUT=api;do_DELETE=api
class S(http.server.ThreadingHTTPServer):daemon_threads=True

def pam_tls_fixture(t):
    port=free_port()
    ca=t/"qa-root.pem"; cak=t/"qa-root.key"; other=t/"qa-other-root.pem";key=t/"qa-pam-key.pem";cert=t/"qa-pam-cert.pem"
    def openssl(*args):
        subprocess.run(["openssl",*map(str,args)],check=True,capture_output=True)
    for crt,k,name in [(ca,cak,"Lab synthetic trusted CA"),(other,t/"qa-other.key","Lab synthetic other CA")]:
        openssl("req","-x509","-newkey","rsa:2048","-nodes","-days",1,"-subj",f"/CN={name}","-addext","basicConstraints=critical,CA:TRUE","-keyout",k,"-out",crt)
    openssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=Lab synthetic loopback PAM","-keyout",key,"-out",t/"qa-pam.csr")
    ext=t/"qa-pam.ext";ext.write_text("subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n")
    openssl("x509","-req","-in",t/"qa-pam.csr","-CA",ca,"-CAkey",cak,"-set_serial",1,"-days",1,"-extfile",ext,"-out",cert)
    key.chmod(0o600)
    return {"LAB_TEST_WEB_ADDR":f"127.0.0.1:{port}","LAB_TEST_WEB_CERT":str(cert),"LAB_TEST_WEB_KEY":str(key)},(f"https://127.0.0.1:{port}",ca,other)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--width',type=int,choices=[320,360,390,1440],required=True);ap.add_argument('--out',type=Path,required=True);ap.add_argument('--departments',action='store_true');ap.add_argument('--transfer-only',action='store_true');ap.add_argument('--shared-groups-only',action='store_true');ap.add_argument('--approval-groups-only',action='store_true');ap.add_argument('--apps-only',action='store_true');ap.add_argument('--home-only',action='store_true');ap.add_argument('--pam-tls',action='store_true');a=ap.parse_args();assert not a.pam_tls or a.home_only
    assert os.getenv("LAB_E2E_EPHEMERAL")=="1" and "127.0.0.1:" in os.environ["DATABASE_URL"]
    dist=ROOT/"frontend/dist"; assert (dist/'index.html').exists(),"bundle missing"
    binary=Path(os.environ.get("LAB_API_BIN",ROOT/'backend/target/debug/lab-resource-manager'))
    assert binary.is_file(),"real Rust binary missing"
    with tempfile.TemporaryDirectory(prefix="lab6-native-") as temp:
        t=Path(temp)
        # Freeze both artifacts before launching. Concurrent CI/worker rebuilds may atomically switch files.
        frozen=t/"lab-resource-manager";shutil.copy2(binary,frozen);binary=frozen
        static=t/"dist";shutil.copytree(dist,static);dist=static
        apiport=free_port();proxy=S(('127.0.0.1',0),functools.partial(Proxy,apiport=apiport,directory=dist))
        base=f"http://127.0.0.1:{proxy.server_port}";thr=threading.Thread(target=proxy.serve_forever,daemon=True);thr.start()
        nginx=None;nginx_bin=os.getenv("LAB_NGINX");http_stamp="same-origin local test proxy (not Nginx/Docker)"
        if nginx_bin:
            nb=free_port();base=f"http://127.0.0.1:{nb}"
            mime=Path(os.environ["LAB_NGINX_MIME"]);assert mime.is_file()
            # Use shipped CSP, MIME, route, limits, same-origin and headers; only rebind loopback
            # and redirect the test-only upstream byte recorder (never substitutes an API result).
            site=(ROOT/"deploy/nginx.conf").read_text().replace("listen 8080;",f"listen 127.0.0.1:{nb};").replace("/usr/share/nginx/html",str(dist)).replace("http://api:8080",f"http://127.0.0.1:{proxy.server_port}")
            conf=t/"nginx.conf";temp_names=("client_body","proxy","fastcgi","uwsgi","scgi")
            conf.write_text("daemon off; master_process off; pid "+str(t/"nginx.pid")+"; error_log "+str(t/"nginx-error.log")+" warn; events {} http { include "+str(mime)+"; access_log off; "+ "".join(f"{n}_temp_path {t/n}; " for n in temp_names)+site+" }")
            subprocess.run([nginx_bin,"-t","-p",str(t),"-c",str(conf)],check=True,stdout=subprocess.DEVNULL)
            nginx=subprocess.Popen([nginx_bin,"-p",str(t),"-c",str(conf)],stdout=subprocess.DEVNULL)
            http_stamp=subprocess.run([nginx_bin,"-v"],capture_output=True,text=True).stderr.strip()+" actual ingress using shipped site (not Docker)"
        key=t/'master-key';key.write_text(secrets.token_hex(32));key.chmod(0o600);(t/'storage').mkdir(mode=0o700)
        os.environ["LAB_BOOTSTRAP_TOKEN"]=secrets.token_hex(32)
        env={**os.environ,"BIND_ADDR":f"127.0.0.1:{apiport}","PUBLIC_ORIGIN":base,"LAB_COOKIE_SECURE":"false","LAB_MASTER_KEY_FILE":str(key),"LAB_STORAGE_ROOT":str(t/'storage')}
        tls_vars,tls=pam_tls_fixture(t) if a.pam_tls else ({},None)
        with (t/'api.log').open('wb') as log, ExitStack() as gateways:
            if tls:
                sys.path.insert(0, str(ROOT/'backend/tests'))
                from shared_https import ingress
                os.environ.update(tls_vars)
                env['PUBLIC_SITES']=json.dumps([dict(origin=tls[0],base_path="")])
                gateway=t/'https'
                gateway.mkdir()
                gateways.enter_context(ingress(gateway, f"http://127.0.0.1:{apiport}", tls_vars['LAB_TEST_WEB_ADDR']))
            srv=subprocess.Popen([str(binary)],env=env,stdout=log,stderr=log)
            try:
                for i in range(100):
                    if srv.poll() is not None:raise RuntimeError("API exited at startup: "+str(srv.returncode))
                    try:
                        with urllib.request.urlopen(f"http://127.0.0.1:{apiport}/healthz",timeout=1) as r:
                            if r.status==200:break
                    except OSError: pass
                    time.sleep(.1)
                else: raise RuntimeError("DB/API readiness timeout")
                with urllib.request.urlopen(base+"/healthz",timeout=3) as r:
                    assert r.status==200, "same-origin ingress did not reach the real ready API"
                if os.getenv("LAB_TEST_SERVICES")=="1":
                    from mailfixture import Sink
                    with Sink() as inbox:run(base,a.out,a.width,inbox,lambda: proxy.avatar_digest,a.departments)
                else:run(base,a.out,a.width,departments=a.departments,transfer_only=a.transfer_only,home_only=a.home_only,pam_tls=tls,apps_only=a.apps_only,approval_groups_only=a.approval_groups_only,shared_groups_only=a.shared_groups_only)
                bench=ROOT/'performance/bench_http.py'
                if bench.exists() and not (a.departments or a.transfer_only or a.home_only or a.apps_only or a.approval_groups_only or a.shared_groups_only):
                    with (a.out/'public-benchmark.json').open('w') as dest:
                        subprocess.run([sys.executable,str(bench),'--base',f'http://127.0.0.1:{apiport}','--requests','300','--concurrency','8'],stdout=dest,check=True)
                (a.out/'build.json').write_text(json.dumps({"binary_sha256":hashlib.file_digest(binary.open("rb"),"sha256").hexdigest(),"static_index_sha256":hashlib.sha256((dist/'index.html').read_bytes()).hexdigest(),"fixture":"PostgreSQL17; Rust binary; compiled frontend; "+http_stamp}))
            finally:
                srv.terminate()
                try:srv.wait(timeout=5)
                except subprocess.TimeoutExpired:srv.kill();srv.wait()
                if nginx:
                    nginx.terminate()
                    try:nginx.wait(timeout=4)
                    except subprocess.TimeoutExpired:nginx.kill();nginx.wait()
                proxy.shutdown();proxy.server_close();thr.join(2)
if __name__=="__main__": main()
