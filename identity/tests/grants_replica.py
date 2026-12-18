#!/usr/bin/env python3
"""Two real loopback TLS services for the native host policy's Rust integration test."""
import datetime, gzip, http.server, json, os, pathlib, secrets, ssl, subprocess, sys, tempfile, threading

os.umask(0o077)
with tempfile.TemporaryDirectory(prefix="lab-grants-replica-") as tmp:
    p = pathlib.Path(tmp)
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=p, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=Fixture CA","-keyout","ca.key","-out","ca.crt")
    openssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=localhost","-keyout","leaf.key","-out","leaf.csr")
    (p/"ext").write_text("subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n")
    openssl("x509","-req","-in","leaf.csr","-CA","ca.crt","-CAkey","ca.key","-set_serial","02","-days","1","-extfile","ext","-out","leaf.crt")
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(p/"leaf.crt",p/"leaf.key")
    token=secrets.token_urlsafe(30);(p/"token").write_text(token)
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def do_GET(self):
            assert self.path=="/api/v1/host/grants" and self.headers["Authorization"]=="Bearer "+token
            assert self.headers.get("Accept-Encoding")=="gzip, br"
            self.server.calls+=1
            now=datetime.datetime.now(datetime.timezone.utc)
            body=json.dumps({"resource_id":7,"expires_at":(now+datetime.timedelta(seconds=self.server.ttl)).isoformat(),"users":[]}).encode()
            encoding=self.server.encoding
            if encoding=="bomb":
                body=gzip.compress(b" "*(4*1024*1024+1024)+body)
                assert len(body)<8192
            elif encoding=="gzip":
                body=gzip.compress(body)
            elif encoding=="bad":
                body=gzip.compress(body)[:-6]
            self.send_response(self.server.status)
            self.send_header("Content-Type","application/json")
            if encoding!="plain":self.send_header("Content-Encoding","gzip")
            self.send_header("Content-Length",str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    def replica():
        server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler)
        server.calls=0;server.status=200;server.ttl=60;server.encoding="plain";server.socket=ctx.wrap_socket(server.socket,server_side=True)
        threading.Thread(target=server.serve_forever,daemon=True).start();return server
    a,b=replica(),replica()
    def url(server):return f"https://127.0.0.1:{server.server_port}/api/v1/host/grants"
    print(json.dumps({"endpoint":url(a),"fallback_endpoints":[url(b)],"resource_id":7,"token_file":str(p/"token"),"ca_file":str(p/"ca.crt")}),flush=True)
    for line in sys.stdin:
        parts=line.split();code_a,code_b,ttl_b=map(int,parts[:3]);b.encoding=parts[3] if len(parts)>3 else "plain"
        a.status=code_a;b.status=code_b;b.ttl=ttl_b
        print(json.dumps([a.calls,b.calls]),flush=True)
