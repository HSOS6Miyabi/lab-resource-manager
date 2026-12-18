"""Ephemeral issuer for loopback integration testing. No persistent accounts or signing keys."""
import base64, hashlib, hmac, json, secrets, sys, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlencode, urlparse
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

b64=lambda b:base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def jo(v):return b64(json.dumps(v,separators=(",",":")).encode())
def num(x):return b64(x.to_bytes((x.bit_length()+7)//8,"big"))
key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
n=key.public_key().public_numbers()
codes={}
mode=sys.argv[1]
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def send(self,status,obj=None,location=None):
        self.send_response(status)
        if location:self.send_header("Location",location)
        self.send_header("Content-Type","application/json")
        self.end_headers()
        if obj is not None:self.wfile.write(json.dumps(obj).encode())
    def do_GET(self):
        path=urlparse(self.path);q={k:v[0] for k,v in parse_qs(path.query).items()}
        if path.path=="/.well-known/openid-configuration":
            return self.send(200,{"issuer":issuer,"authorization_endpoint":issuer+"/authorize","token_endpoint":issuer+"/token","jwks_uri":issuer+"/jwks","response_types_supported":["code"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"]})
        if path.path=="/jwks":return self.send(200,{"keys":[{"kty":"RSA","alg":"RS256","use":"sig","kid":"ephemeral","n":num(n.n),"e":num(n.e)}]})
        if path.path=="/authorize":
            if not(q.get("client_id")=="lab-rp" and q.get("response_type")=="code" and q.get("code_challenge_method")=="S256" and "openid" in q.get("scope","").split() and q.get("state") and q.get("nonce") and q.get("code_challenge") and q.get("redirect_uri")==issuer+"/local/callback"):return self.send(400)
            code=secrets.token_urlsafe(24);codes[code]=q
            return self.send(302,location=q["redirect_uri"]+"?"+urlencode({"state":q["state"],"code":code}))
        self.send(404)
    def do_POST(self):
        if self.path!="/token":return self.send(404)
        if self.headers.get("Authorization")!="Basic "+base64.b64encode(b"lab-rp:test-only-secret").decode():return self.send(401)
        q={k:v[0] for k,v in parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()).items()}
        old=codes.pop(q.get("code",""),{})
        if not old or old["redirect_uri"]!=q.get("redirect_uri") or not hmac.compare_digest(old["code_challenge"],b64(hashlib.sha256(q.get("code_verifier","").encode()).digest())):return self.send(400)
        now=int(time.time()); claims={"iss":issuer,"aud":"lab-rp","sub":"stable-synthetic-subject","exp":now+300,"iat":now,"nonce":old["nonce"],"email":"not-an-identity@example.invalid"}
        if mode=="wrong-aud":claims["aud"]="different-test-app"
        if mode=="wrong-issuer":claims["iss"]=issuer+"/other"
        if mode=="expired":claims["exp"]=now-60
        if mode=="other-azp":claims["azp"]="different-test-app"
        if mode=="wrong-nonce":claims["nonce"]="different-transaction"
        p=(jo({"alg":"RS256","kid":"ephemeral"})+"."+jo(claims)).encode()
        signer=key if mode!="unknown-key" else rsa.generate_private_key(public_exponent=65537,key_size=2048)
        tok=p.decode()+"."+b64(signer.sign(p,padding.PKCS1v15(),hashes.SHA256()))
        self.send(200,{"access_token":secrets.token_urlsafe(),"token_type":"Bearer","id_token":tok})
server=HTTPServer(("127.0.0.1",0),Handler)
issuer="http://127.0.0.1:"+str(server.server_port)
print(issuer,flush=True)
server.serve_forever()
