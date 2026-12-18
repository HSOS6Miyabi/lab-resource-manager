#!/usr/bin/env python3
"""Real negotiated TLS H2/H1, gzip/Brotli/identity, on disposable PostgreSQL."""
import datetime as dt
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import struct
import subprocess
import tempfile

import core_e2e as check


def acceptance(portal, bootstrap):
    caps = subprocess.check_output(["curl","--version"], text=True)
    assert "HTTP2" in caps.split("Features:")[-1] and "brotli/" in caps, "need curl with real H2/Brotli"
    admin = check.Client(portal)
    password = secrets.token_urlsafe(18) + "Lab9!"
    admin.call("POST","/setup",dict(bootstrap_token=bootstrap,username="protoadmin",password=password,
                                 real_name="Protocol Fixture",email="protocol@example.invalid"))
    admin.call("POST","/auth/login",{"username":"protoadmin","password":password})
    rid=admin.call("POST","/admin/resources",{"name":"Protocol host","kind":"server"})["id"]
    token=admin.call("POST",f"/admin/resources/{rid}/host-token",{})["token"]
    addr,port=os.environ["LAB_PAM_HTTPS_BIND"].rsplit(":",1)
    origin="https://"+os.environ["LAB_PAM_HTTPS_BIND"]+"/api/v1/host"
    trust=os.environ["LAB_PAM_TLS_CERT_FILE"]

    def tls(offered):
        ctx=ssl.create_default_context(cafile=trust)
        if offered:
            ctx.set_alpn_protocols(offered)
        return ctx.wrap_socket(socket.create_connection((addr,int(port)),timeout=5),server_hostname=addr)

    with tls(["http/1.1","h2"]) as peer:
        assert peer.selected_alpn_protocol()=="h2"
        # RFC preface and empty SETTINGS from an ordinary client. Assert the
        # server advertises actual flow/header limits, not just ALPN support.
        peer.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"+b"\x00\x00\x00\x04\x00\x00\x00\x00\x00")

        def receive(n):
            data=bytearray()
            while len(data)<n:
                part=peer.recv(n-len(data))
                assert part,"TLS ended before HTTP/2 SETTINGS"
                data.extend(part)
            return bytes(data)

        for _ in range(8):
            frame=receive(9)
            size=int.from_bytes(frame[:3],"big")
            assert size<=16384
            data=receive(size)
            if frame[3]==4 and frame[4]==0:
                settings=dict(struct.iter_unpack("!HI",data))
                assert settings[3]==8 and settings[4]==16384 and settings[6]==16384
                break
        else:
            raise AssertionError("No server SETTINGS")
    with tls(["http/1.1"]) as peer:
        assert peer.selected_alpn_protocol()=="http/1.1"
    with tls([]) as peer:
        assert peer.selected_alpn_protocol() is None
        peer.sendall(b"GET /api/v1/host/grants HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        assert peer.recv(4096).startswith(b"HTTP/1.1 401")

    # An HTTP/1.1 negotiation does not sniff/switch to HTTP/2. The normal
    # portal listener still cannot route to these private operations.
    with tls(["http/1.1"]) as peer:
        peer.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        try:
            reject=peer.recv(4096)
        except (ssl.SSLError,ConnectionResetError):
            reject=b""
        assert not reject or reject.startswith((b"HTTP/1.1 4",b"HTTP/1.1 505"))
    check.Client(portal).call("POST","/host/pam/auth",{},404)

    with tempfile.TemporaryDirectory(prefix="lab-h2-wire-") as capture:
        stage=Path(capture)

        def request(version, path, *, coding="gzip, br", payload=None, status=200, more=()):
            request_headers=[f"Authorization: Bearer {token}", *more]
            argv=["curl","--silent","--show-error","--noproxy","*","--cacert",trust,
                  f"--http{version}","--max-time","10","--header","@-",
                  "--dump-header",str(stage/"headers"),"--output",str(stage/"body"),
                  "--write-out","%{http_version} %{http_code} %{size_download}",origin+path]
            if coding is not None:
                argv.append("--compressed")
                request_headers.append("Accept-Encoding: "+coding)
            if payload is not None:
                request_headers.append("Content-Type: application/json")
                (stage/"payload").write_text(json.dumps(payload))
                argv.extend(["--data-binary","@"+str(stage/"payload")])
            call=subprocess.run(argv,input="\n".join(request_headers)+"\n",text=True,
                                check=True,capture_output=True)
            found,result,wire=call.stdout.split()
            assert found==version and int(result)==status,(found,result,path,status)
            values={}
            for line in (stage/"headers").read_text().splitlines():
                if ":" in line:
                    field,val=line.split(":",1)
                    values[field.lower()]=val.strip()
            body=(stage/"body").read_bytes()
            return json.loads(body),values,int(wire)

        tiny,h,n=request("2","/grants")
        assert tiny["users"]==[] and n<1024 and "content-encoding" not in h
        assert "accept-encoding" in h["vary"].lower()
        users=[]
        for i in range(7):
            u=admin.call("POST","/admin/users",dict(username=f"protouser{i}",real_name=f"Protocol User {i}",
                email=f"proto{i}@example.invalid",password=password))
            admin.call("PUT",f"/admin/users/{u['id']}/grants",{"resource_ids":[rid]})
            users.append(u)
        baseline,h,plain=request("1.1","/grants",coding=None)
        assert plain>=1024 and len(baseline["users"])==7
        assert "content-encoding" not in h and "accept-encoding" in h["vary"].lower()
        identity={x["id"]:x for x in baseline["users"]}
        for version in ("2","1.1"):
            for coding,expected in [
                ("gzip","gzip"),("br","br"),("gzip, br","br"),
                ("gzip;q=1, br;q=0.1","gzip"),("gzip;q=0, br;q=0, identity;q=1",None),(None,None)
            ]:
                data,h,n=request(version,"/grants",coding=coding)
                assert data["resource_id"]==rid and {u["id"]:u for u in data["users"]}==identity
                assert "accept-encoding" in h["vary"].lower() and h["cache-control"]=="no-store"
                assert h.get("content-encoding")==expected,(version,coding,h)
                if expected:
                    assert n<plain
        print("PASS: true ALPN H2/H1 + no-ALPN fallback; actual bounded H2 SETTINGS; no protocol sniffing; 1 KiB roster and gzip/Brotli/identity negotiation with q=0, Vary, and lossless contents.")

        u=users[0]
        subject={key:u[key] for key in ("username","uid_number","gid_number")}
        for version in ("2","1.1"):
            auth,h,_=request(version,"/pam/auth",payload={**subject,"password":password})
            assert auth["resource_id"]==rid and auth["user_id"]==u["id"] and "content-encoding" not in h
            denied,h,_=request(version,"/pam/auth",payload={**subject,"password":"WrongSynthetic!42"},status=401)
            assert denied["error"]["code"]=="host_authentication_failed" and "content-encoding" not in h
            account,h,_=request(version,"/pam/account",payload=subject)
            assert account=={"ok":True} and "content-encoding" not in h
            receipt,h,_=request(version,"/pam/login-events",payload=dict(**subject,event_id=secrets.token_hex(16),
                service="sshd-lab",occurred_at=dt.datetime.now(dt.timezone.utc).isoformat()))
            assert receipt=={"ok":True,"duplicate":False} and "content-encoding" not in h
        request("2","/pam/auth",payload={**subject,"password":"a"*9000},status=413)
        request("2","/grants",more=[f"x-proto-field-{n}: a" for n in range(36)],status=431)
        print("PASS: real H1+H2 enforce identical host authorization; auth/account/events uncompressed even when requested; H2 body/header limits reject oversized input.")


if __name__=="__main__":
    with tempfile.TemporaryDirectory(prefix="lab-h2-pki-") as where:
        cert,key=Path(where)/"cert.pem",Path(where)/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
            "-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost,IP:127.0.0.1",
            "-keyout",str(key),"-out",str(cert)],check=True,capture_output=True)
        key.chmod(0o600)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        os.environ.update(LAB_PAM_HTTPS_BIND=f"127.0.0.1:{port}",LAB_PAM_TLS_CERT_FILE=str(cert),
                          LAB_PAM_TLS_KEY_FILE=str(key))
        check.run=acceptance
        check.main()
