#!/usr/bin/env python3
"""Real rootless TLS OpenLDAP for the portal POSIX group isolation tests."""
import argparse
import base64
import hashlib
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time


def private(path, val):
    path.write_text(val)
    path.chmod(0o600)


def verifier(password):
    salt=secrets.token_bytes(8)
    return "{SSHA}"+base64.b64encode(hashlib.sha1(password.encode()+salt).digest()+salt).decode()


def main():
    arg=argparse.ArgumentParser()
    arg.add_argument("--package-root", type=Path, required=True)
    arg.add_argument("--test-bin", type=Path, required=True)
    a=arg.parse_args()
    package=a.package_root.resolve()
    schemas=package/"etc/ldap/schema"
    suffix="dc=lab,dc=example"
    users="cn=users,"+suffix
    groups="cn=groups,"+suffix
    branch="ou=portal-groups,"+groups
    admin="cn=synthetic-root,"+suffix
    writer="cn=synthetic-group-writer,"+suffix
    with tempfile.TemporaryDirectory(prefix="lab-group-ldap-") as directory:
        d=Path(directory)
        (d/"db").mkdir()
        cert,key=d/"ca.pem",d/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
            "-subj","/CN=127.0.0.1","-addext","subjectAltName=IP:127.0.0.1","-keyout",str(key),"-out",str(cert)],
            check=True,capture_output=True)
        root_pw,writer_pw=secrets.token_urlsafe(24),secrets.token_urlsafe(24)
        private(d/"root.secret",root_pw)
        private(d/"writer.secret",writer_pw)
        cfg=(
            [f"include {schemas}/{s}.schema" for s in ("core","cosine","inetorgperson","nis")]
            +[f"pidfile {d}/slapd.pid",f"argsfile {d}/slapd.args",
              f"modulepath {package}/usr/lib/ldap","moduleload back_mdb",
              f"TLSCertificateFile {cert}",f"TLSCertificateKeyFile {key}","database mdb",
              "maxsize 16777216",f'suffix "{suffix}"',f'rootdn "{admin}"',
              f"rootpw {verifier(root_pw)}",f"directory {d}/db",
              "access to attrs=userPassword by anonymous auth by * none",
              f'access to dn.subtree="{branch}" by dn.exact="{writer}" write by * none',
              f'access to attrs=entry,objectClass,cn,uid,uidNumber,gidNumber by dn.exact="{writer}" read by * none',
              "access to * by * none"]
        )
        private(d/"slapd.conf","\n".join(cfg)+"\n")
        with socket.socket() as port:
            port.bind(("127.0.0.1",0))
            n=port.getsockname()[1]
        uri=f"ldaps://127.0.0.1:{n}"
        env={**os.environ,"LDAPTLS_REQCERT":"demand","LDAPTLS_CACERT":str(cert),
             "LD_LIBRARY_PATH":str(package/"usr/lib/x86_64-linux-gnu"),
             "LAB_IDENTITY_GROUP_DN":writer,"LAB_IDENTITY_GROUP_PASSWORD_FILE":str(d/"writer.secret"),
             "LAB_IDENTITY_GROUP_CONTAINER_DN":branch,"LAB_TEST_POSIX_GROUP_URI":uri,
             "LAB_TEST_POSIX_GROUP_CA":str(cert),"LAB_IDENTITY_USERS_DN":users,"LAB_IDENTITY_GROUPS_DN":groups}
        rows=[
            f"dn: {suffix}\nobjectClass: dcObject\nobjectClass: organization\ndc: lab\no: Synthetic lab",
            f"dn: {users}\nobjectClass: organizationalRole\ncn: users",
            f"dn: {groups}\nobjectClass: organizationalRole\ncn: groups",
            f"dn: {branch}\nobjectClass: organizationalUnit\nou: portal-groups",
            f"dn: {writer}\nobjectClass: organizationalRole\nobjectClass: simpleSecurityObject\ncn: synthetic-group-writer\nuserPassword: {verifier(writer_pw)}",
            f"dn: cn=existing,{groups}\nobjectClass: posixGroup\ncn: existing\ngidNumber: 14000\nmemberUid: alice",
            f"dn: cn=lab-g-88,{branch}\nobjectClass: posixGroup\ncn: lab-g-88\ngidNumber: 37004\nmemberUid: alice",
        ]
        for username,uid,gid in [("alice",14001,14000),("bob",14002,14000),("orphan",14201,14200)]:
            rows.append(f"dn: uid={username},{users}\nobjectClass: inetOrgPerson\nobjectClass: posixAccount\n"
                        f"uid: {username}\ncn: {username}\nsn: Synthetic\nuidNumber: {uid}\n"
                        f"gidNumber: {gid}\nhomeDirectory: /home/{username}\nloginShell: /bin/sh")
        with (d/"slapd.log").open("wb") as log:
            server=subprocess.Popen([str(package/"usr/sbin/slapd"),"-f",str(d/"slapd.conf"),"-h",uri+"/","-d","0"],
                                   env=env,stdout=log,stderr=log)
            try:
                for _ in range(80):
                    if server.poll() is not None:
                        raise RuntimeError("fixture slapd failed")
                    try:
                        with socket.create_connection(("127.0.0.1",n),timeout=.1):
                            break
                    except OSError:
                        time.sleep(.05)
                else:
                    raise RuntimeError("fixture slapd did not bind loopback")
                subprocess.run([str(package/"usr/bin/ldapadd"),"-x","-H",uri,"-D",admin,"-y",str(d/"root.secret")],
                    input="\n\n".join(rows)+"\n",text=True,check=True,env=env,capture_output=True)
                subprocess.run([str(a.test_bin.resolve()),"--exact","real_posix_group_projection","--ignored","--nocapture"],env=env,check=True,timeout=40)
                for pattern,expected in [
                    ("(cn=lab-g-77)",b"gidNumber: 37001\nmemberUid: alice"),
                    ("(cn=existing)", b"gidNumber: 14000\nmemberUid: alice"),
                    ("(cn=lab-g-88)",b"gidNumber: 37004\nmemberUid: alice"),
                ]:
                    result=subprocess.check_output([str(package/"usr/bin/ldapsearch"),"-LLL","-x","-H",uri,"-D",admin,
                        "-y",str(d/"root.secret"),"-b",suffix,pattern,"gidNumber","memberUid"],env=env)
                    assert expected in result,pattern
            finally:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()
    print("PASS: isolated certificate-verified OpenLDAP and scoped bind, real atomic writes and independent ldapsearch readback. Test calls handler directly (Unix socket transport not exercised).")


if __name__ == "__main__":
    main()
