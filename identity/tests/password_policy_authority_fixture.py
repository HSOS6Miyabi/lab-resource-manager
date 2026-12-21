#!/usr/bin/env python3
"""Independent OpenLDAP password-policy authority acceptance oracle.

Requires a disposable Linux test environment with OpenLDAP >=2.5,
ppolicy/back_mdb modules, openssl, and python-ldap. Creates a private
temporary LDAP database and its own certificate; no external URI,
credentials, server configuration, or application DB are read. This oracle
does NOT test LRM's still-unimplemented policy response adapter or PAM UI.
"""
import argparse
import json
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import time

import ldap
from ldap.controls import DecodeControlTuples
from ldap.controls.ppolicy import PasswordPolicyControl

BASE = "dc=lrm-policy-fixture,dc=invalid"
ADMIN = "cn=fixture-admin," + BASE
POLICY = "cn=policy," + BASE
PEOPLE = "ou=people," + BASE

def secret():
    return "Fixture-A9!" + secrets.token_urlsafe(24)

def available_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]

def add(conn, dn, fields):
    conn.add_s(dn, [(k,[v.encode() for v in vals])
                    for k,vals in fields.items()])

def setting(conn, key, value):
    conn.modify_s(POLICY, [(ldap.MOD_REPLACE,key,[value.encode()])])

def policy_controls(ctrls):
    return [c for c in ctrls if isinstance(c, PasswordPolicyControl)]

def read_state(conn, dn):
    attrs=conn.search_s(dn,ldap.SCOPE_BASE,"(objectClass=*)",
                        ["pwdReset","pwdChangedTime"])[0][1]
    return attrs.get("pwdReset",[]), attrs.get("pwdChangedTime",[])

def self_observation(conn, dn, authority):
    # Ordinary authenticated owner, and only their own already permitted entry.
    # Report availability/equivalence, never attribute values or policy decisions.
    try:
        observed = read_state(conn, dn)
    except (ldap.INSUFFICIENT_ACCESS, ldap.NO_SUCH_OBJECT):
        return "unknown"
    if not observed[1] or not authority[1]:
        return "unknown"
    return "matches_authority" if observed == authority else "unknown"


def bind(conn,dn,pw):
    msg=conn.simple_bind(dn,pw,serverctrls=[PasswordPolicyControl()])
    try:
        _,_,_,ctrls=conn.result3(msg,all=1,timeout=5)
        return True,policy_controls(ctrls)
    except ldap.INVALID_CREDENTIALS as err:
        info=err.args[0] if err.args and isinstance(err.args[0],dict) else {}
        # python-ldap 3.4.4 result4 decodes successful controls only;
        # error details still carry raw control tuples. Preserve denial.
        return False,policy_controls(DecodeControlTuples(info.get("ctrls",[])))

def observation(case, ok, policy):
    """Describe the actual directory receipt, without making an access decision."""
    assert len(policy)<=1, "unexpected multiple policy receipts"
    if not policy:
        return {"case":case,"bind_accepted":ok,"policy_reported":False,
                "warning":None,"policy_error":None}
    p=policy[0]
    warnings=[("expiring_seconds",p.timeBeforeExpiration),
              ("grace_remaining",p.graceAuthNsRemaining)]
    observed=[{"kind":k,"value":v} for k,v in warnings if v is not None]
    assert len(observed)<=1 and all(isinstance(w["value"],int) and w["value"]>=0 for w in observed)
    errors={0:"expired",1:"locked",2:"change_after_reset"}
    return {"case":case,"bind_accepted":ok,"policy_reported":True,
            "warning":observed[0] if observed else None,
            "policy_error":errors.get(p.error, "other") if p.error is not None else None}

def clean_bind(connect,dn,pw):
    c=connect()
    ok,policy=bind(c,dn,pw)
    assert ok and all(x.error is None for x in policy),"normal bind rejected or policy error"
    return c,policy

def run(slapd,schema,modules,emit_json=False):
    observations=[]
    with tempfile.TemporaryDirectory(prefix="lrm-ldap-policy-") as directory:
        tmp=Path(directory)
        db=tmp/"mdb";db.mkdir()
        cert,key=tmp/"fixture.crt",tmp/"fixture.key"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes",
                        "-days","1","-subj","/CN=localhost",
                        "-addext","subjectAltName=DNS:localhost,IP:127.0.0.1",
                        "-keyout",str(key),"-out",str(cert)],check=True,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        pw=secret()
        conf=tmp/"slapd.conf"
        conf.write_text("\n".join([
            f"include {schema}/core.schema",
            f"include {schema}/cosine.schema",
            f"include {schema}/inetorgperson.schema",
            f"modulepath {modules}",
            "moduleload back_mdb",
            "moduleload ppolicy",
            f"pidfile {tmp}/slapd.pid",
            f"argsfile {tmp}/slapd.args",
            f"TLSCertificateFile {cert}",
            f"TLSCertificateKeyFile {key}",
            "database mdb",
            "maxsize 16777216",
            f'suffix "{BASE}"',
            f'rootdn "{ADMIN}"',
            "rootpw "+pw,
            f"directory {db}",
            "access to attrs=userPassword by self write by anonymous auth by * none",
            "access to * by users read by * none",
            "overlay ppolicy",
            f"ppolicy_default {POLICY}",
            "ppolicy_hash_cleartext",
            ""]))
        conf.chmod(0o600)
        uri=f"ldaps://127.0.0.1:{available_port()}"
        def connect():
            c=ldap.initialize(uri)
            c.set_option(ldap.OPT_PROTOCOL_VERSION,ldap.VERSION3)
            c.set_option(ldap.OPT_NETWORK_TIMEOUT,3)
            c.set_option(ldap.OPT_X_TLS_CACERTFILE,str(cert))
            c.set_option(ldap.OPT_X_TLS_REQUIRE_CERT,ldap.OPT_X_TLS_DEMAND)
            c.set_option(ldap.OPT_X_TLS_NEWCTX,0)
            return c
        with (tmp/"slapd.log").open("wb") as log:
            proc=subprocess.Popen([slapd,"-f",str(conf),"-h",uri+"/","-d","0"],
                                  stdout=subprocess.DEVNULL,stderr=log)
            try:
                for _ in range(60):
                    if proc.poll() is not None:
                        raise RuntimeError("fixture slapd exited")
                    try:
                        adm=connect();adm.simple_bind_s(ADMIN,pw)
                        break
                    except ldap.SERVER_DOWN:
                        time.sleep(.1)
                else:
                    raise RuntimeError("fixture TLS startup timed out")
                add(adm,BASE,{"objectClass":["domain"],"dc":["lrm-policy-fixture"]})
                add(adm,PEOPLE,{"objectClass":["organizationalUnit"],"ou":["people"]})
                add(adm,POLICY,{"objectClass":["organizationalRole","pwdPolicy"],
                    "cn":["policy"],"pwdAttribute":["userPassword"],
                    "pwdAllowUserChange":["TRUE"],"pwdSafeModify":["TRUE"],
                    "pwdMustChange":["FALSE"],"pwdMaxAge":["0"],"pwdMinAge":["0"],
                    "pwdMinLength":["12"],"pwdGraceAuthNLimit":["0"]})
                def make_user(name,password):
                    dn=f"uid={name},{PEOPLE}"
                    add(adm,dn,{"objectClass":["inetOrgPerson"],
                      "uid":[name],"cn":["Fixture"],"sn":["Fixture"],
                      "userPassword":[password]})
                    return dn
                old=secret()
                dn=make_user("normal",old)
                c,controls=clean_bind(connect,dn,old)
                normal_self=self_observation(c,dn,read_state(adm,dn));c.unbind_s()
                observations.append(observation("normal",True,controls))
                setting(adm,"pwdMustChange","TRUE")
                temporary=secret()
                # Explicit normal administrator reset under the test policy.
                adm.modify_s(dn,[(ldap.MOD_REPLACE,"userPassword",[temporary.encode()])])
                reset,changed=read_state(adm,dn)
                assert reset==[b"TRUE"] and changed,"authority did not record reset"
                c=connect()
                ok,controls=bind(c,dn,temporary)
                assert ok and any(x.error==2 for x in controls),"missing change-after-reset receipt"
                observations.append(observation("explicit_admin_reset",ok,controls))
                # Owner password change is the standard LDAP extended operation.
                # No privileged identity or password recovery is used for this step.
                time.sleep(1.1) # LDAP GeneralizedTime uses whole seconds here.
                replacement=secret()
                c.passwd_s(dn,temporary,replacement)
                c.unbind_s()
                reset,after=read_state(adm,dn)
                assert reset in ([],[b"FALSE"]) and after and after[0]>changed[0],"authority did not clear reset/update age"
                c,controls=clean_bind(connect,dn,replacement)
                changed_self=self_observation(c,dn,(reset,after));c.unbind_s()
                observations.append(observation("owner_changed_rebind",True,controls))
                observations[-1]["authority_reset_cleared"]=True
                observations[-1]["authority_timestamp_advanced"]=True
                print("PASS: normal bind; explicit admin reset; standard receipt; owner update and readback")
                setting(adm,"pwdMustChange","FALSE")
                setting(adm,"pwdMaxAge","3")
                expired_password=secret()
                expired=make_user("expiry",expired_password)
                c,controls=clean_bind(connect,expired,expired_password)
                before_self=self_observation(c,expired,read_state(adm,expired));c.unbind_s()
                observations.append(observation("before_policy_deadline",True,controls))
                _,stamp=read_state(adm,expired)
                assert stamp,"authority did not record password age"
                time.sleep(4)
                c=connect();ok,controls=bind(c,expired,expired_password)
                c.unbind_s()
                assert not ok,"authority accepted an expired password with no grace"
                assert any(x.error==0 for x in controls),"missing explicit expired receipt"
                observations.append(observation("expired_without_grace",ok,controls))
                print("PASS: authority expiry receipt with no grace; refusal preserved")
                adm.unbind_s()
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait()
    if emit_json:
        print(json.dumps({"source":"isolated_real_ldaps","scope":"directory observation only, not portal authorization","observations":observations,"owner_read_only":{"normal":normal_self,"owner_changed":changed_self,"before_deadline":before_self}},sort_keys=True))

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--schema",type=Path,default=Path("/etc/ldap/schema"))
    parser.add_argument("--modules",type=Path,default=Path("/usr/lib/ldap"))
    parser.add_argument("--json",action="store_true",help="emit only noncredential typed receipt facts after all assertions")
    args=parser.parse_args()
    slapd=shutil.which("slapd")
    if not slapd or not shutil.which("openssl"):
        parser.error("slapd/openssl are required")
    run(slapd,args.schema,args.modules,args.json)
