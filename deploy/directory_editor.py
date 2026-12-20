"""Restricted LDAPS operations for the portal's administrator endpoints."""
import json, os, re, sys
from pathlib import Path
import ldap
from ldap.controls import AssertionControl
from ldap.filter import escape_filter_chars as escape

USER = ("uidNumber", "gidNumber", "homeDirectory", "loginShell", "gecos", "sambaSID",
        "sambaPrimaryGroupSID", "sambaHomePath", "sshPublicKey", "displayName", "sn",
        "givenName", "telephoneNumber", "mobile", "title", "postalAddress", "employeeNumber")
GROUP = ("gidNumber", "sambaSID", "sambaGroupType", "description", "displayName")
REQUIRED = {"uidNumber", "gidNumber", "homeDirectory", "sn", "loginShell", "sambaSID", "sambaGroupType"}

def connect():
    ldap.set_option(ldap.OPT_X_TLS_CACERTFILE, "/run/directory-ca.pem")
    ldap.set_option(ldap.OPT_X_TLS_REQUIRE_CERT, ldap.OPT_X_TLS_DEMAND)
    uri = os.environ["LAB_IDENTITY_TARGET_URI"]
    if uri != "ldapi://%2Frun%2Flab-ldapi%2Fdirectory.sock" and not uri.startswith("ldaps://"):
        raise ValueError()
    c = ldap.initialize(uri)
    c.protocol_version = ldap.VERSION3
    c.set_option(ldap.OPT_REFERRALS, 0)
    c.network_timeout = 4
    c.timeout = 6
    c.simple_bind_s("cn=editor,dc=directory-editor", Path("/run/secrets/directory_editor").read_text().strip())
    return c

def values(attrs, key):
    return [v.decode() for v in attrs.get(key.lower(), [])]

def first(attrs, key):
    return next(iter(values(attrs,key)), "")

class Conflict(Exception):
    pass

def samba_identity(c, base, changes, req):
    gid = changes["gidNumber"]
    if not re.fullmatch(r"[1-9][0-9]{0,9}", gid) or int(gid) < 1000:
        raise ValueError()
    groups = c.search_s(base, ldap.SCOPE_SUBTREE,
                        f"(&(objectClass=posixGroup)(objectClass=sambaGroupMapping)(gidNumber={gid}))",
                        ["sambaSID"])
    if len(groups) != 1:
        raise Conflict()
    group_sid = first({k.lower():v for k,v in groups[0][1].items()}, "sambaSID")
    if not re.fullmatch(r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+", group_sid):
        raise Conflict()
    domain = group_sid.rsplit("-", 1)[0]
    if changes.get("sambaPrimaryGroupSID", group_sid) != group_sid:
        raise Conflict()
    changes["sambaPrimaryGroupSID"] = group_sid
    if req.get("domain_sid") and req["domain_sid"] != domain:
        raise Conflict()
    base_rid = req.get("rid_base", 1000)
    if not isinstance(base_rid, int) or not 1000 <= base_rid <= 294967294 or base_rid % 2:
        raise ValueError()
    rid = base_rid + 2 * int(changes["uidNumber"])
    sid = changes.setdefault("sambaSID", f"{domain}-{rid}")
    if not sid.startswith(domain + "-") or not 1000 <= int(sid.rsplit("-", 1)[1]) < 2**32:
        raise ValueError()

def verify_initialization(dn, password, uri, changes):
    user = ldap.initialize(uri)
    user.protocol_version = ldap.VERSION3
    user.set_option(ldap.OPT_REFERRALS, 0)
    user.network_timeout = 3
    user.timeout = 4
    try:
        user.simple_bind_s(dn, password)
        keys = ("uidNumber", "gidNumber", "homeDirectory", "loginShell", "sambaSID", "sambaPrimaryGroupSID")
        result = user.search_s(dn, ldap.SCOPE_BASE, "(objectClass=sambaSamAccount)",
                               [*keys, "sambaPwdLastSet", "sambaAcctFlags"])
        if len(result) != 1:
            raise Conflict()
        attrs = {k.lower():v for k,v in result[0][1].items()}
        if any(first(attrs, k) != changes[k] for k in keys):
            raise Conflict()
        if int(first(attrs, "sambaPwdLastSet") or 0) <= 0 or "U" not in first(attrs, "sambaAcctFlags"):
            raise Conflict()
    finally:
        user.unbind_s()

def execute(c, base, req):
    group = req["kind"] == "group"
    allowed = GROUP if group else USER
    folder, key = ("groups","cn") if group else ("users","uid")
    number = "gidNumber" if group else "uidNumber"
    filt = "(&(%s=%s)(%s=%s))" % (key,escape(req["name"]),number,int(req["number"]))
    fields = list(allowed) + ["objectClass","entryCSN","entryUUID",key]
    scope = ldap.SCOPE_SUBTREE if group else ldap.SCOPE_ONELEVEL
    root = base if group else "cn=users,"+base
    if not group and req["name"].lower() in ("root", "dsm-reader"):
        raise Conflict()
    if not group and req["op"]=="create":
        name=req["name"]
        if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,63}",name):
            raise ValueError()
        if c.search_s(root,scope,"(uid="+escape(name)+")",["1.1"]):
            raise Conflict()
        changes=dict(req["changes"])
        if changes.get("uidNumber")!=str(req["number"]) or not all(changes.get(k) for k in ("loginShell","uidNumber","gidNumber","homeDirectory","sn")):
            raise ValueError()
        dn="uid="+name+","+root
        samba_identity(c,base,changes,req)
        mods=modifications(c,base,root,scope,group,allowed,{},changes)
        entry={"objectClass":[b"inetOrgPerson",b"posixAccount",b"shadowAccount",b"sambaIdmapEntry"],
               "sambaAcctFlags":[b"[U          ]"],"uid":[name.encode()],
               "cn":[req["real_name"].encode()],"mail":[req["email"].encode()]}
        for _,k,vals in mods:
            if vals:
                entry.setdefault(k,[]).extend(vals)
        c.add_s(dn,list(entry.items()))
        try:
            c.passwd_s(dn,None,req["password"])
            verify_initialization(dn, req["password"], c.get_option(ldap.OPT_URI), changes)
        except Exception:
            c.delete_s(dn)
            raise
        return {"ok":True,"smb":"initialized"}
    matches = c.search_s(root,scope,filt,fields)
    if len(matches)!=1:
        raise Conflict()
    dn, raw = matches[0]
    attrs = {k.lower():v for k,v in raw.items()}
    rev = first(attrs,"entryCSN")
    if not rev or first(attrs,key)!=req["name"] or (req.get("uuid") and first(attrs,"entryUUID")!=req["uuid"]):
        raise Conflict()
    if not group and req["op"]=="delete":
        c.delete_ext_s(dn,serverctrls=[AssertionControl(True,"(entryCSN="+escape(rev)+")")])
        return {"ok":True}
    if req["op"]=="read":
        result={k:first(attrs,k) for k in allowed}
        if not group:
            result["sshPublicKey"]=values(attrs,"sshPublicKey")
        return dict(name=req["name"],dn=dn,revision=rev,fields=result)
    if req.get("revision")!=rev:
        raise Conflict()
    if req["op"]=="password" and not group:
        c.passwd_s(dn,None,req["password"])
        return {"ok":True}
    if req["op"]!="write":
        raise ValueError()
    mods=modifications(c,base,root,scope,group,allowed,attrs,req["changes"])
    if mods:
        c.modify_ext_s(dn,mods,serverctrls=[AssertionControl(True,"(entryCSN="+escape(rev)+")")])
    return {"ok":True}

class PrimaryGroup(Exception):
    pass

def modifications(c,base,root,scope,group,allowed,attrs,changes):
    mods=[]
    classes={x.lower() for x in values(attrs,"objectClass")}
    if not group and changes.get("sshPublicKey") and "ldappublickey" not in classes:
        mods.append((ldap.MOD_ADD,"objectClass",[b"ldapPublicKey"]))
    if not group and "sambasamaccount" not in classes and changes.get("sambaSID"):
        mods.append((ldap.MOD_ADD,"objectClass",[b"sambaSamAccount"]))
    if group and "sambagroupmapping" not in classes and ("sambaSID" in changes or "sambaGroupType" in changes):
        if not changes.get("sambaSID") or not changes.get("sambaGroupType"):
            raise ValueError()
        mods.append((ldap.MOD_ADD,"objectClass",[b"sambaGroupMapping"]))
    for k,v in changes.items():
        if k not in allowed:
            raise ValueError()
        old=values(attrs,k)
        if k=="sshPublicKey":
            if not isinstance(v,list) or len(v)>100:
                raise ValueError()
            new=v
        else:
            if not isinstance(v,str) or len(v)>1024 or any(ord(ch)<32 for ch in v) or (not v and k in REQUIRED):
                raise ValueError()
            if len(old)>1:
                raise Conflict()
            new=[v] if v else []
        if set(new)==set(old):
            continue
        if k in ("uidNumber","gidNumber"):
            if not re.fullmatch(r"[1-9][0-9]{0,9}",v) or not 1<=int(v)<=4294967294 or int(v)==65534:
                raise ValueError()
            if group or k=="uidNumber":
                if int(v)<1000 or c.search_s(root,scope,f"({k}={v})",["1.1"]):
                    raise Conflict()
            elif len(c.search_s(base,ldap.SCOPE_SUBTREE,f"(&(objectClass=posixGroup)(gidNumber={v}))",["1.1"]))!=1:
                raise Conflict()
        if k=="sambaGroupType" and v not in ("2","4","5"):
            raise ValueError()
        if k in ("sambaSID","sambaPrimaryGroupSID") and v:
            if not re.fullmatch(r"S-1-5-(?:21-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}|32)-[0-9]{1,10}",v):
                raise ValueError()
            if k=="sambaSID" and (int(v.rsplit("-",1)[1])<1000 or c.search_s(base,ldap.SCOPE_SUBTREE,"(sambaSID="+v+")",["1.1"])):
                raise Conflict()
            if k=="sambaPrimaryGroupSID" and len(c.search_s(base,ldap.SCOPE_SUBTREE,"(&(objectClass=posixGroup)(sambaSID="+v+"))",["1.1"]))!=1:
                raise Conflict()
        if group and k in ("gidNumber","sambaSID") and old:
            ref="gidNumber" if k=="gidNumber" else "sambaPrimaryGroupSID"
            if c.search_s("cn=users,"+base,ldap.SCOPE_ONELEVEL,"("+ref+"="+escape(old[0])+")",["1.1"]):
                raise PrimaryGroup()
        if k=="homeDirectory" and (not v.startswith("/") or v=="/" or ".." in v.split("/") or ":" in v):
            raise ValueError()
        if k in ("loginShell","gecos") and ":" in v:
            raise ValueError()
        mods.append((ldap.MOD_REPLACE,k,[s.encode() for s in new] or None))
    return mods

if __name__=="__main__":
    try:
        result=execute(connect(),os.environ["LAB_IDENTITY_BASE"],json.load(sys.stdin))
    except PrimaryGroup:
        result={"error":"primary"}
    except (Conflict,ldap.ASSERTION_FAILED,ldap.ALREADY_EXISTS):
        result={"error":"conflict"}
    except (ValueError,KeyError,TypeError,ldap.INVALID_SYNTAX,ldap.OBJECT_CLASS_VIOLATION):
        result={"error":"invalid"}
    except ldap.CONSTRAINT_VIOLATION:
        result={"error":"policy"}
    except ldap.LDAPError:
        result={"error":"directory"}
    print(json.dumps(result))
