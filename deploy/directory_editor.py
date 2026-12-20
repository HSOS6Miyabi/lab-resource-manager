"""Restricted LDAPS operations for the portal's administrator endpoints."""
import json, os, re, sys, uuid
from pathlib import Path
import ldap
from ldap.controls import AssertionControl
from ldap.filter import escape_filter_chars as escape

USER = ("uidNumber", "gidNumber", "homeDirectory", "loginShell", "gecos", "sambaSID",
        "sambaPrimaryGroupSID", "sambaHomePath", "sshPublicKey", "displayName", "sn",
        "givenName", "telephoneNumber", "mobile", "title", "postalAddress",
        "employeeType", "description", "homePhone", "apple-birthday",
        "sambaHomeDrive", "sambaProfilePath", "sambaLogonScript",
        "shadowMin", "shadowMax", "shadowWarning", "shadowInactive")
STATUS = ("employeeNumber", "departmentNumber", "uid", "cn", "mail", "entryUUID", "objectClass", "memberOf", "apple-generateduid",
          "authAuthority", "sambaAcctFlags", "sambaPwdLastSet", "sambaPwdCanChange",
          "sambaPwdMustChange", "sambaLogonTime", "sambaLogoffTime", "sambaKickoffTime",
          "shadowExpire", "shadowLastChange", "shadowFlag", "pwdChangedTime",
          "pwdAccountLockedTime", "pwdPolicySubentry", "createTimestamp", "modifyTimestamp")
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

COMPOUND_SURNAMES = set("""
欧阳 歐陽 司马 司馬 上官 诸葛 諸葛 司徒 司空 夏侯 皇甫 尉迟 尉遲 公孙 公孫
慕容 令狐 东方 東方 独孤 獨孤 端木 南宫 南宮 轩辕 軒轅 宇文 长孙 長孫
闻人 聞人 司寇 澹台 公羊 仲孙 仲孫 钟离 鍾離 申屠 百里 东郭 東郭 西门 西門
左丘 梁丘 公冶 濮阳 濮陽 太史 万俟 萬俟 赫连 赫連 闾丘 閭丘 鲜于 鮮于
""".split())

def name_fields(name):
    display = name.strip()
    if not display:
        raise ValueError()
    parts = display.split()
    family, given = display, ""
    if re.fullmatch(r"[㐀-鿿𠀀-𯿿]+", "".join(parts)):
        compact = "".join(parts)
        n = 2 if len(compact) > 2 and compact[:2] in COMPOUND_SURNAMES else 1
        family, given = compact[:n], compact[n:]
    elif "," in display:
        family, given = (s.strip() for s in display.split(",", 1))
    elif len(parts) > 1:
        i = len(parts)-1
        while i > 1 and parts[i-1].lower() in {"de","da","del","van","von","der","la","di","dos","den"}:
            i -= 1
        family, given = " ".join(parts[i:]), " ".join(parts[:i])
    return {"displayName":display, "sn":family or display, "givenName":given}

LEVELS = {"undergraduate":"本科生","graduate":"研究生","teacher":"教师","contractor":"外包人员","other":"其他","":""}

def portal_changes(req, attrs):
    profile = dict(req.get("profile", {}))
    state = profile.pop("state", None)
    level = profile.pop("student_level",None)
    if level is not None:
        profile["employeeType"]=LEVELS[level]
    if not profile.keys() <= {"displayName","mail","employeeNumber","departmentNumber","shadowExpire","loginShell","employeeType"}:
        raise ValueError()
    if "displayName" in profile and first(attrs,"gecos") == first(attrs,"displayName"):
        profile["gecos"]=profile["displayName"].replace(":"," ")
    if "displayName" in profile:
        profile.update(name_fields(profile["displayName"]))
    if state is not None:
        flags = first(attrs,"sambaAcctFlags")
        if flags and state in ("active","disabled"):
            if not re.fullmatch(r"\[[A-Z ]+\]",flags):
                raise Conflict()
            bits = flags[1:-1].strip().replace("D","")
            if state=="disabled":
                bits = "D"+bits
                profile["shadowExpire"]="1"
            profile["sambaAcctFlags"]="["+bits.ljust(11)+"]"
    return profile

def execute(c, base, req):
    group = req["kind"] == "group"
    allowed = GROUP if group else USER
    folder, key = ("groups","cn") if group else ("users","uid")
    number = "gidNumber" if group else "uidNumber"
    filt = "(&(%s=%s)(%s=%s))" % (key,escape(req["name"]),number,int(req["number"]))
    fields = list(allowed) + ["objectClass","entryCSN","entryUUID",key]
    fields = list(dict.fromkeys(fields + (["memberUid","member"] if group else list(STATUS))))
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
        changes.update(name_fields(req["real_name"]))
        changes.pop("employeeType", None)
        if changes.get("uidNumber")!=str(req["number"]) or not all(changes.get(k) for k in ("loginShell","uidNumber","gidNumber","homeDirectory","sn")):
            raise ValueError()
        dn="uid="+name+","+root
        changes.setdefault("gecos",req["real_name"].replace(":", " "))
        for k,v in dict(shadowMin="0",shadowMax="99999",shadowWarning="7",shadowInactive="0").items():
            changes.setdefault(k,v)
        samba_identity(c,base,changes,req)
        mods=modifications(c,base,root,scope,group,allowed,{},changes)
        entry={"objectClass":[b"inetOrgPerson",b"posixAccount",b"shadowAccount",b"sambaIdmapEntry",b"apple-user"],
               "apple-generateduid":[str(uuid.uuid4()).upper().encode()],
               "authAuthority":[b";basic;"],"shadowExpire":[b"-1"],"shadowFlag":[b"0"],
               "sambaAcctFlags":[b"[U          ]"],"uid":[name.encode()],
               "cn":[req["real_name"].encode()],"mail":[req["email"].encode()]}
        for _,k,vals in mods:
            if vals:
                entry.setdefault(k,[]).extend(vals)
        for k,v in req.get("profile",{}).items():
            if k in ("departmentNumber","employeeNumber","shadowExpire") and v:
                entry[k]=[v.encode()]
        level=req.get("profile",{}).get("student_level")
        if level and "employeeType" not in entry:
            entry["employeeType"]=[LEVELS[level].encode()]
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
    if not group and req["op"]=="photo":
        jpeg=bytes.fromhex(req["jpeg"])
        if not 4<len(jpeg)<=32768 or not jpeg.startswith(bytes.fromhex("ffd8")) or not jpeg.endswith(bytes.fromhex("ffd9")):
            raise ValueError()
        c.modify_ext_s(dn,[(ldap.MOD_REPLACE,"jpegPhoto",[jpeg])],serverctrls=[AssertionControl(True,"(entryCSN="+escape(rev)+")")])
        check=c.search_s(dn,ldap.SCOPE_BASE,"(objectClass=*)",["jpegPhoto"])
        if len(check)!=1 or {k.lower():v for k,v in check[0][1].items()}.get("jpegphoto")!=[jpeg]:
            raise Conflict()
        return {"ok":True}
    if not group and req["op"]=="delete":
        c.delete_ext_s(dn,serverctrls=[AssertionControl(True,"(entryCSN="+escape(rev)+")")])
        return {"ok":True}
    if req["op"]=="read":
        result={k:first(attrs,k) for k in allowed}
        if not group:
            result["sshPublicKey"]=values(attrs,"sshPublicKey")
        status = {k:values(attrs,k) for k in (("cn","memberUid","member","objectClass") if group else STATUS)}
        for k in allowed:
            if k!="sshPublicKey" and len(values(attrs,k))>1:
                status[k]=values(attrs,k)
                result.pop(k,None)
        return dict(name=req["name"],dn=dn,revision=rev,fields=result,status=status)
    if req["op"] == "sync_login" and not group:
        desired = set(req["keys"])
        current = set(values(attrs, "sshPublicKey"))
        if current != desired and current != set(req["expected"]):
            raise Conflict()
        execute(c, base, dict(req, op="write", revision=rev, changes={
            "loginShell": req["shell"], "sshPublicKey": req["keys"]
        }))
        after = execute(c, base, dict(req, op="read"))["fields"]
        if after["loginShell"] != req["shell"] or set(after["sshPublicKey"]) != desired:
            raise Conflict()
        return {"ok": True, "shell": "applied", "ssh_public_keys": "applied"}
    if req["op"]=="profile" and not group:
        req.update(op="write",revision=rev,changes={})
    if req.get("revision")!=rev:
        raise Conflict()
    if req["op"]=="password" and not group:
        c.passwd_s(dn,None,req["password"])
        return {"ok":True}
    if req["op"]!="write":
        raise ValueError()
    changes = dict(req["changes"])
    linked = {"description","displayName"} if group else {"sn","givenName","displayName","employeeType"}
    if linked.intersection(changes):
        raise ValueError()
    if group and "profile" in req:
        if set(req["profile"]) != linked:
            raise ValueError()
        changes.update(req["profile"])
    if not changes.keys() <= set(allowed):
        raise ValueError()
    if not group:
        if any(k in changes for k in ("gidNumber", "sambaPrimaryGroupSID", "sambaSID")):
            gid=changes.get("gidNumber",first(attrs,"gidNumber"))
            if not isinstance(gid,str) or not re.fullmatch(r"[1-9][0-9]{0,9}",gid):
                raise ValueError()
            groups=c.search_s(base,ldap.SCOPE_SUBTREE,f"(&(objectClass=posixGroup)(objectClass=sambaGroupMapping)(gidNumber={gid}))",["sambaSID"])
            if len(groups)!=1:
                raise Conflict()
            sid=first({k.lower():v for k,v in groups[0][1].items()},"sambaSID")
            if not sid or changes.get("sambaPrimaryGroupSID",sid)!=sid:
                raise Conflict()
            account_sid = changes.get("sambaSID", first(attrs, "sambaSID"))
            if account_sid and account_sid.rsplit("-", 1)[0] != sid.rsplit("-", 1)[0]:
                raise Conflict()
            changes["sambaPrimaryGroupSID"]=sid
        profile = portal_changes(req,attrs)
        changes.update(profile)
        allowed = (*allowed,*profile)
    mods=modifications(c,base,root,scope,group,allowed,attrs,changes)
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
    if attrs and not group and changes.get("apple-birthday") and "apple-user" not in classes:
        mods.append((ldap.MOD_ADD,"objectClass",[b"apple-user"]))
    if not group and set(changes).intersection({"shadowMin","shadowMax","shadowWarning","shadowInactive"}):
        limits = {k:changes.get(k, first(attrs,k)) for k in ("shadowMin","shadowMax","shadowWarning","shadowInactive")}
        if any(v and (not isinstance(v,str) or not re.fullmatch(r"(?:-1|[0-9]{1,6})",v)) for v in limits.values()):
            raise ValueError()
        if limits["shadowMax"] not in ("","-1") and int(limits["shadowMin"] or 0)>int(limits["shadowMax"]):
            raise ValueError()
    for k,v in changes.items():
        if k not in allowed:
            raise ValueError()
        old=values(attrs,k)
        if k=="sshPublicKey":
            if not isinstance(v,list) or len(v)>100:
                raise ValueError()
            new=v
        else:
            if not isinstance(v,str) or len(v)>1024 or any(ord(ch)<32 and not (group and k=="description" and ch in "\r\n\t") for ch in v) or (not v and k in REQUIRED):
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
