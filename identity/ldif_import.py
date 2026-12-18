#!/usr/bin/env python3
"""Conservative, add-only Synology LDAP migration. Never prints attribute values."""
import hashlib
import hmac
import argparse
import resource
import base64
import binascii
from collections import Counter
import datetime as dt
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
from dataclasses import dataclass, field
from urllib.parse import urlsplit

LIMIT = 64 * 1024 * 1024
MAX_RECORDS = 100000
MAX_LINE = 1024 * 1024
ATTR = re.compile(rb'[a-zA-Z][a-zA-Z0-9-]*\Z')
LOGIN = re.compile(r'[A-Za-z0-9_][A-Za-z0-9._$-]{0,127}\Z')
TOKEN = re.compile(r'[A-Za-z0-9_-]{1,48}\Z')
SID = re.compile(r'S-1-(?:[0-9]+-){1,14}[0-9]+\Z')
CLASSES = set('top person organizationalperson inetorgperson posixaccount posixgroup groupofnames groupofuniquenames organizationalunit organizationalrole domain organization dcobject sambaDomain sambaSamAccount sambaGroupMapping shadowaccount ldapPublicKey extensibleObject simpleSecurityObject'.lower().split())
ALLOWED = set('objectClass cn sn givenName displayName uid uidNumber gidNumber ou o dc mail description homeDirectory loginShell gecos memberUid member uniqueMember userPassword sshPublicKey sambaSID sambaPrimaryGroupSID sambaDomainName sambaDomainSID sambaNextRid sambaNextUserRid sambaNextGroupRid sambaGroupType sambaNTPassword sambaAcctFlags sambaPwdLastSet sambaPwdCanChange sambaPwdMustChange sambaKickoffTime sambaHomeDrive sambaHomePath sambaProfilePath sambaLogonScript shadowLastChange shadowMax shadowMin shadowWarning shadowExpire shadowInactive manager telephoneNumber initials title businessCategory'.lower().split())
OPERATIONAL = set('entryUUID entryCSN creatorsName createTimestamp modifiersName modifyTimestamp structuralObjectClass entryDN contextCSN subschemaSubentry hasSubordinates entryTTL governingStructureRule'.lower().split())

class Fault(Exception):
    def __init__(self, code, index=0):
        super().__init__(code)
        self.code, self.index = code, index

@dataclass(repr=False)
class Entry:
    no: int
    dn: str
    key: tuple
    attrs: dict = field(repr=False)
    def values(self,k): return self.attrs.get(k, [])
    def one(self,k,required=False):
        vals=self.values(k)
        if len(vals)>1 or (required and not vals): raise Fault('missing_or_duplicate_'+k,self.no)
        return vals[0] if vals else None
    def text(self,k,required=False):
        b=self.one(k,required)
        if b is None: return None
        try: return b.decode('utf-8')
        except UnicodeError: raise Fault('non_utf8_'+k,self.no)
    @property
    def classes(self): return {v.decode('ascii','replace').lower() for v in self.values('objectclass')}

def public(r): print(json.dumps(r,ensure_ascii=False,separators=(',',':')))

def split_dn(dn):
    # Only single-AVA RDNs are supported. Matches case-ignore naming attrs used
    # by Synology conservatively; reject unsupported DNs rather than rewrite.
    out=[]; part=''; escaped=False
    for c in dn:
        if escaped: part+='\\'+c; escaped=False; continue
        if c=='\\': escaped=True; continue
        if c=='+': raise ValueError()
        if c==',': out.append(part); part=''
        else: part+=c
    if escaped: raise ValueError()
    out.append(part)
    if len(out)>64: raise ValueError()
    norm=[]
    for p in out:
        k,sep,v=p.partition('=')
        if not sep or not v or k.lower() not in {'dc','ou','o','cn','uid','sambadomainname'}: raise ValueError()
        if v.startswith(('#',' ')) or v.endswith(' ') or '\x00' in v: raise ValueError()
        buf=bytearray(); i=0
        while i<len(v):
            if v[i]=='\\':
                if i+1>=len(v): raise ValueError()
                if i+2<len(v) and re.fullmatch('[0-9A-Fa-f]{2}',v[i+1:i+3]):
                    buf.append(int(v[i+1:i+3],16)); i+=3
                elif v[i+1] in ',+"\\<>;=# ': buf.extend(v[i+1].encode()); i+=2
                else: raise ValueError()
            else:
                if v[i] in '";<>': raise ValueError()
                buf.extend(v[i].encode()); i+=1
        s=buf.decode('utf-8')
        if any(ord(c)<32 for c in s): raise ValueError()
        norm.append((k.lower(),s.casefold()))
    return tuple(norm)

def safe_dn(v,n):
    try: return split_dn(v)
    except (ValueError,UnicodeError): raise Fault('unsupported_or_invalid_dn',n)

def entries(raw,base):
    if len(raw)>LIMIT: raise Fault('input_too_large')
    logical=[]; out=[]; record=[]
    def flush():
        if not record:return
        no=len(out)+1
        if no>MAX_RECORDS: raise Fault('too_many_entries')
        attrs={}
        for line in record:
            name,sep,rest=line.partition(b':')
            if not sep or not ATTR.fullmatch(name): raise Fault('bad_attribute_or_option',no)
            name=name.decode().lower()
            if name in {'changetype','control','include','version'}: raise Fault('unsupported_change_or_control',no)
            if rest.startswith(b'<'): raise Fault('external_value_forbidden',no)
            if rest.startswith(b':'):
                try: val=base64.b64decode(rest[1:].lstrip(b' '),validate=True)
                except (ValueError,binascii.Error): raise Fault('invalid_base64',no)
            else: val=rest.lstrip(b' ')
            attrs.setdefault(name,[]).append(val)
        try:
            ds=attrs.pop('dn')
            if len(ds)!=1:raise ValueError()
            dn=ds[0].decode(); key=safe_dn(dn,no)
        except (KeyError,ValueError,UnicodeError):raise Fault('invalid_dn',no)
        if key[-len(base):]!=base: raise Fault('outside_base',no)
        out.append(Entry(no,dn,key,attrs));record.clear()
    for l in raw.split(b'\n'):
        l=l.removesuffix(b'\r')
        if len(l)>MAX_LINE:raise Fault('line_too_large')
        if l.startswith(b' '):
            if not logical or not logical[-1]:raise Fault('invalid_continuation')
            logical[-1]+=l[1:]
            if len(logical[-1])>MAX_LINE:raise Fault('line_too_large')
        else:logical.append(l)
    seen_version=False
    for l in logical:
        if l.startswith(b'#'):continue
        if not l:flush();continue
        if l.lower()==b'version: 1' and not record and not out and not seen_version:
            seen_version=True;continue
        record.append(l)
    flush();return out

def index(es):
    fields={k:{} for k in ('dn','uid','uidnumber','group_gid','sambasid')}
    def unique(k,v,e):
        if v in fields[k]:raise Fault('duplicate_'+k,e.no)
        fields[k][v]=e
    for e in es:
        unique('dn',e.key,e)
        c=e.classes
        if 'posixaccount' in c:
            uid=e.text('uid',True)
            if not LOGIN.fullmatch(uid) or uid.casefold()=='root':raise Fault('unsupported_username',e.no)
            unique('uid',uid.casefold(),e)
            unique('uidnumber',number(e,'uidnumber'),e)
            number(e,'gidnumber')
        if 'posixgroup' in c:unique('group_gid',number(e,'gidnumber'),e)
        sid=e.text('sambasid')
        if sid:
            if not SID.fullmatch(sid):raise Fault('invalid_sid',e.no)
            unique('sambasid',sid,e)
    return fields

def number(e,k):
    s=e.text(k,True)
    if not re.fullmatch(r'[0-9]{1,10}',s) or not (0<int(s)<2**32-1):raise Fault('invalid_'+k,e.no)
    return int(s)

def parse(raw, target_raw, suffix):
    base=safe_dn(suffix,0)
    source,existing=entries(raw,base),entries(target_raw,base)
    if not source: raise Fault('empty_source')
    old=index(existing); staged=[]; warnings=Counter();counts=Counter()
    for e in source:
        if not e.classes: raise Fault('missing_object_class',e.no)
        if e.key in old['dn']:
            # Existing directory containers may be shared. Never overwrite
            # account, group, Samba domain metadata, or arbitrary entries.
            safe={'top','dcobject','domain','organizationalunit','organizationalrole','organization'}
            if e.classes<=safe and e.classes==old['dn'][e.key].classes:
                counts['unchanged_container']+=1;continue
            raise Fault('destination_dn_exists',e.no)
        if e.classes-CLASSES or 'extensibleobject' in e.classes:
            raise Fault('schema_mapping_required',e.no)
        unknown=set(e.attrs)-ALLOWED-OPERATIONAL
        if unknown:raise Fault('attribute_mapping_required',e.no)
        if any(k in e.attrs for k in OPERATIONAL):warnings['operational_attributes_omitted']+=1
        staged.append(e)
    both=index(existing+staged)
    for e in staged:
        if len(e.key)>len(base) and e.key[1:] not in both['dn']:raise Fault('parent_missing',e.no)
        c=e.classes
        if any(z in c for z in ['person','organizationalperson','inetorgperson']):
            if not e.values('cn') or not e.values('sn'):raise Fault('missing_person_naming_fields',e.no)
        if 'posixaccount' in c:
            counts['users']+=1
            if number(e,'gidnumber') not in both['group_gid']:raise Fault('primary_group_missing',e.no)
            home=e.text('homedirectory',True)
            if not home.startswith('/') or any(ord(v)<32 for v in home):raise Fault('invalid_homedirectory',e.no)
            keys=e.values('sshpublickey')
            if len(keys)>64:raise Fault('ssh_key_review_required',e.no)
            for key in keys:
                try:s=key.decode('utf-8')
                except UnicodeError:raise Fault('ssh_key_review_required',e.no)
                if not s.strip() or len(key)>8192 or any(ord(x)<32 or ord(x)==127 for x in s):raise Fault('ssh_key_review_required',e.no)
            creds=e.one('userpassword')
            if creds:
                if not re.fullmatch(rb'\{[a-zA-Z0-9_-]{1,32}\}[^\x00-\x20]+',creds):raise Fault('unsupported_or_cleartext_password',e.no)
                scheme=creds[1:creds.index(b'}')].upper()
                if scheme not in [b'SSHA',b'SSHA256',b'SSHA512',b'SHA',b'SHA256',b'SHA512',b'CRYPT',b'ARGON2',b'PBKDF2',b'PBKDF2-SHA256',b'PBKDF2-SHA512']:raise Fault('password_scheme_mapping_required',e.no)
                counts['ldap_verifiers']+=1
            else:warnings['missing_ldap_verifier']+=1
            nt=e.one('sambantpassword')
            if nt:
                if not re.fullmatch(rb'[A-Fa-f0-9]{32}',nt) or 'sambasamaccount' not in c: raise Fault('invalid_nt_verifier',e.no)
                counts['smb_verifiers']+=1
            else:warnings['missing_smb_verifier']+=1
        if 'sambasamaccount' in c and not e.text('sambasid'):raise Fault('missing_samba_sid',e.no)
        if 'posixgroup' in c: counts['groups']+=1
        for val in e.values('memberuid'):
            try:q=val.decode().casefold()
            except UnicodeError:raise Fault('memberuid_unknown',e.no)
            if q not in both['uid']:raise Fault('memberuid_unknown',e.no)
        for key in ('member','uniquemember'):
            for v in e.values(key):
                try:d=safe_dn(v.decode(),e.no)
                except UnicodeError:raise Fault('invalid_member_dn',e.no)
                if d not in both['dn']:raise Fault('member_dn_unknown',e.no)
    return sorted(staged,key=lambda e:len(e.key)),{'ok':True,'adds':len(staged),'counts':dict(counts),'warnings':dict(warnings)}

def manifest(staged):
    users=[]; groups=[]
    for e in staged:
        if 'posixaccount' in e.classes:
            users.append(dict(username=e.text('uid'),uid_number=number(e,'uidnumber'),
                gid_number=number(e,'gidnumber'),real_name=e.text('displayname') or e.text('cn'),
                email=e.text('mail'),shell=e.text('loginshell'),home_directory=e.text('homedirectory'),
                ssh_public_keys=[v.decode('utf-8') for v in e.values('sshpublickey')]))
        if 'posixgroup' in e.classes:
            groups.append(dict(name=e.text('cn',True),gid_number=number(e,'gidnumber'),
                member_uids=[v.decode() for v in e.values('memberuid')],
                member_dns=[v.decode() for v in e.values('member')+e.values('uniquemember')]))
    return {'users':users,'groups':groups}
def wire(staged):
    b=bytearray()
    def attr(k,v):
        b.extend(k.encode()+b':: '+base64.b64encode(v)+b'\n')
    for e in staged:
        attr('dn',e.dn.encode())
        for k,vv in e.attrs.items():
            if k in ALLOWED:
                for v in vv:attr(k,v)
        b.extend(b'\n')
    return b

def read_private(path):
    flags=os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW
    fd=os.open(path,flags)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_mode & 0o077: raise Fault('input_must_be_private_regular_file')
        v=f.read(LIMIT+1)
        if len(v)>LIMIT:raise Fault('input_too_large')
        return v

def filt(k,v):
    # Escaping ALL bytes is a valid LDAP filter encoding and avoids matching
    # wildcard/metacharacters from an operator-supplied directory DN.
    return '('+k+'='+''.join(chr(92)+f'{b:02x}' for b in v.encode('utf8'))+')'

def get_rows(a,env,query,attrs,err):
    import tempfile
    cmd=[os.environ.get('LAB_IDENTITY_LDAPSEARCH','/usr/bin/ldapsearch'),'-LLL','-x','-H',a.target_uri,'-D',a.bind_dn,'-y',a.bind_password_file,'-b',a.base,'-s','sub',query,*attrs]
    with tempfile.TemporaryFile() as scratch:
        try:done=subprocess.run(cmd,stdout=scratch,stderr=subprocess.DEVNULL,env=env,timeout=20,preexec_fn=lambda:resource.setrlimit(resource.RLIMIT_FSIZE,(LIMIT+1,LIMIT+1)))
        except subprocess.TimeoutExpired:raise Fault(err)
        if done.returncode or scratch.tell()>LIMIT:raise Fault(err)
        scratch.seek(0)
        try:return entries(scratch.read(LIMIT+1),safe_dn(a.base,0))
        except Fault:raise Fault(err)

def chunks(items,size=24):
    for j in range(0,len(items),size):yield items[j:j+size]

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('mode',choices=['preflight','apply'])
    p.add_argument('--source',required=True);p.add_argument('--users-dn');p.add_argument('--base',required=True)
    p.add_argument('--internal-plan',action='store_true',help=argparse.SUPPRESS);p.add_argument('--expected-seal',help=argparse.SUPPRESS);p.add_argument('--require-verifiers',action='store_true');p.add_argument('--manifest',action='store_true',help='include allowlisted personal metadata; never log its output');p.add_argument('--target-snapshot');p.add_argument('--target-uri');p.add_argument('--ca');p.add_argument('--bind-dn');p.add_argument('--bind-password-file')
    a=p.parse_args(argv)
    try:
        src=read_private(a.source); target=read_private(a.target_snapshot) if a.target_snapshot else b''
        h=hashlib.sha256()
        for part in (src,target,a.base.encode()):
            h.update(len(part).to_bytes(8,'big'));h.update(part)
        seal=h.hexdigest()
        if a.expected_seal and not hmac.compare_digest(a.expected_seal,seal):raise Fault('plan_inputs_changed')
        staged,report=parse(src,target,a.base)
        allowed=[z.rstrip('/') for z in os.environ.get('LAB_IDENTITY_ALLOWED_HOME_ROOTS','/home').split(',')]
        if any(not r.startswith('/') or len(r)<2 or any(x in ('','.','..') for x in r[1:].split('/')) for r in allowed):raise Fault('invalid_home_roots')
        for e in staged:
            if 'posixaccount' not in e.classes: continue
            path=e.text('homedirectory',True); parts=path[1:].split('/')
            if any(x in ('','.','..') for x in parts) or not any(path.startswith(r+'/') for r in allowed) or parts[-1]!=e.text('uid',True):raise Fault('home_path_mapping_required',e.no)
        if a.users_dn:
            parent=safe_dn(a.users_dn,0)
            for e in staged:
                if 'posixaccount' in e.classes and e.key!=(('uid',e.text('uid',True).casefold()),)+parent:raise Fault('login_dn_mapping_required',e.no)
        if a.internal_plan:report['internal_seal']=seal
        if a.require_verifiers and any(k.startswith('missing_') for k in report['warnings']):raise Fault('required_verifiers_missing')
        if a.mode=='apply':
            if not all([a.target_snapshot,a.target_uri,a.ca,a.bind_dn,a.bind_password_file]):raise Fault('missing_apply_configuration')
            u=urlsplit(a.target_uri)
            if u.scheme!='ldaps' or not u.hostname or u.username or u.password or u.query or u.fragment or u.path not in ('','/'):raise Fault('ldaps_verification_required')
            safe_dn(a.bind_dn,0)
            if not os.path.isfile(a.ca):raise Fault('ca_file_required')
            rawpw=read_private(a.bind_password_file)
            if not rawpw.strip() or len(rawpw)>16384:raise Fault('invalid_bind_secret')
            del rawpw
            # Critical RFC5805 request: fail closed on servers without txn support.
            # No -c (continue on error), no stdout or stderr carrying entry values.
            env={'PATH':'/usr/bin:/bin','LDAPTLS_REQCERT':'demand','LDAPTLS_CACERT':os.path.abspath(a.ca),'HOME':'/nonexistent'}
            cmd=[os.environ.get('LAB_IDENTITY_LDAPADD','/usr/bin/ldapadd'),'-x','-H',a.target_uri,'-D',a.bind_dn,'-y',a.bind_password_file,'-E','!txn=commit']
            if staged:
                # Recheck live candidate keys, not just the staged snapshot.
                # Read only matching DNs and no unrelated credential attributes.
                for group in chunks(staged):
                    want=[]
                    for e in group:
                        want.append(filt('entryDN',e.dn))
                        if 'posixaccount' in e.classes:
                            want.extend([filt('uid',e.text('uid',True)),filt('uidNumber',e.text('uidnumber',True))])
                        if 'posixgroup' in e.classes:want.append('(&(objectClass=posixGroup)'+filt('gidNumber',e.text('gidnumber',True))+')')
                        if e.text('sambasid'):want.append(filt('sambaSID',e.text('sambasid')))
                    if get_rows(a,env,'(|'+''.join(want)+')',['1.1'],'target_conflict_check_unverified'):raise Fault('destination_changed_or_conflict')
                try:r=subprocess.run(cmd,input=wire(staged),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=env,timeout=120)
                except subprocess.TimeoutExpired:raise Fault('transaction_outcome_unknown_recheck_target')
                if r.returncode:raise Fault('ldap_transaction_not_confirmed_recheck_target')
                # A successful transaction response is not sufficient evidence: verify
                # every staged record, including opaque passwords, in memory.
                for group in chunks(staged):
                    attrs=sorted(set(k for e in group for k in e.attrs if k in ALLOWED))
                    found={v.key:v for v in get_rows(a,env,'(|'+''.join(filt('entryDN',e.dn) for e in group)+')',attrs,'committed_readback_unverified')}
                    for e in group:
                        dst=found.get(e.key)
                        if not dst:raise Fault('committed_readback_unverified')
                        for k,vals in e.attrs.items():
                            if k=='objectclass':
                                if not e.classes<=dst.classes:raise Fault('committed_readback_unverified')
                            elif k in ALLOWED and sorted(vals)!=sorted(dst.values(k)):raise Fault('committed_readback_unverified')
                report['verified_adds']=len(staged)
            report['mode']='committed'
        else:report['mode']='dry_run'
        if a.manifest:report['manifest']=manifest(staged)
        public(report);return 0
    except Fault as x:
        public({'ok':False,'error':x.code,'record':x.index});return 2
    except (OSError,ValueError):
        public({'ok':False,'error':'io_or_configuration_error'});return 2
if __name__=='__main__': sys.exit(main())
