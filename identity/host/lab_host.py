#!/usr/bin/env python3
"""Restricted host-side ACL consumer. No execution hooks and no arbitrary host commands."""
import argparse, asyncio, base64, datetime, json, os, pwd, re, ssl, stat, sys, tempfile, time
from pathlib import Path
from urllib.parse import urlsplit
MAX=4*1024*1024
MAX_TTL=300
CONFIG='/etc/lab-resource-manager/host.json'
CACHE='/run/lab-resource-manager/grants.json'
LOGIN=re.compile(r'[A-Za-z0-9_][A-Za-z0-9._$-]{0,127}\Z')
ALG={'ssh-ed25519','ssh-rsa','ecdsa-sha2-nistp256','ecdsa-sha2-nistp384','ecdsa-sha2-nistp521','sk-ssh-ed25519@openssh.com','sk-ecdsa-sha2-nistp256@openssh.com'}
def read(path,limit=MAX):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_mode&0o022: raise ValueError('unsafe_file')
        data=f.read(limit+1)
        if len(data)>limit: raise ValueError('too_large')
        return data
def timestamp(v):
    if not isinstance(v,str): raise ValueError('bad_expiry')
    d=datetime.datetime.fromisoformat(v.replace('Z','+00:00'))
    if d.tzinfo is None:raise ValueError('bad_expiry')
    return d.timestamp()
def keyline(v):
    # No option prefix, commands, comments, control characters or extra lines.
    if not isinstance(v,str) or len(v)>16384 or any(ord(c)<32 for c in v):return None
    parts=v.split(maxsplit=2)
    if len(parts)<2 or parts[0] not in ALG:return None
    try:
        wire=base64.b64decode(parts[1],validate=True)
        n=int.from_bytes(wire[:4],'big')
        if n<1 or n>128 or wire[4:4+n]!=parts[0].encode() or len(wire)<=4+n:return None
    except ValueError:return None
    return ' '.join(parts[:2])
def validate(obj,resource,now=None):
    now=time.time() if now is None else now
    if not isinstance(obj,dict) or obj.get('resource_id')!=resource:raise ValueError('wrong_resource')
    until=timestamp(obj.get('expires_at'))
    if not now<until<=now+MAX_TTL:raise ValueError('stale_or_oversize_lease')
    users=obj.get('users')
    if not isinstance(users,list) or len(users)>20000:raise ValueError('invalid_users')
    names=set();uids=set()
    for u in users:
        if not isinstance(u,dict) or not isinstance(u.get('username'),str) or not LOGIN.fullmatch(u['username']):raise ValueError('invalid_user')
        n=u['username']; uid=u.get('uid_number');gid=u.get('gid_number')
        # Missing Unix identity must never fall back to matching a local name.
        if uid is None and gid is None:continue
        if type(uid)!=int or type(gid)!=int or not 0<uid<2**32-1 or not 0<gid<2**32-1:raise ValueError('invalid_identity')
        if n in names or uid in uids:raise ValueError('duplicate_user')
        names.add(n);uids.add(uid)
        if not isinstance(u.get('ssh_public_keys',[]),list) or len(u.get('ssh_public_keys',[]))>100:raise ValueError('invalid_keys')
    return obj
async def fetch(url, token, cafile):
    u=urlsplit(url)
    if u.scheme!='https' or u.path!='/api/v1/host/grants' or not u.hostname or u.query or u.fragment or u.username or u.password:raise ValueError('incorrect_endpoint')
    if not re.fullmatch(r'[A-Za-z0-9._~+/=:-]{16,512}',token):raise ValueError('bad_token')
    if any(c in u.netloc for c in '\r\n\t '):raise ValueError('bad_host')
    ctx=ssl.create_default_context(cafile=cafile or None)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    rd,wr=await asyncio.open_connection(u.hostname,u.port or 443,ssl=ctx,server_hostname=u.hostname,limit=65536)
    try:
        wr.write(f'GET /api/v1/host/grants HTTP/1.1\r\nHost: {u.netloc}\r\nAuthorization: Bearer {token}\r\nAccept: application/json\r\nConnection: close\r\n\r\n'.encode('ascii'))
        await wr.drain()
        raw=await rd.readuntil(b'\r\n\r\n')
        if len(raw)>16384:raise ValueError('oversize_headers')
        lines=raw.decode('ascii').split('\r\n')
        if not re.fullmatch(r'HTTP/1\.[01] 200(?: .*)?',lines[0]):raise ValueError('not_ok')
        h={}
        for line in lines[1:]:
            if line:
                k,_,v=line.partition(':');k=k.lower()
                if k in h:raise ValueError('duplicate_header')
                h[k]=v.strip()
        if h.get('content-type','').split(';')[0].strip()!='application/json':raise ValueError('bad_content_type')
        if 'transfer-encoding' in h:
            if h['transfer-encoding'].lower()!='chunked' or 'content-length' in h:raise ValueError('bad_encoding')
            body=bytearray()
            while True:
                line=await rd.readuntil(b'\r\n')
                if not re.fullmatch(rb'[0-9A-Fa-f]{1,8}\r\n',line):raise ValueError('bad_chunk')
                n=int(line.strip(),16)
                if len(body)+n>MAX:raise ValueError('too_large')
                if n==0:break
                body+=await rd.readexactly(n)
                if await rd.readexactly(2)!=b'\r\n':raise ValueError('bad_chunk')
        elif 'content-length' in h:
            n=int(h['content-length'])
            if not 0<=n<=MAX:raise ValueError('too_large')
            body=await rd.readexactly(n)
        else:
            body=bytearray()
            while b:=await rd.read(65536):
                if len(body)+len(b)>MAX:raise ValueError('too_large')
                body+=b
        return json.loads(body)
    finally:
        wr.close()
        try: await wr.wait_closed()
        except ConnectionError:pass
def refresh(conf,cached):
    secret_file=conf['token_file']
    if os.stat(secret_file,follow_symlinks=False).st_mode&0o077:raise ValueError('unsafe_token_mode')
    tok=read(secret_file,2048).decode().strip()
    async def run():return await asyncio.wait_for(fetch(conf['endpoint'],tok,conf.get('ca_file')),timeout=10)
    obj=validate(asyncio.run(run()),conf['resource_id'])
    # Do not replace a valid cached response with malformed or older data.
    obj={'fetched_at':time.time(),'data':obj}
    target=Path(cached)
    fd,path=tempfile.mkstemp(prefix='.acl-',dir=target.parent)
    try:
        with os.fdopen(fd,'w') as f:
            os.fchmod(f.fileno(),0o640);json.dump(obj,f,ensure_ascii=False);f.flush();os.fsync(f.fileno())
        os.replace(path,target)
    finally:
        try:os.unlink(path)
        except FileNotFoundError:pass
def select(conf,cache,user,resolve=pwd.getpwnam,now=None):
    if not isinstance(user,str) or not LOGIN.fullmatch(user) or user=='root':return None
    now=time.time() if now is None else now
    stamp=cache.get('fetched_at')
    if type(stamp) not in (float,int) or stamp>now+2 or now-stamp>MAX_TTL:return None
    data=validate(cache['data'],conf['resource_id'],now)
    try:acct=resolve(user)
    except KeyError:return None
    for u in data['users']:
        if u.get('username')==user and u.get('uid_number')==acct.pw_uid and u.get('gid_number')==acct.pw_gid and acct.pw_uid>0:return u
    return None
def main(argv=None):
    p=argparse.ArgumentParser();p.add_argument('action',choices=['refresh','pam-account','keys']);p.add_argument('user',nargs='?')
    a=p.parse_args(argv)
    try:
        conf=json.loads(read(CONFIG,16384))
        if a.action=='refresh':refresh(conf,CACHE);return 0
        if a.action=='pam-account' and (os.getenv('PAM_TYPE')!='account' or os.getenv('PAM_SERVICE')!='sshd'):return 1
        u=select(conf,json.loads(read(CACHE)),os.getenv('PAM_USER') if a.action=='pam-account' else a.user)
        if not u:return 1
        if a.action=='keys':
            for k in (keyline(s) for s in u.get('ssh_public_keys',[])):
                if k:print(k)
        return 0
    except (OSError,ValueError,KeyError,TypeError,UnicodeError,asyncio.IncompleteReadError,asyncio.LimitOverrunError):
        return 1 # no effect/log of secrets; PAM sees failure and does not grant.
if __name__=='__main__':sys.exit(main())
