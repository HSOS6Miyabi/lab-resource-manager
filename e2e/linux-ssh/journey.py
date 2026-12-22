"""CI-only: the portal, PG, sshd, host policy, NSS, PAM and relay are real. All identities are synthetic."""
import ssl
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import subprocess as sp
import sys
import time
import urllib.error
import urllib.request

origin = 'https://127.0.0.1:18091'
work=Path(sys.argv[1])
assert work.is_dir() and work.name.startswith('lab-ssh-qa.') and sys.argv[2].startswith('lab-ssh-qa-')
compose=['docker','compose','--project-directory',str(work),'-p',sys.argv[2],
         '-f',str(work/'compose.yaml'),'-f',str(work/'compose.qa.yaml')]
def client():
    op=urllib.request.build_opener(urllib.request.ProxyHandler({}),
          urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(work/'.secrets/qa-ca'))),
          urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def call(method,path,form=None):
        data=None if form is None else json.dumps(form).encode()
        req=urllib.request.Request(origin+'/api/v1'+path,data=data,method=method,
                headers={'Content-Type':'application/json','Origin':origin})
        try:
            with op.open(req,timeout=12) as res: return json.load(res)
        except urllib.error.HTTPError as err:
            raise RuntimeError(f'{method} {path.split("?")[0]}: {err.code}') from None
    return call

def exe(*args,stdin=None,ok=True,user=None,seconds=12):
    cmd=[*compose,'exec','-T',*(['-u',user] if user else []),'sshclient',*args]
    res=sp.run(cmd,input=stdin,text=True,capture_output=True,timeout=seconds)
    if ok and res.returncode:
        # Do not log private payloads, keys, application credentials or process environments.
        detail=''
        if args[0] in {'ssh','sshpass'}:
            trace=sp.run([*compose,'exec','-T','sshclient','cat','/run/lab-test/openssh.log'],
                         text=True,capture_output=True,timeout=5)
            # Emit only named states, not log text; useful for diagnosing a CI failure after teardown.
            samples=(trace.stdout+' '+res.stderr).lower()
            names={'connection refused':'sshd not ready','host key verification failed':'host key verification',
                   'not allowed because account is locked':'local lock','invalid user':'NSS not resolved',
                   'authorizedkeyscommand':'AuthorizedKeysCommand','pam: authentication failure':'PAM authentication',
                   'pam account configuration':'PAM account policy','pam_open_session':'PAM session',
                   'permission denied':'access denied','connection closed':'connection closed',
                   'accepted publickey':'public-key accepted','accepted password':'password accepted'}
            detail='; observed: '+(', '.join(v for k,v in names.items() if k in samples) or 'no known marker')
        raise AssertionError(f'fixture {args[0]} exited {res.returncode}{detail}')
    return res

def background(name, program):
    # Fixed internal commands, no user inputs. Runtime dir accessible only inside container.
    exe('sh','-ec',f'{program} >/run/lab-test/{name}.log 2>&1 </dev/null & echo $! >/run/lab-test/{name}.pid')
def wait(fn, why, secs=18):
    until=time.monotonic()+secs
    while time.monotonic()<until:
        if fn(): return
        time.sleep(.25)
    raise AssertionError(why)
def pass_case(title):
    print('PASS:',title,flush=True)

admin=client(); member=client(); stranger=client()
adminpw='Qa9!'+secrets.token_urlsafe(18)
pw='Q2a!'+secrets.token_urlsafe(18)
assert admin('GET','/setup')['initialized'] is False
admin('POST','/setup',dict(bootstrap_token=(work/'.secrets/bootstrap-token').read_text().strip(),
          username='qaowner',real_name='QA Owner',email='qaowner@example.invalid',password=adminpw))
admin('POST','/auth/login',dict(username='qaowner',password=adminpw))
dep=admin('POST','/admin/departments',{'name':'Synthetic SSH Lab'})['id']
host=admin('POST','/admin/resources',dict(name='Synthetic SSH Host',kind='server',department_ids=[dep],
        linux_home_template='/srv/qa-homes/{username}'))['id']
def user(name):
    return admin('POST','/admin/users',dict(username=name,real_name=name,email=name+'@example.invalid',
            password=pw,department_id=dep))
name='qasshmember'
u=user(name); outsider=user('qasshother'); uid,gid=u['uid_number'],u['gid_number']
group=admin('POST','/admin/groups',dict(name='FixtureUnixTeam',department_ids=[dep],posix_gid=43124))['id']
def grant(yes):
    admin('PUT',f'/admin/groups/{group}/grants',
          {'resource_ids':[host],'user_ids':[u['id']] if yes else []})
grant(True)
member('POST','/auth/login',dict(username=name,password=pw))
stranger('POST','/auth/login',dict(username=outsider['username'],password=pw))
token=admin('POST',f'/admin/resources/{host}/host-token',{})['token']
public=exe('python3','/opt/qa/host-setup.py',stdin=json.dumps({'token':token,'password':pw,'resource_id':host})).stdout.strip()
assert public.startswith('ssh-ed25519 ')
# Verify the analyzed, actually built backend negotiates both protocols on the
# authenticated endpoint. curl reads the synthetic secret through stdin.
assert len(token)==64 and all(c in "0123456789abcdef" for c in token)
for flag,wanted in (('--http2','2'),('--http1.1','1.1')):
    protocol=exe('curl','--silent','--show-error','--fail',flag,'--cacert','/etc/lab-test-ca.pem',
                  '--config','-','--output','/dev/null','--write-out','%{http_version}',
                  'https://web:8080/api/v1/host/grants',
                  stdin=f'header = "Authorization: Bearer {token}"\nheader = "Accept-Encoding: gzip, br"\n').stdout.strip()
    assert protocol==wanted,(flag,protocol)
pass_case('shared web TLS negotiates HTTP/2 and HTTP/1.1 with real authenticated requests')
member('POST','/me/ssh-keys',dict(label='disposable CI only',public_key=public))
def refresh():exe('/usr/libexec/lab-host-policy','refresh',user='10992:10992')
refresh()
home='/srv/qa-homes/'+name
passwd=exe('getent','passwd',name).stdout.rstrip().split(':')
assert passwd[0]==name and passwd[2:4]==list(map(str,[uid,gid])) and passwd[5]==home
assert not any(row.startswith(name+':') for row in exe('cat','/etc/passwd').stdout.splitlines())
assert set(map(int,exe('id','-G',name).stdout.split())) >= {gid,43124}
assert exe('test','!','-e',home).returncode==0
pass_case('ordinary NSS lookup on isolated host gives portal UID, primary and supplementary GIDs, server-specific home; no local account or home yet')

background('relay','/usr/local/bin/lab-login-forwarder')
wait(lambda:exe('test','-S','/run/lab-login-logs/events.sock',ok=False).returncode==0,'relay not ready')
exe('/usr/sbin/sshd','-t','-f','/run/lab-test/sshd_config')
background('openssh','/usr/sbin/sshd -D -e -f /run/lab-test/sshd_config')
wait(lambda:exe('test','-s','/run/lab-test/sshd.pid',ok=False).returncode==0,'isolated sshd not ready')
def ssh(method,command=None,ok=True,who=name,pty=False,stdin=None):
    iskey=method=='publickey'
    args=[] if iskey else ['sshpass','-f','/run/lab-test/password']
    args+=['ssh','-F','/dev/null',('-tt' if pty else '-T'),'-o','ConnectTimeout=4','-o','IdentitiesOnly=yes','-o','IdentityAgent=none',
           '-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile=/run/lab-test/known_hosts',
           '-o','NumberOfPasswordPrompts=1','-o','GlobalKnownHostsFile=/dev/null','-o','LogLevel=ERROR',
           '-o','PreferredAuthentications='+method,'-o','BatchMode='+('yes' if iskey else 'no'),
           '-i','/run/lab-test/client','-p','22222',who+'@127.0.0.1']
    if command is not None: args.append(command)
    return exe(*args,ok=ok,seconds=14,stdin=stdin)
details=ssh('publickey','id -u; id -g; id -G; pwd; stat -c "%u:%g:%a" "$HOME"; printf "kept" > "$HOME/qa-marker"').stdout.splitlines()
assert details[0:2]==list(map(str,[uid,gid])) and {gid,43124}<=set(map(int,details[2].split()))
assert details[3:]==[home,f'{uid}:{gid}:700']
pass_case('real key-authenticated sshd session traverses central PAM account check, creates the first home with correct ownership/mode')
assert ssh('password','cat "$HOME/qa-marker"').stdout=='kept'
pass_case('real password-authenticated SSH session traverses HTTPS PAM; previously initialized home persists')

def events(who, path):
    items=who('GET',path+'?filter.kind=session')['items']
    return [x for x in items if x['kind']=='session' and x['source']=='pam' and x['result']=='success'
            and x['resource_id']==host and x['user_id']==u['id'] and x['service']=='sshd'
            and x['source_ip']=='127.0.0.1' and x['resource_kind']=='server']
mine='/me/resource-login-logs'; management='/admin/resource-login-logs'
wait(lambda:any(x['occurrences']==2 for x in events(member,mine)),
     'did not receive two confirmed opened SSH sessions from relay',30)
assert stranger('GET',mine+'?filter.kind=session')['total']==0
def session_state(occurrences):
    views=(events(member,mine),events(admin,management),admin('GET','/admin/audit?filter.category=session')['items'])
    for view in views:
        assert len(view)==1, 'expected one merged session row'
        row=view[0]
        assert row['occurrences']==occurrences, 'unexpected session occurrence count'
        assert row['client']=='PAM/sshd' and row['source_ip']=='127.0.0.1' and row['region']=='本机'
    assert views[0][0]['id']==views[1][0]['id']
    return tuple(view[0]['id'] for view in views)

first_receipts=session_state(2)
for kind in ('authentication','authorization'):
    checks=member('GET',mine+'?filter.kind='+kind)['items']
    assert any(x['client']=='PAM/sshd' and x['source_ip']=='127.0.0.1' and x['service']=='sshd' for x in checks)
portal=admin('GET','/admin/audit?filter.category=portal')['items']
assert any(x['client'].startswith('Python-urllib/') and x['source_ip'] and x['region'] for x in portal if x.get('client'))
pass_case('two actual session-open receipts visible to self and scoped admin, absent for other member')

# Replace the home module, retaining its real stack control flag. If someone
# changes 'requisite' back to 'required', PAM still refuses the SSH session
# but executes the logger, and this case will catch the resulting false success.
refresh()
pam_policy='/etc/pam.d/sshd'
original_policy=exe('cat',pam_policy).stdout
policy_lines=original_policy.splitlines(keepends=True)
home_module=[i for i,line in enumerate(policy_lines) if line.split()[:1]==['session']
             and line.split()[2:3]==['pam_mkhomedir.so']]
assert len(home_module)==1
home_line=home_module[0]
control=policy_lines[home_line].split()[1]
policy_lines[home_line]=f'session {control} pam_deny.so\n'
def set_pam_policy(text):
    # Only inside the disposable SSH VM/container; the ephemeral shell policy is not host-mounted.
    exe('sh','-ec','umask 022; cat > /etc/pam.d/.lab-qa-next; mv -f /etc/pam.d/.lab-qa-next /etc/pam.d/sshd',stdin=text)
openssh_log='/run/lab-test/openssh.log'
offset=int(exe('stat','-c','%s',openssh_log).stdout)
try:
    set_pam_policy(''.join(policy_lines))
    denied=ssh('publickey','printf SHOULD_NOT_OPEN_SESSION',ok=False)
    assert denied.returncode!=0 and 'SHOULD_NOT_OPEN_SESSION' not in denied.stdout
    def confirmed_session_deny():
        recent=exe('tail','-c',f'+{offset+1}',openssh_log).stdout
        return 'Accepted publickey for '+name+' ' in recent and 'pam_open_session' in recent
    wait(confirmed_session_deny,'no evidence that the public key succeeded and PAM then refused session opening',5)
    # Keep the relay live long enough for any wrong success event or known
    # delivery retry to appear, without triggering a production poll.
    quiet_until=time.monotonic()+12
    while time.monotonic()<quiet_until:
        assert session_state(2)==first_receipts, 'PAM logged a success after session setup actually failed'
        time.sleep(.5)
    assert session_state(2)==first_receipts, 'PAM logged a delayed false success'
finally:
    set_pam_policy(original_policy)
assert ssh('publickey','printf RECOVERED').stdout=='RECOVERED'
wait(lambda:any(x['occurrences']==3 for x in events(member,mine)),
     'relay did not report the first good session after PAM policy restoration',20)
assert session_state(3)==first_receipts, 'session row IDs changed after PAM policy restoration'
pass_case('failed PAM session after valid key executed no remote command and wrote no success receipt; restored policy recorded the next successful session')

refresh()
exe('sh','-ec','kill "$(cat /run/lab-test/relay.pid)"')
wait(lambda:exe('sh','-c','! kill -0 "$(cat /run/lab-test/relay.pid)" 2>/dev/null',ok=False).returncode==0,
     'relay did not stop')
t0=time.monotonic()
assert ssh('publickey','printf ok').stdout=='ok'
elapsed=time.monotonic()-t0
assert elapsed<10, f'optional telemetry outage delayed login {elapsed:.2f}s'
pass_case(f'authorized SSH continues without telemetry listener ({elapsed:.2f}s); central authorization remains required')


# Seed one exact private spool record while the isolated relay is down; it
# represents a prior durable synthetic receipt, not a live user event.
fixture_id=secrets.token_hex(16)
spool='/var/lib/lab-login-logs'
recovered=json.dumps(dict(username=name,service='sshd',
    occurred_unix_ms=time.time_ns()//1_000_000,source_ip='127.0.0.1'))
exe('sh','-ec','dir="$1"; id="$2"; umask 077; '
    'test -d "$dir"; test ! -e "$dir/$id"; '
    'cat > "$dir/.$id.pending"; sync "$dir/.$id.pending"; '
    'ln "$dir/.$id.pending" "$dir/$id"; rm -- "$dir/.$id.pending"; sync "$dir"',
    'sh',spool,fixture_id,stdin=recovered)
background('relay','/usr/local/bin/lab-login-forwarder')
wait(lambda:any(x['occurrences']==4 for x in events(member,mine)),
     'startup scan did not deliver the existing private spool receipt',20)
assert session_state(4)==first_receipts
wait(lambda:exe('test','!','-e',spool+'/'+fixture_id,ok=False).returncode==0,
     'acknowledged startup receipt was not removed from the private spool',8)
assert session_state(4)==first_receipts
pass_case('relay restart delivers a previously synced synthetic spool receipt once and deletes it only on acknowledgement')

# The fixture's original success receipt assertions above remain unchanged.
# Actual native sshd/PAM -> PAM environment -> distro login profile, not a mock shell.
cfg_path='/etc/lab-resource-manager/host.json'
cfg=json.loads(exe('cat',cfg_path).stdout)
def tty_config(value):
    exe('sh','-ec','cat > /etc/lab-resource-manager/.qa-host; chmod 0644 /etc/lab-resource-manager/.qa-host; mv -f /etc/lab-resource-manager/.qa-host /etc/lab-resource-manager/host.json',stdin=json.dumps(value))
def markers(result):
    return [line.strip() for line in result.stdout.splitlines() if line.startswith('[MoePAM]')]
try:
    refresh()
    expected_home='[MoePAM] session: home setup passed; shell ready'
    login=ssh('password',pty=True,stdin='exit\n')
    import re
    lines=markers(login)
    assert len(lines)==3 and re.fullmatch(r'\[MoePAM\] authentication: OK \(primary, [0-9]{1,6} ms\)',lines[0]), lines
    assert re.fullmatch(r'\[MoePAM\] authorization: OK \(primary, [0-9]{1,6} ms\)',lines[1]) and lines[2]==expected_home
    pub=markers(ssh('publickey',pty=True,stdin='exit\n'))
    assert len(pub)==2 and pub[0].startswith('[MoePAM] authorization: OK (primary, ') and pub[1]==expected_home, pub
    for with_pty in (False,True):
        cmd=ssh('publickey','printf quiet',pty=with_pty)
        assert cmd.stdout=='quiet' and '[MoePAM]' not in cmd.stderr
    # Actual SFTP/subsystem and legacy SCP command protocol remain parseable.
    common=['-oBatchMode=yes','-oIdentitiesOnly=yes','-oIdentityAgent=none','-oStrictHostKeyChecking=yes',
            '-oUserKnownHostsFile=/run/lab-test/known_hosts','-oGlobalKnownHostsFile=/dev/null',
            '-oPort=22222','-i','/run/lab-test/client']
    sftp=exe('sftp','-q','-b','-',*common,name+'@127.0.0.1',stdin='get qa-marker /run/lab-test/sftp-marker\n')
    scp=exe('scp','-O','-q',*common,name+'@127.0.0.1:qa-marker','/run/lab-test/scp-marker')
    assert all('[MoePAM]' not in x.stdout+x.stderr for x in (sftp,scp))
    assert all(exe('cat','/run/lab-test/'+x+'-marker').stdout=='kept' for x in ('scp','sftp'))
    # Local refused primary, valid secondary; no synthetic endpoint body or URL is printed.
    tty_config(dict(cfg,endpoint=cfg['endpoint'].replace(':8080',':1'),fallback_endpoints=[cfg['endpoint']]))
    fallback=markers(ssh('publickey',pty=True,stdin='exit\n'))
    assert len(fallback)==3 and fallback[0]=='[MoePAM] authorization: primary network; trying backup 1'
    assert re.fullmatch(r'\[MoePAM\] authorization: OK \(backup1, [0-9]{1,6} ms\)',fallback[1]) and fallback[2]==expected_home
    tty_config(dict(cfg,tty_diagnostics=False))
    assert not markers(ssh('password',pty=True,stdin='exit\n'))
finally:
    tty_config(cfg)
refresh()
pass_case('interactive SSH password/key, actual failover, opt-out; no diagnostic bytes in noninteractive, forced-PTY command, SFTP or SCP')
if os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("GITHUB_EVENT_NAME") == "pull_request":
    # Existing synthetic local host/user only; central account policy still governs each login.
    policy=f"/admin/users/{u['id']}/password-policy"
    assert admin("GET",policy)["policy_authority"]=="local"
    admin("PUT",policy,{"password_force_change":True,"password_age_override_days":None})
    assert member("GET","/me")["password_change_required"] is True
    for method in ("publickey","password"):
        assert ssh(method,"id -u",ok=False).returncode!=0
    next_pw="Aa9!"+secrets.token_urlsafe(18)
    assert member("POST","/me/password",{"current_password":pw,"new_password":next_pw})["ok"]
    member("POST","/auth/login",{"username":name,"password":next_pw})
    # Only update the disposable qa container's existing fixture password file.
    exe("sh","-ec","umask 077; cat > /run/lab-test/password",stdin=next_pw+"\n")
    pw=next_pw
    refresh()
    assert ssh("password","id -u").stdout.strip()==str(uid)
    pass_case("local password policy uses authoritative PAM account state; verified owner change restores ordinary SSH")

# Do not refresh NSS lease yet: auth/account must deny even while the same UID is locally resolvable.
grant(False)
assert exe('getent','passwd',name,ok=False).returncode==0,'cached identity expired before revoke case'
for method in ('publickey','password'):
    denied=ssh(method,'printf SHOULD_NOT_RUN',ok=False)
    assert denied.returncode!=0 and 'SHOULD_NOT_RUN' not in denied.stdout, f'{method} wrongly admitted revoked member'
refresh()
assert exe('getent','passwd',name,ok=False).returncode==2
assert exe('getent','passwd',outsider['username'],ok=False).returncode==2
pass_case('revoked SSH key and password denied despite still-cached identity; refresh removes identity and outsider never resolves')
