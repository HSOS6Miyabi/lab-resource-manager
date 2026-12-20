"""Only executed inside the disposable openssh fixture container. Receives synthetic secrets on stdin."""
import json, os, subprocess, sys
from pathlib import Path

assert Path('/.dockerenv').is_file() and os.geteuid() == 0
umask = os.umask(0o077)
cfg=Path('/etc/lab-resource-manager')
q=Path('/run/lab-test')
cfg.mkdir(mode=0o755); cfg.chmod(0o755)
q.mkdir(mode=0o700)
for directory, mode, owner in [('/run/lab-resource-manager',0o750,10992),
                                ('/run/lab-resource-manager-nss',0o755,10992),
                                ('/run/lab-login-logs',0o700,0),('/var/lib/lab-login-logs',0o700,0),
                                ('/run/sshd',0o755,0),('/srv/qa-homes',0o755,0)]:
    p=Path(directory);p.mkdir(parents=True,exist_ok=True);p.chmod(mode);os.chown(p,owner,owner)
received=json.load(sys.stdin)
def write(path, contents, perm, uid=0):
    path.write_text(contents);os.chown(path,uid,uid);path.chmod(perm)
write(cfg/'sync.token',received['token'],0o400,10992)
write(cfg/'pam.token',received['token'],0o400)
write(q/'password',received['password']+'\n',0o400)
write(cfg/'ca.pem',Path('/etc/lab-test-ca.pem').read_text(),0o644)
write(cfg/'host.json',json.dumps({
    'endpoint':'https://web:8080/api/v1/host/grants','ca_file':str(cfg/'ca.pem'),
    'resource_id':received['resource_id'],'token_file':str(cfg/'sync.token'),
    'pam_token_file':str(cfg/'pam.token'),'pam_service':'sshd','pam_https_enabled':True,
    'nss_cache_writer_uid':10992,'home_roots':['/srv/qa-homes']
}),0o644)
for key in ['server','client']:
    subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',q/key],check=True)
write(q/'known_hosts','[127.0.0.1]:22222 '+(q/'server.pub').read_text(),0o600)
write(q/'sshd_config',f'''ListenAddress 127.0.0.1
Port 22222
HostKey {q}/server
PidFile {q}/sshd.pid
UsePAM yes
PasswordAuthentication yes
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitRootLogin no
AuthorizedKeysFile none
AuthorizedKeysCommand /usr/libexec/lab-host-policy keys %u
AuthorizedKeysCommandUser lab-policy
Subsystem sftp internal-sftp
DisableForwarding yes
PrintMotd no
UseDNS no
LogLevel INFO
''',0o600)
print((q/'client.pub').read_text().strip())
