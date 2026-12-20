"""Generate the delegated directory editor configuration from the installed directory."""
from pathlib import Path
import os, secrets, subprocess, re
os.umask(0o077)
key=Path('.secrets/directory-editor')
if not key.exists():
    with key.open("x") as f:
        f.write(secrets.token_urlsafe(48))
        os.fchown(f.fileno(),10001,10001)
        os.fchmod(f.fileno(),0o400)
verifier=subprocess.check_output(['docker','run','--network','none','--entrypoint','/usr/sbin/slappasswd',
    '-v',str(key.resolve())+':/run/editor:ro','kenvix/lab-resource-manager:latest','-T','/run/editor']).decode().strip()
cfg=Path('ldap/slapd.conf').read_text()
base=re.search(r'^suffix "([^"]+)"',cfg,re.M)[1]
dn="cn=editor,dc=directory-editor"
cfg='localSSF 128\n'+cfg
cfg=cfg.replace('moduleload back_mdb','moduleload back_mdb\nmoduleload smbk5pwd\nmoduleload argon2\npassword-hash {ARGON2}',1)
cfg=cfg.replace('database mdb',"""attributetype ( 1.3.6.1.4.1.24552.500.1.1.1.13 NAME 'sshPublicKey' DESC 'OpenSSH public key' EQUALITY octetStringMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.40 )
objectclass ( 1.3.6.1.4.1.24552.500.1.1.2.0 NAME 'ldapPublicKey' SUP top AUXILIARY MAY ( sshPublicKey $ uid ) )
database mdb""",1)
acl=f"""access to dn.exact="uid=root,cn=users,{base}" by dn.exact="{dn}" none by * break
access to dn.exact="uid=dsm-reader,cn=users,{base}" by dn.exact="{dn}" none by * break
access to dn.exact="cn=users,{base}" attrs=children by dn.exact="{dn}" =az by * break
access to dn.one="cn=users,{base}" attrs=entry by dn.exact="{dn}" =azrscdx by * break
access to dn.one="cn=users,{base}" attrs=userPassword by dn.exact="{dn}" =w by self =wx by * break
access to dn.one="cn=users,{base}" attrs=jpegPhoto,uidNumber,gidNumber,homeDirectory,loginShell,gecos,sambaSID,sambaPrimaryGroupSID,sambaHomePath,sshPublicKey,objectClass,displayName,sn,givenName,telephoneNumber,mobile,title,postalAddress,employeeNumber,mail,shadowExpire,sambaAcctFlags,departmentNumber,employeeType,description,homePhone,apple-birthday,sambaHomeDrive,sambaProfilePath,sambaLogonScript,shadowMin,shadowMax,shadowWarning,shadowInactive by dn.exact="{dn}" write by * break
access to dn.one="cn=users,{base}" attrs=memberOf,apple-generateduid,authAuthority,sambaAcctFlags,sambaPwdLastSet,sambaPwdCanChange,sambaPwdMustChange,sambaLogonTime,sambaLogoffTime,sambaKickoffTime,shadowExpire,shadowLastChange,shadowFlag,pwdChangedTime,pwdAccountLockedTime,pwdPolicySubentry,createTimestamp,modifyTimestamp by dn.exact="{dn}" read by * break
access to dn.one="ou=groups,{base}" attrs=gidNumber,sambaSID,sambaGroupType,description,displayName,objectClass by dn.exact="{dn}" write by * break
access to dn.one="cn=groups,{base}" attrs=gidNumber,sambaSID,sambaGroupType,description,displayName,objectClass by dn.exact="{dn}" write by * break
access to dn.one="cn=groups,{base}" attrs=member,memberUid by dn.exact="{dn}" read by * break
access to dn.subtree="{base}" attrs=entry,objectClass,uid,cn,entryUUID,entryCSN,sambaSID,sambaPrimaryGroupSID,uidNumber,gidNumber by dn.exact="{dn}" read by * break
access to * by dn.exact="{dn}" none by * break
"""
cfg=cfg.replace('access to attrs=sambaPasswordHistory',acl+'access to attrs=sambaPasswordHistory',1)
cfg=cfg.replace('overlay syncprov','overlay smbk5pwd\nsmbk5pwd-enable samba\nsmbk5pwd-enable shadow\noverlay syncprov',1)
cfg+=f'\ndatabase null\nsuffix "dc=directory-editor"\nrootdn "{dn}"\nrootpw {verifier}\naccess to * by * none\n'
p=Path('ldap/editor.conf')
p.write_text(cfg)
os.chown(p,10001,10001)
os.chmod(p,0o400)
