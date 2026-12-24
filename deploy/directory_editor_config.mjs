import {existsSync, readFileSync} from "node:fs";
import {randomBytes} from "node:crypto";
import {resolve} from "node:path";
import {execFileSync} from "node:child_process";
import {directive, save} from "./ldif.mjs";

const key = resolve(".secrets/directory-editor");
if (!existsSync(key)) save(key, randomBytes(48).toString("base64url"), true);
const verifier = directive(execFileSync("docker", [
  "run", "--rm", "--network", "none", "--entrypoint", "/usr/sbin/slappasswd",
  "-v", key + ":/run/editor:ro", "kenvix/lab-resource-manager:latest", "-T", "/run/editor"
], {encoding: "utf8"}).trim());
let cfg = readFileSync("ldap/slapd.conf", "utf8");
const base = directive(/^suffix "([^"]+)"/m.exec(cfg)?.[1]);
const dn = "cn=editor,dc=directory-editor";
function insert(marker, text) {
  if (!cfg.includes(marker)) throw Error("Missing configuration directive " + marker);
  cfg = cfg.replace(marker, () => text);
}
cfg = "localSSF 128\n" + cfg;
insert("moduleload back_mdb", "moduleload back_mdb\nmoduleload smbk5pwd\nmoduleload argon2\npassword-hash {ARGON2}");
insert("database mdb", `attributetype ( 1.3.6.1.4.1.24552.500.1.1.1.13 NAME 'sshPublicKey' DESC 'OpenSSH public key' EQUALITY octetStringMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.40 )
objectclass ( 1.3.6.1.4.1.24552.500.1.1.2.0 NAME 'ldapPublicKey' SUP top AUXILIARY MAY ( sshPublicKey $ uid ) )
database mdb`);
insert("access to attrs=sambaPasswordHistory", `access to dn.exact="uid=root,cn=users,${base}" by dn.exact="${dn}" none by * break
access to dn.exact="uid=dsm-reader,cn=users,${base}" by dn.exact="${dn}" none by * break
access to dn.exact="cn=users,${base}" attrs=children by dn.exact="${dn}" =az by * break
access to dn.one="cn=users,${base}" attrs=entry by dn.exact="${dn}" =azrscdx by * break
access to dn.one="cn=users,${base}" attrs=userPassword by dn.exact="${dn}" =w by self =wx by * break
access to dn.one="cn=users,${base}" attrs=jpegPhoto,uidNumber,gidNumber,homeDirectory,loginShell,gecos,sambaSID,sambaPrimaryGroupSID,sambaHomePath,sshPublicKey,objectClass,displayName,sn,givenName,telephoneNumber,mobile,title,postalAddress,employeeNumber,mail,shadowExpire,sambaAcctFlags,departmentNumber,employeeType,description,homePhone,apple-birthday,sambaHomeDrive,sambaProfilePath,sambaLogonScript,shadowMin,shadowMax,shadowWarning,shadowInactive by dn.exact="${dn}" write by * break
access to dn.one="cn=users,${base}" attrs=memberOf,apple-generateduid,authAuthority,sambaAcctFlags,sambaPwdLastSet,sambaPwdCanChange,sambaPwdMustChange,sambaLogonTime,sambaLogoffTime,sambaKickoffTime,shadowExpire,shadowLastChange,shadowFlag,pwdChangedTime,pwdAccountLockedTime,pwdPolicySubentry,createTimestamp,modifyTimestamp by dn.exact="${dn}" read by * break
access to dn.one="ou=groups,${base}" attrs=gidNumber,sambaSID,sambaGroupType,description,displayName,objectClass by dn.exact="${dn}" write by * break
access to dn.one="cn=groups,${base}" attrs=gidNumber,sambaSID,sambaGroupType,description,displayName,objectClass by dn.exact="${dn}" write by * break
access to dn.one="cn=groups,${base}" attrs=member,memberUid by dn.exact="${dn}" read by * break
access to dn.subtree="${base}" attrs=entry,objectClass,uid,cn,entryUUID,entryCSN,sambaSID,sambaPrimaryGroupSID,uidNumber,gidNumber by dn.exact="${dn}" read by * break
access to * by dn.exact="${dn}" none by * break
` + "access to attrs=sambaPasswordHistory");
insert("overlay syncprov", "overlay smbk5pwd\nsmbk5pwd-enable samba\nsmbk5pwd-enable shadow\noverlay syncprov");
cfg += '\ndatabase null\nsuffix "dc=directory-editor"\nrootdn "' + dn + '"\nrootpw ' + verifier + '\naccess to * by * none\n';
save("ldap/editor.conf", cfg);
