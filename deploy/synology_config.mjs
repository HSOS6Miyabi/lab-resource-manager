import {existsSync, readFileSync, readdirSync} from "node:fs";
import {decode, directive, records, save} from "./ldif.mjs";

function* fields(path) {
  for (const row of records(path)) {
    for (const [key, bytes] of row) yield [key, directive(decode(bytes)).replace(/^\{\d+\}/, "")];
  }
}

const out = [
  "modulepath /usr/lib/ldap", "moduleload back_null", "moduleload back_mdb", "moduleload memberof",
  "moduleload ppolicy", "moduleload syncprov", "threads 8", "pidfile /tmp/slapd.pid",
  "argsfile /tmp/slapd.args", "TLSCertificateFile /config/cert.pem", "TLSCertificateKeyFile /config/key.pem",
  "TLSCACertificateFile /config/ca.pem", "TLSProtocolMin 3.3", "security simple_bind=128",
  "disallow bind_anon", 'access to dn.base="" by * read', 'access to dn.base="cn=Subschema" by * read'
];
const names = new Map([
  ["olcAttributeTypes", "attributetype"], ["olcObjectClasses", "objectclass"],
  ["olcObjectIdentifier", "objectidentifier"], ["olcDitContentRules", "ditcontentrule"]
]);
const directory = "backup/cn=schema";
const schemas = readdirSync(directory).filter(f => f.endsWith(".ldif") && !f.includes("ppolicy"))
  .map(f => [Number(/\{(\d+)\}/.exec(f)[1]), f]).sort(([a], [b]) => a - b);
for (const [, file] of schemas) {
  for (const [key, value] of fields(directory + "/" + file)) {
    if (names.has(key)) out.push(names.get(key) + " " + value);
  }
}

const attrs = new Map(fields("backup/access.ldif"));
const base = directive(attrs.get("olcSuffix"));
out.push("database mdb", "maxsize 1073741824", "directory /directory",
  'suffix "' + base + '"', 'rootdn "' + directive(attrs.get("olcRootDN")) + '"',
  "rootpw " + directive(attrs.get("olcRootPW")),
  "access to attrs=sambaPasswordHistory,pwdHistory by * none",
  "access to attrs=userPassword by anonymous auth by * none",
  'access to attrs=sambaNTPassword,sambaLMPassword by set="[cn=Directory Clients,cn=groups,' + base + ']/member* & user" read by * none');
const reader = ".secrets/sso-reader-verifier";
const dn = "cn=lookup,dc=portal-services";
if (existsSync(reader)) {
  out.push('access to dn.subtree="cn=users,' + base + '" attrs=entry,objectClass,uid,cn,sn,givenName,mail,displayName,entryUUID,modifyTimestamp,createTimestamp,shadowExpire,uidNumber,gidNumber by dn.exact="' + dn + '" read by * break',
    'access to * by dn.exact="' + dn + '" none by * break');
}
out.push("access to * by users read by * none",
  "index objectClass,uid,cn,uidNumber,gidNumber,member,memberUid,sambaSID,entryUUID,entryCSN eq",
  "overlay memberof", "memberof-group-oc posixGroup", "memberof-dangling ignore",
  "overlay ppolicy", 'ppolicy_default "cn=default,ou=pwpolicies,' + base + '"',
  "overlay syncprov", "syncprov-checkpoint 100 10");
if (existsSync(reader)) {
  out.push("database null", 'suffix "dc=portal-services"', 'rootdn "' + dn + '"',
    "rootpw " + directive(readFileSync(reader, "utf8").trim()), "access to * by * none");
}
save("ldap/slapd.conf", out.join("\n") + "\n");
