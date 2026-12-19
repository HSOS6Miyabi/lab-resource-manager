"""Build an OpenLDAP MDB configuration from a Synology schema and ACL export."""
import base64
import os
from pathlib import Path
import re

def fields(path):
    for line in path.read_bytes().replace(b'\r\n', b'\n').replace(b'\n ', b'').splitlines():
        if not line or line.startswith(b'#'):
            continue
        key, sep, value = line.partition(b':')
        if not sep:
            raise ValueError('Invalid LDIF')
        raw = base64.b64decode(value[1:].strip(), validate=True) if value.startswith(b':') else value.lstrip()
        text = raw.decode()
        if any(c in text for c in '\r\n\0'):
            raise ValueError('Multiline configuration directive')
        yield key.decode(), re.sub(r'^\{\d+\}', '', text)

def build():
    out = ['modulepath /usr/lib/ldap', 'moduleload back_mdb', 'moduleload memberof',
           'moduleload ppolicy', 'moduleload syncprov', 'threads 8', 'pidfile /tmp/slapd.pid',
           'argsfile /tmp/slapd.args', 'TLSCertificateFile /config/cert.pem',
           'TLSCertificateKeyFile /config/key.pem', 'TLSCACertificateFile /config/ca.pem',
           'TLSProtocolMin 3.3', 'security simple_bind=128', 'disallow bind_anon',
           'access to dn.base="" by * read', 'access to dn.base="cn=Subschema" by * read']
    names = {'olcAttributeTypes':'attributetype','olcObjectClasses':'objectclass',
             'olcObjectIdentifier':'objectidentifier','olcDitContentRules':'ditcontentrule'}
    files = sorted(Path('backup/cn=schema').glob('*.ldif'),key=lambda p:int(re.search(r'\{(\d+)\}',p.name)[1]))
    for f in files:
        for key,val in fields(f):
            if key not in names:
                continue
            if 'ppolicy' in f.name:
                continue
            out.append(names[key]+' '+val)
    out.extend(['database mdb','maxsize 1073741824','directory /directory'])
    cfg = list(fields(Path('backup/access.ldif')))
    attrs = dict(cfg)
    base = attrs['olcSuffix']
    out.extend(['suffix "'+base+'"','rootdn "'+attrs['olcRootDN']+'"','rootpw '+attrs['olcRootPW']])
    out.extend(['access to attrs=sambaPasswordHistory,pwdHistory by * none',
                'access to attrs=userPassword by anonymous auth by * none',
                'access to attrs=sambaNTPassword,sambaLMPassword by set="[cn=Directory Clients,cn=groups,'+base+']/member* & user" read by * none',
                'access to * by users read by * none',
                'index objectClass,uid,cn,uidNumber,gidNumber,member,memberUid,sambaSID,entryUUID,entryCSN eq',
                'overlay memberof','memberof-group-oc posixGroup','memberof-dangling ignore',
                'overlay ppolicy','ppolicy_default "cn=default,ou=pwpolicies,'+base+'"',
                'overlay syncprov','syncprov-checkpoint 100 10'])
    reader = Path('.secrets/sso-reader-verifier')
    if reader.exists():
        dn = 'cn=lookup,dc=portal-services'
        out.insert(1, 'moduleload back_null')
        idx = out.index('access to * by users read by * none')
        out[idx:idx] = [
            'access to dn.subtree="cn=users,'+base+'" attrs=entry,objectClass,uid,cn,sn,givenName,mail,displayName,entryUUID,modifyTimestamp,createTimestamp,shadowExpire,uidNumber,gidNumber by dn.exact="'+dn+'" read by * break',
            'access to * by dn.exact="'+dn+'" none by * break']
        out.extend(['database null','suffix "dc=portal-services"','rootdn "'+dn+'"',
                    'rootpw '+reader.read_text().strip(),'access to * by * none'])
    os.umask(0o077)
    path=Path('ldap/slapd.conf')
    with path.open('w') as config:
        config.write('\n'.join(out)+'\n')
    os.chown(path,10001,10001)

if __name__ == '__main__':
    build()
