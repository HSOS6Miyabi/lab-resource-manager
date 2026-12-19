"""Bind portal application records to immutable Keycloak client UUIDs."""
from synology_sso import authenticate, call, root, headers, api, base
from pathlib import Path
from urllib.parse import urlencode
import json, os, secrets, subprocess, uuid

def sql(query):
    return subprocess.check_output(['docker','exec','-i','-u','postgres','pgsql','psql',
        '-XqAt','-v','ON_ERROR_STOP=1','-d','lab'],input=query.encode()).decode().strip()

def lookup(name):
    return call(root+'/clients?'+urlencode({'clientId':name}))

def setup():
    authenticate()
    rows=json.loads(sql("SELECT json_agg(c) FROM sso_imported_client c JOIN oidc_provider p ON p.issuer=c.issuer AND p.id=1"))
    links=[]
    for row in rows:
        entry,=lookup(row['client_id'])
        uid=str(uuid.UUID(entry['id']))
        protocol='saml' if row['protocol']=='saml' else 'openid-connect'
        if entry['protocol']!=protocol or entry.get('serviceAccountsEnabled') or entry.get('publicClient') or entry['clientId']!=row['client_id']:
            raise ValueError('Unexpected client type')
        if row.get('provider_uuid') not in (None,uid):
            raise ValueError('Client UUID changed')
        links.append((int(row['resource_id']),uid))
    name='lab-client-manager'
    key=Path('.secrets/client-manager')
    if not lookup(name):
        if not key.exists():
            with key.open('x') as f:
                os.fchmod(f.fileno(),0o400)
                f.write(secrets.token_urlsafe(48))
                os.fchown(f.fileno(),10001,10001)
        call(root+'/clients',dict(clientId=name,enabled=True,secret=key.read_text(),protocol='openid-connect',
            clientAuthenticatorType='client-secret',publicClient=False,serviceAccountsEnabled=True,
            standardFlowEnabled=False,directAccessGrantsEnabled=False,implicitFlowEnabled=False,fullScopeAllowed=False))
    manager,=lookup(name)
    mid=manager['id']
    if not key.exists() or not secrets.compare_digest(key.read_text(),call(root+'/clients/'+mid+'/client-secret')['value']):
        raise ValueError('Unexpected management account')
    service=call(root+'/clients/'+mid+'/service-account-user')['id']
    realm,=lookup('realm-management')
    rid=realm['id']
    role=call(root+'/clients/'+rid+'/roles/manage-clients')
    for route in ('/users/'+service+'/role-mappings/clients/','/clients/'+mid+'/scope-mappings/clients/'):
        if not any(r['id']==role['id'] for r in call(root+route+rid)):
            call(root+route+rid,[role])
    scope=next(s for s in call(root+'/client-scopes') if s['name']=='kc-admin-api')
    defaults=root+'/clients/'+mid+'/default-client-scopes'
    if not any(s['id']==scope['id'] for s in call(defaults)):
        call(defaults+'/'+scope['id'],None,'PUT')
    headers.clear()
    token=call('/realms/lab/protocol/openid-connect/token',urlencode(dict(grant_type='client_credentials',
        client_id=name,client_secret=key.read_text())).encode())
    headers['Authorization']='Bearer '+token['access_token']
    for _,uid in links:
        if call(root+'/clients/'+uid)['id']!=uid: raise ValueError('Unexpected UUID')
    values=','.join("(%d,'%s')"%item for item in links)
    count=sql("""BEGIN;
    ALTER TABLE sso_imported_client ADD COLUMN IF NOT EXISTS provider_uuid text;
    CREATE UNIQUE INDEX IF NOT EXISTS sso_client_provider_id ON sso_imported_client(issuer,provider_uuid);
    WITH changed AS (UPDATE sso_imported_client c SET provider_uuid=v.uid FROM (VALUES """+values+""") v(id,uid)
    WHERE c.resource_id=v.id AND c.issuer=(SELECT issuer FROM oidc_provider WHERE id=1)
    AND (c.provider_uuid IS NULL OR c.provider_uuid=v.uid) RETURNING 1) SELECT count(*) FROM changed;
    COMMIT;""")
    if int(count)!=len(links):raise ValueError('Concurrent change')
    print('Bound clients:', count)
if __name__=='__main__': setup()
