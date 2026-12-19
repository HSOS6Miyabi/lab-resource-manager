"""Link the portal to verified Keycloak clients and directory identities."""
from synology_sso import authenticate, call, root, secret, reconcile, register, api
import os
import json
import subprocess
import urllib.request as http
from pathlib import Path
from urllib.parse import urlsplit

origin=os.environ['PUBLIC_ORIGIN']
issuer=os.environ['LAB_SSO_ORIGIN']+'/realms/lab'
portal='http://127.0.0.1:'+os.environ['LAB_HTTP_PORT']+'/api/v1'
headers={'Host':urlsplit(origin).netloc,'Origin':origin,'Content-Type':'application/json'}

def request(path,body=None,method=None):
    data=json.dumps(body).encode() if body else None
    with api.open(http.Request(portal+path,data,headers,method=method),timeout=15) as response:
        if 'Set-Cookie' in response.headers:
            headers['Cookie']=response.headers['Set-Cookie'].split(';')[0]
        return json.load(response)

def configure():
    request('/auth/login',{'username':'labadmin','password':secret('portal-admin')})
    config=request('/admin/sso/config')
    client='lab-portal'
    if config.get('issuer') not in ('',issuer) or config.get('client_id') not in ('',client):
        raise ValueError('Portal already configured for a different provider')
    path=root+'/clients'
    lookup=path+'?clientId='+client
    if not call(lookup):
        call(path,dict(clientId=client,name='Lab Resource Manager',protocol='openid-connect',
                       redirectUris=[origin+'/api/v1/auth/oidc/callback'],publicClient=False,
                       standardFlowEnabled=True,directAccessGrantsEnabled=False,implicitFlowEnabled=False,
                       attributes={'pkce.code.challenge.method':'S256','id.token.signed.response.alg':'RS256'}))
    item,=call(lookup)
    if item['redirectUris']!=[origin+'/api/v1/auth/oidc/callback']:
        raise ValueError('Unexpected portal callback')
    if not config['enabled']:
        pw=call(path+'/'+item['id']+'/client-secret')['value']
        request('/admin/sso/config',dict(issuer=issuer,enabled=True,client_id=client,client_secret=pw),'PUT')
    print('Portal provider enabled:',request('/admin/sso/config')['enabled'])

def publish(rows,links):
    register(rows)
    def quote(data):
        return "'"+json.dumps(data,ensure_ascii=False).replace("'","''")+"'::jsonb"
    apps=[dict(name=n,url='https://'+urlsplit(u).netloc+'/',description=c['AppType'],
               instructions=u) for n,i,u,c,d in rows]
    subjects=[dict(uid_number=u,subject=s) for u,s in links]
    imported=[dict(name=n,client_id=i,callback_url=u,protocol=c['AppType'].lower())
              for n,i,u,c,d in rows]
    sql=f"""
BEGIN;
SET LOCAL ROLE lab_app;
SET LOCAL standard_conforming_strings=on;
LOCK TABLE resources,oidc_subject_link IN SHARE ROW EXCLUSIVE MODE;
CREATE TEMP TABLE clients ON COMMIT DROP AS
SELECT * FROM jsonb_to_recordset({quote(apps)}) AS a(name text,url text,description text,instructions text);
INSERT INTO resources(kind,name,url,description,instructions)
SELECT 'application',c.* FROM clients c WHERE NOT EXISTS(SELECT FROM resources r WHERE r.kind='application' AND r.name=c.name);
CREATE TEMP TABLE verified_clients ON COMMIT DROP AS
SELECT r.id AS resource_id,p.issuer,c.protocol,c.client_id,c.callback_url,c.protocol='oidc' AS secret_verified
FROM jsonb_to_recordset({quote(imported)}) AS c(name text,client_id text,callback_url text,protocol text)
JOIN resources r ON r.kind='application' AND r.name=c.name
CROSS JOIN oidc_provider p WHERE p.enabled AND p.issuer='{issuer.replace("'","''")}';
INSERT INTO sso_imported_client AS saved(resource_id,issuer,protocol,client_id,callback_url,secret_verified)
TABLE verified_clients ON CONFLICT(resource_id,issuer) DO UPDATE SET verified_at=now()
WHERE (saved.protocol,saved.client_id,saved.callback_url,saved.secret_verified)=
      (excluded.protocol,excluded.client_id,excluded.callback_url,excluded.secret_verified);
CREATE TEMP TABLE links ON COMMIT DROP AS
SELECT p.issuer,l.subject,u.id AS user_id
FROM jsonb_to_recordset({quote(subjects)}) AS l(uid_number bigint,subject text)
JOIN users u USING(uid_number) CROSS JOIN oidc_provider p
WHERE u.migrated AND u.directory_managed AND p.enabled AND p.issuer='{issuer.replace("'","''")}';
INSERT INTO oidc_subject_link(issuer,subject,user_id) TABLE links ON CONFLICT DO NOTHING;
DO $$ BEGIN
IF (SELECT count(*) FROM links)<>{len(links)} OR EXISTS(TABLE links EXCEPT SELECT issuer,subject,user_id FROM oidc_subject_link)
OR (SELECT count(*) FROM verified_clients)<>{len(imported)}
OR EXISTS(TABLE verified_clients EXCEPT SELECT resource_id,issuer,protocol,client_id,callback_url,secret_verified FROM sso_imported_client)
OR EXISTS(TABLE clients EXCEPT SELECT name,url,description,instructions FROM resources WHERE kind='application')
THEN RAISE EXCEPTION 'Portal mapping mismatch'; END IF;
END $$;
COMMIT;
"""
    subprocess.run(['docker','exec','-i','-u','postgres',os.getenv('LAB_PG_CONTAINER','pgsql'),'psql','-X','-v',
                    'ON_ERROR_STOP=1','-d','lab'],input=sql.encode(),check=True)

if __name__=='__main__':
    authenticate()
    rows=json.loads(Path('backup/registrations.json').read_text())
    links=reconcile()
    configure()
    publish(rows,links)
