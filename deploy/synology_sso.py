"""Migrate DSM SSO registrations to a dedicated Keycloak realm."""
import json
import os
import urllib.request as http
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit, quote
from pathlib import Path

api = http.build_opener(http.ProxyHandler({}))
base = 'http://127.0.0.1:' + os.getenv('LAB_SSO_PORT','18447')
realm = 'lab'
root = '/admin/realms/' + realm
headers = {}
def secret(name):
    return Path('.secrets',name).read_text().strip()

def call(path, data=None, method=None):
    args = dict(headers=headers.copy(), method=method)
    if data is not None:
        args['data'] = data if isinstance(data,bytes) else json.dumps(data).encode()
        args['headers']['Content-Type'] = 'application/x-www-form-urlencoded' if isinstance(data,bytes) else 'application/json'
    try:
        with api.open(http.Request(base+path, **args),timeout=60) as response:
            raw=response.read()
            return json.loads(raw) if raw else None
    except HTTPError as e:
        print('Keycloak HTTP',e.code,path.split('?')[0])
        raise SystemExit(1)

def authenticate():
    body=urlencode(dict(client_id='admin-cli',grant_type='password',username='bootstrap-admin',
                        password=secret('sso-admin'))).encode()
    headers['Authorization']='Bearer '+call('/realms/master/protocol/openid-connect/token',body)['access_token']

def ldap_provider():
    if realm not in [r['realm'] for r in call('/admin/realms')]:
        call('/admin/realms', dict(realm=realm,enabled=True,registrationAllowed=False,loginWithEmailAllowed=False,
             duplicateEmailsAllowed=True,resetPasswordAllowed=False,bruteForceProtected=True,sslRequired='external'))
    rid=call(root)['id']
    components=root+'/components'
    def find(parent,name):
        return next((x for x in call(components+'?parent='+quote(parent)) if x['name']==name),None)
    def component(parent,name,provider,kind,config):
        item=find(parent,name)
        if not item:
            call(components,dict(name=name,parentId=parent,providerId=provider,providerType=kind,
                                config={k:[v] for k,v in config.items()}))
            item=find(parent,name)
        if not item or item['providerId']!=provider:
            raise ValueError('Unexpected component')
        return item['id']
    cfg={'enabled':'true','priority':'0','vendor':'other','connectionUrl':os.environ['LAB_IDENTITY_TARGET_URI'],
         'usersDn':os.environ['LAB_IDENTITY_USERS_DN'],'bindDn':'cn=lookup,dc=portal-services',
         'bindCredential':secret('sso-reader'),'authType':'simple','editMode':'READ_ONLY','importEnabled':'true',
         'syncRegistrations':'false','usernameLDAPAttribute':'uid','rdnLDAPAttribute':'uid',
         'uuidLDAPAttribute':'entryUUID','userObjectClasses':'inetOrgPerson,posixAccount',
         'searchScope':'1','pagination':'true','connectionPooling':'true','useTruststoreSpi':'always',
         'fullSyncPeriod':'-1','changedSyncPeriod':'-1','cachePolicy':'NO_CACHE','trustEmail':'false'}
    pid=component(rid,'Lab Directory','ldap','org.keycloak.storage.UserStorageProvider',cfg)
    for attr,source in [('uidNumber','uidNumber'),('directoryUsername','uid')]:
        component(pid,attr,'user-attribute-ldap-mapper','org.keycloak.storage.ldap.mappers.LDAPStorageMapper',
                  {'ldap.attribute':source,'user.model.attribute':attr,'read.only':'true',
                   'always.read.value.from.ldap':'true','is.mandatory.in.ldap':'false'})
    result=call(root+'/user-storage/'+pid+'/sync?action=triggerFullSync',{},'POST')
    print('LDAP sync', {k:result.get(k) for k in ('added','updated','failed','removed')})
    return pid


def reconcile():
    import subprocess
    sql="""SELECT json_agg(json_build_object('uid',uid_number,'name',username,'active',
           state='active' AND (expires_on IS NULL OR expires_on>=current_date)))
           FROM users WHERE migrated AND directory_managed"""
    records=json.loads(subprocess.check_output(['docker','exec','-u','postgres',os.getenv('LAB_PG_CONTAINER','pgsql'),
                                               'psql','-XAt','-d','lab','-c',sql]))
    accounts={str(r['uid']):r for r in records}
    users=call(root+'/users?max=1000')
    linked=[]
    for u in users:
        attrs=u.get('attributes',{})
        record=accounts.get(attrs.get('uidNumber',[None])[0])
        ok=bool(record and attrs.get('directoryUsername')==[record['name']] and record['active'])
        if not ok and u['enabled']:
            call(root+'/users/'+u['id'],{'enabled':False},'PUT')
            call(root+'/users/'+u['id']+'/logout',{},'POST')
        if record and attrs.get('directoryUsername')==[record['name']]:
            linked.append((record['uid'],u['id']))
    if len(linked)!=len(accounts) or len(set(x[0] for x in linked))!=len(accounts):
        raise ValueError('Directory identity mismatch')
    checked=call(root+'/users?max=1000')
    for u in checked:
        if u['enabled']:
            attrs=u['attributes']
            record=accounts[attrs['uidNumber'][0]]
            if not record['active'] or attrs['directoryUsername']!=[record['name']]:
                raise ValueError('Inactive identity enabled')
    print('Linked identities:',len(linked),'enabled:',sum(u['enabled'] for u in checked))
    return linked

def client_spec(name,client,uri,cfg,domain):
    target=urlsplit(uri)
    if target.scheme!='https' or not target.hostname or '*' in uri or target.fragment or target.username:
        raise ValueError('Invalid redirect')
    common=dict(clientId=client,name=name,enabled=True,redirectUris=[uri],fullScopeAllowed=False)
    if cfg['AppType']=='OIDC':
        if domain!='https://'+target.netloc or not cfg['ClientSecret']:
            raise ValueError('Invalid OIDC application')
        return dict(**common,protocol='openid-connect',secret=cfg['ClientSecret'],publicClient=False,
                    clientAuthenticatorType='client-secret',standardFlowEnabled=True,implicitFlowEnabled=False,
                    directAccessGrantsEnabled=False,serviceAccountsEnabled=False,webOrigins=[domain],
                    baseUrl=domain,attributes={'oauth2.device.authorization.grant.enabled':'false'})
    settings=json.loads(domain)
    if cfg['AppType']!='SAML' or settings['nameid']!='account' or not settings['nameid_format'].endswith(':unspecified'):
        raise ValueError('Unsupported SAML configuration')
    mappers=[]
    for attr in settings['attrs']:
        source={'email':'email','uid':'uidNumber','username':'directoryUsername'}[attr['value']]
        mappers.append(dict(name=attr['key'],protocol='saml',
                            protocolMapper='saml-user-property-mapper' if source=='email' else 'saml-user-attribute-mapper',
                            config={'user.attribute':source,'attribute.name':attr['key'],'attribute.nameformat':'Basic'}))
    mappers.append(dict(name='account',protocol='saml',protocolMapper='saml-user-attribute-nameid-mapper',
                        config={'user.attribute':'directoryUsername','mapper.nameid.format':settings['nameid_format']}))
    return dict(**common,protocol='saml',protocolMappers=mappers,
                attributes={'saml_name_id_format':'username','saml_force_name_id_format':'true',
                'saml.server.signature':'true','saml.assertion.signature':'true','saml.client.signature':'false',
                'saml.signature.algorithm':'RSA_SHA256','saml_assertion_consumer_url_post':uri,
                'saml.force.post.binding':'true'},defaultClientScopes=[])

def register(rows):
    import hmac
    for row in rows:
        spec=client_spec(*row)
        path=root+'/clients'
        lookup=path+'?'+urlencode({'clientId':spec['clientId']})
        if not call(lookup):
            call(path,spec)
        item,=call(lookup)
        actual=call(path+'/'+item['id'])
        for key in ('clientId','name','redirectUris','protocol','enabled'):
            if actual[key]!=spec[key]:
                raise ValueError('Client mismatch: '+key)
        if spec['protocol']=='openid-connect':
            if not hmac.compare_digest(call(path+'/'+item['id']+'/client-secret')['value'],spec['secret']):
                raise ValueError('Client secret mismatch')
        else:
            if any(actual['attributes'].get(k)!=v for k,v in spec['attributes'].items()):
                raise ValueError('SAML settings differ')
            for mapper in spec['protocolMappers']:
                if not any(all(m.get(k)==v for k,v in mapper.items()) for m in actual['protocolMappers']):
                    raise ValueError('SAML mapper mismatch')
        print(spec['protocol'],spec['name'],'verified')

if __name__=='__main__':
    import sys
    authenticate()
    if '--sync' in sys.argv:
        ldap_provider()
    reconcile()
    if '--register' in sys.argv:
        register(json.loads(Path('backup/registrations.json').read_text()))
