"""Real browser, Postgres and host-grants home policy. Does not create physical homes."""
import os
import subprocess
from pathlib import Path
from urllib.parse import urlsplit, unquote
from playwright.sync_api import expect
from department_regression import endpoint_denied

def edit_test_rows(ids):
    q=urlsplit(os.environ['DATABASE_URL'])
    assert os.environ.get('LAB_E2E_EPHEMERAL')=='1' and q.hostname=='127.0.0.1' and q.path=='/lab_acceptance'
    pg=Path(os.environ.get('PG_BIN') or Path(__file__).parent/'.runtime/apt/pgroot/usr/lib/postgresql/17/bin')
    env={**os.environ,'PGPASSWORD':unquote(q.password)}
    a,b=[int(x) for x in ids]
    sql=f"""UPDATE users SET home_directory='/volume1/homes/legacy_path', migrated=true WHERE id={a};
              UPDATE users SET home_directory=NULL WHERE id={b};"""
    subprocess.run([str(pg/'psql'),'-X','-h',q.hostname,'-p',str(q.port),'-U',q.username,
        '-d','lab_acceptance','-v','ON_ERROR_STOP=1','-q','-c',sql],env=env,check=True)

def run_homes(i):
    api=i['api']; j=i['jout'];g=i['admin'];a=i['a'];member=i['member']
    assert j(g,'GET','/admin/settings').get('linux_home_template') is None
    dep=j(g,'POST','/admin/departments',{'name':'家目录验收部'})['id']
    def resource(name,kind):return j(g,'POST','/admin/resources',{'name':name,'kind':kind,'department_ids':[dep]})['id']
    host1=resource('验收服务器 A','server');host2=resource('验收服务器 B','server');app=resource('验收非 Linux 应用','application')
    def create(name):
        return j(g,'POST','/admin/users',{'username':name,'real_name':'合成家目录用户 '+name,
            'email':name+'@example.invalid','department_id':dep,'password':i['dept_password']})
    old=create('fixture_home_legacy'); fallback=create('fixture_home_default')
    edit_test_rows([old['id'],fallback['id']])
    j(g,'PUT',f'/admin/users/{old["id"]}/grants',{'resource_ids':[host1,host2],'group_ids':[]})
    j(g,'PUT',f'/admin/users/{fallback["id"]}/grants',{'resource_ids':[host1],'group_ids':[]})
    a_id=j(g,'POST',f'/admin/resources/{host1}/host-token',{})['token']
    b_id=j(g,'POST',f'/admin/resources/{host2}/host-token',{})['token']
    assert len(a_id)==64 and len(b_id)==64 and a_id!=b_id
    endpoint_denied(api,g,'POST',f'/admin/resources/{app}/host-token',{},codes=(400,403,404,422))
    def grants(token):
        r=i['anon'].request.get(i['base']+'/api/v1/host/grants',headers={'Authorization':'Bearer '+token})
        assert r.ok,'host grants rejected receipt status '+str(r.status)
        q=r.json()
        assert a_id not in r.text() and b_id not in r.text()
        return q,{x['username']:x for x in q['users']}
    def assert_path(users,user,expected_path,reason):
        row=users[user['username']]
        assert row['home_directory']==expected_path and row['home_source']==reason
        assert row['uid_number']==user['uid_number'] and row['gid_number']==user['gid_number']
        return row
    qa,ua=grants(a_id);qb,ub=grants(b_id)
    assert qa['resource_id']==host1 and qb['resource_id']==host2 and qa['home_policy'] is None and qb['home_policy'] is None
    assert_path(ua,old,'/volume1/homes/legacy_path','directory')
    assert_path(ua,fallback,'/home/fixture_home_default','default')
    assert fallback['username'] not in ub
    # Enter, preview, save and reopen real global UI. The server canonicalizes alias %u.
    i['goto'](a,'admin/settings')
    i['click'](a,a.locator('[data-tab=general]'),'globally-configurable-linux-home')
    t=a.get_by_label('默认目录模板')
    assert t.input_value()==''
    i['fill'](a,'general','linux_home_template','/srv/qa-homes/%u')
    expect(a.locator('[data-home-preview]')).to_contain_text('/srv/qa-homes/lab_member')
    i['submit'](a,'general')
    expect(a.locator('#toast')).to_contain_text('通用设置已保存')
    assert j(g,'GET','/admin/settings')['linux_home_template']=='/srv/qa-homes/{username}'
    updated,ua=grants(a_id);assert updated['home_policy']=='/srv/qa-homes/{username}'
    assert_path(ua,old,'/srv/qa-homes/fixture_home_legacy','global')
    assert ua[old['username']]['directory_home']=='/volume1/homes/legacy_path'
    n=create('fixture_after_global')
    assert n['home_directory']=='/srv/qa-homes/fixture_after_global'
    x=i['ctx']();xp=x.new_page();i['login'](xp,fallback['username'],i['dept_password'])
    endpoint_denied(api,x,'PATCH','/admin/settings',{'linux_home_template':'/srv/canary'},codes=(401,403,404))
    # Per-host override visibly previews and takes precedence only for A.
    def edit(resource_id,label):
        i['goto'](a,'admin/resources')
        i['click'](a,a.locator(f'button[data-a=edit-resources][data-id="{resource_id}"]'),label)
    edit(host1,'server-a-inherits-global')
    h=a.get_by_label('此服务器的目录模板');assert h.input_value()==''
    expect(a.locator('dialog[open] [data-home-preview]')).to_contain_text('继承全局配置示例：/srv/qa-homes/lab_member')
    i['fill'](a,'entity','linux_home_template','/data/qa-a')
    expect(a.locator('dialog[open] [data-home-preview]')).to_contain_text('/data/qa-a/lab_member')
    i['submit'](a,'entity');expect(a.locator('dialog[open]')).to_have_count(0)
    ha,ua=grants(a_id);hb,ub=grants(b_id)
    assert ha['home_policy']=='/data/qa-a/{username}' and hb['home_policy']=='/srv/qa-homes/{username}'
    assert_path(ua,old,'/data/qa-a/fixture_home_legacy','server')
    assert_path(ua,fallback,'/data/qa-a/fixture_home_default','server')
    assert_path(ub,old,'/srv/qa-homes/fixture_home_legacy','global')
    # Applications have no editable setting; API denies bypass. Confirm browser toggling hides a stale field.
    edit(app,'application-has-no-home-policy')
    expect(a.locator('dialog[open] [name=linux_home_template]')).to_have_count(0)
    a.locator('dialog[open] [data-a=dismiss]').click()
    endpoint_denied(api,g,'PATCH',f'/admin/resources/{app}',{'linux_home_template':'/data/forbidden-app'},codes=(400,403,404,422))
    endpoint_denied(api,g,'POST','/admin/resources',{'name':'不可为应用配置 Linux 路径','kind':'application','department_ids':[dep],'linux_home_template':'/srv/refused'},codes=(400,403,404,422))
    i['goto'](a,'admin/resources')
    i['click'](a,a.locator('button[data-a=edit-resources]:not([data-id])'),'new-server-home-field')
    assert a.locator('dialog[open] [name=linux_home_template]').is_enabled()
    i['fill'](a,'entity','kind','application')
    expect(a.locator('dialog[open] [name=linux_home_template]')).to_be_hidden()
    expect(a.locator('dialog[open] [name=linux_home_template]')).to_be_disabled()
    a.locator('dialog[open] [data-a=dismiss]').click()
    for path in ['relative/root','/','/srv/homes/../bad','/etc/shadow','/data/%u/extra','/srv/{username}/x']:
        endpoint_denied(api,g,'PATCH',f'/admin/resources/{host2}',{'linux_home_template':path},codes=(400,422))
    assert grants(b_id)[0]['home_policy']=='/srv/qa-homes/{username}'
    edit(host1,'server-a-clears-override')
    assert h.input_value()=='/data/qa-a/{username}'
    i['fill'](a,'entity','linux_home_template','')
    i['submit'](a,'entity');expect(a.locator('dialog[open]')).to_have_count(0)
    inherited,u=grants(a_id)
    assert inherited['home_policy']=='/srv/qa-homes/{username}'
    assert_path(u,old,'/srv/qa-homes/fixture_home_legacy','global')
    i['goto'](a,'admin/settings')
    i['fill'](a,'general','linux_home_template','')
    i['submit'](a,'general')
    expect(a.locator('#toast')).to_contain_text('通用设置已保存')
    q,u=grants(a_id)
    assert q['home_policy'] is None
    assert_path(u,old,'/volume1/homes/legacy_path','directory')
    assert_path(u,fallback,'/home/fixture_home_default','default')
    assert j(g,'GET',f'/admin/users/{old["id"]}')['home_directory']=='/volume1/homes/legacy_path'
    i['shot'](a,'existing-directory-and-default-preserved')
    if i['pam_tls']:
        from pam_tls_journey import run as tls_run
        tls_run(i,dict(a_id=a_id,b_id=b_id,host1=host1,fallback=fallback,member_context=x))
    # Genuine grant revocation instead of a front-end-only filter.
    j(g,'PUT',f'/admin/users/{fallback["id"]}/grants',{'resource_ids':[],'group_ids':[]})
    assert fallback['username'] not in grants(a_id)[1]
    invalid=i['anon'].request.get(i['base']+'/api/v1/host/grants',headers={'Authorization':'Bearer '+'0'*64})
    assert invalid.status in (401,403)
    x.close()
