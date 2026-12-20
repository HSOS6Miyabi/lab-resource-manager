"""Invitation and department regression for the real PostgreSQL-backed application."""
import re
from urllib.parse import urlsplit, unquote
from pathlib import Path
import os, subprocess
from playwright.sync_api import expect

P=('/admin/users','/admin/groups','/admin/resources','/admin/labs','/admin/applications')

def endpoint_denied(api, actor, method, path, data=None, *, codes=(403,404)):
    r=api(actor,method,path,data)
    assert r.status in codes, f"expected fail-closed {method} {path}, got {r.status}"
    return r

def resource_dep(*ids):
    return {'department_ids':list(ids)} if os.environ.get('LAB_QA_LEGACY_RESOURCE_SCOPE')!='1' else {'department_id':ids[0] if ids else None}

def depart_start(i):
    """Fixtures created from global admin via the normal HTTP routes, not direct SQL."""
    g=i['admin'];f=i['anon_page'];api=i['api'];j=i['jout'];a=i['a']
    i['goto'](f,'login');assert not f.locator('a[href="#/apply"],a[href*="#apply="]').count()
    i['shot'](f,'no-public-apply-navigation')
    i['goto'](f,'apply');expect(f.locator('form[data-f=apply]')).to_have_count(0)
    i['shot'](f,'unsigned-application-refused')
    bad=i['anon'].new_page()
    try:
        bad.goto(i['base']+'/#apply='+'0'*64)
        bad.wait_for_load_state('networkidle')
        expect(bad.locator('form[data-f=apply]')).to_have_count(0)
        i['shot'](bad,'invalid-invitation-refused')
    finally:bad.close()
    endpoint_denied(api,i['anon'],'GET','/public/labs',codes=(400,401,403,404))
    A={'name':'合成东区',**j(g,'POST','/admin/departments',{'name':'合成东区','description':'仅合成验收'})};B={'name':'合成西区',**j(g,'POST','/admin/departments',{'name':'合成西区','description':'仅合成验收'})}
    i['goto'](a,'admin/departments')
    expect(a.locator('lab-data-grid')).to_contain_text('合成东区')
    expect(a.locator('lab-data-grid')).to_contain_text('合成西区')
    i['shot'](a,'global-departments')
    def person(name,role,dep):
        payload={'username':name,'real_name':name,'email':name+'@example.invalid','password':i['dept_password'],'role':role}
        if dep is not None:payload['department_id']=dep
        return j(g,'POST','/admin/users',payload)
    admin_a=person('fixture_department_a','department_admin',A['id'])
    member_b=j(g,'POST','/admin/users',{'username':'litiansuo','real_name':'李田所','password':i['dept_password'],'role':'member','department_id':B['id'],'email':'other-dpt-canary@example.invalid'})
    member_n=person('fixture_unassigned','member',None)
    da=i['ctx']();pa=da.new_page();i['login'](pa,'fixture_department_a',i['dept_password'])
    self_a=j(da,'GET','/me');assert self_a.get('department_id')==A['id'] and self_a.get('role')=='department_admin'
    self_global=j(g,'GET','/me');assert self_global.get('department_id') is None
    assert member_n.get('department_id') is None
    i['goto'](pa,'admin/users');i['shot'](pa,'department-manager-scoped-users')
    endpoint_denied(api,da,'GET','/admin/settings')
    endpoint_denied(api,da,'GET','/admin/departments',codes=(403,404))
    endpoint_denied(api,da,'PATCH','/admin/users/'+str(member_b['id']),{'real_name':'不应被修改'})
    endpoint_denied(api,da,'DELETE','/admin/users/'+str(member_n['id']))
    def create(kind,name,dep,other=None):
        payload={'name':name,**(resource_dep(dep) if kind=='resources' else {'department_id':dep})}
        return {**payload,**j(g,'POST','/admin/'+kind,{**payload,**(other or {})})}
    return {'a':A,'b':B,'dept_session':da,'dept_page':pa,'dept_admin':admin_a,'foreign_member':member_b,'unassigned_member':member_n,
            'foreign_lab':create('labs','仅西区课题组',B['id']), 'foreign_resource':create('resources','仅西区服务器',B['id'],{'kind':'server','instructions':'金丝雀-他部门私有信息'}),
            'foreign_group':create('groups','仅西区小组',B['id'])}

def invite_open(i,d, application):
    """Primary browser action must produce and validate a real signed-out capability."""
    a=i['a']; g=i['admin']; f=i['anon'];api=i['api'];j=i['jout'];pa=d['dept_page']; da=d['dept_session'];w=d['b']['id']
    if i['mail']:
        count_before=len(i['mail'].messages)+i['mail'].inbox.qsize()
    endpoint_denied(api,f,'POST','/applications',application,codes=(400,401,403,404,422))
    endpoint_denied(api,f,'POST','/applications',{**application,'invite_token':'0'*64},codes=(400,401,403,404,422))
    endpoint_denied(api,f,'POST','/public/invitations/resolve',{'token':'0'*64},codes=(400,401,403,404,422))
    i['goto'](a,'admin/users')
    form=a.locator('form').filter(has=a.get_by_test_id('submit-invite-copy'))
    expect(form).to_be_visible()
    form.locator('[name=invite_department]').select_option(str(d['a']['id']))
    i['shot'](a,'invite-select-department-in-users')
    g.grant_permissions(['clipboard-read','clipboard-write'],origin=i['base'])
    i['submit'](a,'invite-copy')
    a.wait_for_function('async ()=> (await navigator.clipboard.readText()).includes("/#apply=")')
    link=a.evaluate('async ()=> await navigator.clipboard.readText()')
    assert link.startswith(i['base']+'/#apply=') and re.fullmatch(r'apply=[0-9a-f]{64}',urlsplit(link).fragment), 'malformed private invitation URL'
    token=urlsplit(link).fragment.partition('=')[2]
    i['shot'](a,'copy-invitation-without-showing-token')
    if i['mail']:
        a.wait_for_timeout(650)
        assert len(i['mail'].messages)+i['mail'].inbox.qsize()==count_before,'generating the link must not send mail'
    info=j(f,'POST','/public/invitations/resolve',{'token':token})
    assert (info['department_id'],info['department_name'])==(d['a']['id'],d['a']['name'])
    assert all(l['id']!=d['foreign_lab']['id'] for l in info['labs'])
    assert not f.cookies(), 'first application must open genuinely signed out'
    i['goto'](pa,'admin/invitations'); i['shot'](pa,'department-admin-invitations')
    endpoint_denied(api,da,'POST','/admin/invitations',{'department_id':w},codes=(400,403,404,422))
    i['goto'](a,'admin/departments')
    cb=a.locator(f'button[data-a=copy-dept-invite][data-id="{w}"]')
    i['click'](a,cb,'copy-link-from-department-row')
    a.wait_for_function('async (old)=> (await navigator.clipboard.readText()).includes("/#apply=")&&(await navigator.clipboard.readText())!==old',arg=link)
    url_b=a.evaluate('async ()=>await navigator.clipboard.readText()')
    token_b=urlsplit(url_b).fragment.partition('=')[2]
    assert re.fullmatch(r'[0-9a-f]{64}',token_b or ''), 'department row should create an opaque invitation token'
    assert j(f,'POST','/public/invitations/resolve',{'token':token_b})['department_id']==w
    assert j(f,'POST','/public/invitations/resolve',{'token':token_b})['labs']==[{'id':d['foreign_lab']['id'],'name':d['foreign_lab']['name']}]
    disallowed={**application,'invite_token':token_b,'lab_id':d['foreign_lab']['id'],'department_id':d['a']['id']}
    r=api(f,'POST','/applications',disallowed)
    if r.ok:
        result=j(g,'GET','/admin/applications')['items'];x=next(z for z in result if z['snapshot'].get('email')==disallowed['email']);assert x.get('department_id')==w
    else: assert r.status in (400,403,404,422), 'unexpected status for forged submitted department'
    i['anon_page'].goto(link)
    expect(i['anon_page'].locator('form[data-f=apply]')).to_be_visible()
    i['shot'](i['anon_page'],'invite-readonly-department')
    expect(i['anon_page'].locator('#main')).to_contain_text('受邀部门：'+d['a']['name'])
    field=i['anon_page'].locator('form[data-f=apply] [name=department_id]')
    if field.count(): assert field.get_attribute('readonly') is not None or field.is_disabled()
    assert not i['anon_page'].locator(f'form[data-f=apply] option[value="{d["foreign_lab"]["id"]}"]').count()
    # Backend must not persist the capability in list JSON or expose it to another role.
    for c in [g,da]:
        lst=api(c,'GET','/admin/invitations')
        if lst.ok:assert token not in lst.text()
    return token

def invite_lifecycle(i,d,token,application):
    g=i['admin'];f=i['anon'];da=d['dept_session'];pa=d['dept_page'];api=i['api'];j=i['jout']
    first=next(q for q in j(g,'GET','/admin/applications')['items'] if q.get('snapshot',{}).get('email')==application['email'])
    second={**application,'real_name':'单独合成申请人','email':'qa-other@example.invalid','enrollment_year':int(application['enrollment_year']),'invite_token':token}
    r=j(f,'POST','/applications',second); assert r.get('ok') is True
    second_id=next(q['id'] for q in j(g,'GET','/admin/applications')['items'] if q.get('snapshot',{}).get('email')==second['email'])
    assert second_id!=first['id']
    assert j(f,'POST','/public/invitations/resolve',{'token':token})['department_id']==d['a']['id']
    invite_id=next(x['id'] for x in j(da,'GET','/admin/invitations')['items'] if x.get('department_id')==d['a']['id'])
    i['goto'](pa,'admin/invitations')
    btn=pa.locator(f'button[data-a=invite-revoke][data-id="{invite_id}"]')
    i['click'](pa,btn,'department-admin-revocation-dialog')
    i['submit'](pa,'invite-revoke')
    endpoint_denied(api,f,'POST','/public/invitations/resolve',{'token':token},codes=(410,))
    endpoint_denied(api,f,'POST','/applications',{**second,'email':'qa-after-revoke@example.invalid'},codes=(410,))
    after=j(da,'GET','/admin/applications')['items']
    assert first['id'] in [x['id'] for x in after] and second_id in [x['id'] for x in after], 'revoke edited submitted historical applications'
    endpoint_denied(api,da,'POST','/admin/invitations',{'valid_days':0},codes=(400,422))
    extended=j(da,'POST','/admin/invitations',{'valid_days':999999})
    assert extended['expires_at']
    permanent=j(da,'POST','/admin/invitations',{'permanent':True})
    assert permanent['expires_at'] is None
    assert j(f,'POST','/public/invitations/resolve',{'token':permanent['token']})['expires_at'] is None
    j(da,'DELETE',f"/admin/invitations/{permanent['id']}",{})
    endpoint_denied(api,f,'POST','/public/invitations/resolve',{'token':permanent['token']},codes=(410,))
    short=j(da,'POST','/admin/invitations',{'valid_days':1})
    q=urlsplit(os.environ['DATABASE_URL'])
    assert os.environ.get('LAB_E2E_EPHEMERAL')=='1' and q.hostname=='127.0.0.1' and q.path=='/lab_acceptance'
    # Test-clock injection only into the single new synthetic fixture row. No system clock
    # change and no production database URL can pass these guardrails.
    native_pg=Path(os.environ.get('PG_BIN') or Path(__file__).parent/'.runtime/apt/pgroot/usr/lib/postgresql/17/bin')
    env={**os.environ,'PGPASSWORD':unquote(q.password)}
    change=f"UPDATE invitations SET expires_at=now()-interval '1 second' WHERE id={int(short['id'])}"
    subprocess.run([str(native_pg/'psql'),'-X','-h',q.hostname,'-p',str(q.port),'-U',q.username,'-d','lab_acceptance','-v','ON_ERROR_STOP=1','-q','-c',change],env=env,check=True)
    endpoint_denied(api,f,'POST','/public/invitations/resolve',{'token':short['token']},codes=(410,))
    return first['id']

def verify_scope(i,d,member_id,lab_id,resource_a_id,group_id,application_id):
    api=i['api'];j=i['jout'];g=i['admin'];da=d['dept_session'];pa=d['dept_page'];m=i['member'];A=d['a']['id'];B=d['b']['id']
    assert j(m,'GET','/me').get('department_id')==A
    endpoint_denied(api,m,'PATCH','/me',{'department_id':B},codes=(400,401,403,404,422))
    endpoint_denied(api,da,'PATCH',f'/admin/users/{member_id}',{'department_id':B},codes=(400,403,404,422))
    endpoint_denied(api,da,'PATCH',f'/admin/users/{member_id}',{'department_id':A},codes=(400,403,404,422))
    endpoint_denied(api,da,'PATCH',f'/admin/users/{member_id}',{'role':'admin'},codes=(400,403,404,422))
    endpoint_denied(api,da,'POST','/admin/users',{'username':'fixture_forbiddenadmin','password':i['dept_password'],'real_name':'不应提权','email':'no-admin@example.invalid','role':'admin'},codes=(400,403,404,422))
    member=j(g,'GET',f'/admin/users/{member_id}'); assert member.get('department_id')==A
    assert d['foreign_member']['id'] not in [x['id'] for x in j(da,'GET','/admin/users')['items']]
    for route,local,foreign in [('resources',resource_a_id,d['foreign_resource']['id']),('groups',group_id,d['foreign_group']['id']),('labs',lab_id,d['foreign_lab']['id'])]:
        scoped=j(da,'GET','/admin/'+route)
        assert local in [r['id'] for r in scoped['items']] and foreign not in [r['id'] for r in scoped['items']], 'department list leak '+route
        endpoint_denied(api,da,'PATCH',f'/admin/{route}/{foreign}',{'description':'不得越权'})
        endpoint_denied(api,da,'DELETE',f'/admin/{route}/{foreign}')
        endpoint_denied(api,da,'POST',f'/admin/{route}',{'name':'not allowed',**({'kind':'server',**resource_dep(B)} if route=='resources' else {'department_id':B})},codes=(400,403,404,422))
    assert application_id in [x['id'] for x in j(da,'GET','/admin/applications')['items']]
    endpoint_denied(api,da,'PUT',f'/admin/users/{member_id}/grants',{'resource_ids':[d['foreign_resource']['id']],'group_ids':[]},codes=(400,403,404,422))
    endpoint_denied(api,da,'PUT',f'/admin/groups/{group_id}/grants',{'resource_ids':[resource_a_id],'user_ids':[d['foreign_member']['id']]},codes=(400,403,404,422))
    endpoint_denied(api,da,'PUT',f'/admin/groups/{group_id}/grants',{'resource_ids':[d['foreign_resource']['id']],'user_ids':[member_id]},codes=(400,403,404,422))
    j(da,'PATCH',f'/admin/users/{member_id}',{'real_name':'合成成员甲'})
    j(da,'PATCH',f'/admin/groups/{group_id}',{'description':'本部门管理员可正常修改'})
    j(da,'PATCH',f'/admin/labs/{lab_id}',{'name':'合成光学组'})
    if os.environ.get('LAB_QA_LEGACY_RESOURCE_SCOPE')!='1':
        endpoint_denied(api,da,'POST','/admin/resources',{'name':'不能创建本部门资源','kind':'server'})
        endpoint_denied(api,da,'PATCH',f'/admin/resources/{resource_a_id}',{'description':'仅全局可改'})
        endpoint_denied(api,da,'DELETE',f'/admin/resources/{resource_a_id}')
        endpoint_denied(api,da,'POST',f'/admin/resources/{resource_a_id}/host-token',{})
        endpoint_denied(api,g,'POST','/admin/groups',{'name':'全局不能建无部门组'},codes=(400,422))
        auto=j(da,'POST','/admin/groups',{'name':'默认本部门的用户组'})
        assert any(x['id']==auto['id'] and x.get('department_id')==A for x in j(da,'GET','/admin/groups')['items'])
        j(da,'DELETE',f'/admin/groups/{auto["id"]}')
    i['goto'](pa,'admin/resources')
    expect(pa.locator('lab-data-grid')).to_contain_text('QA-A')
    expect(pa.locator('lab-data-grid')).not_to_contain_text('仅西区服务器')
    if os.environ.get('LAB_QA_LEGACY_RESOURCE_SCOPE')!='1':
        expect(pa.locator('button[data-a=edit-resources],button[data-a=delete-resources],button[data-a=host-token]')).to_have_count(0)
    i['shot'](pa,'department-resource-read-only')
    i['goto'](pa,'admin/users')
    expect(pa.locator('lab-data-grid')).to_contain_text('合成成员甲')
    expect(pa.locator('lab-data-grid')).not_to_contain_text('other-dpt-canary@example.invalid')
    i['shot'](pa,'department-member-patch-and-scope')
    if os.environ.get('LAB_QA_LEGACY_RESOURCE_SCOPE')!='1': multi_resource_qa(i,d,member_id,resource_a_id)

def verify_preferences(i,d):
    api=i['api'];j=i['jout'];g=i['admin'];a=i['a'];da=d['dept_session'];A=d['a']['id'];B=d['b']['id']
    user=j(g,'GET','/me');uid=user['id']
    assert user.get('department_id') is None
    i['goto'](a,'admin/users')
    if not a.locator('#grid-department').is_visible():a.locator('lab-data-grid summary').click()
    pick=a.locator('#grid-department')
    pick.select_option(str(A));i['click'](a,a.locator('[data-a=save-dept-view]'),'global-save-default-department-a')
    current=j(g,'GET','/me');assert current.get('preferred_department_id')==A and current.get('department_id') is None
    dept_users=j(g,'GET',f'/admin/users?filter.department_id={A}')['items']
    assert dept_users and uid not in [x['id'] for x in dept_users] and d['dept_admin']['id'] in [x['id'] for x in dept_users]
    assert d['foreign_member']['id'] in [x['id'] for x in j(g,'GET',f'/admin/users?filter.department_id={B}')['items']]
    assert d['foreign_member']['id'] in [x['id'] for x in j(g,'GET','/admin/users')['items']], 'view preference was treated as permission'
    endpoint_denied(api,da,'PATCH','/me/preferences',{'preferred_department_id':B},codes=(400,403,404,422))
    sliced=api(da,'GET',f'/admin/users?filter.department_id={B}')
    if sliced.ok: assert not sliced.json()['items'] or all(x.get('department_id')==A for x in sliced.json()['items'])
    else: assert sliced.status in (400,403,404,422)
    assert not j(da,'GET','/admin/users')['items'] or all(x.get('department_id')==A for x in j(da,'GET','/admin/users')['items'])
    # Change a separate global, never the active bootstrap account.
    ga=j(g,'POST','/admin/users',{'username':'fixture_global_2','password':i['dept_password'],'real_name':'全局管理员测试资料','email':'fixture-global-2@example.invalid','role':'admin'})
    gc=i['ctx']();gp=gc.new_page();i['login'](gp,'fixture_global_2',i['dept_password'])
    j(gc,'PATCH','/me/preferences',{'preferred_department_id':A})
    gaid=ga['id']
    endpoint_denied(api,g,'PATCH',f'/admin/users/{gaid}',{'role':'department_admin'},codes=(400,403,404,422))
    j(g,'PATCH',f'/admin/users/{gaid}',{'role':'member'})
    actual=j(g,'GET',f'/admin/users/{gaid}')
    assert actual['role']=='member' and actual.get('department_id') is None, 'view preference leaked into membership on downgrade'
    i['goto'](a,'admin/users')
    if not a.locator('#grid-department').is_visible():a.locator('lab-data-grid summary').click()
    pick=a.locator('#grid-department');assert pick.input_value()==str(A)
    expect(a.locator('lab-data-grid')).not_to_contain_text('other-dpt-canary@example.invalid')
    i['shot'](a,'global-preferred-view-without-membership')
    pick.select_option(str(B))
    expect(a.locator('lab-data-grid')).to_contain_text('litiansuo')
    i['shot'](a,'global-view-switch-to-b')
    assert j(g,'GET','/me').get('department_id') is None and j(g,'GET','/me').get('preferred_department_id')==A
    gc.close()

def multi_resource_qa(i,d,member_id,res_a):
    j=i['jout'];api=i['api'];g=i['admin'];A=d['a']['id'];B=d['b']['id'];aa=d['dept_session'];ma=i['member']
    # Both resource types can be attached to no departments or to multiple departments.
    def make(name,kind,deps):return j(g,'POST','/admin/resources',{'name':name,'kind':kind,'instructions':'共享合成验证','department_ids':deps})
    full=[make('共享资源-server','server',[A,B])]
    a=i['a'];i['goto'](a,'admin/resources')
    i['click'](a,a.locator('button[data-a=edit-resources]:not([data-id])'),'global-create-shared-application')
    i['fill'](a,'entity','name','共享资源-application')
    i['fill'](a,'entity','kind','application')
    form=a.locator('form[data-f=entity]')
    for dep in [A,B]:form.locator(f'[name=department_ids][value="{dep}"]').check()
    i['shot'](a,'global-application-select-two-departments')
    i['submit'](a,'entity');expect(a.locator('dialog[open]')).to_have_count(0)
    full.append(next(x for x in j(g,'GET','/admin/resources')['items'] if x['name']=='共享资源-application'))
    empty=[make(f'未分配资源-{kind}',kind,[]) for kind in ('server','application')]
    shared=[x['id'] for x in full];unassigned=[x['id'] for x in empty]
    bb_user=j(g,'POST','/admin/users',{'username':'fixture_department_b','real_name':'西区管理员','email':'qa-b-admin@example.invalid','password':i['dept_password'],'role':'department_admin','department_id':B})
    ba=i['ctx']();bp=ba.new_page();i['login'](bp,bb_user['username'],i['dept_password'])
    bm=i['ctx']();mp=bm.new_page();i['login'](mp,d['foreign_member']['username'],i['dept_password'])
    assert j(bm,'GET','/me')['department_id']==B
    rows={x['id']:x for x in j(g,'GET','/admin/resources')['items']}
    for rid in shared:assert sorted(rows[rid]['department_ids'])==sorted([A,B])
    for rid in unassigned:assert rows[rid]['department_ids']==[]
    a_rows={x['id'] for x in j(aa,'GET','/admin/resources')['items']};b_rows={x['id'] for x in j(ba,'GET','/admin/resources')['items']}
    assert set(shared)<=a_rows & b_rows and not set(unassigned) & (a_rows|b_rows)
    assert d['foreign_resource']['id'] not in a_rows and res_a not in b_rows
    for dep in [A,B]:
        ids={x['id'] for x in j(g,'GET',f'/admin/resources?filter.department_id={dep}')['items']}
        assert set(shared)<=ids and not set(unassigned)&ids
    assert not set(shared)&{x['id'] for x in j(ma,'GET','/me/resources')['items']}
    assert not set(shared)&{x['id'] for x in j(bm,'GET','/me/resources')['items']}, 'scope visibility must not auto-grant resources'
    mb=d['foreign_member']['id']
    for actor,other,target,allowed in [(aa,mb,member_id,[res_a,*shared]),(ba,member_id,mb,shared)]:
        endpoint_denied(api,actor,'PUT',f'/admin/users/{other}/grants',{'resource_ids':shared,'group_ids':[]})
        for rid in unassigned:
            endpoint_denied(api,actor,'PUT',f'/admin/users/{target}/grants',{'resource_ids':[rid],'group_ids':[]},codes=(400,403,404,422))
        for rid in shared:
            endpoint_denied(api,actor,'PATCH',f'/admin/resources/{rid}',{'department_ids':[A] if actor is aa else [B]},codes=(400,403,404,422))
            endpoint_denied(api,actor,'PATCH',f'/admin/resources/{rid}',{'description':'只能由全局管理员改共享资源'},codes=(400,403,404,422))
        j(actor,'PUT',f'/admin/users/{target}/grants',{'resource_ids':allowed,'group_ids':[]})
    assert set(shared)<={x['id'] for x in j(ma,'GET','/me/resources')['items']}
    assert set(shared)<={x['id'] for x in j(bm,'GET','/me/resources')['items']}
    i['goto'](mp,'resources');i['shot'](mp,'western-member-shared-resources-granted')
    j(aa,'PUT',f'/admin/users/{member_id}/grants',{'resource_ids':[res_a],'group_ids':[]})
    assert not set(shared)&{x['id'] for x in j(ma,'GET','/me/resources')['items']}
    assert set(shared)<={x['id'] for x in j(bm,'GET','/me/resources')['items']}, 'A revocation affected B grants'
    i['goto'](bp,'admin/resources');i['shot'](bp,'western-admin-shared-resources-remain')
    # Global ownership removal is authoritative and must cut access immediately even
    # if a former member had an explicit direct grant before the change.
    for rid in shared:j(g,'PATCH',f'/admin/resources/{rid}',{'department_ids':[A]})
    assert not set(shared)&{x['id'] for x in j(bm,'GET','/me/resources')['items']}
    assert not set(shared)&{x['id'] for x in j(ba,'GET','/admin/resources')['items']}
    i['goto'](mp,'resources');i['shot'](mp,'western-member-no-longer-sees-removed-resource')
    # Restore no memberships for the fixture’s anonymous-role test with one approved East resource.
    bm.close();ba.close()

def verify_transfer(i,d):
    """Actual GUI move: read-only context warning, dept-scoped labs, and revocation."""
    g=i['admin'];aa=d['dept_session'];a=i['a'];j=i['jout'];api=i['api'];A=d['a']['id'];B=d['b']['id']
    a_lab=next(x for x in j(g,'GET',f'/admin/labs?filter.department_id={A}')['items'] if x['name']=='合成光学组')
    x=j(g,'POST','/admin/users',{'username':'fixture_transfer','password':i['dept_password'],'real_name':'合成转组成员','email':'transfer@example.invalid','department_id':A,'lab_id':a_lab['id']})
    rs=next(x for x in j(g,'GET','/admin/resources')['items'] if x['name']=='QA-A')
    j(aa,'PUT',f'/admin/users/{x["id"]}/grants',{'resource_ids':[rs['id']],'group_ids':[]})
    mc=i['ctx']();mp=mc.new_page();i['login'](mp,'fixture_transfer',i['dept_password'])
    assert rs['id'] in [v['id'] for v in j(mc,'GET','/me/resources')['items']]
    i['goto'](a,'admin/users')
    i['click'](a,a.locator(f'button[data-a=edit-users][data-id="{x["id"]}"]'),'global-edit-member-for-transfer')
    f=a.locator('form[data-f=entity]')
    i['click'](a,f.get_by_text('课题组与学籍资料',exact=True),'transfer-course-fields-open')
    assert f.locator('[name=lab_id]').input_value()==str(a_lab['id'])
    i['fill'](a,'entity','department_id',B)
    expect(f.locator('[data-department-change]')).to_contain_text('清除不再适用的资源和用户组授权')
    assert f.locator('[name=lab_id]').input_value()==''
    assert not f.locator(f'[name=lab_id] option[value="{a_lab["id"]}"]').count()
    i['fill'](a,'entity','lab_id',d['foreign_lab']['id'])
    i['submit'](a,'entity');expect(a.locator('dialog[open]')).to_have_count(0)
    u=j(g,'GET',f'/admin/users/{x["id"]}');assert u['department_id']==B and u['lab_id']==d['foreign_lab']['id']
    endpoint_denied(api,aa,'GET',f'/admin/users/{x["id"]}')
    endpoint_denied(api,mc,'GET','/me/resources',codes=(401,403))
    mc.close()
    mc=i['ctx']();mp=mc.new_page();assert not mc.cookies()
    i['login'](mp,'fixture_transfer',i['dept_password'])
    assert j(mc,'GET','/me')['department_id']==B
    assert not j(mc,'GET','/me/resources')['items']
    i['goto'](mp,'resources');i['shot'](mp,'transferred-member-old-dept-grant-revoked')
    mc.close()
