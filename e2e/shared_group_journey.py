"""Real PostgreSQL + Chromium regression for shared groups, supplemental GID and cross-scope authorization."""
from playwright.sync_api import expect
from datetime import date, timedelta

def run_shared_groups(i):
    p=i['a']; global_c=i['admin']; j=i['jout']; api=i['api']
    grid=p.locator('lab-data-grid')
    group_form=p.locator('form[data-f=entity]')
    grant_form=p.locator('form[data-f=grants]')
    def shot(label, page=p): i['shot'](page,'shared-group-'+label,full=False)
    def make(path,**values): return j(global_c,'POST','/admin/'+path,values)['id']
    def snapshots():
        rows=j(global_c,'GET','/admin/groups')['items']
        return {r['name']:r for r in rows}
    depts=[make('departments',name=n) for n in ('联合东区','联合西区','隔离北区')]
    a,b,c=depts
    lab=make('labs',name='东区合成课题组',department_id=a)
    local=[make('resources',name=n,kind='server',department_ids=[d]) for n,d in [('东区独享节点',a),('西区独享节点',b)]]
    common=make('resources',name='跨部门共同实验台',kind='server',department_ids=[a,b])
    unrelated=make('resources',name='隔离北区设备',kind='application',department_ids=[c])
    make('resources',name='已停用的共同资源',kind='application',department_ids=[a,b],active=False)
    members=[]
    for dep,n in zip(depts,('eastmember','westmember','northmember')):
        members.append(make('users',username=n,real_name=n,email=n+'@example.invalid',password=i['dept_password'],role='member',department_id=dep))
    make('users',username='scopedgate',real_name='东区管理员',email='scopedgate@example.invalid',password=i['dept_password'],role='department_admin',department_id=a)
    solo=make('groups',name='东区专用组',department_ids=[a],posix_gid=43001)
    i['goto'](p,'admin/groups?view_department=all')
    p.get_by_role('button',name='＋ 新增用户组',exact=True).click()
    expect(group_form).to_be_visible()
    group_form.get_by_label('用户组名称').fill('跨区仿真组')
    group_form.get_by_label('联合东区',exact=True).check()
    group_form.get_by_label('联合西区',exact=True).check()
    expect(group_form.get_by_role('status')).to_have_text('已选 2 个部门')
    gid=group_form.get_by_label('POSIX GID',exact=True)
    gid.fill('65534')
    group_form.get_by_role('button',name='保存用户组').click()
    expect(group_form.get_by_role('alert')).to_contain_text('不含 65534')
    # Correct the invalid field without losing any selections.
    expect(group_form.get_by_label('联合西区',exact=True)).to_be_checked()
    gid.fill('4294967294')
    expect(group_form.get_by_role('alert')).to_be_hidden()
    shot('department-selection')
    group_form.get_by_role('button',name='保存用户组').click()
    expect(group_form).to_have_count(0)
    row=grid.locator('tr',has_text='跨区仿真组')
    expect(row).to_contain_text('联合东区、联合西区')
    expect(row).to_contain_text('4294967294')
    if p.viewport_size['width'] <= 480:
        box=grid.locator('.table-wrap').bounding_box()
        for name in ('授权','编辑'):
            act=row.get_by_role('button',name=name,exact=True).bounding_box()
            assert box['x']<=act['x'] and act['x']+act['width']<=box['x']+box['width']+1
    state=snapshots()['跨区仿真组']; group=state['id']
    assert set(state['department_ids'])=={a,b} and state['posix_gid']==4294967294
    for d in [a,b]:
        assert group in {r['id'] for r in j(global_c,'GET',f'/admin/groups?filter.department_id={d}')['items']}
    row.get_by_role('button',name='授权',exact=True).click()
    res=grant_form.locator('lab-grant-picker[data-name=resource_ids]')
    users=grant_form.locator('lab-grant-picker[data-name=user_ids]')
    expect(res.get_by_role('checkbox',name='跨部门共同实验台')).to_be_visible()
    expect(res.get_by_role('checkbox')).to_have_count(1)
    expect(users.get_by_role('checkbox',name='eastmember')).to_be_visible()
    expect(users.get_by_role('checkbox',name='westmember')).to_be_visible()
    expect(users.get_by_role('checkbox',name='northmember')).to_have_count(0)
    res.get_by_role('checkbox',name='跨部门共同实验台').check()
    for who in ['eastmember','westmember']:
        users.get_by_role('checkbox',name=who,exact=True).check()
    shot('intersection-grants')
    grant_form.get_by_role('button',name='保存授权',exact=True).click()
    expect(grant_form).to_have_count(0)
    state=snapshots()['跨区仿真组']
    assert state['resource_ids']==[common] and set(state['user_ids'])==set(members[:2])
    # Department-admin approvals must omit the shared group, while the global-admin
    # route may select it for a candidate belonging to an included department.
    scope=i['ctx'](); ps=scope.new_page()
    try:
        i['login'](ps,'scopedgate',i['dept_password'])
        i['goto'](ps,'admin/groups')
        expect(ps.get_by_text('东区专用组',exact=True)).to_be_visible()
        expect(ps.get_by_text('跨区仿真组',exact=True)).to_have_count(0)
        ls=ps.locator('tr',has_text='东区专用组')
        ls.get_by_role('button',name='编辑',exact=True).click()
        expect(ps.get_by_role('dialog')).to_contain_text('43001')
        expect(ps.locator('dialog [name=posix_gid]')).to_have_count(0)
        ps.locator('dialog').get_by_role('button',name='关闭',exact=True).click()
        inv=j(global_c,'POST','/admin/invitations',{'department_id':a})
        j(i['anon'],'POST','/applications',{'invite_token':inv['token'],'real_name':'宋立','email':'shared-approval@example.invalid','lab_id':lab,'student_level':'graduate','expires_on':(date.today()+timedelta(days=90)).isoformat(),'reason':'合成跨部门组的审批验证。'})
        for page, visible in [(ps,False),(p,True)]:
            i['goto'](page,'admin/applications?view_department=all')
            page.get_by_role('button',name='处理申请',exact=True).click()
            ap=page.locator('form[data-f=approve] lab-grant-picker[data-name=group_ids]')
            expect(ap.get_by_role('checkbox',name='东区专用组')).to_be_visible()
            expect(ap.get_by_role('checkbox',name='跨区仿真组（跨部门）')).to_have_count(int(visible))
            page.locator('dialog').get_by_role('button',name='关闭',exact=True).click()
    finally: scope.close()
    i['goto'](p,'admin/groups?view_department=all')
    row.get_by_role('button',name='编辑',exact=True).click()
    expect(group_form.get_by_label('POSIX GID')).to_have_value('4294967294')
    group_form.get_by_label('隔离北区',exact=True).check()
    confirm=group_form.get_by_role('checkbox',name='确认调整部门',exact=False)
    expect(confirm).to_be_visible()
    group_form.get_by_role('button',name='保存用户组',exact=True).click()
    expect(group_form).to_be_visible()
    assert set(snapshots()['跨区仿真组']['department_ids'])=={a,b}
    shot('confirm-scope')
    confirm.check()
    group_form.get_by_role('button',name='保存用户组',exact=True).click()
    expect(group_form).to_have_count(0)
    state=snapshots()['跨区仿真组']
    assert set(state['department_ids'])=={a,b,c} and state['resource_ids']==[] and set(state['user_ids'])==set(members[:2])
    # All-department intersection becomes empty; UI says why rather than listing local resources.
    row.get_by_role('button',name='授权',exact=True).click()
    expect(grant_form.locator('lab-grant-picker[data-name=resource_ids] [data-options]')).to_contain_text('没有符合的资源')
    shot('empty-intersection')
