"""Verify initial approval memberships, applicable department and resulting access using real PostgreSQL."""
import datetime
from playwright.sync_api import expect

def run_approval_groups(i):
    root=i['a']; api=i['api']; j=i['jout']; admin=i['admin']; anon=i['anon']
    def mk(path,**payload): return j(admin,'POST','/admin/'+path,payload)['id']
    dep=mk('departments',name='实验东区')
    other=mk('departments',name='隔离西区')
    lab=mk('labs',name='合成课题组',department_id=dep)
    one=mk('resources',name='计算节点 A（首组选）',kind='server',department_ids=[dep])
    two=mk('resources',name='数据平台 B（另一页选）',kind='application',department_ids=[dep])
    unused=mk('resources',name='归档机 C（移除）',kind='server',department_ids=[dep])
    direct=mk('resources',name='测试机 D（非直接授权）',kind='server',department_ids=[dep])
    other_g=mk('groups',name='他部门保密组',department_id=other)
    names={1:'01 光学组',2:'02 待移除组',27:'27 结构组'}
    resources={1:[one],2:[unused],27:[two]}
    groups={
        n:mk('groups',name=names.get(n,f'{n:02d} 普通实验组'),department_id=dep,resource_ids=resources.get(n,[]))
        for n in range(1,29)
    }
    issued=j(admin,'POST','/admin/invitations',{'department_id':dep})
    form={'invite_token':issued['token'],'real_name':'罗素云','email':'approval-groups@example.invalid','lab_id':lab,'student_level':'graduate',
          'student_number':'LAB007','enrollment_year':2025,'expires_on':(datetime.date.today()+datetime.timedelta(days=90)).isoformat(),'reason':'通过合成申请验证审批和跨页用户组。'}
    j(anon,'POST','/applications',form)
    pending=j(admin,'GET','/admin/applications')['items']
    req=next(r for r in pending if r['snapshot']['email']==form['email'])
    # Test the global admin's preferred department is presentation only. Changing view
    # to all departments must still scope each approval picker to the invite's department.
    j(admin,'PATCH','/me/preferences',{'preferred_department_id':other})
    i['goto'](root,'admin/applications?view_department=all')
    root.locator(f'[data-a=review][data-id="{req["id"]}"]').click()
    review=root.locator('form[data-f=approve]')
    g=review.locator('lab-grant-picker[data-name=group_ids]')
    direct_picker=review.locator('lab-grant-picker[data-name=resource_ids]')
    expect(direct_picker.get_by_role('checkbox',name='测试机 D（非直接授权）')).to_be_visible()
    expect(review.locator('[name=resource_ids]:checked')).to_have_count(0)
    expect(g.locator('[data-options] input')).to_have_count(25)
    assert g.evaluate("e=>e.dataset.departmentId")==str(dep)
    assert g.evaluate("e=>e.getBoundingClientRect().width") <= root.viewport_size['width']
    for n in (1,2):
        option=g.get_by_role('checkbox',name=names[n],exact=True)
        option.check()
        assert option.locator('..').bounding_box()['height']>=44
    expect(g.get_by_role('status')).to_contain_text('已选 2 个用户组 · 1 / 2 页')
    g.get_by_role('button',name='下一页').click()
    expect(g.get_by_role('status')).to_contain_text('2 / 2 页')
    g.get_by_role('checkbox',name=names[27],exact=True).check()
    expect(g.get_by_role('status')).to_contain_text('已选 3 个用户组')
    expect(g.get_by_role('button',name='移除 '+names[1],exact=True)).to_be_visible()
    g.get_by_role('button',name='移除 '+names[2],exact=True).press('Enter')
    expect(g.get_by_role('button',name='移除 '+names[27],exact=True)).to_be_focused()
    expect(g.get_by_role('status')).to_contain_text('已选 2 个用户组')
    assert sorted(review.evaluate("f=>new FormData(f).getAll('group_ids').map(Number)"))==sorted([groups[1],groups[27]])
    i['shot'](root,'approval-selected-groups-cross-page',full=False)
    s=g.get_by_role('searchbox',name='查找用户组')
    s.fill('结构')
    expect(g.locator('[data-options] input')).to_have_count(1)
    expect(g.get_by_role('checkbox',name=names[27],exact=True)).to_be_checked()
    expect(g.get_by_role('button',name='移除 '+names[1],exact=True)).to_be_visible()
    i['shot'](root,'approval-group-filter-selection-retained',full=False)
    s.fill('他部门保密组')
    expect(g.locator('[data-options]')).to_contain_text('没有符合的选项')
    expect(g.get_by_role('status')).to_contain_text('已选 2 个用户组')
    s.fill('')
    expect(g.get_by_role('status')).to_contain_text('1 / 2 页')
    expect(g.get_by_role('checkbox',name=names[1],exact=True)).to_be_checked()
    expect(g.get_by_role('checkbox',name=names[2],exact=True)).not_to_be_checked()
    assert sorted(review.evaluate("f=>new FormData(f).getAll('group_ids').map(Number)"))==sorted([groups[1],groups[27]])
    pw=review.locator('[name=password]').input_value()
    who=review.locator('[name=username]').input_value()
    # With an invalid group from another department, approval rolls back and leaves the
    # original pending record untouched. Do not print the credentials used for this fixture.
    bad=api(admin,'POST',f'/admin/applications/{req["id"]}/approve',{'username':who,'password':pw,'group_ids':[other_g]})
    assert bad.status in (403,404),f'Unexpected cross-department response {bad.status}'
    review.get_by_role('button',name='批准并开通',exact=True).click()
    expect(root.locator('dialog[open]')).to_have_count(0)
    assigned=next(r for r in j(admin,'GET','/admin/users')['items'] if r['username']==who)
    saved=j(admin,'GET',f'/admin/users/{assigned["id"]}')
    assert set(saved['group_ids'])=={groups[1],groups[27]} and saved['resource_ids']==[] and saved['department_id']==dep
    member=i['member']; pm=member.new_page()
    i['login'](pm,who,pw)
    effective=j(member,'GET','/me/resources')['items']
    assert {r['id'] for r in effective}=={one,two}
    assert {unused,direct}.isdisjoint({r['id'] for r in effective})
    pm.get_by_text('数据平台 B（另一页选）',exact=True).wait_for()
    i['shot'](pm,'approval-actual-group-access',full=False)
