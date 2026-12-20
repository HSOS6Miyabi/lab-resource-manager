"""App management, provider-independent help and access controls with real navigation and PostgreSQL."""
from playwright.sync_api import expect

def run_apps(i):
    page=i['a']; admin=i['admin']; j=i['jout']; api=i['api']
    root=page.locator('lab-data-grid')
    def shot(label):
        page.locator('#toast.show').wait_for(state='hidden',timeout=7000)
        i['shot'](page,'apps-'+label,full=not page.locator('dialog[open]').count())
    close=lambda:page.locator('dialog').get_by_role('button',name='关闭',exact=True).click()
    def wait_grid():
        page.wait_for_function("() => document.querySelector('lab-data-grid')?.rows && !document.querySelector('lab-data-grid').hasAttribute('aria-busy')")
    def navigation(p, title):
        if not p.get_by_role('link',name=title,exact=True).is_visible():
            p.get_by_role('button',name='打开主导航').click()
        p.get_by_role('link',name=title,exact=True).click()
    dep=j(admin,'POST','/admin/departments',{'name':'联合研究部'})['id']
    host=j(admin,'POST','/admin/resources',{'kind':'server','name':'计算服务器','department_ids':[dep]})['id']
    j(admin,'POST','/admin/resources',{'kind':'application','name':'归档系统','active':False,'department_ids':[]})
    navigation(page,'应用管理')
    expect(page.locator('h1')).to_have_text('应用管理')
    wait_grid(); expect(root).to_contain_text('归档系统')
    expect(root).not_to_contain_text('计算服务器')
    expect(root.get_by_role('button',name='接入配置')).to_have_count(0)
    page.get_by_role('button',name='＋ 新建应用').click()
    expect(page.get_by_role('dialog')).to_contain_text('新增应用')
    expect(page.locator('dialog [data-home-policy]')).to_have_count(0)
    page.get_by_label('应用名称').fill('实验记录簿')
    page.get_by_label('访问地址').fill('https://notebook.example.test/')
    page.get_by_label('简要说明').fill('记录实验数据与结果')
    page.get_by_label('联合研究部',exact=True).check()
    shot('new-application')
    page.get_by_role('button',name='保存应用',exact=True).click()
    expect(page.locator('dialog[open]')).to_have_count(0)
    wait_grid()
    row=root.locator('tr',has_text='实验记录簿')
    expect(row).to_be_visible()
    if page.viewport_size['width']>=1000:
        dep_top=root.get_by_label('查看部门').bounding_box()['y']
        search_top=root.get_by_label('搜索应用').bounding_box()['y']
        assert abs(dep_top-search_top)<2,'Desktop filter controls must align.'
    if page.viewport_size['width'] <= 480:
        wrap=root.locator('.table-wrap')
        assert wrap.evaluate("e=>e.scrollWidth<=e.clientWidth+1"),'App directory needs horizontal scrolling on narrow screen.'
        box=wrap.bounding_box()
        for name in ('接入配置','编辑应用'):
            action=row.get_by_role('button',name=name).bounding_box()
            assert box['x']<=action['x'] and action['x']+action['width']<=box['x']+box['width']+1, 'Action clipped in card.'
        expect(root.get_by_role('table')).to_have_count(1)
        expect(root.get_by_role('columnheader')).to_have_count(4)
    shot('catalog')
    root.get_by_label('搜索应用').fill('实验记录簿')
    expect(root.locator('tbody tr')).to_have_count(1)
    root.get_by_text('组合筛选',exact=True).click()
    root.get_by_label('资源状态').select_option('true')
    wait_grid(); assert row.count()==1
    root.get_by_role('button',name='名称',exact=False).click()
    expect(root.locator('[data-sort-th=name]')).to_have_attribute('aria-sort','ascending')
    expect(row).to_be_visible()
    root.get_by_role('button',name='清除筛选').click()
    wait_grid()
    rid=int(row.get_by_role('button',name='接入配置').get_attribute('data-id'))
    assert j(admin,'GET',f'/admin/sso/apps/{rid}/status')['gate_issued'] is False
    assert api(admin,'GET',f'/admin/sso/apps/{host}/status').status==404
    def setup(): row.get_by_role('button',name='接入配置').click(); expect(page.get_by_label('接入协议')).to_be_visible()
    setup()
    for proto,title in [('oidc','配置应用登录'),('oauth2','配置 API 授权'),('saml','配置 SAML 单点登录'),('ldap','已有 LDAP 目录怎么接？')]:
        page.get_by_label('接入协议').select_option(proto)
        expect(page.get_by_role('heading',name=title)).to_be_visible()
        expect(page.get_by_role('button',name='生成注册配置')).to_have_count(0)
        expect(page.get_by_role('button',name='直接注册到 Keycloak')).to_have_count(0)
        expect(page.locator('[data-client-editor]')).to_have_count(0)
        header=page.locator('#dialog-title').bounding_box()
        close_box=page.locator('dialog[open]').get_by_role('button',name='关闭',exact=True).bounding_box()
        assert abs(header['y']-close_box['y'])<5,'Close must remain top-right.'
        shot(proto+'-setup')
    expect(page.get_by_text('授权检查与令牌',exact=True)).to_be_hidden()
    close()
    setup();page.get_by_text('授权检查与令牌',exact=True).click();page.get_by_role('button',name='生成或轮换权限检查令牌').click()
    expect(page.get_by_role('dialog')).to_contain_text('旧令牌立即失效')
    page.get_by_role('button',name='确认生成令牌').click();expect(page.get_by_label('权限检查令牌')).to_be_visible();close()
    setup();page.get_by_text('查看接入记录',exact=True).click()
    expect(page.locator('.app-progress')).to_contain_text('已签发')
    expect(page.locator('.app-progress')).to_contain_text('不表示应用已配置完成')
    shot('actual-receipts');close()
    row.get_by_role('button',name='编辑应用').click()
    page.get_by_label('简要说明').fill('记录实验数据与结果，支持导出。')
    page.get_by_role('button',name='保存应用',exact=True).click()
    expect(page.locator('dialog[open]')).to_have_count(0);wait_grid()
    assert next(r for r in j(admin,'GET','/admin/resources?filter.kind=application')['items'] if r['id']==rid)['description'].endswith('支持导出。')
    # A department admin can see its resource, but neither the new global nav nor receipt/registration APIs.
    low=i['ctx']();dp=low.new_page()
    try:
        j(admin,'POST','/admin/users',{'username':'dept_app_reviewer','real_name':'部门管理员','email':'review@example.invalid','password':i['dept_password'],'role':'department_admin','department_id':dep})
        i['login'](dp,'dept_app_reviewer',i['dept_password'])
        expect(dp.locator('a[href="#/admin/apps"]')).to_have_count(0)
        i['goto'](dp,'admin/apps');expect(dp.locator('h1')).to_have_text('申请审批')
        assert api(low,'GET',f'/admin/sso/apps/{rid}/status').status==403
        assert api(low,'GET','/admin/sso/legacy-migration').status==403
        assert api(low,'PATCH',f'/admin/resources/{rid}',{'name':'不应修改'}).status==403
    finally:low.close()
