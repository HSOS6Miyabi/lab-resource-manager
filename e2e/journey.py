"""Independent UI journey. Only a loopback, empty synthetic instance may be initialized.
No interception, fake API state, or console logging of forms/cookies/passwords."""
from __future__ import annotations
import argparse, datetime, hashlib, json, os, re, secrets, subprocess, sys, time
from pathlib import Path
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright, expect

def run(base, out, width, mail=None, avatar_digest=None, departments=False, transfer_only=False, home_only=False, pam_tls=None, apps_only=False, approval_groups_only=False, shared_groups_only=False):
    parsed=urlsplit(base); assert parsed.hostname in {"127.0.0.1","localhost","::1"}
    assert os.environ.get("LAB_E2E_EPHEMERAL")=="1", "requires isolated, explicitly disposable test DB"
    root=Path(out); root.mkdir(parents=True,exist_ok=False); steps=[]; failures=[]
    adminpw="Qa-Admin!"+secrets.token_hex(8); suffix=secrets.token_hex(2)
    userpw=None; srcov=None
    with sync_playwright() as p:
        browser=p.chromium.launch(executable_path=os.getenv("LAB_CHROME") or None,args=["--disable-dev-shm-usage"],headless=True)
        def ctx():
            c=browser.new_context(viewport={"width":width,"height":850},has_touch=width<600,is_mobile=width<600,locale="zh-CN",timezone_id="UTC",reduced_motion="reduce")
            c.set_default_timeout(6000)
            return c
        admin=ctx(); anon=ctx(); member=ctx(); a=admin.new_page(); f=anon.new_page(); m=member.new_page()
        def report():
            (root/"manifest.json").write_text(json.dumps({"mode":"real Chromium + actual application API; local synthetic dataset","redaction":"in-control blank + screenshot CSS + pixel mask; invitation link and approval mail explicitly redacted","viewport_width":width,"browser":browser.version,"steps":steps,"failures":failures},ensure_ascii=False,indent=2))
        def shot(page,label,verify=True,full=True):
            # Ensure copied/plain initial passwords, tokens, and credentials never leave the test process.
            page.evaluate("() => document.fonts.ready")
            dims=page.evaluate("() => ({v:document.documentElement.clientWidth,doc:document.documentElement.scrollWidth})")
            name=f"{len(steps)+1:03d}-{label}.png"; dest=root/name
            # Native top-layer dialogs may render above a Playwright mask. Remove sensitive values
            # from the paintable controls themselves for this frame as well, restore in finally
            # without dispatching input/change. Synthetic sample credentials never enter the PNG.
            fields=':is(input,textarea):is([type=password],[name*=password i],[name*=token i],[name*=secret i],[name*=registration i],[name*=invite_url i],[name*=invitation_url i],[name=invitation_link],[name=access_key])'
            page.evaluate("""sel=>{
               window.__qaRedactions=new Map(); window.__qaText=new Map();
               const sensitive=val=>typeof val==='string'&&(/#(?:apply|invite|verify_email|reset_password)=/i.test(val)||/^[a-fA-F0-9]{64}$/.test(val.trim()));
               for(const e of document.querySelectorAll('input,textarea')) if(e.matches(sel)||sensitive(e.value)){
                 window.__qaRedactions.set(e,e.value); e.value=''; e.dataset.qaSecretMask='1';
               }
               const visit=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT);
               let node; while((node=visit.nextNode())) if(!node.parentElement.matches('script,style')&&sensitive(node.nodeValue)){
                 window.__qaText.set(node,node.nodeValue); node.nodeValue='[私有链接已遮蔽]';
               }
             }""", fields)
            try:
                assert page.evaluate("""()=>[...document.querySelectorAll('[data-qa-secret-mask]')].every(e=>e.value==='')""")
                page.screenshot(path=str(dest),full_page=full,animations="disabled",mask=[page.locator(fields)],mask_color="#666666",style="[data-qa-secret-mask]{color:transparent!important;-webkit-text-fill-color:transparent!important;text-shadow:none!important;caret-color:transparent!important;background:#666!important}")
            finally:
                page.evaluate("""()=>{for(const [e,v] of window.__qaRedactions??[]){e.value=v;delete e.dataset.qaSecretMask}for(const [n,v] of window.__qaText??[])n.nodeValue=v;delete window.__qaText;delete window.__qaRedactions}""")
            steps.append({"step":label,"file":name,"sha256":hashlib.sha256(dest.read_bytes()).hexdigest(),"viewport":dims["v"],"document":dims["doc"]});report()
            if verify: assert dims["v"]==width,f"viewport meta mismatch {label}: expected {width}, actual {dims}"
            if verify: assert dims["doc"]<=dims["v"]+1,f"root horizontal overflow {label} {dims}"
        def goto(page,path):
            target=base+"/#/"+path
            if page.url==target: page.reload()
            else: page.goto(target)
            page.wait_for_load_state("networkidle"); page.locator("#main").first.wait_for()
            g=page.locator("lab-data-grid")
            if g.count(): page.wait_for_function("() => !document.querySelector('lab-data-grid')?.hasAttribute('aria-busy')")
        def fill(page,form,key,value):
            x=page.locator(f"form[data-f='{form}'] [name='{key}']").first
            if x.evaluate("e=>e.tagName")=="SELECT": x.select_option(str(value))
            else: x.fill(str(value))
            shot(page,form+"-"+key)
        def click(page,locator,label):
            locator.click(); page.wait_for_timeout(160);shot(page,label)
        def submit(page,form):
            click(page,page.get_by_test_id("submit-"+form),form+"-submit")
        def api(c,method,path,data=None):
            opts={"headers":{"Origin":base,"Content-Type":"application/json"}}
            if data is not None: opts["data"]=data
            return c.request.fetch(base+"/api/v1"+path,method=method,**opts)
        def jout(c,method,path,data=None):
            r=api(c,method,path,data); assert r.ok, f"{method} {path} -> {r.status}"; return r.json()
        def login(page,user,pw):
            goto(page,"login"); fill(page,"login","username",user);fill(page,"login","password",pw);submit(page,"login")
            expect(page.get_by_test_id("submit-login")).to_have_count(0)
        def entity(k,data):
            goto(a,"admin/"+k);click(a,a.locator(f"button[data-a='edit-{k}']:not([data-id])"),"open-"+k)
            for key,value in data.items(): fill(a,"entity",key,value)
            submit(a,"entity");expect(a.locator("dialog[open]")).to_have_count(0)
        def ready_grid(page):
            page.wait_for_function("() => document.querySelector('lab-data-grid')?.rows && !document.querySelector('lab-data-grid').hasAttribute('aria-busy')")
        def gridcheck(k,sort,filters):
            goto(a,"admin/"+k);ready_grid(a);g=a.locator("lab-data-grid")
            click(a,g.locator('summary'),k+"-filters-open")
            for field,val in filters.items():
                x=g.locator("[data-filter-key='"+field+"']")
                if x.evaluate("e=>e.tagName")=="SELECT": x.select_option(val)
                else: x.fill(val)
                a.wait_for_timeout(420);ready_grid(a);shot(a,k+"-filter-"+field)
            rows=g.evaluate("el=>el.rows")
            assert rows and all(all(str(r.get(key,''))==val for key,val in filters.items()) for r in rows),f"filter AND mismatch in {k}"
            click(a,g.locator('[data-sort="'+sort+'"]'),k+"-sort-asc");ready_grid(a)
            assert g.locator('[data-sort-th="'+sort+'"]').get_attribute('aria-sort')=="ascending"
            click(a,g.locator('[data-sort="'+sort+'"]'),k+"-sort-desc");ready_grid(a)
            assert g.locator('[data-sort-th="'+sort+'"]').get_attribute('aria-sort')=="descending"
        dept_password="Qa-Scope!"+secrets.token_hex(8)
        hooks=dict(base=base,jout=jout,api=api,a=a,admin=admin,anon=anon,anon_page=f,member=member,ctx=ctx,shot=shot,login=login,goto=goto,click=click,submit=submit,fill=fill,mail=mail,dept_password=dept_password,pam_tls=pam_tls,out=root)
        try:
            assert not jout(anon,"GET","/setup")["initialized"],"refusing a nonempty workspace"
            goto(a,"setup");shot(a,"setup-empty")
            for key,val in {"bootstrap_token":os.environ["LAB_BOOTSTRAP_TOKEN"],"real_name":"合成管理员","username":"fixture_admin","email":"qa-admin@example.invalid","password":adminpw}.items():fill(a,"setup",key,val)
            submit(a,"setup");a.wait_for_url("**/#/login");login(a,"fixture_admin",adminpw);expect(a.locator("h1")).to_have_text("申请审批")
            if shared_groups_only:
                from shared_group_journey import run_shared_groups
                run_shared_groups(hooks);report();return
            if approval_groups_only:
                from approval_groups_journey import run_approval_groups
                run_approval_groups(hooks);report();return
            if apps_only:
                from apps_journey import run_apps
                run_apps(hooks);report();return
            if home_only:
                from home_journey import run_homes
                run_homes(hooks);report();return
            if transfer_only:
                from department_regression import depart_start,resource_dep,verify_transfer
                d=depart_start(hooks);dep=d["a"]["id"]
                jout(admin,"POST","/admin/labs",{"name":"合成光学组","department_id":dep})
                jout(admin,"POST","/admin/resources",{"name":"QA-A",**resource_dep(dep),"kind":"server"})
                jout(admin,"PATCH","/me/preferences",{"preferred_department_id":dep})
                verify_transfer(hooks,d);report();return
            if mail:
                goto(a,"admin/settings");click(a,a.locator('[data-tab="mail"]'),"mail-settings")
                for key,v in {"host":"127.0.0.1","port":mail.server_address[1],"mode":"local_capture","from":"lab@example.invalid"}.items():fill(a,"smtp",key,v)
                submit(a,"smtp"); cfg=jout(admin,"GET","/admin/settings/smtp");assert cfg.get("host")=="127.0.0.1", "unexpected config summary"
                fill(a,"smtp-test","to","qa-test@example.invalid");submit(a,"smtp-test");mail.match("qa-test@example.invalid","SMTP 测试成功")
            if departments:
                from department_regression import depart_start,invite_open,invite_lifecycle,verify_scope,resource_dep
                scope=depart_start(hooks)
                dep=scope["a"]["id"]
                # Primary workflow is completed in two distinct browser roles. Global creates the
                # invite; a department administrator can approve and edit the departmental records.
                da=scope['dept_session']
                lab=jout(admin,"POST","/admin/labs",{"name":"合成光学组","department_id":dep})
                lab_id=lab['id']
                ra=jout(admin,"POST","/admin/resources",{"name":"QA-A",**resource_dep(dep),"kind":"server","instructions":"仅 A 获授权用户可见的合成连接说明"})
                rb=jout(admin,"POST","/admin/resources",{"name":"QA-B",**resource_dep(dep),"kind":"application","instructions":"其他同部门应用"})
                group=jout(admin,"POST","/admin/groups",{"name":"合成课题成员组","department_id":dep})
                today=datetime.date.today();exp=(today+datetime.timedelta(days=160)).isoformat()
                application={"real_name":"李田所","email":"qa-member@example.invalid","lab_id":lab_id,"student_level":"graduate","student_number":"A00123","enrollment_year":"2024","expires_on":exp,"reason":"合成研究项目需计算到结题日期。"}
                forged={**application,"student_number":"B00456","email":"qa-cross@example.invalid"}
                invite_token=invite_open(hooks,scope,forged)
                submit(f,"apply");assert not f.locator("form").evaluate("e=>e.checkValidity()")
            else:
                entity("labs",{"name":"合成光学组"})
                labs=jout(anon,"GET","/public/labs")["items"];lab_id=next(x["id"] for x in labs if x["name"]=="合成光学组")
                entity("resources",{"name":"QA-A","kind":"server","instructions":"仅 A 获授权用户可见的合成连接说明"})
                entity("resources",{"name":"QA-B","kind":"application","instructions":"私有测试 B：未授权不披露"})
                rsrc=jout(admin,"GET","/admin/resources")["items"];ra=next(i for i in rsrc if i["name"]=="QA-A");rb=next(i for i in rsrc if i["name"]=="QA-B")
                entity("groups",{"name":"合成课题成员组"})
                goto(f,"apply");shot(f,"application-empty");submit(f,"apply");assert not f.locator("form").evaluate("e=>e.checkValidity()")
                today=datetime.date.today();exp=(today+datetime.timedelta(days=160)).isoformat()
                application={"real_name":"李田所","email":"qa-member@example.invalid","lab_id":lab_id,"student_level":"graduate","student_number":"A00123","enrollment_year":"2024","expires_on":exp,"reason":"合成研究项目需计算到结题日期。"}
            for key,val in application.items():fill(f,"apply",key,val)
            submit(f,"apply");expect(f.locator("h1")).to_have_text("申请已提交")
            if departments: primary_id=invite_lifecycle(hooks,scope,invite_token,application)
            gridcheck("applications","real_name",{"real_name":"李田所","status":"pending"})
            approver=scope["dept_page"] if departments else a
            goto(approver,"admin/applications");ready_grid(approver)
            review=f'button[data-a=review][data-id="{primary_id}"]' if departments else 'button[data-a=review]'
            click(approver,approver.locator(review).first,"approval-open")
            ap=approver.locator("form[data-f=approve]"); actual_user=ap.locator("[name=username]").input_value()
            if departments:
                assert re.fullmatch(r'litiansuo[_-]?[0-9]+',actual_user), 'existing identical pinyin from different department has not produced an available numeric suffix'
                expect(approver.locator('dialog[open]')).not_to_contain_text("other-dpt-canary@example.invalid")
            else: assert actual_user=="litiansuo"
            inp=ap.locator("[name=password]");userpw=inp.input_value()
            assert inp.get_attribute("type")=="text" and len(userpw)==12 and all(re.search(pattern,userpw) for pattern in [r"[A-Z]",r"[a-z]",r"[0-9]",r"[^A-Za-z0-9]"])
            ap.locator(f'[name=resource_ids][value="{ra["id"]}"]').check();shot(approver,"grant-one-not-both");submit(approver,"approve");expect(approver.locator("dialog[open]")).to_have_count(0)
            if mail:
                from mailfixture import body,token_link
                em=ctx();ep=em.new_page();vmail=mail.match("qa-member@example.invalid","验证你的邮箱")
                mail.absent("qa-member@example.invalid","你的实验室账号已开通"); assert not em.cookies()
                ep.goto(token_link(vmail,base));ep.get_by_test_id("submit-verify").wait_for();shot(ep,"verify-new-address");submit(ep,"verify")
                initial=mail.match("qa-member@example.invalid","你的实验室账号已开通");assert actual_user in body(initial) and userpw in body(initial)
                import html
                display=initial.get_body(preferencelist=('html',)).get_content().replace(html.escape(userpw),"[初始密码已遮蔽]").replace(userpw,"[初始密码已遮蔽]")
                assert userpw not in display
                mailpage=em.new_page();mailpage.set_content(display);shot(mailpage,"captured-approval-email-masked");mailpage.close()
            login(m,actual_user,userpw);expect(m.locator("h1")).to_have_text("我的资源")
            assigned=jout(member,"GET","/me/resources");assert "QA-A" in json.dumps(assigned) and "QA-B" not in json.dumps(assigned)
            assert api(member,"GET","/admin/resources").status==403
            assert api(member,"GET",f'/resources/{rb["id"]}/attachments').status in [403,404]
            shot(m,"member-only-authorized-resource")
            if departments:
                mi=jout(member,"GET","/me"); assert mi.get("department_id")==dep
                app=next(q for q in jout(admin,"GET","/admin/applications")["items"] if q["snapshot"]["email"]==application["email"])
                verify_scope(hooks,scope,mi["id"],lab_id,ra["id"],group["id"],app["id"])
                bench=Path(__file__).resolve().parent.parent/"performance/bench_http.py"
                if bench.exists():
                    cookie="; ".join(f"{x['name']}={x['value']}" for x in member.cookies())
                    with (root/"member-benchmark.json").open("w") as dest:
                        subprocess.run([sys.executable,str(bench),"--base",base,"--requests","300","--concurrency","8","--member-resources"],env={**os.environ,"LAB_BENCH_COOKIE":cookie},stdout=dest,check=True)
            goto(m,"profile");shot(m,"member-profile");fill(m,"profile","real_name","合成成员甲");submit(m,"profile")
            assert jout(member,"GET","/me")["real_name"]=="合成成员甲"
            if mail:
                raw=m.evaluate("""() => {let c=document.createElement('canvas');c.width=1120;c.height=870;let g=c.getContext('2d');g.fillStyle='#049';g.fillRect(0,0,1120,870);g.fillStyle='#fff';for(let i=0;i<1120;i+=4)g.fillRect(i,i%900,4,80);return c.toDataURL('image/png').split(',')[1]}""")
                import base64
                before=[];m.on("request",lambda req: before.append(req.method) if "/me/avatar" in req.url and req.method=="PUT" else None)
                m.locator("#avatar-input").set_input_files({"name":"synthetic-large.png","mimeType":"image/png","buffer":base64.b64decode(raw)})
                m.locator("#avatar-crop").wait_for();shot(m,"local-avatar-crop");assert not before
                with m.expect_response(lambda r:"/me/avatar" in r.url and r.request.method=="PUT",timeout=30000) as av:
                    m.locator('[data-a=avatar-save]').click()
                assert av.value.ok, "AVIF rejected: "+str(av.value.status)
                assert av.value.request.headers["content-type"]=="image/avif"; assert len(before)==1
                digest,size=avatar_digest()
                persisted=member.request.get(base+"/api/v1/me/avatar")
                assert persisted.ok, "avatar GET status "+str(persisted.status)
                avbytes=persisted.body()
                assert len(avbytes)==size and hashlib.sha256(avbytes).digest()==digest and b'ftyp' in avbytes[:32], f"stored AVIF mismatch upload={size} stored={len(avbytes)}"
                shot(m,"avatar-local-avif-persisted");goto(m,"profile");img=m.get_by_alt_text("当前头像")
                expect(img).to_be_visible();assert img.evaluate("e=>e.naturalWidth")==256;shot(m,"avatar-shown-after-reload")
                if os.getenv("LAB_TEST_S3_URL"):
                    goto(a,"admin/settings");click(a,a.locator("[data-tab=storage]"),"storage-settings-open")
                    for k,v in {"kind":"s3","endpoint":os.environ["LAB_TEST_S3_URL"],"bucket":"fixture","region":"us-east-1","access_key":"S3RVER","secret_key":"S3RVER"}.items(): fill(a,"storage",k,v)
                    a.locator("[name=allow_http]").check();shot(a,"enable-loopback-fixture-http");submit(a,"storage")
                    assert jout(admin,"GET","/admin/settings/storage").get("kind")=="s3"
                    click(a,a.locator("[data-a=storage-test]"),"s3-connection-test")
                    m.locator("#avatar-input").set_input_files({"name":"fixture.png","mimeType":"image/png","buffer":base64.b64decode(raw)})
                    m.locator("#avatar-crop").wait_for();shot(m,"s3-avatar-crop")
                    with m.expect_response(lambda r:"/me/avatar" in r.url and r.request.method=="PUT",timeout=30000) as sav:m.locator("[data-a=avatar-save]").click()
                    assert sav.value.ok, "S3 avatar PUT returned "+str(sav.value.status)
                    avb=member.request.get(base+"/api/v1/me/avatar").body();assert avatar_digest()==(hashlib.sha256(avb).digest(),len(avb)), "S3 AVIF differs at storage"
                    directory=Path(os.environ["LAB_TEST_S3_FIXTURE"]);assert directory.name.startswith("lab6-test-s3-")
                    assert any(p.is_file() and p.stat().st_size==len(avb) and p.read_bytes()==avb for p in directory.rglob('*')),"same AVIF not found in isolated real S3 fixture"
                    shot(m,"s3-avatar-original-avif-verified")
                goto(a,"admin/resources");ready_grid(a);click(a,a.locator('button[data-a=manage-files][data-id="'+str(ra['id'])+'"]'),"attachment-open")
                a.locator("form[data-f=upload-file] input[type=file]").set_input_files({"name":"readme.txt","mimeType":"text/plain","buffer":b"Only synthetic fixture."});shot(a,"attachment-selected");submit(a,"upload-file")
                lst=jout(member,"GET",'/resources/'+str(ra['id'])+'/attachments')["items"];assert len(lst)==1
                fid=lst[0]["id"];rr=member.request.get(base+"/api/v1/attachments/"+str(fid));assert rr.ok and rr.body()==b"Only synthetic fixture."
                a.locator('[data-a=dismiss]').click()
            goto(m,"renew");shot(m,"renew-prefilled");assert m.locator("[name=student_number]").input_value()=="A00123"
            fill(m,"renew","expires_on",(today+datetime.timedelta(days=270)).isoformat());fill(m,"renew","reason","延期至第二阶段结束");submit(m,"renew")
            h=jout(member,"GET","/me/applications")["items"];assert len(h)==2
            original=next(i for i in h if i["kind"]!="renewal");assert original["snapshot"]["student_number"]=="A00123" and original["snapshot"]["expires_on"]==exp
            if mail and a.locator('button[aria-label="刷新当前列表"]').count() and 'admin/applications' in a.url:
                click(a,a.locator('button[aria-label="刷新当前列表"]'),"refresh-open-approvals")
            else: goto(a,"admin/applications")
            renewal_id=next(i["id"] for i in h if i["kind"]=="renewal")
            ready_grid(a);click(a,a.locator(f'button[data-a=review][data-id="{renewal_id}"]').first,"renewal-approval-open");submit(a,"approve");expect(a.locator("dialog[open]")).to_have_count(0)
            gridcheck("users","username",{"username":actual_user,"role":"member"})
            gridcheck("resources","name",{"name":"QA-A","kind":"server"})
            # Change grants via real API to independently verify member cannot see old server after revocation.
            u=next(i for i in jout(admin,"GET","/admin/users")["items"] if i["username"]==actual_user)
            grp=next(i for i in jout(admin,"GET","/admin/groups")["items"] if i["name"]=="合成课题成员组")
            jout(admin,"PUT",f'/admin/groups/{grp["id"]}/grants',{"resource_ids":[rb["id"]],"user_ids":[u["id"]]})
            jout(admin,"PUT",f'/admin/users/{u["id"]}/grants',{"resource_ids":[],"group_ids":[grp["id"]]})
            rows=jout(member,"GET","/me/resources")["items"];assert [i["name"] for i in rows]==["QA-B"]
            goto(m,"resources");shot(m,"group-grant-only")
            jout(admin,"PUT",f'/admin/users/{u["id"]}/grants',{"resource_ids":[],"group_ids":[]})
            assert not jout(member,"GET","/me/resources")["items"]
            goto(m,"resources");shot(m,"revoked-empty")
            if mail:
                assert member.request.get(base+"/api/v1/attachments/"+str(fid)).status in [403,404]
                renewed=mail.match("qa-member@example.invalid","账号延期审批结果");assert userpw not in body(renewed)
                goto(m,"profile");fill(m,"change-email","new_email","new-qa-member@example.invalid");submit(m,"change-email")
                assert jout(member,"GET","/me")["email"]=="qa-member@example.invalid"
                ch=mail.match("new-qa-member@example.invalid","验证你的邮箱");ep.goto(token_link(ch,base));ep.get_by_test_id("submit-verify").wait_for();shot(ep,"email-change-confirm");submit(ep,"verify")
                assert jout(member,"GET","/me")["email"]=="new-qa-member@example.invalid"
                goto(ep,"forgot");fill(ep,"forgot","email","new-qa-member@example.invalid");submit(ep,"forgot")
                rem=mail.match("new-qa-member@example.invalid","重置你的密码");link=token_link(rem,base)
                ep.goto(link);ep.get_by_test_id("submit-reset").wait_for();repl="Qa-Reset!"+secrets.token_hex(8);fill(ep,"reset","new_password",repl);submit(ep,"reset")
                expect(ep.locator('form[data-f=login]')).to_be_visible()
                assert api(member,"GET","/me").status in [401,403]
                assert api(anon,"POST","/auth/reset-password",{"token":link.split("=")[-1],"password":"Unused-Reset1!"}).status>=400
                login(ep,actual_user,repl);expect(ep.locator("h1")).to_have_text("我的资源")
                goto(a,"admin/settings");click(a,a.locator('[data-tab=mail]'),"switch-mail")
                a.locator('form[data-f=notifications] [name=password_reset]').uncheck();shot(a,"disable-reset-mail");submit(a,"notifications")
                assert not jout(anon,"GET","/public/mail-capabilities")["password_reset"]
            goto(a,"admin/audit");ready_grid(a);shot(a,"admin-audit")
            if departments:
                from department_regression import verify_preferences,verify_transfer
                verify_preferences(hooks,scope)
                verify_transfer(hooks,scope)

            assert not any(s in json.dumps(jout(admin,"GET","/admin/audit")) for s in [userpw,adminpw])
            report()
        except Exception as e:
            failures.append(type(e).__name__+": "+(str(e).splitlines() or ['assertion failed without detail'])[0][:260]);report()
            raise
        finally:
            browser.close()
if __name__=="__main__":
    x=argparse.ArgumentParser();x.add_argument("--base",required=True);x.add_argument("--out",required=True);x.add_argument("--width",type=int,choices=(360,390,1440),required=True)
    a=x.parse_args();run(a.base,a.out,a.width)
