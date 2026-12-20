#!/usr/bin/env python3
"""Compiled browser + actual portal + disposable PostgreSQL; no Samba or RDP issuance.

From repository root:
  PG_BIN=… PG_SHARE=… sh e2e/with-postgres.sh python3 e2e/samba_sid_browser_e2e.py \
      --repo . --dist frontend/dist --backend backend/target/debug/lab-resource-manager \
      --chromium /path/to/chromium --out /tmp/lab-sid-qa-result
"""
import argparse
from contextlib import contextmanager
from functools import partial
from hashlib import sha256, file_digest
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import unquote, urlsplit
import urllib.request

from playwright.sync_api import expect, sync_playwright

ROUTE = "/api/v1/admin/system/samba-sid"


def main():
    parser = argparse.ArgumentParser()
    for name in ("repo","dist","backend","chromium","out"):
        parser.add_argument("--" + name, type=Path, required=True)
    a = parser.parse_args()
    a.out.mkdir(parents=True, exist_ok=False)
    psql = Path(os.environ["PG_BIN"]) / "psql"
    pg = urlsplit(os.environ["DATABASE_URL"])
    assert os.environ.get("LAB_E2E_EPHEMERAL") == "1" and pg.hostname == "127.0.0.1" and pg.path == "/lab_acceptance"
    pg_env = {**os.environ, "PGHOST":pg.hostname, "PGPORT":str(pg.port), "PGUSER":pg.username,
              "PGDATABASE":pg.path[1:], "PGPASSWORD":unquote(pg.password)}
    sys.path.insert(0,str(a.repo.resolve()/"e2e"))
    from native_runner import Proxy, S, free_port

    def sql(cmd):
        return subprocess.run([str(psql),"-XqAt","-v","ON_ERROR_STOP=1","-c",cmd],
                              env=pg_env, capture_output=True, text=True,check=True).stdout.strip()

    who = "qa_admin"
    password = secrets.token_urlsafe(20)+"aB1!"
    bootstrap = secrets.token_hex(32)
    checks={}
    with tempfile.TemporaryDirectory(prefix="samba-browser-qa-") as t:
        w = Path(t)
        exe = w/"lab-resource-manager"
        shutil.copy2(a.backend,exe)
        static = w/"dist"
        shutil.copytree(a.dist,static)
        key=w/"master"
        key.write_bytes(secrets.token_bytes(32))
        key.chmod(0o600)
        apiport=free_port()
        server=S(("127.0.0.1",0),partial(Proxy,apiport=apiport,directory=static))
        base=f"http://127.0.0.1:{server.server_port}"
        bg=threading.Thread(target=server.serve_forever,daemon=True)
        bg.start()
        env={**os.environ,"BIND_ADDR":f"127.0.0.1:{apiport}","PUBLIC_ORIGIN":base,"LAB_COOKIE_SECURE":"false",
             "LAB_BOOTSTRAP_TOKEN":bootstrap,"LAB_MASTER_KEY_FILE":str(key),"LAB_STORAGE_ROOT":str(w/"assets")}

        @contextmanager
        def started():
            with (w/"server.log").open("w+b") as log:
                p=subprocess.Popen([str(exe)],env=env,stdout=log,stderr=log)
                try:
                    for _ in range(150):
                        if p.poll() is not None:
                            log.seek(0)
                            raise AssertionError("Real Rust server exited: "+log.read(800).decode(errors="replace"))
                        try:
                            with urllib.request.urlopen(f"http://127.0.0.1:{apiport}/healthz",timeout=1) as h:
                                assert h.status==200
                                break
                        except OSError:
                            time.sleep(.1)
                    else:
                        log.seek(0)
                        raise AssertionError("Real backend startup timed out: "+log.read(800).decode(errors="replace"))
                    yield
                finally:
                    if p.poll() is None:
                        p.terminate()
                        p.wait(8)

        try:
            with sync_playwright() as pw:
                browser=pw.chromium.launch(executable_path=str(a.chromium),headless=True,args=["--no-sandbox","--disable-gpu"])
                with started():
                    setup=browser.new_context(base_url=base)
                    def req(context,method,url,obj=None):
                        return context.request.fetch(url,method=method,data=obj,headers={"Content-Type":"application/json"})
                    boot=req(setup,"POST","/api/v1/setup",dict(username=who,password=password,bootstrap_token=bootstrap,
                             real_name="实验室合成管理员",email="qaadmin@example.test"))
                    assert boot.ok,boot.status
                    setup.close()

                    def login(context,username):
                        page=context.new_page()
                        page.set_default_timeout(6500)
                        err=[]
                        page.on("pageerror",lambda e: err.append(str(e)))
                        page.goto(base+"/#/login")
                        page.get_by_label("用户名或邮箱").fill(username)
                        page.locator('form[data-f="login"] input[name="password"]').fill(password)
                        page.get_by_role("button",name="登录",exact=True).click()
                        expect(page.get_by_role("heading",name="登录资源中心")).to_have_count(0,timeout=9500)
                        return page,err

                    def enter_panel(page, go=True):
                        if go:
                            page.goto(base+"/#/admin/settings")
                        page.get_by_role("button",name="认证接入",exact=True).click()
                        panel=page.get_by_role("region",name="Samba SID 前缀")
                        box=panel.get_by_role("textbox",name="域 SID 前缀")
                        expect(box).to_be_visible()
                        return panel,box

                    before=sql("SELECT prefix FROM samba_sid_profile WHERE id=1")
                    assert re.fullmatch(r"S-1-5-21-[1-9][0-9]{0,9}-[1-9][0-9]{0,9}-[1-9][0-9]{0,9}",before)
                    checks["generated_initial_matches_db"]=True
                    keep=[]
                    items=((320,"dark","S-1-5-21-4294967295-4294967294-4294967293"),
                           (1440,"light","S-1-5-21-4294967295-4294967290-4294967291"))
                    for width,theme,replacement in items:
                        context=browser.new_context(base_url=base,viewport={"width":width,"height":800},
                                                    color_scheme=theme,reduced_motion="reduce",locale="zh-CN",
                                                    has_touch=width<600)
                        page,errs=login(context,who)
                        responses=[]
                        page.on("response",lambda r, observed=responses: observed.append((r.request.method,r.status))
                                if urlsplit(r.url).path == ROUTE else None)
                        panel,box=enter_panel(page)
                        expect(box).to_have_value(before)
                        can_save=panel.get_by_role("button",name="保存 SID 前缀")
                        refresh=panel.get_by_role("button",name="刷新当前值")
                        assert panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1")
                        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
                        x,y=can_save.bounding_box(),refresh.bounding_box()
                        gap_x=max(y["x"]-x["x"]-x["width"],x["x"]-y["x"]-y["width"],0)
                        gap_y=max(y["y"]-x["y"]-x["height"],x["y"]-y["y"]-y["height"],0)
                        gap=round(math.hypot(gap_x,gap_y),2)
                        assert gap>=8 and min(x["height"],y["height"])>=44
                        box.fill(replacement+"-500")
                        expect(box).to_have_value(replacement+"-500")
                        if width<600:
                            can_save.tap()
                        else:
                            can_save.click()
                        expect(panel.get_by_role("alert")).to_contain_text("不要附加账户或组的编号")
                        assert all(m!="PUT" for m,s in responses)
                        assert sql("SELECT prefix FROM samba_sid_profile WHERE id=1")==before
                        box.fill(replacement)
                        with page.expect_response(lambda r: urlsplit(r.url).path==ROUTE and r.request.method=="PUT") as response:
                            if width<600:
                                can_save.tap()
                            else:
                                can_save.click()
                        assert response.value.status==200 and response.value.json()=={"prefix":replacement,"locked":False}
                        expect(page.locator("#toast")).to_contain_text("前缀已保存")
                        expect(box).to_have_value(replacement)
                        assert sql("SELECT prefix FROM samba_sid_profile WHERE id=1")==replacement
                        page.reload()
                        # Tab is typically encoded in the URL; tolerate a default-settings landing.
                        if not panel.count():
                            page.get_by_role("button",name="认证接入",exact=True).click()
                        expect(box).to_have_value(replacement)
                        assert not errs
                        panel.screenshot(path=str(a.out/f"{width}-{theme}-saved.png"),animations="disabled")
                        checks[f"{width}-{theme}"]={"action_gap_css_px":gap,"initial":before,
                                                   "saved":replacement,"real_api_status":responses,
                                                   "document_overflow":False}
                        before=replacement
                        keep.append((context,page,errs,width,theme))
                    assert sql("SELECT count(*) FROM audit_actions_readable WHERE action='system.samba_sid.updated'")=="2"

                    admin=keep[1][0]
                    d=req(admin,"POST","/api/v1/admin/departments",{"name":"测试权限范围"})
                    assert d.ok
                    dep=d.json()["id"]
                    for username,role in [("qa_dep","department_admin"),("qa_member","member")]:
                        made=req(admin,"POST","/api/v1/admin/users",dict(username=username,password=password,
                                 real_name="合成用户",email=username+"@example.test",department_id=dep,role=role))
                        assert made.ok
                        lower=browser.new_context(base_url=base)
                        page,errors=login(lower,username)
                        read=[]
                        page.on("request",lambda r: read.append(urlsplit(r.url).path)
                                if urlsplit(r.url).path==ROUTE else None)
                        page.goto(base+"/#/admin/settings")
                        page.wait_for_url("**/#/admin/applications" if role=="department_admin" else "**/#/resources")
                        assert page.get_by_role("region",name="Samba SID 前缀").count()==0
                        assert not read and not errors
                        assert req(lower,"GET",ROUTE).status==403
                        assert req(lower,"PUT",ROUTE,{"prefix":"S-1-5-21-1-2-3"}).status==403
                        checks["denied_"+role]=True
                        lower.close()
                    anonymous=browser.new_context(base_url=base)
                    assert req(anonymous,"GET",ROUTE).status==401
                    assert req(anonymous,"PUT",ROUTE,{"prefix":"S-1-5-21-1-2-3"}).status==401
                    checks["denied_anonymous"]=True
                    anonymous.close()
                    assert sql("SELECT prefix FROM samba_sid_profile WHERE id=1")==before
                    cookie_states=[(ctx.storage_state(),width,theme) for ctx,_,_,width,theme in keep]
                    for ctx,_,_,_,_ in keep:
                        ctx.close()
                    print("PASS: compiled UI at 320 dark / 1440 light reads real generated SID, saves to PostgreSQL, reloads; anonymous + member + dept admin cannot read or change.",flush=True)

                with started():
                    # A genuinely new browser document after the second service process starts;
                    # only session cookies are retained in memory.
                    keep=[]
                    for cookies,width,theme in cookie_states:
                        ctx=browser.new_context(base_url=base,storage_state=cookies,
                                                viewport={"width":width,"height":800},
                                                color_scheme=theme,reduced_motion="reduce",locale="zh-CN")
                        page=ctx.new_page()
                        page.set_default_timeout(6500)
                        errs=[]
                        page.on("pageerror",lambda error,target=errs: target.append(str(error)))
                        keep.append((ctx,page,errs,width,theme))
                    mob_page=keep[0][1]
                    desk_page=keep[1][1]
                    desk_panel,desk_box=enter_panel(desk_page)
                    expect(desk_box).to_have_value(before)
                    desk_box.fill("S-1-5-21-11-22-33")
                    expect(desk_box).to_have_value("S-1-5-21-11-22-33")
                    assert sql(f"SELECT pin_samba_sid_prefix('{before}')")=="t"
                    with desk_page.expect_response(lambda r: urlsplit(r.url).path==ROUTE and r.request.method=="PUT") as conflict:
                        desk_panel.get_by_role("button",name="保存 SID 前缀").click()
                    assert conflict.value.status==409,(conflict.value.status,conflict.value.request.post_data_json,conflict.value.json())
                    expect(desk_panel.get_by_role("alert")).to_contain_text("已锁定")
                    desk_panel.get_by_role("button",name="刷新当前值").click()
                    expect(desk_panel.get_by_role("status")).to_contain_text("已锁定")
                    expect(desk_box).to_have_value(before)
                    assert desk_box.evaluate("e=>e.readOnly")
                    mob_panel,mob_box=enter_panel(mob_page)
                    expect(mob_box).to_have_value(before)
                    assert mob_box.evaluate("e=>e.readOnly")
                    for _,page,errors,width,theme in keep:
                        panel=page.get_by_role("region",name="Samba SID 前缀")
                        box=panel.get_by_role("textbox",name="域 SID 前缀")
                        expect(panel.get_by_role("button",name="保存 SID 前缀")).to_have_count(0)
                        expect(box).to_have_value(before)
                        box.evaluate("e=>{e.focus();e.select()}")
                        assert box.evaluate("e=>e.value.substring(e.selectionStart,e.selectionEnd)")==before
                        assert not errors
                        panel.screenshot(path=str(a.out/f"{width}-{theme}-locked.png"),animations="disabled")
                    assert sql("SELECT count(*) FROM audit_actions_readable WHERE action='system.samba_sid.updated'")=="2"
                    assert sql("SELECT prefix FROM samba_sid_profile WHERE id=1")==before
                    checks.update(persisted_process_restart=True,pinned_readonly_and_selectable=True,
                                  stale_submit_real_status=409,total_successful_audit_rows=2)
                    for ctx,_,_,_,_ in keep:
                        ctx.close()
                    print("PASS: second real Rust process reads persisted SID; PostgreSQL fixture pin yields in-flight 409 and read-only, selectable SID after refresh; no third audit row.",flush=True)
                browser.close()
        finally:
            server.shutdown()
            server.server_close()
            bg.join(5)
        checks["backend_sha256"]=file_digest(exe.open("rb"),"sha256").hexdigest()
        checks["frontend_assets_sha256"]={p.name:sha256(p.read_bytes()).hexdigest() for p in static.glob("assets/index-*")}
        checks["coverage"]="actual Chromium bundled SPA / real Rust / disposable PostgreSQL; test-only lock via SQL; no Samba SID issuance"
        (a.out/"receipt.json").write_text(json.dumps(checks,ensure_ascii=False,indent=2)+"\n")

if __name__=="__main__":
    main()
