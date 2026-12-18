#!/usr/bin/env python3
"""Two real departments and a disposable PostgreSQL-backed browser fixture."""
import datetime
import os
import secrets
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from playwright.sync_api import expect, sync_playwright
import native_runner


def run(base, out, width, *_args, **_kwargs):
    out.mkdir(parents=True, exist_ok=True)
    pw = "Lab!8" + secrets.token_hex(14)
    label_a, label_b, label_hidden = "A区光学课题组", "B区材料课题组", "B区已停用课题组"
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ.get("LAB_CHROME") or os.environ.get("CHROMIUM_BIN"))
        g, b, m, anon = [
            browser.new_context(
                viewport={"width": width, "height": 880},
                is_mobile=width < 800,
                has_touch=width < 800,
            ) for _ in range(4)
        ]
        # Deterministic fallback: clipboard permissions vary across headless hosts.
        # Exercise the actual result dialog without sharing the test capability.
        g.add_init_script("Object.defineProperty(navigator,'clipboard',{value:undefined})")

        def req(c, method, path, data=None, status=None):
            opts = {"headers": {"Origin": base, "Content-Type": "application/json"}}
            if data is not None:
                opts["data"] = data
            r = c.request.fetch(base + "/api/v1" + path, method=method, **opts)
            if status is not None:
                assert r.status == status, (method, path, "expected", status, "got", r.status)
            else:
                assert r.ok, (method, path, r.status)
                return r.json()

        post = lambda c, path, d: req(c, "POST", path, d)
        new = lambda path, **d: post(g, "/admin/" + path, d)["id"]
        get = lambda c, path: req(c, "GET", path)
        ids = lambda c, path: {r["id"] for r in get(c, path)["items"]}

        post(g, "/setup", dict(username="fixtureglobal", real_name="Fixture global",
                               email="global@example.invalid", password=pw,
                               bootstrap_token=os.environ["LAB_BOOTSTRAP_TOKEN"]))
        post(g, "/auth/login", dict(username="fixtureglobal", password=pw))
        a_id, b_id = (new("departments", name=k) for k in ("测试 A 区", "测试 B 区"))
        lab_a = new("labs", name=label_a, department_id=a_id)
        lab_b = new("labs", name=label_b, department_id=b_id)
        lab_hidden = new("labs", name=label_hidden, department_id=b_id, active=False)
        role_payload = dict(username="fixturedepb", real_name="Fixture B admin",
                            role="department_admin", department_id=b_id,
                            email="deptb@example.invalid", password=pw)
        new("users", **role_payload)
        member = new("users", username="fixturememberb", real_name="Fixture B member", department_id=b_id,
                     email="memberb@example.invalid", lab_id=lab_b, password=pw)
        post(b, "/auth/login", dict(username=role_payload["username"], password=pw))
        post(m, "/auth/login", dict(username="fixturememberb", password=pw))
        group_a = new("groups", name="A区用户组", department_id=a_id)
        group_b = new("groups", name="B区用户组", department_id=b_id)
        assert ids(g, "/admin/labs?filter.department_id=" + str(b_id)) == {lab_b, lab_hidden}
        assert ids(b, "/admin/labs") == {lab_b, lab_hidden}
        assert ids(b, "/admin/labs?filter.department_id=" + str(a_id)) == set()
        assert ids(b, "/admin/groups") == {group_b} and group_a not in ids(b, "/admin/groups")
        assert member in ids(b, "/admin/users")
        req(anon, "GET", "/admin/labs", status=401)
        req(m, "POST", "/admin/labs", {"name": "forged"}, status=403)
        req(b, "POST", "/admin/labs", {"name": "forged", "department_id": a_id}, status=403)
        req(b, "PATCH", f"/admin/labs/{lab_a}", {"name": "forged"}, status=404)
        req(g, "PATCH", f"/admin/labs/{lab_a}", {"department_id": b_id}, status=422)
        req(b, "PATCH", f"/admin/users/{member}", {"lab_id": lab_a}, status=422)
        req(g, "PATCH", f"/admin/users/{member}", {"lab_id": lab_a}, status=422)
        req(g, "POST", "/admin/users", dict(username="badlab", real_name="Fixture",
            email="badlab@example.invalid", password=pw, lab_id=lab_a, department_id=b_id), status=422)
        assert get(b, f"/admin/users/{member}")["lab_id"] == lab_b

        req(g, "POST", "/admin/labs", {"name": "Missing department"}, status=422)
        req(g, "POST", "/admin/labs", {"name": "Null department", "department_id": None}, status=422)
        implicit = post(b, "/admin/labs", {"name": "B区继承部门"})["id"]
        assert implicit in ids(b, "/admin/labs") and implicit not in ids(g, f"/admin/labs?filter.department_id={a_id}")
        req(b, "PATCH", f"/admin/labs/{implicit}", {"active":False})
        req(g, "POST", "/admin/users", dict(username="legacy_orphan", real_name="Fixture",
            email="orphan@example.invalid", password=pw, lab_id=lab_a), status=422)

        pg, pb, pm, pa = (c.new_page() for c in (g, b, m, anon))
        def go(page, path):
            page.goto(base + "/#/" + path)
        def options(page, selector):
            return page.locator(selector + " option").evaluate_all("es=>es.map(e=>e.value)")
        def shot(page, name):
            page.evaluate("() => document.fonts.ready")
            assert page.evaluate("()=>document.documentElement.scrollWidth<=innerWidth+1")
            page.screenshot(path=out / (name+".png"), animations="disabled",
                            full_page=True, style="#toast{visibility:hidden!important;}")
        def scoped_grid(page, route, good, bad):
            go(page, "admin/" + route)
            grid = page.locator("lab-data-grid")
            expect(grid.locator("tbody")).to_contain_text(good)
            expect(grid).not_to_contain_text(bad)

        scoped_grid(pb, "labs", label_b, label_a)
        shot(pb, "01-B-admin-lab-table")
        scoped_grid(pb, "groups", "B区用户组", "A区用户组")
        scoped_grid(pb, "users", "fixturememberb", "fixtureglobal")
        req(b, "PATCH", f"/admin/labs/{lab_b}", {"active":False})
        pb.locator(f'[data-a=edit-users][data-id="{member}"]').click()
        historical = pb.locator("form[data-f=entity]")
        historical.locator("summary").click()
        expect(historical.locator(f'option[value="{lab_b}"]')).to_have_text(label_b+"（已停用）")
        expect(historical.locator("[name=lab_id]")).to_have_value(str(lab_b))
        historical.locator("[name=real_name]").fill("Fixture B updated")
        historical.get_by_test_id("submit-entity").click()
        expect(pb.locator("dialog[open]")).to_have_count(0)
        still = get(b,f"/admin/users/{member}")
        assert still["real_name"]=="Fixture B updated" and still["lab_id"]==lab_b
        req(b, "PATCH", f"/admin/labs/{lab_b}", {"active":True})
        go(pg, "admin/labs")
        pg.locator("[data-a=edit-labs]:not([data-id])").click()
        assert pg.locator("dialog [name=department_id]").get_attribute("required") is not None
        pg.locator("dialog [data-a=dismiss]").click()

        go(pg, "admin/users")
        inv = pg.locator("form[data-f=invite-copy]")
        inv.locator("[name=invite_department]").select_option(str(a_id))
        inv.locator("summary").click()
        lab_select = inv.locator("[name=pf_lab_id]")
        lab_select.select_option(str(lab_a))
        inv.locator("[name=invite_department]").select_option(str(b_id))
        expect(lab_select.locator(f'option[value="{lab_b}"]')).to_have_count(1)
        expect(lab_select).to_have_value("")
        assert options(pg, 'form[data-f=invite-copy] [name=pf_lab_id]') == ["", str(lab_b)]
        lab_select.select_option(str(lab_b))
        shot(pg, "02-switch-invitation-prefill-from-A-to-B")
        inv.get_by_role("button", name="复制申请链接").click()
        link = pg.locator("dialog[open] [name=invitation_link]")
        expect(link).to_be_visible()
        share = link.input_value()
        assert share.startswith(base + "/#apply=") and f"pf_lab_id={lab_b}" in share
        pg.locator("dialog [data-a=dismiss]").click()
        cap = parse_qs(urlsplit(share).fragment)["apply"][0]
        assert post(anon, "/public/invitations/resolve", {"token": cap})["labs"] == [{"id": lab_b, "name": label_b}]

        pa.goto(share)
        expect(pa.locator("[name=lab_id]")).to_have_value(str(lab_b))
        assert options(pa, "[name=lab_id]") == ["", str(lab_b)]
        shot(pa, "03-enforced-B-prefill")
        pa.goto(share.split("&", 1)[0] + f"&pf_lab_id={lab_a}")
        expect(pa.locator("[name=lab_id]")).to_have_value("")
        assert options(pa, "[name=lab_id]") == ["", str(lab_b)]
        term=(datetime.date.today()+datetime.timedelta(days=30)).isoformat()
        form = dict(real_name="Fixture applicant", email="applyb@example.invalid", student_level="graduate",
                    lab_id=lab_b, reason="合成数据验证", expires_on=term)
        req(anon, "POST", "/applications", {**form,"invite_token":cap,"lab_id":lab_a}, status=422)
        req(anon, "POST", "/applications", {**form,"invite_token":cap,"lab_id":lab_hidden}, status=422)
        post(anon, "/applications", {**form,"invite_token":cap})

        pg.locator(f'[data-a=edit-users][data-id="{member}"]').click()
        dlg = pg.locator('form[data-f=entity]')
        dlg.locator("summary").click()
        assert options(pg, "dialog [name=lab_id]") == ["", str(lab_b)]
        dlg.locator("[name=department_id]").select_option(str(a_id))
        assert options(pg, "dialog [name=lab_id]") == ["", str(lab_a)]
        expect(dlg.locator("[name=lab_id]")).to_have_value("")
        dlg.locator("[name=department_id]").select_option(str(b_id))
        expect(dlg.locator("[name=lab_id]")).to_have_value("")
        assert options(pg, "dialog [name=lab_id]") == ["", str(lab_b)]
        shot(pg, "04-switch-member-editor-back-to-B")
        pg.locator("dialog [data-a=dismiss]").click()

        assert ids(m,"/me/labs")=={lab_b}
        go(pm, "renew")
        expect(pm.locator("[name=lab_id]")).to_have_value(str(lab_b))
        req(m,"POST","/me/renewals",{**form,"lab_id":lab_a},status=422)
        renew_id=post(m,"/me/renewals",{**form,"email":"memberb@example.invalid","expires_on":None})["id"]
        post(g, f"/admin/applications/{renew_id}/reject", {"reason":"Synthetic previous request"})
        req(g, "PATCH", f"/admin/users/{member}", {"lab_id":None})
        go(pm, "resources")
        go(pm, "renew")
        expect(pm.locator("[name=lab_id]")).to_have_value("")
        assert options(pm, "[name=lab_id]") == ["", str(lab_b)]
        shot(pm, "05-renewal-cleared-selection-is-not-revived")
        # A member can exist without a department. Transfer does not grant
        # access to any department's labs and does not rewrite older snapshots.
        req(g, "PATCH", f"/admin/users/{member}", {"department_id":None})
        fresh = post(m, "/auth/login", dict(username="fixturememberb", password=pw))
        assert fresh["department_id"] is None and ids(m,"/me/labs")==set()
        req(m,"POST","/me/renewals",{**form,"lab_id":lab_a},status=422)
        req(m,"POST","/me/renewals",{**form,"lab_id":lab_b},status=422)
        pm.reload()
        expect(pm.get_by_text("暂无所属部门，不选择课题组。")).to_be_visible()
        expect(pm.locator("[name=lab_id]")).to_have_count(0)
        expect(pm.locator("[data-term-unlimited]")).to_be_checked()
        pm.locator("[name=reason]").fill("无部门成员合成延期")
        shot(pm, "06-no-department-renewal-without-lab")
        pm.get_by_test_id("submit-renew").click()
        expect(pm.get_by_role("heading", name="申请记录")).to_be_visible()
        history = get(m,"/me/applications")["items"]
        assert history[0]["snapshot"]["lab_id"] is None and history[0]["snapshot"]["lab_name"] is None
        assert next(row for row in history if row["id"]==renew_id)["snapshot"]["lab_id"]==lab_b
        req(b,"POST",f'/admin/applications/{history[0]["id"]}/approve',{},status=404)
        post(g,f'/admin/applications/{history[0]["id"]}/approve',{})
        assert get(m,"/me")["department_id"] is None
        print(f"PASS {width}px: real PostgreSQL, A/B visibility and admin scope, forged public/renewal/lab/admin writes, lab required, prefill/editor department switches, renewed form follows current membership; no-department renewal remains functional with a null lab and immutable history.")
        browser.close()


if __name__ == "__main__":
    native_runner.run = run
    native_runner.main()
