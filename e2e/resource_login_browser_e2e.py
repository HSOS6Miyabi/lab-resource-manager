#!/usr/bin/env python3
"""Actual Vite SPA, Rust, PostgreSQL and authenticated synthetic TLS host receipts.
Run via e2e/with-postgres.sh; no production data, networking, SSH or PAM changes."""
import argparse
import datetime as dt
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import unquote, urlsplit
import urllib.request
from playwright.sync_api import sync_playwright, expect

API = "/api/v1"
LOG = "/resource-login-logs"
RETENTION = "/admin/settings/resource-login-retention"


def run(a):
    pg = urlsplit(os.environ["DATABASE_URL"])
    assert os.environ.get("LAB_E2E_EPHEMERAL") == "1" and pg.hostname == "127.0.0.1" and pg.path == "/lab_acceptance"
    sql_env = {**os.environ, "PGHOST": pg.hostname, "PGPORT": str(pg.port), "PGUSER": pg.username,
               "PGDATABASE": pg.path[1:], "PGPASSWORD": unquote(pg.password)}
    psql = Path(os.environ["PG_BIN"]) / "psql"
    a.out.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(a.repo.resolve() / "e2e"))
    from native_runner import Proxy, S, free_port, pam_tls_fixture

    def sql(stmt):
        return subprocess.run([str(psql), "-XqAt", "-v", "ON_ERROR_STOP=1", "-c", stmt],
                              env=sql_env, check=True, capture_output=True, text=True).stdout.strip()

    password, bootstrap = secrets.token_urlsafe(18) + "Qa8!", secrets.token_hex(32)
    with tempfile.TemporaryDirectory(prefix="logs-ui-pg-qa-") as where:
        d = Path(where)
        exe, dist, key = d / "portal", d / "static", d / "master"
        shutil.copy2(a.backend, exe)
        shutil.copytree(a.dist, dist)
        key.write_bytes(secrets.token_bytes(32))
        key.chmod(0o600)
        port = free_port()
        proxy = S(("127.0.0.1", 0), partial(Proxy, apiport=port, directory=dist))
        base = f"http://127.0.0.1:{proxy.server_port}"
        thread = threading.Thread(target=proxy.serve_forever, daemon=True)
        thread.start()
        env = {**os.environ, "BIND_ADDR": f"127.0.0.1:{port}", "PUBLIC_ORIGIN": base,
               "LAB_COOKIE_SECURE": "false", "LAB_BOOTSTRAP_TOKEN": bootstrap,
               "LAB_MASTER_KEY_FILE": str(key), "LAB_STORAGE_ROOT": str(d / "files")}
        tls_vars, (host, ca, _) = pam_tls_fixture(d)
        env.update(tls_vars)
        stream = (d / "backend.log").open("w+b")
        proc = subprocess.Popen([str(exe)], env=env, stdout=stream, stderr=stream)
        try:
            for _ in range(150):
                if proc.poll() is not None:
                    stream.seek(0)
                    raise RuntimeError(stream.read(1000).decode(errors="replace"))
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1) as res:
                        assert res.status == 200
                        break
                except OSError:
                    time.sleep(.1)
            else:
                raise RuntimeError("backend did not become ready")
            with sync_playwright() as pw:
                b = pw.chromium.launch(executable_path=str(a.chromium), args=["--no-sandbox"])
                admin = b.new_context(base_url=base, viewport={"width": 1440, "height": 900},
                                      timezone_id="UTC", locale="zh-CN")

                def call(ctx, method, path, payload=None, status=200):
                    res = ctx.request.fetch(API + path, method=method, data=payload,
                                            headers={"Content-Type": "application/json"})
                    assert res.status == status, (path, res.status, res.text()[:250])
                    return res.json()

                call(admin, "POST", "/setup", dict(username="qa_admin", password=password,
                     bootstrap_token=bootstrap, real_name="合成管理员", email="qa_admin@example.invalid"))

                def login(ctx, name):
                    page = ctx.new_page()
                    errs = []
                    page.on("pageerror", lambda e: errs.append(str(e)))
                    page.goto(base + "/#/login")
                    page.locator('form[data-f="login"] input[name="username"]').fill(name)
                    page.locator('form[data-f="login"] input[name="password"]').fill(password)
                    page.get_by_role("button", name="登录", exact=True).click()
                    page.wait_for_url("**/#/resources" if name == "alice" else "**/#/admin/applications")
                    return page, errs

                adminpage, errs = login(admin, "qa_admin")
                dep_a = call(admin, "POST", "/admin/departments", {"name": "合成甲部门"})["id"]
                dep_b = call(admin, "POST", "/admin/departments", {"name": "合成乙部门"})["id"]
                labs = [call(admin, "POST", "/admin/labs", {"name": lab, "department_id": dep})["id"]
                        for lab, dep in [("甲一组",dep_a),("甲二组",dep_a),("乙组",dep_b)]]

                def user(name, dep, lab=None, role="member"):
                    data = dict(username=name, password=password, real_name=name,
                                email=name+"@example.invalid", department_id=dep, role=role)
                    if lab is not None:
                        data["lab_id"] = lab
                    return call(admin, "POST", "/admin/users", data)

                user("department_qa", dep_a, role="department_admin")
                lab_admin = user("lab_qa", dep_a, labs[0])
                call(admin, "PUT", f"/admin/users/{lab_admin['id']}/lab-administrator", {"enabled": True})
                alice = user("alice", dep_a, labs[0])
                bob = user("bob", dep_a, labs[1])
                carol = user("carol", dep_b, labs[2])
                resources = [call(admin, "POST", "/admin/resources", dict(name=name, kind="server", department_ids=[dep]))["id"]
                             for name, dep in [("实验 SSH 甲",dep_a),("实验 SSH 乙",dep_b)]]
                tokens = [call(admin, "POST", f"/admin/resources/{rid}/host-token", {})["token"]
                          for rid in resources]
                for current, rid in [(alice, resources[0]), (bob, resources[0]), (carol, resources[1])]:
                    call(admin, "PUT", f"/admin/users/{current['id']}/grants", {"resource_ids": [rid]})
                secure = ssl.create_default_context(cafile=ca)

                def receipt(user, slot, ip, path, pw=None, service="sshd"):
                    body = {k: user[k] for k in ("username","uid_number","gid_number")}
                    if path == "/login-events":
                        body.update(event_id=secrets.token_hex(16), service=service,
                                    occurred_at=dt.datetime.now(dt.timezone.utc).isoformat(), source_ip=ip)
                    else:
                        body["password"] = pw
                    r = urllib.request.Request(host + API + "/host/pam" + path,
                                               data=json.dumps(body).encode(), method="POST",
                                               headers={"Content-Type":"application/json",
                                                        "Authorization":"Bearer "+tokens[slot]})
                    with urllib.request.urlopen(r, context=secure, timeout=8) as av:
                        assert av.status == 200

                receipt(alice, 0, "2001:db8::10", "/login-events", service="sshd-lab")
                receipt(bob, 0, "192.0.2.4", "/login-events")
                receipt(carol, 1, None, "/login-events")
                receipt(alice, 0, None, "/auth", pw=password)
                started = time.monotonic()
                while sql("SELECT count(*) FROM resource_login_events") != "4":
                    assert time.monotonic() - started < 5
                    time.sleep(.08)

                names = {"admin": {"alice","bob","carol"}, "department": {"alice","bob"}, "lab": {"alice"}}
                measurements = {}
                for label, username, width, context, page, errors in [
                    ("admin", "qa_admin", 1440, admin, adminpage, errs),
                    *[(label, username, width, None, None, None) for label, username, width in
                      [("department","department_qa",320),("lab","lab_qa",390),("mine","alice",320)]],
                ]:
                    if context is None:
                        context = b.new_context(base_url=base, viewport={"width":width,"height":800},
                                                color_scheme="dark", timezone_id="UTC",
                                                locale="zh-CN", has_touch=True)
                        page, errors = login(context, username)
                    path = LOG if label == "mine" else "/admin" + LOG
                    page.goto(base + "/#" + path)
                    log = page.locator("lab-resource-login-logs")
                    tbody = log.locator("tbody")
                    tbody.get_by_text("会话已打开", exact=True).first.wait_for()
                    total = {"admin":4, "department":3, "lab":2, "mine":2}[label]
                    expect(log.locator("[data-log-count]")).to_have_text(f"共 {total} 条记录")
                    expect(tbody.locator("tr")).to_have_count(total)
                    assert page.evaluate("document.documentElement.scrollWidth === innerWidth")
                    assert not log.get_by_role("button", name="删除", exact=False).count()
                    if label != "mine":
                        assert {c.inner_text() for c in tbody.locator("td:nth-child(2) > span:nth-child(2)").all()} == names[label]
                    else:
                        assert not log.get_by_role("columnheader", name="账号", exact=True).count()
                        call(context, "GET", "/admin" + LOG, status=403)
                    if label != "admin":
                        call(context, "GET", RETENTION, status=403)
                    q = log.locator("form")
                    q.get_by_text("组合筛选", exact=True).click()
                    q.locator('[name=kind]').select_option("session")
                    q.locator('[name=result]').select_option("success")
                    q.locator('[name=source_ip]').fill("2001:db8::10")
                    q.locator('[name=service]').fill("sshd-lab")
                    q.locator('[name=from]').fill((dt.datetime.now(dt.timezone.utc)-dt.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M"))
                    q.get_by_role("button", name="应用筛选").click()
                    expect(log.locator("[data-log-count]")).to_have_text("共 1 条记录")
                    expect(tbody.get_by_text("2001:db8::10", exact=True)).to_be_visible()
                    expect(tbody.get_by_text("sshd-lab", exact=True)).to_be_visible()
                    expect(tbody.get_by_text("身份认证", exact=True)).to_have_count(0)
                    log.get_by_role("columnheader", name="时间", exact=False).get_by_role("button").press("Enter")
                    expect(log.get_by_role("columnheader", name="时间", exact=False)).to_have_attribute("aria-sort", "ascending")
                    assert "filter" not in page.url and "db8" not in page.url
                    q.locator("details summary").click()
                    log.screenshot(path=str(a.out/f"{label}-{width}.png"),style=".skip:not(:focus){visibility:hidden!important}")
                    assert not errors
                    measurements[label]={"viewport":width,"initial_rows":total,"filtered_rows":1}
                    if label != "admin":
                        context.close()
                    print(f"PASS real PostgreSQL scope, matching date+kind+result+IPv6+custom PAM service and keyboard sort: {label} {width}px", flush=True)
                adminpage.goto(base + "/#/admin/settings")
                adminpage.get_by_role("button",name="日志保留",exact=True).click()
                policy = adminpage.get_by_role("region",name="资源登录日志保留")
                box = policy.get_by_role("textbox",name="保留天数",exact=False)
                expect(box).to_have_value("90")
                box.fill("30")
                policy.get_by_role("button",name="保存保留期限").click()
                expect(adminpage.locator("#toast")).to_contain_text("保留期限已保存")
                assert sql("SELECT days FROM resource_login_retention WHERE id=1") == "30"
                assert call(admin, "GET", RETENTION)["days"] == 30
                call(admin, "DELETE", "/admin"+LOG, {}, status=405)
                policy.screenshot(path=str(a.out/"retention-saved.png"))
                measurements.update(retention_saved_day_count=30,no_delete_endpoint=True,
                                    real_tls_receipts=3,real_auth_decisions=1,custom_pam_service="sshd-lab",
                                    binary_sha256=hashlib.file_digest(exe.open("rb"),"sha256").hexdigest(),
                                    bundle_sha256={f.name:hashlib.sha256(f.read_bytes()).hexdigest()
                                                   for f in (dist/"assets").glob("index-*")})
                (a.out/"receipt.json").write_text(json.dumps(measurements,indent=2)+"\n")
                print("PASS retention config persisted via actual browser/API/PG, no deletion action or route.",flush=True)
                b.close()
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(10)
            stream.close()
            proxy.shutdown()
            proxy.server_close()
            thread.join(5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("repo", "dist", "backend", "chromium", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    run(parser.parse_args())
