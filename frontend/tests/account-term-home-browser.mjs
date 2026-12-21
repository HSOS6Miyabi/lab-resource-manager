// Built SPA presentation fixture only. The synthetic /me response represents
// an already authenticated actor. It does not assert actual expired-account
// authentication or change any authorization/resources contract.
import assert from "node:assert/strict";
import { readFile, mkdir } from "node:fs/promises";
import { join, resolve } from "node:path";
import { chromium } from "playwright";

const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROMIUM_BIN });
const dist = resolve(process.env.APP_DIST || "dist");
const out = resolve(process.env.SCREENSHOT_DIR || "test-output/account-term-home");
await mkdir(out, { recursive: true });
try {
  for (const width of [320, 390, 1440]) for (const theme of ["light", "dark"]) {
    const host = "https://portal.example.test", mount = width === 1440 ? "/" : "/lab/";
    const context = await browser.newContext({ viewport: { width, height: width === 1440 ? 900 : 800 }, colorScheme: theme, hasTouch: width !== 1440 });
    try {
      const page = await context.newPage(), errors = [], unexpected = [], writes = [], requests = [];
      page.on("pageerror", e => errors.push(String(e)));
      const day = n => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);
      const actor = { id: 2, role: "member", username: "fixture-member", real_name: "合成成员", department_id: 7, department_name: "合成课题组", email: "member@example.test", student_number: "A123", student_level: "graduate", enrollment_year: 2026, lab_id: 3, expires_on: null, has_avatar: false };
      const labs = [{ id: 3, department_id: 7, name: "测试组", active: true }];
      await page.route("**/*", async route => {
        const req = route.request(), u = new URL(req.url());
        if (u.origin !== host || !u.pathname.startsWith(mount)) { unexpected.push(u.origin + u.pathname); return route.abort(); }
        const part = u.pathname.slice(mount.length);
        if (!part.startsWith("api/v1/")) {
          const asset = part || "index.html";
          if (asset === "favicon.ico") return route.fulfill({ status: 204 });
          return route.fulfill({ contentType: asset.endsWith(".js") ? "text/javascript" : asset.endsWith(".css") ? "text/css" : asset.endsWith(".wasm") ? "application/wasm" : "text/html", body: await readFile(join(dist, asset)) });
        }
        const path = part.slice("api/v1".length), method = req.method();
        const ret = (json, status = 200) => route.fulfill({ status, json });
        const list = items => ret({ items, total: items.length, page: 1, page_size: 25 });
        requests.push({ path, method });
        if (method !== "GET") { writes.push(method + " " + path); return ret({}, 405); }
        if (path === "/setup") return ret({ initialized: true });
        if (path === "/me") return ret(actor);
        if (path === "/me/labs") return list(labs);
        if (path === "/me/applications") return list([]);
        if (path === "/public/mail-capabilities") return ret({ email_verification: false });
        if (path === "/me/options") return ret({ avatar_policy: "none", default_shell: "/bin/bash", shells: ["/bin/bash"] });
        if (path === "/me/resources") {
          if (actor.expires_on === day(-2)) return ret({ error: { message: "合成资源访问拒绝" } }, 403);
          return list([{ id: 11, name: "合成资源", description: "测试展示", kind: "server" }]);
        }
        unexpected.push(method + " " + path); return ret({}, 404);
      });
      const landing = page.locator(".portal-landing");
      const statusNode = landing.locator(".portal-expiry");
      const grid = page.locator('lab-data-grid[data-kind="mine"]');
      const renewal = landing.getByRole("link", { name: "申请延期", exact: true });
      for (const [label, value, status] of [["expired", day(-2), "期限已过"], ["today", day(0), "今日截止"], ["future", day(2), "未到截止日"], ["unknown", undefined, "暂时无法确认期限"], ["unlimited", null, "无截止日期"]]) {
        actor.expires_on = value;
        if (label === "expired") await page.goto(host + mount + "#/resources");
        else await page.reload();
        await statusNode.getByText(value === null ? "不限期" : value === undefined ? "未提供" : value, { exact: true }).waitFor();
        assert.ok((await statusNode.textContent()).includes(status));
        await statusNode.getByText(/实际状态以服务端为准/).waitFor();
        await grid.waitFor();
        await page.waitForFunction(() => !document.querySelector('lab-data-grid[data-kind="mine"]').hasAttribute("aria-busy"));
        if (label === "expired") {
          await grid.getByRole("alert").filter({ hasText: "合成资源访问拒绝" }).waitFor();
          assert.equal(await grid.locator("tbody tr").count(), 0);
        } else {
          await grid.getByText("合成资源", { exact: true }).waitFor();
        }
        assert.equal(await renewal.getAttribute("href"), "#/renew");
        const geometry = await statusNode.evaluate(node => {
          const b=node.getBoundingClientRect(), r=node.closest(".portal-landing-actions").getBoundingClientRect(), link=node.parentElement.querySelector('a[href="#/renew"]').getBoundingClientRect();
          return { doc:document.documentElement.scrollWidth, width:innerWidth, statusWidth:b.width, contained:b.left>=r.left-.5&&b.right<=r.right+.5, linkHeight:link.height, statusVisible:b.width>0&&b.height>0 };
        });
        assert.ok(geometry.doc<=geometry.width+1 && geometry.contained && geometry.statusVisible, JSON.stringify(geometry));
        if (width<600) assert.ok(geometry.linkHeight>=43.5, JSON.stringify(geometry));
        if(label==="expired") {
          await page.screenshot({ path: join(out, `${width}-${theme}-expired.png`), animations:"disabled" });
          // The UI still follows its ordinary renewal route; no POST is made.
          await renewal.click();
          const card=page.getByRole("region",{name:"当前账号期限"});
          await card.getByText(/期限已过/).waitFor();
          await card.getByText(/不会立即恢复资源或应用登录权限/).waitFor();
          assert.ok(page.url().endsWith("#/renew"));
          await page.goto(host+mount+"#/resources");
          await statusNode.getByText(/实际状态以服务端为准/).waitFor();
        }
      }
      assert.ok(requests.some(x=>x.path==="/me/resources"));
      assert.deepEqual(writes,[]);assert.deepEqual(errors,[]);assert.deepEqual(unexpected,[]);
      console.log(`PASS home term presentation ${width} ${theme}: five states, original renewal route/resource grid, fixture resource denial, no overflow or writes`);
    } finally { await context.close(); }
  }
} finally { await browser.close(); }
