// Actual built SPA presentation fixture only; an expired synthetic /me response
// does NOT establish that an expired account can authenticate or access resources.
import assert from "node:assert/strict";
import { readFile, mkdir } from "node:fs/promises";
import { join, resolve } from "node:path";
import { chromium } from "playwright";

const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROMIUM_BIN });
const dist = resolve(process.env.APP_DIST || "dist");
const out = resolve(process.env.SCREENSHOT_DIR || "test-output/account-term-status");
await mkdir(out, { recursive: true });
try {
  for (const width of [320, 390, 1440]) for (const theme of ["light", "dark"]) {
    const host = "https://portal.example.test", mount = width === 1440 ? "/" : "/lab/";
    const context = await browser.newContext({ viewport: { width, height: width === 1440 ? 900 : 800 }, colorScheme: theme, hasTouch: width !== 1440 });
    try {
      const page = await context.newPage(), errors = [], writes = [], unexpected = [];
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
        if (method !== "GET") {
          if (path === "/me/renewals" && method === "POST") { writes.push(req.postDataJSON()); return ret({ ok: true }); }
          unexpected.push(method + " " + path); return ret({}, 404);
        }
        if (path === "/setup") return ret({ initialized: true });
        if (path === "/me") return ret(actor);
        if (path === "/me/labs") return list(labs);
        if (path === "/me/applications") return list([]);
        if (path === "/public/mail-capabilities") return ret({ email_verification: false });
        if (path === "/me/options") return ret({ default_shell: "/bin/bash", shells: ["/bin/bash"] });
        unexpected.push(method + " " + path); return ret({}, 404);
      });
      const notice = page.getByRole("region", { name: "当前账号期限" });
      for (const [label, value, status] of [["expired", day(-2), "期限已过"], ["today", day(0), "今日截止"], ["future", day(2), "未到截止日"], ["unknown", undefined, "暂时无法确认期限"], ["unlimited", null, "无截止日期"]]) {
        actor.expires_on = value;
        if (label === "expired") await page.goto(host + mount + "#/renew");
        else await page.reload();
        await notice.getByText("当前账号期限：" + (value === null ? "不限期" : value === undefined ? "未提供" : value), { exact: true }).waitFor();
        assert.ok((await notice.textContent()).includes(status));
        await notice.getByText(/不会立即恢复资源或应用登录权限/).waitFor();
        assert.equal(await page.locator('form[data-f="renew"]').count(), 1);
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), true);
        if (label === "expired" || label === "unlimited") await page.screenshot({ path: join(out, `${width}-${theme}-${label}.png`) });
      }
      // Ordinary currently-unlimited synthetic user submits the original form.
      await page.locator('input[name="reason"], textarea[name="reason"]').fill("合成正常延期申请");
      await page.getByRole("button", { name: "提交延期申请" }).click();
      await page.waitForFunction(() => location.hash === "#/history");
      assert.equal(writes.length, 1);
      assert.equal(writes[0].expires_on, null);
      assert.equal(writes[0].reason, "合成正常延期申请");
      assert.deepEqual(errors, []); assert.deepEqual(unexpected, []);
      console.log(`PASS account term presentation ${width} ${theme}: five statuses and original ordinary renewal submission`);
    } finally { await context.close(); }
  }
} finally { await browser.close(); }
