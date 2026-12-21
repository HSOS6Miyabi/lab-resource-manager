// Built-shell browser check; API responses are isolated fixtures, not real SMB.
// npm run build && CHROMIUM_BIN=/path/to/chromium node tests/samba-sid-browser.mjs
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFile, mkdir } from "node:fs/promises";
import { resolve, sep } from "node:path";
import { chromium } from "playwright";

const dist = resolve("dist");
const out = resolve(process.env.SCREENSHOT_DIR || "test-output/samba-sid");
await mkdir(out, { recursive: true });
const server = createServer(async (req, res) => {
  try {
    const pathname = new URL(req.url, "http://localhost").pathname;
    const fname = resolve(
      dist,
      "." + (pathname === "/" ? "/index.html" : pathname),
    );
    if (!fname.startsWith(dist + sep)) throw Error();
    const data = await readFile(fname);
    res.writeHead(200, {
      "Content-Type": fname.endsWith(".js")
        ? "text/javascript"
        : fname.endsWith(".css")
          ? "text/css"
          : "text/html",
    });
    res.end(data);
  } catch {
    res.writeHead(404);
    res.end();
  }
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const base = "http://127.0.0.1:" + server.address().port;
let b;
const path = "/admin/system/samba-sid";
const original = "S-1-5-21-23366535-92367890-82001442";
const replacement = "S-1-5-21-4294967295-4294967295-4294967295";
try {
  b = await chromium.launch({
    executablePath: process.env.CHROMIUM_BIN,
    headless: true,
  });
  for (const width of [390, 1440]) {
    const page = await b.newPage({
      viewport: { width, height: 900 },
      colorScheme: width === 390 ? "dark" : "light",
    });
    page.setDefaultTimeout(6000);
    const errs = [],
      writes = [];
    page.on("pageerror", (e) => errs.push(e.message));
    let prefix = original,
      locked = false,
      canRead = true,
      who = "admin",
      readCount = 0;
    const actor = {
      id: 201,
      real_name: "测试管理员",
      username: "demo_admin",
      role: who,
      department_id: null,
    };
    await page.route("**/api/v1/**", async (r) => {
      const req = r.request();
      const endpoint = new URL(req.url()).pathname.split("/api/v1")[1];
      let body = { items: [], total: 0 },
        status = 200;
      if (endpoint === "/setup") body = { initialized: true };
      if (endpoint === "/me")
        body = {
          ...actor,
          role: who,
          department_id: who === "admin" ? null : 3,
        };
      if (endpoint === "/admin/settings")
        body = { default_shell: "/bin/bash", shells: ["/bin/bash"] };
      if (endpoint === "/admin/sso/config") {
        if (width === 390) {
          status = 503;
          body = { error: { message: "仿真统一登录暂不可用" } };
        } else body = { enabled: false, issuer: "https://id.example.test" };
      }
      if (endpoint === path) {
        if (req.method() === "PUT") {
          const payload = req.postDataJSON();
          writes.push(payload);
          if (locked) {
            status = 409;
            body = { error: { message: "前缀已锁定，不能更改。" } };
          } else body = { prefix: (prefix = payload.prefix), locked };
        } else {
          readCount++;
          if (canRead) body = { prefix, locked };
          else {
            status = 503;
            body = { error: { message: "仿真 SID 读取暂不可用" } };
          }
        }
      }
      if (endpoint === "/admin/applications" && req.method() === "GET") {
        const q = new URL(req.url()).searchParams;
        body = { ...body, page: Number(q.get("page") || 1), page_size: Number(q.get("page_size") || 25) };
      }
      await r.fulfill({ status, json: body });
    });
    await page.goto(base + "/#/admin/settings");
    await page.getByRole("button", { name: "认证接入" }).click();
    const panel = page.getByRole("region", { name: "Samba SID 前缀" });
    const input = panel.getByRole("textbox", { name: "域 SID 前缀" });
    await input.waitFor();
    assert.equal(await input.inputValue(), original);
    assert.equal(await input.getAttribute("readonly"), null);
    assert.equal(await input.getAttribute("maxlength"), "128");
    await panel.screenshot({ path: `${out}/${width}-editable.png` });
    await input.fill(replacement + "-500");
    assert.equal(await input.inputValue(), replacement + "-500");
    await panel.getByRole("button", { name: "保存 SID 前缀" }).click();
    await panel
      .getByRole("alert")
      .filter({ hasText: "不要附加账户或组的编号" })
      .waitFor();
    assert.equal(writes.length, 0);
    await input.fill(replacement);
    await panel.getByRole("button", { name: "保存 SID 前缀" }).click();
    await page.locator("#toast").filter({ hasText: "前缀已保存" }).waitFor();
    assert.equal(await input.inputValue(), replacement);
    assert.deepEqual(writes, [{ prefix: replacement }]);
    locked = true;
    await input.fill("S-1-5-21-9-8-7");
    await panel.getByRole("button", { name: "保存 SID 前缀" }).click();
    await panel.getByRole("alert").filter({ hasText: "前缀已锁定" }).waitFor();
    await panel.getByRole("button", { name: "刷新当前值" }).click();
    await panel.getByText("已锁定。", { exact: false }).waitFor();
    assert.equal(await input.inputValue(), replacement);
    assert.equal(await input.evaluate((e) => e.readOnly), true);
    assert.equal(
      await panel.getByRole("button", { name: "保存 SID 前缀" }).count(),
      0,
    );
    assert.ok(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    );
    await panel.screenshot({ path: `${out}/${width}-locked.png` });
    canRead = false;
    await page.getByRole("button", { name: "通用", exact: true }).click();
    await page.getByRole("button", { name: "认证接入" }).click();
    await panel
      .getByRole("alert")
      .filter({ hasText: "仿真 SID 读取暂不可用" })
      .waitFor();
    canRead = true;
    await panel.getByRole("button", { name: "重新加载" }).click();
    await input.waitFor();
    const issued = readCount;
    who = "department_admin";
    await page.reload();
    await page.waitForURL("**/#/admin/applications");
    assert.equal(readCount, issued);
    assert.deepEqual(errs, []);
    await page.close();
  }
  console.log(
    "PASS: Samba SID global-only entry, initial value, save+refresh, canonical validation, race 409, locked copyable view, independent SSO status and load retry at 390/1440.",
  );
} finally {
  await b?.close();
  await new Promise((r) => server.close(r));
}
