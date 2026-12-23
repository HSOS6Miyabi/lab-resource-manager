// Built UI, loopback only; the clipboard is a synthetic spy.
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { basename, extname, resolve } from "node:path";
import { chromium } from "playwright";

const dist = resolve(process.env.APP_DIST ?? "dist");
const mime = {
  ".js": "text/javascript",
  ".css": "text/css",
  ".html": "text/html",
};
const server = createServer(async (req, res) => {
  const path = new URL(req.url, "http://localhost").pathname;
  const name = path === "/" ? "index.html" : basename(path);
  try {
    const bytes = await readFile(
      resolve(dist, path.startsWith("/assets/") ? "assets" : ".", name),
    );
    res.writeHead(200, {
      "Content-Type": mime[extname(name)] ?? "application/octet-stream",
    });
    res.end(bytes);
  } catch {
    res.writeHead(404).end();
  }
});
await new Promise((done) => server.listen(0, "127.0.0.1", done));
const base = "http://127.0.0.1:" + server.address().port;
let browser;
try {
  browser = await chromium.launch({
    executablePath: process.env.CHROMIUM_BIN,
    headless: true,
  });
  for (const width of [320, 390, 1440]) {
    const page = await browser.newPage({
      viewport: { width, height: 740 },
      serviceWorkers: "block",
    });
    page.setDefaultTimeout(7500);
    const errors = [],
      unexpected = [];
    page.on("pageerror", (e) => errors.push(e.message));
    const dummy = "NOT-A-REAL-ACCOUNT-12!";
    await page.addInitScript((expected) => {
      window.copyProbe = { calls: 0, rejected: false, matched: false };
      Object.defineProperty(navigator, "clipboard", {
        configurable: true,
        value: {
          writeText: async (text) => {
            window.copyProbe.calls++;
            window.copyProbe.matched = text === expected;
            if (window.copyProbe.rejected)
              throw Error("synthetic clipboard denial");
          },
        },
      });
    }, dummy);
    let labFilter;
    await page.route("**/*", async (route) => {
      const request = route.request(),
        url = new URL(request.url());
      if (url.origin !== base || request.method() !== "GET") {
        unexpected.push(request.method());
        return route.abort();
      }
      if (!url.pathname.startsWith("/api/v1/")) return route.continue();
      const items = (items) => ({
        items,
        total: items.length,
        page: 1,
        page_size: 25,
      });
      const path = url.pathname.slice("/api/v1".length);
      const app = {
        id: 77,
        status: "pending",
        kind: "new",
        department_id: 2,
        snapshot: {
          real_name: "合成申请人",
          lab_id: 11,
          email: "example@example.test",
        },
      };
      const actor = {
        id: 9,
        username: "fixture",
        real_name: "合成管理员",
        role: "department_admin",
        department_id: 2,
        state: "active",
      };
      if (path === "/admin/labs") {
        labFilter = url.searchParams.get("filter.department_id");
        return route.fulfill({
          json: items([
            { id: 11, name: "合成当前组", department_id: 2, active: true },
            { id: 12, name: "合成同部门组", department_id: 2, active: true },
            { id: 13, name: "合成停用组", department_id: 2, active: false },
          ]),
        });
      }
      const mocks = {
        "/setup": { initialized: true },
        "/me": actor,
        "/admin/applications": items([app]),
        "/admin/applications/77/defaults": {
          username: "fixture_approval",
          password: dummy,
        },
      };
      return route.fulfill({ json: mocks[path] ?? items([]) });
    });
    await page.goto(base + "/#/admin/applications");
    await page.getByRole("button", { name: "处理申请" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("heading", { name: "审批账号申请" }).waitFor();
    const lab = dialog.getByRole("combobox", { name: "所在课题组" });
    assert.equal(labFilter, "2");
    assert.deepEqual(await lab.locator("option").allTextContents(), [
      "请选择课题组",
      "合成当前组",
      "合成同部门组",
    ]);
    assert.equal(await lab.inputValue(), "11");
    await lab.selectOption("12");
    assert.equal(await lab.inputValue(), "12");
    const input = dialog.getByRole("textbox", { name: "初始密码", exact: true });
    const copy = dialog.getByRole("button", {
      name: "复制初始密码",
      exact: true,
    });
    assert.equal((await input.inputValue()).length, dummy.length);
    assert.equal(
      await copy.evaluate((b) => b.getBoundingClientRect().right <= innerWidth),
      true,
    );
    assert.equal(
      await dialog.evaluate((e) => e.scrollWidth <= e.clientWidth + 1),
      true,
    );
    await copy.press("Enter");
    await page.waitForFunction(() => window.copyProbe.calls === 1);
    assert.equal(await page.evaluate(() => window.copyProbe.matched), true);
    const status = dialog.getByRole("status");
    await status
      .filter({ hasText: "已复制初始密码" })
      .waitFor({ timeout: 2500 });
    await page.evaluate(() => {
      window.copyProbe.rejected = true;
    });
    await copy.press("Space");
    await page.waitForFunction(() => window.copyProbe.calls === 2);
    await status
      .filter({ hasText: "已选中初始密码，可以手动复制。" })
      .waitFor({ timeout: 2500 });
    assert.equal(
      await input.evaluate(
        (e) =>
          document.activeElement === e &&
          e.selectionStart === 0 &&
          e.selectionEnd === e.value.length,
      ),
      true,
    );
    assert.deepEqual(unexpected, []);
    assert.deepEqual(errors, []);
    console.log(
      "PASS scoped lab selector and accessible synthetic copy " + width,
    );
    await page.close();
  }
} finally {
  await browser?.close();
  await new Promise((done) => server.close(done));
}
