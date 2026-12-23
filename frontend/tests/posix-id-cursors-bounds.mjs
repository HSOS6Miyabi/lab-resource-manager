
// Run from the approved frontend checkout with existing Playwright/Chromium:
// LRM_PLAYWRIGHT_PACKAGE=... LRM_VITE_ENTRY=... LRM_CHROME=... node tests/posix-id-cursors-bounds.mjs
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { mkdtemp, realpath, rm } from "node:fs/promises";
import { fileURLToPath, pathToFileURL } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require(process.env.LRM_PLAYWRIGHT_PACKAGE || "playwright");
const { createServer } = await import(
  process.env.LRM_VITE_ENTRY ? pathToFileURL(process.env.LRM_VITE_ENTRY).href : "vite"
);
const root = path.resolve(fileURLToPath(new URL("..", import.meta.url)));
const endpoint = "/admin/settings/posix-id-cursors";
const prefix = "/api/v1";
const user = { id: 17, username: "fixture-bounds", real_name: "合成管理员", role: "admin",
  department_id: null, lab_id: null, state: "active", preferences: {} };
const port = () => new Promise((resolve, reject) => {
  const socket = net.createServer().on("error", reject);
  socket.listen(0, "127.0.0.1", () => {
    const actual = socket.address().port;
    socket.close((error) => error ? reject(error) : resolve(actual));
  });
});
const cacheDir = await mkdtemp(path.join(os.tmpdir(), "lrm-posix-bounds-browser-"));
let site, browser;
try {
  site = await createServer({
    root, configFile: false, cacheDir,
    server: { host: "127.0.0.1", port: await port(), strictPort: true, hmr: false, watch: null },
  });
  await site.listen();
  const origin = "http://127.0.0.1:" + site.httpServer.address().port;
  browser = await chromium.launch({ headless: true, executablePath: process.env.LRM_CHROME });
  for (const width of [320, 1440]) {
    const context = await browser.newContext({ viewport: { width, height: 850 }, serviceWorkers: "block" });
    const page = await context.newPage();
    page.setDefaultTimeout(6000);
    const requests = [], unapproved = [];
    let current = { next_uid: 1000000, next_gid: 1000000 };
    let rejectWrite = false;
    await context.route("**/*", async (route) => {
      const req = route.request(), url = new URL(req.url());
      if (url.origin !== origin) {
        unapproved.push("external network");
        return route.abort();
      }
      if (!url.pathname.startsWith(prefix + "/")) return route.continue();
      const target = url.pathname.slice(prefix.length);
      const reply = (json, status = 200) => route.fulfill({ status, json });
      if (target === endpoint) {
        if (req.method() === "GET") return reply(current);
        if (req.method() === "PUT") {
          const proposal = req.postDataJSON();
          requests.push(proposal);
          if (rejectWrite) return reply({ error: { code: "invalid", message: "internal-fixture-detail" } }, 422);
          current = {
            next_uid: proposal.next_uid === 65534 ? 65535 : proposal.next_uid,
            next_gid: proposal.next_gid === 65534 ? 65535 : proposal.next_gid,
          };
          return reply(current);
        }
      }
      if (req.method() !== "GET") {
        unapproved.push(req.method() + " " + target);
        return reply({ error: { code: "fixture_scope" } }, 405);
      }
      const mocks = {
        "/setup": { initialized: true }, "/me": { user },
        "/admin/settings": { default_shell: "/bin/sh", shells: ["/bin/sh"], samba_rid_base: 4320 },
        "/admin/system/samba-sid": { prefix: "S-1-5-21-11-22-33", locked: false },
        "/admin/sso/config": { enabled: false },
        "/admin/sso/links": [], "/admin/sso/legacy-migration": { detected: false, status: "not_detected" },
      };
      return reply(mocks[target] ?? { items: [], total: 0, page: 1, page_size: 20 });
    });
    try {
      await page.goto(origin + "/#/admin/settings");
      assert.equal(await page.getByRole("spinbutton", { name: "用户 RID 起始值", exact: true }).inputValue(), "4320");
      await page.getByRole("button", { name: "认证接入", exact: true }).click();
      const section = page.getByRole("region", { name: "下一个自动分配的 UID / GID", exact: true });
      await section.getByText(/LDAP 对新用户 UID 有更严限制（默认下限 10,000）/).waitFor();
      await section.getByText(/^当前可用： 新用户 UID 1000000、新建组 GID 1000000。$/).waitFor();
      const uid = section.getByRole("textbox", { name: "下一个新用户 UID", exact: true });
      const gid = section.getByRole("textbox", { name: "下一个新建组 GID", exact: true });
      const save = section.getByRole("button", { name: "保存分配编号", exact: true });
      const fill = async (u, g) => { await uid.fill(String(u)); await gid.fill(String(g)); };
      const submitted = async (u, g) => {
        await fill(u, g);
        const pending = page.waitForResponse((r) => new URL(r.url()).pathname === prefix + endpoint &&
          r.request().method() === "PUT");
        await page.keyboard.press("Enter");
        return (await pending).status();
      };

      await fill(999, 2000000001);
      await save.click();
      assert.equal(requests.length, 0);
      assert.equal(await uid.getAttribute("aria-invalid"), "true");
      assert.equal(await gid.getAttribute("aria-invalid"), "true");
      assert.equal(await uid.evaluate((el) => el === document.activeElement), true);
      assert.equal(await section.getByText("请输入 1,000 至 2,000,000,000 之间的整数。", { exact: true }).count(), 2);

      assert.equal(await submitted(1000, 2000000000), 200);
      await section.getByText(/^当前可用： 新用户 UID 1000、新建组 GID 2000000000。$/).waitFor();
      assert.deepEqual(requests.at(-1), { next_uid: 1000, next_gid: 2000000000 });

      assert.equal(await submitted(65534, 65534), 200);
      await section.getByText(/已保存并跳过已使用或保留的编号/).waitFor();
      assert.equal(await uid.inputValue(), "65535");
      assert.equal(await gid.inputValue(), "65535");
      assert.deepEqual(requests.at(-1), { next_uid: 65534, next_gid: 65534 });

      rejectWrite = true;
      assert.equal(await submitted(2000000000, 1000), 422);
      const alert = section.getByRole("alert");
      await alert.waitFor();
      assert.match(await alert.innerText(), /服务器未接受分配编号.*已保留你填写的值/);
      assert.ok(!(await alert.innerText()).includes("internal-fixture-detail"));
      assert.equal(await uid.inputValue(), "2000000000");
      assert.equal(await gid.inputValue(), "1000");
      await section.getByText(/^当前可用： 新用户 UID 65535、新建组 GID 65535。$/).waitFor();
      assert.equal(await page.locator('#f-prefix').inputValue(), "S-1-5-21-11-22-33");
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
      assert.equal(requests.length, 3);
      assert.deepEqual(unapproved, []);
      console.log(JSON.stringify({ width, browser: browser.version(), boundaryInputsVerified: true,
        noNetworkForInvalidInput: true, reserveCheckedByApi: true, forced422RetainsDraft: true,
        productionBackendExercised: false }));
    } finally {
      await context.close();
    }
  }
} finally {
  if (browser) await browser.close();
  if (site) await site.close();
  // This test owns the single unique directory created above, not any normal Vite cache.
  const resolved = await realpath(cacheDir);
  const tempRoot = await realpath(os.tmpdir());
  if (path.dirname(resolved) !== tempRoot ||
      !path.basename(resolved).startsWith("lrm-posix-bounds-browser-")) throw Error("Unexpected browser fixture workspace");
  await rm(resolved, { recursive: true, force: true });
}
