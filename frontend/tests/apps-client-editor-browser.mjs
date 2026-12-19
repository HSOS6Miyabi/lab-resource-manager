// Browser checks for the application client editor using synthetic API responses.
// APP_DIST=dist CHROMIUM_BIN=/path/to/chromium node tests/apps-client-editor-browser.mjs
import assert from "node:assert/strict";
import { constants, setPriority } from "node:os";
import { createServer } from "node:http";
import { mkdir, readFile } from "node:fs/promises";
import { extname, join, resolve, sep } from "node:path";
import { chromium } from "playwright";

setPriority(0, constants.priority.PRIORITY_LOW);

const dist = resolve(process.env.APP_DIST || "dist");
const out = resolve(process.env.SCREENSHOT_DIR || "test-output/apps-client-editor");
await mkdir(out, { recursive: true });
const mime = {
  ".html": "text/html", ".js": "text/javascript", ".css": "text/css",
  ".svg": "image/svg+xml", ".png": "image/png", ".webp": "image/webp",
  ".woff2": "font/woff2", ".wasm": "application/wasm",
};
const server = createServer(async (req, res) => {
  try {
    const path = new URL(req.url, "http://127.0.0.1").pathname;
    const file = resolve(dist, "." + (path === "/" ? "/index.html" : path));
    assert.ok(file.startsWith(dist + sep));
    const data = await readFile(file);
    res.writeHead(200, { "Content-Type": mime[extname(file)] || "application/octet-stream" });
    res.end(data);
  } catch {
    res.writeHead(404);
    res.end();
  }
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const base = "http://127.0.0.1:" + server.address().port;
const clientPath = "/admin/sso/apps/2/client";
const originalSecret = "fixture-only-secret";
const newSecret = "fixture-new-secret";
const imported = {
  client_id: "alpha",
  callback_url: "https://app.example.test/cb",
  protocol: "oidc",
  issuer: "https://id.example.test/realms/lab",
};

let browser;
try {
  browser = await chromium.launch({
    headless: true,
    executablePath: process.env.CHROMIUM_BIN || undefined,
    args: ["--no-sandbox"],
  });
  for (const width of [1440, 390]) {
    const context = await browser.newContext({
      viewport: { width, height: 850 },
      colorScheme: width === 390 ? "dark" : "light",
      reducedMotion: "reduce",
    });
    await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: base });
    const page = await context.newPage();
    page.setDefaultTimeout(10000);
    const requests = [], errors = [], dialogs = [];
    let client = {
      ...imported, revision: "1", name: "Example", enabled: true, description: "",
      base_url: "https://app.example.test",
      origins: ["https://app.example.test"],
      callbacks: [imported.callback_url],
    };
    page.on("pageerror", (error) => errors.push(error.message));
    page.on("dialog", async (dialog) => {
      dialogs.push(dialog.type());
      await dialog.accept();
    });
    await page.route("**/*", async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      if (url.origin !== base) {
        errors.push("Unexpected origin " + url.origin);
        return route.abort();
      }
      if (!url.pathname.startsWith("/api/v1/")) return route.continue();
      const path = url.pathname.slice("/api/v1".length);
      const method = request.method();
      requests.push({ path, method, body: request.postDataJSON() });
      let body = {};
      let status = 200;
      if (path === "/setup" && method === "GET") body = { initialized: true };
      else if (path === "/me" && method === "GET")
        body = { id: 99, username: "fixture_admin", real_name: "测试管理员", role: "admin" };
      else if (path === "/admin/departments" && method === "GET")
        body = { items: [{ id: 1, name: "测试部门" }], total: 1, page_size: 100 };
      else if (path === "/admin/resources" && method === "GET")
        body = { items: [{ id: 2, name: "Example", kind: "application", active: true,
          department_ids: [1] }], total: 1, page_size: 25 };
      else if (path === "/admin/sso/broker" && method === "GET")
        body = { enabled: false, issuer: imported.issuer };
      else if (path === "/admin/sso/apps/2/status" && method === "GET")
        body = { gate_issued: false, registration_receipts: [],
          imported_client: { ...imported, client_id: client.client_id, callback_url: client.callbacks[0] } };
      else if (path === clientPath && method === "GET") body = client;
      else if (path === clientPath + "/secret" && method === "POST")
        body = { client_secret: originalSecret };
      else if (path === clientPath && method === "PUT") {
        const update = request.postDataJSON();
        const { client_secret, ...publicUpdate } = update;
        client = { ...client, ...publicUpdate, revision: "2" };
        body = client;
      } else {
        errors.push("Unexpected request " + method + " " + path);
        status = 404;
      }
      await route.fulfill({ status, json: body });
    });

    const secretRequests = () => requests.filter((r) => r.path === clientPath + "/secret");
    const open = async () => {
      await page.locator('[data-a="app-sso"][data-id="2"]').click();
      await page.locator("[data-client-editor]").waitFor();
    };
    await page.goto(base + "/#/admin/apps");
    await open();
    const editor = page.locator("[data-client-editor]");
    const field = (name) => editor.locator('[name="' + name + '"]');
    assert.equal(await field("client_id").inputValue(), "alpha");
    assert.equal(await field("client_secret").inputValue(), "");
    assert.equal(await field("callbacks").inputValue(), imported.callback_url);
    assert.equal(secretRequests().length, 0);
    assert.equal((await page.locator("#modal").innerText()).includes(originalSecret), false);
    await page.screenshot({
      path: join(out, "apps-client-editor-" + width + ".png"),
      mask: [field("client_secret")], animations: "disabled",
    });

    await editor.getByRole("button", { name: "复制 ID", exact: true }).click();
    await page.waitForFunction(async () => (await navigator.clipboard.readText()) === "alpha");
    assert.equal(secretRequests().length, 0);
    const secretResponse = page.waitForResponse((response) =>
      new URL(response.url()).pathname === "/api/v1" + clientPath + "/secret");
    await editor.getByRole("button", { name: "复制密钥", exact: true }).click();
    assert.equal((await secretResponse).status(), 200);
    await page.waitForFunction(async (value) => (await navigator.clipboard.readText()) === value, originalSecret);
    assert.deepEqual(secretRequests().map((r) => r.method), ["POST"]);
    assert.equal(await field("client_secret").inputValue(), "");
    assert.equal((await page.locator("#modal").innerText()).includes(originalSecret), false);

    await field("client_id").fill("beta");
    await field("client_secret").fill(newSecret);
    const callbacks = ["https://app.example.test/cb", "https://app.example.test/other-cb"];
    await field("callbacks").fill(callbacks.join("\n"));
    dialogs.length = 0;
    const saveResponse = page.waitForResponse((response) =>
      new URL(response.url()).pathname === "/api/v1" + clientPath && response.request().method() === "PUT");
    await editor.getByRole("button", { name: "保存接入配置", exact: true }).click();
    const saved = await saveResponse;
    assert.equal(saved.status(), 200);
    assert.deepEqual(dialogs, ["confirm"]);
    const payload = saved.request().postDataJSON();
    assert.equal(payload.client_id, "beta");
    assert.equal(payload.client_secret, newSecret);
    assert.deepEqual(payload.callbacks, callbacks);
    assert.equal(secretRequests().length, 1);

    const dialog = page.locator("#modal");
    if (await dialog.isVisible()) await dialog.locator('[data-a="dismiss"]').click();
    await dialog.waitFor({ state: "hidden" });
    await open();
    assert.equal(await field("client_id").inputValue(), "beta");
    assert.equal(await field("client_secret").inputValue(), "");
    assert.equal(await field("callbacks").inputValue(), callbacks.join("\n"));
    assert.equal(secretRequests().length, 1);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1));
    assert.deepEqual(errors, []);
    await context.close();
    console.log("PASS application client editor at " + width + "px");
  }
} finally {
  await browser?.close();
  await new Promise((resolve) => server.close(resolve));
}
