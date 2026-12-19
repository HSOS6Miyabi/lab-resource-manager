// Run with APP_DIST pointing to the built SPA and CHROMIUM_BIN to Chromium.
// The API responses are synthetic and intercepted in the browser.
import assert from "node:assert/strict";
import { constants, setPriority } from "node:os";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, resolve, sep } from "node:path";
import { chromium } from "playwright";

setPriority(0, constants.priority.PRIORITY_LOW);

const root = resolve(process.env.APP_DIST || "dist");
const resources = [
  { id: 1, name: "OIDC fixture", kind: "application", active: true },
  { id: 2, name: "SAML fixture", kind: "application", active: true },
  { id: 3, name: "Manual fixture", kind: "application", active: true },
  { id: 4, name: "Unverified fixture", kind: "application", active: true },
];
const issuer = "https://identity.example.test/realms/fixture";
const marker = "SYNTHETIC_SECRET_MUST_NOT_RENDER";
const clients = {
  1: {
    protocol: "oidc", client_id: "fixture-oidc", issuer,
    callback_url: "https://oidc.example.test/auth/callback",
    secret_verified: true, verified_at: "2026-12-18T10:00:00Z",
    client_secret: marker,
  },
  2: {
    protocol: "saml", client_id: "https://saml.example.test/entity", issuer,
    callback_url: "https://saml.example.test/acs",
    secret_verified: false, verified_at: "2026-12-18T10:00:00Z",
  },
  4: {
    protocol: "oidc", client_id: "fixture-unverified", issuer,
    callback_url: "https://unverified.example.test/callback",
    secret_verified: false, verified_at: "2026-12-18T10:00:00Z",
  },
};
const server = createServer(async (req, res) => {
  try {
    const path = new URL(req.url, "http://127.0.0.1").pathname;
    const file = resolve(root, "." + (path === "/" ? "/index.html" : path));
    assert.ok(file.startsWith(root + sep));
    const mime = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css",
      ".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2", ".wasm": "application/wasm" };
    const data = await readFile(file);
    res.writeHead(200, { "Content-Type": mime[extname(file)] || "application/octet-stream" });
    res.end(data);
  } catch {
    res.writeHead(404);
    res.end();
  }
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
let browser;
try {
  const base = "http://127.0.0.1:" + server.address().port;
  browser = await chromium.launch({ headless: true, executablePath: process.env.CHROMIUM_BIN || undefined });
  const context = await browser.newContext();
  await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: base });
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  const errors = [], posts = [], reads = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.route("**/*", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== base) {
      errors.push("Unexpected origin: " + url.origin);
      return route.abort();
    }
    if (!url.pathname.startsWith("/api/v1/")) return route.continue();
    const path = url.pathname.slice("/api/v1".length);
    let body = {};
    const clientMatch = path.match(/^\/admin\/sso\/apps\/(\d+)\/client$/);
    if (request.method() === "POST") {
      posts.push({ path, body: request.postDataJSON() });
      if (path.endsWith("/client-export")) body = { clientId: "fixture-manual" };
      else if (path.endsWith("/register")) body = { status: "created", client_id: "fixture-manual" };
      else errors.push("Unexpected POST: " + path);
    } else if (clientMatch && request.method() === "GET") {
      const client = clients[clientMatch[1]];
      reads.push(Number(clientMatch[1]));
      if (!client) errors.push("Unexpected client: " + path);
      else body = {
        protocol: client.protocol, client_id: client.client_id, issuer,
        revision: "1", name: "Fixture", enabled: true, description: "",
        base_url: "", origins: [], callbacks: [client.callback_url],
      };
    } else if (path === "/setup") body = { initialized: true };
    else if (path === "/me") body = { id: 99, username: "fixture_admin", real_name: "Fixture", role: "admin" };
    else if (path === "/admin/departments") body = { items: [], total: 0, page_size: 100 };
    else if (path === "/admin/resources") body = { items: resources, total: resources.length, page_size: 25 };
    else if (path === "/admin/sso/broker") body = { enabled: true, issuer };
    else {
      const match = path.match(/^\/admin\/sso\/apps\/(\d+)\/status$/);
      if (match) body = {
        gate_issued: false, registration_receipts: [], imported_client: clients[match[1]] || null,
      };
      else errors.push("Unexpected GET: " + path);
    }
    return route.fulfill({ json: body });
  });
  await page.goto(base + "/#/admin/apps");
  const dialog = page.locator("#modal");
  const form = dialog.locator('form[data-f="app-sso-export"]');
  const editor = dialog.locator("[data-client-editor]");
  const editorField = (name) => editor.locator('[name="' + name + '"]');
  const open = async (id) => {
    await page.locator('button[data-a="app-sso"][data-id="' + id + '"]').click();
    await dialog.locator("[data-app-receipts]").filter({ hasNotText: "正在查询" }).waitFor({ state: "attached" });
  };
  const close = async () => {
    await dialog.locator('[data-a="dismiss"]').click();
    await dialog.waitFor({ state: "hidden" });
  };
  const assertNoSecret = async () => {
    assert.equal((await dialog.innerText()).includes(marker), false);
    assert.equal(await dialog.evaluate((el, value) =>
      el.outerHTML.includes(value) || [...el.querySelectorAll("input, textarea, select")]
        .some((input) => input.value.includes(value)), marker), false);
    assert.equal(posts.some((post) => post.path.endsWith("/client/secret")), false);
  };

  await open(1);
  await editor.waitFor();
  assert.match(await editor.innerText(), /OpenID Connect/);
  assert.equal(await editorField("client_id").inputValue(), clients[1].client_id);
  assert.equal(await editorField("callbacks").inputValue(), clients[1].callback_url);
  assert.equal(await editorField("issuer").inputValue(), issuer);
  assert.equal(await editorField("client_secret").inputValue(), "");
  assert.equal(await form.isVisible(), false);
  assert.equal(await form.locator('[name="protocol"]').inputValue(), "oidc");
  assert.equal(await form.locator('[name="callback_url"]').inputValue(), clients[1].callback_url);
  await assertNoSecret();
  await dialog.getByText("另建客户端配置", { exact: true }).click();
  assert.equal(await form.isVisible(), true);
  await form.locator('[name="protocol"]').selectOption("ldap");
  assert.equal(await form.locator(".form-actions").isVisible(), false);
  assert.equal(await form.locator('[name="callback_url"]').isDisabled(), true);
  await close();

  await open(2);
  await editor.waitFor();
  assert.match(await editor.innerText(), /SAML 2\.0/);
  assert.equal(await editorField("client_id").inputValue(), clients[2].client_id);
  assert.equal(await editorField("callbacks").inputValue(), clients[2].callback_url);
  const metadata = issuer + "/protocol/saml/descriptor";
  assert.equal(await editorField("metadata").inputValue(), metadata);
  assert.equal(await editorField("metadata").getAttribute("readonly"), "");
  assert.equal(await editorField("certificate").inputValue(), "");
  assert.equal(await editorField("client_secret").count(), 0);
  await editor.getByRole("button", { name: "复制地址", exact: true }).click();
  await page.waitForFunction(async (expected) => (await navigator.clipboard.readText()) === expected, metadata);
  assert.equal(await form.isVisible(), false);
  assert.equal(await form.locator('[name="protocol"]').inputValue(), "saml");
  assert.equal(await form.locator('[name="entity_id"]').inputValue(), clients[2].client_id);
  assert.equal(await form.locator('[name="sp_certificate"]').inputValue(), "");
  assert.equal(await form.locator('[name="sp_certificate"]').getAttribute("required"), "");
  await assertNoSecret();
  await close();

  await open(4);
  await editor.waitFor();
  assert.equal(await editorField("client_id").inputValue(), clients[4].client_id);
  assert.equal(await editorField("callbacks").inputValue(), clients[4].callback_url);
  assert.equal(await editorField("client_secret").inputValue(), "");
  await assertNoSecret();
  await close();

  await open(3);
  assert.equal(await dialog.locator("[data-imported-client]").isVisible(), false);
  assert.equal(await form.isVisible(), true);
  assert.equal(await form.locator('[name="protocol"]').inputValue(), "oidc");
  await form.locator('[name="callback_url"]').fill("https://manual.example.test/callback");
  await form.locator('[type="submit"]').first().click();
  await dialog.locator('[name="app_registration"]').waitFor();
  assert.deepEqual(posts.pop(), {
    path: "/admin/sso/apps/3/client-export",
    body: { protocol: "oidc", callback_url: "https://manual.example.test/callback" },
  });
  assert.deepEqual(JSON.parse(await dialog.locator('[name="app_registration"]').inputValue()), { clientId: "fixture-manual" });
  await close();
  await open(3);
  await form.locator('[name="protocol"]').selectOption("saml");
  await form.locator('[name="callback_url"]').fill("https://manual.example.test/acs");
  await form.locator('[name="entity_id"]').fill("https://manual.example.test/entity");
  const certificate = "-----BEGIN CERTIFICATE-----\nTEST FIXTURE\n-----END CERTIFICATE-----";
  await form.locator('[name="sp_certificate"]').fill(certificate);
  await form.locator('[data-intent="register"]').click();
  await dialog.locator('[name="registered_client_id"]').waitFor();
  assert.deepEqual(posts.pop(), {
    path: "/admin/sso/apps/3/register",
    body: { protocol: "saml", callback_url: "https://manual.example.test/acs",
      entity_id: "https://manual.example.test/entity", sp_certificate: certificate },
  });
  assert.equal(await dialog.locator('[name="registered_client_secret"]').count(), 0);
  await close();
  assert.deepEqual(posts, []);
  assert.deepEqual(reads, [1, 2, 4]);
  assert.deepEqual(errors, []);
  console.log("OIDC and SAML client fields, metadata, secret handling, and manual registration checks passed.");
} finally {
  await browser?.close();
  await new Promise((resolve) => server.close(resolve));
}
