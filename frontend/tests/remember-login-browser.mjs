// Synthetic browser regression for the optional remember-login control.
// Passwords, users, API responses, and passkey assertions are fixture-only.
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, resolve, sep } from "node:path";
import { chromium } from "playwright";

const dist = resolve(process.env.APP_DIST || "dist");
const mime = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript",
  ".css": "text/css",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
  ".wasm": "application/wasm",
};
const server = createServer(async (req, res) => {
  try {
    const pathname = new URL(req.url, "http://127.0.0.1").pathname;
    const file = resolve(dist, "." + (pathname === "/" ? "/index.html" : pathname));
    if (!file.startsWith(dist + sep)) throw new Error("Path outside built app");
    const body = await readFile(file);
    res.writeHead(200, { "Content-Type": mime[extname(file)] || "application/octet-stream" });
    res.end(body);
  } catch {
    res.writeHead(404);
    res.end();
  }
});

await new Promise((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
const base = "http://127.0.0.1:" + server.address().port;
let browser;
try {
  browser = await chromium.launch({
    executablePath: process.env.CHROMIUM_BIN || undefined,
    headless: true,
  });

  for (const method of ["password", "passkey"]) {
    for (const remember of [false, true]) {
      const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
      const page = await context.newPage();
      page.setDefaultTimeout(8000);
      const pageErrors = [];
      const calls = [];
      page.on("pageerror", (error) => pageErrors.push(error.message));
      if (method === "passkey") {
        await page.addInitScript(() => {
          Object.defineProperty(navigator.credentials, "get", {
            configurable: true,
            value: async () => ({
              id: "synthetic-credential",
              rawId: new Uint8Array([7]).buffer,
              type: "public-key",
              response: {
                clientDataJSON: new Uint8Array([1]).buffer,
                authenticatorData: new Uint8Array([2]).buffer,
                signature: new Uint8Array([3]).buffer,
                userHandle: null,
              },
              getClientExtensionResults: () => ({}),
              authenticatorAttachment: "platform",
            }),
          });
        });
      }

      const actor = {
        id: 300,
        username: "synthetic_member",
        real_name: "合成普通成员",
        role: "member",
        email_verified: true,
        has_avatar: false,
        password_change_required: false,
      };
      await page.route("**/api/v1/**", async (route) => {
        const request = route.request();
        const url = new URL(request.url());
        const path = url.pathname.split("/api/v1")[1];
        const requestMethod = request.method();
        let status = 200;
        let json = {};
        if (path === "/setup") json = { initialized: true };
        else if (path === "/me" && requestMethod === "GET") {
          status = 401;
          json = { error: { message: "Synthetic signed-out state" } };
        } else if (path === "/auth/oidc/status") json = { enabled: false };
        else if (path === "/public/mail-capabilities") {
          json = { email_verification: false, password_reset: false };
        } else if (path === "/auth/login" && requestMethod === "POST") {
          const body = request.postDataJSON();
          calls.push({ path, body });
          assert.deepEqual(Object.keys(body).sort(), ["password", "remember_me", "username"]);
          json = actor;
        } else if (path === "/auth/passkey/options" && requestMethod === "POST") {
          calls.push({ path, body: request.postDataJSON() });
          json = {
            flow_id: "synthetic-passkey-flow",
            publicKey: { challenge: "AQE", rpId: "127.0.0.1", timeout: 5000 },
          };
        } else if (path === "/auth/passkey/verify" && requestMethod === "POST") {
          const body = request.postDataJSON();
          calls.push({ path, body });
          assert.equal(body.flow_id, "synthetic-passkey-flow");
          assert.ok(body.credential);
          json = actor;
        } else if (path === "/me/resources") {
          json = { items: [], total: 0, page: 1, page_size: 25 };
        } else {
          json = { items: [], total: 0 };
        }
        await route.fulfill({ status, json });
      });

      await page.goto(base + "/#/login");
      const login = page.locator('form[data-f="login"]');
      const rememberBox = login.locator('input[name="remember_me"]');
      await rememberBox.waitFor();
      assert.equal(await rememberBox.isChecked(), false, `${method}: remember login defaults off`);
      assert.equal(await rememberBox.getAttribute("type"), "checkbox");
      if (remember) await rememberBox.check();

      if (method === "password") {
        await login.locator('input[name="username"]').fill(actor.username);
        await login.locator('input[name="password"]').fill("SyntheticPassword123!");
        await login.getByTestId("submit-login").click();
      } else {
        await login.getByRole("button", { name: "使用通行密钥登录" }).click();
      }
      await page.waitForURL("**/#/resources");

      const selectedPath = method === "password" ? "/auth/login" : "/auth/passkey/verify";
      const sent = calls.find((call) => call.path === selectedPath);
      assert.ok(sent, `${method}: expected ${selectedPath} request`);
      if (remember) {
        assert.equal(sent.body.remember_me, true);
        assert.equal(typeof sent.body.remember_me, "boolean");
      } else {
        assert.notEqual(sent.body.remember_me, true, `${method}: unchecked request must not enable remember login`);
      }
      assert.deepEqual(pageErrors, [], `${method}/${remember}: no page errors`);
      console.log(`PASS ${method} login, remember_me=${remember}`);
      await context.close();
    }
  }
} finally {
  await browser?.close();
  await new Promise((resolveClose) => server.close(resolveClose));
}
