import { test } from "node:test";
import assert from "node:assert/strict";
import { registerHooks } from "node:module";

const css = registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.endsWith(".css"))
      return { url: "data:text/javascript,export%20{}", shortCircuit: true };
    return nextResolve(specifier, context);
  },
});
globalThis.HTMLElement = class {};
const { identityForm } = await import("../src/service-settings.js");
css.deregister();

test("identity settings loads Samba and OpenID Connect", async (t) => {
  const origin = Object.getOwnPropertyDescriptor(globalThis, "location");
  Object.defineProperty(globalThis, "location", { configurable: true, value: {
    href: "https://portal.invalid/dept/lab/",
  }});
  t.after(() => {
    if (origin) Object.defineProperty(globalThis, "location", origin);
    else delete globalThis.location;
  });
  const fetch = globalThis.fetch;
  t.after(() => { globalThis.fetch = fetch; });
  const seen = [];
  globalThis.fetch = async (path, options) => {
    seen.push([path, options.method]);
    const common = { headers: { "content-type": "application/json" } };
    if (path.endsWith("/sso/config")) return new Response(JSON.stringify({
      issuer: "https://provider.invalid/openid",
      client_id: "separate-portal-client",
      redirect_uris: ["https://portal.invalid/dept/lab/api/v1/auth/oidc/callback"],
    }), common);
    if (path.endsWith("/sso/links")) return new Response('{"items":[]}', common);
    if (path.endsWith("/system/samba-sid")) return new Response(
      '{"prefix":"S-1-5-21-1-2-3","locked":true}', common);
    assert.fail("Unexpected request " + path);
  };
  const html = await identityForm();
  assert.match(html, /OpenID Connect 登录/);
  assert.match(html, /Samba SID 前缀/);
  assert.match(html, /\/dept\/lab\/api\/v1\/auth\/oidc\/callback/);
  assert.equal(seen.length, 3);
  assert.ok(seen.every(([path, method]) => method === "GET" &&
    path.startsWith("/dept/lab/api/v1/")));
});
