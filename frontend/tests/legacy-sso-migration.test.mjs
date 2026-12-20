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
const { identityForm, legacySsoMigrationPanel } = await import("../src/service-settings.js");
css.deregister();

const ready = {
  detected: true,
  status: "removal_ready",
  data_verified: true,
  removal_ready: true,
  source_issuer: "https://legacy.invalid/not-shown",
  counts: {
    identities: 2, clients: 1, linked_replacement_identities: 2,
    registered_replacement_clients: 1, unmatched_identities: 0, unmatched_clients: 0,
  },
  blockers: [],
};
const uninstall = /data-legacy-uninstall-ready/;

test("a missing or negative detection cannot surface an uninstall recommendation", () => {
  for (const state of [null, {}, { ...ready, detected: false }]) {
    assert.equal(legacySsoMigrationPanel(state), "");
  }
});

test("a detected but unresolved legacy service stays installed", () => {
  for (const status of ["awaiting_inventory", "needs_replacement", "blocked", "unrecognized"]) {
    const html = legacySsoMigrationPanel({ ...ready, status });
    assert.match(html, /data-legacy-sso-migration/);
    assert.match(html, /请勿卸载/);
    assert.doesNotMatch(html, uninstall);
    assert.doesNotMatch(html, /legacy.invalid/);
  }
});

test("safe recommendation requires consistent backend proof rather than just imported data", () => {
  for (const change of [
    { data_verified: false }, { removal_ready: false }, { blockers: ["hidden upstream detail"] },
    { blockers: null }, { counts: null }, { counts: { ...ready.counts, clients: 2 } },
    { counts: { ...ready.counts, unmatched_identities: 1 } },
    { counts: { ...ready.counts, identities: "2" } },
  ]) {
    const html = legacySsoMigrationPanel({ ...ready, ...change });
    assert.doesNotMatch(html, uninstall);
    assert.doesNotMatch(html, /hidden upstream detail/);
  }
});

test("verified status yields plain operator guidance, no control or legacy secret", () => {
  const html = legacySsoMigrationPanel(ready);
  assert.match(html, uninstall);
  assert.match(html, /不会自动卸载/);
  assert.match(html, /2 \/ 2/);
  assert.doesNotMatch(html, /<button|<form|<input|legacy.invalid/);
});

test("identity settings preserves Samba and generic OIDC if the legacy read endpoint is absent", async (t) => {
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
    if (path.endsWith("/sso/legacy-migration")) return new Response("{}", { ...common, status: 404 });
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
  assert.doesNotMatch(html, /data-legacy-sso-migration|broker-config|Keycloak/);
  assert.equal(seen.length, 4);
  assert.ok(seen.every(([path, method]) => method === "GET" &&
    path.startsWith("/dept/lab/api/v1/")));
});
