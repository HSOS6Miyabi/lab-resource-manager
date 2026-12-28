import assert from "node:assert/strict";
import { test } from "node:test";
import { registerHooks } from "node:module";
import { loadSite } from "../src/app-location.js";

const hooks = registerHooks({
  resolve(name, context, next) {
    if (name.endsWith(".css")) {
      return { url: "data:text/javascript,export%20{}", shortCircuit: true };
    }
    return next(name, context);
  },
});
globalThis.HTMLElement = class {};
const { serverLinks, appLink } = await import("../src/grid.js");
hooks.deregister();

test("authorized terminals open through the active portal on both sites", async () => {
  const primary = "https://portal.example/";
  for (const page of [primary, "https://campus.example/lab/"]) {
    globalThis.location = new URL(page + "#/resources");
    globalThis.fetch = async (url) => {
      assert.equal(url.href, page + "site.json");
      return Response.json({ primary });
    };
    await loadSite();
    const server = { kind: "server", active: true, terminal_url: primary + "webmux/build/" };
    const href = 'href="' + location.pathname + 'webmux/build/"';
    assert.ok(serverLinks(server).includes(href));
    const direct = serverLinks({ kind: "server", active: true, url: server.terminal_url });
    assert.ok(direct.includes(href) && direct.includes("连接") && !direct.includes("查看"));
    assert.ok(appLink({ url: server.terminal_url }).includes(href));
    assert.equal(serverLinks({ ...server, active: false }), "");
    assert.equal(serverLinks({ ...server, terminal_url: null }), "");
    assert.equal(serverLinks({ ...server, terminal_url: "https://external.example/webmux/build/" }), "");
    assert.ok(serverLinks({ kind: "server", active: true, url: "https://nas.example/" }).includes("查看"));
  }
});
