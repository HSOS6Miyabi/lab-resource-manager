import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import test from "node:test";

// Pure rendering only: the caller represents an already authenticated,
// synthetic actor. This is not evidence of successful expired-account login.
const css = registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.endsWith(".css"))
      return { url: "data:text/javascript,export%20{}", shortCircuit: true };
    return nextResolve(specifier, context);
  },
});
globalThis.HTMLElement = class {};
globalThis.fetch = () => { throw new Error("presentation test must not access an API"); };
const { memberPage } = await import("../src/pages.js");
css.deregister();

const day = n => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);
for (const [name, value, label, status] of [
  ["expired", day(-2), day(-2), "期限已过"],
  ["today", day(0), day(0), "今日截止"],
  ["future", day(2), day(2), "未到截止日"],
  ["unlimited", null, "不限期", "无截止日期"],
  ["unknown", undefined, "未提供", "暂时无法确认期限"],
]) {
  test(`ordinary home displays ${name} term status without granting any access`, async () => {
    const html = await memberPage("resources", { expires_on: value });
    assert.ok(html.includes(label), "show actual date or explicit unknown/unlimited");
    assert.ok(html.includes(status), "show term status rather than just raw date");
    assert.ok(html.includes("实际状态以服务端为准"), "presentation never asserts access eligibility");
    assert.ok(html.includes("#/renew"), "ordinary renewal entry remains unchanged");
    assert.ok(html.includes('data-kind="mine"'), "ordinary resource list is not altered by presentation labels");
  });
}
