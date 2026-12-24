import assert from "node:assert/strict";
import test from "node:test";
import { policyFields, statusPanel } from "../src/login-protection.js";

test("policy fields render web and SSH controls with numeric inputs", () => {
  const html = policyFields({
    web: { enabled: true, window_minutes: 5, failures: 15, ban_minutes: 15 },
    ssh: {
      enabled: true,
      window_minutes: 5,
      failures: 8,
      starts: 30,
      ban_minutes: 15,
    },
    allowlist: ["2001:db8::1"],
  });

  assert.match(html, /登录|网页/);
  assert.match(html, /SSH/);
  assert.match(html, /name=["']web_failures["']/);
  assert.match(html, /name=["']ssh_starts["']/);
  assert.match(html, /name=["']allowlist["']/);
  assert.match(html, /type=["']number["']/);
});

test("status panel escapes host names and shows active ban details", () => {
  const html = statusPanel({
    hosts: [{ id: 1, name: "<fake>", age: 12, revision: 2 }],
    bans: [
      { host: 1, ip: "192.0.2.5", remaining: 120, pending: false, id: "test" },
    ],
    revision: 2,
  });

  assert.match(html, /&lt;fake&gt;/);
  assert.doesNotMatch(html, /<fake>/);
  assert.match(html, /192\.0\.2\.5/);
  assert.match(html, /解封/);
});

test("status panel omits release controls when there are no bans", () => {
  const html = statusPanel({
    hosts: [{ id: 1, name: "host", age: 12, revision: 2 }],
    bans: [],
    revision: 2,
  });

  assert.doesNotMatch(html, /\bdata-release(?:\s|=|>)/);
});