import test from "node:test";
import assert from "node:assert/strict";
import { apiUrl, appLocation, invitationUrl } from "../src/app-location.js";

test("same bundle derives root, prefix and nested prefixes from active site", () => {
  for (const [url, expected] of [
    ["https://b.example/#/login", "https://b.example/"],
    ["https://a.example/lab/?visible=1#/login", "https://a.example/lab/"],
    ["https://a.example/team/lab/#/resources", "https://a.example/team/lab/"],
    [
      "https://a.example/team/lab/index.html#/resources",
      "https://a.example/team/lab/",
    ],
  ]) {
    assert.equal(appLocation(url).href, expected);
    assert.equal(
      apiUrl("/me/avatar?v=1", url),
      new URL("api/v1/me/avatar?v=1", expected).pathname + "?v=1",
    );
  }
});

test("route helper refuses external URL and escaping active API base", () => {
  const page = "https://a.example/team/lab/";
  for (const rejected of [
    "https://x.example/",
    "//x.example/",
    "/../",
    "/%2e%2e/%2e%2e/",
    "/#ignored",
    "/a\\b",
  ])
    assert.throws(() => apiUrl(rejected, page));
});

test("invitation uses active site base and only a canonical capability fragment", () => {
  const cap = "a".repeat(64);
  assert.equal(
    invitationUrl(
      "https://b.example/#apply=" + cap,
      "https://a.example/team/lab/#/admin/users",
    ).href,
    "https://a.example/team/lab/#apply=" + cap,
  );
  assert.equal(
    invitationUrl("/lab/#apply=" + cap, "https://b.example/#/admin/users").href,
    "https://b.example/#apply=" + cap,
  );
  assert.throws(() =>
    invitationUrl(
      "https://a.example/?token=x#apply=" + cap,
      "https://b.example/",
    ),
  );
  assert.throws(() =>
    invitationUrl("javascript:#apply=" + cap, "https://b.example/"),
  );
  assert.throws(() =>
    invitationUrl("#apply=" + cap + "&other=1", "https://b.example/"),
  );
});
