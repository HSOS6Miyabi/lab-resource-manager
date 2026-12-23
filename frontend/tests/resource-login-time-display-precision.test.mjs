import test from "node:test";
import assert from "node:assert/strict";
import { timestamp } from "../src/resource-login-logs.js";

const attributes = (s) => {
  const m = /^<time datetime="([^"]+)" title="([^"]+)"(?: data-exact-time="([^"]+)")?>([^<]+)<\/time>$/.exec(s);
  assert.ok(m, s);
  return { datetime: m[1], title: m[2], exact: m[3], label: m[4] };
};
test("same-millisecond resource receipts retain distinct exact UTC timestamps", () => {
  const samples = ["999000", "999500", "999999"].map((digits) =>
    attributes(timestamp("2026-12-18T03:59:59." + digits + "Z")),
  );
  assert.deepEqual(samples.map(({ title }) => title), [
    "2026-12-18T03:59:59.999000Z", "2026-12-18T03:59:59.999500Z", "2026-12-18T03:59:59.999999Z",
  ]);
  assert.deepEqual(samples.map(({ exact }) => exact), samples.map(({ title }) => title));
  assert.ok(samples.every(({ datetime }) => datetime === "2026-12-18T03:59:59.999Z"));
  assert.equal(new Set(samples.map(({ label }) => label)).size, 1);
});
test("timezone normalization keeps the supplied precision", () => {
  const precise = attributes(timestamp("2026-12-18T11:59:59.123456+08:00"));
  assert.equal(precise.datetime, "2026-12-18T03:59:59.123Z");
  assert.equal(precise.title, "2026-12-18T03:59:59.123456Z");
  assert.equal(precise.exact, precise.title);
  assert.equal(precise.label, attributes(timestamp("2026-12-18T03:59:59.123Z")).label);
});
test("legacy millisecond and no-fraction values keep the old display contract", () => {
  assert.equal(attributes(timestamp("2026-12-18T03:59:59.123Z")).datetime, "2026-12-18T03:59:59.123Z");
  assert.equal(attributes(timestamp("2026-12-18T03:59:59Z")).title, "2026-12-18T03:59:59.000Z");
  assert.equal(timestamp(null), "未记录");
  assert.equal(timestamp('invalid" onmouseover="x'), "未记录");
});
