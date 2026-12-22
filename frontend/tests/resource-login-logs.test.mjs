import test from "node:test";
import assert from "node:assert/strict";
import {
  localLogTime,
  logFilterParams,
  retentionDays,
  resourceLoginLogsPage,
  revealFocusedLogSort,
} from "../src/resource-login-logs.js";

const state = { page: 2, size: 25, sort: "occurred_at", order: "desc" };
test("combined filters use RFC3339, member route never passes user selectors", () => {
  const form = new FormData();
  for (const [key, value] of Object.entries({
    from: "2026-12-18T08:30",
    to: "2026-12-18T17:15:22",
    result: "denied",
    service: "sshd-lab.example._1",
    user_id: "109",
    resource_id: "44",
    q: "  test  ",
    arbitrary: "not a filter",
  }))
    form.set(key, value);
  const params = logFilterParams(form, true, state);
  assert.equal(params.get("filter.from"), localLogTime(form.get("from")));
  assert.equal(params.get("filter.to"), localLogTime(form.get("to")));
  assert.ok(params.get("filter.to").endsWith("Z"));
  assert.equal(params.get("filter.result"), "denied");
  assert.equal(params.get("filter.service"), "sshd-lab.example._1");
  assert.equal(params.get("filter.user_id"), "109");
  assert.equal(params.get("filter.resource_id"), "44");
  assert.equal(params.get("q"), "test");
  assert.equal(params.get("page"), "2");
  assert.ok(!params.has("filter.arbitrary"));
  assert.ok(!logFilterParams(form, false, state).has("filter.user_id"));
});
test("invalid ranges and identifier values fail without normalization", () => {
  assert.throws(() => localLogTime("2026-02-30T11:00"));
  assert.throws(() => localLogTime("2026-12-18T11:00Z"));
  const raw = new FormData();
  raw.set("from", "2026-12-18T18:00");
  raw.set("to", "2026-12-18T12:30");
  assert.throws(() => logFilterParams(raw, true, state), /起始时间/);
  raw.delete("from");
  raw.set("resource_id", "12e1");
  assert.throws(() => logFilterParams(raw, true, state), /资源编号/);
  raw.delete("resource_id");
  raw.set("service", "not a service");
  assert.throws(() => logFilterParams(raw, true, state), /服务名/);
});
test("retention policy accepts strict integer bounds; pages offer no mutation", () => {
  assert.equal(retentionDays("1"), 1);
  assert.equal(retentionDays("3650"), 3650);
  for (const v of ["0", "3651", "1e2", "1.5", " 90 ", null]) {
    assert.throws(() => retentionDays(v));
  }
  assert.match(resourceLoginLogsPage(true), /data-admin="true"/);
  assert.doesNotMatch(resourceLoginLogsPage(false), /data-admin|data-delete/);
  assert.match(resourceLoginLogsPage(true), /不代表用户打开了应用/);
});

test("positive log integer filters preserve all int64 digits and reject overflow locally", () => {
  for (const key of ["id", "user_id", "resource_id", "min_occurrences"]) {
    const form = new FormData();
    for (const value of ["1", "9007199254740993", "9223372036854775807"]) {
      form.set(key, value);
      assert.equal(logFilterParams(form, true, state).get("filter." + key), value);
    }
    for (const value of ["0", "01", "-1", "1e3", "1.5", "9223372036854775808", "9999999999999999999", "10000000000000000000"]) {
      form.set(key, value);
      assert.throws(() => logFilterParams(form, true, state), /正整数/);
    }
    form.set(key, "");
    assert.equal(logFilterParams(form, true, state).has("filter." + key), false);
  }
});

test("audit minimum occurrence compatibility accepts positive leading zeros without rounding", async () => {
  const { checkPositiveLogInt64 } = await import("../src/log-time.js");
  const mode = { allowLeadingZeros: true };
  for (const value of ["0002", "0009223372036854775807", "9007199254740993"])
    assert.doesNotThrow(() => checkPositiveLogInt64(value, "最少次数", mode));
  for (const value of ["0000", "-1", "1.5", "abc", "0009223372036854775808"])
    assert.throws(() => checkPositiveLogInt64(value, "最少次数", mode), /最少次数.*正整数/);
});

test("only a keyboard-focused clipped log sort control scrolls its own header", () => {
  const moves = [];
  const row = {
    scrollWidth: 520,
    clientWidth: 300,
    clientLeft: 1,
    getBoundingClientRect: () => ({ left: 12 }),
    scrollBy: (options) => moves.push(options),
  };
  const control = (left, right, visibleFocus = true) => ({
    matches: (selector) => selector === "button:focus-visible" && visibleFocus,
    getBoundingClientRect: () => ({ left, right }),
  });
  // The visible range is 19..307 after reserving the keyboard outline.
  revealFocusedLogSort(row, control(270, 337));
  revealFocusedLogSort(row, control(9, 42));
  assert.deepEqual(moves, [
    { left: 30, behavior: "instant" },
    { left: -10, behavior: "instant" },
  ]);
  revealFocusedLogSort(row, control(19, 307));
  revealFocusedLogSort(row, control(280, 337, false));
  row.scrollWidth = row.clientWidth;
  revealFocusedLogSort(row, control(280, 337));
  assert.equal(moves.length, 2);
});
