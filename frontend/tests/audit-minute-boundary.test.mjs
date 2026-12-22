import assert from "node:assert/strict";
import test from "node:test";
import { checkLogTimeOrder, localLogTime } from "../src/log-time.js";

// Keep this fixture independent of the runner's system timezone.
process.env.TZ = "Asia/Shanghai";

test("closed audit minute includes the final microseconds and retains other filters", () => {
  const params = new URLSearchParams({
    "filter.from": localLogTime("2026-12-18T11:59"),
    "filter.to": localLogTime("2026-12-18T11:59", true),
    "filter.actor_display": "fixture-member",
    "filter.target_name": "fixture-server",
    "filter.action_label": "应用授权检查通过",
  });
  checkLogTimeOrder(params);
  const sent = new URLSearchParams(params.toString());
  assert.equal(sent.get("filter.to"), "2026-12-18T03:59:59.999999Z");
  assert.deepEqual([...sent].slice(2), [...params].slice(2));

  // Compare fixed-width UTC RFC3339 strings without Date.parse, which drops microseconds.
  const micros = (s) => s.replace(/\.(\d{3})Z$/, (_, n) => "." + n + "000Z");
  const row = (time, extra = {}) => ({
    time: "2026-12-18T" + time + "Z",
    actor_display: "fixture-member",
    target_name: "fixture-server",
    action_label: "应用授权检查通过",
    ...extra,
  });
  const rows = [
    row("03:58:59.999999"), row("03:59:59.999000"), row("03:59:59.999500"),
    row("03:59:59.999999"), row("04:00:00.000000"),
    row("03:59:59.999500", { actor_display: "other" }),
    row("03:59:59.999500", { target_name: "other" }),
    row("03:59:59.999500", { action_label: "应用授权检查被拒绝" }),
  ];
  assert.deepEqual(rows.filter((r) => (
    r.time >= micros(sent.get("filter.from")) && r.time <= micros(sent.get("filter.to")) &&
    ["actor_display", "target_name", "action_label"].every((key) =>
      r[key].toLowerCase().includes(sent.get("filter." + key).toLowerCase()),
    )
  )), rows.slice(1, 4));
});

test("resource-login and explicit-second paths retain millisecond RFC3339", () => {
  assert.equal(localLogTime("2026-12-18T11:59"), "2026-12-18T03:59:00.000Z");
  assert.equal(localLogTime("2026-12-18T11:59:40"), "2026-12-18T03:59:40.000Z");
  assert.equal(localLogTime("2026-12-18T11:59:40", true), "2026-12-18T03:59:40.000Z");
  assert.throws(() => checkLogTimeOrder(new URLSearchParams({
    "filter.from": localLogTime("2026-12-18T12:00"),
    "filter.to": localLogTime("2026-12-18T11:59", true),
  })), /起始时间不能晚于截止时间/);
});

test("DST transition retains existing local validation and closes the selected minute", () => {
  const prior = process.env.TZ;
  try {
    process.env.TZ = "America/New_York";
    assert.throws(() => localLogTime("2026-03-08T02:30", true), /本地日期/);
    assert.equal(localLogTime("2026-03-08T01:59", true), "2026-03-08T06:59:59.999999Z");
    assert.equal(localLogTime("2026-03-08T03:00"), "2026-03-08T07:00:00.000Z");
  } finally {
    process.env.TZ = prior;
  }
});
