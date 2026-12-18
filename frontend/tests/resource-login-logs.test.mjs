import test from "node:test";
import assert from "node:assert/strict";
import {
  localLogTime,
  logFilterParams,
  retentionDays,
  resourceLoginLogsPage,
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
