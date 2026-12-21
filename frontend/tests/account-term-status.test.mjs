import assert from "node:assert/strict";
import test from "node:test";
import { accountTermStatus } from "../src/account-term.js";

const before = new Date("2032-02-28T23:59:59.999Z");
const boundary = new Date("2032-02-29T00:00:00.000Z");
const after = new Date("2032-03-01T00:00:00.000Z");
test("same UTC date is inclusive; adjacent UTC dates remain distinct", () => {
  assert.deepEqual(accountTermStatus("2032-02-29", before), { label: "2032-02-29", status: "未到截止日" });
  assert.deepEqual(accountTermStatus("2032-02-29", boundary), { label: "2032-02-29", status: "今日截止" });
  assert.deepEqual(accountTermStatus("2032-02-29", after), { label: "2032-02-29", status: "期限已过" });
});
test("unlimited is explicit; absent and invalid dates remain unknown", () => {
  assert.deepEqual(accountTermStatus(null, boundary), { label: "不限期", status: "无截止日期" });
  for (const value of [undefined, "", "2031-02-29", "2032-02-30", "2032-2-29", false])
    assert.deepEqual(accountTermStatus(value, boundary), { label: "未提供", status: "暂时无法确认期限" });
});
