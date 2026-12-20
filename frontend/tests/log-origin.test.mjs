import { test } from "node:test";
import assert from "node:assert/strict";
import { clientCell, ipCell } from "../src/log-origin.js";

test("browser and system occupy separate lines", () => {
  const html = clientCell("Mozilla/5.0 (Windows NT 10.0) Chrome/130.0 Edg/131.0", {});
  assert.match(html, /Edge 131<\/span><small>Windows/);
  assert.doesNotMatch(clientCell("<svg/onload=alert(1)>", {}), /<svg/);
});
test("SSH and console show the PAM service even without a remote address", () => {
  assert.match(clientCell("PAM/sshd", {source:"pam"}), /SSH<\/span><small>sshd/);
  assert.match(clientCell(null, {source:"pam",service:"login"}), /控制台/);
  assert.equal(ipCell(null, {}), "未记录");
});
test("address labels distinguish local and mapped addresses", () => {
  assert.match(ipCell("10.1.1.1",{region:"内网"}), /<small>内网<\/small>/);
  assert.match(ipCell("2001:db8::1",{region:"测试地区"}), /测试地区.*DB-IP/);
});
