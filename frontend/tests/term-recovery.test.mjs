import test from "node:test";
import assert from "node:assert/strict";
import { recoveryStatus, termRecoveryLoginPage, termRecoveryStatusPage } from "../src/term-recovery.js";

test("recovery status requires an expired account and a real UTC calendar date", () => {
  assert.equal(recoveryStatus({status:"expired", expires_on:"2024-02-29"}), "2024-02-29");
  for (const value of [null, {}, {status:"active", expires_on:"2024-02-29"},
    {status:"expired", expires_on:"2025-02-29"}, {status:"expired", expires_on:"<img>"}])
    assert.throws(() => recoveryStatus(value), /有效的账户期限/);
});

test("recovery forms are independent POST-only and ask for only scope-specific fields", () => {
  const login = termRecoveryLoginPage();
  assert.match(login, /form method="post" data-term-action="login"/i);
  assert.match(login, /type="password"[^>]*name="password"/);
  assert.doesNotMatch(login, /data-f="login"|name="token"|href="[^"]*(password|token)=/);
  const term = termRecoveryStatusPage("2024-01-01");
  assert.match(term, /form method="post" data-term-action="renew"/i);
  assert.match(term, /name="expires_on"/);
  assert.match(term, /name="reason"/);
  assert.doesNotMatch(term, /name="(?:user_id|department_id|role|lab_id|password)"|#\/(?:resources|apps|admin)/);
  assert.doesNotMatch(termRecoveryStatusPage("2024-01-01", true), /data-term-action="renew"/);
});
