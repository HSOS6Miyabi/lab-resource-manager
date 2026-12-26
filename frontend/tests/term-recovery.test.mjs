import test from "node:test";
import assert from "node:assert/strict";
import { recoveryStatus, renewalHistory, termRecoveryLoginPage, termRecoveryStatusPage } from "../src/term-recovery.js";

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

test("restricted renewal history distinguishes explicit unlimited, missing legacy terms, and bounded state", () => {
  const row={id:"9223372036854775807",status:"approved",submitted_at:"2026-10-01T12:00:01Z",decided_at:"2026-10-02T12:00:01Z",
    requested_term_recorded:true,requested_expires_on:null,decision_term_recorded:false,decision_expires_on:null};
  const empty=renewalHistory({pending:false,items:[]});
  assert.match(empty.markup,/暂无续期申请记录/);
  const result=renewalHistory({pending:false,items:[row]});
  assert.match(result.markup,/已通过/);assert.match(result.markup,/申请期限：不限期/);assert.match(result.markup,/核准期限：未记录/);
  const approved=renewalHistory({pending:false,items:[{...row,decision_term_recorded:true} ]});
  assert.match(approved.markup,/核准期限：不限期/);
  const pending={...row,status:"pending",decided_at:null};
  assert.equal(renewalHistory({pending:true,items:[pending]}).pending,true);
  for(const invalid of [null,{pending:"false",items:[]},{pending:false,items:[pending]},
      {pending:false,items:[row,row]},{pending:false,items:Array.from({length:21},()=>row)},
      {pending:false,items:[{...row,status:"unknown"}]},{pending:false,items:[{...row,id:1}]}])
    assert.throws(()=>renewalHistory(invalid),/有效的续期记录/);
  const malformed=renewalHistory({pending:false,items:[{...row,requested_expires_on:"<img src=x onerror=alert(1)>"}]});
  assert.match(malformed.markup,/申请期限：未确认/);
  assert.doesNotMatch(malformed.markup,/<img/);
  assert.doesNotMatch(termRecoveryStatusPage("2024-01-01"),/#\/(?:resources|apps|admin)/);
});
