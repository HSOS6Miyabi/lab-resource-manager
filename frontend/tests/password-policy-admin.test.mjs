import assert from "node:assert/strict";
import {test} from "node:test";
import {
 globalPasswordPolicyEndpoint,userPasswordPolicyEndpoint,globalPasswordPolicyPayload,userPasswordPolicyPayload,
 globalPasswordPolicyPanel,userPasswordPolicyPanel
} from "../src/password-policy-admin.js";
const formValues=(mode,days="",force="false")=>({password_policy_mode:mode,password_policy_days:days,password_force_change:force});
const user={policy_authority:"local",password_force_change:false,password_age_override_days:null,
 password_change_required:false,password_change_reason:null,password_last_changed_at:"2026-03-01T00:00:00Z",password_expires_at:null};
test("global unlimited is explicit null, numeric age is strict and bounded",()=>{
 assert.deepEqual(globalPasswordPolicyPayload(formValues("unlimited","9")),{password_max_age_days:null});
 assert.deepEqual(globalPasswordPolicyPayload(formValues("days","90")),{password_max_age_days:90});
 for(const v of ["","0","-1","1.5","1e3","1000000","foo"])assert.throws(()=>globalPasswordPolicyPayload(formValues("days",v)));
 assert.throws(()=>globalPasswordPolicyPayload(formValues("inherit","5")));
});
test("per-account inherit, exemption, positive duration and force independent",()=>{
 assert.deepEqual(userPasswordPolicyPayload(formValues("inherit","99")),{password_force_change:false,password_age_override_days:null});
 assert.deepEqual(userPasswordPolicyPayload(formValues("unlimited","99","true")),{password_force_change:true,password_age_override_days:0});
 assert.deepEqual(userPasswordPolicyPayload(formValues("days","30","false")),{password_force_change:false,password_age_override_days:30});
 assert.throws(()=>userPasswordPolicyPayload(formValues("days","0","true")));
 assert.throws(()=>userPasswordPolicyPayload(formValues("inherit","","undefined")));
});
test("endpoints are precise and account ID validated",()=>{
 assert.equal(globalPasswordPolicyEndpoint,"/admin/settings/password-policy");
 assert.equal(userPasswordPolicyEndpoint(123),"/admin/users/123/password-policy");
 for(const v of [null,"",0,-1,"a","1.2","../3"])assert.throws(()=>userPasswordPolicyEndpoint(v));
});
test("global panel shows source and authoritative config without invented days",()=>{
 const html=globalPasswordPolicyPanel({password_max_age_days:null,password_policy_since:null});
 assert.match(html,/不限期/);
 assert.match(html,/value="unlimited" selected/);
 assert.match(html,/name="password_policy_days"[^>]*value=""/);
 assert.match(html,/LDAP/);
 assert.equal((html.match(/<form\b/g)||[]).length,1);
 assert.doesNotMatch(globalPasswordPolicyPanel({unavailable:true}),/<form\b/);
 assert.doesNotMatch(globalPasswordPolicyPanel({savedButUnread:true}),/<form\b/);
});
test("local status is read-only, no policy from account date, force not default",()=>{
 const html=userPasswordPolicyPanel(42,user);
 assert.match(html,/当前无需强制修改/);
 assert.match(html,/value="false" selected/);
 assert.match(html,/value="inherit" selected/);
 assert.match(html,/name="password_policy_days"[^>]*value=""/);
 assert.doesNotMatch(html,/name="password_change_required"|name="password_change_reason"|name="password_expires_at"/);
 assert.match(userPasswordPolicyPanel(42,{...user,password_change_required:true,password_change_reason:"expired"}),/已过期，须设置新密码/);
 assert.match(userPasswordPolicyPanel(42,{...user,password_age_override_days:0}),/value="unlimited" selected/);
});
test("directory, no password, unknown, and new account cannot switch local authority",()=>{
 for(const [uid,info,managed] of [[42,{policy_authority:"ldap"},false],[42,user,true],[42,{policy_authority:"none"},false],
 [42,{unavailable:true},false],[null,null,false]]){
  assert.doesNotMatch(userPasswordPolicyPanel(uid,info,managed),/<form\b/);
 }
 assert.match(userPasswordPolicyPanel(42,{policy_authority:"ldap"}),/LDAP/);
 assert.match(userPasswordPolicyPanel(null,null),/默认不要求强制/);
});
test("saved but unread is explicit, not false normal or guessed state",()=>{
 assert.match(userPasswordPolicyPanel(42,{savedButUnread:true}),/已保存/);
 assert.doesNotMatch(userPasswordPolicyPanel(42,{savedButUnread:true}),/<form\b/);
 assert.match(globalPasswordPolicyPanel({savedButUnread:true}),/已保存/);
});
