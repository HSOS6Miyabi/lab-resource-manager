import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { api } from "../src/ui.js";
import {
  needsPasswordRenewal, isPasswordRenewalError, passwordRenewalPage,
  passwordRenewalPayload, createPasswordRenewalRecovery,
} from "../src/password-renewal.js";

test("only the explicit authenticated server flag requires renewal", () => {
  assert.equal(needsPasswordRenewal({ password_change_required: true }), true);
  for (const value of [null, {}, {suggest_password_change:true},
    {state:"expired"}, {password_expires_at:"2000-01-01"},
    {password_change_required:"true"}, {password_change_required:false}]) {
    assert.equal(needsPasswordRenewal(value), false);
  }
  assert.equal(isPasswordRenewalError({status:403, code:"password_change_required"}), true);
  assert.equal(isPasswordRenewalError({status:403, code:"forbidden"}), false);
  assert.equal(isPasswordRenewalError({status:401, code:"password_change_required"}), false);
});

test("forced page reuses portal shell and normal accessible password fields", () => {
  const html = passwordRenewalPage({password_change_required:true,password_change_reason:"expired"});
  assert.match(html, /portal-auth-card/);
  assert.match(html, /<h1>设置新密码<\/h1>/);
  assert.match(html, /登录密码已过期/);
  assert.match(html, /data-f="password-renewal"/);
  assert.match(html, /name="current_password"[^>]*required[^>]*autocomplete="current-password"/);
  assert.match(html, /name="new_password"[^>]*required[^>]*autocomplete="new-password" minlength="12"/);
  assert.match(html, /name="confirm_password"[^>]*autocomplete="new-password"/);
  assert.match(html, /role="alert" tabindex="-1" hidden/);
  assert.match(html, /data-a="logout"/);
  assert.doesNotMatch(html, /data-f="login"|data-f="reset"|id="sidebar"|<input[^>]*type="hidden"/);
  assert.match(passwordRenewalPage({password_change_reason:"required"}), /账号需要更新登录密码/);
});

test("confirmation is local, passwords are not trimmed, and mismatch sends nothing", () => {
  const current_password = " Fixture current! ";
  const new_password = " Fixture different! ";
  assert.deepEqual(passwordRenewalPayload({ current_password, new_password, confirm_password:new_password }),
    {current_password,new_password});
  assert.throws(() => passwordRenewalPayload({current_password,new_password,confirm_password:"different"}), /不一致/);
  assert.throws(() => passwordRenewalPayload({current_password,new_password:current_password,confirm_password:current_password}), /不能与当前密码相同/);
  assert.throws(() => passwordRenewalPayload({current_password:"",new_password,confirm_password:new_password}), /请输入/);
});

test("only a specific 403 emits the account renewal signal; ordinary errors remain unchanged", async (t) => {
  const originals = {location:globalThis.location,window:globalThis.window,fetch:globalThis.fetch};
  t.after(() => Object.assign(globalThis,originals));
  globalThis.location={href:"https://fixture.invalid/lab/"};
  globalThis.window=new EventTarget();
  let signals=0;
  window.addEventListener("lab:password-change-required",()=>signals++);
  for (const [status,code,message] of [
    [401,"password_change_required","登录已失效"],
    [403,"forbidden","没有权限"],
    [403,"password_change_required","需要更新密码"],
  ]) {
    globalThis.fetch=async()=>new Response(JSON.stringify({error:{code,message}}),{status,headers:{"Content-Type":"application/json"}});
    await assert.rejects(api("/me"),error=>error.status===status&&error.code===code&&error.message===message);
  }
  assert.equal(signals,1);
  const old="SyntheticCurrent123!", next="SyntheticNew456!";
  const sent=[];
  globalThis.fetch=async (url,opt)=>{
    sent.push({url,method:opt.method,credentials:opt.credentials,payload:JSON.parse(opt.body)});
    return new Response(JSON.stringify({ok:true}),{status:200,headers:{"Content-Type":"application/json"}});
  };
  await api("/me/password",{method:"POST",body:passwordRenewalPayload({current_password:old,new_password:next,confirm_password:next})});
  assert.deepEqual(sent,[{url:"/lab/api/v1/me/password",method:"POST",credentials:"same-origin",payload:{current_password:old,new_password:next}}]);
});

test("main gate precedes the normal route, email and SSO continuation; successful change requires login", () => {
  const source = readFileSync(new URL("../src/main.js",import.meta.url),"utf8");
  const render = source.slice(source.indexOf("async function render()"), source.indexOf('window.addEventListener("hashchange", render)'));
  assert.ok(render.indexOf("if (needsPasswordRenewal(user))") < render.indexOf("if (user?.verification_required"));
  const finish=source.slice(source.indexOf("function finishLogin()"),source.indexOf("async function render()"));
  assert.ok(finish.indexOf("needsPasswordRenewal(user)") < finish.indexOf('location.replace('));
  const flow=source.slice(source.indexOf('if (a === "password-renewal")'),source.indexOf('if (a === "password")'));
  assert.match(flow,/post\("\/me\/password", passwordRenewalPayload\(o\)\)/);
  assert.match(flow,/f\.reset\(\);\s*user = null;[\s\S]*go\("login"\)/);
  assert.match(source,/if \(a === "password-renewal" && ex\.status === 401\)/);
});

function deferred() {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve=yes; reject=no; });
  return { promise, resolve, reject };
}
function recoveryFixture() {
  let state={seq:1,user:{username:"fixture_a"}};
  const reads=[], actions=[];
  const refresh=createPasswordRenewalRecovery({
    snapshot:()=>({...state}),
    readUser:()=>{const gate=deferred();reads.push(gate);return gate.promise;},
    onRequired:user=>actions.push(["required",user.username]),
    onChanged:user=>actions.push(["changed",user.username]),
    onError:error=>actions.push(["error",error.message]),
  });
  return { refresh, reads, actions, change:(next)=>{state={...state,...next};} };
}
test("renewal re-read coalesces one current user and page, then applies server flag once", async()=>{
  const f=recoveryFixture();
  const first=f.refresh(), second=f.refresh();
  assert.equal(first,second);
  await Promise.resolve();
  assert.equal(f.reads.length,1);
  f.reads[0].resolve({username:"fixture_a",password_change_required:true});
  await Promise.all([first,second]);
  assert.deepEqual(f.actions,[["required","fixture_a"]]);
});
test("logout before hashchange invalidates a successful old renewal response", async()=>{
  const f=recoveryFixture(), pending=f.refresh();
  await Promise.resolve();
  f.change({user:null});
  f.reads[0].resolve({username:"fixture_a",password_change_required:true});
  await pending;
  assert.deepEqual(f.actions,[]);
});
test("account switch before hashchange invalidates an old error, without suppressing a new re-read", async()=>{
  const f=recoveryFixture(), old=f.refresh();
  await Promise.resolve();
  f.change({user:{username:"fixture_b"}});
  const current=f.refresh();
  await Promise.resolve();
  assert.equal(f.reads.length,2);
  f.reads[0].reject(Error("old error"));
  f.reads[1].resolve({username:"fixture_b",password_change_required:true});
  await Promise.all([old,current]);
  assert.deepEqual(f.actions,[["required","fixture_b"]]);
});
test("navigation generation invalidates even the same account's old response", async()=>{
  const f=recoveryFixture(), old=f.refresh();
  await Promise.resolve();f.change({seq:2});
  f.reads[0].resolve({username:"fixture_a",password_change_required:true});
  await old;assert.deepEqual(f.actions,[]);
});
test("current failures and changed status go to their normal existing handlers", async()=>{
  const f=recoveryFixture(), attempt=f.refresh();
  await Promise.resolve();f.reads[0].reject(Error("expired session"));
  await attempt;
  const retry=f.refresh();await Promise.resolve();
  f.reads[1].resolve({username:"fixture_a",password_change_required:false});
  await retry;
  assert.deepEqual(f.actions,[["error","expired session"],["changed","fixture_a"]]);
});
