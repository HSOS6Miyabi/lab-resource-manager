// Pure synthetic policy panels. This checks the actual panel DOM and CSS at
// desktop/mobile widths; full portal + actual API roundtrip is a separate gate.
// CHROMIUM_BIN=/path/to/chromium node tests/password-policy-admin-browser.mjs
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFile,mkdir } from "node:fs/promises";
import { resolve,sep } from "node:path";
import { chromium } from "playwright";
const root=resolve("src"),out=resolve(process.env.SCREENSHOT_DIR||"test-output/password-policy-admin");
const html=`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="stylesheet" href="/src/style.css"><link rel="stylesheet" href="/src/portal-design.css"><link rel="stylesheet" href="/src/profile-settings.css"><link rel="stylesheet" href="/src/directory-editor.css">
<main class="card stack"><h1>合成密码策略</h1><div id="global"></div><div id="local"></div><div id="ldap"></div></main>
<script type="module">
 import {globalPasswordPolicyPanel,userPasswordPolicyPanel,globalPasswordPolicyPayload,userPasswordPolicyPayload} from "/src/password-policy-admin.js";
 let global={password_max_age_days:null,password_policy_since:null};
 let local={policy_authority:"local",password_force_change:false,password_age_override_days:null,password_change_required:false,password_expires_at:null,password_last_changed_at:null};
 const draw=()=>{document.querySelector("#global").innerHTML=globalPasswordPolicyPanel(global);document.querySelector("#local").innerHTML=userPasswordPolicyPanel(7,local);document.querySelector("#ldap").innerHTML=userPasswordPolicyPanel(8,{policy_authority:"ldap"});};
 document.addEventListener("submit",e=>{e.preventDefault();const f=e.target,o=Object.fromEntries(new FormData(f));
 if(f.dataset.f==="global-password-policy"){global={...global,...globalPasswordPolicyPayload(o)}}
 if(f.dataset.f==="user-password-policy"){const p=userPasswordPolicyPayload(o);local={...local,...p,password_change_required:p.password_force_change,password_change_reason:p.password_force_change?"required":null}}
 draw();});draw();
</script>`;
await mkdir(out,{recursive:true});
const server=createServer(async(req,res)=>{
 try{
  const path=decodeURIComponent(new URL(req.url,"http://localhost").pathname);
  if(path==="/"){res.writeHead(200,{"Content-Type":"text/html"});res.end(html);return;}
  if(!path.startsWith("/src/"))throw Error();
  const file=resolve(root,path.slice(5)); if(!file.startsWith(root+sep))throw Error();
  const data=await readFile(file);const type=file.endsWith(".js")?"text/javascript":file.endsWith(".css")?"text/css":"application/octet-stream";
  res.writeHead(200,{"Content-Type":type});res.end(data);
 }catch{res.writeHead(404);res.end();}
});
await new Promise(r=>server.listen(0,"127.0.0.1",r));
const base="http://127.0.0.1:"+server.address().port;
let browser;
try{
 browser=await chromium.launch({executablePath:process.env.CHROMIUM_BIN,headless:true});
 for(const width of [320,390,1440])for(const colorScheme of ["light","dark"]){
  const page=await browser.newPage({viewport:{width,height:900},colorScheme,hasTouch:width<700});
  await page.goto(base+"/");
  assert.equal(await page.evaluate(()=>getComputedStyle(document.documentElement).getPropertyValue("--bg").trim()),colorScheme==="dark"?"#0d1726":"#f2f6fb");
  const global=page.locator("[data-global-password-policy]"),local=page.locator("[data-user-password-policy='7']"),ldap=page.locator("[data-user-password-policy='8']");
  await global.getByRole("heading",{name:"本地登录密码策略"}).waitFor();
  assert.equal(await global.getByLabel("全局密码有效期").inputValue(),"unlimited");
  assert.equal(await local.getByLabel("此账号密码有效期").inputValue(),"inherit");
  assert.equal(await local.getByLabel("下次登录必须设置新密码").inputValue(),"false");
  assert.equal(await ldap.locator("form").count(),0);
  assert.equal(await page.locator("form form").count(),0);
  // A draft invalid for "specific days" must not invalidate an unrelated mode.
  for(const [panel,modeLabel,ignoredMode] of [
    [global,"全局密码有效期","unlimited"],[local,"此账号密码有效期","inherit"],
  ]){
    const mode=panel.getByLabel(modeLabel),days=panel.getByLabel("密码有效天数");
    await mode.selectOption("days");
    await days.fill("1000000");
    assert.equal(await days.evaluate(node=>node.form.checkValidity()),false);
    await mode.selectOption(ignoredMode);
    assert.equal(await days.evaluate(node=>node.form.checkValidity()),true,"inactive days must not block a different mode");
    assert.equal(await days.isDisabled(),true);
    assert.equal(await days.evaluate(node=>new FormData(node.form).has(node.name)),false);
    await mode.selectOption("days");
    assert.equal(await days.isEnabled(),true);
    assert.equal(await days.inputValue(),"1000000","do not erase an editable draft when toggling modes");
    assert.equal(await days.evaluate(node=>node.form.checkValidity()),false);
    await mode.selectOption(ignoredMode);
  }
  await global.getByLabel("全局密码有效期").selectOption("days");
  await global.getByLabel("密码有效天数").fill("90");
  await global.getByTestId("submit-global-password-policy").click();
  assert.match(await global.textContent(),/90 天/);
  await local.getByLabel("此账号密码有效期").selectOption("unlimited");
  await local.getByLabel("下次登录必须设置新密码").selectOption("true");
  await local.getByTestId("submit-user-password-policy").click();
  assert.match(await local.textContent(),/须设置新密码/);
  assert.equal(await local.getByLabel("此账号密码有效期").inputValue(),"unlimited");
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
  await page.screenshot({path:resolve(out,`${width}-${colorScheme}-password-policy-admin.png`),fullPage:true});
  await page.close();
 }
 console.log("password policy admin panel browser fixture: 6 synthetic viewport/color combinations");
}finally{await browser?.close();server.close();}
