// Synthetic panel composition only: no portal/API/login/LDAP/database access.
import assert from "node:assert/strict";
import { mkdir, readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
const optionalModule=(name,path)=>path?import(pathToFileURL(path).href):import(name);
const { createServer } = await optionalModule("vite",process.env.LAB_VITE_PATH);
const { chromium } = await optionalModule("playwright",process.env.LAB_PLAYWRIGHT_PATH);
assert.match(await readFile(resolve("src/admin.js"), "utf8"), /<h3>账号状态与服务期限<\/h3>/);
const screenshot = process.env.SCREENSHOT_DIR;
if(screenshot) await mkdir(screenshot,{recursive:true});
const pageMarkup=`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="stylesheet" href="/src/style.css"><link rel="stylesheet" href="/src/portal-design.css"><link rel="stylesheet" href="/src/profile-settings.css">
<link rel="stylesheet" href="/src/user-form.css"><link rel="stylesheet" href="/src/account-term.css">
<dialog id="modal" class="modal"><div id="subject"></div></dialog>
<script type="module">
import { globalPasswordPolicyPanel,userPasswordPolicyPanel } from "/src/password-policy-admin.js";
import { accountTermStatus,termControl } from "/src/account-term.js";
import { directoryColumn } from "/src/user-form.js";
const ldap=new URL(location.href).searchParams.has("ldap");
const term="2099-12-31";
const panel={policy_authority:"local",password_force_change:false,password_age_override_days:30,
 password_change_required:true,password_change_reason:"expired",password_last_changed_at:"2027-01-02T12:00:00Z",
 password_expires_at:"2027-02-01T12:00:00Z"};
const readonlyStatus={shadowExpire:["23000"],shadowLastChange:["20000"],
 pwdChangedTime:["20270617100000Z"],pwdAccountLockedTime:["<只读值>"],pwdPolicySubentry:["cn=synthetic,dc=example,dc=invalid"]};
const data={managed:true,fields:{shadowMin:"1",shadowMax:"90",shadowWarning:"7",shadowInactive:"0"},status:readonlyStatus};
const summary=accountTermStatus(term,new Date("2090-01-01T00:00:00Z"));
document.getElementById("subject").innerHTML="<h1>编辑用户</h1><form class='user-form'><section class='user-basics'>"+
 "<h3>账号状态与服务期限</h3><p>服务截止："+summary.label+" · "+summary.status+"</p>"+termControl(term,{approval:true})+
 "</section>"+(ldap?directoryColumn(data):"")+"</form>"+
 userPasswordPolicyPanel(7,ldap?{policy_authority:"ldap"}:panel,ldap)+
 (ldap?"":globalPasswordPolicyPanel({password_max_age_days:30,password_policy_since:null}));
document.querySelectorAll("form").forEach(f=>f.onsubmit=e=>e.preventDefault());
document.getElementById("modal").showModal();
</script></html>`;
const server=await createServer({
  root:resolve("src",".."), configFile:false, cacheDir:resolve(process.env.LAB_TEST_CACHE||"../.git/term-ui-vite-cache"),
  optimizeDeps:{noDiscovery:true,include:[]},server:{host:"127.0.0.1",port:0,hmr:false},
  plugins:[{name:"lab-terms-fixture",configureServer(vite){vite.middlewares.use((req,res,next)=>{
    if(!new URL(req.url,"http://127.0.0.1").pathname.startsWith("/_terms")) return next();
    res.setHeader("Content-Type","text/html;charset=utf-8");res.end(pageMarkup);
  });}}],
});
let browser;
try{
 await server.listen();
 const origin="http://127.0.0.1:"+server.httpServer.address().port;
 browser=await chromium.launch({headless:true,executablePath:process.env.CHROMIUM_BIN});
 let count=0;
 for(const width of [320,390,1440])for(const colorScheme of ["light","dark"])for(const ldap of [false,true]){
  const page=await browser.newPage({viewport:{width,height:850},colorScheme});
  const unexpected=[], errors=[];
  await page.route("**/*",route=>{
    const url=new URL(route.request().url());
    if(url.origin===origin && !url.pathname.startsWith("/api/")) return route.continue();
    unexpected.push(url.pathname); return route.abort();
  });
  page.on("pageerror",e=>errors.push(e.message));
  await page.goto(origin+"/_terms"+(ldap?"?ldap":""));
  await page.getByRole("heading",{name:"编辑用户"}).waitFor({timeout:8000});
  assert.equal(await page.locator("[name=expires_on]").inputValue(),"2099-12-31");
  assert.match(await page.locator(".user-basics").innerText(),/未到截止日/);
  const panel=page.locator("[data-user-password-policy]");
  if(ldap){
    assert.match(await panel.innerText(),/门户不推断密码是否已过期或必须修改/);
    assert.match(await panel.innerText(),/与账号服务期限分开/);
    assert.equal(await panel.locator("form").count(),0);
    await page.getByRole("group",{name:"LDAP 目录密码期限（天）"}).waitFor();
    assert.equal(await page.getByLabel("密码最长使用期限").inputValue(),"90");
    await page.locator(".user-directory details summary").click();
    assert.match(await page.locator(".user-directory details").innerText(),/目录账号到期属性（shadowExpire）/);
    assert.match(await page.locator(".user-directory details").innerText(),/目录密码最近修改属性（shadowLastChange）/);
    assert.match(await page.locator(".user-directory details").innerText(),/<只读值>/);
    assert.equal(await page.locator(".user-directory details").locator("只读值").count(),0);
    assert.doesNotMatch(await panel.innerText(),/当前无需强制修改|状态：已过期/);
  }else {
    assert.match(await panel.innerText(),/登录密码状态：已过期，须设置新密码/);
    assert.match(await panel.innerText(),/密码到期时间：/);
    assert.equal(await panel.getByLabel("此账号密码有效期").inputValue(),"days");
    assert.match(await page.locator("[data-global-password-policy]").innerText(),/不会改变账号的服务截止日期/);
  }
  assert.equal(await page.locator("form form").count(),0);
  assert.equal(await page.locator("#modal").evaluate(e=>e.scrollWidth<=e.clientWidth+1),true);
  assert.deepEqual(unexpected,[]);
  assert.deepEqual(errors,[]);
  if(screenshot) await page.screenshot({path:resolve(screenshot,`${width}-${colorScheme}-${ldap?"ldap":"local"}.png`)});
  count++;await page.close();
 }
 console.log(`PASS area-specific password/service copy, native inputs and modal layout: ${count} local-only scenarios`);
}finally{await browser?.close();await server.close();}
