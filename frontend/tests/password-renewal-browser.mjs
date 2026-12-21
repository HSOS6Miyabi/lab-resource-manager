// Built portal + synthetic same-origin API only. No real credentials or services.
// npm run build && CHROMIUM_BIN=/path/to/chromium node tests/password-renewal-browser.mjs
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFile, mkdir } from "node:fs/promises";
import { resolve, sep } from "node:path";
import { chromium } from "playwright";

const dist = resolve(process.env.APP_DIST || "dist");
const out = resolve(process.env.SCREENSHOT_DIR || "test-output/password-renewal");
await mkdir(out,{recursive:true});
const server=createServer(async(req,res)=>{
  try {
    const key=decodeURIComponent(new URL(req.url,"http://localhost").pathname);
    const file=resolve(dist,"."+(key==="/" ? "/index.html" : key));
    if(!file.startsWith(dist+sep)) throw Error();
    const body=await readFile(file);
    res.writeHead(200,{"Content-Type":file.endsWith(".js")?"text/javascript":file.endsWith(".css")?"text/css":"text/html"});
    res.end(body);
  } catch {res.writeHead(404);res.end();}
});
await new Promise(r=>server.listen(0,"127.0.0.1",r));
const base="http://127.0.0.1:"+server.address().port;
let browser;
try {
  browser=await chromium.launch({executablePath:process.env.CHROMIUM_BIN,headless:true});
  for(const width of [320,390,1440]) for(const colorScheme of ["light","dark"]) {
    const page=await browser.newPage({viewport:{width,height:width===320?720:900},colorScheme,hasTouch:width<700});
    page.setDefaultTimeout(7000);
    let signedIn=false, required=true, password="SyntheticCurrent123!", submissions=0, protectedRequests=0;
    const fromApplication=(width===320&&colorScheme==="dark")||(width===390&&colorScheme==="light");
    const reason=width===390&&fromApplication?"required":"expired";
    const syntheticEntry=base+"/#/login"+(fromApplication?"?flow=00000000-0000-4000-8000-000000000001":"");
    const next="SyntheticNew456!";
    const actor={id:1,username:"fixture_member",real_name:"测试成员",role:"member",is_admin:false,has_avatar:false,email:"fixture@example.test",email_verified:true,expires_on:"2027-12-31"};
    const state=()=>({...actor,password_change_required:required,password_change_reason:required?reason:null});
    await page.route("**/api/v1/**",async route=>{
      const req=route.request(), path=new URL(req.url()).pathname.split("/api/v1")[1], method=req.method();
      let status=200,json={items:[],total:0};
      if(path==="/setup")json={initialized:true};
      else if(path==="/me") {
        if(!signedIn){status=401;json={error:{message:"登录已失效"}};}else json=state();
      } else if(path==="/auth/login"&&method==="POST") {
        if(req.postDataJSON().password!==password){status=401;json={error:{message:"凭据无效"}};}
        else {signedIn=true;json=state();}
      } else if(path==="/auth/logout") {signedIn=false;json={ok:true};}
      else if(path==="/me/password"&&method==="POST") {
        submissions++;
        const payload=req.postDataJSON();
        assert.deepEqual(Object.keys(payload).sort(),["current_password","new_password"]);
        if(!signedIn){status=401;json={error:{message:"登录已失效"}};}
        else if(payload.current_password!==password){status=422;json={error:{message:"当前密码不正确"}};}
        else {password=payload.new_password;required=false;signedIn=false;json={ok:true};}
      } else if(path==="/auth/oidc/status")json={enabled:false};
      else if(path==="/public/mail-capabilities")json={password_reset:false,email_verification:false};
      else if(!signedIn){status=401;json={error:{message:"登录已失效"}};}
      else if(required){protectedRequests++;status=403;json={error:{code:"password_change_required",message:"需要更新密码"}};}
      if(status===200&&method==="GET"&&path==="/me/resources"){
        const q=new URL(req.url()).searchParams;
        json={...json,page:Number(q.get("page")||1),page_size:Number(q.get("page_size")||25)};
      }
      await route.fulfill({status,json});
    });
    async function login(p) {
      await page.getByLabel("用户名或邮箱").fill(actor.username);
      await page.locator('form[data-f="login"] input[name="password"]').fill(p);
      await page.getByTestId("submit-login").click();
    }
    await page.goto(syntheticEntry);
    await login(password);
    await page.getByRole("heading",{name:"设置新密码",exact:true}).waitFor();
    assert.ok((await page.locator("body").innerText()).includes(reason==="expired"?"登录密码已过期":"账号需要更新登录密码"));
    assert.equal(await page.locator("#sidebar").count(),0);
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
    assert.equal(await page.locator('form[data-f=password-renewal] input, form[data-f=password-renewal] button').evaluateAll(els=>els.every(e=>e.getBoundingClientRect().height>=44)),true);
    await page.screenshot({path:resolve(out,`${width}-${colorScheme}-password-renewal.png`),fullPage:true,mask:[page.locator("input[type=password]")]});
    await page.goto(base+"/#/profile");
    await page.getByRole("heading",{name:"设置新密码",exact:true}).waitFor();
    assert.equal(await page.locator("#sidebar").count(),0);
    if(fromApplication){
      await page.goto(syntheticEntry);
      await page.getByRole("heading",{name:"设置新密码",exact:true}).waitFor();
    }
    const fill=async (current,confirm)=>{
      await page.getByLabel("当前密码").fill(current);
      await page.locator('form[data-f="password-renewal"] input[name="new_password"]').fill(next);
      await page.getByLabel("确认新密码").fill(confirm);
      await page.getByTestId("submit-password-renewal").click();
    };
    await fill(password,"SyntheticMismatch!");
    await page.getByRole("alert").filter({hasText:"两次输入的新密码不一致"}).waitFor();
    assert.equal(submissions,0);
    await fill("SyntheticWrong123!",next);
    await page.getByRole("alert").filter({hasText:"当前密码不正确"}).waitFor();
    assert.equal(submissions,1);
    await fill(password,next);
    await page.getByTestId("submit-login").waitFor();
    assert.equal(new URL(page.url()).hash,"#/login");
    const expectedNotice=fromApplication?"密码已更新，请使用新密码从原应用重新发起登录。":"密码已更新，请用新密码登录";
    assert.equal(await page.locator("#toast").textContent(),expectedNotice);
    if(fromApplication) await page.screenshot({path:resolve(out,`${width}-${colorScheme}-renewal-complete.png`),fullPage:true,mask:[page.locator("input[type=password]")]});
    assert.equal(signedIn,false);
    assert.equal(submissions,2);
    assert.equal(protectedRequests,0);
    await login(next);
    await page.locator("#sidebar").waitFor({state:"attached"});
    assert.equal(await page.getByRole("heading",{name:"设置新密码",exact:true}).count(),0);
    await page.close();
  }
  console.log("password renewal browser fixture: 6 viewport/color combinations");
}finally{await browser?.close();server.close();}
