// Ordinary passkey metadata UI, using a private loopback static app and mock API.
// No authenticator registration, key material, credentials, or real accounts.
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdir, readFile } from "node:fs/promises";
import { extname, resolve, join, sep } from "node:path";
import { chromium } from "playwright";

const dist=resolve(process.env.APP_DIST || "dist");
const out=resolve(process.env.SCREENSHOT_DIR || "test-output/passkeys-management");
await mkdir(out,{recursive:true});
const mime={".html":"text/html",".js":"text/javascript",".css":"text/css",".svg":"image/svg+xml",".png":"image/png",".woff2":"font/woff2",".wasm":"application/wasm"};
const server=createServer(async(req,res)=>{
  try {
    const path=new URL(req.url,"http://127.0.0.1").pathname;
    const file=resolve(dist,"."+(path==="/"?"/index.html":path));
    assert.ok(file.startsWith(dist+sep));
    const data=await readFile(file);
    res.writeHead(200,{"Content-Type":mime[extname(file)]||"application/octet-stream"});res.end(data);
  } catch {res.writeHead(404);res.end();}
});
await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
const base="http://127.0.0.1:"+server.address().port;
let browser;
try {
  browser=await chromium.launch({headless:true,executablePath:process.env.CHROMIUM_BIN||undefined});
  for(const [width,theme] of [[320,"dark"],[390,"light"],[1440,"light"]]) {
    const context=await browser.newContext({viewport:{width,height:900},colorScheme:theme,locale:"zh-CN",timezoneId:"Asia/Shanghai",reducedMotion:"reduce"});
    const page=await context.newPage();page.setDefaultTimeout(10000);
    // Never interact with a real authenticator even if a fixture regression tries.
    await page.addInitScript(()=>{
      globalThis.__fixtureCeremonyCalls=0;
      for(const method of ["create","get"]) Object.defineProperty(navigator.credentials,method,{configurable:true,value:async()=>{ globalThis.__fixtureCeremonyCalls++; throw new Error("Authenticators are not part of this fixture"); }});
    });
    let records=[
      {id:101,name:"常用电脑",created_at:"2026-06-01T12:00:00Z",last_used_at:"2026-12-18T12:00:00Z"},
      {id:102,name:"旧设备",created_at:"2025-03-01T12:00:00Z",last_used_at:"2025-05-01T12:00:00Z"},
      {id:103,name:"未使用的平板",created_at:"2026-12-01T12:00:00Z",last_used_at:null},
      {id:104,name:"未使用的备用设备",created_at:"2026-01-01T12:00:00Z",last_used_at:null},
    ];
    let failRead=true,failRename=true,failDelete=true,passwordRequired=false;
    const errors=[],requests=[];
    page.on("pageerror",err=>errors.push(err.message));
    await page.route("**/*",async route=>{
      const req=route.request(),url=new URL(req.url());
      if(url.origin!==base) {errors.push("Unexpected external request");return route.abort();}
      if(!url.pathname.startsWith("/api/v1/"))return route.continue();
      const path=url.pathname.slice("/api/v1".length),method=req.method();
      requests.push({path,method,order:url.searchParams.get("order")});
      let body={},status=200;
      const temporary=()=>{status=503;body={error:{code:"fixture_unavailable",message:"合成服务暂不可用"}};};
      if(path==="/setup")body={initialized:true};
      else if(path==="/me"&&method==="GET")body={id:300,username:"synthetic_member",real_name:"合成普通成员",role:"member",email_verified:true,has_avatar:false,password_change_required:passwordRequired,password_change_reason:passwordRequired?"required":null};
      else if(path==="/me/options")body={shells:["/bin/bash"],default_shell:"/bin/bash"};
      else if(path==="/me/ssh-keys")body={items:[],total:0,page:1,page_size:100};
      else if(path==="/public/mail-capabilities")body={password_reset:true,email_verification:true};
      else if(path==="/me/passkeys"&&method==="GET") {
        const order=url.searchParams.get("order");assert.ok(["asc","desc"].includes(order));
        if(failRead){failRead=false;temporary();}
        else {
          const used=records.filter(x=>x.last_used_at!==null).sort((a,b)=>order==="asc"?a.last_used_at.localeCompare(b.last_used_at):b.last_used_at.localeCompare(a.last_used_at));
          const never=records.filter(x=>x.last_used_at===null).sort((a,b)=>b.created_at.localeCompare(a.created_at));
          body={passkeys:[...used,...never],suggested_name:"Windows · Chrome 通行密钥"};
        }
      } else if(path==="/me/passkeys/102"&&method==="PATCH") {
        assert.deepEqual(req.postDataJSON(),{name:"旧设备（保留）"});
        if(failRename){failRename=false;temporary();}
        else{records.find(x=>x.id===102).name="旧设备（保留）";body={ok:true};failRead=true;}
      } else if(path==="/me/passkeys/104"&&method==="DELETE") {
        assert.deepEqual(req.postDataJSON(),{});
        if(failDelete){failDelete=false;temporary();}
        else{records=records.filter(x=>x.id!==104);body={ok:true};}
      } else {errors.push("Unexpected synthetic API "+method+" "+path);status=404;}
      await route.fulfill({status,json:body});
    });
    await page.goto(base+"/#/profile");
    const panel=page.locator("[data-passkeys]"),retry=panel.getByRole("button",{name:"重试读取通行密钥"});
    const order=panel.getByRole("combobox",{name:"按使用时间排序"});
    const add=panel.getByRole("button",{name:"添加通行密钥"});
    const rowNames=()=>panel.locator(".passkeys-row strong").allTextContents();
    const screenshot=async label=>{await panel.scrollIntoViewIfNeeded();assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),`${width}px document overflow`);await panel.screenshot({path:join(out,`${width}-${theme}-${label}.png`)});};
    await retry.waitFor();assert.ok(await add.isDisabled());await screenshot("read-failure");
    await retry.click();await panel.getByText("常用电脑",{exact:true}).waitFor();
    await page.waitForFunction(()=>document.activeElement?.hasAttribute("data-passkey-add"));
    assert.deepEqual(await rowNames(),["常用电脑","旧设备","未使用的平板","未使用的备用设备"]);
    await order.selectOption("asc");await page.waitForFunction(()=>document.querySelector(".passkeys-row strong")?.textContent==="旧设备");
    assert.deepEqual(await rowNames(),["旧设备","常用电脑","未使用的平板","未使用的备用设备"]);
    await order.selectOption("never");await page.waitForFunction(()=>document.querySelector(".passkeys-row strong")?.textContent==="未使用的平板");
    assert.deepEqual(await rowNames(),["未使用的平板","未使用的备用设备","旧设备","常用电脑"]);
    assert.equal(requests.filter(x=>x.path==="/me/passkeys").at(-1).order,"asc");
    await screenshot("never-first");
    await add.click();const edit=panel.locator("[data-passkey-editor]");
    assert.equal(await edit.getByRole("textbox",{name:"名称"}).inputValue(),"Windows · Chrome 通行密钥");
    await edit.getByRole("textbox",{name:"名称"}).fill("合成自定义名称");await edit.getByRole("button",{name:"取消",exact:true}).click();
    assert.equal(await page.evaluate(()=>globalThis.__fixtureCeremonyCalls),0);
    await panel.getByRole("button",{name:"改名通行密钥：旧设备",exact:true}).click();
    await edit.getByRole("textbox",{name:"名称"}).fill("旧设备（保留）");
    await edit.getByRole("button",{name:"保存名称"}).click();await edit.getByText("合成服务暂不可用",{exact:true}).waitFor();
    assert.equal(await edit.getByRole("textbox",{name:"名称"}).inputValue(),"旧设备（保留）");
    await edit.getByRole("button",{name:"保存名称"}).click();await retry.waitFor();
    assert.match(await panel.locator("[data-passkey-status]").innerText(),/已保存通行密钥名称.*暂时无法刷新/);
    assert.ok(await panel.getByRole("button",{name:"改名通行密钥：旧设备",exact:true}).isDisabled());
    await retry.click();await panel.getByText("旧设备（保留）",{exact:true}).waitFor();
    assert.equal(await retry.isVisible(),false);await screenshot("refresh-recovered");
    const deleteButton=()=>panel.getByRole("button",{name:"删除通行密钥：未使用的备用设备",exact:true});
    await deleteButton().click();await edit.getByText(/要删除「未使用的备用设备」/).waitFor();
    await edit.getByRole("button",{name:"取消",exact:true}).click();
    assert.equal(requests.filter(x=>x.method==="DELETE").length,0);
    await deleteButton().click();await edit.getByRole("button",{name:"确认删除"}).click();
    await edit.getByText("合成服务暂不可用",{exact:true}).waitFor();
    assert.equal(records.length,4);
    await edit.getByRole("button",{name:"确认删除"}).click();
    await page.waitForFunction(()=>document.querySelectorAll(".passkeys-row").length===3);
    assert.deepEqual(await rowNames(),["未使用的平板","旧设备（保留）","常用电脑"]);
    assert.deepEqual(requests.filter(x=>x.method==="DELETE").map(x=>x.path),["/me/passkeys/104","/me/passkeys/104"]);
    // A separate ordinary one-item metadata snapshot; no actual deletion or password.
    records=records.filter(x=>x.id===101);await page.reload();await panel.getByText("常用电脑",{exact:true}).waitFor();
    await panel.getByRole("button",{name:"删除通行密钥：常用电脑",exact:true}).click();
    await edit.getByText(/删除最后一把通行密钥前/).waitFor();
    assert.ok(await edit.getByLabel("当前密码",{exact:true}).isVisible());
    assert.equal(await edit.getByLabel("当前密码",{exact:true}).getAttribute("required"),"");
    await screenshot("last-key-confirmation");await edit.getByRole("button",{name:"取消",exact:true}).click();
    assert.equal(requests.filter(x=>x.method==="DELETE").length,2);
    assert.equal(await page.evaluate(()=>globalThis.__fixtureCeremonyCalls),0);
    // Existing server-reported local renewal requirement must still replace the
    // ordinary profile panel in the combined build. No password is submitted.
    const priorReads=requests.filter(x=>x.path==="/me/passkeys").length;
    passwordRequired=true;await page.reload();
    await page.getByRole("heading",{name:"设置新密码",exact:true}).waitFor();
    assert.equal(await panel.count(),0);
    assert.equal(requests.filter(x=>x.path==="/me/passkeys").length,priorReads);
    assert.equal(await page.evaluate(()=>globalThis.__fixtureCeremonyCalls),0);
    assert.deepEqual(errors,[]);
    console.log(`PASS ${width}px ${theme}: metadata sort, suggested/custom name, confirm/cancel, list/operation recovery, last-key prompt, ordinary renewal gate preserved, no authenticator calls`);
    await context.close();
  }
} finally {await browser?.close();await new Promise(resolve=>server.close(resolve));}
