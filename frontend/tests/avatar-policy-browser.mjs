// Real compiled application, loopback server and synthetic API responses only.
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFile, mkdir } from "node:fs/promises";
import { resolve, sep, extname } from "node:path";
import { chromium } from "playwright";
const root = resolve(process.env.APP_DIST || "dist"), out = resolve(process.env.SCREENSHOT_DIR || "test-output/avatar-policy");
await mkdir(out,{recursive:true});
const server = createServer(async(req,res)=>{
  try {
    const path = new URL(req.url,"http://localhost").pathname;
    if(path.startsWith("/realms/lab/resume/")) {res.writeHead(200,{"Content-Type":"text/html"});res.end("<title>Synthetic normal return</title>");return;}
    const f=resolve(root,"."+(path==="/"?"/index.html":path));
    assert(f.startsWith(root+sep));
    // Read before committing the success status; a normal missing resource is 404.
    const bytes=await readFile(f);
    res.writeHead(200,{"Content-Type":({".js":"text/javascript",".css":"text/css",".html":"text/html",".wasm":"application/wasm"})[extname(f)]||"application/octet-stream"});
    res.end(bytes);
  }catch{if(!res.headersSent){res.writeHead(404);res.end();}else res.destroy();}
});
await new Promise(r=>server.listen(0,"127.0.0.1",r));
const origin="http://127.0.0.1:"+server.address().port;
let browser;const receipts=[];
async function pageFixture({width=390,colorScheme="light",mode="none",hasAvatar=false,role="member",signedIn=true}={}){
  const context=await browser.newContext({viewport:{width,height:width===320?680:900},colorScheme,hasTouch:width<880});
  const page=await context.newPage();page.setDefaultTimeout(8000);
  const actor={id:7,username:"fixture_member",real_name:"合成实验成员",role,is_admin:role==="admin",department_id:role==="admin"?null:5,state:"active",has_avatar:hasAvatar,expires_on:"2027-11-30"};
  let policy=mode, outcome="success", avatar=null, optionsReads=0, profileReads=0, uploads=0, logouts=0, writes=[];const errors=[];
  page.on("pageerror",e=>errors.push(String(e)));
  await context.route("**/*",async route=>{
    const req=route.request(),url=new URL(req.url());
    if(url.origin!==origin) return route.abort();
    if(!url.pathname.startsWith("/api/v1/"))return route.continue();
    const path=url.pathname.slice(7),method=req.method();let body={items:[],total:0,page:Number(url.searchParams.get("page")||1),page_size:Number(url.searchParams.get("page_size")||25)},status=200;
    if(path==="/setup")body={initialized:true};
    else if(path==="/me"&&method==="GET"){profileReads++;if(signedIn)body=actor;else{status=401;body={error:{message:"未登录"}};}}
    else if(path==="/auth/logout"&&method==="POST"){logouts++;signedIn=false;body={ok:true};}
    else if(path==="/me/options"){optionsReads++;if(policy==="read-error"){status=503;body={error:{message:"合成读取失败"}};}else body={shells:["/bin/bash"],default_shell:"/bin/bash",avatar_policy:policy};}
    else if(path==="/me/avatar"&&method==="PUT"){
      uploads++;const data=req.postDataBuffer();assert(data.includes(Buffer.from("ftypavif")));
      if(outcome==="failure"){status=503;body={error:{message:"合成上传失败"}};}
      else if(outcome==="success"){avatar=data;actor.has_avatar=true;body={ok:true};}
      else body={ok:true};
    }else if(path==="/me/avatar"){if(avatar)return route.fulfill({status:200,contentType:"image/avif",body:avatar});status=404;}
    else if(path==="/admin/settings/avatar-policy"&&method==="PATCH"){const p=req.postDataJSON();writes.push(p);policy=p.avatar_policy;body={ok:true};}
    else if(path==="/admin/settings")body={avatar_policy:policy,default_shell:"/bin/bash",shells:["/bin/bash"],invite_email_policy:"self",samba_rid_base:1000};
    else if(path==="/admin/settings/password-policy")body={password_max_age_days:null,password_policy_since:null};
    else if(path==="/public/mail-capabilities")body={email_verification:false};
    await route.fulfill({status,json:body});
  });
  return {page,context,actor,errors,writes,stats:()=>({optionsReads,profileReads,uploads,logouts}),setOutcome:x=>outcome=x,setPolicy:x=>policy=x};
}
async function open(f,route="resources") {await f.page.goto(origin+"/#/"+route);await f.page.locator("#main").waitFor();}
async function settle(f,expected){await f.page.waitForFunction(()=>document.querySelector("#main"));if(expected){await f.page.locator(".avatar-policy-dialog[open]").waitFor();}else{await f.page.waitForTimeout(250);assert.equal(await f.page.locator(".avatar-policy-dialog").count(),0);}}
async function closeFixture(f){assert.deepEqual(f.errors,[]);await f.context.close();}
try{
  // Keep the fixture alive on an ordinary missing static asset on every platform.
  const missing=await fetch(origin+"/__avatar-policy-fixture-missing__.ico");assert.equal(missing.status,404);
  assert.equal((await fetch(origin+"/")).status,200);
  browser=await chromium.launch({executablePath:process.env.CHROMIUM_BIN||undefined,headless:true});
  // The prompt can open over Profile, which already contains its own crop form.
  // Keep each label tied to the control in its own form across both layouts.
  for (const [width, colorScheme, mode] of [[320, "dark", "required"], [1440, "light", "recommended"]]) {
    const f = await pageFixture({width, colorScheme, mode});
    await open(f, "profile");
    const prompt = f.page.locator(".avatar-policy-dialog[open]");
    await prompt.waitFor();
    const png = await f.page.evaluate(() => {
      const c = document.createElement("canvas"); c.width = c.height = 8;
      c.getContext("2d").fillRect(0, 0, 8, 8);
      return c.toDataURL().split(",")[1];
    });
    await prompt.locator('input[type="file"]').setInputFiles({
      name: "synthetic-labels.png", mimeType: "image/png", buffer: Buffer.from(png, "base64"),
    });
    await prompt.locator("canvas").waitFor();
    const profileCrop = await f.page.locator("#main .avatar-flow input[type=range]").count();
    assert.equal(profileCrop, 3, "the profile form must coexist with the prompt");
    for (const [name, label] of [["z", "缩放"], ["x", "水平位置"], ["y", "垂直位置"]]) {
      const slider = prompt.locator('input[name="' + name + '"]');
      assert.deepEqual(await slider.evaluate((e) => ({
        unique: document.querySelectorAll('[id="' + e.id + '"]').length,
        labels: Array.from(e.labels, label => label.textContent),
        controls: Array.from(e.labels).every(label => label.control === e),
      })), {unique: 1, labels: [label], controls: true});
      assert.equal(await prompt.getByRole("slider", {name: label, exact: true}).count(), 1);
    }
    const zoom = prompt.getByRole("slider", {name: "缩放", exact: true});
    const before = Number(await zoom.inputValue());
    await zoom.focus();
    await zoom.press("ArrowRight");
    assert.ok(Number(await zoom.inputValue()) > before);
    assert.equal(await f.page.locator('#main .avatar-flow input[name="z"]').inputValue(), String(before));
    assert.equal(f.stats().uploads, 0);
    console.log(`PASS distinct avatar crop labels and keyboard ${width} ${colorScheme} ${mode}`);
    await closeFixture(f);
  }
  // Unknown/absent settings must not silently preselect the permissive default.
  for(const [width,colorScheme,policy] of [[320,"dark",undefined],[1440,"light","unexpected"]]){
    const f=await pageFixture({width,colorScheme,hasAvatar:true,role:"admin"});
    f.setPolicy(policy);
    await open(f,"admin/settings");
    const panel=f.page.locator(".avatar-policy-settings"),select=panel.getByLabel("登录后的头像设置");
    await select.waitFor();
    assert.equal(await select.inputValue(),"");
    assert.match(await select.locator("option:checked").textContent(),/无法确认/);
    assert.equal(await select.evaluate(e=>e.checkValidity()),false);
    await panel.getByRole("button",{name:"保存头像策略"}).click();
    assert.deepEqual(f.writes,[]);
    await panel.scrollIntoViewIfNeeded();
    await f.page.screenshot({path:resolve(out,`${width}-${colorScheme}-admin-unknown-policy.png`)});
    await select.selectOption("recommended");
    const saved=f.page.waitForResponse(r=>new URL(r.url()).pathname==="/api/v1/admin/settings/avatar-policy"&&r.request().method()==="PATCH"&&r.ok());
    await panel.getByRole("button",{name:"保存头像策略"}).click();
    await saved;
    await f.page.waitForFunction(()=>document.querySelector('form[data-f="avatar-policy"] select')?.value==="recommended");
    await f.page.reload();
    await select.waitFor();
    assert.equal(await select.inputValue(),"recommended");
    assert.deepEqual(f.writes,[{avatar_policy:"recommended"}]);
    console.log(`PASS unknown administrator avatar setting ${width} ${colorScheme}: explicit choice saved and reloaded`);
    await closeFixture(f);
  }
  for(const width of [320,390,1440])for(const colorScheme of ["light","dark"]){
    const role=width===320?"member":width===390?"department_admin":"admin";
    for(const mode of ["none","recommended","required"])for(const hasAvatar of [false,true]){
      const f=await pageFixture({width,colorScheme,mode,hasAvatar,role});
      await open(f);const expected=!hasAvatar&&mode!=="none";await settle(f,expected);
      assert.equal(f.stats().uploads,0);assert.equal(f.stats().optionsReads,hasAvatar?0:1);
      if(expected){
        const d=f.page.locator(".avatar-policy-dialog");
        assert.equal(await d.getAttribute("data-avatar-policy"),mode);
        assert.equal(await d.getByRole("heading",{name:"设置个人头像"}).evaluate(e=>e===document.activeElement),true);
        assert.equal(await d.evaluate(el=>el.scrollWidth<=el.clientWidth+1&&el.getBoundingClientRect().width<=innerWidth),true);
        assert.ok((await d.locator("input[type=file]").boundingBox()).height>=44);
        assert.equal(await d.evaluate(el=>getComputedStyle(el).backgroundColor),colorScheme==="dark"?"rgb(24, 38, 56)":"rgb(255, 255, 255)");
        await f.page.screenshot({path:resolve(out,`${width}-${colorScheme}-${mode}.png`)});
        if(mode==="recommended"){
          if(width===320) await f.page.keyboard.press("Escape");
          else if(width===390) await f.page.mouse.click(1,1);
          else await d.getByRole("button",{name:"关闭头像提示"}).click();
          await d.waitFor({state:"detached"});
          await f.page.evaluate(()=>location.hash="/apps");await f.page.getByRole("heading",{name:"我的应用",exact:true}).waitFor();await f.page.waitForTimeout(100);
          assert.equal(await d.count(),0);assert.equal(f.stats().optionsReads,1);assert.equal(f.actor.has_avatar,false);
        }else{
          assert.equal(await d.getByRole("button",{name:/关闭|跳过/}).count(),0);
          assert.equal(await d.getByRole("button",{name:"退出登录",exact:true}).count(),1);
          await f.page.keyboard.press("Escape");assert.equal(await d.isVisible(),true);
          await f.page.mouse.click(1,1);assert.equal(await d.isVisible(),true);
          assert.equal(f.actor.has_avatar,false);
        }
      }
      receipts.push({width,colorScheme,role,mode,hasAvatar,expected});await closeFixture(f);
    }
  }
  // Actual production AVIF worker, with server outcome as the only difference.
  const f=await pageFixture({width:390,colorScheme:"dark",mode:"required"});await open(f);await settle(f,true);
  const d=f.page.locator(".avatar-policy-dialog");const png=await f.page.evaluate(()=>{const c=document.createElement("canvas");c.width=16;c.height=16;const x=c.getContext("2d");x.fillStyle="#7acbcc";x.fillRect(0,0,16,16);return c.toDataURL().split(",")[1];});
  await d.locator("input[type=file]").setInputFiles({name:"synthetic.png",mimeType:"image/png",buffer:Buffer.from(png,"base64")});
  await d.locator("canvas").waitFor();
  for(const outcome of ["failure","unconfirmed","success"]){
    f.setOutcome(outcome);await d.getByRole("button",{name:"保存头像"}).click();
    if(outcome!=="success"){
      await d.getByRole("alert").waitFor();assert.equal(await d.isVisible(),true);assert.equal(f.actor.has_avatar,false);
      assert.match(await d.getByRole("alert").textContent(),outcome==="failure"?/合成上传失败/:/尚未确认头像/);
      assert.equal(await d.getByRole("button",{name:"保存头像"}).isEnabled(),true);
      await f.page.screenshot({path:resolve(out,`390-dark-upload-${outcome}.png`)});
    }else{await d.waitFor({state:"detached"});assert.equal(f.actor.has_avatar,true);}
  }
  assert.equal(f.stats().uploads,3);assert.ok(f.stats().profileReads>=3);
  await f.page.screenshot({path:resolve(out,"390-dark-avatar-confirmed.png")});await closeFixture(f);
  const admin=await pageFixture({width:1440,mode:"none",hasAvatar:true,role:"admin"});await open(admin,"admin/settings");
  const panel=admin.page.locator(".avatar-policy-settings");await panel.waitFor();await panel.scrollIntoViewIfNeeded();await admin.page.screenshot({path:resolve(out,"1440-light-admin-avatar-policy.png")});
  for(const mode of ["recommended","required","none"]){await panel.getByLabel("登录后的头像设置").selectOption(mode);await panel.getByRole("button",{name:"保存头像策略"}).click();await admin.page.waitForFunction(m=>document.querySelector('form[data-f="avatar-policy"] select')?.value===m,mode);await admin.page.waitForTimeout(100);assert.equal(await panel.getByLabel("登录后的头像设置").inputValue(),mode);}
  assert.deepEqual(admin.writes,[{avatar_policy:"recommended"},{avatar_policy:"required"},{avatar_policy:"none"}]);await closeFixture(admin);
  for(const width of [320,390]){
    const mobileAdmin=await pageFixture({width,colorScheme:"dark",mode:"none",hasAvatar:true,role:"admin"});
    await open(mobileAdmin,"admin/settings");const mobilePanel=mobileAdmin.page.locator(".avatar-policy-settings");await mobilePanel.waitFor();await mobilePanel.scrollIntoViewIfNeeded();
    assert.equal(await mobilePanel.evaluate(e=>e.scrollWidth<=e.clientWidth+1),true);
    assert.ok((await mobilePanel.getByRole("button",{name:"保存头像策略"}).boundingBox()).height>=44);
    await mobileAdmin.page.screenshot({path:resolve(out,`${width}-dark-admin-avatar-policy.png`)});
    assert.equal(mobileAdmin.writes.length,0);await closeFixture(mobileAdmin);
  }
  const existing=await pageFixture({mode:"none"});await open(existing,"profile");
  const profileInput=existing.page.locator("#avatar-input");await profileInput.setInputFiles({name:"synthetic.png",mimeType:"image/png",buffer:Buffer.from(png,"base64")});
  await existing.page.locator("#avatar-preview").waitFor();await existing.page.locator(".avatar-flow").getByRole("button",{name:"保存头像"}).click();
  await existing.page.waitForFunction(()=>document.querySelector("[data-profile-avatar] img")?.naturalWidth===256);
  assert.equal(existing.actor.has_avatar,true);assert.equal(existing.stats().uploads,1);await closeFixture(existing);
  const sso=await pageFixture({mode:"required"});const flow="00000000-0000-4000-8000-000000000001";await sso.page.goto(origin+"/#/login?flow="+flow);await sso.page.waitForURL(origin+"/realms/lab/resume/"+flow);assert.equal(sso.stats().optionsReads,0);assert.equal(sso.stats().uploads,0);await closeFixture(sso);
  const anonymous=await pageFixture({mode:"required",signedIn:false});await anonymous.page.goto(origin+"/#/login");await anonymous.page.locator('form[data-f="login"]').waitFor();assert.equal(await anonymous.page.locator(".avatar-policy-dialog").count(),0);assert.equal(anonymous.stats().optionsReads,0);await closeFixture(anonymous);
  const unavailable=await pageFixture({width:320,colorScheme:"dark",mode:"read-error"});await open(unavailable);await settle(unavailable,false);
  const warning=unavailable.page.locator(".avatar-policy-read-error");await warning.waitFor();
  assert.match(await warning.getByRole("status").textContent(),/暂时无法确认/);
  assert.equal(unavailable.stats().optionsReads,1);
  assert.ok((await warning.getByRole("button",{name:"重试读取"}).boundingBox()).height>=44);
  assert.equal(await warning.evaluate(e=>e.scrollWidth<=e.clientWidth+1),true);
  await unavailable.page.screenshot({path:resolve(out,"320-dark-policy-read-error.png")});
  await unavailable.page.waitForTimeout(500);assert.equal(unavailable.stats().optionsReads,1);
  await warning.getByRole("button",{name:"重试读取"}).click();
  await unavailable.page.waitForFunction(()=>document.querySelector("[data-avatar-policy-retry]")?.disabled===false);
  assert.equal(await warning.count(),1);assert.equal(unavailable.stats().optionsReads,2);
  unavailable.setPolicy("required");await warning.getByRole("button",{name:"重试读取"}).click();
  const recovered=unavailable.page.locator(".avatar-policy-dialog[open]");await recovered.waitFor();
  assert.equal(await warning.count(),0);assert.equal(unavailable.stats().optionsReads,3);
  assert.equal(await recovered.getAttribute("data-avatar-policy"),"required");
  await recovered.getByRole("button",{name:"退出登录",exact:true}).click();
  await unavailable.page.waitForURL("**/#/login");await unavailable.page.locator('form[data-f="login"]').waitFor();
  assert.equal(await recovered.count(),0);assert.equal(await warning.count(),0);
  assert.equal(unavailable.stats().logouts,1);assert.equal(unavailable.stats().uploads,0);assert.equal(unavailable.stats().optionsReads,3);assert.equal(unavailable.actor.has_avatar,false);
  await unavailable.page.screenshot({path:resolve(out,"320-dark-policy-logged-out.png")});await closeFixture(unavailable);
  const unknown=await pageFixture({mode:"required"});delete unknown.actor.has_avatar;await open(unknown);await settle(unknown,false);assert.equal(unknown.stats().optionsReads,0);await closeFixture(unknown);
  console.log(JSON.stringify({ordinaryCases:receipts.length,actualUploadOutcomes:3,adminModes:3,adminMobileCases:2,existingAvatarFlow:1,normalReturnAndLogin:2,unknownStateCases:2,manualPolicyRetries:2,normalLogout:1,receipts}));
}finally{await browser?.close();server.close();}
