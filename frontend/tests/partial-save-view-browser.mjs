// Direct partial saves in the actual portal, synthetic loopback API only.
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { createServer } from "vite";
import { chromium } from "playwright";
const root=fileURLToPath(new URL("..",import.meta.url));
const server=await createServer({root,configFile:false,logLevel:"error",optimizeDeps:{noDiscovery:true,include:[]},server:{host:"127.0.0.1",port:0,hmr:false}});
let browser;
try{
 await server.listen(); const base="http://127.0.0.1:"+server.httpServer.address().port;
 browser=await chromium.launch({headless:true,executablePath:process.env.CHROMIUM_BIN});
 for(const width of [390,1440]){
  const page=await browser.newPage({viewport:{width,height:650},serviceWorkers:"block"});
  page.setDefaultTimeout(8000);
  const errors=[],unexpected=[],writes=[];
  const actor={id:1,username:"fixture_admin",real_name:"合成管理员",role:"admin",has_avatar:false,state:"active",email_verified:true};
  const member={id:2,username:"fixture_member",real_name:"合成成员",role:"member",state:"active",has_avatar:false,email_verified:true,department_id:7,expires_on:null};
  let global={password_max_age_days:null,password_policy_since:null};
  let local={policy_authority:"local",password_force_change:false,password_age_override_days:null,password_change_required:false,password_expires_at:null,password_last_changed_at:null};
  let keys=Array.from({length:18},(_,i)=>({id:i+1,name:"合成设备 "+(i+1),created_at:"2026-01-01T00:00:00Z",last_used_at:"2026-01-01T00:00:00Z"}));
  let heldRename=null, failReadback=null, readbackPending=null;
  page.on("pageerror",error=>errors.push(error.message));
  await page.addInitScript(()=>{for(const method of ["create","get"]) Object.defineProperty(navigator.credentials,method,{configurable:true,value:async()=>{throw Error("No authenticator in this fixture");}});});
  await page.route("**/*",async route=>{
   const req=route.request(),url=new URL(req.url());
   if(url.origin!==base){unexpected.push(url.origin);return route.abort();}
   if(!url.pathname.startsWith("/api/v1/"))return route.continue();
   const path=url.pathname.slice("/api/v1".length),method=req.method();
   let body={items:[],total:0,page:Number(url.searchParams.get("page")||1),page_size:Number(url.searchParams.get("page_size")||25)},status=200;
   if(path==="/setup")body={initialized:true};
   else if(path==="/me")body=actor;
   else if(path==="/me/options")body={avatar_policy:"none",shells:["/bin/bash"],default_shell:"/bin/bash"};
   else if(path==="/public/mail-capabilities")body={email_verification:true,password_reset:true};
   else if(path==="/admin/settings")body={avatar_policy:"none",default_shell:"/bin/bash",shells:["/bin/bash"],invite_email_policy:"self",samba_rid_base:1000};
   else if(path==="/admin/settings/password-policy"){
    if(method==="PUT"){const data=req.postDataJSON();writes.push(path);global={...global,...data};if(failReadback===path)readbackPending=path;}body=global;
    if(method==="GET"&&readbackPending===path){status=503;body={error:{message:"合成已保存但无法重新读取"}};readbackPending=null;failReadback=null;}
   }else if(path==="/admin/users/2/password-policy"){
    if(method==="PUT"){const data=req.postDataJSON();writes.push(path);local={...local,...data,password_change_required:data.password_force_change};if(failReadback===path)readbackPending=path;}body=local;
    if(method==="GET"&&readbackPending===path){status=503;body={error:{message:"合成已保存但无法重新读取"}};readbackPending=null;failReadback=null;}
   }else if(path==="/admin/users")body={...body,items:[member],total:1};
   else if(path==="/admin/users/2")body=member;
   else if(path==="/admin/departments")body={...body,items:[{id:7,name:"合成部门"}],total:1};
   else if(path==="/admin/users/2/directory"||path==="/admin/users/2/avatar"){status=404;body={error:{message:"合成无目录或头像"}};}
   else if(path==="/me/passkeys"&&method==="GET")body={passkeys:keys,suggested_name:"合成设备"};
   else if(path==="/me/passkeys/8"&&method==="PATCH"){
    const data=req.postDataJSON();assert.deepEqual(data,{name:"合成设备 八 已改名"});writes.push(path);keys.find(x=>x.id===8).name=data.name;
    if(heldRename){const hold=heldRename;heldRename=null;hold.started();await hold.release;}body={ok:true};
   } else if(method!=="GET"){unexpected.push([method,path]);status=404;}
   await route.fulfill({status,json:body});
  });
  const countDividers=locator=>locator.evaluate(el=>{let n=0;for(let x=el.previousElementSibling;x?.matches("hr.divider");x=x.previousElementSibling)n++;return n;});
  async function checkPolicy(panel,mode,days,scope){
   await panel.waitFor();
   await panel.locator('[name="password_policy_mode"]').selectOption(mode);
   if(days)await panel.locator('[name="password_policy_days"]').fill(String(days));
   const submit=panel.getByRole("button",{name:scope==="global"?"保存本地密码策略":"保存账号密码策略"});
   await submit.scrollIntoViewIfNeeded();await submit.focus();
   const beforeDivider=await countDividers(panel);
   const point=()=>panel.evaluate(e=>({y:window.scrollY,dialog:e.closest("dialog")?.scrollTop??null,focused:e.contains(document.activeElement)}));
   const pre=await point();assert.ok(scope==="global"?pre.y>0:pre.dialog>0);
   const old=await panel.elementHandle();
   await submit.press("Enter");
   await page.waitForFunction(el=>!el.isConnected,old);
   const post=await point(),afterDivider=await countDividers(panel);
   const focused=await submit.evaluate(el=>el===document.activeElement);
   const preserved=scope==="global"?Math.abs(post.y-pre.y)<=2:Math.abs(post.dialog-pre.dialog)<=2;
   console.log(JSON.stringify({width,scope,pre,post,beforeDivider,afterDivider,focused,preserved}));
   assert.equal(afterDivider,beforeDivider,"no accumulated duplicate divider");
   assert.equal(focused,true,"displaced save-button focus returns to replacement");
   assert.ok(preserved,"same page or modal scroll");
  }
  async function checkUnread(panel,scope){
   failReadback=scope==="global"?"/admin/settings/password-policy":"/admin/users/2/password-policy";
   const submit=panel.getByRole("button",{name:scope==="global"?"保存本地密码策略":"保存账号密码策略"});
   await submit.scrollIntoViewIfNeeded();await submit.focus();
   const pre=await panel.evaluate(e=>e.closest("dialog")?.scrollTop??scrollY);
   const divider=await countDividers(panel);
   await submit.press("Enter");
   await panel.getByText(/密码策略已保存，但未能重新取得当前状态/).waitFor();
   const after=await panel.evaluate(e=>{const d=e.closest("dialog");return {position:d?.scrollTop??scrollY,max:d?d.scrollHeight-d.clientHeight:document.documentElement.scrollHeight-innerHeight,heading:e.querySelector("h3")===document.activeElement};});
   assert.equal(await countDividers(panel),divider);
   assert.equal(await panel.locator("form").count(),0,"no guessed editable values on unconfirmed readback");
   assert.equal(after.heading,true,"focus the surviving panel heading without jumping");
   assert.ok(Math.abs(after.position-Math.min(pre,after.max))<=2,"position may only clamp to the shorter actual page");
   console.log(JSON.stringify({width,scope:scope+"-saved-unread",pre,after}));
  }
  await page.goto(base+"/#/admin/settings");
  await checkPolicy(page.locator("[data-global-password-policy]"),"days",90,"global");
  await checkPolicy(page.locator("[data-global-password-policy]"),"unlimited",null,"global");
  await checkUnread(page.locator("[data-global-password-policy]"),"global");
  await page.evaluate(()=>location.hash="#/admin/users");
  await page.locator('button[data-a="edit-users"][data-id="2"]').click();
  const dlg=page.getByRole("dialog");await dlg.getByRole("heading",{name:"编辑用户"}).waitFor();
  await checkPolicy(dlg.locator("[data-user-password-policy]"),"days",30,"user");
  await checkPolicy(dlg.locator("[data-user-password-policy]"),"inherit",null,"user");
  await checkUnread(dlg.locator("[data-user-password-policy]"),"user");
  await dlg.getByRole("button",{name:"关闭",exact:true}).click();
  await page.evaluate(()=>location.hash="#/profile");
  const passkeys=page.locator("[data-passkeys]");await passkeys.getByRole("button",{name:"改名通行密钥：合成设备 8",exact:true}).click();
  const editor=passkeys.locator("[data-passkey-editor]");
  await editor.getByRole("textbox",{name:"名称"}).fill("合成设备 八 已改名");
  let began,finish;
  const waiting=new Promise(resolve=>{began=resolve;}),release=new Promise(resolve=>{finish=resolve;});
  heldRename={started:began,release};
  await editor.getByRole("button",{name:"保存名称"}).click();await waiting;
  const before=await page.evaluate(()=>scrollY);
  // Deliberate scrolling while the rename read is pending. Rows exist below
  // and we choose a still valid point far from the add button.
  await page.mouse.move(width>880?900:180,450);await page.mouse.wheel(0,950);
  await page.waitForFunction(y=>scrollY>y+900,before);
  const moved=await page.evaluate(()=>scrollY);
  finish();
  await passkeys.getByRole("button",{name:"改名通行密钥：合成设备 八 已改名",exact:true}).waitFor();
  await page.waitForFunction(()=>!document.querySelector("[data-passkey-add]").disabled);
  const after=await page.evaluate(()=>scrollY);
  console.log(JSON.stringify({width,scope:"passkey",before,moved,after}));
  assert.ok(Math.abs(after-moved)<=2,"successful metadata save cannot move the viewport after deliberate scrolling");
  assert.equal(writes.length,7);assert.deepEqual(errors,[]);assert.deepEqual(unexpected,[]);
  await page.close();
 }
 console.log("PASS direct policy panel and passkey save view restoration");
}finally{await browser?.close();await server.close();}
