// Built UI, loopback/mock invitation rows; no real links, messages, or accounts.
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { createServer } from "vite";
const root=fileURLToPath(new URL("..",import.meta.url));
const server=await createServer({root,configFile:false,logLevel:"error",optimizeDeps:{noDiscovery:true,include:[]},
 server:{host:"127.0.0.1",port:0,hmr:false}});
let browser;
try{
 await server.listen();
 const base="http://127.0.0.1:"+server.httpServer.address().port;
 browser=await chromium.launch({headless:true,executablePath:process.env.CHROMIUM_BIN});
 for(const width of [320,390,1440]){
  const page=await browser.newPage({viewport:{width,height:850},serviceWorkers:"block"});
  page.setDefaultTimeout(3500);
  const unexpected=[],errors=[];
  page.on("pageerror",e=>errors.push(e.message));
  const rows=[
   {id:201,department_name:"合成同名部门",status:"active",expires_at:null,uses:0,url:base+"/#apply="+"a".repeat(64)},
   {id:202,department_name:"合成同名部门",status:"expired",expires_at:"2026-10-01T00:00:00Z",uses:2,url:base+"/#apply="+"b".repeat(64)},
   {id:203,department_name:"合成同名部门",status:"revoked",uses:0},
  ];
  await page.addInitScript((expected)=>{
   window.fixtureClipboard={which:0,calls:0,fail:false};
   Object.defineProperty(navigator,"clipboard",{configurable:true,value:{
    writeText:async value=>{
     window.fixtureClipboard.calls++;
     window.fixtureClipboard.which=expected.indexOf(value)+1;
     if(window.fixtureClipboard.fail)throw Error("Synthetic clipboard denied");
    }
   }});
  },rows.slice(0,2).map(r=>r.url));
  await page.route("**/*",r=>{
   const req=r.request(),u=new URL(req.url());
   if(u.origin!==base||req.method()!=="GET"){unexpected.push([u.pathname,req.method()]);return r.abort();}
   if(!u.pathname.startsWith("/api/v1/"))return r.continue();
   const response=u.pathname==="/api/v1/setup"?{initialized:true}:
    u.pathname==="/api/v1/me"?{id:1,username:"fixture",real_name:"合成管理员",role:"admin",has_avatar:true}:
    u.pathname==="/api/v1/admin/invitations"?{items:rows,total:rows.length,page:1,page_size:25}:
    {items:[],total:0,page:1,page_size:25};
   return r.fulfill({json:response});
  });
  await page.goto(base+"/#/admin/invitations");
  const grid=page.locator('lab-data-grid[data-kind="invitations"]');
  const row201=grid.locator("tbody tr").filter({has:page.locator('td[data-label="编号"]').filter({hasText:/^201$/})});
  const row202=grid.locator("tbody tr").filter({has:page.locator('td[data-label="编号"]').filter({hasText:/^202$/})});
  const row203=grid.locator("tbody tr").filter({has:page.locator('td[data-label="编号"]').filter({hasText:/^203$/})});
  await row201.waitFor();
  const cdp=await page.context().newCDPSession(page);
  try{
   const {root:document}=await cdp.send("DOM.getDocument");
   async function described(locator){
    const ref=await locator.getAttribute("aria-describedby");
    assert.ok(ref,"row control lacks an associated invitation context");
    const selector=await locator.evaluate(el=>{
     el.dataset.axFixtureProbe="";
     return "[data-ax-fixture-probe]";
    });
    const {nodeId}=await cdp.send("DOM.querySelector",{nodeId:document.nodeId,selector});
    const {nodes}=await cdp.send("Accessibility.getPartialAXTree",{nodeId,fetchRelatives:false});
    await locator.evaluate(el=>el.removeAttribute("data-ax-fixture-probe"));
    return nodes[0]?.description?.value;
   }
   for(const [row,id,status] of [[row201,201,"可用"],[row202,202,"已到期"]]){
    const textbox=row.getByRole("textbox",{name:"邀请链接",exact:true});
    const button=row.getByRole("button",{name:"复制链接",exact:true});
    const expected="所属部门：合成同名部门；邀请编号 "+id+"；列表状态："+status;
    for(const control of [textbox,button])assert.equal(await described(control),expected);
   }
  }finally{await cdp.detach();}
  assert.equal(await row203.getByRole("button",{name:"复制链接",exact:true}).count(),0);
  const copy=row202.getByRole("button",{name:"复制链接",exact:true});
  await copy.press("Enter");
  await page.waitForFunction(()=>window.fixtureClipboard.calls===1);
  assert.equal(await page.evaluate(()=>window.fixtureClipboard.which),2);
  await page.locator("#toast").getByText("链接已到期，已复制，仅供记录。",{exact:true}).waitFor();
  await page.evaluate(()=>window.fixtureClipboard.fail=true);
  await row201.getByRole("button",{name:"复制链接",exact:true}).press("Space");
  assert.equal(await row201.getByRole("textbox",{name:"邀请链接",exact:true}).evaluate(e=>e===document.activeElement&&e.selectionStart===0&&e.selectionEnd===e.value.length),true);
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
  assert.deepEqual(unexpected,[]);assert.deepEqual(errors,[]);
  console.log("PASS unique accessible invitation context, clipboard and fallback "+width);
  await page.close();
 }
}finally{await browser?.close();await server.close();}
