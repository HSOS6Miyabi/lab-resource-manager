// Plain list and pager in Chromium, with controlled loopback responses only.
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
  page.setDefaultTimeout(5000);
  const rows=Array.from({length:70},(_,i)=>({id:i+1,name:"合成部门 "+(i+1),description:"合成说明"}));
  const reads=[],unexpected=[],errors=[];
  let hold,release,nextFailure=false,available=rows.length;
  page.on("pageerror",e=>errors.push(e.message));
  await page.route("**/*",async r=>{
   const req=r.request(),u=new URL(req.url());
   if(u.origin!==base||req.method()!=="GET"){unexpected.push([u.pathname,req.method()]);return r.abort();}
   if(!u.pathname.startsWith("/api/v1/"))return r.continue();
   const endpoint=u.pathname.slice("/api/v1".length);
   if(endpoint==="/admin/departments"&&u.searchParams.has("sort")){
    const number=Number(u.searchParams.get("page")),size=Number(u.searchParams.get("page_size")),q=u.searchParams.get("q")||"";
    reads.push({number,size,q});
    if(hold){hold();hold=null;await new Promise(done=>{release=done;});release=null;}
    if(nextFailure){nextFailure=false;return r.fulfill({status:503,json:{error:{message:"合成列表暂不可用"}}});}
    const visible=rows.slice(0,available).filter(o=>o.name.includes(q));
    return r.fulfill({json:{items:visible.slice((number-1)*size,number*size),total:visible.length,page:number,page_size:size}});
   }
   const mocked={"/setup":{initialized:true},"/me":{id:1,username:"fixture",real_name:"合成管理员",role:"admin",has_avatar:false},
      "/me/options":{avatar_policy:"none"}};
   return r.fulfill({json:mocked[endpoint]??{items:[],total:0,page:1,page_size:25}});
  });
  await page.goto(base+"/#/admin/departments");
  const grid=page.locator('lab-data-grid[data-kind="departments"]'),pager=grid.locator(".grid-pager");
  const next=pager.getByRole("button",{name:"下一页",exact:true}),prev=pager.getByRole("button",{name:"上一页",exact:true});
  const refresh=grid.getByRole("button",{name:"刷新当前列表",exact:true}),search=grid.locator("#grid-search");
  const active=el=>el.evaluate(e=>e===document.activeElement);
  const at=async (n,pages=3)=>{
   await pager.locator(".page-n").filter({hasText:new RegExp("^"+n+" / "+pages+"$")}).waitFor({state:"attached"});
   assert.equal(await grid.getAttribute("aria-busy"),null);
  };
  const held=async action=>{
   const waiting=new Promise(done=>{hold=done;});
   await action();
   await waiting;
   assert.equal(await grid.getAttribute("aria-busy"),"true");
   assert.equal(await pager.evaluate(e=>e.inert),true);
  };
  await at(1);
  await held(()=>next.press("Enter"));release();await at(2);
  assert.equal(await active(next),true,"successful ordinary pagination must return keyboard focus");
  await next.press("Enter");await at(3);
  assert.equal(await next.isDisabled(),true);
  assert.equal(await active(prev),true,"last page keeps an enabled adjacent control focused");
  await held(()=>prev.press("Enter"));await search.focus();release();await at(2);
  assert.equal(await active(search),true,"do not steal a deliberate focus move during fetch");
  nextFailure=true;
  await next.press("Enter");await grid.getByText("加载失败",{exact:true}).waitFor();
  assert.equal(await grid.getByRole("alert").innerText(),"合成列表暂不可用");
  assert.equal(await grid.locator("tbody tr").count(),0);
  assert.equal(await active(refresh),true,"a failed focused page should land on its existing Retry action");
  await refresh.press("Enter");await at(3);
  assert.equal(await active(refresh),true);
  await prev.press("Enter");await at(2);
  available=32;
  await next.press("Enter");await at(2,2);
  assert.deepEqual(reads.slice(-2).map(read=>read.number),[3,2]);
  assert.equal(await active(prev),true,"keep keyboard focus when the server shortens the page range");
  available=rows.length;
  await search.fill("合成部门 70");
  await grid.getByText("共 1 条",{exact:true}).waitFor();
  assert.equal(reads.at(-1).number,1);
  assert.equal(reads.at(-1).q,"合成部门 70");
  assert.equal(await active(search),true);
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
  assert.deepEqual(unexpected,[]);assert.deepEqual(errors,[]);
  console.log("PASS normal grid pager focus, failure, retry, and filter reset "+width);
  await page.close();
 }
}finally{await browser?.close();await server.close();}
