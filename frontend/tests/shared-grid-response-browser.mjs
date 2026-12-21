// Ordinary management pagination response checks, using only local synthetic fixtures.
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdir, readFile } from "node:fs/promises";
import { resolve, extname, sep } from "node:path";
import { chromium } from "playwright";
const dist = resolve(process.env.APP_DIST || "dist");
const out = resolve(process.env.SCREENSHOT_DIR || "test-output/shared-grid-response");
await mkdir(out,{recursive:true});
const mime = {".html":"text/html",".js":"text/javascript",".css":"text/css",".svg":"image/svg+xml",".woff2":"font/woff2",".webp":"image/webp",".png":"image/png"};
const server = createServer(async (req,res) => {
  try {
    const pathname = new URL(req.url,"http://127.0.0.1").pathname;
    const file = resolve(dist,"."+(pathname === "/" ? "/index.html" : pathname));
    assert.ok(file.startsWith(dist+sep));
    const bytes = await readFile(file);
    res.writeHead(200,{"Content-Type":mime[extname(file)]||"application/octet-stream"});
    res.end(bytes);
  } catch { res.writeHead(404); res.end(); }
});
await new Promise(r=>server.listen(0,"127.0.0.1",r));
const base = "http://127.0.0.1:" + server.address().port;
let browser;
try {
  browser = await chromium.launch({headless:true,executablePath:process.env.CHROMIUM_BIN||undefined,args:["--no-sandbox"]});
  for (const width of [320,390,1440]) {
    for (const kind of ["users","groups","labs","applications","departments"]) {
      const path = "/admin/"+kind;
      const ctx = await browser.newContext({viewport:{width,height:850},locale:"zh-CN",timezoneId:"Asia/Shanghai",reducedMotion:"reduce"});
      const p = await ctx.newPage();
      p.setDefaultTimeout(10000);
      let mode = "empty";
      const reads=[], errors=[];
      p.on("pageerror",e=>errors.push(e.message));
      await p.route("**/*",async r=>{
        const u = new URL(r.request().url());
        if(u.origin!==base){errors.push("Unexpected origin");return r.abort();}
        if(!u.pathname.startsWith("/api/v1/"))return r.continue();
        if(r.request().method()!=="GET"){errors.push("Unexpected mutation");return r.fulfill({status:405,json:{}});}
        const k=u.pathname.slice("/api/v1".length);
        const number=Number(u.searchParams.get("page")||1), size=Number(u.searchParams.get("page_size")||50);
        let body={items:[],total:0,page:number,page_size:size},status=200;
        if(k==="/setup")body={initialized:true};
        else if(k==="/me")body={id:99,username:"fixture",real_name:"Fixture",role:"admin",has_avatar:false};
        else if(k===path&&u.searchParams.has("sort")){
          reads.push({mode,page:number,size,sort:u.searchParams.get("sort"),order:u.searchParams.get("order")});
          if(mode==="invalid")body={notice:"fixture invalid"};
          if(mode==="badmeta")body={items:[],total:"0",page:number,page_size:size};
          if(mode==="failed"){status=503;body={error:{message:"Fixture unavailable"}};}
          if(mode==="recover"){
            const rows=Array.from({length:26},(_,i)=>({id:i+1,name:"Fixture-row-"+(i+1),real_name:"Fixture-row-"+(i+1),username:"fixture"+(i+1),description:"Synthetic",role:"member",state:"active",active:true,department_id:1,department_name:"Fixture",kind:"new",status:"pending",has_avatar:false,created_at:"2026-12-01T01:00:00Z",submitted_at:"2026-12-01T01:00:00Z"}));
            body={items:rows.slice((number-1)*size,number*size),total:rows.length,page:number,page_size:size};
          }
        }
        await r.fulfill({status,json:body});
      });
      const grid=p.locator('lab-data-grid[data-kind="'+kind+'"]');
      const count=grid.locator(".grid-count"), warning=grid.locator(".grid-error"), rows=grid.locator("tbody");
      const fetched=()=>p.waitForResponse(r=>{const u=new URL(r.url());return u.pathname==="/api/v1"+path&&u.searchParams.has("sort")});
      const settled=()=>p.waitForFunction(k=>{const x=document.querySelector('lab-data-grid[data-kind="'+k+'"]');return x&&!x.hasAttribute("aria-busy")&&(x.querySelector("tbody").innerText.length>0||!x.querySelector(".grid-error").hidden)},kind);
      let response=fetched();await p.goto(base+"/#"+path);await response;await grid.waitFor();await settled();
      assert.match(await count.innerText(),/共 0 条/);assert.match(await rows.innerText(),/暂无记录/);assert.equal(await warning.isVisible(),false);
      const refresh=async(next)=>{mode=next;const before=reads.length;const pending=fetched();await grid.getByRole("button",{name:"刷新当前列表"}).click();await pending;await settled();assert.equal(reads.length,before+1);};
      for(const next of ["invalid","badmeta","failed"]){
        await refresh(next);assert.equal(await count.innerText(),"加载失败");assert.equal(await warning.isVisible(),true);assert.equal(await rows.innerText(),"");assert.equal(await grid.locator(".grid-pager").isVisible(),false);
        if(next!=="failed")assert.match(await warning.innerText(),/未取得有效的列表数据/);
        if(kind==="users"&&next==="invalid")await p.screenshot({path:resolve(out,width+"-invalid.png"),animations:"disabled"});
      }
      await refresh("recover");assert.match(await count.innerText(),/共 26 条/);assert.equal(await warning.isVisible(),false);assert.equal(await grid.locator("tbody tr").count(),25);
      if(kind==="users")await p.screenshot({path:resolve(out,width+"-recovered.png"),animations:"disabled"});
      const prev=p.waitForResponse(r=>{const u=new URL(r.url());return u.pathname==="/api/v1"+path&&u.searchParams.get("page")==="2"});
      await grid.getByRole("button",{name:"下一页"}).click();await prev;await settled();assert.equal(await grid.locator("tbody tr").count(),1);assert.match(await rows.innerText(),/Fixture-row-26/);
      const first=p.waitForResponse(r=>{const u=new URL(r.url());return u.pathname==="/api/v1"+path&&u.searchParams.get("page")==="1"});
      await grid.getByRole("button",{name:"上一页"}).click();await first;await settled();assert.equal(await grid.locator("tbody tr").count(),25);
      assert.ok(reads.every(r=>r.sort===reads[0].sort&&r.order===reads[0].order&&r.size===25));
      assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));assert.deepEqual(errors,[]);
      console.log("PASS shared-grid "+kind+" "+width+"px empty/invalid/badmeta/503/recover/next/previous");
      await ctx.close();
    }
  }
} finally { await browser?.close(); await new Promise(r=>server.close(r)); }
