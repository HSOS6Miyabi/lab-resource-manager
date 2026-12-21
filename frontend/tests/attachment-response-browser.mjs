// Non-paginated ordinary attachment list regression; all returned names are synthetic.
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createServer} from "node:http";
import {mkdir,readFile} from "node:fs/promises";
import {resolve,extname,sep} from "node:path";
const dist=resolve(process.env.APP_DIST||"dist"),out=resolve(process.env.SCREENSHOT_DIR||"test-output/attachment-response");
await mkdir(out,{recursive:true});
const mime={".html":"text/html",".js":"text/javascript",".css":"text/css",".svg":"image/svg+xml",".woff2":"font/woff2",".png":"image/png"};
const server=createServer(async(req,res)=>{
  try{
    const p=new URL(req.url,"http://127.0.0.1").pathname;
    const f=resolve(dist,"."+(p==="/"?"/index.html":p));assert.ok(f.startsWith(dist+sep));
    const bytes=await readFile(f);res.writeHead(200,{"Content-Type":mime[extname(f)]||"application/octet-stream"});res.end(bytes);
  }catch{res.writeHead(404);res.end();}
});
await new Promise(r=>server.listen(0,"127.0.0.1",r));
const base="http://127.0.0.1:"+server.address().port;
let browser;
try{
  browser=await chromium.launch({headless:true,executablePath:process.env.CHROMIUM_BIN||undefined,args:["--no-sandbox"]});
  for(const width of [320,390,1440])for(const role of ["admin","member"]){
    const c=await browser.newContext({viewport:{width,height:850},locale:"zh-CN",reducedMotion:"reduce"});
    const p=await c.newPage();p.setDefaultTimeout(10000);
    let mode="invalid";const reads=[],errors=[];
    p.on("pageerror",e=>errors.push(e.message));
    await p.route("**/*",async r=>{
      const u=new URL(r.request().url());
      if(u.origin!==base){errors.push("unexpected origin");return r.abort();}
      if(!u.pathname.startsWith("/api/v1/"))return r.continue();
      if(r.request().method()!=="GET"){errors.push("unexpected mutation");return r.fulfill({status:405,json:{}});}
      const k=u.pathname.slice("/api/v1".length),record={id:7,name:"Fixture resource",description:"Synthetic",kind:"server",instructions:"Ordinary docs",active:true,department_ids:[],can_edit:true};
      let body={items:[],total:0,page:1,page_size:Number(u.searchParams.get("page_size")||25)},status=200;
      if(k==="/setup")body={initialized:true};
      else if(k==="/me")body={id:99,username:"fixture",real_name:"Fixture",role,has_avatar:false};
      else if(k==="/admin/resources"||k==="/me/resources")body={items:[record],total:1,page:1,page_size:25};
      else if(k==="/resources/7/attachments"){
        reads.push(mode);
        if(mode==="invalid")body={notice:"fixture invalid"};
        else if(mode==="failed"){status=503;body={error:{message:"Fixture unavailable"}};}
        else if(mode==="valid")body={items:[{id:"00000000-0000-4000-8000-000000000007",name:"fixture.txt",nbytes:1}]};
        else body={items:[]}; // actual API has no page metadata
      }else if(k.startsWith("/attachments/"))errors.push("unexpected download");
      await r.fulfill({status,json:body});
    });
    await p.goto(base+(role==="admin"?"/#/admin/resources":"/#/resources"));
    const row=p.locator("lab-data-grid tbody tr").filter({hasText:"Fixture resource"});
    const dialog=p.locator("#modal"),empty=dialog.getByText(/暂无附件/);
    await row.waitFor();
    if(role==="member")await row.getByRole("button",{name:"使用说明",exact:true}).click();
    const control=()=>role==="admin"?row.getByRole("button",{name:"附件",exact:true}):dialog.getByRole("button",{name:"查看附件",exact:true});
    const fetch=async next=>{
      mode=next;const q=p.waitForResponse(r=>new URL(r.url()).pathname==="/api/v1/resources/7/attachments");
      await control().click();await q;
    };
    await fetch("invalid");
    const message=p.getByText("未取得有效的附件列表，请重试。",{exact:true});
    await message.waitFor();assert.equal(await empty.count(),0);
    assert.equal(await control().isEnabled(),true);
    await p.screenshot({path:resolve(out,role+"-"+width+"-invalid.png"),animations:"disabled"});
    await fetch("failed");
    if(role==="admin")assert.equal(await row.getByText("未取得有效的附件列表，请重试。",{exact:true}).count(),0);
    await p.getByText("Fixture unavailable",{exact:true}).waitFor();
    assert.equal(await empty.count(),0);assert.equal(await control().isEnabled(),true);
    await fetch("valid");await dialog.getByText("fixture.txt",{exact:true}).waitFor();
    if(role==="admin")assert.equal(await row.locator("[data-attachment-read-error]").count(),0);
    assert.equal(await empty.count(),0);
    if(role==="member")assert.equal(await control().count(),0);
    await p.screenshot({path:resolve(out,role+"-"+width+"-recovered.png"),animations:"disabled"});
    await dialog.locator('[data-a="dismiss"]').click();await dialog.waitFor({state:"hidden"});
    if(role==="member")await row.getByRole("button",{name:"使用说明",exact:true}).click();
    await fetch("empty");await empty.waitFor();
    assert.equal(await dialog.getByText("fixture.txt",{exact:true}).count(),0);
    assert.deepEqual(reads,["invalid","failed","valid","empty"]);
    assert.deepEqual(errors,[]);
    assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
    console.log(JSON.stringify({role,width,states:reads.length,mutationOrExternalErrors:errors.length}));
    await c.close();
  }
}finally{await browser?.close();await new Promise(r=>server.close(r));}
