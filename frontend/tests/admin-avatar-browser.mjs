// Current compiled application, synthetic in-process API; no live account or service.
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { resolve, sep, extname } from "node:path";
import { chromium } from "playwright";

const dist = resolve(process.env.APP_DIST || "dist");
const server = createServer(async (req, res) => {
  try {
    const path = new URL(req.url, "http://localhost").pathname;
    const leaf = resolve(dist, "." + (path === "/" ? "/index.html" : path));
    assert(leaf.startsWith(dist + sep));
    const data = await readFile(leaf);
    res.writeHead(200, {"Content-Type": ({".js":"text/javascript",".css":"text/css",".html":"text/html",".wasm":"application/wasm"})[extname(leaf)] || "application/octet-stream"});
    res.end(data);
  } catch { res.writeHead(404); res.end(); }
});
await new Promise(r => server.listen(0, "127.0.0.1", r));
const origin = "http://127.0.0.1:" + server.address().port;
let browser;
try {
  browser = await chromium.launch({executablePath: process.env.CHROMIUM_BIN || undefined, headless:true});
  for (const width of [390,1440]) {
    const context = await browser.newContext({viewport:{width,height:900}});
    const page = await context.newPage();
    const errors=[], mutations=[];
    page.on("pageerror", e => errors.push(e.message));
    const actor={id:205, username:"fixture_admin",real_name:"课题组管理员",role:"lab_admin",department_id:2,lab_id:11,has_avatar:true,state:"active"};
    const member={id:21,username:"fixture_member",real_name:"组内成员",department_id:2,lab_id:11,role:"member",state:"active",can_edit:true,email:"fixture@example.invalid",expires_on:"2027-11-30"};
    const other={...member,id:23,real_name:"其他组成员",lab_id:12,can_edit:false};
    const labs=[{id:11,department_id:2,name:"一组",active:true},{id:12,department_id:2,name:"二组",active:true}];
    let allowed=false, uploaded=null;
    await context.route("**/*", async r => {
      const req=r.request(), url=new URL(req.url());
      if(url.origin!==origin)return r.abort();
      if(!url.pathname.startsWith("/api/v1/"))return r.continue();
      const path=url.pathname.slice(7), method=req.method();
      let status=200, body={items:[],total:0,page:Number(url.searchParams.get("page")||1),page_size:Number(url.searchParams.get("page_size")||25)};
      if(method!=="GET") mutations.push([method,path]);
      if(path==="/setup")body={initialized:true};
      else if(path==="/me")body=actor;
      else if(path==="/me/options")body={avatar_policy:"none",shells:["/bin/bash"],default_shell:"/bin/bash"};
      else if(path==="/admin/users")body={...body,items:[member,other],total:2};
      else if(path==="/admin/labs")body={...body,items:labs,total:2};
      else if(path==="/admin/users/21")body={...member,group_ids:[],resource_ids:[]};
      else if(path==="/admin/users/21/avatar" && method==="PUT"){
        const data=req.postDataBuffer();
        assert.equal(req.headers()["content-type"],"image/avif");
        assert(data.includes(Buffer.from("ftypavif")));
        if(!allowed){status=403;body={error:{message:"合成拒绝"}};}
        else{uploaded=data;body={ok:true,url:"/api/v1/admin/users/21/avatar",width:256,height:256,nbytes:data.length};}
      }else if(path==="/admin/users/21/avatar" && uploaded)return r.fulfill({status:200,contentType:"image/avif",body:uploaded});
      else if(path.endsWith("/avatar"))status=404;
      return r.fulfill({status,json:body});
    });
    await page.goto(origin+"/#/admin/users");
    await page.locator("tr").filter({hasText:"其他组成员"}).getByText("仅可查看").waitFor();
    assert.equal(await page.locator("tr").filter({hasText:"其他组成员"}).getByRole("button",{name:"编辑",exact:true}).count(),0);
    await page.locator("tr").filter({hasText:"组内成员"}).getByRole("button",{name:"编辑",exact:true}).click();
    const dialog=page.getByRole("dialog"), panel=dialog.locator("[data-admin-avatar-editor]");
    await panel.waitFor();
    assert.equal(await panel.getAttribute("data-avatar-target"),"21");
    const name=dialog.locator("input[name=real_name]");
    await name.fill("未保存的账号姓名");
    const png=await page.evaluate(()=>{const c=document.createElement("canvas");c.width=c.height=32;const g=c.getContext("2d");g.fillStyle="red";g.fillRect(0,0,32,32);return c.toDataURL().split(",")[1];});
    await panel.locator("input[type=file]").setInputFiles({name:"synthetic.png",mimeType:"image/png",buffer:Buffer.from(png,"base64")});
    await panel.locator("canvas").waitFor();
    await dialog.getByRole("button",{name:"关闭",exact:true}).click();
    await dialog.waitFor({state:"hidden"});
    assert.deepEqual(mutations,[]);
    await page.locator("tr").filter({hasText:"组内成员"}).getByRole("button",{name:"编辑",exact:true}).click();
    await panel.waitFor();
    await name.fill("未保存的账号姓名");
    await panel.locator("input[type=file]").setInputFiles({name:"synthetic.png",mimeType:"image/png",buffer:Buffer.from(png,"base64")});
    await panel.locator("canvas").waitFor();
    await panel.getByRole("button",{name:"保存头像",exact:true}).click();
    await panel.getByRole("alert").waitFor();
    assert.equal(uploaded,null);
    assert.equal(await name.inputValue(),"未保存的账号姓名");
    allowed=true;
    await panel.getByRole("button",{name:"保存头像",exact:true}).click();
    await panel.getByRole("status").getByText("该用户的头像已保存。").waitFor();
    assert(uploaded);
    assert.equal(await name.inputValue(),"未保存的账号姓名");
    assert.deepEqual(mutations,[["PUT","/admin/users/21/avatar"],["PUT","/admin/users/21/avatar"]]);
    assert.deepEqual(errors,[]);
    await context.close();
    console.log("PASS administrator target-only AVIF, rejection, retry by explicit click, independent account form",width);
  }
} finally {
  await browser?.close();
  await new Promise(r=>server.close(r));
}
