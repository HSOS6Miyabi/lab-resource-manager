// Actual application mount/refresh with only synthetic loopback API responses.
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { createServer } from "vite";

const root = fileURLToPath(new URL("..", import.meta.url));
const server = await createServer({ root, configFile:false, logLevel:"error",
  optimizeDeps:{noDiscovery:true,include:[]}, server:{host:"127.0.0.1",port:0,hmr:false} });
let browser;
try {
  await server.listen();
  const base = "http://127.0.0.1:" + server.httpServer.address().port;
  browser = await chromium.launch({headless:true,executablePath:process.env.CHROMIUM_BIN});
  let testedInner = false;
  for (const width of [390,1440]) {
    const page = await browser.newPage({viewport:{width,height:720},serviceWorkers:"block"});
    const rows = Array.from({length:80},(_,index)=>({id:index+1,name:"合成部门 "+(index+1),description:"合成说明 "+(index+1),created_at:"2026-01-01T00:00:00Z"}));
    const users=rows.map(row=>({id:row.id,username:"fixture_"+row.id,real_name:"合成人员 "+row.id,
      role:"member",department_id:1,department_name:"合成部门 1",lab_id:null,state:"active",student_level:"graduate",
      uid_number:10000+row.id,student_number:"202600"+row.id,enrollment_year:2026,email:"fixture"+row.id+"@example.test",expires_on:null,has_avatar:false}));
    const errors=[], unexpected=[], writes=[], reads=[];
    let nextRead = null;
    page.on("pageerror",error=>errors.push(error.message));
    await page.route("**/*",async route=>{
      const req=route.request(),url=new URL(req.url());
      if(url.origin!==base){unexpected.push(url.origin);return route.abort();}
      if(!url.pathname.startsWith("/api/v1/"))return route.continue();
      const endpoint=url.pathname.slice("/api/v1".length);
      const method=req.method();
      if(method==="PATCH"&&/^\/admin\/departments\/\d+$/.test(endpoint)){
        const id=Number(endpoint.split("/").at(-1)),data=req.postDataJSON();
        const row=rows.find(row=>row.id===id);Object.assign(row,data);
        writes.push({id,data});
        return route.fulfill({json:row});
      }
      if(/^\/admin\/users\/\d+$/.test(endpoint)){
        const id=Number(endpoint.split("/").at(-1)),row=users.find(row=>row.id===id);
        if(method==="PATCH"){const data=req.postDataJSON();Object.assign(row,data);writes.push({id,data});}
        else if(method!=="GET"){unexpected.push([method,endpoint]);return route.abort();}
        return route.fulfill({json:row});
      }
      if(method!=="GET"){unexpected.push([method,endpoint]);return route.abort();}
      if(/^\/admin\/users\/\d+\/directory$/.test(endpoint))return route.fulfill({status:404,json:{error:{message:"合成无LDAP目录"}}});
      if(endpoint==="/admin/users"&&url.searchParams.has("sort")){
        const n=Number(url.searchParams.get("page")),size=Number(url.searchParams.get("page_size"));
        return route.fulfill({json:{items:users.slice((n-1)*size,n*size),total:users.length,page:n,page_size:size}});
      }
      if(endpoint==="/admin/departments"&&!url.searchParams.has("sort")){
        return route.fulfill({json:{items:rows.slice(0,1),total:1,page:1,page_size:100}});
      }
      if(endpoint==="/admin/departments"&&url.searchParams.has("sort")){
        const n=Number(url.searchParams.get("page")),size=Number(url.searchParams.get("page_size")),q=url.searchParams.get("q")||"";
        reads.push({n,size,q});
        if(nextRead){const hold=nextRead;nextRead=null;hold.started();await hold.release;}
        const all=rows.filter(row=>row.name.includes(q));
        return route.fulfill({json:{items:all.slice((n-1)*size,n*size),total:all.length,page:n,page_size:size}});
      }
      const mocked={"/setup":{initialized:true},"/me":{id:1,username:"fixture",real_name:"合成管理员",role:"admin",has_avatar:false},
        "/me/options":{avatar_policy:"none"},"/public/mail-capabilities":{email_verification:true,password_reset:true}};
      return route.fulfill({json:mocked[endpoint]??{items:[],total:0,page:1,page_size:25}});
    });
    page.setDefaultTimeout(8000);
    await page.goto(base+"/#/admin/departments");
    const grid=page.locator('lab-data-grid[data-kind="departments"]');
    const pager=grid.locator(".grid-pager");
    const waitPage=async n=>{
      await pager.locator(".page-n").filter({hasText:new RegExp("^"+n+" / 4$")}).waitFor({state:"attached"});
      await page.waitForFunction(()=>!document.querySelector("lab-data-grid")?.hasAttribute("aria-busy"));
    };
    await waitPage(1);
    await grid.locator("#grid-search").fill("合成部门");
    await page.waitForFunction(()=>location.hash.includes("t_q="));
    await pager.getByRole("button",{name:"下一页",exact:true}).click();
    await waitPage(2);
    await grid.getByRole("button",{name:"组合筛选"}).click();
    const edit=grid.locator('button[data-a="edit-departments"][data-id="43"]');
    await edit.scrollIntoViewIfNeeded();
    await edit.focus();
    const coordinates=()=>page.evaluate(()=>{
      const candidates=[document.querySelector(".table-wrap"),document.querySelector(".table-wrap thead tr")];
      const node=candidates.find(el=>el.scrollWidth>el.clientWidth+10);
      return {y:scrollY,inner:node?node.scrollLeft:null,innerMax:node?node.scrollWidth-node.clientWidth:null};
    });
    // Inner real scroll, not artificially styled overflow. On mobile the sort
    // header can scroll independently. Deliberately use a normal scrolling state.
    await page.evaluate(()=>{
      const node=[document.querySelector(".table-wrap"),document.querySelector(".table-wrap thead tr")]
        .find(el=>el.scrollWidth>el.clientWidth+10);
      if(node)node.scrollLeft=Math.min(60,node.scrollWidth-node.clientWidth);
    });
    const before=await coordinates();assert.ok(before.y>300,`fixture must be deep on ${width}: ${before.y}`);
    if(before.inner!==null){assert.ok(before.inner>0);testedInner=true;}
    await edit.press("Enter");
    const dialog=page.getByRole("dialog");
    await dialog.getByRole("heading",{name:"编辑部门"}).waitFor();
    await dialog.locator('[name="description"]').fill("更改后合成说明");
    let started, release;
    const startedRead=new Promise(resolve=>{started=resolve;});
    const releaseRead=new Promise(resolve=>{release=resolve;});
    nextRead={started,release:releaseRead};
    await dialog.locator('button[type="submit"]').click();
    await startedRead;
    // The old page is not allowed to snap to 0 even while fresh rows are pending.
    const pending=await coordinates();
    assert.ok(Math.abs(pending.y-before.y)<=2,`pending position ${width}: ${JSON.stringify({before,pending})}`);
    release();
    await dialog.waitFor({state:"hidden"});
    await waitPage(2);
    await grid.getByText("更改后合成说明",{exact:true}).waitFor();
    await page.waitForFunction(()=>document.querySelector("#app").style.minHeight==="");
    const after=await coordinates();
    assert.ok(Math.abs(after.y-before.y)<=2,`saved viewport ${width}: ${JSON.stringify({before,after})}`);
    if(before.inner!==null)assert.ok(Math.abs(after.inner-before.inner)<=1,`saved inner scroll ${width}`);
    assert.equal(await grid.locator("#grid-search").inputValue(),"合成部门");
    assert.equal(await grid.locator(".toggle-filters").getAttribute("aria-expanded"),"true");
    assert.equal(await edit.evaluate(el=>el===document.activeElement),true,"same edited row focus");
    assert.deepEqual(reads.at(-1),{n:2,size:25,q:"合成部门"});
    assert.equal(writes.length,1);
    if(width===390){
      // A deliberate wheel movement during the pending refreshed list must
      // beat automatic restoration (without guessing a timer).
      await edit.press("Enter");
      await dialog.getByRole("heading",{name:"编辑部门"}).waitFor();
      await dialog.locator('[name="description"]').fill("再次合成更改");
      let didStart, finishRead;
      const held=new Promise(resolve=>{didStart=resolve;});
      const releaseHeld=new Promise(resolve=>{finishRead=resolve;});
      nextRead={started:didStart,release:releaseHeld};
      await dialog.locator('button[type="submit"]').click();
      await held;
      const preMove=await page.evaluate(()=>scrollY);
      await page.mouse.move(180,600);
      await page.mouse.wheel(0,250);
      await page.waitForFunction(y=>scrollY>y+150,preMove);
      const moved=await page.evaluate(()=>scrollY);
      finishRead();
      await grid.getByText("再次合成更改",{exact:true}).waitFor();
      await page.waitForFunction(()=>document.querySelector("#app").style.minHeight==="");
      const settled=await page.evaluate(()=>scrollY);
      assert.ok(Math.abs(settled-moved)<=2,`deliberate wheel position ${preMove}->${moved}->${settled}`);
      console.log(`PASS deliberate scroll while refresh held ${preMove}->${moved}->${settled}`);
    }
    // Explicit route navigation is different: reset the viewport, do not restore
    // a stale component's focus after a delayed same-view request.
    await page.evaluate(()=>location.hash="#/admin/labs");
    await page.locator('lab-data-grid[data-kind="labs"]').waitFor();
    assert.equal(await page.evaluate(()=>scrollY),0);
    // The genuinely wide users table has an independently scrollable table
    // (desktop) or the mobile sort header. Edit the actual member modal.
    await page.evaluate(()=>location.hash="#/admin/users");
    const userGrid=page.locator('lab-data-grid[data-kind="users"]');
    await userGrid.locator('button[data-a="edit-users"][data-id="18"]').waitFor();
    const userEdit=userGrid.locator('button[data-a="edit-users"][data-id="18"]');
    await userEdit.scrollIntoViewIfNeeded();await userEdit.focus();
    await page.evaluate(()=>{
      const node=[document.querySelector(".table-wrap thead tr"),document.querySelector(".table-wrap")]
        .find(el=>el.scrollWidth>el.clientWidth+10);
      if(node)node.scrollLeft=Math.min(85,node.scrollWidth-node.clientWidth);
    });
    const userBefore=await coordinates();
    if(userBefore.inner!==null){
      assert.ok(userBefore.inner>0);testedInner=true;
      await userEdit.press("Enter");
      await dialog.getByRole("heading",{name:"编辑用户"}).waitFor();
      await dialog.locator('[name="real_name"]').fill("更改后合成人员");
      await dialog.locator('form[data-f="entity"] button[type="submit"]').click();
      await dialog.waitFor({state:"hidden"});
      await userGrid.getByText("更改后合成人员",{exact:true}).waitFor();
      await page.waitForFunction(()=>document.querySelector("#app").style.minHeight==="");
      const userAfter=await coordinates();
      assert.ok(Math.abs(userAfter.y-userBefore.y)<=2,`wide list viewport ${width}: ${JSON.stringify({userBefore,userAfter})}`);
      assert.ok(Math.abs(userAfter.inner-userBefore.inner)<=1,`wide list inner ${width}: ${JSON.stringify({userBefore,userAfter})}`);
      assert.equal(await userEdit.evaluate(el=>el===document.activeElement),true);
      assert.equal(writes.length,width===390?3:2);
      console.log(`PASS actual wide-user modal width=${width} y=${userBefore.y}->${userAfter.y} inner=${userBefore.inner}->${userAfter.inner}`);
    }
    assert.deepEqual(errors,[]);assert.deepEqual(unexpected,[]);
    console.log(`PASS save/modal/read/filter/pagination/focus/route width=${width} y=${before.y}->${after.y} inner=${before.inner}->${after.inner}`);
    await page.close();
  }
  assert.ok(testedInner,"at least one real inner scroll surface must be tested");
}finally{await browser?.close();await server.close();}
