import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile,mkdir} from 'node:fs/promises';
import {resolve,sep,extname} from 'node:path';
import { chromium } from "playwright";
const out=resolve(process.env.SCREENSHOT_DIR||"test-output/invitation-state"),chrome=process.env.CHROMIUM_BIN; await mkdir(out,{recursive:true});
// Existing fixture uses locked Playwright dependency.
const dist=resolve(process.env.APP_DIST||"dist"),types={'.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml','.woff2':'font/woff2','.png':'image/png','.wasm':'application/wasm'};
const server=createServer(async(req,res)=>{try{const u=new URL(req.url,'http://localhost');const f=resolve(dist,'.'+(u.pathname==='/'?'/index.html':u.pathname));if(!f.startsWith(dist+sep))throw Error();const data=await readFile(f);res.writeHead(200,{'Content-Type':types[extname(f)]||'text/html; charset=utf-8'});res.end(data);}catch{res.writeHead(404);res.end();}});
await new Promise(r=>server.listen(0,'127.0.0.1',r));const base='http://127.0.0.1:'+server.address().port;
const active='a'.repeat(64), expired='b'.repeat(64);
const entries=[
{id:1,department_name:'合成可用部门',uses:0,created_at:'2026-12-20T00:00:00Z',expires_at:null,status:'active',url:base+'/#apply='+active,suggestions:{}},
{id:2,department_name:'合成到期部门',uses:2,created_at:'2026-12-01T00:00:00Z',expires_at:'2026-12-10T00:00:00Z',status:'expired',url:base+'/#apply='+expired,suggestions:{}},
{id:3,department_name:'合成撤销部门',uses:1,created_at:'2026-12-01T00:00:00Z',expires_at:null,status:'revoked'},{id:4,department_name:'合成缺失期限',uses:0,created_at:'2026-12-01T00:00:00Z',status:'active'}];
let browser;
try{
browser=await chromium.launch({executablePath:chrome,headless:true});
for(const width of [320,390,1440]){
const page=await browser.newPage({viewport:{width,height:850},hasTouch:width<700,colorScheme:width===320?'dark':'light'});page.setDefaultTimeout(7000);
await page.addInitScript(()=>{window.syntheticClipboard=[];window.syntheticCopyFail=false;Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async value=>{if(window.syntheticCopyFail)throw Error('synthetic clipboard unavailable');window.syntheticClipboard.push(value);}}});});
let external=0;const errors=[],requests=[];page.on('pageerror',e=>errors.push(e.message));
await page.route('**/*',async route=>{const req=route.request(),u=new URL(req.url());if(u.origin!==base){external++;return route.abort();}if(!u.pathname.startsWith('/api/v1/'))return route.continue();const p=u.pathname.slice(7);requests.push({p,method:req.method()});
let status=200,json={items:[],total:0,page:1,page_size:25};
if(p==='/setup')json={initialized:true};else if(p==='/me')json={id:1,username:'synthetic_admin',real_name:'合成管理员',role:'admin',has_avatar:false};
else if(p==='/admin/departments')json={items:[],total:0,page:1,page_size:100};
else if(p==='/admin/invitations')json={items:entries,total:entries.length,page:1,page_size:25};
else if(p==='/public/invitations/resolve'){status=410;json={error:{message:'合成到期邀请'}};}
return route.fulfill({status,json});
});
await page.goto(base+'/#/admin/invitations');const grid=page.locator('lab-data-grid[data-kind=invitations]');
const a=grid.locator('tbody tr').filter({hasText:'合成可用部门'}),e=grid.locator('tbody tr').filter({hasText:'合成到期部门'}),r=grid.locator('tbody tr').filter({hasText:'合成撤销部门'});
await a.waitFor();await e.waitFor();await r.waitFor();
const permanentLabel=await a.locator('td[data-label="有效期至"]').innerText();assert.equal(permanentLabel,"永久有效");assert.match(await a.innerText(),/可用/);
assert.match(await e.innerText(),/已到期/);assert.match(await r.innerText(),/已撤销/);
const missing=grid.locator("tbody tr").filter({hasText:"合成缺失期限"});
assert.equal(await missing.locator('td[data-label="有效期至"]').innerText(),"—");
assert.equal(await r.getByRole('button',{name:'复制链接'}).count(),0);
const ab=a.getByRole('button',{name:'复制链接'}),eb=e.getByRole('button',{name:'复制链接'});
await ab.focus();await ab.press('Space');await page.waitForFunction(()=>window.syntheticClipboard.length===1);
assert.equal(await page.evaluate(()=>window.syntheticClipboard[0]),entries[0].url);
const activeToast=await page.locator('#toast').textContent();assert.equal(activeToast,"链接已复制；未核查撤销状态，发送前请在邀请链接页确认。");
await eb.focus();await eb.press('Space');await page.waitForFunction(()=>window.syntheticClipboard.length===2);
assert.equal(await page.evaluate(()=>window.syntheticClipboard[1]),entries[1].url);
const expiredToast=await page.locator('#toast').textContent();assert.equal(expiredToast,"链接已到期，已复制，仅供记录。");
await page.evaluate(()=>{window.syntheticCopyFail=true;});await ab.focus();await ab.press('Space');
await page.waitForFunction(()=>document.querySelector('#toast').textContent==='已选中链接，请手动复制；发送前请在邀请链接页确认仍可用。');
assert.ok(await a.locator('[data-invite-link]').evaluate(x=>x===document.activeElement&&x.selectionStart===0&&x.selectionEnd===x.value.length));
await eb.focus();await eb.press('Space');
await page.waitForFunction(()=>document.querySelector('#toast').textContent==="链接已到期，已选中，仅供记录；请手动复制。");
const fallbackToast=await page.locator('#toast').textContent();assert.equal(fallbackToast,"链接已到期，已选中，仅供记录；请手动复制。");const selected=await e.locator('[data-invite-link]').evaluate(x=>x===document.activeElement&&x.selectionStart===0&&x.selectionEnd===x.value.length);
assert.ok(selected);
assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
const buttonHeight=(await eb.boundingBox()).height,inputHeight=(await e.locator('[data-invite-link]').boundingBox()).height;assert.ok(buttonHeight>=44);
await page.screenshot({path:resolve(out,'invitation-'+width+'.png'),fullPage:true,mask:[grid.locator('[data-invite-link]')]});
await page.goto(base+'/#apply='+expired);
await page.getByRole('heading',{name:'需要有效的邀请链接'}).waitFor();
assert.match(await page.locator('body').innerText(),/已失效、已撤销或不可用/);
assert.ok(await page.getByRole('link',{name:'返回登录'}).isVisible());
assert.equal(external,0);assert.deepEqual(errors,[]);
assert.ok(requests.every(x=>x.method==='GET'||(x.method==='POST'&&x.p==='/public/invitations/resolve')));
console.log(JSON.stringify({width,permanentLabel,activeToast,expiredToast,fallbackToast,expiredStatus:true,revokedNoCopy:true,selected,buttonHeight,inputHeight,closedPage:true,external,errors:errors.length}));
await page.close();
}
}finally{await browser?.close();await new Promise(r=>server.close(r));}
