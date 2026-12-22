import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile,mkdir} from 'node:fs/promises';
import {resolve,sep,extname} from 'node:path';
import { chromium } from "playwright";
const out=resolve(process.env.SCREENSHOT_DIR||"test-output/invitation-wrap"),chrome=process.env.CHROMIUM_BIN; await mkdir(out,{recursive:true});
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
browser=await chromium.launch({executablePath:chrome,headless:true,chromiumSandbox:true});
for(const width of [320,390,1440]) for(const colorScheme of ["light","dark"]){
const page=await browser.newPage({viewport:{width,height:850},hasTouch:width<700,colorScheme,serviceWorkers:"block"});page.setDefaultTimeout(7000);
await page.addInitScript(()=>{window.syntheticClipboard=[];window.syntheticCopyFail=false;Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async value=>{if(window.syntheticCopyFail)throw Error('synthetic clipboard unavailable');if(window.pauseSyntheticClipboard)await new Promise(done=>window.resumeSyntheticClipboard=done);window.syntheticClipboard.push(value);}}});});
let external=0;const errors=[],requests=[];page.on('pageerror',e=>errors.push(e.message));
await page.route('**/*',async route=>{const req=route.request(),u=new URL(req.url());if(u.origin!==base){external++;return route.abort();}if(!u.pathname.startsWith('/api/v1/'))return route.continue();const p=u.pathname.slice(7);requests.push({p,method:req.method()});
let status=200,json={items:[],total:0,page:1,page_size:25};
if(p==='/setup')json={initialized:true};else if(p==='/me')json={id:1,username:'synthetic_admin',real_name:'合成管理员',role:'admin',has_avatar:false};
else if(p==='/admin/departments')json={items:[{id:1,name:'合成可用部门'}],total:1,page:1,page_size:100};
else if(p==='/admin/invitations')json=req.method()==='POST'?{...entries[0],url:base+'/#apply='+active}:{items:entries,total:entries.length,page:1,page_size:25};
else if(p==='/public/invitations/resolve'){status=410;json={error:{message:'合成到期邀请'}};}
return route.fulfill({status,json});
});
await page.goto(base+'/#/admin/invitations');const grid=page.locator('lab-data-grid[data-kind=invitations]');
const a=grid.locator('tbody tr').filter({hasText:'合成可用部门'}),e=grid.locator('tbody tr').filter({hasText:'合成到期部门'}),r=grid.locator('tbody tr').filter({hasText:'合成撤销部门'});
await a.waitFor();await e.waitFor();await r.waitFor();
const metrics = async (node) => node.evaluate(x=>{
  const cs=getComputedStyle(x);
  const canvas=document.createElement('canvas').getContext('2d');
  canvas.font=cs.font;
  return {tag:x.tagName, width:x.clientWidth, height:x.clientHeight,
    lineHeight:parseFloat(cs.lineHeight), overflowWrap:cs.overflowWrap,
    scrollWidth:x.scrollWidth, urlPixels:canvas.measureText(x.value).width,
    border:cs.borderRadius, color:cs.color, nativeValue:x.value, clientHeight:x.clientHeight,
    scrollHeight:x.scrollHeight};
});
const row = a.locator('[data-invite-link]');
const rowStyle = await metrics(row);
await page.getByRole('button',{name:/新建邀请/}).click();
const dialog=page.locator('dialog[open]');
await dialog.locator('[name=invite_department]').selectOption('1');
await dialog.getByRole('button',{name:'生成邀请链接'}).click();
await dialog.getByRole('heading',{name:'邀请已生成'}).waitFor();
const generated=dialog.locator('[data-copy-value]');
const dialogStyle=await metrics(generated);

assert.equal(rowStyle.nativeValue, entries[0].url);
assert.equal(dialogStyle.nativeValue, entries[0].url);
for(const [label,m] of [['row',rowStyle],['result',dialogStyle]]) {
  assert.equal(m.tag,'TEXTAREA',label+' must wrap on narrow screens at '+width+'; previous input width='+m.width+' vs URL text='+m.urlPixels);
  assert.equal(m.overflowWrap,'anywhere',label);
  assert.ok(m.scrollWidth<=m.width+1,label);
}
assert.equal(rowStyle.border,dialogStyle.border);
assert.equal(rowStyle.color,dialogStyle.color);
assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
const copy=dialog.getByRole('button',{name:'复制邀请链接'});
await copy.focus();await copy.press('Space');
await page.waitForFunction(()=>window.syntheticClipboard.length===1);
assert.equal(await page.evaluate(()=>window.syntheticClipboard[0]),entries[0].url);
await page.evaluate(()=>{window.syntheticCopyFail=true});
await copy.focus();await copy.press('Space');
await page.waitForFunction(()=>document.querySelector('#toast').textContent.includes('手动复制'));
assert.ok(await generated.evaluate(x=>document.activeElement===x && x.selectionStart===0 && x.selectionEnd===x.value.length));
await dialog.getByRole('button',{name:'关闭'}).click();
await page.goto(base+'/#/admin/departments');
const copyDepartment=page.getByRole('button',{name:'复制申请链接',exact:true});
await copyDepartment.focus();
await copyDepartment.press('Enter');
const departmentResult=page.getByRole('dialog',{name:'邀请已生成'});
await departmentResult.waitFor();
await departmentResult.getByRole('status').getByText('未能自动复制，已选中链接，可手动复制。',{exact:true}).waitFor();
const departmentField=departmentResult.getByRole('textbox',{name:'邀请链接'});
assert.ok(await departmentField.evaluate(x=>document.activeElement===x&&x.selectionStart===0&&x.selectionEnd===x.value.length));
const departmentStyle=await metrics(departmentField);
assert.equal(departmentStyle.nativeValue,entries[0].url);
assert.equal(departmentStyle.overflowWrap,'anywhere');
assert.ok(departmentStyle.scrollWidth<=departmentStyle.width+1);
assert.equal(await page.evaluate(()=>window.syntheticClipboard.length),1);
assert.equal(requests.filter(r=>r.p==='/admin/invitations'&&r.method==='POST').length,2);
await page.screenshot({path:resolve(out,'synthetic-department-fallback-'+width+'-'+colorScheme+'.png'),mask:[departmentField]});
await departmentResult.getByRole('button',{name:'关闭'}).click();
await page.evaluate(()=>{window.syntheticCopyFail=false;});
await copyDepartment.focus();
await copyDepartment.press('Enter');
await page.waitForFunction(()=>document.querySelector('#toast').textContent==='申请链接已复制');
assert.equal(await departmentResult.count(),0);
assert.equal(await page.evaluate(()=>window.syntheticClipboard.at(-1)),entries[0].url);
assert.equal(requests.filter(r=>r.p==='/admin/invitations'&&r.method==='POST').length,3);
assert.equal(await copyDepartment.evaluate(x=>x===document.activeElement),true,'successful keyboard clipboard copy keeps focus on the same department action');
await page.evaluate(()=>{window.pauseSyntheticClipboard=true;});
await copyDepartment.press('Enter');
await page.waitForFunction(()=>typeof window.resumeSyntheticClipboard==='function');
await page.locator('#main').focus();
await page.evaluate(()=>{window.pauseSyntheticClipboard=false;window.resumeSyntheticClipboard();});
await page.waitForFunction(()=>window.syntheticClipboard.length===3);
await page.waitForFunction(()=>!document.querySelector('[data-a=copy-dept-invite]').disabled);
assert.equal(await page.locator('#main').evaluate(x=>x===document.activeElement),true,'do not steal a user-selected focus while clipboard was pending');
assert.equal(requests.filter(r=>r.p==='/admin/invitations'&&r.method==='POST').length,4);
assert.equal(external,0);assert.deepEqual(errors,[]);
const { nativeValue: rowPrivate, ...rowMetrics }=rowStyle;
const { nativeValue: popupPrivate, ...popupMetrics }=dialogStyle;
console.log(JSON.stringify({width,colorScheme,row:rowMetrics,dialog:popupMetrics,copy:"exact",keyboardFallback:true,external}));
await page.close();
}
}finally{await browser?.close();await new Promise(r=>server.close(r));}
