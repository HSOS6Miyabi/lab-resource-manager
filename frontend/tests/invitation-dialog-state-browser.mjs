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

const createdAt=Date.parse('2026-12-22T04:00:00Z');
const future=String(new Date(createdAt+60_000).toISOString());
let browser;
try {
browser=await chromium.launch({executablePath:chrome,headless:true,chromiumSandbox:true});
for(const width of [320,390,1440]) {
 const page=await browser.newPage({viewport:{width,height:860},hasTouch:width<700,colorScheme:width===320?'dark':'light'});
 page.setDefaultTimeout(7000);
 await page.clock.setFixedTime(createdAt);
 await page.addInitScript(()=>{window.syntheticClipboard=[];window.syntheticCopyFail=false;Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async value=>{if(window.syntheticCopyFail)throw Error('synthetic clipboard unavailable');window.syntheticClipboard.push(value);}}});});
 let state='active',external=0,posts=0,resolves=0,listReads=0;const errors=[];page.on('pageerror',e=>errors.push(e.name));
 const token='d'.repeat(64),url=base+'/#apply='+token;
 await page.route('**/*',async route=>{
  const req=route.request(),u=new URL(req.url());
  if(u.origin!==base){external++;return route.abort();}
  if(!u.pathname.startsWith('/api/v1/'))return route.continue();
  const p=u.pathname.slice(7),method=req.method();
  let status=200,json={items:[],total:0,page:1,page_size:25};
  if(p==='/setup')json={initialized:true};
  else if(p==='/me')json={id:1,username:'synthetic_admin',real_name:'合成管理员',role:'admin',has_avatar:false};
  else if(p==='/admin/departments')json={items:[{id:11,name:'合成部门'}],total:1,page:1,page_size:100};
  else if(p==='/admin/invitations'&&method==='POST'){posts++;const request=req.postDataJSON();assert.equal(request.valid_days,7);assert.equal(request.suggestions.expires_on,'2026-12-30');assert.equal(request.department_id,11);json={id:91,department_id:11,department_name:'合成部门',expires_at:future,url};}
  else if(p==='/admin/invitations'&&method==='GET'){
   listReads++;json={items:[
    {id:81,department_name:'合成待到期',expires_at:future,url,status:'active',uses:0},
    {id:82,department_name:'合成已撤销',expires_at:null,url,status:'revoked',uses:0},
    {id:83,department_name:'合成永久',expires_at:null,url,status:'active',uses:0},
   ],total:3,page:1,page_size:25};
  }
  else if(p==='/public/invitations/resolve'){resolves++;status=410;json={error:{code:'invite_'+state,message:'合成失效'}};}
  return route.fulfill({status,json});
 });
 await page.goto(base+'/#/admin/invitations');
 const row=label=>page.getByRole('row').filter({hasText:label});
 const listCopy=label=>row(label).getByRole('button',{name:'复制链接'});
 const latestToast=()=>page.locator('#toast').textContent();
 const expiring=listCopy('合成待到期');
 await expiring.waitFor();
 const reads=listReads;
 await page.clock.setFixedTime(createdAt+120_000);
 await expiring.focus();
 await page.keyboard.press('Enter');
 assert.equal(await latestToast(),'链接已到期，已复制，仅供记录。');
 await page.evaluate(()=>{window.syntheticCopyFail=true;});
 await expiring.focus();
 await page.keyboard.press('Enter');
 assert.equal(await latestToast(),'链接已到期，已选中，仅供记录；请手动复制。');
 const rowField=row('合成待到期').getByRole('textbox',{name:'邀请链接'});
 assert.ok(await rowField.evaluate(x=>x===document.activeElement&&x.selectionStart===0&&x.selectionEnd===x.value.length));
 await page.evaluate(()=>{window.syntheticCopyFail=false;});
 await listCopy('合成已撤销').click();
 assert.equal(await latestToast(),'链接已撤销，已复制，仅供记录。');
 await listCopy('合成永久').click();
 assert.match(await latestToast(),/未核查撤销状态/);
 assert.equal(listReads,reads);
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
 await page.screenshot({path:resolve(out,'synthetic-list-invitation-'+width+'.png'),mask:[page.locator('textarea.invite-url')]});
 assert.equal(resolves,0);
 await page.clock.setFixedTime(createdAt);
 const opener=page.getByRole('button',{name:/新建邀请/}).first();
 await opener.focus();
 await page.keyboard.press('Enter');
 const dialog=page.locator('#modal');
 await dialog.getByRole('heading',{name:'新建邀请链接'}).waitFor();
 await page.keyboard.press('Escape');
 await dialog.waitFor({state:'hidden'});
 assert.equal(await opener.evaluate(x=>x===document.activeElement),true,'Escape should restore focus to the invitation opener');
 assert.equal(posts,0,'cancellation does not create an invitation');
 if(width<700) await opener.tap();
 else await page.keyboard.press('Enter');
 await dialog.locator('[name=invite_department]').selectOption('11');
 const prefill=dialog.locator('details[data-prefill-builder]');
 const summary=prefill.locator('summary');
 await summary.press('Enter');
 await prefill.locator('[name=pf_term_mode]').selectOption('finite');
 await summary.press('Enter');
 assert.equal(await prefill.evaluate(x=>x.open),false);
 const issue=dialog.getByRole('button',{name:'生成邀请链接'});
 await issue.focus();
 await page.keyboard.press('Enter');
 assert.equal(posts,0,'invalid optional-prefill value must not create an invitation');
 assert.equal(await prefill.evaluate(x=>x.open),true,'native validation should reveal the invalid optional-prefill field');
 const date=prefill.locator('[name=pf_expires_on]');
 assert.equal(await date.evaluate(x=>x===document.activeElement&&x.validity.valueMissing),true);
 await date.fill('2026-12-30');
 await issue.click();
 await dialog.getByRole('heading',{name:'邀请已生成'}).waitFor();
 const copy=dialog.getByRole('button',{name:'复制邀请链接'}), field=dialog.locator('textarea.invite-url');
 await copy.click(); assert.match(await page.locator('#toast').textContent(),/未核查撤销状态/);
 await page.evaluate(()=>{window.syntheticCopyFail=true;});await copy.click();
 assert.match(await page.locator('#toast').textContent(),/已选中链接，请手动复制；发送前/);
 assert.ok(await field.evaluate(x=>x===document.activeElement&&x.selectionStart===0&&x.selectionEnd===x.value.length));
 await page.evaluate(()=>{window.syntheticCopyFail=false;});
 state='expired'; await page.clock.setFixedTime(createdAt+120_000);
 const prior=await page.evaluate(()=>window.syntheticClipboard.length);
 await copy.click();
 assert.equal(await page.evaluate(()=>window.syntheticClipboard.length),prior+1);
 assert.equal(await page.locator('#toast').textContent(),'链接已到期，已复制，仅供记录。');
 await page.evaluate(()=>{window.syntheticCopyFail=true;}); await copy.click();
 assert.equal(await page.locator('#toast').textContent(),'链接已到期，已选中，仅供记录；请手动复制。');
 assert.ok(await field.evaluate(x=>x===document.activeElement&&x.selectionStart===0&&x.selectionEnd===x.value.length));
 await page.evaluate(()=>{window.syntheticCopyFail=false;});
 assert.equal(resolves,0);
 state='revoked'; await page.clock.setFixedTime(createdAt+15_000);
 await copy.click();
 assert.equal(await page.evaluate(()=>window.syntheticClipboard.length),prior+2);
 assert.match(await page.locator('#toast').textContent(),/未核查撤销状态/);
 assert.equal(resolves,0);
 assert.match(await dialog.innerText(),/弹框不会随撤销更新/);
 assert.ok(await dialog.getByRole('heading',{name:'邀请已生成'}).isVisible());
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
 await page.screenshot({path:resolve(out,'synthetic-status-invitation-'+width+'.png'),mask:[field]});
 await dialog.getByRole('button',{name:'关闭'}).click();
 await dialog.waitFor({state:'hidden'});
 assert.equal(await opener.evaluate(x=>x===document.activeElement),true,'closing the result should restore focus to the invitation opener');
 await page.goto(url);await page.getByRole('heading',{name:'需要有效的邀请链接'}).waitFor();
 assert.equal(resolves,1);assert.equal(posts,1);assert.equal(external,0);assert.deepEqual(errors,[]);
 console.log(JSON.stringify({width,initial:true,fallbackSelected:true,expiredRecordOnly:true,expiredFallback:true,revocationExplicitUnknown:true,recipientRejected:true,external}));
 await page.close();
}
}finally{await browser?.close();await new Promise(r=>server.close(r));}
