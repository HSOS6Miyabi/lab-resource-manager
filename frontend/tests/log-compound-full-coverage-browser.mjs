// Synthetic API fixture: verify all filtered pages and exact local int64 rejection.
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import {resolve,sep,extname} from 'node:path';
import {chromium} from 'playwright';
const dist=resolve(process.env.APP_DIST || 'dist'), mime={'.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml','.woff2':'font/woff2','.png':'image/png'};
const server=createServer(async(req,res)=>{try{const u=new URL(req.url,'http://localhost'),f=resolve(dist,'.'+(u.pathname==='/'?'/index.html':u.pathname));if(!f.startsWith(dist+sep))throw Error();const bytes=await readFile(f);res.writeHead(200,{'Content-Type':mime[extname(f)]||'text/html; charset=utf-8'});res.end(bytes);}catch{res.writeHead(404);res.end();}});
await new Promise(r=>server.listen(0,'127.0.0.1',r));const base='http://127.0.0.1:'+server.address().port;
const start=Date.parse('2026-12-19T12:00:00.000Z');
const mk=(i,props={})=>({id:i,occurred_at:new Date(i===37?Date.parse('2026-12-19T12:30:59.000Z'):start+(i-1)*40000).toISOString(),action:'resource.created',action_label:'创建资源',actor_id:8,actor_name:'合成用户',actor_username:'synthetic',target_name:'needle-'+String(i).padStart(3,'0'),target_kind:'服务器',department_name:'合成部门',user_id:8,username:'synthetic',resource_id:31,resource_name:'needle-'+String(i).padStart(3,'0'),resource_kind:'server',source:'pam',kind:'session',service:'sshd-lab',result:'success',occurrences:2,source_ip:'203.0.113.10',category:'admin',...props});
const records=[...Array.from({length:37},(_,i)=>mk(i+1)),mk(38,{occurred_at:'2026-12-19T11:59:59.999Z'}),mk(39,{occurred_at:'2026-12-19T12:31:00.000Z'}),mk(40,{service:'other'}),mk(41,{category:'portal',result:'denied',action:'auth.login'}),mk(42,{occurrences:1}),mk(43,{target_name:'other-043',resource_name:'other-043'})];
function filter(rows,p,kind){let matched=rows.filter(r=>{
 if(p['filter.from']&&r.occurred_at<p['filter.from'])return false;
 if(p['filter.to']&&r.occurred_at>p['filter.to'])return false;
 if(p.q&&!r.target_name.includes(p.q))return false;
 for(const k of ['service','category','result','source_ip'])if(p['filter.'+k]&&r[k]!==p['filter.'+k])return false;
 if(p['filter.min_occurrences']&&BigInt(r.occurrences)<BigInt(p['filter.min_occurrences']))return false;
 return true;});
 matched.sort((a,b)=>(p.order==='asc'?1:-1)*(a.occurred_at.localeCompare(b.occurred_at)||a.id-b.id));return matched;
}
let browser;
try{
 browser=await chromium.launch({headless:true,executablePath:process.env.CHROMIUM_BIN});
 for(const width of [320,390,1440])for(const colorScheme of ['light','dark'])for(const mode of ['audit','resource']){
 const context=await browser.newContext({viewport:{width,height:850},timezoneId:'Asia/Shanghai',colorScheme,hasTouch:width<600});const page=await context.newPage();page.setDefaultTimeout(7000);
 const requests=[],errs=[];let external=0;page.on('pageerror',e=>errs.push(e.message));
 const endpoint=mode==='audit'?'/admin/audit':'/admin/resource-login-logs';
 await page.route('**/*',async r=>{const u=new URL(r.request().url());if(u.origin!==base){external++;return r.abort();}if(!u.pathname.startsWith('/api/v1/'))return r.continue();
 const path=u.pathname.slice(7),params=Object.fromEntries(u.searchParams);let status=200,json={items:[],total:0,page:1,page_size:25};
 if(path==='/setup')json={initialized:true};else if(path==='/me')json={id:8,username:'synthetic',real_name:'合成管理员',role:'admin',has_avatar:false};
 else if(path===endpoint){requests.push(params);const v=params['filter.min_occurrences'];if(v&&(!/^[1-9][0-9]*$/.test(v)||BigInt(v)>9223372036854775807n)){status=400;json={error:{message:'请输入正整数次数'}};}
 else {const rows=filter(records,params,mode),p=Number(params.page),size=Number(params.page_size);json={items:rows.slice((p-1)*size,p*size),total:rows.length,page:p,page_size:size};}}
 assert.equal(r.request().method(),'GET');return r.fulfill({status,json});});
 await page.goto(base+'/#'+endpoint);const g=page.locator(mode==='audit'?'lab-data-grid[data-kind=audit]':'lab-resource-login-logs');await g.locator('tbody tr').first().waitFor();
 const idle=()=>page.waitForFunction(sel=>!document.querySelector(sel).hasAttribute('aria-busy'),mode==='audit'?'lab-data-grid[data-kind=audit]':'lab-resource-login-logs');
 const last=()=>requests.at(-1);const response=()=>page.waitForResponse(r=>new URL(r.url()).pathname==='/api/v1'+endpoint);
 let w=response();await g.getByRole('combobox',{name:'每页显示条数'}).selectOption('10');await w;await idle();
 const beforeBad=requests.length;
 let min;
 if(mode==='audit'){await g.getByRole('button',{name:/组合筛选/}).click();min=g.locator('#flt-min_occurrences');await min.fill('9223372036854775808');}
 else{const f=g.locator('form');await f.getByText('组合筛选',{exact:true}).click();min=f.locator('[name=min_occurrences]');await min.fill('9223372036854775808');await f.getByRole('button',{name:'应用筛选'}).click();}
 await g.getByRole('alert').filter({visible:true}).waitFor();await idle();
 const invalid={sent:requests.length-beforeBad,message:await g.getByRole('alert').filter({visible:true}).first().innerText()};
 assert.equal(invalid.sent,0);assert.match(invalid.message,/正整数/);
 // Fill valid compound time+keyword+service+IP+minimum+category/result.
 const exp={page_size:'10',sort:'occurred_at',order:'desc',q:'needle','filter.from':'2026-12-19T12:00:00.000Z','filter.to':mode==='audit'?'2026-12-19T12:30:59.999Z':'2026-12-19T12:30:59.000Z','filter.service':'sshd-lab','filter.source_ip':'203.0.113.10','filter.min_occurrences':'2',[mode==='audit'?'filter.category':'filter.result']:mode==='audit'?'admin':'success'};
 if(mode==='audit'){
 const wait=page.waitForResponse(r=>{const u=new URL(r.url());return u.pathname==='/api/v1'+endpoint&&u.searchParams.get('filter.min_occurrences')==='2'&&u.searchParams.get('filter.source_ip')==='203.0.113.10';});
 await g.locator('#grid-search').fill('needle');await g.locator('#flt-from').fill('2026-12-19T20:00');await g.locator('#flt-to').fill('2026-12-19T20:30');await g.locator('#flt-category').selectOption('admin');await g.locator('#flt-service').fill('sshd-lab');await g.locator('#flt-source_ip').fill('203.0.113.10');await min.fill('2');await wait;
 }else{const f=g.locator('form');await f.locator('[name=q]').fill('needle');await f.locator('[name=from]').fill('2026-12-19T20:00');await f.locator('[name=to]').fill('2026-12-19T20:30:59');await f.locator('[name=result]').selectOption('success');await f.locator('[name=service]').fill('sshd-lab');await f.locator('[name=source_ip]').fill('203.0.113.10');await min.fill('2');w=response();await f.getByRole('button',{name:'应用筛选'}).click();await w;}
 await idle();
 const all=[];
 for(let p=1;p<=4;p++){
 assert.deepEqual(last(),{page:String(p),...exp});const visible=await g.locator('tbody tr').allInnerTexts();const ids=visible.map(t=>t.match(/needle-(\d{3})/)?.[1]);all.push(...ids);
 if(p<4){w=response();await g.getByRole('button',{name:'下一页'}).click();await w;await idle();}
 }
 assert.deepEqual(all,Array.from({length:37},(_,i)=>String(37-i).padStart(3,'0')));
 assert.equal(new Set(all).size,37);assert.ok(!(await g.getByRole('button',{name:'下一页'}).isEnabled()));assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
 w=response();await g.getByRole('button',{name:'清除筛选'}).click();await w;await idle();assert.deepEqual(last(),{page:'1',page_size:'10',sort:'occurred_at',order:'desc'});
 assert.ok((await g.locator('.log-window-hint').textContent()).includes('最近 7 天'));assert.equal(external,0);assert.deepEqual(errs,[]);
 console.log(JSON.stringify({width,colorScheme,mode,invalid,compoundUnique:all.length,reset:true,overflow:false}));
 await context.close();
 }
}finally{await browser?.close();await new Promise(r=>server.close(r));}
