import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {fileURLToPath,pathToFileURL} from 'node:url';
import path from 'node:path';

const require=createRequire(import.meta.url);
const {chromium}=require(process.env.LRM_PLAYWRIGHT_PACKAGE||'playwright');
const {createServer}=await import(process.env.LRM_VITE_ENTRY?pathToFileURL(process.env.LRM_VITE_ENTRY).href:'vite');
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const web=await createServer({root,configFile:false,server:{host:'127.0.0.1',port:0,hmr:false}});
await web.listen();
const base='http://localhost:'+web.httpServer.address().port;
const records={
  11:{id:11,kind:'server',name:'计算节点 A / 东区',active:true,configured:true,version:'host-previous-1'},
  12:{id:12,kind:'server',name:'首次配置节点',active:true,configured:false,version:null},
  13:{id:13,kind:'server',name:'已停用节点',active:false,configured:true,version:'inactive-1'},
  21:{id:21,kind:'application',name:'数据分析应用',active:true,configured:true,version:'app-previous-1'},
  22:{id:22,kind:'application',name:'已停用应用',active:false,configured:true,version:'inactive-app-1'},
  23:{id:23,kind:'application',name:'状态错误应用',active:true,configured:true,version:'app-previous-2'},
};
const writes=[],attempts=[],statusReads=[];
let role='admin',external=0,networkFailure=false,browser;
const responseList=(items)=>({items,total:items.length,page:1,page_size:100});
const syntheticToken=(id,n)=>'local-fixture-token-'+id+'-'+n+'-'.padEnd(54,'x');
const acts='[data-a="resource-token-confirm"]';
async function openContext(width,viewer='admin'){
 const context=await browser.newContext({locale:'zh-CN',viewport:{width,height:820}});
 await context.addInitScript(()=>{
  // test-only clipboard sink; never write to the operator's clipboard
  Object.defineProperty(navigator,'clipboard',{value:{async writeText(s){window.__localQACopied=s;}},configurable:true});
 });
 await context.route('**/*',async route=>{
  const req=route.request(),u=new URL(req.url());
  if(u.origin!==base){external++;return route.abort();}
  if(!u.pathname.startsWith('/api/v1/'))return route.continue();
  const a=u.pathname.slice('/api/v1'.length),m=req.method();
  const reply=(json,status=200)=>route.fulfill({status,json,headers:{'Cache-Control':'no-store'}});
  const error=(code,status=409)=>reply({error:{code,message:'Fixture error; must not be displayed raw'}},status);
  if(a==='/setup')return reply({initialized:true});
  if(a==='/me')return reply({user:{id:501,username:'qa-viewer',display_name:'隔离测试',role:viewer,department_id:viewer==='admin'?null:8}});
  if(a==='/admin/departments')return reply(responseList([{id:8,name:'测试部门'}]));
  if(a==='/admin/settings')return reply({linux_home_template:'/home/{username}'});
  if(a==='/admin/sso/config')return reply({enabled:false});
  if(a==='/admin/resources'){
   const kind=u.searchParams.get('kind');
   return reply(responseList(Object.values(records).filter(r=>!kind||r.kind===kind).map(({id,kind,name,active})=>({id,kind,name,active,can_edit:viewer==='admin',department_ids:[],description:''}))));
  }
  const host=a.match(/^\/admin\/resources\/(\d+)\/host-token$/);
  const app=a.match(/^\/admin\/sso\/apps\/(\d+)\/(status|gate-token)$/);
  if(host||app){
   const id=Number((host||app)[1]),r=records[id];
   if(viewer!=='admin')return error('forbidden',403);
   if(!r||(host&&r.kind!=='server')||(app&&r.kind!=='application'))return error('not_found',404);
   if(m==='GET'){
    statusReads.push(id);
    if(id===23)return error('unavailable',503);
    return reply({name:r.name,active:r.active,version:r.version,[host?'configured':'gate_issued']:r.configured});
   }
   if(m==='POST'){
    const input=req.postDataJSON()||{};
    attempts.push({id,input});
    if(networkFailure){networkFailure=false;return route.abort('failed');}
    if(!r.active)return error('not_found',404);
    if(r.configured && input.confirm_name!==r.name)return error('resource_token_confirmation_required');
    if(r.configured && input.expected_version!==r.version)return error('resource_token_state_changed');
    r.configured=true;r.version='new-v-'+(writes.length+1);
    const token=syntheticToken(id,writes.length+1);writes.push({id,token});
    return reply({resource_id:id,token});
   }
  }
  return reply(responseList([]));
 });
 return context;
}
try {
 browser=await chromium.launch({executablePath:process.env.LRM_CHROME,headless:true,args:['--disable-background-networking','--disable-sync','--no-first-run']});
 const ctx=await openContext(390);
 const page=await ctx.newPage();page.setDefaultTimeout(9000);
 const dialog=page.getByRole('dialog'), action=dialog.locator(acts);
 const close=async()=>{await page.keyboard.press('Escape');await dialog.waitFor({state:'hidden'});};
 const host=async id=>{await page.goto(base+'/#/admin/resources');await page.locator('button[data-a=edit-resources][data-id="'+id+'"]').click();};
 const app=async id=>{await page.goto(base+'/#/admin/apps');await page.locator('button[data-a=app-sso][data-id="'+id+'"]').click();await dialog.getByText('授权检查与令牌',{exact:true}).click();};
 const tokenField=dialog.locator('[data-resource-secret]');
 const exactName=dialog.getByLabel('完整资源名称');
 const ensureSecretClear=async token=>{
  await page.evaluate(()=>{window.__formerKeyNode=document.querySelector('[data-resource-secret]');});
  assert.ok(await tokenField.isVisible());assert.equal(await tokenField.inputValue(),token);assert.equal(await tokenField.getAttribute('value'),'');
  assert.ok(!(await page.content()).includes(token));
  await dialog.getByRole('button',{name:'复制令牌',exact:true}).click();
  assert.equal(await page.evaluate(()=>window.__localQACopied),token);
  await close();
  const secretState=await page.evaluate(t=>({value:window.__formerKeyNode.value,storage:[localStorage,sessionStorage].flatMap(s=>Object.values(s)).some(v=>String(v).includes(t))}),token);
  assert.deepEqual(secretState,{value:'',storage:false});assert.ok(!page.url().includes(token));assert.ok(!(await page.content()).includes(token));
 };
 await host(11);
 await dialog.getByText('已配置',{exact:true}).waitFor();
 await action.click();
 await dialog.getByRole('heading',{name:'确认更换主机接入令牌'}).waitFor();
 await dialog.getByText('计算节点 A / 东区',{exact:true}).waitFor();
 assert.match(await dialog.innerText(),/服务器 \/ PAM/);
 assert.match(await dialog.innerText(),/旧令牌会立即失效/);
 assert.match(await dialog.innerText(),/准备更新.*PAM/);
 assert.equal(await exactName.inputValue(),'');
 const rotate=dialog.getByRole('button',{name:'确认更换主机接入令牌'});
 assert.equal(await rotate.isDisabled(),true);
 await exactName.fill('计算节点 A');
 assert.equal(await rotate.isDisabled(),true);
 await exactName.fill('计算节点 A / 东区 ');
 assert.equal(await rotate.isDisabled(),true);
 await exactName.fill(records[11].name);
 assert.equal(await rotate.isEnabled(),true);
 await close();assert.equal(attempts.length,0);

 await host(11);await action.click();await exactName.fill(records[11].name);
 records[11].version='changed-by-fixture-operator';
 await rotate.click();
 await dialog.getByText(/配置已变化，本次未签发/).waitFor();
 await dialog.getByText('已配置',{exact:true}).waitFor();
 assert.equal(writes.length,0);assert.deepEqual(attempts[0],{id:11,input:{confirm_name:records[11].name,expected_version:'host-previous-1'}});
 await close();

 await host(11);await action.click();await exactName.fill(records[11].name);
 const widths={};
 for(const width of [320,390]){
  await page.setViewportSize({width,height:790});
  widths[width]=await page.evaluate(()=>({viewport:innerWidth,body:document.documentElement.scrollWidth,dialog:Math.round(document.querySelector('#modal').getBoundingClientRect().width)}));
  assert.ok(widths[width].body<=width+1 && widths[width].dialog<=width+1);
 }
 networkFailure=true;
 await rotate.click();await dialog.getByText(/签发结果尚未确认/).waitFor();
 await dialog.getByText('已配置',{exact:true}).waitFor();
 const failedAttempts=attempts.length;
 assert.equal(writes.length,0);await close();
 assert.equal(attempts.length,failedAttempts);
 await host(11);await action.click();await exactName.fill(records[11].name);await rotate.click();
 await dialog.getByRole('heading',{name:/主机接入令牌，仅本次显示/}).waitFor();
 assert.deepEqual(attempts.at(-1),{id:11,input:{confirm_name:records[11].name,expected_version:'changed-by-fixture-operator'}});
 assert.equal(await page.evaluate(()=>window.__localQACopied),undefined);
 await ensureSecretClear(writes.at(-1).token);

 await host(12);await dialog.getByText('未配置',{exact:true}).waitFor();await action.click();
 assert.equal(await exactName.count(),0);
 await dialog.getByRole('button',{name:'确认生成主机接入令牌'}).click();
 await tokenField.waitFor();assert.deepEqual(attempts.at(-1),{id:12,input:{}});
 await ensureSecretClear(writes.at(-1).token);
 await host(12);await dialog.getByText('已配置',{exact:true}).waitFor();await close();

 await host(13);await dialog.getByText(/已停用，不能签发令牌/).waitFor();assert.equal(await action.count(),0);await close();
 await app(21);await dialog.getByText('已配置',{exact:true}).waitFor();await action.click();
 await dialog.getByText('数据分析应用',{exact:true}).waitFor();
 assert.match(await dialog.innerText(),/目标应用服务端/);
 await exactName.fill(records[21].name);
 await dialog.getByRole('button',{name:'确认更换应用权限检查令牌',exact:true}).click();
 await tokenField.waitFor();
 assert.deepEqual(attempts.at(-1),{id:21,input:{confirm_name:records[21].name,expected_version:'app-previous-1'}});
 await ensureSecretClear(writes.at(-1).token);
 await app(22);await dialog.getByText(/已停用，不能签发令牌/).waitFor();assert.equal(await action.count(),0);await close();
 await app(23);await dialog.getByText(/无法读取令牌配置/).waitFor();assert.equal(await action.count(),0);await close();
 const readsByGlobal=statusReads.length,attemptsByGlobal=attempts.length;

 const department=await openContext(390,'department_admin');
 const sub=await department.newPage();await sub.goto(base+'/#/admin/resources');
 await sub.locator('button[data-a=resource-record][data-id="11"]').click();
 const readonly=sub.getByRole('dialog');await readonly.getByText('使用说明',{exact:true}).waitFor();
 assert.equal(await readonly.locator(acts).count(),0);assert.equal(await readonly.locator('[data-resource-token]').count(),0);
 assert.equal(statusReads.length,readsByGlobal);assert.equal(attempts.length,attemptsByGlobal);
 assert.deepEqual(writes.map(x=>x.id),[11,12,21]);assert.equal(external,0);
 console.log(JSON.stringify({chrome:browser.version(),realFrontend:true,backendFixtureOnly:true,external,confirmedWrites:writes.map(x=>x.id),serverConflictNotRetried:true,ambiguousNetworkNotRetried:true,soleOneTimeCopyAndCloseScrub:true,cancelAndInexactNameNoWrites:true,firstIssueEmptyBody:true,inactiveOrUnknownNoActions:true,departmentNoTokenStatusOrActions:true,widths}));
} finally {
 if(browser)await browser.close();
 await web.close();
}