import assert from 'node:assert/strict';
import {mkdtemp, rm, realpath} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {resolve,join,dirname,basename} from 'node:path';
import {createServer} from 'vite';
import {chromium} from 'playwright';

// This is an already-authenticated synthetic portal response, not a real
// expired account login or an authorization test.
const root=resolve(process.cwd()),cacheDir=await mkdtemp(join(tmpdir(),'lrm-term-copy-')),deps=await realpath(join(root,'node_modules'));
const vite=await createServer({configFile:false,root,cacheDir,optimizeDeps:{exclude:['@jsquash/avif']},server:{host:'127.0.0.1',port:0,hmr:false,fs:{allow:[root,deps]}}});
let browser;
try{
 await vite.listen();
 const origin='http://127.0.0.1:'+vite.httpServer.address().port;
 browser=await chromium.launch({headless:true,executablePath:process.env.CHROMIUM_BIN,args:['--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1','--no-proxy-server']});
 for(const width of [320,390,1440])for(const theme of ['light','dark']){
  const ctx=await browser.newContext({viewport:{width,height:850},colorScheme:theme,hasTouch:width<600,isMobile:width<600,serviceWorkers:'block'}),page=await ctx.newPage(),writes=[],errors=[],unexpected=[];
  const day=n=>new Date(Date.now()+n*86400000).toISOString().slice(0,10);
  const actor={id:2,role:'member',username:'fixture-member',real_name:'合成成员',department_id:7,department_name:'合成部门',email:'member@example.test',student_number:'A123',student_level:'graduate',enrollment_year:2026,lab_id:3,expires_on:day(-2),has_avatar:false};
  page.on('pageerror',e=>errors.push(String(e)));
  try{
   await page.route('**/*',r=>{
    const req=r.request(),u=new URL(req.url()),p=u.pathname,method=req.method(),ret=(json,status=200)=>r.fulfill({json,status}),list=items=>ret({items,total:items.length,page:1,page_size:25});
    if(u.origin!==origin){unexpected.push('off-origin');return r.abort();}
    if(!p.startsWith('/api/v1/'))return r.continue();
    if(method!=='GET'){writes.push(method+p);return ret({},405);}
    if(p==='/api/v1/setup')return ret({initialized:true});
    if(p==='/api/v1/me')return ret(actor);
    if(p==='/api/v1/me/labs')return list([{id:3,department_id:7,name:'合成组',active:true}]);
    if(p==='/api/v1/me/applications')return list([]);
    if(p==='/api/v1/public/mail-capabilities')return ret({email_verification:false});
    if(p==='/api/v1/me/options')return ret({avatar_policy:'none',default_shell:'/bin/bash',shells:['/bin/bash']});
    if(p==='/api/v1/me/resources')return actor.expires_on===day(-2)?ret({error:{message:'合成资源访问拒绝'}},403):list([]);
    unexpected.push(method+p);return ret({},404);
   });
   const notice=page.getByRole('region',{name:'账号期限说明'});
   for(const [route,kind] of [['resources','mine'],['apps','memberApps']]){
    await page.goto(origin+'/#/'+route);
    const grid=page.locator('lab-data-grid[data-kind="'+kind+'"]');await grid.getByRole('alert').filter({hasText:'合成资源访问拒绝'}).waitFor();
    assert.equal(await notice.count(),1,'expired synthetic '+route+' must explain the existing renewal path and resource/application status');
    assert.match(await notice.textContent(),/期限已过/);
    assert.match(await notice.textContent(),/资源和应用登录状态以服务端为准/);
    assert.match(await notice.textContent(),/不会立即恢复/);
    const link=route==='apps'?notice.getByRole('link',{name:'申请延期',exact:true}):page.locator('.portal-landing').getByRole('link',{name:'申请延期',exact:true});
    assert.equal(await link.getAttribute('href'),'#/renew');
    const box=await notice.boundingBox(),linkBox=await link.boundingBox();
    assert(box&&linkBox&&box.x>=0&&box.x+box.width<=width+1);
    if(width<600)assert(linkBox.height>=43.5);
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'expired page must not overflow');
    await link.click();await page.getByRole('region',{name:'当前账号期限'}).getByText(/不会立即恢复资源或应用登录权限/).waitFor();
    assert.equal(await notice.count(),0,'existing renewal page already has its own explanation');
   }
   for(const expires of [day(0),day(2),null,undefined]){
    actor.expires_on=expires;
    for(const [route,kind] of [['resources','mine'],['apps','memberApps']]){
     await page.goto(origin+'/#/'+route);await page.reload();const grid=page.locator('lab-data-grid[data-kind="'+kind+'"]');await grid.waitFor();
     await page.waitForFunction(e=>!e.hasAttribute('aria-busy'),await grid.elementHandle());
     assert.equal(await notice.count(),0,'valid/unknown/unlimited terms must not claim expiry');
    }
   }
   assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
   assert.deepEqual(writes,[]);assert.deepEqual(unexpected,[]);assert.deepEqual(errors,[]);
   console.log('PASS term resource/application copy',width,theme);
  }finally{await ctx.close();}
 }
}finally{await browser?.close();await vite.close();if(dirname(cacheDir)===tmpdir()&&basename(cacheDir).startsWith('lrm-term-copy-'))await rm(cacheDir,{recursive:true,force:true});}
