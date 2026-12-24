// Visual gate for built portal presentation (fixture data; not a backend test).
// npm run build && CHROMIUM_BIN=/path/to/chromium node tests/portal-theme.mjs
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile,mkdir,writeFile} from 'node:fs/promises';
import {resolve,sep} from 'node:path';
import {chromium} from 'playwright';
const base=resolve(process.env.APP_DIST || 'dist'), out=resolve(process.env.SCREENSHOT_DIR || 'test-output/theme');
await mkdir(out,{recursive:true});
const server=createServer(async (req,res)=>{
 try{
  const key=decodeURIComponent(new URL(req.url,'http://localhost').pathname);
  const file=resolve(base,'.'+(key==='/'?'/index.html':key));
  if(!file.startsWith(base+sep)) throw Error();
  const data=await readFile(file);res.writeHead(200,{'Content-Type':file.endsWith('.js')?'text/javascript':file.endsWith('.css')?'text/css':'text/html'});res.end(data);
 }catch{res.writeHead(404);res.end()}
});
await new Promise(r=>server.listen(0,'127.0.0.1',r));
const url='http://127.0.0.1:'+server.address().port;
let browser;let results=[];
try{
 browser=await chromium.launch({executablePath:process.env.CHROMIUM_BIN,headless:true});
 for(const width of [320,360,390,768,1440]){
  const page=await browser.newPage({viewport:{width,height:width===1440?900:844}});
  let who='anonymous'; const errors=[];
  page.on('pageerror',e=>errors.push(String(e)));
  await page.route('**/api/v1/**',async r=>{
   const path=new URL(r.request().url()).pathname.split('/api/v1')[1];
   let body={items:[],total:0},status=200;
   if(path==='/setup') body={initialized:true};
   if(path==='/auth/oidc/status') body={enabled:true,provider_host:'identity.example.test'};
   if(path==='/public/mail-capabilities')body={password_reset:true};
   if(path==='/auth/login')body={};
   if(path==='/me'){
    if(who==='anonymous'){status=401;body={error:'login required'};}
    else body={id:1,username:'demolab',real_name:'演示成员',role:who,is_admin:who==='admin',department_id:null,expires_on:'2027-11-30'};
   }
   if(path==='/me/resources')body={total:2,items:[{id:3,name:'光谱分析服务器',kind:'server',instructions:'使用实验室账号连接',active:true},{id:4,name:'实验记录平台',kind:'application',instructions:'从工作台打开',active:true}]};
   if(path==='/admin/applications')body={items:[],total:0};
   if(['/me/resources','/admin/applications'].includes(path)){
    const q=new URL(r.request().url()).searchParams;
    body={...body,page:Number(q.get('page')||1),page_size:Number(q.get('page_size')||25)};
   }
   await r.fulfill({status,json:body})
  });
  for(const scene of ['login','member','admin']){
    who=scene==='login'?'anonymous':scene;
    const route={login:"login",member:"resources",admin:"admin/applications"}[scene];
    await page.goto('about:blank');
    await page.goto(url + "#/" + route);
    const title={login:'登录资源中心',member:'我的资源',admin:'申请审批'}[scene];
    await page.getByRole('heading',{name:title,exact:true,level:1}).waitFor();
    if(scene==='login'){await page.getByRole('link',{name:'使用其他身份服务登录（identity.example.test）'}).waitFor();assert.equal(await page.getByRole('link',{name:'申请账号'}).count(),0);}
    await page.evaluate(()=>{window.__themeTestMark=1;});
    for(const mode of ['light','dark']){
      await page.emulateMedia({colorScheme:mode,reducedMotion:'reduce'});
      const g=await page.evaluate(()=>{
        const color=(q,w)=>getComputedStyle(document.querySelector(q))[w];
        const root=document.documentElement;
        const star=document.querySelector('.star'),card=document.querySelector('.portal-auth-card'),intro=document.querySelector('.portal-intro');
        const heroDisplay=intro ? getComputedStyle(intro).display:null,cardBounds=card?.getBoundingClientRect();
        return {starColor:star ? getComputedStyle(star).color:null,heroDisplay,formWidth:cardBounds?.width??null,width:root.clientWidth,scroll:root.scrollWidth,ink:color('h1','color'),surface:color('.auth-card,.card','backgroundColor'),motion:color('.orbital-map','animationName'),dark:matchMedia('(prefers-color-scheme:dark)').matches,mark:window.__themeTestMark};
      });
      assert.ok(g.scroll<=width,JSON.stringify(g));assert.equal(g.width,width);assert.equal(g.dark,mode==='dark');assert.equal(g.motion,'map-drift');assert.equal(g.mark,1,'theme change reloaded page');
      function lum(col){const a=col.match(/\d+/g).slice(0,3).map(x=>+x/255).map(x=>x<=.04045?x/12.92:((x+.055)/1.055)**2.4);return a[0]*.2126+a[1]*.7152+a[2]*.0722;}
      const l1=lum(g.ink),l2=lum(g.surface);const contrast=(Math.max(l1,l2)+.05)/(Math.min(l1,l2)+.05);
      assert.ok(contrast>=4.5);
      if(scene==='login'){
        assert.equal(g.heroDisplay==='none',width<=1000);
        assert.ok(g.formWidth>256&&g.formWidth<=440);
        const st=lum(g.starColor); const starContrast=(Math.max(st,l2)+.05)/(Math.min(st,l2)+.05);
        assert.ok(starContrast>=4.5);
      }
      if(width===390||width===1440)await page.screenshot({path:out+'/'+width+'-'+scene+'-'+mode+'.png'});
      results.push({width,scene,mode,headingContrast:Number(contrast.toFixed(2)),motion:g.motion,noOverflow:true});
    }
    if(scene==='login') {
      // Verify coordinates actually change, not just that CSS names a keyframe.
      // The form's position must remain stable during the decorative motion.
      const sample = await page.evaluate(async narrow => {
        const satellite = document.querySelector(narrow ? '.mobile-satellite' : '[data-login-satellite]');
        const form = document.querySelector('form[data-f="login"]');
        const xy = (el) => {const r=el.getBoundingClientRect();return [r.x,r.y];};
        const snapshots=[];const start=performance.now();
        await new Promise(resolve => {
          const tick = () => {snapshots.push({dot:xy(satellite),form:xy(form),at:performance.now()});if(performance.now()-start<310)requestAnimationFrame(tick);else resolve();};
          requestAnimationFrame(tick);
        });
        return {step:Math.max(...snapshots.map(s=>Math.hypot(s.dot[0]-snapshots[0].dot[0],s.dot[1]-snapshots[0].dot[1]))),stable:snapshots.every(s=>JSON.stringify(s.form)===JSON.stringify(snapshots[0].form)),frames:snapshots.length,firstFrameDelayMs:Math.round(snapshots[0].at-start),spanMs:Math.round(snapshots.at(-1).at-snapshots[0].at)};
      },width<=1000);
      assert.ok(sample.step>2,JSON.stringify(sample));assert.ok(sample.stable);
    }
  }
  assert.deepEqual(errors,[]);await page.close();
 }
 await writeFile(out+'/theme-receipt.json',JSON.stringify(results,null,2));
 console.log('PASS: '+results.length+' layout/theme samples; anonymous/member/admin; 12 screenshots.');
}finally{await browser?.close();await new Promise(r=>server.close(r));}
