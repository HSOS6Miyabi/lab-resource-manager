import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from "node:url";
const { chromium } = process.env.LAB_PLAYWRIGHT
  ? await import(pathToFileURL(process.env.LAB_PLAYWRIGHT).href) : await import("playwright");
const input=process.env.LAB_FIXTURE_MAIL_MATRIX;
if(!input) throw Error("Set LAB_FIXTURE_MAIL_MATRIX to fresh local output from the synthetic MIME test.");
const fixture=resolve(input);
const variants=['new','approval','decline','renewal-ok','renewal-no','expiry','invite','verify','reset','transport'];
const target='https://example.invalid/synthetic?mode=fixture&source=look#cta';
const luminance=(c)=>c.match(/\d+/g).slice(0,3).map(Number).map(x=>x/255).map(x=>x<=.04045?x/12.92:((x+.055)/1.055)**2.4).reduce((a,v,i)=>a+v*[.2126,.7152,.0722][i],0);
const contrast=(x,y)=>{const [a,b]=[luminance(x),luminance(y)].sort((a,b)=>b-a);return (a+.05)/(b+.05)};
const browser=await chromium.launch({executablePath:process.env.CHROMIUM_BIN,headless:true});
let count=0, badTheme=0;
try{
 for(const width of [320,390,1440]) for(const mode of ['light','dark']){
  const context=await browser.newContext({viewport:{width,height:900},colorScheme:mode});
  let external=0;
  await context.route('**/*',route=>{external++;return route.abort()});
  const page=await context.newPage();
  for(const id of variants){
   await page.setContent(await readFile(resolve(fixture,id+'.html'),'utf8'));
   const hasLink=id!=='transport';
   const layout=await page.evaluate(()=>{
     const body=document.body, main=document.querySelector('main'), brand=main.firstElementChild,
       cta=main.querySelector('a'), card=getComputedStyle(main), badge=getComputedStyle(brand),
       ctaStyle=cta?getComputedStyle(cta):null;
     return { lang:document.documentElement.lang,
       body:getComputedStyle(body).backgroundColor, bg:card.backgroundColor, fg:card.color,
       brand:badge.color, ctaBg:ctaStyle?.backgroundColor, ctaFg:ctaStyle?.color,
       ctaHeight:cta?.getBoundingClientRect().height??0, link:cta?.getAttribute('href'),
       links:main.querySelectorAll('a').length, heading:main.querySelector('h1').textContent,
       overflow:document.documentElement.scrollWidth>innerWidth || main.scrollWidth>main.clientWidth,
       wraps:main.querySelector('span')?.getBoundingClientRect().height??0,
       unsafe:main.querySelectorAll('script,img,iframe,\u4e3b\u4efb').length,
       downloadable:main.querySelectorAll('[download],table').length };
   });
   const wantDark=mode==='dark';
   if(wantDark && luminance(layout.bg)>.4) badTheme++;
   assert.equal(layout.lang,'zh-CN');
   assert.match(layout.heading,/[\u3400-\u9fff]/u);
   assert.equal(layout.overflow,false,`${id}/${width}/${mode}`);
   assert.equal(layout.unsafe,0);
   assert.equal(layout.downloadable,0);
   assert.ok(contrast(layout.fg,layout.bg)>=4.5);
   assert.ok(contrast(layout.brand,layout.bg)>=4.5);
   assert.equal(layout.links, Number(hasLink));
   if(hasLink){
    assert.equal(layout.link,target);
    assert.ok(layout.ctaHeight>=44);
    assert.ok(contrast(layout.ctaFg,layout.ctaBg)>=4.5);
   }
   if(id==='decline'){
     assert.ok(layout.wraps>49);
   }
   count++;
  }
  assert.equal(external,0);
  await context.close();
 }
 assert.equal(badTheme,0);
 console.log(`PASS synthetic HTML appearances=${count} dark-light-mismatch=${badTheme} outbound=0`);
} finally { await browser.close(); }
