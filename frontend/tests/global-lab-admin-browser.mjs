// Actual frontend with isolated loopback synthetic API only.
import assert from "node:assert/strict";
import {fileURLToPath} from "node:url";
import {createServer} from "vite";
import {chromium} from "playwright";
const server=await createServer({root:fileURLToPath(new URL("..",import.meta.url)),configFile:false,logLevel:"error",optimizeDeps:{noDiscovery:true,include:[]},server:{host:"127.0.0.1",port:0,hmr:false}});
let browser;
try {
 await server.listen();
 const base="http://127.0.0.1:"+server.httpServer.address().port;
 browser=await chromium.launch({headless:true,executablePath:process.env.CHROMIUM_BIN});
 for(const width of [390,1440]){
  const page=await browser.newPage({viewport:{width,height:850},serviceWorkers:"block"});
  page.setDefaultTimeout(8000);
  const errors=[],unexpected=[],writes=[];
  const actor={id:1,role:"admin",username:"fixture_admin",real_name:"合成管理员",state:"active",department_id:null};
  const member={id:21,role:"member",username:"fixture_member",real_name:"启用成员",state:"active",department_id:7,lab_id:11,expires_on:null,email:"member@example.test",can_edit:true};
  const users=[member,{...member,id:22,real_name:"停用成员",state:"disabled"},{...member,id:23,real_name:"未分组成员",lab_id:null},{...member,id:24,real_name:"停用课题组成员",lab_id:12},{...member,id:25,real_name:"其他部门课题组成员",lab_id:13},{...member,id:26,real_name:"已有课题组管理员",role:"lab_admin"}];
  const labs=[{id:11,department_id:7,name:"启用课题组",active:true},{id:12,department_id:7,name:"停用课题组",active:false},{id:13,department_id:8,name:"其他部门课题组",active:true}];
  page.on("pageerror",e=>errors.push(e.message));
  await page.route("**/*",async r=>{
   const req=r.request(),url=new URL(req.url());
   if(url.origin!==base){unexpected.push(url.origin);return r.abort();}
   if(!url.pathname.startsWith("/api/v1/"))return r.continue();
   const path=url.pathname.slice("/api/v1".length),method=req.method();
   const items=arr=>({items:arr,total:arr.length,page:Number(url.searchParams.get("page")||1),page_size:Number(url.searchParams.get("page_size")||25)});
   let body=items([]),status=200;
   if(path==="/setup")body={initialized:true};
   else if(path==="/me")body=actor;
   else if(path==="/me/options")body={avatar_policy:"none",shells:["/bin/bash"],default_shell:"/bin/bash"};
   else if(path==="/admin/users"&&method==="GET")body=items(users);
   else if(path==="/admin/labs")body=items(labs);
   else if(path==="/admin/departments")body=items([{id:7,name:"合成部门"},{id:8,name:"另一部门"}]);
   else if(/^\/admin\/users\/\d+$/.test(path)&&method==="GET")body=users.find(u=>u.id===Number(path.split("/").at(-1)));
   else if(path.endsWith("/directory")||path.endsWith("/avatar")){status=404;body={error:{message:"合成无目录或头像"}};}
   else if(path.endsWith("/password-policy"))body={policy_authority:"local",password_force_change:false,password_age_override_days:null,password_change_required:false};
   else if(path==="/admin/users/21/lab-administrator"&&method==="PUT"){writes.push([path,method,req.postDataJSON()]);member.role="lab_admin";body={ok:true};}
   else if(method!=="GET"){unexpected.push([method,path]);status=404;}
   await r.fulfill({status,json:body});
  });
  await page.goto(base);
  await page.waitForURL("**/#/profile");
  await page.goto(base+"/#/admin/users");
  const dialog=page.getByRole("dialog");
  const open=async name=>{
   await page.locator("tr").filter({hasText:name}).getByRole("button",{name:"编辑",exact:true}).click();
   await dialog.getByRole("heading",{name:"编辑用户"}).waitFor();
   await dialog.locator("select[name=role]").waitFor();
  };
  for(const name of users.slice(1).map(u=>u.real_name)){
   await open(name);
   assert.equal(await dialog.getByRole("button",{name:"设为课题组管理员",exact:true}).count(),0,name);
   await page.keyboard.press("Escape");await dialog.waitFor({state:"hidden"});
  }
  await open(member.real_name);
  assert.equal(await dialog.locator("select[name=role]").inputValue(),"member");
  await dialog.getByRole("button",{name:"设为课题组管理员",exact:true}).click();
  await dialog.getByRole("button",{name:"确认授予",exact:true}).click();
  await page.getByRole("status").filter({hasText:"课题组管理员角色已更新"}).waitFor();
  assert.deepEqual(writes,[["/admin/users/21/lab-administrator","PUT",{enabled:true}]]);
  assert.deepEqual(unexpected,[]);assert.deepEqual(errors,[]);
  await page.close();
  console.log("PASS global quick action at "+width+"px (five ineligible hidden; exact one existing PUT; role dropdown retained)");
 }
}finally{await browser?.close();await server.close();}
