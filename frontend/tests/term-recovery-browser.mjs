import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { resolve, extname, sep } from "node:path";
import { chromium } from "playwright";

const dist = resolve(process.env.APP_DIST || "dist");
const types = {".js":"text/javascript",".css":"text/css",".svg":"image/svg+xml",".woff2":"font/woff2"};
const server = createServer(async (req,res) => {
  try {
    const path = new URL(req.url,"http://127.0.0.1").pathname;
    const f = resolve(dist,"."+(path==="/"?"/index.html":path));
    if (!f.startsWith(dist+sep)) throw Error();
    res.writeHead(200,{"Content-Type":types[extname(f)] || "text/html; charset=utf-8"});
    res.end(await readFile(f));
  } catch {res.writeHead(404);res.end();}
});
await new Promise(r => server.listen(0,"127.0.0.1",r));
const base = "http://127.0.0.1:"+server.address().port;
let browser;
try {
  browser=await chromium.launch({headless:true, executablePath:process.env.CHROMIUM_BIN});
  for (const width of [320,390,1440]) for (const colorScheme of ["light","dark"]) {
    const page=await browser.newPage({viewport:{width,height:850},colorScheme});
    const endpoint="/api/v1/account-term";
    let active=false, count=0, outsider=0, renewed=false;
    let historyUnavailableOnce=width===390 && colorScheme==="dark";
    const previous=[
      {id:"12",status:"rejected",submitted_at:"2025-01-01T12:00:00Z",decided_at:"2025-01-02T12:00:00Z",requested_term_recorded:true,requested_expires_on:"2026-01-01",decision_term_recorded:false,decision_expires_on:null},
      {id:"11",status:"approved",submitted_at:"2024-01-01T12:00:00Z",decided_at:"2024-01-02T12:00:00Z",requested_term_recorded:true,requested_expires_on:null,decision_term_recorded:true,decision_expires_on:"2025-01-01"},
    ];
    const calls=[], errors=[];
    const testPasskey = width === 320 && colorScheme === "light";
    const entry = testPasskey ? base.replace("127.0.0.1","localhost") : base;
    const assertionChallenge = Buffer.alloc(32,7).toString("base64url");
    page.on("pageerror",e=>errors.push(e.message));
    await page.route("**/*",async route=>{
      const req=route.request(), u=new URL(req.url());
      if(u.origin!==entry){outsider++;return route.abort();}
      if(!u.pathname.startsWith("/api/v1/"))return route.continue();
      assert.equal(u.search,"");
      calls.push([req.method(),u.pathname]);
      let status=200,json={};
      if(u.pathname==="/api/v1/setup")json={initialized:true};
      else if(u.pathname===endpoint+"/status"){status=active?200:401;json={status:"expired",expires_on:"2025-01-01"};}
      else if(u.pathname===endpoint+"/renewals"){
        assert.equal(req.method(),"GET");
        assert.equal(req.postData(),null);
        if(!active){status=401;json={};}
        else if(historyUnavailableOnce){historyUnavailableOnce=false;status=503;json={error:{message:"Synthetic history read unavailable"}};}
        else {
          const pending={id:"13",status:"pending",submitted_at:"2026-01-01T12:00:00Z",decided_at:null,requested_term_recorded:true,requested_expires_on:"2027-01-01",decision_term_recorded:false,decision_expires_on:null};
          json={pending:renewed,items:renewed?[pending,...previous]:previous};
        }
      }
      else if(u.pathname===endpoint+"/passkey/options"){
        assert.equal(testPasskey,true); assert.equal(req.method(),"POST");
        json={flow_id:"synthetic-ui-flow",publicKey:{challenge:assertionChallenge,rpId:"localhost",userVerification:"required",timeout:5000}};
      } else if(u.pathname===endpoint+"/passkey/verify"){
        assert.equal(testPasskey,true); assert.equal(req.method(),"POST");
        const {flow_id,credential}=req.postDataJSON();
        assert.equal(flow_id,"synthetic-ui-flow");
        assert.equal(JSON.parse(Buffer.from(credential.response.clientDataJSON,"base64url")).challenge,assertionChallenge);
        assert(credential.response.signature);
        active=true; json={status:"expired",expires_on:"2025-01-01"};
      } else if(u.pathname===endpoint+"/login"){
        const body=req.postDataJSON();
        assert.equal(req.method(),"POST");
        assert.deepEqual(Object.keys(body).sort(),["password","username"]);
        count++;
        if(count===1)status=401;
        else {active=true;json={status:"expired",expires_on:"2025-01-01"};}
      } else if(u.pathname===endpoint+"/renew"){
        assert.equal(active,true);assert.equal(req.method(),"POST");
        assert.deepEqual(req.postDataJSON(),{expires_on:"2027-01-01",reason:"Synthetic reasons."});
        renewed=true;json={status:"pending"};
      } else if(u.pathname===endpoint+"/logout"){active=false;json={ok:true};}
      else if(u.pathname==="/api/v1/me")status=401;
      else status=404;
      await route.fulfill({status,json});
    });
    await page.goto(entry+"/#/account-term");
    const login=page.locator('form[data-term-action="login"]');
    if(testPasskey) {
      // This is a UI-routing test with intercepted product API responses. It
      // does not validate server authentication. The browser ceremony is real.
      const cdp=await page.context().newCDPSession(page);
      await cdp.send("WebAuthn.enable");
      const {authenticatorId}=await cdp.send("WebAuthn.addVirtualAuthenticator",{options:{protocol:"ctap2",transport:"internal",hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
      try {
        await page.evaluate(() => navigator.credentials.create({publicKey:{
          challenge:new Uint8Array(32).fill(11),rp:{id:"localhost",name:"Synthetic fixture"},
          user:{id:new Uint8Array([1]),name:"fixture@example.invalid",displayName:"Synthetic member"},
          pubKeyCredParams:[{alg:-7,type:"public-key"}],
          authenticatorSelection:{residentKey:"required",userVerification:"required"},
        }}).then(()=>null));
        await login.getByRole("button",{name:"使用通行密钥验证续期"}).click();
        await page.getByRole("heading",{name:"账户已到期",exact:true}).waitFor();
        assert.deepEqual(calls.filter(([,p])=>p.includes("/passkey")),[
          ["POST",endpoint+"/passkey/options"],["POST",endpoint+"/passkey/verify"]
        ]);
        assert.equal(calls.some(([,p])=>p==="/api/v1/auth/passkey/verify"||p===endpoint+"/login"),false);
      } finally {
        await cdp.send("WebAuthn.removeVirtualAuthenticator",{authenticatorId});
        await cdp.detach();
      }
    } else {
    await login.getByRole("textbox",{name:/用户名/}).fill("fixture-user");
    await login.locator('[name=password]').fill("fake-recovery-passphrase");
    await login.getByRole("button",{name:"验证账户"}).click();
    await login.getByRole("alert").waitFor();
    await login.locator('[name=password]').fill("fake-recovery-passphrase");
    await login.getByRole("button",{name:"验证账户"}).click();
    await page.getByRole("heading",{name:"账户已到期",exact:true}).waitFor();
    }
    const renewal=page.locator('form[data-term-action="renew"]');
    const history=page.locator("[data-term-history]");
    if(width===390 && colorScheme==="dark"){
      await history.getByText(/暂时无法读取本人续期记录/).waitFor();
      assert.equal(await renewal.isVisible(),true,"unconfirmed history does not invent pending status");
      await page.reload();
      await page.getByRole("heading",{name:"账户已到期",exact:true}).waitFor();
    }
    await history.getByText("已拒绝",{exact:true}).waitFor();
    await history.getByText("已通过",{exact:true}).waitFor();
    assert.equal(await history.getByText(/申请期限：不限期/).count(),1);
    assert.equal(await history.getByText(/核准期限：2025-01-01/).count(),1);
    await renewal.locator("[name=expires_on]").fill("2027-01-01");
    await renewal.locator("[name=reason]").fill("Synthetic reasons.");
    await renewal.getByRole("button",{name:"提交续期申请"}).click();
    await page.getByRole("status").filter({hasText:"续期申请已提交"}).waitFor();
    assert.equal(await renewal.count(),0);
    await history.getByText("待审批",{exact:true}).waitFor();
    // Real reload obtains authoritative pending history, not the in-memory
    // sent flag from the previous page. The existing unique-pending rule is
    // reflected in UI and all three actual statuses are visible.
    await page.reload();
    await page.getByRole("heading",{name:"账户已到期",exact:true}).waitFor();
    await history.getByText("待审批",{exact:true}).waitFor();
    await history.getByText(/已有待审批续期申请/).waitFor();
    assert.equal(await renewal.isVisible(),false);
    assert.equal(await history.getByText("已通过",{exact:true}).count(),1);
    assert.equal(await history.getByText("已拒绝",{exact:true}).count(),1);
    assert.equal(calls.filter(([m,p])=>m==="POST"&&p===endpoint+"/renew").length,1);
    assert.equal(calls.some(([,p])=>p==="/api/v1/me"||p==="/api/v1/auth/login"),false);
    assert.equal(page.url(),entry+"/#/account-term");
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
    await page.getByRole("button",{name:"退出续期",exact:true}).click();
    await page.getByRole("heading",{name:"登录资源中心",exact:true}).waitFor();
    assert.equal(await page.getByRole("link",{name:"账户到期续期",exact:true}).count(),1);
    assert.equal(outsider,0);assert.deepEqual(errors,[]);
    await page.close();
    console.log(JSON.stringify({width,colorScheme,onlyRestrictedEndpoints:true,credentialsOnlyPost:true,renewed:true,logout:true,external:0,nativePasskeyUiRouting:testPasskey}));
  }
} finally {
  await browser?.close();
  await new Promise(r=>server.close(r));
}
