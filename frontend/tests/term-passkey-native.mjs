import assert from 'node:assert/strict';
import {chromium} from 'playwright';

// Test-only equivalent using the frozen R03 lifecycle contract. No API stubs.
export async function realTermPasskeyLifecycle(f) {
  f.stage('contract');
  const {origin,prefix,project,username,password}=f;
  assert.match(origin,/^https:\/\/localhost:[1-9][0-9]{0,4}$/);
  assert.match(project,/^lab-passkey-\d+-\d+-\d+$/);
  assert.match(username,/^termpasskeyfixture\d+$/);
  f.stage('disposable-db-guard');
  assert.equal(await f.assertSameDisposableProject({origin,prefix,project}),true);
  f.stage('chromium-launch');
  const browser=f.endpoint ? await chromium.connect(f.endpoint) : await chromium.launch({headless:true,chromiumSandbox:true,executablePath:f.chromiumExecutable,env:f.chromiumEnv});
  async function arm() {
    f.stage('browser-context');
    const ctx=await browser.newContext({ignoreHTTPSErrors:false,serviceWorkers:'block'});
    await ctx.route('**/*',route=>new URL(route.request().url()).origin===origin?route.continue():route.abort());
    const page=await ctx.newPage();
    f.stage('strict-document');
    const documentResponse=await page.goto(origin+prefix+'/',{timeout:15000});
    assert.equal(documentResponse.status(),200);
    f.stage('secure-webauthn-context');
    assert.equal(await page.evaluate(()=>isSecureContext && typeof PublicKeyCredential?.parseCreationOptionsFromJSON==='function' && typeof PublicKeyCredential?.parseRequestOptionsFromJSON==='function'),true);
    assert.equal(new URL(page.url()).origin,origin);
    f.stage('virtual-authenticator');
    const cdp=await ctx.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    const {authenticatorId}=await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{
      protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,
      automaticPresenceSimulation:true,isUserVerified:true}});
    const request=(path,body,method=body===undefined?'GET':'POST')=>page.evaluate(async({prefix,path,body,method})=>{
      const r=await fetch(prefix+'/api/v1'+path,{method,headers:body===undefined?{}:{'Content-Type':'application/json'},
        body:body===undefined?undefined:JSON.stringify(body)});
      return {code:r.status,body:await r.json()};
    },{prefix,path,body,method});
    const ceremony=(path,body,create=false,remember=false)=>page.evaluate(async({prefix,path,body,create,remember})=>{
      const post=(s,b)=>fetch(prefix+'/api/v1'+path+s,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)});
      const r=await post('/options',body);
      if(!r.ok) throw new Error('Unexpected options HTTP '+r.status);
      const {flow_id,publicKey}=await r.json();
      if(!flow_id || (create?publicKey?.rp?.id:publicKey?.rpId)!=='localhost') throw new Error('Fixture RP mismatch');
      const options=create?PublicKeyCredential.parseCreationOptionsFromJSON(publicKey):
        PublicKeyCredential.parseRequestOptionsFromJSON(publicKey);
      const signal=AbortSignal.timeout(12000);
      const key=create?await navigator.credentials.create({publicKey:options,signal}):
        await navigator.credentials.get({publicKey:options,signal});
      const response=await post('/verify',{flow_id,credential:key.toJSON(),...(remember?{remember_me:true}:{})});
      return {code:response.status,body:await response.json()};
    },{prefix,path,body,create,remember});
    return {ctx,request,ceremony};
  }
  const login={username,password};
  try {
    const primary=await arm(), old=await arm();
    f.stage('baseline-password');
    for(const a of [primary,old]) assert.equal((await a.request('/auth/login',login)).code,200);
    f.stage('register-old');
    const keyOld=await old.ceremony('/me/passkeys/register',{name:'Synthetic old',password},true);
    f.stage('register-current');
    const keyCurrent=await primary.ceremony('/me/passkeys/register',{name:'Synthetic current',password},true);
    assert.equal(keyOld.code,200);assert.equal(keyCurrent.code,200);
    assert.notEqual(keyOld.body.id,keyCurrent.body.id);
    f.stage('delete-old');
    assert.equal((await primary.request('/me/passkeys/'+keyOld.body.id,{password},'DELETE')).code,200);
    assert.equal((await primary.request('/me')).code,200);
    assert.deepEqual((await primary.request('/me/passkeys')).body.passkeys.map(k=>k.id),[keyCurrent.body.id]);
    f.stage('deleted-key-rejection');
    await old.ctx.clearCookies();
    assert.equal((await old.ceremony('/auth/passkey',{username})).code,401);
    const ordinary=await arm();
    // Separate normal session, genuine authentication with the surviving credential.
    f.stage('surviving-key');
    await primary.ctx.clearCookies();
    for (const [remember,seconds] of [[false,43200],[true,2592000]]) {
      assert.equal((await primary.ceremony('/auth/passkey',{username},false,remember)).code,200);
      const cookies=await primary.ctx.cookies();
      const session=cookies.find(c=>c.name.startsWith('lab_session') && c.expires>Date.now()/1000+3600);
      assert.ok(session?.secure && session.httpOnly && Math.abs(session.expires-Date.now()/1000-seconds)<30);
      assert.equal((await primary.request('/me')).code,200);
      if (!remember) assert.equal((await primary.request('/auth/logout',{})).code,200);
    }
    assert.equal((await ordinary.request('/auth/login',login)).code,200);
    assert.equal((await ordinary.request('/me')).code,200);
    await old.ctx.close();await ordinary.ctx.close();

    f.stage('expire-member');
    const expiry=await f.expireSyntheticMember(username);
    assert.match(expiry,/^\d{4}-\d\d-\d\d$/);
    assert.equal((await primary.request('/me')).code,401);
    await primary.ctx.clearCookies();
    f.stage('expired-normal-rejection');
    const before=await f.readSyntheticSessionCounts(username);
    assert.equal((await primary.ceremony('/auth/passkey',{username})).code,401);
    f.stage('restricted-passkey');
    const verified=await primary.ceremony('/account-term/passkey',{username});
    assert.equal(verified.code,200);
    assert.deepEqual(verified.body,{status:'expired',expires_on:expiry});
    const after=await f.readSyntheticSessionCounts(username);
    assert.deepEqual(after,{ordinary:before.ordinary,restricted:1});
    f.stage('restricted-route-and-cookie');
    assert.deepEqual((await primary.request('/account-term/status')).body,verified.body);
    for(const endpoint of ['/me','/me/resources','/me/applications','/admin/users'])
      assert.equal((await primary.request(endpoint)).code,401);
    const matching=(await primary.ctx.cookies()).filter(c=>c.name.endsWith('_term')&&c.path===prefix+'/api/v1/account-term');
    assert.equal(matching.length,1);assert.equal(matching[0].secure,true);
    assert.equal(matching[0].httpOnly,true);assert.equal(matching[0].sameSite,'Strict');
    const target=new Date(Date.now()+15*86400000).toISOString().slice(0,10);
    f.stage('restricted-renewal');
    const renewal=await primary.request('/account-term/renew',{expires_on:target,reason:'Synthetic term renewal'});
    assert.equal(renewal.code,200);assert.equal(renewal.body.status,'pending');
    assert.deepEqual((await primary.request('/account-term/status')).body,verified.body);
    f.stage('disabled-session-rejection');
    await f.disableSyntheticMember(username);
    assert.equal((await primary.request('/account-term/status')).code,401);
    assert.equal((await primary.ceremony('/account-term/passkey',{username})).code,401);
    f.stage('restored-restricted-login');
    await f.enableSyntheticMember(username);
    assert.equal((await primary.request('/account-term/status')).code,401);
    assert.equal((await primary.request('/account-term/login',login)).code,200);
    assert.equal((await primary.request('/me')).code,401);
  } finally {
    // Preserve the stage that failed if disposal also fails.
    try {await browser.close();} catch {f.cleanupFailed();}
  }
}
