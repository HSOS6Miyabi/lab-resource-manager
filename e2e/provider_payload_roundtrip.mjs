import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import process from "node:process";
import { Pool } from "pg";
import * as binary from "./management.js";

// This entry point runs only inside the labelled synthetic Compose network.
// All credentials, clients and private material below exist only in this test.
const phase = process.env.LAB_BYTEA_PHASE;
assert.ok(["before","after"].includes(phase));
assert.equal(process.env.LAB_BYTEA_FIXTURE, "project-ci-only");
const legacy = phase === "before" ? await import("./legacy_management.mjs") : null;
const impl = legacy ?? binary;
const db = new Pool({
  host:"postgres", port:5432, database:"lab_provider_bytes", user:"lab_provider",
  password:"synthetic-provider-only-5001", max:2, connectionTimeoutMillis:5000, statement_timeout:9000,
});
const port=32196, origin="http://127.0.0.1:"+port, issuer=origin+"/realms/bytea-fixture";
const key=Buffer.alloc(32,0x73), oidcId=930011, samlId=930012;
const secret="provider-bytea-synthetic-example-secret-only";
const oidc={action:"save",revision:0,protocol:"oidc",client_id:"fixture-bytea-oidc",
  callbacks:["https://oidc-bytea.example.test/callback"],enabled:true,method:"client_secret_basic",secret};
const saml={action:"save",revision:0,protocol:"saml",client_id:"fixture-bytea-saml",
  callbacks:["https://saml-bytea.example.test/acs"],enabled:true};
let server, buildIds;
async function start() {
  const app = await impl.gateway({
    db,key,issuer,seeds:[],
    portal:async (req,path) => (req.headers.cookie==="lab_session=fixture-bytea-admin" &&
      [oidcId,samlId].some(id=>path==="/admin/sso/apps/"+id+"/status")) ? {admin_id:930001} : null,
    build:clients=>{
      buildIds=clients.map(c=>c.resource_id).sort();
      return (_req,res)=>res.status(204).end();
    },
  });
  server=createServer(app);
  await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(port,"127.0.0.1",resolve);});
}
async function stop() {
  if (!server) return;
  const s=server; server=null;
  await new Promise((resolve,reject)=>s.close(e=>e?reject(e):resolve()));
}
async function request(id,body,allowed=true) {
  const res=await fetch(issuer+"/manage/"+id,{
    method:"POST",headers:{origin,"content-type":"application/json",
      cookie:allowed?"lab_session=fixture-bytea-admin":"lab_session=fixture-bytea-unprivileged"},
    body:JSON.stringify(body),signal:AbortSignal.timeout(5000),
  });
  const payload=res.headers.get("content-type")?.includes("json") ? await res.json() : (await res.text(),null);
  return {status:res.status,payload};
}
async function records(expectedType) {
  const {rows}=await db.query("SELECT resource_id,revision,payload,pg_typeof(payload)::text AS stored_type FROM provider_overrides WHERE issuer=$1 ORDER BY resource_id",[issuer]);
  assert.equal(rows.length,2);
  for(const row of rows) assert.equal(row.stored_type,expectedType);
  const digest=createHash("sha256");
  for(const row of rows) {
    const id=Number(row.resource_id), isOidc=id===oidcId;
    assert.ok(isOidc||id===samlId);
    const buffer=expectedType==="text"?Buffer.from(row.payload,"base64"):row.payload;
    assert.ok(Buffer.isBuffer(buffer));
    const aad=JSON.stringify([issuer,id,row.revision]);
    // Existing library, unchanged envelope and AAD, no production data.
    const value=impl.unseal(key,aad,row.payload);
    assert.equal(value.resource_id,id);
    assert.equal(value.enabled,true);
    if(isOidc) assert.ok(value.secret===secret);
    digest.update(String(id)+"/"+String(row.revision)+"/").update(buffer);
  }
  return digest.digest("hex");
}
try {
  const identity=await db.query("SELECT current_database() AS db, current_user AS role");
  assert.deepEqual(identity.rows,[{db:"lab_provider_bytes",role:"lab_provider"}]);
  await start();
  assert.equal((await request(oidcId,{action:"read"},false)).status,403);
  assert.equal((await request(930013,{action:"read"})).status,403);
  if(phase==="before") {
    assert.equal((await request(oidcId,oidc)).status,200);
    assert.equal((await request(samlId,saml)).status,200);
    assert.deepEqual(buildIds,[oidcId,samlId]);
    process.stdout.write(await records("text"));
  } else {
    const expected=process.env.LAB_BYTEA_BEFORE_SHA;
    assert.ok(/^[0-9a-f]{64}$/.test(expected));
    assert.equal(await records("bytea"),expected,"migration changed stored ciphertext bytes");
    assert.deepEqual(buildIds,[oidcId,samlId]);
    const read=await request(oidcId,{action:"read"});
    assert.equal(read.status,200); assert.equal(read.payload.enabled,true); assert.equal(read.payload.revision,1);
    assert.equal(read.payload.protocol,"oidc"); assert.ok(!("secret" in read.payload));
    const samlRead=await request(samlId,{action:"read"});
    assert.equal(samlRead.status,200); assert.equal(samlRead.payload.protocol,"saml"); assert.equal(samlRead.payload.enabled,true);
    assert.equal((await request(oidcId,oidc)).status,409);
    const updated=await request(oidcId,{...oidc,revision:1,secret:"",method:"client_secret_post"});
    assert.equal(updated.status,200); assert.equal(updated.payload.revision,2);
    await stop(); await start();
    const later=await request(oidcId,{action:"read"});
    assert.equal(later.payload.revision,2); assert.equal(later.payload.method,"client_secret_post");
    assert.deepEqual(buildIds,[oidcId,samlId]);
    // Copy remains gated by the synthetic authenticated admin and never logs its value.
    const copy=await request(oidcId,{action:"copy",revision:2});
    assert.equal(copy.status,200); assert.ok(copy.payload.secret===secret);
    assert.ok(await records("bytea"));
    console.log("PASS provider live fixture: native legacy TEXT, equal BYTEA ciphertext, actual manage writes and reload, unchanged enabled OIDC/SAML and scope");
  }
} finally {
  await stop(); await db.end();
}
