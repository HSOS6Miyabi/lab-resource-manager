import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import { randomBytes } from "node:crypto";
import { createHash } from "node:crypto";
import { Pool } from "pg";
import * as legacy from "./legacy_management.mjs";
import * as binary from "./management.js";

assert.equal(process.env.LAB_BYTEA_FIXTURE,"project-ci-only");
const opts={host:"postgres",port:5432,database:"lab_provider_bytes",user:"lab_provider",
  password:"synthetic-provider-only-5001",max:1,connectionTimeoutMillis:5000,statement_timeout:12000};
const issuer="https://provider-bytea-size.example.test", key=Buffer.alloc(32,0x47);
const fixture=Array.from({length:320},(_,i)=>{
  const id=i+1, callbackCount=i%40===0?28:i%10===0?16:i%3===0?4:1;
  return {resource_id:id,enabled:true,revision:1,client_id:"fixture-payload-"+id,protocol:"oidc",
    method:"client_secret_basic", secret:randomBytes(32).toString("base64url"),
    callbacks:Array.from({length:callbackCount},(_,k)=>{
      const piece=createHash("sha256").update("native-bytea-test:"+id+":"+k).digest("hex");
      return "https://payload-"+(id%13)+".example.test/cb/"+piece.slice(0,12+(i%53));
    })};
});
const charts=[["provider_bytes_a1",false],["provider_bytes_b1",true],["provider_bytes_b2",true],["provider_bytes_a2",false]];
const aad=(id,revision)=>JSON.stringify([issuer,id,revision]);
function percentile(values,ratio) {
  const sorted=values.slice().sort((a,b)=>a-b);
  return +sorted[Math.ceil(sorted.length*ratio)-1].toFixed(4);
}
async function database(action) {
  const db=new Pool(opts);
  try {
    const identity=await db.query("SELECT current_database() AS db, current_user AS role");
    assert.deepEqual(identity.rows,[{db:"lab_provider_bytes",role:"lab_provider"}]);
    await action(db);
  } finally {await db.end();}
}
for(const [schema,compact] of charts) await database(async db=>{
  const model=compact?binary:legacy, type=compact?"bytea":"text";
  // Identical native shape and initial synthetic data in each dedicated
  // schema. Matching PK/FK, issuer, SQL selection and optimistic revision;
  // the BYTEA shape check intentionally matches the migration.
  await db.query("CREATE TABLE "+schema+".resources(id bigint PRIMARY KEY)");
  await db.query("INSERT INTO "+schema+".resources SELECT generate_series(1,320)");
  await db.query("CREATE TABLE "+schema+".provider_overrides(resource_id bigint PRIMARY KEY REFERENCES "+schema+
    ".resources(id) ON DELETE CASCADE, issuer text NOT NULL, revision integer NOT NULL, payload "+type+
    " NOT NULL"+(compact?", CONSTRAINT provider_overrides_payload_shape CHECK(octet_length(payload)>=28)":"")+")");
  for(const d of fixture) {
    const i=d.resource_id;
    const payload=model.seal(key,aad(i,1),d);
    await db.query("INSERT INTO "+schema+".provider_overrides VALUES($1,$2,$3,$4)",[i,issuer,1,payload]);
  }
  await db.query("VACUUM (ANALYZE) "+schema+".provider_overrides");
  const measure=await db.query("SELECT pg_relation_size(c.oid) AS heap,pg_indexes_size(c.oid) AS index_size,"+
    "pg_total_relation_size(c.reltoastrelid) AS toast,pg_total_relation_size(c.oid) AS total"+
    " FROM pg_catalog.pg_class c WHERE c.oid=$1::regclass",[schema+".provider_overrides"]);
  const sizes=Object.fromEntries(Object.entries(measure.rows[0]).map(([k,v])=>[k,Number(v)]));
  console.log("PROVIDER_BYTES_NATIVE_SIZE",JSON.stringify({schema,type,rows:fixture.length,...sizes}));
});
for(const [schema,compact] of charts) await database(async db=>{
  const model=compact?binary:legacy;
  const read="SELECT resource_id,revision,payload FROM "+schema+".provider_overrides WHERE issuer=$1";
  const save="INSERT INTO "+schema+".provider_overrides(resource_id,issuer,revision,payload) VALUES($1,$2,$3,$4)"+
    " ON CONFLICT(resource_id) DO UPDATE SET revision=excluded.revision,payload=excluded.payload"+
    " WHERE provider_overrides.revision=excluded.revision-1 AND provider_overrides.issuer=excluded.issuer";
  const readTimes=[], writeTimes=[];
  for(let i=0;i<120;i++) {
    let time=performance.now();
    const snapshot=await db.query({name:"provider-config-list",text:read,values:[issuer]});
    assert.equal(snapshot.rows.length,fixture.length);
    for(const row of snapshot.rows) {
      const id=Number(row.resource_id), plain=model.unseal(key,aad(id,row.revision),row.payload);
      assert.equal(plain.resource_id,id); assert.equal(plain.revision,row.revision);
    }
    readTimes.push(performance.now()-time);

    const version=i+2,d={...fixture[0],revision:version};
    time=performance.now();
    const payload=model.seal(key,aad(d.resource_id,version),d);
    assert.equal((await db.query({name:"provider-config-save",text:save,values:[d.resource_id,issuer,version,payload]})).rowCount,1);
    writeTimes.push(performance.now()-time);
  }
  const take=all=>({firstMs:+all[0].toFixed(4),warmCount:all.length-20,p50:percentile(all.slice(20),0.5),p95:percentile(all.slice(20),0.95)});
  console.log("PROVIDER_BYTES_NATIVE_ABBA",JSON.stringify({schema,type:compact?"bytea":"text",listReadAndOpen:take(readTimes),sealAndSave:take(writeTimes)}));
});
