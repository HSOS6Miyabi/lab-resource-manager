// Non-product synthetic durable notification/acknowledgement contract.
// No provider, auth, real account, production network or credential.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, mkdir, rm } from "node:fs/promises";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import pg from "pg";

const root=await mkdtemp(join(tmpdir(),"lrm-notify-proto-"));
const data=join(root,"data"), socket=join(root,"sock");
await mkdir(socket,{mode:0o700});
const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith("PG")));
const user=userInfo().username;
function tool(name,args){execFileSync(name,args,{env,stdio:"pipe",timeout:30000});}
const config={host:socket,port:55432,user,database:"postgres",connectionTimeoutMillis:2000,statement_timeout:5000};
let started=false;
const clients=new Set();
async function connect(){const c=new pg.Client(config);await c.connect();clients.add(c);return c;}
async function close(c){if(clients.has(c)){clients.delete(c);await c.end();}}
const channel="lrm_log_fixture_wake";
class Worker{
  constructor(listener,writer){this.listener=listener;this.writer=writer;this.scans=0;this.notices=0;this.delivered=0;this.dirty=false;this.active=false;this.task=null;this.waiters=[];this.failure=null;
    listener.on("notification",message=>{
      if(message.channel!==channel||message.payload!==""){this.failure=Error("unexpected notification channel/payload");return;}
      this.notices++;for(const f of this.waiters.splice(0))f();
      this.request();
    });
  }
  request(){this.dirty=true;if(!this.active||this.task)return;
    this.task=(async()=>{while(this.active&&this.dirty){this.dirty=false;this.scans++;
      const result=await this.writer.query("WITH next AS (SELECT id FROM prototype_notice_queue WHERE NOT processed ORDER BY id LIMIT 2) UPDATE prototype_notice_queue q SET processed=true FROM next n WHERE q.id=n.id RETURNING q.id");
      this.delivered+=result.rowCount;if(result.rowCount===2)this.dirty=true;
    }})().catch(e=>{this.failure=e;}).finally(()=>{this.task=null;if(this.active&&this.dirty&&!this.failure)this.request();});
  }
  async settled(){while(this.task)await this.task;if(this.failure)throw this.failure;}
  async notice(n){
    if(this.notices>=n)return;
    await Promise.race([new Promise(resolve=>this.waiters.push(resolve)),sleep(2000).then(()=>{throw Error("notification timed out");})]);
    assert.ok(this.notices>=n);
  }
  async start(afterSubscribe=async()=>{}){await this.listener.query("LISTEN lrm_log_fixture_wake");
    await afterSubscribe();this.active=true;this.request();await this.settled();}
  async stop(){this.active=false;await this.settled();await close(this.listener);}
}
try{
  tool("initdb",["-D",data,"-U",user,"--auth-local=peer","--auth-host=reject","--no-locale","--encoding=UTF8"]);
  tool("pg_ctl",["-D",data,"-l",join(root,"server.log"),"-o",`-c listen_addresses='' -c unix_socket_directories=${socket} -p 55432 -c fsync=on -c synchronous_commit=on`,"-w","start"]);started=true;
  const producer=await connect(), writer=await connect();
  await producer.query("CREATE TABLE prototype_notice_queue(id integer PRIMARY KEY,payload text NOT NULL,processed boolean NOT NULL DEFAULT false)");
  async function submit(id,payload,rollback=false){
    await producer.query("BEGIN");
    try{
      const result=await producer.query("INSERT INTO prototype_notice_queue(id,payload) VALUES($1,$2) ON CONFLICT DO NOTHING RETURNING id",[id,payload]);
      if(result.rowCount){await producer.query("SELECT pg_notify('lrm_log_fixture_wake','')");}
      else {const previous=await producer.query("SELECT payload FROM prototype_notice_queue WHERE id=$1",[id]);assert.equal(previous.rows[0].payload,payload);}
      await producer.query(rollback?"ROLLBACK":"COMMIT");
      return result.rowCount;
    }catch(error){await producer.query("ROLLBACK");throw error;}
  }
  let w=new Worker(await connect(),writer);
  await w.start(()=>submit(1,"syntheticA"));await w.notice(1);await w.settled();
  assert.equal(w.delivered,1);
  const idleScans=w.scans;await sleep(300);assert.equal(w.scans,idleScans);
  const notices=w.notices;await submit(2,"rollbackOnly",true);await sleep(150);
  assert.equal(w.notices,notices);assert.equal(w.scans,idleScans);
  await w.stop();
  await submit(3,"syntheticB");await submit(4,"syntheticC");assert.equal(w.scans,idleScans);
  w=new Worker(await connect(),writer);await w.start();assert.equal(w.delivered,2);
  // Real client disconnect AFTER independent observation of a committed row,
  // before this test request receives its final acknowledgement. The query
  // includes a purely synthetic bounded delay after commit.
  const uncertain=await connect();const before=w.notices;
  const result=uncertain.query("BEGIN; INSERT INTO prototype_notice_queue(id,payload) VALUES(5,'syntheticD'); SELECT pg_notify('lrm_log_fixture_wake',''); COMMIT; SELECT pg_sleep(1);")
    .then(()=>true,()=>false);
  await w.notice(before+1);await close(uncertain);
  assert.equal(await result,false,"expected unconfirmed client completion");
  assert.equal(await submit(5,"syntheticD"),0);
  await w.settled();
  assert.equal(w.delivered,3);
  const idleAfter=w.scans;await sleep(300);assert.equal(w.scans,idleAfter);
  await w.stop();
  await submit(6,"syntheticE");assert.equal(w.scans,idleAfter);
  w=new Worker(await connect(),writer);await w.start();assert.equal(w.delivered,1);
  await w.stop();
  const actual=await producer.query("SELECT count(*)::int n,count(*) FILTER(WHERE processed)::int done FROM prototype_notice_queue");
  assert.deepEqual(actual.rows,[{n:5,done:5}]);
  console.log(JSON.stringify({scope:"non-product private Unix-socket PostgreSQL notification model",
    startup_race_delivered:1,idle_scans:0,rollback_notifications:0,reconnect_recovered:2,
    committed_client_ack_unconfirmed:true,same_identity_replay_added:0,
    stop_retained_pending:1,committed_rows:5,processed_rows:5,
    provider_integration:false,tcp_outage_or_power_loss_proved:false}));
} finally {
  await Promise.allSettled([...clients].map(close));
  if(started)tool("pg_ctl",["-D",data,"-m","fast","-w","stop"]);
  await rm(root,{recursive:true,force:true});
}
