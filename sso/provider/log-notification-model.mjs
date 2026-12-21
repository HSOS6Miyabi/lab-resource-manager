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

// Non-product supervisor: retry connection only after actual listener end or
// a connector failure, never periodic data reads; one connection timer at most.
class ReviewSupervisor {
  constructor(writer,connector){this.writer=writer;this.connector=connector;this.state="stopped";this.stopped=true;this.attempts=0;this.losses=0;this.retryFailures=0;this.retryTimers=0;this.cancelledTimers=0;this.delay=40;this.timer=null;this.task=null;this.worker=null;this.drain=Promise.resolve();this.handlers=new Set();}
  stateTo(state){this.state=state;for(const callback of this.handlers)callback(state);}
  waitState(state){if(this.state===state)return Promise.resolve();return new Promise((resolve,reject)=>{const timeout=setTimeout(()=>{this.handlers.delete(cb);reject(Error("state wait timeout"));},3000);const cb=value=>{if(value===state){clearTimeout(timeout);this.handlers.delete(cb);resolve();}};this.handlers.add(cb);});}
  async start(){this.stopped=false;await this.launch();}
  launch(){const task=this.connectOnce();this.task=task;task.finally(()=>{if(this.task===task)this.task=null;});return task;}
  async connectOnce(){
    if(this.stopped)return;
    await this.drain;
    if(this.stopped)return;
    this.stateTo("connecting");this.attempts++;let listener;
    try{
      listener=await this.connector();
      if(this.stopped){await close(listener);return;}
      const worker=new Worker(listener,this.writer);this.worker=worker;
      listener.once("end",()=>this.lost(worker));
      listener.on("error",()=>{this.lost(worker);void close(listener).catch(()=>{});});
      await worker.start();
      if(!this.stopped&&this.worker===worker){this.delay=40;this.stateTo("healthy");}
    }catch{
      if(this.stopped)return;
      if(listener)await close(listener).catch(()=>{});
      this.retryFailures++;this.stateTo("degraded");this.schedule();
    }
  }
  lost(worker){if(this.stopped||this.worker!==worker)return;
    this.worker=null;worker.active=false;this.drain=worker.settled().catch(()=>{});this.losses++;
    this.stateTo("degraded");this.schedule();
  }
  schedule(){if(this.stopped||this.timer)return;const delay=this.delay+3;this.delay=Math.min(160,this.delay*2);this.retryTimers++;
    this.timer=setTimeout(()=>{this.timer=null;if(!this.stopped)void this.launch();},delay);
  }
  async stop(){this.stopped=true;if(this.timer){clearTimeout(this.timer);this.timer=null;this.cancelledTimers++;}
    if(this.task)await this.task;await this.drain;const worker=this.worker;this.worker=null;if(worker)await worker.stop();this.stateTo("stopped");}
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
  // Actual ordinary listener end automatically enters a visible degraded state.
  // First connector failure is deliberately injected only in this test; the
  // following successful connection and startup scan are real PostgreSQL.
  let failNext=false;
  const supervisor=new ReviewSupervisor(writer,async()=>{
    if(failNext){failNext=false;throw Error("synthetic connector temporarily unavailable");}
    return connect();
  });
  await supervisor.start();assert.equal(supervisor.state,"healthy");
  failNext=true;const lostAt=performance.now();const degraded=supervisor.waitState("degraded");
  await close(supervisor.worker.listener);await degraded;
  await submit(7,"syntheticF");
  await supervisor.waitState("healthy");await supervisor.worker.settled();
  if(supervisor.worker.delivered===0){await supervisor.worker.notice(1);await supervisor.worker.settled();}
  const reconnectMs=Math.round(performance.now()-lostAt);
  assert.equal(supervisor.losses,1);assert.equal(supervisor.retryFailures,1);
  assert.equal(supervisor.attempts,3);assert.equal(supervisor.worker.delivered,1);
  assert.ok(reconnectMs>=70&&reconnectMs<3000);
  const stableScans=supervisor.worker.scans;await sleep(250);assert.equal(supervisor.worker.scans,stableScans);
  // A second loss schedules retry; normal shutdown cancels it before it runs.
  const secondDegraded=supervisor.waitState("degraded");await close(supervisor.worker.listener);await secondDegraded;
  const attemptsBeforeStop=supervisor.attempts;await supervisor.stop();assert.equal(supervisor.state,"stopped");
  await submit(8,"syntheticG");await sleep(150);
  assert.equal(supervisor.attempts,attemptsBeforeStop);assert.equal(supervisor.cancelledTimers,1);
  const pending=await producer.query("SELECT count(*)::int n FROM prototype_notice_queue WHERE NOT processed");
  assert.equal(pending.rows[0].n,1);
  const restarted=new ReviewSupervisor(writer,connect);await restarted.start();assert.equal(restarted.worker.delivered,1);await restarted.stop();
  const finalCount=await producer.query("SELECT count(*)::int n,count(*) FILTER(WHERE processed)::int done FROM prototype_notice_queue");
  assert.deepEqual(finalCount.rows,[{n:7,done:7}]);
  console.log(JSON.stringify({scope:"non-product automatic reconnect continuation",
    actual_listener_loss_events:supervisor.losses,connector_failure_injected:supervisor.retryFailures,attempts:supervisor.attempts,
    recovery_ms:reconnectMs,idle_scans:0,scheduled_retry_cancelled:supervisor.cancelledTimers,
    retry_timers:supervisor.retryTimers,shutdown_retained_pending:1,restarted_recovered:1,committed_rows:7,processed_rows:7,
    actual_tcp_outage_or_provider_reconfiguration_verified:false}));
} finally {
  await Promise.allSettled([...clients].map(close));
  if(started)tool("pg_ctl",["-D",data,"-m","fast","-w","stop"]);
  await rm(root,{recursive:true,force:true});
}
