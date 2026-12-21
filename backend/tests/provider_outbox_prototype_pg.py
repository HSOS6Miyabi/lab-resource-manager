"""Non-product, synthetic PostgreSQL durable handoff contract.
No provider, auth, actual log records, network, credentials, or product tables.
"""
import json, os, pathlib, pwd, shutil, subprocess, tempfile, time
SCHEMA="""
CREATE TABLE prototype_budget(id int PRIMARY KEY CHECK(id=1), used int NOT NULL CHECK(used BETWEEN 0 AND 3), bytes int NOT NULL CHECK(bytes BETWEEN 0 AND 30));
INSERT INTO prototype_budget VALUES(1,0,0);
CREATE TABLE prototype_pending(id int PRIMARY KEY, seq bigint GENERATED ALWAYS AS IDENTITY UNIQUE, payload text NOT NULL, enqueued_at timestamptz NOT NULL DEFAULT clock_timestamp());
CREATE TABLE prototype_delivered(id int PRIMARY KEY, seq bigint UNIQUE NOT NULL, payload text NOT NULL);
CREATE FUNCTION prototype_enqueue(k int, body text) RETURNS text LANGUAGE plpgsql AS $$
DECLARE b prototype_budget; prior text;
BEGIN
 SELECT * INTO b FROM prototype_budget WHERE id=1 FOR UPDATE;
 SELECT payload INTO prior FROM prototype_delivered WHERE id=k;
 IF FOUND THEN RETURN CASE WHEN prior=body THEN 'already_delivered' ELSE 'identity_conflict' END; END IF;
 SELECT payload INTO prior FROM prototype_pending WHERE id=k;
 IF FOUND THEN RETURN CASE WHEN prior=body THEN 'already_pending' ELSE 'identity_conflict' END; END IF;
 IF b.used=3 OR b.bytes+octet_length(body)>30 THEN RETURN 'full'; END IF;
 INSERT INTO prototype_pending(id,payload) VALUES(k,body);
 UPDATE prototype_budget SET used=used+1,bytes=bytes+octet_length(body) WHERE id=1;
 RETURN 'committed_handoff';
END$$;
CREATE FUNCTION prototype_deliver_one() RETURNS int LANGUAGE plpgsql AS $$
DECLARE r prototype_pending;
BEGIN
 -- Exactly one worker in this test. No claim of multi-worker ordering.
 SELECT * INTO r FROM prototype_pending ORDER BY seq LIMIT 1 FOR UPDATE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 INSERT INTO prototype_delivered(id,seq,payload) VALUES(r.id,r.seq,r.payload);
 DELETE FROM prototype_pending WHERE id=r.id;
 -- Budget is touched at the end, not during a slow delivery.
 UPDATE prototype_budget SET used=used-1,bytes=bytes-octet_length(r.payload) WHERE id=1;
 RETURN r.id;
END$$;
"""
def run():
    bins={k:shutil.which(k) for k in ("initdb","pg_ctl","psql")}
    assert all(bins.values())
    env={k:v for k,v in os.environ.items() if not k.startswith("PG")}
    env.update(LC_ALL="C",TZ="UTC")
    user=pwd.getpwuid(os.getuid()).pw_name
    with tempfile.TemporaryDirectory(prefix="lrm-outbox-prototype-") as t:
        root=pathlib.Path(t);data=root/"data";sock=root/"sock";sock.mkdir(mode=0o700)
        def call(name,*args,input=None):
            p=subprocess.run([bins[name],*map(str,args)],env=env,input=input,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
            if p.returncode: raise RuntimeError(f"{name}: {p.stderr[-900:]}")
            return p.stdout.strip()
        args=["-X","-qAt","-v","ON_ERROR_STOP=1","-h",str(sock),"-p","55432","-U",user,"-d","postgres"]
        def sql(q):return call("psql",*args,input=q)
        def start():
            call("pg_ctl","-D",data,"-l",root/"server.log","-o",f"-c listen_addresses='' -c unix_socket_directories={sock} -p 55432 -c fsync=on -c synchronous_commit=on -c statement_timeout=3000","-w","start")
        def stop():call("pg_ctl","-D",data,"-m","fast","-w","stop")
        call("initdb","-D",data,"-U",user,"--auth-local=peer","--auth-host=reject","--no-locale","--encoding=UTF8")
        try:
            start(); assert sql("SHOW fsync; SHOW synchronous_commit;")=="on\non";sql(SCHEMA)
            def enq(k,payload):
                assert isinstance(k,int) and payload.isalnum()
                begin=time.monotonic()
                status=sql(f"SELECT prototype_enqueue({k},'{payload}');")
                return status,round((time.monotonic()-begin)*1000,2)
            assert enq(1,"snapshotA")[0]=="committed_handoff"
            assert enq(1,"snapshotA")[0]=="already_pending"
            assert enq(1,"different")[0]=="identity_conflict"
            # Producer does not wait for a worker holding the oldest item: capacity
            # is explicitly bounded and the writer's global budget update is last.
            p=subprocess.Popen([bins["psql"],*args],env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            try:
                p.stdin.write("BEGIN; SELECT id FROM prototype_pending ORDER BY seq LIMIT 1 FOR UPDATE;\n");p.stdin.flush()
                assert p.stdout.readline().strip()=="1"
                a,enqueue_ms=enq(2,"snapshotB");assert a=="committed_handoff"
                assert enq(3,"snapshotC")[0]=="committed_handoff"
                assert enq(4,"snapshotD")[0]=="full"
                p.stdin.write("ROLLBACK;\n");p.stdin.flush()
            finally:
                if p.poll() is None:p.stdin.close();p.wait(timeout=5)
            # Clean stop/start is persisted state evidence, not power-loss proof.
            stop();start()
            assert sql("SELECT count(*) FROM prototype_pending;")=="3"
            assert sql("SELECT used||':'||bytes FROM prototype_budget;")=="3:27"
            assert sql("BEGIN; SELECT prototype_deliver_one(); ROLLBACK;")=="1"
            assert sql("SELECT count(*) FROM prototype_delivered; SELECT count(*) FROM prototype_pending;")=="0\n3"
            assert sql("SELECT prototype_deliver_one();")=="1"
            assert enq(1,"snapshotA")[0]=="already_delivered"
            assert enq(1,"different")[0]=="identity_conflict"
            assert enq(5,"x"*25)[0]=="full" # byte bound even with spare slot
            assert enq(4,"snapshotD")[0]=="committed_handoff"
            assert sql("SELECT prototype_deliver_one(); SELECT prototype_deliver_one(); SELECT prototype_deliver_one();")=="2\n3\n4"
            assert sql("SELECT count(*) FROM prototype_pending; SELECT used||':'||bytes FROM prototype_budget;")=="0\n0:0"
            assert sql("SELECT string_agg(id::text||':'||payload,',' ORDER BY seq) FROM prototype_delivered;")=="1:snapshotA,2:snapshotB,3:snapshotC,4:snapshotD"
            # Bound admission lock contention, without making a false committed
            # acknowledgement. This synthetic transaction touches no product data.
            p=subprocess.Popen([bins["psql"],*args],env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            try:
                p.stdin.write("BEGIN; SELECT id FROM prototype_budget WHERE id=1 FOR UPDATE;\n");p.stdin.flush()
                assert p.stdout.readline().strip()=="1"
                before=time.monotonic()
                attempt=subprocess.run([bins["psql"],*args],env=env,text=True,input="\\set VERBOSITY verbose\nBEGIN; SET LOCAL lock_timeout='100ms'; SELECT prototype_enqueue(5,'snapshotE'); COMMIT;",stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5)
                admission_wait_ms=round((time.monotonic()-before)*1000,2)
                assert attempt.returncode!=0 and "55P03" in attempt.stderr
                assert 70 <= admission_wait_ms < 3000
                assert "committed_handoff" not in attempt.stdout
                p.stdin.write("ROLLBACK;\n");p.stdin.flush()
            finally:
                if p.poll() is None:p.stdin.close();p.wait(timeout=5)
            assert sql("SELECT count(*) FROM prototype_pending; SELECT used||':'||bytes FROM prototype_budget;")=="0\n0:0"
            # Model committed-but-not-observed acknowledgement: the original
            # result is intentionally ignored, not an actual lost TCP reply.
            enq(5,"snapshotE")
            assert enq(5,"snapshotE")[0]=="already_pending"
            query="SELECT json_build_object('pending_rows',count(*),'pending_bytes',coalesce(sum(octet_length(payload)),0),'oldest_age_ms',coalesce(greatest(0,extract(epoch FROM (clock_timestamp()-min(enqueued_at)))*1000),0)) FROM prototype_pending;"
            metrics=json.loads(sql(query))
            assert set(metrics)=={"pending_rows","pending_bytes","oldest_age_ms"}
            assert metrics["pending_rows"]==1 and metrics["pending_bytes"]==9 and metrics["oldest_age_ms"]>=0
            assert sql("SELECT prototype_deliver_one();")=="5"
            assert enq(5,"snapshotE")[0]=="already_delivered"
            drained_metrics=json.loads(sql(query))
            assert drained_metrics=={"pending_rows":0,"pending_bytes":0,"oldest_age_ms":0}
            print(json.dumps({"scope":"synthetic non-product PostgreSQL contract; clean restart only","pending_cap":3,"byte_cap":30,"producer_while_worker_holds_item_ms":enqueue_ms,"overflow_explicit":True,"byte_overflow_explicit":True,"duplicate_identity_no_extra":True,"identity_conflict":True,"restart_retained_pending":3,"rollback_partial_delivery":0,"ordered_committed":5,"pending_after_drain":0,"bounded_admission_timeout_ms":admission_wait_ms,"timed_out_admission_committed":False,"ambiguous_ack_modeled_idempotently":True,"aggregate_pending":metrics,"aggregate_drained":drained_metrics,"actual_provider_integration":False,"notification_and_crash_recovery_unverified":True}))
        finally:
            if (data/"postmaster.pid").exists():stop()
if __name__=="__main__":run()
