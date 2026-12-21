#!/usr/bin/env python3
"""Test-only comparison of TEXT and UUID event receipt representations.
Uses exact project log schema/trigger sources with two in-memory type substitutions
only on freshly created synthetic databases in a private Unix-socket cluster.
No external connection settings, real histories, application changes or migration.
The receipt ratio is a controlled variable, not a claim about production workload.
"""
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
from pathlib import Path
import pwd
import re
import shutil
import statistics
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[2]
SRC=ROOT/"backend/src"
SCHEMA=[SRC/name for name in ("schema.sql","resource_catalog_index.sql","passkeys.sql","group_directory.sql","directory_wake.sql","posix_ids.sql","lab_admin.sql")]
SCHEMA += [ROOT/"sso/schema.sql",SRC/"samba_sid.sql",SRC/"resource_login.sql",SRC/"log_hypertables.sql"]


def schema_for(layout):
    texts=[]
    for path in SCHEMA:
        text=path.read_text()
        if layout=="B" and path.name in ("resource_login.sql","log_hypertables.sql"):
            before="event_id TEXT," if path.name=="resource_login.sql" else "event_id text\n"
            after="event_id UUID," if path.name=="resource_login.sql" else "event_id uuid\n"
            assert text.count(before)==1, f"unexpected source shape: {path.name}"
            text=text.replace(before,after)
        texts.append(text)
    return "BEGIN;\n"+"\n".join(texts)+"\nCOMMIT;"


def original_receipt_fixture():
    text=(ROOT/"backend/tests/timescale_logs.sql").read_text()
    # Only the two synthetic fixture inputs change; every original invariant stays.
    for before,after in (("timescale-fixture-session","00000000000000000000000000000001"),("timescale-fixture-other-session","00000000000000000000000000000002")):
        assert before in text
        text=text.replace(before,after)
    return text


def p95(samples):
    return sorted(samples)[math.ceil(len(samples)*.95)-1]


def run():
    bins={name:shutil.which(name) for name in ("initdb","pg_ctl","psql")}
    if not all(bins.values()): raise SystemExit("Native TimescaleDB/PostgreSQL tools required")
    env={k:v for k,v in os.environ.items() if not k.startswith("PG")}
    env.update(LC_ALL="C",TZ="UTC")
    username=pwd.getpwuid(os.getuid()).pw_name
    with tempfile.TemporaryDirectory(prefix="lrm-uuid-storage-") as raw:
        root=Path(raw);data=root/"data";sock=root/"socket";sock.mkdir(mode=0o700)
        def call(name,*args,input=None):
            proc=subprocess.run([bins[name],*map(str,args)],env=env,input=input,text=True,check=False,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)
            if proc.returncode:
                # Only this disposable fixture can generate these diagnostics.
                raise RuntimeError(f"{name} failed ({proc.returncode}): {proc.stderr[-1200:]}")
            return proc.stdout
        call("initdb","-D",data,"-U",username,"--auth-local=peer","--auth-host=reject","--no-locale","--encoding=UTF8")
        try:
            call("pg_ctl","-D",data,"-l",root/"server.log","-o",f"-c listen_addresses='' -c unix_socket_directories={sock} -p 55432 -c shared_preload_libraries=timescaledb,pg_stat_statements -c timescaledb.telemetry_level=off -c pg_stat_statements.track=all","-w","start")
            def sql(db,text):
                assert db=="postgres" or re.fullmatch(r"lrm_wvm_uuid_(20|100)_[ab][12]",db)
                return call("psql","-X","-v","ON_ERROR_STOP=1","-qAt","-h",sock,"-p","55432","-U",username,"-d",db,input=text).strip()
            # A canonical stored value is strict lowercase 32 hex or NULL.
            # Historical noncanonical text (even if a UUID parser accepts it)
            # remains a blocking preflight finding; never coerce or discard it.
            bad=sql("postgres", """SELECT count(*) FROM (VALUES (NULL::text),('00000000000000000000000000000001'),('timescale-fixture-session'),('00000000-0000-0000-0000-000000000002'),('ABCDEF00000000000000000000000003')) x(event_id) WHERE event_id IS NOT NULL AND event_id !~ '^[0-9a-f]{32}$';""")
            assert bad=="3"
            assert sql("postgres","SELECT replace('00000000-0000-0000-0000-000000000001','-','')='00000000000000000000000000000001' AND replace(('00000000000000000000000000000001'::uuid)::text,'-','')='00000000000000000000000000000001';")=="t"
            try:
                sql("postgres", """BEGIN;
CREATE TABLE public.synthetic_uuid_preflight_fixture(event_id text);
INSERT INTO public.synthetic_uuid_preflight_fixture VALUES('timescale-fixture-session');
DO $$ BEGIN IF EXISTS(SELECT 1 FROM public.synthetic_uuid_preflight_fixture WHERE event_id IS NOT NULL AND event_id !~ '^[0-9a-f]{32}$') THEN RAISE EXCEPTION 'synthetic history requires explicit review'; END IF; END $$;
COMMIT;""")
            except RuntimeError as exc:
                assert "synthetic history requires explicit review" in str(exc),"unexpected preflight error"
            else: raise AssertionError("noncanonical synthetic history was not blocked")
            assert sql("postgres","SELECT to_regclass('public.synthetic_uuid_preflight_fixture') IS NULL;")=="t"
            print("PASS: canonical 32/36 input equivalent; three noncanonical synthetic historical values flagged, whole synthetic preflight transaction rolled back; no migration executed")
            for ratio in (20,100):
                observed=[]
                for layout,rep in (("A",1),("B",1),("B",2),("A",2)):
                    db=f"lrm_wvm_uuid_{ratio}_{layout.lower()}{rep}"
                    sql("postgres",f"CREATE DATABASE {db};")
                    sql(db,"CREATE EXTENSION timescaledb; CREATE EXTENSION pg_stat_statements;")
                    assert sql(db,(SRC/"timescale_required.sql").read_text())=="t"
                    sql(db,schema_for(layout))
                    expected="text" if layout=="A" else "uuid"
                    assert sql(db,"SELECT string_agg(data_type,',' ORDER BY table_name) FROM information_schema.columns WHERE table_schema='public' AND table_name IN ('resource_login_events','login_event_keys') AND column_name='event_id';")==f"{expected},{expected}"
                    sql(db,original_receipt_fixture())
                    assert sql(db,"SELECT (SELECT count(*) FROM resource_login_events)=0 AND (SELECT count(*) FROM audit)=0 AND (SELECT count(*) FROM login_event_keys)=0 AND (SELECT count(*) FROM audit_event_keys)=0;")=="t"
                    sql(db,"""INSERT INTO users(id,username,real_name,role,state,resource_log_scope_since)
SELECT 99001+i,'uuid_storage_fixture_'||i,'Synthetic Storage','member','active','2000-01-01 00:00:00Z' FROM generate_series(0,3) i;
INSERT INTO resources(id,name,kind) SELECT 99002+i,'Synthetic storage host '||i,'server' FROM generate_series(0,3) i;""")
                    sql(db,"SELECT pg_stat_statements_reset();")
                    times=[];wal=[]
                    def write_batch(batch):
                        lo=1+batch*25;hi=lo+24;lane=batch%4
                        event_expr="md5('synthetic-event-'||i::text)"+("::uuid" if layout=="B" else "")
                        query=f"""EXPLAIN (ANALYZE, BUFFERS, WAL, FORMAT JSON)
INSERT INTO resource_login_events(id,recorded_at,occurred_at,first_occurred_at,user_id,username,resource_id,resource_name,resource_kind,source,kind,result,service,source_ip,event_id,client)
SELECT 100000+i,t,t,t,{99001+lane},'uuid_storage_fixture_{lane}',{99002+lane},'Synthetic storage host {lane}','server','pam',
CASE WHEN ({ratio}=100 OR i%5=0) THEN 'session' ELSE 'authorization' END,
CASE WHEN ({ratio}=100 OR i%5=0) THEN 'success' ELSE 'allowed' END,'sshd','192.0.2.42'::inet,
CASE WHEN ({ratio}=100 OR i%5=0) THEN {event_expr} ELSE NULL END,'PAM/sshd'
FROM (SELECT i,timestamptz '2026-01-01 00:00:00Z'+i*interval '10 minutes' t FROM generate_series({lo},{hi}) i) fixture;"""
                        result=json.loads(sql(db,query))[0]
                        return result["Execution Time"],result["Plan"].get("WAL Bytes",0)
                    # Four simultaneous independent ordinary synthetic lanes;
                    # each lane's batch order is preserved between the ten waves.
                    with ThreadPoolExecutor(max_workers=4) as pool:
                        for wave in range(10):
                            for elapsed,bytes_ in pool.map(write_batch,range(wave*4,wave*4+4)):
                                times.append(elapsed);wal.append(bytes_)
                    # Only aggregate this run's top-level measured statements; do
                    # not double-count internally tracked trigger statements.
                    pgstat=json.loads(sql(db,"""SELECT jsonb_build_object('calls',coalesce(sum(calls),0),'execution_ms',coalesce(sum(total_exec_time),0),'wal_bytes',coalesce(sum(wal_bytes),0)) FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database()) AND toplevel AND query LIKE 'EXPLAIN (ANALYZE, BUFFERS, WAL, FORMAT JSON)%INSERT INTO resource_login_events%';"""))
                    if pgstat["calls"]==0:
                        pgstat=json.loads(sql(db,"""SELECT jsonb_build_object('calls',coalesce(sum(calls),0),'execution_ms',coalesce(sum(total_exec_time),0),'wal_bytes',coalesce(sum(wal_bytes),0)) FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database()) AND toplevel AND query LIKE 'INSERT INTO resource_login_events%';"""))
                    assert pgstat["calls"]==40,pgstat
                    sql(db,"ANALYZE public.resource_login_events; ANALYZE public.login_event_keys; ANALYZE public.audit; ANALYZE public.audit_event_keys;")
                    logical=json.loads(sql(db,"""SELECT jsonb_build_object(
'raw_count',(SELECT count(*) FROM resource_login_events),
'keys_count',(SELECT count(*) FROM login_event_keys),
'audit_count',(SELECT count(*) FROM audit),
'audit_keys_count',(SELECT count(*) FROM audit_event_keys),
'non_null',(SELECT count(event_id) FROM resource_login_events),
'raw',(SELECT md5(string_agg(jsonb_build_array(id,resource_id,source,replace(event_id::text,'-',''),occurred_at,recorded_at,kind,result,occurrences)::text,',' ORDER BY id)) FROM resource_login_events),
'keys',(SELECT md5(string_agg(jsonb_build_array(id,resource_id,source,replace(event_id::text,'-',''))::text,',' ORDER BY id)) FROM login_event_keys),
'audit',(SELECT md5(string_agg(jsonb_build_array(login_event_id,action,target,occurred_at)::text,',' ORDER BY login_event_id)) FROM audit),
'audit_keys',(SELECT md5(string_agg(jsonb_build_array(k.login_event_id,a.login_event_id)::text,',' ORDER BY k.login_event_id)) FROM audit_event_keys k JOIN audit a ON a.id=k.id),
'audit_key_matches',(SELECT count(*) FROM audit_event_keys k JOIN audit a ON a.id=k.id AND a.login_event_id=k.login_event_id));"""))
                    assert (logical["raw_count"],logical["keys_count"],logical["audit_count"],logical["audit_keys_count"],logical["non_null"],logical["audit_key_matches"])==(1000,1000,1000,1000,10*ratio,1000),logical
                    sizes=json.loads(sql(db,"""SELECT jsonb_build_object(
'login_key_heap',pg_relation_size('login_event_keys'),'login_key_index',pg_indexes_size('login_event_keys'),'login_key_total',pg_total_relation_size('login_event_keys'),
'audit_key_heap',pg_relation_size('audit_event_keys'),'audit_key_index',pg_indexes_size('audit_event_keys'),'audit_key_total',pg_total_relation_size('audit_event_keys'),
'login_event',(SELECT to_jsonb(x) FROM hypertable_detailed_size('resource_login_events') x),
'audit_event',(SELECT to_jsonb(x) FROM hypertable_detailed_size('audit') x),
'uuid_or_text_average',(SELECT avg(pg_column_size(event_id)) FROM resource_login_events WHERE event_id IS NOT NULL));"""))
                    # Both ordinary retention deletion and complete fixture clearing
                    # must keep the narrow registries synchronized. All destructive
                    # statements stay in this newly created synthetic DB, then roll back.
                    assert sql(db,"""BEGIN;
DELETE FROM audit WHERE id=(SELECT min(id) FROM audit);
DELETE FROM resource_login_events WHERE id=(SELECT min(id) FROM resource_login_events);
SELECT (SELECT count(*) FROM audit_event_keys)=999 AND (SELECT count(*) FROM login_event_keys)=999
 AND (SELECT count(*) FROM audit_event_keys k JOIN audit a ON a.id=k.id AND a.login_event_id=k.login_event_id)=999
 AND (SELECT count(*) FROM login_event_keys k JOIN resource_login_events e ON e.id=k.id AND e.resource_id=k.resource_id AND e.source=k.source AND e.event_id IS NOT DISTINCT FROM k.event_id)=999;
ROLLBACK;""")=="t"
                    assert sql(db,"""BEGIN; TRUNCATE public.audit,public.resource_login_events;
SELECT (SELECT count(*) FROM audit_event_keys)=0 AND (SELECT count(*) FROM login_event_keys)=0 AND (SELECT count(*) FROM audit)=0 AND (SELECT count(*) FROM resource_login_events)=0;
ROLLBACK;""")=="t"
                    assert sql(db,"SELECT (SELECT count(*) FROM audit_event_keys)=1000 AND (SELECT count(*) FROM login_event_keys)=1000;")=="t"
                    observed.append(logical)
                    print(json.dumps({"ratio_percent":ratio,"layout":layout,"rep":rep,"rows":1000,"batch_count":len(times),"concurrent_lanes":4,"pgstat":pgstat,"mean_ms":statistics.mean(times),"p95_ms":p95(times),"statement_wal_bytes":sum(wal),"size":sizes,"logical":logical,"lifecycle":"original cross-period/receipt fixture and DELETE/TRUNCATE rollback passed"},sort_keys=True),flush=True)
                assert all(item==observed[0] for item in observed[1:]),"logical row/key/receipt hashes differ"
                print(f"PASS ratio={ratio}: four ABBA arms have identical normalized logical data and original receipt semantics; timings/storage are diagnostic only",flush=True)
        finally:
            if (data/"postmaster.pid").exists(): call("pg_ctl","-D",data,"-m","fast","-w","stop")

if __name__=="__main__": run()
