#!/usr/bin/env python3
"""Test-only raw log classification storage microbenchmark on real TimescaleDB.
Uses current raw event shape and relevant indexes, but explicitly no application
triggers, auth, receipt handling, or product migration. UUID/event_id remains text
in both arms to isolate classification type effects. Numeric codes are synthetic
measurement labels, not a proposed persistent assignment or compatibility map.
"""
from concurrent.futures import ThreadPoolExecutor
import json, math, os, pwd, re, shutil, statistics, subprocess, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
SOURCE=ROOT/"backend/src/resource_login.sql"
TYPES={"resource_kind":["server","application"],"source":["pam","sso_gate"],"kind":["session","authentication","authorization"],"result":["success","allowed","denied"]}


def case_decode(name):
    return "CASE "+name+" "+" ".join(f"WHEN {i} THEN '{value}'" for i,value in enumerate(TYPES[name],1))+" END"


def schema(layout):
    raw=SOURCE.read_text()
    table=re.search(r"^CREATE TABLE IF NOT EXISTS resource_login_events \(\n.*?\n\);",raw,re.M|re.S).group().replace("resource_login_events","fixture_events")
    if layout=="B":
        for name,labels in TYPES.items():
            old=f"{name} TEXT NOT NULL CHECK ({name} IN ("+",".join(f"'{x}'" for x in labels)+"))"
            new=f"{name} integer NOT NULL CHECK ({name} IN ("+",".join(str(i) for i in range(1,len(labels)+1))+"))"
            assert table.count(old)==1,old;table=table.replace(old,new)
        for old,new in (("kind='session'","kind=1"),("result='success'","result=1"),("kind<>'session'","kind<>1"),("source='pam'","source=1")):
            assert old in table;table=table.replace(old,new)
    extensions=[]
    for col in ("occurrences","first_occurred_at","client"):
        stmt=re.search(rf"^ALTER TABLE resource_login_events ADD COLUMN IF NOT EXISTS {col}\b[^;]+;",raw,re.M).group()
        extensions.append(stmt.replace("resource_login_events","fixture_events"))
    extensions += ["ALTER TABLE fixture_events DROP CONSTRAINT fixture_events_pkey, ADD COLUMN recorded_at timestamptz NOT NULL DEFAULT statement_timestamp();", "ALTER TABLE fixture_events ADD PRIMARY KEY(id,recorded_at);"]
    indexes=[]
    for name in ("resource_login_by_time","resource_login_by_user","resource_login_by_department","resource_login_by_lab","pam_recent","pam_pair"):
        stmt=re.search(rf"^CREATE INDEX IF NOT EXISTS {name}\b[^;]+;",raw,re.M|re.S).group().replace("resource_login_events","fixture_events")
        if layout=="B":stmt=stmt.replace("source='pam'","source=1")
        indexes.append(stmt)
    fields="id,recorded_at,occurred_at,first_occurred_at,user_id,username,user_department_id,user_lab_id,resource_id,resource_name"
    fields+=","+",".join(f"{case_decode(x)} AS {x}" if layout=="B" else x for x in TYPES)
    fields+=",service,source_ip,event_id,occurrences,client"
    return "\n".join([table]+extensions+indexes+["SELECT create_hypertable('public.fixture_events',by_range('recorded_at',interval '7 days'));",f"CREATE VIEW fixture_events_readable AS SELECT {fields} FROM fixture_events;"])


def query(layout,batch):
    lo=batch*250+1;hi=lo+249;lane=batch%4
    code={name:{x:str(i) if layout=="B" else f"'{x}'" for i,x in enumerate(vals,1)} for name,vals in TYPES.items()}
    return f"""EXPLAIN (ANALYZE,BUFFERS,WAL,FORMAT JSON)
INSERT INTO fixture_events(id,recorded_at,occurred_at,first_occurred_at,user_id,username,user_department_id,user_lab_id,resource_id,resource_name,resource_kind,source,kind,result,service,source_ip,event_id,occurrences,client)
SELECT i,t,t,t,{1+lane},'synthetic_user_{lane}',1,1,{100+lane},'Synthetic resource {lane}',
CASE WHEN i%5=0 OR i%2=0 THEN {code['resource_kind']['server']} ELSE {code['resource_kind']['application']} END,
CASE WHEN i%5=0 OR i%2=0 THEN {code['source']['pam']} ELSE {code['source']['sso_gate']} END,
CASE WHEN i%5=0 THEN {code['kind']['session']} WHEN i%3=0 THEN {code['kind']['authentication']} ELSE {code['kind']['authorization']} END,
CASE WHEN i%5=0 THEN {code['result']['success']} WHEN i%3=0 THEN {code['result']['denied']} ELSE {code['result']['allowed']} END,
CASE WHEN i%5=0 OR i%2=0 THEN 'sshd' ELSE 'oidc' END,'192.0.2.42'::inet,CASE WHEN i%5=0 THEN md5('synthetic-'||i) END,1,'synthetic-client-'||(i%7)
FROM (SELECT i,timestamptz '2026-01-01 00:00:00Z'+i*interval '1 minute' t FROM generate_series({lo},{hi}) i) fixture;"""


def run():
    bins={name:shutil.which(name) for name in ("initdb","pg_ctl","psql")};assert all(bins.values()),"Native TimescaleDB tools required"
    env={k:v for k,v in os.environ.items() if not k.startswith("PG")};env.update(LC_ALL="C",TZ="UTC")
    username=pwd.getpwuid(os.getuid()).pw_name
    with tempfile.TemporaryDirectory(prefix="lrm-log-types-") as raw:
        root=Path(raw);data=root/"data";sock=root/"socket";sock.mkdir(mode=0o700)
        def call(name,*args,input=None):
            proc=subprocess.run([bins[name],*map(str,args)],env=env,input=input,text=True,check=False,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)
            if proc.returncode:raise RuntimeError(f"{name} failed ({proc.returncode}): {proc.stderr[-1200:]}")
            return proc.stdout
        call("initdb","-D",data,"-U",username,"--auth-local=peer","--auth-host=reject","--no-locale","--encoding=UTF8")
        try:
            call("pg_ctl","-D",data,"-l",root/"server.log","-o",f"-c listen_addresses='' -c unix_socket_directories={sock} -p 55432 -c shared_preload_libraries=timescaledb,pg_stat_statements -c timescaledb.telemetry_level=off -c pg_stat_statements.track=all","-w","start")
            def sql(db,text):
                assert db=="postgres" or re.fullmatch(r"lrm_wvm_logtypes_[ab][12]",db)
                return call("psql","-X","-v","ON_ERROR_STOP=1","-qAt","-h",sock,"-p","55432","-U",username,"-d",db,input=text).strip()
            comparable=[]
            for layout,rep in (("A",1),("B",1),("B",2),("A",2)):
                db=f"lrm_wvm_logtypes_{layout.lower()}{rep}";sql("postgres",f"CREATE DATABASE {db};")
                sql(db,"CREATE EXTENSION timescaledb; CREATE EXTENSION pg_stat_statements;");assert sql(db,(ROOT/"backend/src/timescale_required.sql").read_text())=="t"
                sql(db,schema(layout));sql(db,"SELECT pg_stat_statements_reset();")
                times=[];wal=[]
                def batch_write(batch):
                    x=json.loads(sql(db,query(layout,batch)))[0];return x["Execution Time"],x["Plan"].get("WAL Bytes",0)
                with ThreadPoolExecutor(max_workers=4) as pool:
                    for wave in range(10):
                        for elapsed,bytes_ in pool.map(batch_write,range(wave*4,wave*4+4)):times.append(elapsed);wal.append(bytes_)
                pgstat=json.loads(sql(db,"""SELECT jsonb_build_object('calls',coalesce(sum(calls),0),'execution_ms',coalesce(sum(total_exec_time),0),'wal_bytes',coalesce(sum(wal_bytes),0)) FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database()) AND toplevel AND query LIKE 'EXPLAIN (ANALYZE,BUFFERS,WAL,FORMAT JSON)%INSERT INTO fixture_events%';"""))
                if pgstat["calls"]==0:pgstat=json.loads(sql(db,"""SELECT jsonb_build_object('calls',coalesce(sum(calls),0),'execution_ms',coalesce(sum(total_exec_time),0),'wal_bytes',coalesce(sum(wal_bytes),0)) FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database()) AND toplevel AND query LIKE 'INSERT INTO fixture_events%';"""))
                assert pgstat["calls"]==40,pgstat
                logical=json.loads(sql(db,"""SELECT jsonb_build_object('rows',count(*),'digest',md5(string_agg(to_jsonb(r)::text,',' ORDER BY id)),'never_unknown',count(*) FILTER(WHERE resource_kind IS NULL OR source IS NULL OR kind IS NULL OR result IS NULL)) FROM fixture_events_readable r;"""));assert logical["rows"]==10000 and logical["never_unknown"]==0
                comparable.append(logical)
                sizes=json.loads(sql(db,"""SELECT jsonb_build_object('hypertable',(SELECT to_jsonb(x) FROM hypertable_detailed_size('fixture_events') x),'datum',(SELECT jsonb_build_object('resource_kind',avg(pg_column_size(resource_kind)),'source',avg(pg_column_size(source)),'kind',avg(pg_column_size(kind)),'result',avg(pg_column_size(result))) FROM fixture_events));"""))
                counts=json.loads(sql(db,"""SELECT jsonb_agg(jsonb_build_array(resource_kind,source,kind,result,n) ORDER BY resource_kind,source,kind,result) FROM (SELECT resource_kind,source,kind,result,count(*) n FROM fixture_events_readable GROUP BY 1,2,3,4) d;"""))
                print(json.dumps({"layout":layout,"rep":rep,"rows":10000,"concurrent_lanes":4,"batches":40,"mean_ms":statistics.mean(times),"p95_ms":sorted(times)[math.ceil(len(times)*.95)-1],"statement_wal_bytes":sum(wal),"pgstat":pgstat,"size":sizes,"logical":logical,"category_counts":counts,"scope":"storage microbenchmark, no app triggers"},sort_keys=True),flush=True)
            assert all(x==comparable[0] for x in comparable[1:]),"ordinary readable projection differs across layouts"
            print("PASS: four ABBA raw event storage arms have identical ordinary readable rows; no application migration or authorization claim",flush=True)
        finally:
            if (data/"postmaster.pid").exists():call("pg_ctl","-D",data,"-m","fast","-w","stop")
if __name__=="__main__":run()
