#!/usr/bin/env python3
"""Test-only raw classification comparison through actual log SQL/trigger paths.
Original product sources remain untouched. Layout B adapts representation only in
fresh private Timescale fixture databases; numeric codes are test labels, not a
proposed migration/production mapping. No HTTP authentication or deployment.
"""
from concurrent.futures import ThreadPoolExecutor
import json, math, os, pwd, re, shutil, statistics, subprocess, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; SRC=ROOT/"backend/src"
TYPES={"resource_kind":["server","application"],"source":["pam","sso_gate"],"kind":["session","authentication","authorization"],"result":["success","allowed","denied"]}
FILES=[SRC/n for n in ("schema.sql","password_policy.sql","resource_catalog_index.sql","passkeys.sql","group_directory.sql","directory_wake.sql","posix_ids.sql","lab_admin.sql")]+[ROOT/"sso/schema.sql",SRC/"samba_sid.sql",SRC/"resource_login.sql",SRC/"log_hypertables.sql"]


def decode(field,alias=""):
    name=alias+field
    return "(CASE "+name+" "+" ".join(f"WHEN {i} THEN '{v}'" for i,v in enumerate(TYPES[field],1))+" END)"


def exact(text,old,new):
    assert text.count(old)==1,old
    return text.replace(old,new)


def typed_source(text):
    for name,labels in TYPES.items():
        text=exact(text,f"{name} TEXT NOT NULL CHECK ({name} IN ("+",".join(f"'{x}'" for x in labels)+"))",f"{name} integer NOT NULL CHECK ({name} IN ("+",".join(str(i) for i in range(1,len(labels)+1))+"))")
    # Preserve the original grouping's human-readable labels.
    text=exact(text,"e.resource_name,e.resource_kind,e.kind,e.result,e.service,e.source_ip,e.client,","e.resource_name,"+",".join(decode(f,"e.") for f in ("resource_kind","kind","result"))+",e.service,e.source_ip,e.client,")
    # Preserve the ordinary history-view representations and provider labels.
    text=exact(text,"resource_id,resource_name,resource_kind,\n        CASE WHEN source='sso_gate' AND service IN ('oidc','oauth2','saml') THEN service ELSE source END AS source,\n        CASE WHEN source='sso_gate' AND kind='authentication' AND result='allowed' THEN 'issued' ELSE kind END AS kind,\n        result,service,source_ip,occurrences,first_occurred_at,client", "resource_id,resource_name,"+decode("resource_kind")+" AS resource_kind,\n        CASE WHEN source='sso_gate' AND service IN ('oidc','oauth2','saml') THEN service ELSE "+decode("source")+" END AS source,\n        CASE WHEN source='sso_gate' AND kind='authentication' AND result='allowed' THEN 'issued' ELSE "+decode("kind")+" END AS kind,\n        "+decode("result")+" AS result,service,source_ip,occurrences,first_occurred_at,client")
    text=exact(text,"e.resource_id,e.resource_name,e.resource_kind,\n        e.source,e.kind,e.result,e.service,e.source_ip,p.occurrences,p.first_occurred_at,e.client", "e.resource_id,e.resource_name,"+decode("resource_kind","e.")+",\n        "+",".join(decode(f,"e.") for f in ("source","kind","result"))+",e.service,e.source_ip,p.occurrences,p.first_occurred_at,e.client")
    assert text.count("||NEW.result")==3;text=text.replace("||NEW.result","||"+decode("result","NEW."))
    # Predicates retain exactly the same categorical meaning in this test schema.
    for old,new in (("kind='session'","kind=1"),("result='success'","result=1"),("kind<>'session'","kind<>1"),("source='pam'","source=1"),("source<>'pam'","source<>1"),("source IS DISTINCT FROM 'pam'","source IS DISTINCT FROM 1"),("source='sso_gate'","source=2"),("kind='authentication'","kind=2"),("result='allowed'","result=2"),("result='denied'","result=3"),("kind='authorization'","kind=3")):
        assert old in text,old;text=text.replace(old,new)
    return text


def schema(layout):
    texts=[]
    for path in FILES:
        text=path.read_text()
        if layout=="B" and path.name=="resource_login.sql":text=typed_source(text)
        if layout=="B" and path.name=="log_hypertables.sql":text=exact(text,"source text NOT NULL, event_id text","source integer NOT NULL, event_id text")
        texts.append(text)
    # Test-only ordinary raw representation for comparing full underlying rows.
    tablecols="id,recorded_at,occurred_at,first_occurred_at,user_id,username,user_department_id,user_lab_id,resource_id,resource_name"
    tablecols+=","+",".join(f"{decode(f)} AS {f}" if layout=="B" else f for f in TYPES)
    tablecols+=",service,source_ip,event_id,occurrences,client"
    texts.append(f"CREATE VIEW fixture_raw_readable AS SELECT {tablecols} FROM resource_login_events;")
    keysource=decode("source")+" AS source" if layout=="B" else "source"
    texts.append(f"CREATE VIEW fixture_keys_readable AS SELECT id,resource_id,{keysource},event_id FROM login_event_keys;")
    return "BEGIN;\n"+"\n".join(texts)+"\nCOMMIT;"


def existing_fixture(name,layout):
    text=(ROOT/"backend/tests"/name).read_text()
    if layout=="B":
        # Only positional classification inputs in existing synthetic event rows.
        n=0
        for labels,values in (("server,pam,session,success","1,1,1,1"),("server,pam,authorization,allowed","1,1,3,2")):
            pattern=r"\s*,\s*".join(re.escape("'"+x+"'") for x in labels.split(','))
            text,count=re.subn(pattern,values,text);n+=count
        assert n>0,name
        if name=="timescale_logs.sql":
            assert text.count("source='pam'")==2;text=text.replace("source='pam'","source=1")
    return text


def code(layout,field,value):return str(TYPES[field].index(value)+1) if layout=="B" else "'"+value+"'"


def insert_query(layout,batch):
    lo=batch*25+1;hi=lo+24;lane=batch%4; pam=lane<2
    c=lambda f,v:code(layout,f,v)
    if pam:
        kind=f"CASE WHEN i%5=0 THEN {c('kind','session')} ELSE {c('kind','authorization')} END"
        result=f"CASE WHEN i%5=0 THEN {c('result','success')} ELSE {c('result','allowed')} END"
        receipt="CASE WHEN i%5=0 THEN md5('synthetic-event-'||i) END"
        source,resource,service=c('source','pam'),c('resource_kind','server'),"'sshd'"
    else:
        kind=f"CASE WHEN i%2=0 THEN {c('kind','authentication')} ELSE {c('kind','authorization')} END"
        result=f"CASE WHEN i%2=0 THEN {c('result','allowed')} ELSE {c('result','denied')} END"
        receipt="NULL";source,resource,service=c('source','sso_gate'),c('resource_kind','application'),"'oidc'"
    return f"""EXPLAIN (ANALYZE, BUFFERS, WAL, FORMAT JSON)
INSERT INTO resource_login_events(id,recorded_at,occurred_at,first_occurred_at,user_id,username,user_department_id,user_lab_id,resource_id,resource_name,resource_kind,source,kind,result,service,source_ip,event_id,client)
SELECT 100000+i,t,t,t,{99001+lane},'synthetic_log_{lane}',{99100+lane},{99200+lane},{99300+lane},'Synthetic log resource {lane}',{resource},{source},{kind},{result},{service},'192.0.2.42'::inet,{receipt},'synthetic-client'
FROM (SELECT i,timestamptz '2026-01-01 00:00:00Z'+i*interval '10 minutes' t FROM generate_series({lo},{hi}) i) fixture;"""


def update_query(batch):
    lo=batch*25+1;hi=lo+24
    return f"""EXPLAIN (ANALYZE, BUFFERS, WAL, FORMAT JSON)
UPDATE resource_login_events SET occurrences=occurrences+1,occurred_at=occurred_at+interval '1 second' WHERE id BETWEEN {100000+lo} AND {100000+hi} AND event_id IS NULL;"""


def historical_queries():
    for lane in range(4):
        for off in (0,2,4):
            yield f"""SELECT id,occurred_at,occurrences,source,kind,result,source_ip FROM resource_history WHERE user_id={99001+lane} AND occurred_at>=timestamptz '2026-01-01 00:00:00+00' AND occurred_at<=timestamptz '2026-01-08 00:00:00+00' AND source_ip='192.0.2.42'::inet AND kind IN ('session','authorization','issued') AND result IN ('success','allowed') ORDER BY occurred_at DESC,id DESC LIMIT 25 OFFSET {off};"""


def run():
    bins={n:shutil.which(n) for n in ("initdb","pg_ctl","psql")};assert all(bins.values()),"Native TimescaleDB tools required"
    env={k:v for k,v in os.environ.items() if not k.startswith("PG")};env.update(LC_ALL="C",TZ="UTC")
    username=pwd.getpwuid(os.getuid()).pw_name
    with tempfile.TemporaryDirectory(prefix="lrm-log-types-full-") as raw:
        root=Path(raw);data=root/"data";sock=root/"socket";sock.mkdir(mode=0o700)
        def call(name,*args,input=None):
            proc=subprocess.run([bins[name],*map(str,args)],env=env,input=input,text=True,check=False,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)
            if proc.returncode:raise RuntimeError(f"{name} failed ({proc.returncode}): {proc.stderr[-1400:]}")
            return proc.stdout
        call("initdb","-D",data,"-U",username,"--auth-local=peer","--auth-host=reject","--no-locale","--encoding=UTF8")
        try:
            call("pg_ctl","-D",data,"-l",root/"server.log","-o",f"-c listen_addresses='' -c unix_socket_directories={sock} -p 55432 -c shared_preload_libraries=timescaledb,pg_stat_statements -c timescaledb.telemetry_level=off -c pg_stat_statements.track=all","-w","start")
            def sql(db,text):
                assert db=="postgres" or re.fullmatch(r"lrm_wvm_logfull_[ab][12]",db)
                return call("psql","-X","-v","ON_ERROR_STOP=1","-qAt","-h",sock,"-p","55432","-U",username,"-d",db,input=text).strip()
            comparisons=[];history_pages=[]
            for layout,rep in (("A",1),("B",1),("B",2),("A",2)):
                db=f"lrm_wvm_logfull_{layout.lower()}{rep}";sql("postgres",f"CREATE DATABASE {db};");sql(db,"CREATE EXTENSION timescaledb; CREATE EXTENSION pg_stat_statements;");assert sql(db,(SRC/"timescale_required.sql").read_text())=="t"
                sql(db,schema(layout));sql(db,existing_fixture("timescale_logs.sql",layout));phases=sql(db,existing_fixture("pam_scope_revisions.sql",layout));assert 'bulk healthy and stale pairs' in phases and 'multi-pair update' in phases
                sql(db,"""INSERT INTO departments(id,name) SELECT 99100+i,'Synthetic department '||i FROM generate_series(0,3) i;
INSERT INTO labs(id,name,department_id) SELECT 99200+i,'Synthetic lab '||i,99100+i FROM generate_series(0,3) i;
INSERT INTO users(id,username,real_name,role,state,department_id,lab_id,resource_log_scope_since) SELECT 99001+i,'synthetic_log_'||i,'Synthetic log','member','active',99100+i,99200+i,'2000-01-01 00:00:00Z' FROM generate_series(0,3) i;
INSERT INTO resources(id,name,kind) SELECT 99300+i,'Synthetic log resource '||i,CASE WHEN i<2 THEN 'server' ELSE 'application' END FROM generate_series(0,3) i;
INSERT INTO resource_departments(resource_id,department_id,resource_log_associated_since) SELECT 99300+i,99100+i,'2000-01-01 00:00:00Z' FROM generate_series(0,3) i;""")
                sql(db,existing_fixture("pam_rollups.sql",layout));assert sql(db,"SELECT (SELECT count(*) FROM resource_login_events)=0 AND (SELECT count(*) FROM audit)=0 AND (SELECT count(*) FROM login_event_keys)=0 AND (SELECT count(*) FROM audit_event_keys)=0;")=="t"
                def measure(query_fn,prefix):
                    sql(db,"SELECT pg_stat_statements_reset();");times=[];wal=[]
                    def batch(i):
                        x=json.loads(sql(db,query_fn(i)))[0];return x["Execution Time"],x["Plan"].get("WAL Bytes",0)
                    with ThreadPoolExecutor(max_workers=4) as pool:
                        for wave in range(10):
                            for elapsed,bytes_ in pool.map(batch,range(wave*4,wave*4+4)):times.append(elapsed);wal.append(bytes_)
                    pgstat=json.loads(sql(db,f"""SELECT jsonb_build_object('calls',coalesce(sum(calls),0),'execution_ms',coalesce(sum(total_exec_time),0),'wal_bytes',coalesce(sum(wal_bytes),0)) FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database()) AND toplevel AND query LIKE 'EXPLAIN (ANALYZE, BUFFERS, WAL, FORMAT JSON)%{prefix}%';"""))
                    if pgstat["calls"]==0:pgstat=json.loads(sql(db,f"""SELECT jsonb_build_object('calls',coalesce(sum(calls),0),'execution_ms',coalesce(sum(total_exec_time),0),'wal_bytes',coalesce(sum(wal_bytes),0)) FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database()) AND toplevel AND query LIKE '{prefix}%';"""))
                    assert pgstat["calls"]==40,pgstat
                    return {"batches":40,"mean_ms":statistics.mean(times),"p95_ms":sorted(times)[math.ceil(len(times)*.95)-1],"statement_wal_bytes":sum(wal),"pgstat":pgstat}
                writes=measure(lambda i:insert_query(layout,i),"INSERT INTO resource_login_events");updates=measure(update_query,"UPDATE resource_login_events")
                assert sql(db,"SELECT NOT EXISTS ((SELECT id,resource_id,user_id,occurred_at,first_occurred_at,occurrences FROM pam_activity EXCEPT ALL SELECT id,resource_id,user_id,occurred_at,first_occurred_at,occurrences FROM pam_recomputed) UNION ALL (SELECT id,resource_id,user_id,occurred_at,first_occurred_at,occurrences FROM pam_recomputed EXCEPT ALL SELECT id,resource_id,user_id,occurred_at,first_occurred_at,occurrences FROM pam_activity));")=="t"
                logical=json.loads(sql(db,"""SELECT jsonb_build_object('raw_rows',(SELECT count(*) FROM fixture_raw_readable),'audit_rows',(SELECT count(*) FROM audit),'key_rows',(SELECT count(*) FROM fixture_keys_readable),'audit_keys',(SELECT count(*) FROM audit_event_keys),'raw',(SELECT md5(string_agg(to_jsonb(x)::text,',' ORDER BY id)) FROM fixture_raw_readable x),'keys',(SELECT md5(string_agg(to_jsonb(x)::text,',' ORDER BY id)) FROM fixture_keys_readable x),'history',(SELECT md5(string_agg(to_jsonb(x)::text,',' ORDER BY id)) FROM resource_history x),'rollup',(SELECT md5(string_agg(to_jsonb(x)::text,',' ORDER BY id)) FROM pam_activity x),'audit',(SELECT md5(string_agg(jsonb_build_array(a.login_event_id,h.occurred_at,h.actor_id,h.action,h.target,h.department_id,h.occurrences,h.first_occurred_at,h.source_ip,h.client)::text,',' ORDER BY a.login_event_id)) FROM audit_history h JOIN audit a ON a.id=h.id));"""))
                assert (logical["raw_rows"],logical["audit_rows"],logical["key_rows"],logical["audit_keys"])==(1000,1000,1000,1000),logical
                comparisons.append(logical)
                sizes=json.loads(sql(db,"""SELECT jsonb_build_object('raw',(SELECT to_jsonb(x) FROM hypertable_detailed_size('resource_login_events') x),'audit',(SELECT to_jsonb(x) FROM hypertable_detailed_size('audit') x),'login_key_heap',pg_relation_size('login_event_keys'),'login_key_index',pg_indexes_size('login_event_keys'),'login_key_total',pg_total_relation_size('login_event_keys'),'audit_key_total',pg_total_relation_size('audit_event_keys'),'rollup_total',pg_total_relation_size('pam_rollups'));"""))
                pages=[];read_times=[]
                for q in historical_queries():
                    pages.append(sql(db,q));plan=json.loads(sql(db,"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+q))[0];read_times.append(plan["Execution Time"])
                history_pages.append(pages)
                print(json.dumps({"layout":layout,"rep":rep,"rows":1000,"concurrent_lanes":4,"writes":writes,"updates":updates,"history_page_queries":len(pages),"history_mean_ms":statistics.mean(read_times),"history_p95_ms":sorted(read_times)[math.ceil(len(read_times)*.95)-1],"logical":logical,"size":sizes,"original_receipt_rollup_scope_fixtures":"passed"},sort_keys=True),flush=True)
            assert all(x==comparisons[0] for x in comparisons[1:]),"logical database representations differ"
            assert all(x==history_pages[0] for x in history_pages[1:]),"ordinary history page differs"
            print("PASS: exact original receipt, rollup, scope fixtures and four ABBA full-path representations/history pages equal; no product migration or authorization claim",flush=True)
        finally:
            if (data/"postmaster.pid").exists():call("pg_ctl","-D",data,"-m","fast","-w","stop")
if __name__=="__main__":run()
