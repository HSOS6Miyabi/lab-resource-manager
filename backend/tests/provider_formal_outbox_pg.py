"""Isolated test-only owner projection into actual Timescale history. Not a provider implementation.
No network, real users, credentials, application authorization changes or production.
A rollback/timeout is observed as no committed row, not accepted as reliable delivery.
"""
import concurrent.futures as futures
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import tempfile
import time

ROOT=Path(__file__).resolve().parents[2]
SRC=ROOT/"backend/src"
DB="lrm_wvm_provider_log_ci"
FILES=[SRC/n for n in ("schema.sql","password_policy.sql","resource_catalog_index.sql","passkeys.sql","group_directory.sql","directory_wake.sql","posix_ids.sql","lab_admin.sql")]+[ROOT/"sso/schema.sql",SRC/"samba_sid.sql",SRC/"resource_login.sql",SRC/"log_hypertables.sql",ROOT/"services/src/api/schema.sql",ROOT/"deploy/directory_profiles.sql"]
PROVIDER=ROOT/"sso/provider/provider.sql"

def run():
    bins={n:shutil.which(n) for n in ("initdb","pg_ctl","psql")}
    assert all(bins.values())
    env={k:v for k,v in os.environ.items() if not k.startswith("PG")}
    env.update(LC_ALL="C",TZ="UTC")
    username=pwd.getpwuid(os.getuid()).pw_name
    with tempfile.TemporaryDirectory(prefix="lrm-provider-log-fixture-") as raw:
        root=Path(raw); data=root/"data"; sock=root/"sock"; sock.mkdir(mode=0o700)
        def call(name,*args,input=None,check=True):
            p=subprocess.run([bins[name],*map(str,args)],env=env,input=input,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=40)
            if check and p.returncode: raise RuntimeError(f"{name} failed: {p.stderr[-1200:]}")
            return p
        args=lambda db: ["-X","-qAt","-v","ON_ERROR_STOP=1","-h",str(sock),"-p","55432","-U",username,"-d",db]
        def sql(db,text):
            assert db in ("postgres",DB)
            return call("psql",*args(db),input=text).stdout.strip()
        call("initdb","-D",data,"-U",username,"--auth-local=peer","--auth-host=reject","--no-locale","--encoding=UTF8")
        try:
            call("pg_ctl","-D",data,"-l",root/"server.log","-o",f"-c listen_addresses='' -c unix_socket_directories={sock} -p 55432 -c shared_preload_libraries=timescaledb,pg_stat_statements -c timescaledb.telemetry_level=off -c pg_stat_statements.track=all","-w","start")
            sql("postgres","CREATE ROLE lab_app NOLOGIN; CREATE ROLE lab_provider NOLOGIN; CREATE DATABASE "+DB+" OWNER lab_app;")
            sql(DB,"CREATE EXTENSION timescaledb; CREATE EXTENSION pg_stat_statements; GRANT USAGE, CREATE ON SCHEMA public TO lab_app; GRANT USAGE ON SCHEMA public TO lab_provider;")
            assert sql(DB,(SRC/"timescale_required.sql").read_text())=="t"
            for p in FILES: sql(DB,"SET ROLE lab_app;\n"+p.read_text()+"\nRESET ROLE;")
            sql(DB,PROVIDER.read_text())
            sql(DB,"""SET ROLE lab_app;
INSERT INTO users(id,username,real_name,role,state) VALUES(99001,'synthetic_log_actor','Synthetic log actor','member','active');
INSERT INTO resources(id,name,kind,active) VALUES(99301,'Synthetic provider log','application',true);
INSERT INTO sso_imported_client(resource_id,issuer,protocol,client_id,callback_url,secret_verified)
VALUES(99301,'https://issuer.example.test/realms/lab','oidc','synthetic-log','https://rp.example.test/callback',true);
RESET ROLE;""")
            counts="""SELECT (SELECT count(*) FROM resource_login_events), (SELECT count(*) FROM login_event_keys), (SELECT count(*) FROM audit), (SELECT count(*) FROM audit_event_keys), (SELECT count(*) FROM resource_history);"""
            def n(expected):
                actual=sql(DB,counts)
                assert actual=="|".join([str(expected)]*5),actual
            def record(protocol,allowed):
                assert protocol in ("oidc","oauth2","saml") and isinstance(allowed,bool)
                return f"SELECT public.record_application_login(99301,99001,'{protocol}',{str(allowed).lower()},'192.0.2.10'::inet,'synthetic log client');"
            def write(protocol,allowed,rollback=False):
                q="SET ROLE lab_provider; BEGIN; SET LOCAL statement_timeout='5s';"+record(protocol,allowed)+("ROLLBACK;" if rollback else "COMMIT;")
                start=time.monotonic();sql(DB,q);return (time.monotonic()-start)*1000
            n(0); write("oidc",True); n(1)
            # This owner-scoped fixture table/function is NOT a provider route,
            # deployment migration, or a new production privilege.
            sql(DB,"""SET ROLE lab_app;
CREATE TABLE prototype_formal_handoff(id int PRIMARY KEY, seq bigint GENERATED ALWAYS AS IDENTITY UNIQUE, snapshot jsonb NOT NULL, formal_id bigint UNIQUE);
CREATE TABLE prototype_formal_capacity(id int PRIMARY KEY CHECK(id=1));
INSERT INTO prototype_formal_capacity VALUES(1);
CREATE FUNCTION prototype_formal_enqueue(k int, body jsonb) RETURNS text LANGUAGE plpgsql AS $$
DECLARE prior prototype_formal_handoff;
BEGIN
 PERFORM id FROM prototype_formal_capacity WHERE id=1 FOR UPDATE;
 SELECT * INTO prior FROM prototype_formal_handoff WHERE id=k;
 IF FOUND THEN
    IF prior.snapshot<>body THEN RETURN 'identity_conflict'; END IF;
    RETURN CASE WHEN prior.formal_id IS NULL THEN 'already_pending' ELSE 'already_delivered' END;
 END IF;
 IF (SELECT count(*) FROM prototype_formal_handoff WHERE formal_id IS NULL)>=2 THEN RETURN 'full'; END IF;
 INSERT INTO prototype_formal_handoff(id,snapshot) VALUES(k,body);
 RETURN 'committed_handoff';
END$$;
CREATE FUNCTION prototype_formal_deliver() RETURNS int LANGUAGE plpgsql AS $$
DECLARE item prototype_formal_handoff; event_pk bigint;
BEGIN
 SELECT * INTO item FROM prototype_formal_handoff WHERE formal_id IS NULL ORDER BY seq LIMIT 1 FOR UPDATE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 INSERT INTO public.resource_login_events(occurred_at,recorded_at,user_id,username,user_department_id,user_lab_id,
   resource_id,resource_name,resource_kind,source,kind,result,service,source_ip,client)
 SELECT x.occurred_at,x.recorded_at,x.user_id,x.username,x.user_department_id,x.user_lab_id,x.resource_id,x.resource_name,x.resource_kind,x.source,x.kind,x.result,x.service,x.source_ip,x.client
 FROM jsonb_to_record(item.snapshot) AS x(occurred_at timestamptz,recorded_at timestamptz,user_id bigint,username text,user_department_id bigint,user_lab_id bigint,resource_id bigint,resource_name text,resource_kind text,source text,kind text,result text,service text,source_ip inet,client text)
 RETURNING id INTO event_pk;
 UPDATE prototype_formal_handoff SET formal_id=event_pk WHERE id=item.id;
 RETURN item.id;
END$$;
RESET ROLE;""")
            def capture(protocol,allowed):
                assert protocol in ("oidc","saml","oauth2") and isinstance(allowed,bool)
                return sql(DB,f"""SELECT jsonb_build_object(
 'occurred_at',statement_timestamp(),'recorded_at',statement_timestamp(),
 'user_id',u.id,'username',u.username,'user_department_id',public.lab_membership(u.role,u.department_id),'user_lab_id',u.lab_id,
 'resource_id',r.id,'resource_name',r.name,'resource_kind',r.kind,'source','sso_gate','kind','authentication',
 'result','{"allowed" if allowed else "denied"}','service','{protocol}','source_ip','192.0.2.10'::inet,'client',left('synthetic log client',384))
 FROM public.resources r CROSS JOIN public.users u WHERE r.id=99301 AND u.id=99001;""")
            def enq(k,body):
                assert isinstance(k,int)
                quoted=body.replace("'","''")
                return sql(DB,f"SET ROLE lab_app; SELECT prototype_formal_enqueue({k},'{quoted}'::jsonb);")
            def deliver(rollback=False):
                return sql(DB,"SET ROLE lab_app; BEGIN; SELECT prototype_formal_deliver(); "+("ROLLBACK;" if rollback else "COMMIT;"))
            first=capture("oidc",True)
            second=capture("saml",True)
            assert enq(1,first)=="committed_handoff"
            assert enq(1,first)=="already_pending"
            assert enq(1,second)=="identity_conflict"
            assert enq(2,second)=="committed_handoff"
            third=capture("oauth2",False)
            assert enq(3,third)=="full"; n(1)
            # A normal source-profile rename after durable handoff must not
            # silently replace the original history snapshot.
            sql(DB,"SET ROLE lab_app; UPDATE users SET username='synthetic_log_actor_updated' WHERE id=99001; UPDATE resources SET name='Synthetic provider log updated' WHERE id=99301;")
            call("pg_ctl","-D",data,"-m","fast","-w","stop")
            call("pg_ctl","-D",data,"-l",root/"server.log","-o",f"-c listen_addresses='' -c unix_socket_directories={sock} -p 55432 -c shared_preload_libraries=timescaledb,pg_stat_statements -c timescaledb.telemetry_level=off -c pg_stat_statements.track=all","-w","start")
            assert sql(DB,"SELECT count(*) FROM prototype_formal_handoff WHERE formal_id IS NULL;")=="2"
            assert deliver(rollback=True)=="1";n(1)
            assert sql(DB,"SELECT count(*) FROM prototype_formal_handoff WHERE formal_id IS NULL;")=="2"
            assert deliver()=="1";n(2)
            assert enq(1,first)=="already_delivered"
            # Model retry after a failed full admission; re-capture must not
            # rewrite the already observed payload.
            assert enq(3,third)=="committed_handoff"
            assert enq(3,third)=="already_pending"
            assert deliver()=="2";n(3)
            assert deliver()=="3";n(4)
            assert enq(3,third)=="already_delivered"
            fresh=capture("oidc",False)
            assert enq(4,fresh)=="committed_handoff"
            assert deliver()=="4";n(5)
            assert sql(DB,"SELECT count(*) FROM prototype_formal_handoff WHERE formal_id IS NULL;")=="0"
            # Compare immediate old function and delayed same-event fields,
            # excluding IDs and event times which are tested per captured tuple.
            assert sql(DB,"""SELECT (to_jsonb(a)-ARRAY['id','occurred_at','recorded_at'])=(to_jsonb(b)-ARRAY['id','occurred_at','recorded_at'])
 FROM resource_login_events a CROSS JOIN resource_login_events b JOIN prototype_formal_handoff h ON h.formal_id=b.id
 WHERE a.id NOT IN (SELECT formal_id FROM prototype_formal_handoff) AND h.id=1;""")=="t"
            assert sql(DB,"""SELECT count(*) FROM prototype_formal_handoff h JOIN resource_login_events e ON e.id=h.formal_id
 JOIN audit a ON a.login_event_id=e.id JOIN login_event_keys l ON l.id=e.id JOIN audit_event_keys k ON k.id=a.id AND k.login_event_id=e.id JOIN resource_history v ON v.id=e.id
 WHERE e.event_id IS NULL AND l.event_id IS NULL AND e.occurrences=1
 AND e.occurred_at=(h.snapshot->>'occurred_at')::timestamptz AND e.recorded_at=(h.snapshot->>'recorded_at')::timestamptz
 AND a.occurred_at=e.occurred_at AND v.occurred_at=e.occurred_at
 AND a.actor_id=e.user_id AND a.source_ip=e.source_ip AND a.client=e.client
 AND v.username=e.username AND v.resource_name=e.resource_name AND v.result=e.result
 AND v.source=e.service AND v.kind=CASE WHEN e.result='allowed' THEN 'issued' ELSE 'authentication' END
 AND e.username=h.snapshot->>'username' AND e.resource_name=h.snapshot->>'resource_name';""")=="4"
            assert sql(DB,"SELECT count(*) FROM prototype_formal_handoff h JOIN resource_login_events e ON e.id=h.formal_id WHERE (h.id<4 AND e.username='synthetic_log_actor' AND e.resource_name='Synthetic provider log') OR (h.id=4 AND e.username='synthetic_log_actor_updated' AND e.resource_name='Synthetic provider log updated');")=="4"
            print(json.dumps({"source":"isolated_formal_model_timescale","immediate_original_equivalent":True,"full_explicit":True,"restart_pending":2,"rollback_partial_rows":0,"actual_raw_key_audit_key_history_counts":[5,5,5,5,5],"formal_linkage_and_snapshot_matches":4,"provider_event_id_preserved_null":True,"normal_rename_capture_preserved":True,"repeat_identity_no_extra":True,"pending_after_drain":0,"scope":"owner-only synthetic projection; not provider integration or actual lost connection proof"}))
        finally:
            if (data/"postmaster.pid").exists(): call("pg_ctl","-D",data,"-m","fast","-w","stop")
if __name__=="__main__": run()
