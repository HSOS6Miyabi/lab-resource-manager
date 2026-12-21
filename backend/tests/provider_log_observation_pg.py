"""Isolated actual Timescale provider access history delivery observation.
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
            n(0)
            normal=write("oidc",True);n(1)
            # A test-only short held transaction on this private fixture models
            # ordinary concurrent database work. No production or other session.
            p=subprocess.Popen([bins["psql"],*args(DB)],env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            try:
                p.stdin.write("BEGIN; LOCK TABLE public.resource_login_events IN SHARE MODE; SELECT 'ready';\n");p.stdin.flush()
                assert p.stdout.readline().strip()=="ready"
                with futures.ThreadPoolExecutor(max_workers=1) as ex:
                    pending=ex.submit(write,"saml",True)
                    time.sleep(.22)
                    assert not pending.done(),"controlled writer did not wait"
                    p.stdin.write("COMMIT;\n");p.stdin.flush()
                    delayed=pending.result(timeout=10)
                assert delayed>=200
            finally:
                if p.poll() is None:
                    p.stdin.close();p.wait(timeout=5)
            n(2)
            write("saml",False,rollback=True);n(2)
            resumed=write("oauth2",False);n(3)
            rows=sql(DB,"SELECT source,kind,result,count(*) FROM resource_history GROUP BY 1,2,3 ORDER BY 1,2,3")
            assert set(rows.splitlines())=={"oauth2|authentication|denied|1","oidc|issued|allowed|1","saml|issued|allowed|1"}
            assert sql(DB,"SELECT count(*) FROM audit a JOIN resource_login_events e ON e.id=a.login_event_id JOIN audit_event_keys ak ON ak.id=a.id JOIN login_event_keys lk ON lk.id=e.id WHERE a.actor_id=e.user_id AND a.occurred_at=e.occurred_at AND a.source_ip=e.source_ip") == "3"
            print(json.dumps({"source":"isolated_native_timescale","normal_ms":round(normal,2),"delayed_ms":round(delayed,2),"subsequent_ms":round(resumed,2),"normal_commit":1,"delayed_commit":1,"rollback_partial_rows":0,"subsequent_commit":1,"raw_key_audit_key_history_counts":[3,3,3,3,3],"scope":"normal synthetic SQL/trigger durability only; rollback not retried"}))
        finally:
            if (data/"postmaster.pid").exists(): call("pg_ctl","-D",data,"-m","fast","-w","stop")
if __name__=="__main__": run()
