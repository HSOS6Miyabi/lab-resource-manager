#!/usr/bin/env python3
"""Host roster SQL equivalence and plan fixture, using a new private TimescaleDB/PostgreSQL cluster only.

Run as an unprivileged user with initdb, pg_ctl and psql on PATH.
No existing database, connection string, credentials or HTTP endpoint are used.
This exercises the actual schema.sql and host_grants.sql, not full application
startup or the Linux/Windows host integrations. Timing is diagnostic, not a gate.
"""
import argparse
import json
import os
import pwd
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BEFORE = """  SELECT p.id,p.username,p.uid_number,p.gid_number,p.effective_shell,p.home_directory,u.auth_epoch
  FROM public_users p JOIN users u ON u.id=p.id
  JOIN effective_grants g ON g.user_id=p.id AND g.resource_id=$1
  WHERE p.uid_number IS NOT NULL AND p.gid_number IS NOT NULL AND p.state='active'
    AND (p.expires_on IS NULL OR p.expires_on >= (now() AT TIME ZONE 'UTC')::date)"""
AFTER = """  SELECT u.id,u.username,u.uid_number,u.gid_number,COALESCE(u.shell,s.default_shell) AS effective_shell,u.home_directory,u.auth_epoch
  FROM users u JOIN effective_grants g ON g.user_id=u.id AND g.resource_id=$1
  CROSS JOIN settings s
  WHERE s.id=1 AND u.uid_number IS NOT NULL AND u.gid_number IS NOT NULL AND u.state='active'
    AND (u.expires_on IS NULL OR u.expires_on >= (now() AT TIME ZONE 'UTC')::date)"""

def source_pair():
    candidate = (ROOT / "src/host_grants.sql").read_text()
    if candidate.count(AFTER) != 1:
        raise RuntimeError("expected exact direct-projection candidate once")
    return candidate.replace(AFTER, BEFORE), candidate

def fixture(n):
    return f"""
INSERT INTO departments(id,name) VALUES (1,'Fixture A'),(2,'Fixture B');
INSERT INTO resources(id,name,kind) VALUES (1,'Fixture host A','server'),
 (2,'Fixture host B','server'),(3,'Fixture shared host','server');
INSERT INTO resource_departments VALUES (1,1),(2,2),(3,1),(3,2);
INSERT INTO directory_groups(gid_number,name,member_uids,provenance)
VALUES (2000,'users','["fixture1","fixture2"]','imported'),
 (2001,'fixture-research','["fixture1","fixture3"]','imported'),
 (2002,'lab-g-fixture','[]','resource_group'),
 (2003,'fixture-other','[]','imported');
INSERT INTO resource_groups(id,name,department_id,posix_gid) VALUES
 (1,'Fixture shared group',1,2002),(2,'Fixture imported group',2,NULL);
INSERT INTO group_departments VALUES (1,1),(1,2),(2,2);
INSERT INTO directory_group_imports(gid_number,group_id,source_name) VALUES (2000,2,'users');
INSERT INTO group_grants(group_id,resource_id) VALUES (1,3),(2,2);
INSERT INTO users(id,username,real_name,department_id,uid_number,gid_number,
 shell,home_directory,expires_on,auth_epoch,email_verified,require_verified_email)
SELECT i,'fixture'||i,'Fixture '||i,1+(i%2),100000+i,2000+(i%2),
 CASE WHEN i%3=0 THEN '/bin/sh' END,
 CASE WHEN i%5=0 THEN '/home/fixture'||i END,
 CASE WHEN i%11=0 THEN (now() AT TIME ZONE 'UTC')::date-1
      WHEN i%7=0 THEN (now() AT TIME ZONE 'UTC')::date END,
 i%11,i%2=0,i%13=0
FROM generate_series(1,{n}) i;
INSERT INTO users(id,username,real_name,role,uid_number,gid_number)
VALUES ({n}+1,'fixtureadmin','Fixture Administrator','admin',99999,2000);
INSERT INTO user_grants(user_id,resource_id)
 SELECT id,department_id FROM users WHERE department_id IS NOT NULL;
INSERT INTO group_members SELECT id,1 FROM users WHERE department_id IS NOT NULL AND id%3=0;
INSERT INTO group_members SELECT id,2 FROM users WHERE department_id=2 AND id%4=1;
INSERT INTO ssh_keys(user_id,label,public_key)
 SELECT id,'fixture','synthetic-public-key-'||id FROM users WHERE id%5=0;
INSERT INTO ssh_keys(user_id,label,public_key)
 SELECT id,'fixture second','synthetic-public-key-second-'||id FROM users WHERE id%20=0;
INSERT INTO directory_profile_jobs(user_id,status) SELECT id,'pending'
  FROM users WHERE id%10=0 ON CONFLICT (user_id) DO NOTHING;
ANALYZE;
"""

def run(size, explain):
    before, after = source_pair()
    binaries = {name: shutil.which(name) for name in ("initdb", "pg_ctl", "psql")}
    if not all(binaries.values()):
        raise SystemExit("Native TimescaleDB/PostgreSQL tools are required")
    # Do not inherit PGHOST/PGSERVICE/PGDATABASE/PG* credentials or client settings.
    env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
    env["LC_ALL"] = "C"
    username = pwd.getpwuid(os.getuid()).pw_name
    with tempfile.TemporaryDirectory(prefix="lrm-roster-") as d:
        root = Path(d)
        data, sock = root/"data", root/"socket"
        sock.mkdir(mode=0o700)
        def call(name, *args, input=None):
            return subprocess.run([binaries[name], *map(str, args)], env=env,
                                  input=input, text=True, check=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
        call("initdb","-D",data,"-U",username,"--auth-local=peer","--auth-host=reject","--no-locale","--encoding=UTF8")
        # Unix socket in this newly created mode-0700 directory; no TCP listener.
        try:
            call("pg_ctl","-D",data,"-l",root/"server.log","-o",
                 f"-c listen_addresses='' -c unix_socket_directories={sock} -p 55432 -c shared_preload_libraries=timescaledb -c timescaledb.telemetry_level=off","-w","start")
            def sql(s):
                return call("psql","-X","-v","ON_ERROR_STOP=1","-qAt",
                            "-h",sock,"-p","55432","-U",username,"-d","postgres",input=s)
            sql("CREATE EXTENSION timescaledb;")
            assert sql((ROOT/"src/timescale_required.sql").read_text()).strip()=="t"
            # Actual baseline schema. This is intentionally independent of the running API.
            sql((ROOT/"src/schema.sql").read_text())
            sql(fixture(size))
            sql(f"""
CREATE FUNCTION fixture_before(bigint) RETURNS SETOF jsonb LANGUAGE SQL STABLE AS $q${before}$q$;
CREATE FUNCTION fixture_after(bigint) RETURNS SETOF jsonb LANGUAGE SQL STABLE AS $q${after}$q$;
""")
            for timezone in ("UTC","Asia/Tokyo","America/Los_Angeles"):
                for resource in (1,2,3):
                    out=sql(f"""
SET TIME ZONE '{timezone}';
WITH a AS MATERIALIZED (SELECT * FROM fixture_before({resource})),
 b AS MATERIALIZED (SELECT * FROM fixture_after({resource})),
 delta AS ((SELECT * FROM a EXCEPT ALL SELECT * FROM b)
 UNION ALL (SELECT * FROM b EXCEPT ALL SELECT * FROM a))
SELECT json_build_object('before',(SELECT count(*) FROM a),'after',(SELECT count(*) FROM b),
 'differences',(SELECT count(*) FROM delta),
 'same_ordered_rows',(SELECT array_agg(fixture_before ORDER BY (fixture_before->>'id')::bigint) FROM a)
 IS NOT DISTINCT FROM
 (SELECT array_agg(fixture_after ORDER BY (fixture_after->>'id')::bigint) FROM b));
""")
                    obj=json.loads(out.splitlines()[-1])
                    assert obj["before"]>0 and obj["before"]==obj["after"]
                    assert obj["differences"]==0 and obj["same_ordered_rows"],obj
                    print(size, timezone, resource, obj)
            # Ordinary directory/profile lifecycle, on this private fixture only.
            # Re-evaluate both raw queries; do not substitute cached authorization.
            def count_differences(resource):
                return int(sql(f"""
WITH a AS (SELECT * FROM fixture_before({resource})),
 b AS (SELECT * FROM fixture_after({resource}))
SELECT count(*) FROM ((SELECT * FROM a EXCEPT ALL SELECT * FROM b)
 UNION ALL (SELECT * FROM b EXCEPT ALL SELECT * FROM a)) d;
""").strip())
            sql("UPDATE settings SET default_shell='/bin/zsh' WHERE id=1;")
            assert all(count_differences(resource)==0 for resource in (1,2,3))
            assert int(sql("SELECT count(*) FROM fixture_after(1) AS r WHERE r->>'shell'='/bin/zsh';").strip())>0
            sql("UPDATE settings SET default_shell='/bin/bash' WHERE id=1;")
            # The fixture user has an ordinary direct assignment on host 1.
            assert sql("SELECT EXISTS(SELECT 1 FROM fixture_after(1) AS r WHERE r->>'id'='2');").strip()=="t"
            sql("DELETE FROM user_grants WHERE user_id=2 AND resource_id=1;")
            assert all(count_differences(resource)==0 for resource in (1,2,3))
            assert sql("SELECT EXISTS(SELECT 1 FROM fixture_after(1) AS r WHERE r->>'id'='2');").strip()=="f"
            print(size,"PASS: profile default and ordinary grant removal preserve baseline parity and fresh results")
            if explain:
                # ABBA and BAAB: compare the raw statements, not wrapper functions.
                variants={"A":before,"B":after}
                for resource in (1,2,3):
                    for order in ("ABBA","BAAB"):
                        for variant in order:
                            query=variants[variant].replace("$1",str(resource))
                            raw=sql("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query+";")
                            plan=json.loads(raw)[0]
                            print(json.dumps({"size":size,"resource":resource,"variant":variant,
                              "execution_ms":plan["Execution Time"],"plan":plan["Plan"]}))
        finally:
            # Cleans up only this fixture's private cluster, even on assertion failure.
            if (data/"postmaster.pid").exists():
                call("pg_ctl","-D",data,"-m","fast","-w","stop")

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--sizes",type=int,nargs="+",default=[100,1000,10000])
    parser.add_argument("--explain",action="store_true")
    args=parser.parse_args()
    for n in args.sizes:
        if not 100<=n<=10000:
            parser.error("fixture size must be 100..10000")
        run(n,args.explain)
