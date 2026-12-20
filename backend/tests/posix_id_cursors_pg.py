"""Run native PostgreSQL app-schema POSIX cursor acceptance in a disposable loopback cluster."""
import argparse
import concurrent.futures
import contextlib
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile

MAX = 2_000_000_000

@contextlib.contextmanager
def owned_workspace():
    parent = Path(tempfile.gettempdir()).resolve(strict=True)
    work = Path(tempfile.mkdtemp(prefix="lrm-posix-native-", dir=parent)).resolve(strict=True)
    if work.parent != parent or not work.name.startswith("lrm-posix-native-"):
        raise RuntimeError("wrong disposable directory")
    marker = work / ".fixture-owner"
    value = secrets.token_hex(12)
    marker.write_text(value, encoding="ascii")
    try:
        yield work
    finally:
        if (not (work / "data" / "postmaster.pid").exists()
                and work.resolve() == work and work.parent == parent
                and marker.is_file() and marker.read_text(encoding="ascii") == value):
            shutil.rmtree(work)

def run(args):
    root = Path(args.input).resolve(strict=True)
    bins = Path(args.pg_bin).resolve(strict=True)
    exe = ".exe" if os.name == "nt" else ""
    name = "posixfixture"
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PG")}
    env["PGCLIENTENCODING"] = "UTF8"

    def tool(cmd):
        return str(bins / (cmd + exe))

    with owned_workspace() as work:
        data = work / "data"
        pwfile = work / "pg-setup.txt"
        password = secrets.token_urlsafe(32)
        pwfile.write_text(password + "\n", encoding="ascii")
        env["PGPASSWORD"] = password
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        marker = secrets.token_hex(12)

        def command(arguments, **kw):
            return subprocess.run(arguments, input=kw.pop("input", None), env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  timeout=kw.pop("timeout", 12), **kw)
        def must(result, stage, reveal=False):
            if result.returncode:
                msg = result.stderr.decode("utf-8", "replace")[-1400:] if reveal else ""
                raise RuntimeError(f"{stage}: PostgreSQL exit {result.returncode} {msg}")
            return result.stdout.decode("utf-8", "strict").strip()
        init = [tool("initdb"), "-D", str(data), "-U", name, "--pwfile", str(pwfile),
                "-A", "scram-sha-256", "--no-locale", "-E", "UTF8"]
        if args.pg_share:
            init.extend(["-L", str(Path(args.pg_share).resolve(strict=True))])
        must(command(init, timeout=25), "init isolated database")
        pwfile.unlink()
        log = work / "postgres.log"
        pidfile = data / "postmaster.pid"

        def ours():
            if not pidfile.is_file():
                return False
            rows = pidfile.read_text(encoding="utf-8").splitlines()
            return (len(rows) > 3 and int(rows[0]) > 1
                    and Path(rows[1]).resolve() == data.resolve() and rows[3] == str(port))

        config = f"-h 127.0.0.1 -p {port} -c lab.synthetic_marker={marker}"
        with (work / "controller.log").open("wb") as ctrl:
            try:
                status = subprocess.run(
                    [tool("pg_ctl"), "start", "-w", "-t", "15", "-D", str(data),
                     "-l", str(log), "-o", config], env=env, stdin=subprocess.DEVNULL,
                    stdout=ctrl, stderr=ctrl, timeout=22).returncode
                if status or not ours():
                    raise RuntimeError("isolated PostgreSQL did not start or ownership mismatched")

                def query(sql, expect_error=False):
                    call = [tool("psql"), "-h", "127.0.0.1", "-p", str(port),
                            "-U", name, "-d", "postgres", "-X", "-qAt",
                            "-v", "ON_ERROR_STOP=1"]
                    result = command(call, input=sql.encode("utf-8"))
                    if expect_error:
                        assert result.returncode != 0, "expected rejected SQL but transaction succeeded"
                        return result.stderr.decode("utf-8", "replace")
                    return must(result, "fixture SQL", reveal=True)

                assert query(
                    "SELECT host(inet_server_addr()) || ':' || inet_server_port()"
                    " || ':' || current_setting('lab.synthetic_marker');"
                ) == f"127.0.0.1:{port}:{marker}"
                assert query("SELECT to_regclass('public.users') IS NULL;") == "t"
                print("PostgreSQL isolated major " + query("SHOW server_version;").split()[0])
                pre = (root / "schema.sql").read_text(encoding="utf-8")
                pre += "\n" + (root / "group_directory.sql").read_text(encoding="utf-8")
                pre += "\n" + (root / "lab_admin.sql").read_text(encoding="utf-8")
                migrate = (root / "posix_ids.sql").read_text(encoding="utf-8")
                query("BEGIN;\n" + pre + "\nCOMMIT;")
                query("""INSERT INTO directory_groups(gid_number,name)
                              VALUES (23000,'imported-group'),(32000,'lab-u-35000'),(3500000000,'historic-high-group');
                         INSERT INTO users(username,real_name,uid_number,gid_number,state,migrated)
                              VALUES ('legacy-import','imported fixture',21000,23000,'active',true),
                                     ('deleted-member','retired fixture',21001,23001,'deleted',false),
                                     ('historic-high','historic beyond NSS ceiling',3000000000,3500000000,'active',true);
                         SELECT nextval('lab_uid_numbers') FROM generate_series(1,3);""")
                snapshot = query("SELECT username||':'||uid_number||':'||gid_number||':'||state FROM users ORDER BY id;")
                query("BEGIN;\n" + migrate + "\nCOMMIT;")
                assert query("SELECT next_uid||':'||next_gid FROM read_lab_posix_cursors();") == "1000003:1000003"
                assert query("SELECT username||':'||uid_number||':'||gid_number||':'||state FROM users ORDER BY id;") == snapshot
                assert query("SELECT last_value FROM lab_uid_numbers;") == "1000002"
                assert query("SELECT count(*) FROM lab_posix_used_numbers WHERE number IN (3000000000,3500000000);") == "2"
                print("PASS upgrade preserves legacy counters and imported/deleted rows")

                def endpoints(uid, gid):
                    return query(f"SELECT coalesce(next_uid::text,'-')||':'||coalesce(next_gid::text,'-') FROM set_lab_posix_cursors({uid},{gid});")
                def read():
                    return query("SELECT coalesce(next_uid::text,'-')||':'||coalesce(next_gid::text,'-') FROM read_lab_posix_cursors();")
                assert endpoints(21000, 23000) == "21002:23002"
                assert endpoints(65534, 35000) == "65535:35001"
                assert endpoints(1000001, 1000002) == "1000003:1000003"
                assert endpoints(24000, 25000) == "24000:25000"
                query("BEGIN;\n" + migrate + "\nCOMMIT;")
                assert read() == "24000:25000"
                print("PASS set skips occupied, retired, reserved, legacy range and private-name collisions; reapply stable")

                query("""INSERT INTO applications(kind,snapshot,status)
                              VALUES ('new','{"email":"wait@example.test"}','pending'),
                                     ('new','{"email":"no@example.test"}','pending');
                         UPDATE applications SET status='rejected' WHERE snapshot->>'email'='no@example.test';
                         INSERT INTO applications(kind,snapshot,owner_id,status)
                              SELECT 'renewal','{}',id,'pending' FROM users WHERE username='legacy-import';
                         UPDATE applications SET status='approved' WHERE kind='renewal';""")
                assert read() == "24000:25000"
                print("PASS pending/rejected applications and renewal-only rows do not allocate")

                def create(username, shared=False, rollback=False, failure=False):
                    if shared:
                        body = f"""INSERT INTO users(username,real_name,uid_number,gid_number)
                                   VALUES ('{username}','synthetic test',allocate_lab_posix_number('uid'),23000)
                                   RETURNING uid_number||':'||gid_number;"""
                    else:
                        body = f"""WITH n AS MATERIALIZED (
                                        SELECT allocate_lab_posix_number('uid') AS uid,
                                               allocate_lab_posix_number('gid') AS gid
                                   ), g AS (
                                        INSERT INTO directory_groups(gid_number,name,provenance)
                                        SELECT gid,'lab-u-'||gid,'portal' FROM n RETURNING gid_number
                                   )
                                   INSERT INTO users(username,real_name,uid_number,gid_number)
                                   SELECT '{username}','synthetic test',n.uid,g.gid_number FROM n JOIN g ON n.gid=g.gid_number
                                   RETURNING uid_number||':'||gid_number;"""
                    return query("BEGIN;\n" + body + ("\nROLLBACK;" if rollback else "\nCOMMIT;"), failure)

                assert create("rollback", rollback=True) == "24000:25000"
                assert read() == "24000:25000"
                assert "users_username_key" in create("legacy-import", failure=True)
                assert read() == "24000:25000"
                assert create("private-new") == "24000:25000"
                assert read() == "24001:25001"
                assert create("reuses-imported-group", shared=True) == "24001:23000"
                assert read() == "24002:25001"
                query("""INSERT INTO resource_groups(name) VALUES ('ordinary fixture ACL');
                         INSERT INTO directory_groups(gid_number,name) VALUES (25001,'before-auto');
                         INSERT INTO users(username,real_name,uid_number,gid_number)
                         VALUES ('before-auto','manual fixture',24002,23000);""")
                assert query("SELECT posix_gid IS NULL FROM resource_groups WHERE name='ordinary fixture ACL';") == "t"
                assert read() == "24003:25002"
                print("PASS true rollback, late uniqueness failure, private UID/GID consumption, imported GID reuse and intervening assignment")

                with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
                    actual = set(executor.map(create, [f"worker-{i}" for i in range(16)]))
                assert actual == {f"{24003+i}:{25002+i}" for i in range(16)}
                assert read() == "24019:25018"
                print("PASS 16 concurrent allocations did not duplicate, skip or cross UID/GID")

                query("UPDATE users SET uid_number=41000,gid_number=23000 WHERE username='private-new';"
                      "DELETE FROM directory_groups WHERE gid_number=25000;")
                assert endpoints(24000, 25000) == "24019:25018"
                assert "invalid POSIX cursor" in query(f"SELECT * FROM set_lab_posix_cursors({MAX+1},{MAX});", True)
                assert "invalid POSIX cursor" in query(f"SELECT * FROM set_lab_posix_cursors({MAX},{MAX+1});", True)
                assert read() == "24019:25018"
                assert endpoints(MAX, MAX) == f"{MAX}:{MAX}"
                assert create("terminal-user") == f"{MAX}:{MAX}"
                assert read() == "-:-"
                assert endpoints(60000, MAX) == "60000:-"
                assert read() == "-:-"
                assert endpoints(60000, 60000) == "60000:60000"
                assert create("same-number-different-namespaces") == "60000:60000"
                assert query("SELECT uid_number||':'||gid_number FROM users WHERE username='historic-high';") == "3000000000:3500000000"
                print("PASS 2B native ceiling, hard rejection above it, preserved high imports and atomic exhaustion")
            finally:
                if ours():
                    stop = subprocess.run([tool("pg_ctl"), "stop", "-w", "-m", "fast",
                                           "-t", "12", "-D", str(data)], env=env,
                                          stdin=subprocess.DEVNULL, stdout=ctrl,
                                          stderr=ctrl, timeout=18)
                    if stop.returncode or pidfile.exists():
                        raise RuntimeError("isolated PostgreSQL did not stop; preserving " + str(work))
    print("PASS fixture process stopped; no production connection")

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--pg-bin", required=True)
    ap.add_argument("--pg-share")
    ap.add_argument("--input", required=True)
    run(ap.parse_args())
