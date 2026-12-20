#!/usr/bin/env python3
"""Real HTTP + PostgreSQL coverage for Samba namespace settings; no production Samba changes."""
import concurrent.futures
from contextlib import contextmanager
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request

from core_e2e import Client

ROUTE = "/admin/system/samba-sid"


def main():
    connection = urllib.parse.urlsplit(os.environ["DATABASE_URL"])
    assert os.environ.get("LAB_E2E_EPHEMERAL") == "1" and connection.hostname == "127.0.0.1"
    pg_env = dict(os.environ, PGHOST=connection.hostname, PGPORT=str(connection.port), PGUSER=connection.username,
                  PGPASSWORD=urllib.parse.unquote(connection.password), PGDATABASE=connection.path[1:])
    pg = os.environ.get("LAB_TEST_PSQL", "psql")

    def sql(statement, expect_success=True):
        proc = subprocess.run([pg, "-XqAt", "-v", "ON_ERROR_STOP=1", "-c", statement],
                              env=pg_env, capture_output=True, text=True)
        assert (proc.returncode==0)==expect_success, proc.stderr
        return proc.stdout.strip()

    token = secrets.token_hex(32)
    pw = secrets.token_urlsafe(18) + "aB3!"
    with tempfile.TemporaryDirectory(prefix="lab-samba-sid-") as temp:
        path = Path(temp)
        key = path / "master"
        key.write_bytes(os.urandom(32))
        key.chmod(0o600)

        @contextmanager
        def app():
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            base = f"http://127.0.0.1:{port}"
            env = dict(os.environ, LAB_BOOTSTRAP_TOKEN=token, LAB_COOKIE_SECURE="false",
                       PUBLIC_ORIGIN=base, BIND_ADDR=f"127.0.0.1:{port}",
                       LAB_MASTER_KEY_FILE=str(key), LAB_STORAGE_ROOT=str(path / "blobs"))
            with (path / "server.log").open("w+") as log:
                proc = subprocess.Popen([sys.argv[1]], env=env, stdout=log, stderr=log)
                try:
                    for _ in range(160):
                        if proc.poll() is not None:
                            log.seek(0)
                            raise AssertionError(log.read(2500))
                        try:
                            with urllib.request.urlopen(base + "/healthz", timeout=1) as response:
                                assert response.status == 200
                            break
                        except OSError:
                            time.sleep(.1)
                    else:
                        raise AssertionError("Local API failed readiness")
                    yield base
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=8)

        def login(root, username="sidadmin"):
            client = Client(root)
            client.call("POST", "/auth/login", {"username":username, "password":pw})
            return client

        with app() as root:
            admin = Client(root)
            admin.call("POST","/setup",dict(bootstrap_token=token, username="sidadmin",password=pw,
                       real_name="Synthetic SID Admin", email="admin@example.invalid"))
            admin = login(root)
            default = admin.call("GET",ROUTE)
            assert not default["locked"]
            assert re.fullmatch(r"S-1-5-21-(\d+)-(\d+)-(\d+)", default["prefix"], re.ASCII)
            assert all(0<int(component)<=4294967295 for component in default["prefix"].split("-")[4:])
            assert sql("SELECT count(*) FROM samba_sid_profile") == "1"
            Client(root).call("GET",ROUTE,code=401)
            dep=admin.call("POST","/admin/departments",{"name":"SID Scope"})["id"]
            for username, role in [("siddep","department_admin"),("sidmember","member")]:
                admin.call("POST","/admin/users",dict(username=username,password=pw,real_name=username,
                           email=username+"@example.invalid",department_id=dep,role=role))
                an_actor=login(root, username)
                an_actor.call("GET",ROUTE,code=403)
                an_actor.call("PUT",ROUTE,{"prefix":"S-1-5-21-1-2-3"},403)
            sql("INSERT INTO users(username,real_name,uid_number,gid_number,migrated,directory_managed) "
                "VALUES('sidimported','Imported UID fixture',905000,905000,true,true)")
            imported_before=sql("SELECT to_jsonb(u) FROM users u WHERE username='sidimported'")
            requested="S-1-5-21-4294967295-4294967294-4294967293"
            for bad in ["S-1-5-21-0-0-0","S-1-5-21-1-2-4294967296","S-1-5-21-1-2-3-2000",
                        "S-1-5-21-1-2-3\n"," S-1-5-21-1-2-3","S-1-5-21-01-2-3",
                        "S-1-5-21-1-+2-3","S-1-5-21-1-２-3","s-1-5-21-1-2-3"]:
                admin.call("PUT",ROUTE,{"prefix":bad},422)
            admin.call("PUT",ROUTE,{"prefix":requested,"locked":False},422)
            admin.call("PUT",ROUTE,{"prefix":requested},403,{"Origin":"https://different.example.invalid"})
            assert admin.call("GET",ROUTE)==default
            assert sql("SELECT pin_samba_sid_prefix('S-1-5-21-1-2-3')")=="f"
            assert admin.call("PUT",ROUTE,{"prefix":requested})=={"prefix":requested,"locked":False}
            assert admin.call("PUT",ROUTE,{"prefix":requested})=={"prefix":requested,"locked":False}
            assert sql("SELECT count(*) FROM audit_actions_readable WHERE action='system.samba_sid.updated'")=="1"
            assert sql("SELECT to_jsonb(u) FROM users u WHERE username='sidimported'")==imported_before
            sql("UPDATE samba_sid_profile SET prefix=E'S-1-5-21-1-2-3\\n' WHERE id=1",False)
            print("PASS: generated singleton stored in PG, global-only read/edit, exact unsigned bounds, no partial/invalid writes, idempotent update, imported identity preserved.")

        with app() as root:
            admin=login(root)
            assert admin.call("GET",ROUTE)=={"prefix":requested,"locked":False}
            inherited=login(root)
            gate=threading.Barrier(2)
            later="S-1-5-21-0-237-812"

            def pin():
                gate.wait(timeout=8)
                return sql(f"SELECT pin_samba_sid_prefix('{requested}')")

            def edit():
                gate.wait(timeout=8)
                try:
                    return inherited.call("PUT",ROUTE,{"prefix":later})
                except AssertionError as error:
                    assert error.args[0][3]==409, error
                    return None

            with concurrent.futures.ThreadPoolExecutor() as pool:
                p=pool.submit(pin)
                e=pool.submit(edit)
                pinned, changed=p.result(),e.result()
            expected = requested if pinned=="t" else later
            assert (pinned=="t")==(changed is None)
            if pinned=="f":
                assert sql(f"SELECT pin_samba_sid_prefix('{expected}')")=="t"
            data={"prefix":expected,"locked":True}
            assert admin.call("GET",ROUTE)==data
            assert admin.call("PUT",ROUTE,{"prefix":expected})==data
            admin.call("PUT",ROUTE,{"prefix":"S-1-5-21-11-22-33"},409)
            sql("UPDATE samba_sid_profile SET locked_at=NULL WHERE id=1",False)
            sql("DELETE FROM samba_sid_profile WHERE id=1",False)
            assert sql("SELECT to_jsonb(u) FROM users u WHERE username='sidimported'")==imported_before
            print("PASS: exact prefix survives restart; DB serializes concurrent pin/edit; immutable after pin even outside API.")

        with app() as root:
            assert login(root).call("GET",ROUTE)==data
            print("PASS: pinned prefix and lock persist after a second real process restart; no domain issuance performed.")


if __name__=="__main__":
    main()
