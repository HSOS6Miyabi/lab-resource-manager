#!/usr/bin/env python3
"""Email login, global uniqueness, and credential-route acceptance on disposable PostgreSQL."""
import concurrent.futures
import http.server
import json
import os
from pathlib import Path
import secrets
import socketserver
import subprocess
import sys
import tempfile
import threading
import urllib.parse

import core_e2e
from core_e2e import Client
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "e2e"))
from mailfixture import Sink, token_link


class Identity(http.server.BaseHTTPRequestHandler):
    """Local socket fixture reveals whether the portal sent the canonical directory name."""
    def log_message(self, *_):
        pass

    def do_POST(self):
        value = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        allowed = self.headers["Authorization"] == f"Bearer {self.server.token}"
        if self.path == "/v1/bind":
            response = 503 if self.server.offline else (
                200 if allowed and value == {"username": "Imported.Mixed", "password": self.server.password}
                else 401
            )
            self.server.bind_names.append(value.get("username"))
        elif self.path == "/v1/preflight":
            response = 200 if allowed else 401
        else:
            response = 503
        output = {"ok": response == 200}
        if self.path == "/v1/preflight" and response == 200:
            output.update(plan_id="synthetic-plan", summary={}, manifest={
                "users": [dict(username="Incoming", uid_number=900003, gid_number=900003,
                               email="MEMBER@EXAMPLE.INVALID")], "groups": []})
        self.send_response(response)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(output).encode())


def acceptance(root, token, identity):
    db = urllib.parse.urlsplit(os.environ["DATABASE_URL"])
    assert os.environ.get("LAB_E2E_EPHEMERAL") == "1" and db.hostname == "127.0.0.1"
    pg_env = dict(os.environ, PGHOST=db.hostname, PGPORT=str(db.port), PGUSER=db.username,
                  PGPASSWORD=urllib.parse.unquote(db.password), PGDATABASE=db.path[1:])

    def sql(statement):
        return subprocess.check_output(
            [os.environ.get("LAB_TEST_PSQL", "psql"), "-XqAt", "-v", "ON_ERROR_STOP=1", "-c", statement],
            env=pg_env, stderr=subprocess.PIPE, text=True).strip()

    pw = secrets.token_urlsafe(18) + "aB3!"
    admin, member, fresh = Client(root), Client(root), Client(root)
    admin.call("POST", "/setup", dict(bootstrap_token=token, username="emailadmin", real_name="Email Admin",
                                     email="admin@example.invalid", password=pw))

    def log(client, name, password=pw, code=200):
        return client.call("POST", "/auth/login", {"username": name, "password": password}, code)

    log(admin, "emailadmin")
    dept_a = admin.call("POST", "/admin/departments", {"name": "Email QA first"})["id"]
    dept_b = admin.call("POST", "/admin/departments", {"name": "Email QA second"})["id"]

    def create(client, name, email, dept, code=200):
        return client.call("POST", "/admin/users", dict(username=name, real_name=name, password=pw,
            email=email, department_id=dept), code)

    uid = create(admin, "mailmember", "Member@example.invalid", dept_a)["id"]
    path = f"/admin/users/{uid}"
    path_other = f"/admin/users/{create(admin, 'memberother', 'other@example.invalid', dept_b)['id']}"
    absent = log(fresh, "unknown@example.invalid", code=401)
    assert log(fresh, "MEMBER@example.invalid")["id"] == uid
    assert not fresh.call("GET", "/me")["email_verified"]
    assert log(member, "mailmember")["id"] == uid
    print("PASS: backwards-compatible username; a unique unverified email identifies the same account without verifying it.")

    with Sink() as sink:
        admin.call("PUT", "/admin/settings/smtp", {"host": "127.0.0.1", "port": sink.server_address[1],
                       "mode": "local_capture", "from": "lab@example.invalid"})

        def verify_by_mail(client, new_addr, after=0):
            client.call("POST", "/me/email", {"email": new_addr})
            msg = sink.match(new_addr.lower(), "验证你的邮箱", after=after)
            fragment = urllib.parse.urlsplit(token_link(msg, root)).fragment
            client.call("POST", "/auth/verify-email", {"token": fragment.split("=", 1)[1]})

        verify_by_mail(member, "Member@example.invalid")
        assert log(fresh, "  MEMBER@EXAMPLE.INVALID  ")["id"] == uid
        assert log(Client(root), "member@example.invalid", "wrong", 401) == absent
        admin.call("PATCH", path, {"state": "disabled"})
        fresh.call("GET", "/me", code=401)
        assert log(fresh, "member@example.invalid", code=401) == absent
        create(admin, "duplicate", "MEMBER@example.INVALID", dept_b, 409)
        admin.call("PATCH", path_other, {"email": "MEMBER@EXAMPLE.INVALID"}, 409)
        admin.call("PATCH", path, {"state": "active"})
        assert log(fresh, "member@example.invalid")["id"] == uid
        log(member, "mailmember")
        if identity:
            directory_conflict = admin.call("POST", "/admin/directory/preflight", {"source_id": "synthetic"}, 409)
            assert "邮箱" in directory_conflict["error"]["message"]
        else:
            # The uniqueness check is at the database boundary even when this
            # environment cannot run the private socket-side import contract.
            try:
                sql("INSERT INTO users(username,real_name,email,migrated) "
                    "VALUES('Duplicate.Directory','Duplicate Directory','MEMBER@EXAMPLE.INVALID',true)")
            except subprocess.CalledProcessError:
                assert sql("SELECT count(*) FROM users WHERE lower(email)='member@example.invalid'") == "1"
            else:
                raise AssertionError("directory row unexpectedly bypassed email uniqueness")

        # This fixture provides no real LDAP: it verifies canonical-name delegation
        # over the same private Unix socket plumbing with a synthetic bind responder.
        sql("INSERT INTO users (username,real_name,uid_number,gid_number,migrated,directory_managed,email,email_verified) "
            "VALUES('Imported.Mixed','Imported User',900001,900001,true,true,'import@example.invalid',false)")
        imported_password = identity.password if identity else secrets.token_hex(20)
        if identity:
            assert log(Client(root), "import@example.invalid", imported_password)["username"] == "Imported.Mixed"
            imported = Client(root)
            assert log(imported, "Imported.Mixed", imported_password)["migrated"]
            verify_by_mail(imported, "import@example.invalid")
            assert log(Client(root), "IMPORT@EXAMPLE.INVALID", imported_password)["username"] == "Imported.Mixed"
            assert set(identity.bind_names) == {"Imported.Mixed"}
            identity.offline = True
        else:
            sql("UPDATE users SET email_verified=true WHERE username='Imported.Mixed'")
        assert log(Client(root), "import@example.invalid", imported_password, 401) == absent
        assert log(Client(root), "Imported.Mixed", imported_password, 503)["error"]["code"] == "directory_offline"
        if identity:
            identity.offline = False
            print("PASS: successful directory bind receives canonical username; mixed-case import preflight conflicts.")

        sql("INSERT INTO users(username,real_name,uid_number,gid_number,migrated,directory_managed,email) "
            "VALUES('No.Mail','No Mail',900002,900002,true,true,NULL)")
        # A directory account without an imported address can verify a new one
        # using a session issued in the fixture, without assuming a password hash.
        nosession = secrets.token_hex(32)
        import hashlib
        sql("INSERT INTO sessions(token_digest,user_id,expires_at) SELECT "
            f"decode('{hashlib.sha256(nosession.encode()).hexdigest()}','hex'),id,now()+interval '1 day' "
            "FROM users WHERE username='No.Mail'")
        no_mail = Client(root)
        cookie = {"Cookie": "lab_session=" + nosession}
        assert no_mail.call("GET", "/me", extra=cookie)["email"] is None
        no_mail.call("POST", "/me/email", {"email": "new-import@example.invalid"}, extra=cookie)
        msg = sink.match("new-import@example.invalid", "验证你的邮箱")
        no_mail.call("POST", "/auth/verify-email", {"token": urllib.parse.urlsplit(
            token_link(msg, root)).fragment.split("=", 1)[1]})
        assert no_mail.call("GET", "/me", extra=cookie)["email_verified"]
        print("PASS: verified alias is case-insensitive, wrong passwords generic, disabled sessions denied; directory outage is generic for email, migrated account can verify a new address.")

        before = len(sink.messages)
        admin.call("PATCH", path, {"email": "Changed@example.invalid"})
        assert log(fresh, "member@example.invalid", code=401) == absent
        assert log(fresh, "changed@example.invalid")["id"] == uid
        log(member, "mailmember")
        verify_by_mail(member, "changed@example.invalid", before)
        assert log(fresh, "CHANGED@example.invalid")["id"] == uid
        admin.call("PATCH", path, {"email": "CHANGED@example.invalid"})
        assert log(fresh, "changed@example.invalid")["id"] == uid

    # A new application may be accepted into the pending queue (no public
    # existence disclosure); approval cannot create a second identity.
    lab_b = admin.call("POST", "/admin/labs", {"name": "Mail Lab", "department_id": dept_b})["id"]
    invite = admin.call("POST", "/admin/invitations", {"department_id": dept_b})["token"]
    public = Client(root)
    public.call("POST", "/applications", dict(invite_token=invite, real_name="Public Pending",
                email="CHANGED@EXAMPLE.INVALID", student_level="graduate", lab_id=lab_b,
                expires_on=None, reason="Synthetic public conflict"))
    pending = admin.call("GET", "/admin/applications?filter.status=pending")["items"][0]["id"]
    admin.call("POST", f"/admin/applications/{pending}/approve",
               {"username": "unusedapproval", "password": pw}, 409)
    assert admin.call("GET", "/admin/applications?filter.status=pending")["total"] == 1

    # Independent simultaneous attempts cannot claim differently cased copies
    # of an email. The unique index, not a check-before-write, is the arbiter.
    sibling = Client(root)
    log(sibling, "emailadmin")
    barrier = threading.Barrier(2)

    def race(client, suffix, dept, address):
        barrier.wait(timeout=10)
        try:
            create(client, "concurrent" + suffix, address, dept)
            return 200
        except AssertionError as e:
            assert e.args[0][3] == 409, e
            return 409

    with concurrent.futures.ThreadPoolExecutor(2) as workers:
        first = workers.submit(race, admin, "a", dept_a, "race@example.invalid")
        second = workers.submit(race, sibling, "b", dept_b, "RACE@example.invalid")
        assert sorted([first.result(), second.result()]) == [200, 409]
    assert sql("SELECT count(*) FROM users WHERE lower(email)='race@example.invalid'") == "1"
    # Existing policy keeps historical rows but intentionally releases a soft-deleted email.
    admin.call("DELETE", path)
    create(admin, "reused", "CHANGED@example.invalid", dept_b)
    assert log(Client(root), "changed@example.invalid")["username"] == "reused"
    print("PASS: email edit replaces the previous alias; global PATCH/create/approval/disabled/concurrent conflicts; deleted email can be reverified by a new account.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="lab-email-identity-") as tmp:
        sock = Path(tmp) / "id.sock"
        token_path = Path(tmp) / "token"
        token_path.write_text(secrets.token_hex(32))
        token_path.chmod(0o600)
        os.environ.update(LAB_IDENTITY_SOCKET=str(sock), LAB_IDENTITY_TOKEN_FILE=str(token_path))
        try:
            fixture = socketserver.UnixStreamServer(str(sock), Identity)
        except PermissionError:
            print("SKIP: successful private directory bind and import preflight fixture (Unix socket forbidden here).")
            core_e2e.run = lambda root, token: acceptance(root, token, None)
            core_e2e.main()
            sys.exit(0)
        with fixture as identity:
            identity.token = token_path.read_text()
            identity.password = secrets.token_hex(20)
            identity.bind_names = []
            identity.offline = False
            thread = threading.Thread(target=identity.serve_forever, daemon=True)
            thread.start()
            try:
                core_e2e.run = lambda root, token: acceptance(root, token, identity)
                core_e2e.main()
            finally:
                identity.shutdown()
                thread.join(2)
