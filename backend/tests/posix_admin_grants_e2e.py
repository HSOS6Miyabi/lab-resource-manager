#!/usr/bin/env python3
"""Synthetic, loopback TLS acceptance of existing global POSIX grants and term checks.

Uses the existing core_e2e/shared_https harness, exact disposable database and
real API. Does not enroll the bootstrap administrator or change product policy.
"""
import json
import os
import pathlib
import secrets
import shutil
import socket
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request

import core_e2e as check
from core_e2e import Client


def disposable_db():
    assert os.environ.get("LAB_E2E_EPHEMERAL") == "1"
    u = urllib.parse.urlsplit(os.environ.get("DATABASE_URL", ""))
    assert (u.scheme == "postgresql" and u.hostname == "127.0.0.1"
            and u.username == "lab_app" and u.path == "/lab_posix_acceptance"
            and u.port and u.password and not u.query and not u.fragment)
    return u


def acceptance(root, bootstrap):
    assert urllib.parse.urlsplit(root).hostname == "127.0.0.1" and root.startswith("https://")
    u = disposable_db()
    psql = shutil.which("psql")
    assert psql
    env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
    env.update(PGHOST=u.hostname, PGPORT=str(u.port), PGUSER=u.username,
               PGDATABASE=u.path[1:], PGPASSWORD=urllib.parse.unquote(u.password))

    def sql(statement):
        return subprocess.run([psql, "-XqAt", "-v", "ON_ERROR_STOP=1", "-c", statement],
                              env=env, check=True, text=True, capture_output=True).stdout.strip()

    owner, posix, member = [Client(root) for _ in range(3)]
    password = secrets.token_urlsafe(18) + "Qa7!"
    owner.call("POST", "/setup", dict(bootstrap_token=bootstrap, username="posixfixtureowner",
               password=password, real_name="Synthetic Owner", email="owner@example.invalid"))
    owner.call("POST", "/auth/login", {"username":"posixfixtureowner", "password":password})
    dep_a = owner.call("POST", "/admin/departments", {"name":"Synthetic A"})["id"]
    dep_b = owner.call("POST", "/admin/departments", {"name":"Synthetic B"})["id"]

    def create_user(name, role, dept=None):
        data = dict(username=name, real_name=name, email=name+"@example.invalid",
                    password=password, role=role)
        if dept is not None:
            data["department_id"] = dept
        return owner.call("POST", "/admin/users", data)

    ga = create_user("posixfixtureadmin", "admin")
    normal = create_user("posixfixturemember", "member", dep_a)
    ungranted = create_user("posixfixtureoutsider", "member", dep_a)
    for row in (ga, normal, ungranted):
        assert 1000 <= row["uid_number"] <= 2_000_000_000
        assert 1 <= row["gid_number"] <= 2_000_000_000
    owner_id = int(owner.call("GET", "/me")["id"])
    assert owner_id != int(ga["id"])
    assert not owner.call("GET", f"/admin/users/{ga['id']}")["resource_ids"]
    assert not owner.call("GET", f"/admin/users/{ga['id']}")["group_ids"]
    posix.call("POST", "/auth/login", {"username":ga["username"], "password":password})
    member.call("POST", "/auth/login", {"username":normal["username"], "password":password})

    def resource(name, kind, department):
        return owner.call("POST", "/admin/resources",
                          dict(name=name, kind=kind, department_ids=[department]))["id"]

    server_a = resource("Synthetic Server A", "server", dep_a)
    server_b = resource("Synthetic Server B", "server", dep_b)
    app = resource("Synthetic App", "application", dep_a)
    token_a = owner.call("POST", f"/admin/resources/{server_a}/host-token", {})["token"]
    token_b = owner.call("POST", f"/admin/resources/{server_b}/host-token", {})["token"]
    gate = owner.call("POST", f"/admin/sso/apps/{app}/gate-token", {})["token"]
    owner.call("PUT", f"/admin/users/{normal['id']}/grants", {"resource_ids":[server_a, app]})

    def host(path, token, payload=None, code=200):
        # Client uses this fixture's generated CA and cookie-free opener.
        client = Client(root)
        headers = {"Authorization":"Bearer "+token}
        data = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload).encode()
        request = urllib.request.Request(root+"/api/v1"+path, data=data, headers=headers)
        try:
            response = client.http.open(request, timeout=12)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            assert response.status == code, (path, code, response.status)
            assert response.headers.get("Set-Cookie") is None
            return json.load(response)

    def identity(row):
        return {name:row[name] for name in ("username","uid_number","gid_number")}

    def check_host(row, token, resource_id, allowed):
        ident = identity(row)
        code = 200 if allowed else 401
        account = host("/host/pam/account", token, ident, code)
        auth = host("/host/pam/auth", token, {**ident,"password":password}, code)
        if allowed:
            assert account == {"ok":True}
            assert auth["ok"] and auth["user_id"] == row["id"] and auth["resource_id"] == resource_id

    def roster(token):
        return {row["username"]: row for row in host("/host/grants", token)["users"]}

    def roster_has(row, token, present):
        entries = roster(token)
        assert (row["username"] in entries) == present
        if present:
            assert identity(entries[row["username"]]) == identity(row)

    # Existing normal POSIX administrator, no explicit resource/group grant.
    for token, rid in ((token_a,server_a),(token_b,server_b)):
        roster_has(ga, token, True)
        check_host(ga, token, rid, True)
        check_host(ungranted, token, rid, False)
    roster_has(normal, token_a, True)
    roster_has(normal, token_b, False)
    check_host(normal, token_a, server_a, True)
    check_host(normal, token_b, server_b, False)
    host("/host/pam/auth", token_a, {**identity(ga),"password":"WrongSynthetic7!"}, 401)
    host("/host/pam/account", token_a, {**identity(ga),"uid_number":ga["uid_number"]+1}, 401)
    assert not owner.call("GET", f"/admin/users/{ga['id']}")["resource_ids"]
    print("PASS: implicit global POSIX access across enabled servers; ordinary grants and credential binding")

    # The existing application gate resolves only synthetic local identities,
    # no external identity provider request.
    issuer = "https://fixture-posix-idp.example.invalid"
    for row in (ga, normal):
        assert int(row["id"]) > 0
    sql(f"""UPDATE oidc_provider SET enabled=true,issuer='{issuer}' WHERE id=1;
      INSERT INTO oidc_subject_link(issuer,subject,user_id)
      VALUES('{issuer}','admin-subject',{int(ga['id'])}),('{issuer}','member-subject',{int(normal['id'])});""")
    def app_allowed(subject, allowed):
        result=host("/sso/grants/check", gate, {"issuer":issuer,"subject":subject}, 200 if allowed else 403)
        if allowed:
            assert result == {"allowed":True}
    app_allowed("admin-subject",True)
    app_allowed("member-subject",True)

    # Yesterday is not accepted via normal PATCH; use only exact disposable
    # rows to simulate time passage. Today (UTC) and null use normal API.
    for row, subject in ((ga,"admin-subject"),(normal,"member-subject")):
        rid=int(row["id"])
        sql(f"UPDATE users SET expires_on=(now() AT TIME ZONE 'UTC')::date-1 WHERE id={rid}")
        roster_has(row,token_a,False)
        check_host(row,token_a,server_a,False)
        if row is ga:
            roster_has(row,token_b,False)
            check_host(row,token_b,server_b,False)
        app_allowed(subject,False)
        today=sql("SELECT (now() AT TIME ZONE 'UTC')::date::text")
        owner.call("PATCH", f"/admin/users/{rid}", {"expires_on":today})
        roster_has(row,token_a,True)
        check_host(row,token_a,server_a,True)
        app_allowed(subject,True)
        owner.call("PATCH", f"/admin/users/{rid}", {"expires_on":None})
    print("PASS: UTC yesterday deny; today inclusive; unlimited restored; PAM and SSO checks agree")

    owner.call("PATCH", f"/admin/resources/{server_b}", {"active":False})
    host("/host/grants",token_b,code=401)
    check_host(ga,token_b,server_b,False)
    roster_has(ga,token_a,True)
    check_host(ga,token_a,server_a,True)
    owner.call("PATCH", f"/admin/users/{ga['id']}", {"state":"disabled"})
    roster_has(ga,token_a,False)
    check_host(ga,token_a,server_a,False)
    app_allowed("admin-subject",False)
    check_host(normal,token_a,server_a,True)
    print("PASS: disabled resource and disabled global POSIX account denied; unrelated valid account preserved")


if __name__ == "__main__":
    disposable_db()
    with tempfile.TemporaryDirectory(prefix="lab-posix-synthetic-tls-") as tmp:
        files=pathlib.Path(tmp)
        cert,key=files/"server.pem",files/"server.key"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
            "-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost,IP:127.0.0.1",
            "-keyout",str(key),"-out",str(cert)], check=True, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=30)
        key.chmod(0o600)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        os.environ.update(LAB_TEST_WEB_ADDR=f"127.0.0.1:{port}",
                          LAB_TEST_WEB_CERT=str(cert),LAB_TEST_WEB_KEY=str(key))
        check.run=acceptance
        check.main()
