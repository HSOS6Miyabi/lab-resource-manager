#!/usr/bin/env python3
"""Admin avatar replacement through real HTTP, isolated TimescaleDB and local blobs.

Run from repository root against a services-enabled backend binary:
    ./e2e/with-postgres.sh python3 backend/tests/admin_avatar_e2e.py <binary>
No production DB, network provider, user credentials, or existing avatar files.
"""
import datetime as dt
import json
import os
import pathlib
import secrets
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request

import core_e2e as check
from core_e2e import Client


def require_disposable_database():
    # The harness creates exactly this non-superuser database on a random local
    # port. Never print DATABASE_URL, which carries synthetic SCRAM credentials.
    assert os.environ.get("LAB_E2E_EPHEMERAL") == "1", "disposable fixture required"
    u = urllib.parse.urlsplit(os.environ.get("DATABASE_URL", ""))
    assert (u.scheme == "postgresql" and u.hostname == "127.0.0.1"
            and u.username == "lab_app" and u.path == "/lab_acceptance"
            and u.port and u.password and not u.query and not u.fragment), "unexpected database fixture"
    assert not os.getenv("LAB_TEST_WEB_ADDR"), "this avatar test uses direct loopback HTTP only"


def avif(path, color, width, height):
    ffmpeg = shutil.which("ffmpeg")
    assert ffmpeg, "FFmpeg with libaom-av1 is required for the synthetic AVIF fixture"
    subprocess.run([ffmpeg, "-v", "error", "-f", "lavfi", "-i",
                    f"color=c={color}:s={width}x{height}", "-frames:v", "1",
                    "-c:v", "libaom-av1", "-cpu-used", "8", "-still-picture", "1",
                    "-threads", "1", str(path)], check=True, timeout=40)
    data = path.read_bytes()
    assert 0 < len(data) < 256 * 1024
    return data


def raw(client, method, path, data=None, codes=(200,), content_type="image/avif", extra=None):
    headers = {"Content-Type": content_type, **(extra or {})} if data is not None else (extra or {})
    req = urllib.request.Request(client.base + "/api/v1" + path,
                                 method=method, data=data, headers=headers)
    try:
        response = client.http.open(req, timeout=20)
    except urllib.error.HTTPError as ex:
        response = ex
    with response:
        status = response.getcode()
        body = response.read(2 * 1024 * 1024 + 1)
        assert status in codes, (method, path, status, codes)
        assert len(body) <= 2 * 1024 * 1024, "unexpected response size"
        return status, body, response.headers


def image(client, path, expected):
    status, body, headers = raw(client, "GET", path)
    assert status == 200 and body == expected, "avatar bytes/target differ"
    assert headers.get("Content-Type") == "image/avif"
    # The outer API guard replaces the service's private,no-store with
    # no-store. Assert the actual HTTP no-caching property, not layer text.
    directives = {part.strip().lower() for part in headers.get("Cache-Control", "").split(",")}
    assert "no-store" in directives
    assert headers.get("X-Content-Type-Options") == "nosniff"


def replace(client, path, data, width, height, expected_url):
    _, body, _ = raw(client, "PUT", path, data)
    result = json.loads(body)
    assert result == dict(ok=True, url=expected_url, width=width, height=height, nbytes=len(data)), result


def acceptance(root, token):
    assert urllib.parse.urlsplit(root).hostname == "127.0.0.1" and root.startswith("http://")
    password = secrets.token_urlsafe(18) + "aB3!"
    expires = (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=45)).isoformat()
    admin, department, foreign, delegate, member, outsider, anonymous = [Client(root) for _ in range(7)]
    assert not admin.call("GET", "/setup")["initialized"]
    admin.call("POST", "/setup", dict(bootstrap_token=token, username="avatarroot",
               password=password, real_name="Synthetic Avatar Root", email="avatarroot@example.invalid"))

    def login(client, username):
        return client.call("POST", "/auth/login", {"username": username, "password": password})

    admin_id = login(admin, "avatarroot")["id"]
    da = admin.call("POST", "/admin/departments", {"name": "Synthetic Avatar A"})["id"]
    db = admin.call("POST", "/admin/departments", {"name": "Synthetic Avatar B"})["id"]
    la = admin.call("POST", "/admin/labs", {"name": "Synthetic Avatar Lab A", "department_id": da})["id"]
    lx = admin.call("POST", "/admin/labs", {"name": "Synthetic Avatar Lab X", "department_id": da})["id"]
    lb = admin.call("POST", "/admin/labs", {"name": "Synthetic Avatar Lab B", "department_id": db})["id"]

    def user(username, dept, lab=None, role="member"):
        values = dict(username=username, real_name=username, email=username+"@example.invalid",
                      role=role, department_id=dept, password=password, expires_on=expires)
        if lab is not None:
            values["lab_id"] = lab
        return admin.call("POST", "/admin/users", values)["id"]

    da_id = user("avatardepa", da, role="department_admin")
    privileged = user("avatardepother", da, role="department_admin")
    user("avatardepb", db, role="department_admin")
    delegate_id = user("avatardelegate", da, la)
    target_id = user("avatarmember", da, la)
    other_lab = user("avatarotherlab", da, lx)
    foreign_member = user("avatarforeign", db, lb)
    unassigned = user("avatarunassigned", da)
    login(department, "avatardepa")
    login(foreign, "avatardepb")
    login(member, "avatarmember")
    login(outsider, "avatarforeign")
    department.call("PUT", f"/admin/users/{delegate_id}/lab-administrator", {"enabled": True})
    assert login(delegate, "avatardelegate")["id"] == delegate_id

    path = f"/admin/users/{target_id}/avatar"
    def avatar_path(uid):
        return f"/admin/users/{uid}/avatar"

    def denied(client, uid, payload):
        raw(client, "PUT", avatar_path(uid), payload, codes=(403, 404))

    def audit_rows():
        result = admin.call("GET", "/admin/audit?filter.action=user.avatar_updated")
        assert result["total"] == len(result["items"]), "unexpected audit pagination"
        return result["items"]

    with tempfile.TemporaryDirectory(prefix="lab-admin-avatar-synthetic-") as td:
        d = pathlib.Path(td)
        teal = avif(d / "teal.avif", "teal", 96, 64)
        red = avif(d / "red.avif", "red", 80, 48)
        blue = avif(d / "blue.avif", "blue", 64, 48)
        assert len({teal, red, blue}) == 3
        raw(admin, "GET", path, codes=(404,))
        raw(anonymous, "PUT", path, teal, codes=(401,))

        # Self-avatar remains available; it is not the administrative mutation.
        replace(member, "/me/avatar", teal, 96, 64, "/api/v1/me/avatar")
        image(member, "/me/avatar", teal)
        image(admin, path, teal)
        assert login(member, "avatarmember")["id"] == target_id
        assert not audit_rows()

        # Normal members cannot use admin mutation, including their own target.
        # Invalid AVIF here must still deny the scope before decoding it.
        denied(member, target_id, b"invalid synthetic avatar")
        denied(outsider, target_id, red)
        raw(outsider, "GET", path, codes=(403, 404))
        image(member, "/me/avatar", teal)
        assert not audit_rows()

        # Global administrator can replace this member; exact retrieval checks
        # both admin view and the target's existing authenticated self session.
        replace(admin, path, red, 80, 48, "/api/v1" + path)
        image(admin, path, red)
        image(member, "/me/avatar", red)
        raw(admin, "PUT", path, b"not an AVIF", codes=(422,))
        raw(admin, "PUT", path, blue, codes=(415,), content_type="image/png")
        raw(admin, "PUT", path, blue, codes=(403,), extra={"Origin": "http://example.invalid"})
        image(member, "/me/avatar", red)

        # Department scope: local member yes, foreign/privileged target no.
        denied(foreign, target_id, blue)
        denied(department, foreign_member, blue)
        denied(department, privileged, b"invalid synthetic avatar")
        image(member, "/me/avatar", red)
        replace(department, path, blue, 64, 48, "/api/v1" + path)
        image(member, "/me/avatar", blue)

        # Lab delegate can edit the own lab member; no self, other lab,
        # unassigned, foreign department or privileged target escalation.
        for uid in (delegate_id, other_lab, unassigned, foreign_member, privileged):
            denied(delegate, uid, red)
        image(member, "/me/avatar", blue)
        replace(delegate, path, teal, 96, 64, "/api/v1" + path)
        image(member, "/me/avatar", teal)
        image(admin, path, teal)
        for uid in (other_lab, unassigned, foreign_member, privileged, delegate_id):
            raw(admin, "GET", avatar_path(uid), codes=(404,))

        # Only the three successful admin mutations may create the admin audit
        # action. Target association and actors are independently verified.
        rows = audit_rows()
        assert len(rows) == 3, "denied or self writes polluted admin audit"
        assert {int(row["actor_id"]) for row in rows} == {admin_id, da_id, delegate_id}
        assert all(str(row["target"]) == str(target_id) and row["action"] == "user.avatar_updated"
                   for row in rows), "wrong audit target/action"
        assert all(int(row.get("occurrences", 1)) == 1 for row in rows)

        # Lab audit visibility is intentionally narrower than department-wide
        # history: only this delegate's own in-scope avatar mutation is visible.
        scoped = delegate.call("GET", "/admin/audit?filter.action=user.avatar_updated")
        assert scoped["total"] == len(scoped["items"]) == 1
        event = scoped["items"][0]
        assert (int(event["actor_id"]) == delegate_id and str(event["target"]) == str(target_id)
                and event["action"] == "user.avatar_updated")
        foreign_audit = foreign.call("GET", "/admin/audit?filter.action=user.avatar_updated")
        assert foreign_audit["total"] == 0 and foreign_audit["items"] == []

        # Changing the delegate's authority revokes its session; no following
        # bytes may be published through the old session or a new member session.
        department.call("PUT", f"/admin/users/{delegate_id}/lab-administrator", {"enabled": False})
        raw(delegate, "PUT", path, red, codes=(401, 403, 404))
        login(delegate, "avatardelegate")
        denied(delegate, target_id, red)
        image(member, "/me/avatar", teal)
        assert len(audit_rows()) == 3

    print("PASS: admin avatar exact AVIF bytes, self unchanged contract, global/department/lab permissions, denial and input/CSRF safety, audit actor+target, revoked session protection")


if __name__ == "__main__":
    require_disposable_database()
    check.run = acceptance
    check.main()