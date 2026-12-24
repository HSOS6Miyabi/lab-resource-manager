#!/usr/bin/env python3
"""Real HTTP+PG account-term acceptance. Requires an explicitly disposable loopback database."""
import datetime as dt
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
import urllib.parse

import core_e2e
from core_e2e import Client
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "e2e"))
from mailfixture import Sink, body


def acceptance(root, token):
    db = urllib.parse.urlsplit(os.environ["DATABASE_URL"])
    assert os.environ.get("LAB_E2E_EPHEMERAL") == "1" and db.hostname == "127.0.0.1"
    pg = os.environ.get("LAB_TEST_PSQL", "psql")
    pg_env = dict(os.environ, PGHOST=db.hostname, PGPORT=str(db.port), PGUSER=db.username,
                  PGPASSWORD=urllib.parse.unquote(db.password), PGDATABASE=db.path[1:])
    def sql(statement):
        return subprocess.check_output([pg, "-XqAt", "-v", "ON_ERROR_STOP=1", "-c", statement],
                                       env=pg_env, text=True).strip()
    def date(delta):
        return (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=delta)).isoformat()

    a, m, p = Client(root), Client(root), Client(root)
    pw = secrets.token_urlsafe(18) + "aB3!"
    a.call("POST", "/setup", dict(bootstrap_token=token, username="termadmin",
                                 real_name="Term Admin", email="admin@example.invalid", password=pw))
    a.call("POST", "/auth/login", dict(username="termadmin", password=pw))
    dep = a.call("POST", "/admin/departments", {"name": "Term QA"})["id"]
    other = a.call("POST", "/admin/departments", {"name": "Other QA"})["id"]
    a.call("POST", "/admin/users", dict(username="otheradmin", real_name="Other Admin",
           password=pw, email="dept@example.invalid", role="department_admin", department_id=other))
    foreign = Client(root)
    foreign.call("POST", "/auth/login", dict(username="otheradmin", password=pw))
    lab = a.call("POST", "/admin/labs", dict(name="QA Lab", department_id=dep))["id"]
    invite = a.call("POST", "/admin/invitations", {"department_id": dep})["token"]
    server = a.call("POST", "/admin/resources", dict(kind="server", name="Term server", department_ids=[dep]))["id"]
    host = {"Authorization": "Bearer " + a.call("POST", f"/admin/resources/{server}/host-token", {})["token"]}
    hostlist = lambda: {u["username"] for u in p.call("GET", "/host/grants", extra=host)["users"]}
    form = dict(real_name="Synthetic", email="member@example.invalid", student_level="graduate",
                lab_id=lab, reason="Fixture")
    initial = {**form, "invite_token": invite}

    with Sink() as inbox:
        a.call("PUT", "/admin/settings/smtp", {"host": "127.0.0.1", "port": inbox.server_address[1],
                                               "mode": "local_capture", "from": "lab@example.invalid"})
        a.call("PUT", "/admin/settings/notifications", {"new_application": False, "approval": False,
               "email_verification": False, "renewal": True, "expiry": True})

        # Missing is never unlimited by accident; input must be a date string or literal null.
        p.call("POST", "/applications", initial, 422)
        for invalid in ["", "never", "2027-02-30", date(-1), True]:
            p.call("POST", "/applications", {**initial, "expires_on": invalid}, 422)
        p.call("POST", "/applications", {**initial, "expires_on": None})
        item = a.call("GET", "/admin/applications")["items"][0]
        assert "expires_on" in item["snapshot"] and item["snapshot"]["expires_on"] is None
        create = {"username": "termmember", "password": pw, "resource_ids": [server]}
        aid = item["id"]
        uid = a.call("POST", f"/admin/applications/{aid}/approve", {**create, "expires_on": date(90)})["user_id"]
        assert m.call("POST", "/auth/login", dict(username="termmember", password=pw))["expires_on"] == date(90)
        path = f"/admin/users/{uid}"
        history = lambda: {r["id"]: r for r in m.call("GET", "/me/applications")["items"]}
        assert history()[aid]["decision_term"] == {"expires_on": date(90)} and history()[aid]["snapshot"]["expires_on"] is None
        assert hostlist() == {"termmember"}
        print("PASS: explicit unlimited application; administrator approves finite without rewriting request.")

        other_ap = dict(initial, email="new@example.invalid", expires_on=date(30))
        p.call("POST", "/applications", other_ap)
        aid2 = a.call("GET", "/admin/applications?filter.status=pending")["items"][0]["id"]
        id2 = a.call("POST", f"/admin/applications/{aid2}/approve",
           dict(username="termsecond", password=pw, expires_on=None))["user_id"]
        assert a.call("GET", f"/admin/users/{id2}")["expires_on"] is None
        print("PASS: finite initial request overridden to unlimited.")

        sql(f"UPDATE users SET email_verified=true WHERE id={uid}")
        m.call("PATCH", "/me", {"expires_on": None}, 422)
        m.call("POST", "/me/renewals", form, 422)
        rid = m.call("POST", "/me/renewals", {**form, "expires_on": None})["id"]
        assert m.call("GET", "/me")["expires_on"] == date(90)
        foreign.call("PATCH", path, {"expires_on": None}, 404)
        a.call("POST", f"/admin/applications/{rid}/approve", {})
        assert "不限期" in body(inbox.match(form["email"], "账号延期审批结果"))
        assert history()[rid]["decision_term"] == {"expires_on": None}
        assert m.call("GET", "/me")["expires_on"] is None and hostlist() == {"termmember"}
        assert server in {r["id"] for r in m.call("GET", "/me/resources")["items"]}
        print("PASS: renewal is only a request; approved unlimited retains session/grant; renewal email says 不限期.")

        a.call("PATCH", path, {"expires_on": date(8)})
        assert a.call("PATCH", path, {"real_name": "Retains date"})["expires_on"] == date(8)
        a.call("PATCH", path, {"expires_on": ""}, 422)
        rid2 = m.call("POST", "/me/renewals", {**form, "expires_on": date(6)})["id"]
        a.call("POST", f"/admin/applications/{rid2}/approve", {}, 409)
        a.call("POST", f"/admin/applications/{rid2}/approve", {"expires_on": None})
        assert m.call("GET", "/me")["expires_on"] is None
        rid3 = m.call("POST", "/me/renewals", {**form, "expires_on": date(4)})["id"]
        a.call("POST", f"/admin/applications/{rid3}/approve", {})
        assert m.call("GET", "/me")["expires_on"] == date(4)
        assert history()[rid2]["decision_term"] == {"expires_on": None} and history()[rid2]["snapshot"]["expires_on"] == date(6)
        sql(f"UPDATE users SET expires_on=CURRENT_DATE-1 WHERE id={uid}")
        m.call("GET", "/me", code=401)
        assert not hostlist()

        # Recovery has a distinct cookie/table and never creates a portal session.
        # This fixture is disposable, including the explicitly verified member.
        sql(f"UPDATE users SET email_verified=true WHERE id={uid}")
        fresh = Client(root)
        fresh.call("POST", "/auth/login", dict(username="termmember", password=pw), 401)
        fresh.call("GET", "/account-term/status", code=401)
        fresh.call("POST", "/account-term/login",
                   dict(username="termmember", password="invalid synthetic input"), 401)
        before = sql(f"SELECT count(*) FROM sessions WHERE user_id={uid}")
        recovery = Client(root)
        login = recovery.call("POST", "/account-term/login",
                                    dict(username="termmember", password=pw))
        assert login == {"expires_on": date(-1), "status": "expired"}
        assert recovery.call("GET", "/account-term/status") == login
        assert sql(f"SELECT count(*) FROM sessions WHERE user_id={uid}") == before
        assert sql(f"SELECT count(*) FROM portal_term_recovery_sessions WHERE user_id={uid}") == "1"
        m.call("GET", "/account-term/status", code=401)
        for payload in ["/me", "/me/resources", "/me/applications", "/me/ssh-keys", "/admin/users"]:
            recovery.call("GET", payload, code=401)
        assert not hostlist()
        recovery.call("POST", "/account-term/renew", {**form, "expires_on": date(20)}, 422)
        accepted = recovery.call("POST", "/account-term/renew", {"reason": "Synthetic renewal", "expires_on": date(20)})
        assert accepted["status"] == "pending"
        assert sql(f"SELECT expires_on::text FROM users WHERE id={uid}") == date(-1)
        recovery.call("POST", "/account-term/logout", {})
        recovery.call("GET", "/account-term/status", code=401)
        assert sql(f"SELECT count(*) FROM portal_term_recovery_sessions WHERE user_id={uid}") == "0"
        recovery.call("POST", "/account-term/login", dict(username="termmember", password=pw))
        sql(f"UPDATE users SET state='disabled' WHERE id={uid}")
        recovery.call("GET", "/account-term/status", code=401)
        fresh.call("POST", "/account-term/login", dict(username="termmember", password=pw), 401)
        sql(f"UPDATE users SET state='active' WHERE id={uid}")
        recovery.call("GET", "/account-term/status", code=401)

        a.call("PATCH", path, {"expires_on": None})
        assert m.call("GET", "/me")["expires_on"] is None and hostlist() == {"termmember"}
        print("PASS: PATCH omitted/null/date; authority and finite renewal guard; expired session and host grant denied.")

        # Simulate an already-queued old deadline at the next delivery boundary;
        # check a *real* positive due account is mailed by the same maintenance tick.
        sql(f"""UPDATE users SET expires_on=CURRENT_DATE+2,email_verified=true WHERE id={id2};
           INSERT INTO service_events(event_key,user_id,address,kind,stage,until)
           VALUES('expires:{uid}:{date(4)}',{uid},'member@example.invalid','expiry','pending',now()+interval '1 hour');""")
        for _ in range(85):
            stages = sql(f"SELECT string_agg(stage,',' ORDER BY user_id) FROM service_events WHERE kind='expiry' AND user_id IN ({uid},{id2})")
            if stages == "suppressed,accepted": break
            time.sleep(1)
        else: raise AssertionError(("expected stale/sent reminder states", stages))
        assert "当前到期日" in body(inbox.match("new@example.invalid", "即将到期"))
        inbox.absent("member@example.invalid", "即将到期", .2)
        assert sql(f"SELECT count(*) FROM service_events WHERE kind='expiry' AND user_id={uid}") == "1"
        print("PASS: actual periodic worker mails due account only; unlimited account schedules no new reminder, queued stale reminder suppressed.")


if __name__ == "__main__":
    core_e2e.run = acceptance
    core_e2e.main()
