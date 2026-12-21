#!/usr/bin/env python3
"""Native, disposable loopback TimescaleDB + HTTP password policy lifecycle."""
import datetime as dt
import os
import secrets
import subprocess
import urllib.parse
import core_e2e
from core_e2e import Client

def acceptance(root,token):
    db=urllib.parse.urlsplit(os.environ["DATABASE_URL"])
    assert os.environ.get("LAB_E2E_EPHEMERAL")=="1"
    assert db.hostname=="127.0.0.1" and db.path=="/lab_acceptance"
    assert urllib.parse.urlsplit(root).hostname=="127.0.0.1"
    pg_env=dict(os.environ,PGHOST=db.hostname,PGPORT=str(db.port),PGUSER=db.username,
        PGPASSWORD=urllib.parse.unquote(db.password),PGDATABASE=db.path[1:])
    def past_local_password(uid):
        # Synthetic account only, exact boundary without sleeping or changing server clock.
        assert isinstance(uid,int) and uid>0
        subprocess.check_call([os.environ.get("LAB_TEST_PSQL","psql"),"-XqAt","-v","ON_ERROR_STOP=1",
          "-c",f"UPDATE users SET password_last_changed_at=statement_timestamp()-interval '24 hours' WHERE id={uid} AND username='localpwfixture'"],env=pg_env)
    admin,member,second=Client(root),Client(root),Client(root)
    ap,pw,pw2,pw3,pw4=(secrets.token_urlsafe(18)+"Aa9!" for _ in range(5))
    admin.call("POST","/setup",dict(bootstrap_token=token,username="policyadmin",real_name="Synthetic Policy Admin",
                                    email="policy-admin@example.invalid",password=ap))
    admin.call("POST","/auth/login",dict(username="policyadmin",password=ap))
    config="/admin/settings/password-policy"
    assert admin.call("GET",config)["password_max_age_days"] is None
    department=admin.call("POST","/admin/departments",{"name":"Synthetic Policy Department"})["id"]
    lab=admin.call("POST","/admin/labs",{"name":"Synthetic Policy Lab","department_id":department})["id"]
    expires=(dt.datetime.now(dt.timezone.utc).date()+dt.timedelta(days=90)).isoformat()
    row=admin.call("POST","/admin/users",dict(username="localpwfixture",real_name="Synthetic Local Password User",
              email="local-password@example.invalid",password=pw,department_id=department,lab_id=lab,expires_on=expires))
    uid=row["id"]; policy=f"/admin/users/{uid}/password-policy"
    assert admin.call("GET",policy)["policy_authority"]=="local"
    assert not admin.call("GET",policy)["password_force_change"]
    def login(client,p):
        result=client.call("POST","/auth/login",dict(username="localpwfixture",password=p))
        assert result["expires_on"]==expires
        return result
    assert login(member,pw)["password_change_required"] is False
    assert login(second,pw)["password_change_required"] is False
    member.call("GET","/me/resources")
    admin.call("PUT",policy,{"password_force_change":True,"password_age_override_days":None})
    required=member.call("GET","/me")
    assert required["password_change_required"] is True and required["password_change_reason"]=="required"
    ordinary=member.call("GET","/me/resources",code=403)
    assert ordinary["error"]["code"]=="password_change_required"
    assert member.call("POST","/me/password",{"current_password":pw,"new_password":pw2})["ok"]
    member.call("GET","/me",code=401); second.call("GET","/me",code=401)
    assert login(member,pw2)["password_change_required"] is False
    assert admin.call("GET",policy)["password_force_change"] is False
    print("PASS: explicit force, normal verified self-change, existing session invalidation, clean re-login; default account unchanged.")
    admin.call("PUT",config,{"password_max_age_days":1})
    past_local_password(uid)
    state=member.call("GET","/me")
    assert state["password_change_required"] is True and state["password_change_reason"]=="expired" and state["password_expires_at"]
    assert state["expires_on"]==expires
    assert member.call("POST","/me/password",{"current_password":pw2,"new_password":pw3})["ok"]
    assert login(member,pw3)["password_change_required"] is False
    admin.call("PUT",policy,{"password_force_change":False,"password_age_override_days":0})
    past_local_password(uid)
    assert member.call("GET","/me")["password_change_required"] is False
    admin.call("PUT",policy,{"password_force_change":True,"password_age_override_days":0})
    assert member.call("GET","/me")["password_change_reason"]=="required"
    assert member.call("POST","/me/password",{"current_password":pw3,"new_password":pw4})["ok"]
    assert login(member,pw4)["password_change_required"] is False
    admin.call("PUT",config,{"password_max_age_days":None})
    assert admin.call("GET",f"/admin/users/{uid}")["expires_on"]==expires
    print("PASS: configured synthetic age deadline, explicit exemption, administrator force independent of age, account-term independence.")

if __name__=="__main__":
    core_e2e.run=acceptance
    core_e2e.main()
