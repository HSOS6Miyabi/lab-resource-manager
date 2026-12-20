#!/usr/bin/env python3
"""Adversarial authorization checks through real HTTP and a disposable PostgreSQL server."""
import datetime as dt
import secrets

import core_e2e as check
from core_e2e import Client


def acceptance(root, token):
    password = secrets.token_urlsafe(18) + "aB3!"
    expires = (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=40)).isoformat()
    renewed = (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=80)).isoformat()
    global_admin, dept_admin, foreign_admin, delegate, public, own_member = [Client(root) for _ in range(6)]
    global_admin.call("POST", "/setup", dict(bootstrap_token=token, username="scopeglobal",
                    password=password, real_name="Scope Owner", email="root@example.invalid"))

    def login(client, username):
        return client.call("POST", "/auth/login", {"username": username, "password": password})

    def user(username, department_id, lab_id=None, role="member"):
        values = dict(username=username, real_name=username, department_id=department_id,
                      role=role, email=username + "@example.invalid", password=password, expires_on=expires)
        if lab_id is not None:
            values["lab_id"] = lab_id
        return global_admin.call("POST", "/admin/users", values)

    def denied(client, method, path, body=None, codes=(403,404)):
        try:
            client.call(method, path, body, code=codes[0])
        except AssertionError as exc:
            assert isinstance(exc.args[0], tuple) and exc.args[0][3] in codes, exc

    login(global_admin, "scopeglobal")
    dep_a = global_admin.call("POST", "/admin/departments", {"name":"A Dept"})["id"]
    dep_b = global_admin.call("POST", "/admin/departments", {"name":"B Dept"})["id"]
    lab_a1 = global_admin.call("POST", "/admin/labs", {"name":"A1","department_id":dep_a})["id"]
    lab_a2 = global_admin.call("POST", "/admin/labs", {"name":"A2","department_id":dep_a})["id"]
    lab_b = global_admin.call("POST", "/admin/labs", {"name":"B1","department_id":dep_b})["id"]
    user("scopeadmina",dep_a,role="department_admin")
    user("scopeadminb",dep_b,role="department_admin")
    candidate = user("scopelabadm",dep_a,lab_a1)["id"]
    own = user("scopeown",dep_a,lab_a1)["id"]
    other_lab = user("scopeotherlab",dep_a,lab_a2)["id"]
    other_department = user("scopedifferentdept",dep_b,lab_b)["id"]
    not_assigned = user("scopeunassignedlab",dep_a)["id"]
    login(dept_admin,"scopeadmina")
    login(foreign_admin,"scopeadminb")
    login(delegate,"scopelabadm")
    login(own_member,"scopeown")

    def form(name, lab, until=expires):
        return dict(real_name=name, email=name+"@example.invalid", lab_id=lab,
                    student_level="graduate", expires_on=until, reason="Synthetic security QA")

    # A pending renewal was filed as a normal member before receiving authority.
    own_renewal = delegate.call("POST","/me/renewals",form("scopelabadm",lab_a1,renewed))["id"]
    own_member_renewal = own_member.call("POST","/me/renewals",form("scopeown",lab_a1,renewed))["id"]
    user_flag = f"/admin/users/{candidate}/lab-administrator"
    denied(foreign_admin,"PUT",user_flag,{"enabled":True})
    denied(delegate,"PUT",user_flag,{"enabled":True})
    dept_admin.call("PUT",user_flag,{"enabled":True})
    denied(delegate,"GET","/admin/users",codes=(401,))
    delegate_uid=login(delegate,"scopelabadm")["id"]
    assert delegate_uid==candidate

    def roster(client):
        return {item["id"]: item for item in client.call("GET","/admin/users")["items"]}

    visible = roster(delegate)
    assert {own,not_assigned,other_lab,candidate} <= visible.keys() and other_department not in visible
    assert visible[own]["can_edit"]
    assert all(not visible[i]["can_edit"] for i in (not_assigned,other_lab,candidate))
    assert other_lab in {row["id"] for row in delegate.call(
        "GET",f"/admin/users?filter.lab_id={lab_a2}")["items"]}
    for path in ("/admin/departments","/admin/settings"):
        denied(delegate,"GET",path)
    denied(delegate,"PUT",f"/admin/users/{own}/lab-administrator",{"enabled":True})
    new_member = dict(username="scopeextra",email="scopeextra@example.invalid",real_name="Scoped Extra",
                      password=password)
    denied(delegate,"POST","/admin/users",{**new_member,"lab_id":lab_a2})
    made = delegate.call("POST","/admin/users",new_member)
    assert made["department_id"]==dep_a and made["lab_id"]==lab_a1
    for target in (candidate,other_lab,other_department,not_assigned):
        denied(delegate,"PATCH",f"/admin/users/{target}",{"real_name":"Out of scope"})
        if target != candidate:
            denied(delegate,"GET",f"/admin/users/{target}")

    editable = f"/admin/users/{own}"
    for forbidden in ({"lab_id":lab_a2}, {"department_id":dep_b}, {"role":"department_admin"}):
        denied(delegate,"PATCH",editable,{"real_name":"Should never be committed",**forbidden},codes=(422,403))
        assert roster(delegate)[own]["real_name"]=="scopeown"
    delegate.call("PATCH",editable,{"real_name":"Owned Lab Member"})
    assert roster(delegate)[own]["real_name"]=="Owned Lab Member"
    delegate.call("PATCH",editable,{"state":"disabled"})
    denied(own_member,"GET","/me",codes=(401,))
    denied(own_member,"POST","/auth/login",{"username":"scopeown","password":password},codes=(401,))
    denied(delegate,"POST",f"/admin/applications/{own_member_renewal}/approve",{},codes=(409,403,404))
    delegate.call("PATCH",editable,{"state":"active"})
    login(own_member,"scopeown")

    # Global directory ownership remains separate; lab admins grant only
    # in-department resources to visible users and edit their membership slice.
    def resource(name, dept):
        return global_admin.call("POST","/admin/resources",dict(name=name,kind="server",department_ids=[dept]))["id"]

    res_a = resource("Local Resource",dep_a)
    res_a2 = resource("Second Local Resource",dep_a)
    res_b = resource("Foreign Resource",dep_b)
    local_group = global_admin.call("POST","/admin/groups",dict(name="Local Group",
                   department_ids=[dep_a],user_ids=[other_lab],resource_ids=[res_a2]))["id"]
    outside_group = global_admin.call("POST","/admin/groups",dict(name="Foreign Group",
                     department_ids=[dep_b],resource_ids=[res_b]))["id"]
    assert {res_a,res_a2} <= {row["id"] for row in delegate.call("GET","/admin/resources")["items"]}
    assert res_b not in {row["id"] for row in delegate.call("GET","/admin/resources")["items"]}
    def group(client):
        return client.call("GET",f"/admin/groups?filter.id={local_group}")["items"][0]
    assert group(delegate)["user_ids"]==[] and group(global_admin)["user_ids"]==[other_lab]
    delegate.call("PUT",editable+"/grants",{"group_ids":[local_group],"resource_ids":[res_a]})
    assert {r["id"] for r in own_member.call("GET","/me/resources")["items"]}=={res_a,res_a2}
    denied(delegate,"PUT",editable+"/grants",{"resource_ids":[res_b]})
    denied(delegate,"PUT",editable+"/grants",{"group_ids":[outside_group]})
    denied(delegate,"PUT",f"/admin/users/{other_lab}/grants",{"resource_ids":[res_a]})
    gp = f"/admin/groups/{local_group}/grants"
    denied(delegate,"PUT",gp,{"user_ids":[other_lab]})
    delegate.call("PUT",gp,{"user_ids":[],"resource_ids":[res_a]})
    assert group(global_admin)["user_ids"]==[other_lab] and group(global_admin)["resource_ids"]==[res_a]
    delegate.call("PUT",gp,{"user_ids":[own],"resource_ids":[res_a2]})
    assert set(group(global_admin)["user_ids"])=={own,other_lab} and group(delegate)["user_ids"]==[own]

    unbound = global_admin.call("POST","/admin/invitations",{"department_id":dep_a})
    inv_a = unbound["token"]
    own_invitation = delegate.call("POST","/admin/invitations",{})
    assert own_invitation["department_id"]==dep_a and own_invitation["lab_id"]==lab_a1
    resolved = public.call("POST","/public/invitations/resolve",{"token":own_invitation["token"]})
    assert resolved["lab_id"]==lab_a1 and {lab["id"] for lab in resolved["labs"]}=={lab_a1}
    denied(public,"POST","/applications",{**form("forgedowninvite",lab_a2),
          "invite_token":own_invitation["token"]},codes=(422,403))
    own_link_form=form("pinnedlabform",lab_a1)
    own_link_form.pop("lab_id")
    public.call("POST","/applications",{**own_link_form,"invite_token":own_invitation["token"]})
    pinned = delegate.call("GET","/admin/applications?filter.real_name=pinnedlabform")["items"]
    assert len(pinned)==1 and pinned[0]["snapshot"]["lab_id"]==lab_a1
    invitations = delegate.call("GET","/admin/invitations")["items"]
    assert own_invitation["id"] in {iv["id"] for iv in invitations}
    assert unbound["id"] not in {iv["id"] for iv in invitations}
    denied(delegate,"DELETE",f"/admin/invitations/{unbound['id']}",{})
    delegate.call("DELETE",f"/admin/invitations/{own_invitation['id']}",{})
    denied(public,"POST","/public/invitations/resolve",{"token":own_invitation["token"]},codes=(410,))
    inv_b = global_admin.call("POST","/admin/invitations",{"department_id":dep_b})["token"]
    names = ("firstownlab","firstotherlab","firstotherdept")
    for name,lab,inv in zip(names,(lab_a1,lab_a2,lab_b),(inv_a,inv_a,inv_b)):
        public.call("POST","/applications",{**form(name,lab),"invite_token":inv})
    rows = global_admin.call("GET","/admin/applications?filter.status=pending")["items"]
    by_name = {r["snapshot"]["real_name"]:r["id"] for r in rows}
    aid, foreign_aid, foreign_dep_aid = [by_name[n] for n in names]

    def applications(client):
        return {row["id"] for row in client.call("GET","/admin/applications?filter.status=pending")["items"]}

    assert {aid,own_member_renewal} <= applications(delegate)
    assert applications(delegate).isdisjoint({own_renewal,foreign_aid,foreign_dep_aid})
    assert {aid,foreign_aid} <= applications(dept_admin)
    assert foreign_dep_aid in applications(foreign_admin)
    for target in (own_renewal,foreign_aid,foreign_dep_aid):
        denied(delegate,"GET",f"/admin/applications/{target}/defaults")
        denied(delegate,"POST",f"/admin/applications/{target}/approve",
               {"username":"unwantedapproval","password":password})
        denied(delegate,"POST",f"/admin/applications/{target}/reject",{"reason":"Denied"})
    defaults = delegate.call("GET",f"/admin/applications/{aid}/defaults")
    assert defaults["username"] and defaults["password"]
    bad_grants = ({"group_ids":[outside_group]},{"resource_ids":[res_b]},
                  {"department_id":dep_b},{"role":"department_admin"})
    credentials = {"username":defaults["username"],"password":defaults["password"]}
    for fields in bad_grants:
        denied(delegate,"POST",f"/admin/applications/{aid}/approve",
               {**credentials, **fields},codes=(403,422))
    assert aid in applications(delegate)
    approved = delegate.call("POST",f"/admin/applications/{aid}/approve",
                             {**credentials,"group_ids":[local_group],"resource_ids":[res_a]})
    approved_user = global_admin.call("GET",f"/admin/users/{approved['user_id']}")
    assert approved_user["role"]=="member" and approved_user["lab_id"]==lab_a1
    assert approved_user["department_id"]==dep_a and approved_user["group_ids"]==[local_group]
    assert approved_user["resource_ids"]==[res_a]
    denied(delegate,"POST",f"/admin/applications/{own_member_renewal}/approve",{"resource_ids":[res_b]})
    delegate.call("POST",f"/admin/applications/{own_member_renewal}/approve",{"resource_ids":[res_a2]})
    assert own_member.call("GET","/me")["expires_on"]==renewed

    # Renewals are historical snapshots: their ability to authorize remaining
    # changes must be checked against the current owner role and scope.
    stale = own_member.call("POST","/me/renewals",form("scopeown",lab_a1,renewed))["id"]
    global_admin.call("PATCH",f"/admin/users/{own}",{"lab_id":lab_a2})
    denied(delegate,"GET",f"/admin/applications/{stale}/defaults")
    denied(delegate,"POST",f"/admin/applications/{stale}/approve",{},codes=(403,404))
    assert not roster(delegate)[own]["can_edit"]
    denied(delegate,"PATCH",editable,{"state":"disabled"})

    # Preference isn't authority; explicitly revoked, transferred, or disabled
    # delegates are never kept alive by active sessions or the old lab ID.
    global_admin.call("PATCH","/me/preferences",{"preferred_department_id":dep_a})
    assert global_admin.call("GET","/me")["department_id"] is None
    global_admin.call("PATCH",f"/admin/users/{candidate}",{"lab_id":lab_a2})
    denied(delegate,"GET","/admin/users",codes=(401,403,404))
    login(delegate,"scopelabadm")
    denied(delegate,"GET","/admin/users")
    dept_admin.call("PUT",user_flag,{"enabled":True})
    login(delegate,"scopelabadm")
    assert roster(delegate)[own]["can_edit"] and not roster(delegate)[approved["user_id"]]["can_edit"]
    global_admin.call("PATCH",f"/admin/users/{candidate}",{"state":"disabled"})
    denied(delegate,"GET","/admin/users",codes=(401,403))
    denied(delegate,"POST","/auth/login",{"username":"scopelabadm","password":password},codes=(401,))
    global_admin.call("PATCH",f"/admin/users/{candidate}",{"state":"active"})
    login(delegate,"scopelabadm")
    dept_admin.call("PUT",user_flag,{"enabled":False})
    denied(delegate,"GET","/admin/users",codes=(401,403,404))
    login(delegate,"scopelabadm")
    denied(delegate,"GET","/admin/users")
    assert own_renewal in applications(global_admin) and foreign_aid in applications(global_admin)
    print("PASS: real PG+HTTP exact lab/dept, stale and transferred principals, safe edit/disable, no self or foreign approvals, authorized own lab grant/approval, hidden group members preserved, no out-of-scope delegation.")


if __name__ == "__main__":
    check.run = lambda root, token: acceptance(root, token)
    check.main()
