#!/usr/bin/env python3
"""Disposable PostgreSQL/HTTP contract for shared groups and native Linux host rosters."""
from core_e2e import Client, main
import core_e2e


def verify_shared_posix_resources(root, bootstrap_token):
    admin, dep_admin, user_a, user_b, host = [Client(root) for _ in range(5)]
    password = "Synthetic-12!Pass"
    admin.call("POST", "/setup", dict(
        bootstrap_token=bootstrap_token, username="verifyadmin",
        real_name="Isolated administrator", email="root@example.invalid",
        password=password,
    ))
    admin.call("POST", "/auth/login", {"username": "verifyadmin", "password": password})
    department = lambda name: admin.call("POST", "/admin/departments", {"name": name})["id"]
    da, db, dc = map(department, ("Group verify A", "Group verify B", "Group verify C"))

    def user(name, dept, role="member"):
        return admin.call("POST", "/admin/users", dict(
            username=name, real_name=name, email=f"{name}@example.invalid",
            password=password, department_id=dept, role=role,
        ))

    user("localgroupadmin", da, "department_admin")
    person_a, person_b, person_c = [
        user(name, dept) for name, dept in (("verifya", da), ("verifyb", db), ("verifyc", dc))
    ]
    for c, name in ((dep_admin, "localgroupadmin"), (user_a, "verifya"), (user_b, "verifyb")):
        c.call("POST", "/auth/login", {"username": name, "password": password})
    pub = lambda name, depts: admin.call("POST", "/admin/resources", {
        "name": name, "kind": "server", "department_ids": depts,
    })["id"]
    only_a, common, wider = pub("A only", [da]), pub("A/B both", [da, db]), pub("A/B/C all", [da, db, dc])

    ids = lambda c: {r["id"] for r in c.call("GET", "/me/resources")["items"]}
    before = {"department_ids": [da, db], "posix_gid": 17001,
              "user_ids": [person_a["id"], person_b["id"]], "name": "Verified shared group"}
    admin.call("POST", "/admin/groups", {**before, "resource_ids": [only_a]}, 403)
    admin.call("POST", "/admin/groups", {**before, "posix_gid": 65534}, 422)
    admin.call("POST", "/admin/groups", {**before, "user_ids": [person_c["id"]]}, 403)
    gid = admin.call("POST", "/admin/groups", {**before, "resource_ids": [common, wider]})["id"]
    detail = f"/admin/groups/{gid}"
    def read_group():
        return next(row for row in admin.call("GET", "/admin/groups")["items"] if row["id"] == gid)

    state = read_group()
    assert state["posix_gid"] == 17001 and set(state["department_ids"]) == {da, db}
    assert state["department_id"] is None
    assert admin.call("GET", detail + "/ldap-status")["state"] == "disabled"
    dep_admin.call("GET", detail + "/ldap-status", code=403)
    assert ids(user_a) == ids(user_b) == {common, wider}
    admin.call("POST", "/admin/groups", {**before, "name": "Conflicting POSIX gid"}, 409)
    assert gid not in [r["id"] for r in dep_admin.call("GET", "/admin/groups")["items"]]
    dep_admin.call("PATCH", detail, {"name": "Not permitted"}, 404)
    assert {r["id"] for r in admin.call("GET", f"/admin/resources?filter.department_ids={da},{db}")["items"]} == {common, wider}

    token = admin.call("POST", f"/admin/resources/{common}/host-token", {})["token"]

    def roster():
        return {u["username"]: u for u in host.call(
            "GET", "/host/grants", extra={"Authorization": "Bearer " + token}
        )["users"]}

    def supplemental(r):
        return any(g["gid_number"] == 17001 and g["name"] == f"lab-g-{gid}" for g in r["unix_groups"])

    before_host = roster()
    assert set(before_host) == {"verifya", "verifyb"}
    for c, name in ((user_a, "verifya"), (user_b, "verifyb")):
        row = before_host[name]
        assert row["gid_number"] == c.call("GET", "/me")["gid_number"] != 17001
        assert supplemental(row)

    # Single-department administrator can update own direct assignments without
    # silently stripping a shared membership they have no authority to manage.
    dep_admin.call("PUT", f"/admin/users/{person_a['id']}/grants", {
        "resource_ids": [common], "group_ids": [],
    })
    assert ids(user_a) == {common, wider}
    assert supplemental(roster()["verifya"])
    admin.call("PATCH", f"/admin/resources/{common}", {"department_ids": [da]})
    assert ids(user_a) == {common, wider} and ids(user_b) == {wider}
    assert set(roster()) == {"verifya"} and not supplemental(roster()["verifya"])
    admin.call("PATCH", f"/admin/resources/{common}", {"department_ids": [da, db]})
    assert ids(user_a) == {common, wider} and ids(user_b) == {wider}
    assert common not in read_group()["resource_ids"]

    # Group narrowing revokes a now-foreign membership without restoring it
    # when the global admin later broadens the group to the prior department set.
    admin.call("PATCH", detail, {"department_ids": [da]})
    assert ids(user_b) == set() and ids(user_a) == {common, wider}
    admin.call("PATCH", detail, {"department_ids": [da, db]})
    assert ids(user_b) == set()
    assert person_b["id"] not in read_group()["user_ids"]
    print("PASS: A/B resource intersection, global GID uniqueness, local admin boundary, native GID projection, stable primary GID, detach/narrow authorization invalidation and no resurrection.")


if __name__ == "__main__":
    core_e2e.run = verify_shared_posix_resources
    main()
