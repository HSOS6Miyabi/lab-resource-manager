#!/usr/bin/env python3
"""Real PostgreSQL: independent scoped writes, POSIX GID races, and no grant resurrection."""
import concurrent.futures
import secrets
import threading

import core_e2e as check


def run(root, token):
    pw = secrets.token_urlsafe(18) + "aB3!"
    a, b, local, member_a, member_b = [check.Client(root) for _ in range(5)]
    a.call("POST", "/setup", dict(bootstrap_token=token, username="scopeadmin", password=pw,
                                 real_name="Scope Admin", email="root@example.invalid"))

    def login(client, username):
        return client.call("POST", "/auth/login", dict(username=username, password=pw))

    login(a, "scopeadmin")
    login(b, "scopeadmin")
    dep_a, dep_b, dep_c = [
        a.call("POST", "/admin/departments", {"name": "Scope " + suffix})["id"] for suffix in "ABC"]
    scope = [dep_a, dep_b]

    def user(suffix, department_id, role="member"):
        return a.call("POST", "/admin/users", dict(username="unit" + suffix, password=pw,
                      real_name="Unit " + suffix, email=suffix + "@example.invalid",
                      department_id=department_id, role=role))

    a1, b1, c1 = [user(suffix, dep) for suffix, dep in zip("abc", [dep_a, dep_b, dep_c])]
    user("admin", dep_a, "department_admin")
    login(local, "unitadmin")
    login(member_a, "unita")
    login(member_b, "unitb")

    def resource(name, deps):
        return a.call("POST", "/admin/resources", dict(kind="server", name=name,
                      department_ids=deps))["id"]

    s_ab = resource("AB", scope)
    s_a = resource("A", [dep_a])
    s_abc = resource("ABC", [dep_a, dep_b, dep_c])
    assert {x["id"] for x in a.call("GET", f"/admin/resources?filter.department_ids={dep_a},{dep_b}")["items"]} == {s_ab,s_abc}
    assert {x["id"] for x in a.call("GET", f"/admin/users?filter.department_ids={dep_b},{dep_c}")["items"]} == {b1["id"],c1["id"]}

    def create(client, name, gid, **kw):
        return client.call("POST", "/admin/groups", dict(name=name, department_ids=scope,
                           posix_gid=gid, **kw))

    # Both valid portal writes race to reserve the same numeric Linux identity.
    gate = threading.Barrier(2)
    def gid_writer(client, suffix):
        gate.wait(timeout=10)
        try:
            return 200, create(client, "Parallel " + suffix, 2147484001)["id"]
        except AssertionError as exc:
            assert exc.args[0][3] == 409, exc
            return 409,None

    with concurrent.futures.ThreadPoolExecutor() as pool:
        pending = [pool.submit(gid_writer, client, suffix) for client, suffix in [(a,"X"),(b,"Y")]]
        results = [p.result() for p in pending]
    assert sorted(status for status, _ in results) == [200,409]
    gid_group = next(id for _,id in results if id)
    group_path = f"/admin/groups/{gid_group}"
    assert [g["id"] for g in a.call("GET", f"/admin/groups?filter.department_id={dep_b}&filter.posix_gid=2147484001")["items"]] == [gid_group]
    assert not local.call("GET", "/admin/groups")["items"]
    local.call("PATCH", group_path, {"name":"Denied"},404)
    local.call("POST", "/admin/groups", {"name":"Local GID", "posix_gid":12000},403)
    a.call("PATCH",group_path,{"posix_gid":a1["gid_number"]},409)
    a.call("PATCH",group_path,{"posix_gid":65534},422)
    a.call("PATCH",group_path,{"resource_ids":[s_a]},403)
    a.call("PATCH",group_path,{"user_ids":[c1["id"]],"resource_ids":[s_ab]},403)
    a.call("PATCH",group_path,{"user_ids":[a1["id"],b1["id"]],"resource_ids":[s_ab]})
    a.call("PUT",f"/admin/users/{a1['id']}/grants",{"group_ids":[gid_group], "resource_ids":[s_ab]})
    local.call("PUT",f"/admin/users/{a1['id']}/grants",{"group_ids":[gid_group]},403)
    local.call("PUT",f"/admin/users/{a1['id']}/grants",{"group_ids":[]})
    assert gid_group in a.call("GET",f"/admin/users/{a1['id']}")["group_ids"]
    assert gid_group not in local.call("GET",f"/admin/users/{a1['id']}")["group_ids"]
    h = {"Authorization":"Bearer "+a.call("POST",f"/admin/resources/{s_ab}/host-token",{})["token"]}

    def host():
        return {m["id"]:m for m in a.call("GET","/host/grants",extra=h)["users"]}

    assert host()[a1["id"]]["gid_number"] == a1["gid_number"]
    assert {"name":f"lab-g-{gid_group}","gid_number":2147484001} in host()[a1["id"]]["unix_groups"]
    assert b1["id"] in host()
    a.call("PATCH",f"/admin/resources/{s_ab}",{"department_ids":[dep_a]})
    left = host()
    assert set(left)=={a1["id"]} and {g["gid_number"] for g in left[a1["id"]]["unix_groups"]}=={a1["gid_number"]}
    a.call("PATCH",f"/admin/resources/{s_ab}",{"department_ids":scope})
    assert set(host())=={a1["id"]}
    a.call("PATCH",group_path,{"resource_ids":[s_ab,s_abc]})
    # Scope expansion takes away the no-longer-everywhere edge; replacement is atomic.
    a.call("PATCH",group_path,{"department_ids":[dep_a,dep_b,dep_c],"resource_ids":[s_ab]},403)
    a.call("PATCH",group_path,{"department_ids":[dep_a,dep_b,dep_c]})
    row = a.call("GET",f"/admin/groups?filter.id={gid_group}")["items"][0]
    assert row["department_ids"]==[dep_a,dep_b,dep_c] and row["resource_ids"]==[s_abc]
    a.call("PATCH",f"/admin/users/{b1['id']}",{"department_id":dep_c})
    assert a.call("GET",f"/admin/users/{b1['id']}")["group_ids"]==[]
    b1_again = login(member_b,"unitb")
    assert b1_again["department_id"]==dep_c and not member_b.call("GET","/me/resources")["items"]
    a.call("PATCH",group_path,{"posix_gid":None})
    assert a.call("GET",f"/admin/groups?filter.id={gid_group}")["items"][0]["posix_gid"] is None
    print("PASS: shared scope and eligibility filters, global POSIX reservation race, local edit isolation, exact host GID, detach/no resurrection, atomic scope changes, transfer revocation.")


if __name__ == "__main__":
    check.run = lambda root,token:run(root,token)
    check.main()
