import test from "node:test";
import assert from "node:assert/strict";
import {
  canVisitAdmin,
  isManager,
  isGlobalAdmin,
  roleLabel,
  managerLanding,
} from "../src/roles.js";
test("global and departmental roles are not interchangeable", () => {
  const global = { role: "admin", department_id: null };
  const scoped = { role: "department_admin", department_id: 9, is_admin: true };
  assert(canVisitAdmin(global, "admin/settings"));
  assert(!canVisitAdmin(scoped, "admin/settings"));
  assert(canVisitAdmin(global, "admin/apps"));
  assert(!canVisitAdmin(scoped, "admin/apps"));
  assert(!canVisitAdmin({ role: "member", department_id: 9 }, "admin/apps"));
  assert(!canVisitAdmin(scoped, "admin/directory"));
  assert(!canVisitAdmin(scoped, "admin/departments"));
  assert(!isGlobalAdmin(scoped));
  assert.equal(roleLabel(scoped), "部门管理员");
});
test("unknown roles or missing department do not unlock controls", () => {
  assert(!isManager({ role: "department_admin" }));
  assert.equal(managerLanding({ role: "editor", is_admin: true }), "resources");
  assert.equal(
    managerLanding({ role: "member", department_id: 4 }),
    "resources",
  );
  assert(!canVisitAdmin({ role: "admin" }, "admin/missing"));
});
