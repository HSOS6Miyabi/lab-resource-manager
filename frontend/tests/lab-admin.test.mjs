import test from "node:test";
import assert from "node:assert/strict";
import {
  adminRoutes,
  canVisitAdmin,
  isLabAdmin,
  managerLanding,
  roleLabel,
} from "../src/roles.js";

test("lab administrators use department management navigation only with concrete scope", () => {
  const lab = { role: "lab_admin", department_id: 2, lab_id: 4 };
  const dept = { role: "department_admin", department_id: 2 };
  assert.equal(isLabAdmin(lab), true);
  assert.equal(roleLabel(lab), "课题组管理员");
  assert.equal(managerLanding(lab), "admin/applications");
  for (const [route] of adminRoutes)
    assert.equal(canVisitAdmin(lab, route), canVisitAdmin(dept, route));
  for (const missing of [
    { ...lab, lab_id: null },
    { ...lab, department_id: null },
    { ...lab, lab_id: "4" },
  ]) {
    assert.equal(managerLanding(missing), "resources");
    assert.equal(canVisitAdmin(missing, "admin/users"), false);
  }
});
