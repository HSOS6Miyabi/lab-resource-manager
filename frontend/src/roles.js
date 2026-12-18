// The API enforces these independently. This module only controls navigation.
export const isGlobalAdmin = (u) =>
  (u?.role === "admin" || (u?.role == null && u?.is_admin === true)) &&
  u.department_id == null;
export const isDepartmentAdmin = (u) =>
  u?.role === "department_admin" &&
  Number.isSafeInteger(u.department_id) &&
  u.department_id > 0;
export const isLabAdmin = (u) => u?.role === "lab_admin" &&
  Number.isSafeInteger(u.department_id) && u.department_id > 0 &&
  Number.isSafeInteger(u.lab_id) && u.lab_id > 0;
export const isManager = (u) => isGlobalAdmin(u) || isDepartmentAdmin(u) || isLabAdmin(u);
export const adminRoutes = [
  ["admin/applications", "check"],
  ["admin/invitations", "key"],
  ["admin/users", "users"],
  ["admin/groups", "users"],
  ["admin/resources", "server"],
  ["admin/apps", "grid"],
  ["admin/labs", "book"],
  ["admin/departments", "users"],
  ["admin/directory", "key"],
  ["admin/settings", "settings"],
  ["admin/resource-login-logs", "clock"],
  ["admin/audit", "file"],
];
// Department routes are explicitly opted in after their server-side scope is integrated.
const departmentRoutes = new Set([
  "admin/applications",
  "admin/invitations",
  "admin/users",
  "admin/groups",
  "admin/resources",
  "admin/labs",
  "admin/resource-login-logs",
  "admin/audit",
]);
export const canVisitAdmin = (u, path) =>
  adminRoutes.some(([p]) => p === path) &&
  (isGlobalAdmin(u) || ((isDepartmentAdmin(u) || isLabAdmin(u)) && departmentRoutes.has(path)));
export const managerLanding = (u) =>
  canVisitAdmin(u, "admin/applications") ? "admin/applications" : "resources";
export const roleLabel = (u) =>
  isGlobalAdmin(u)
    ? "全局管理员"
    : isDepartmentAdmin(u)
      ? "部门管理员"
      : isLabAdmin(u) ? "课题组管理员" : "成员";
