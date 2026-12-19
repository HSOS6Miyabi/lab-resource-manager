// Browser checks for the directory editor with synthetic API responses.
import assert from "node:assert/strict";
import { createServer as createHttpServer } from "node:http";
import { createServer } from "vite";
import { chromium } from "playwright";

const vite = await createServer({
  configFile: false,
  optimizeDeps: { noDiscovery: true, include: [] },
  server: { middlewareMode: true, hmr: false },
  logLevel: "error",
});
const server = createHttpServer(vite.middlewares);
await new Promise((resolve, reject) => {
  server.once("error", reject);
  server.listen(0, "127.0.0.1", resolve);
});
const base = "http://127.0.0.1:" + server.address().port;
const group = { id: 501, name: "成像门户组", department_ids: [10], directory_gid: 2001, posix_gid: 2001 };
const user = { id: 21, username: "fixture_member", real_name: "示例成员", role: "member", state: "active", department_id: 10, lab_id: 11, directory_managed: true };
const groupData = { name: "成像目录组", dn: "cn=fixture-group", revision: "group-1", fields: { gidNumber: "2001", description: "原组说明" } };
const userData = {
  name: "示例成员", dn: "uid=fixture-member", revision: "user-1", shells: ["/bin/sh", "/bin/bash"],
  fields: { displayName: "示例成员", sn: "示例", givenName: "成员", loginShell: "/bin/sh", sshPublicKey: ["ssh-ed25519 FIXTURE-OLD"] },
};
const writes = [];
const errors = [];
const items = (rows) => ({ items: rows, total: rows.length });
async function checkLabels(editor) {
  const invalid = await editor.evaluate((dialog) =>
    Array.from(dialog.querySelectorAll("label[for]")).flatMap((label) => {
      const matches = document.querySelectorAll("#" + CSS.escape(label.htmlFor));
      return matches.length !== 1 || !dialog.contains(label.control) ? [label.htmlFor] : [];
    }));
  assert.deepEqual(invalid, [], "Directory labels must reference unique controls in their dialog");
}
let browser;
let page;
try {
  browser = await chromium.launch({ executablePath: process.env.CHROMIUM_BIN, headless: true });
  page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  page.setDefaultTimeout(7500);
  page.on("pageerror", (error) => errors.push(error.stack || error.message));
  await page.route("**/*", async (route) => {
    const url = new URL(route.request().url());
    if (url.origin === base) await route.continue();
    else { errors.push("Unexpected external request"); await route.abort(); }
  });
  await page.route("**/api/v1/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname.split("/api/v1")[1];
    const method = request.method();
    let body = items([]);
    if (method !== "GET") {
      writes.push({ path, method, body: request.postDataJSON() });
      if (path === "/admin/directory/groups/2001" && method === "PUT") {
        Object.assign(groupData.fields, writes.at(-1).body.changes);
        groupData.revision = "group-2";
      }
      if (path === "/admin/users/21/directory" && method === "PUT") {
        Object.assign(userData.fields, writes.at(-1).body.changes);
        userData.revision = "user-2";
      }
      body = {};
    } else if (path === "/setup") body = { initialized: true };
    else if (path === "/me") body = { id: 1, username: "fixture_admin", real_name: "示例管理员", role: "admin", department_id: null };
    else if (path === "/admin/departments") body = items([{ id: 10, name: "成像部门" }]);
    else if (path === "/admin/groups") body = items([group]);
    else if (path === "/admin/labs") body = items([{ id: 11, name: "成像课题组", department_id: 10, active: true }]);
    else if (path === "/admin/users") body = items([user]);
    else if (path === "/admin/users/21") body = user;
    else if (path === "/admin/directory/groups") body = items([{ name: "成像目录组", gid: 2001 }, { name: "信号目录组", gid: 2002 }]);
    else if (path === "/admin/directory/groups/2001") body = groupData;
    else if (path === "/admin/users/21/directory") body = userData;
    else if (path === "/admin/groups/501/ldap-status") body = { state: "not_requested" };
    await route.fulfill({ json: body });
  });
  await page.goto(base + "/#/admin/groups");
  await page.getByRole("button", { name: "LDAP 目录组" }).click();
  const list = page.getByRole("dialog", { name: /LDAP 目录组/ });
  await list.getByRole("searchbox", { name: "搜索目录组" }).fill("2001");
  assert.equal(await list.getByRole("button", { name: /信号目录组/ }).count(), 0);
  await list.getByRole("button", { name: /成像目录组/ }).click();
  let editor = page.getByRole("dialog", { name: "LDAP 属性 · 成像目录组" });
  await editor.waitFor();
  await checkLabels(editor);
  await editor.getByLabel("组说明").fill("目录组说明已更新");
  await editor.getByRole("button", { name: "保存更改" }).click();
  await editor.waitFor({ state: "hidden" });
  assert.deepEqual(writes.at(-1), { path: "/admin/directory/groups/2001", method: "PUT", body: { revision: "group-1", changes: { description: "目录组说明已更新" } } });
  await list.getByRole("button", { name: "关闭" }).click();

  const groupRow = page.locator("tr").filter({ hasText: group.name });
  await groupRow.getByRole("button", { name: "编辑", exact: true }).click();
  const groupForm = page.getByRole("dialog", { name: "编辑用户组" });
  await groupForm.getByRole("button", { name: "编辑 LDAP 属性" }).click();
  editor = page.getByRole("dialog", { name: "LDAP 属性 · 成像目录组" });
  await editor.waitFor();
  await checkLabels(editor);
  await editor.getByLabel("组说明").fill("直接编辑组说明");
  await editor.getByRole("button", { name: "保存更改" }).click();
  await editor.waitFor({ state: "hidden" });
  assert.deepEqual(writes.at(-1), { path: "/admin/directory/groups/2001", method: "PUT", body: { revision: "group-2", changes: { description: "直接编辑组说明" } } });
  await groupForm.getByRole("button", { name: "关闭" }).click();

  await page.goto(base + "/#/admin/users");
  await page.locator("tr").filter({ hasText: user.username }).getByRole("button", { name: "编辑", exact: true }).click();
  const userForm = page.getByRole("dialog", { name: "编辑用户" });
  await userForm.getByRole("button", { name: "LDAP 属性与 SSH 公钥" }).click();
  editor = page.getByRole("dialog", { name: "LDAP 属性 · 示例成员" });
  await editor.waitFor();
  await checkLabels(editor);
  await editor.getByLabel("显示名称").fill("更新成员");
  await editor.getByLabel("登录 Shell").selectOption("/bin/bash");
  await editor.getByLabel("每行一条 OpenSSH 公钥").fill("ssh-ed25519 FIXTURE-NEW");
  await editor.getByRole("button", { name: "保存更改" }).click();
  await editor.waitFor({ state: "hidden" });
  assert.deepEqual(writes.at(-1), {
    path: "/admin/users/21/directory", method: "PUT", body: { revision: "user-1", changes: { loginShell: "/bin/bash", displayName: "更新成员", sshPublicKey: ["ssh-ed25519 FIXTURE-NEW"] } },
  });

  await userForm.getByRole("button", { name: "重置密码" }).click();
  const reset = page.getByRole("dialog", { name: "重置密码 · 示例成员" });
  await reset.waitFor();
  await checkLabels(reset);
  await reset.getByLabel(/^新密码/).fill("SyntheticOnly1!");
  await reset.getByLabel("确认新密码").fill("DifferentOnly1!");
  await reset.getByRole("button", { name: "确认重置" }).click();
  await reset.getByRole("alert").getByText("两次输入的密码不一致").waitFor();
  assert.equal(writes.length, 3);
  await reset.getByLabel("确认新密码").fill("SyntheticOnly1!");
  await reset.getByRole("button", { name: "确认重置" }).click();
  await reset.waitFor({ state: "hidden" });
  assert.deepEqual(writes.at(-1), { path: "/admin/users/21/reset-password", method: "POST", body: { revision: "user-2", new_password: "SyntheticOnly1!" } });
  assert.deepEqual(errors, []);
  console.log("PASS: directory group search and editing, user attribute changes, and password confirmation.");
} catch (error) {
  if (page) console.error("Open dialogs:", await page.locator("dialog[open]").evaluateAll((dialogs) =>
    dialogs.map((dialog) => ({ label: dialog.getAttribute("aria-label"), text: dialog.innerText }))));
  console.error("Browser errors:", errors);
  throw error;
} finally {
  await browser?.close();
  await new Promise((resolve) => server.close(resolve));
  await vite.close();
}
