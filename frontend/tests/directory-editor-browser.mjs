// Browser checks for the directory editor with synthetic API responses.
import assert from "node:assert/strict";
import { mkdir } from "node:fs/promises";
import { createServer as createHttpServer } from "node:http";
import { join } from "node:path";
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
const group = { id: 501, name: "成像门户组", description: "原组说明", department_ids: [10], directory_gid: 2001, posix_gid: 2001 };
const user = { id: 21, username: "fixture_member", real_name: "示例成员", email: "member@example.test", role: "member", state: "active", department_id: 10, lab_id: 11, expires_on: null, directory_managed: true };
const groupData = { name: "成像目录组", dn: "cn=fixture-group", revision: "group-1", fields: { gidNumber: "2001", displayName: "成像目录组", description: "目录组说明" } };
const userData = {
  name: "示例成员", dn: "uid=fixture-member", revision: "user-1", shells: ["/bin/sh", "/bin/bash"],
  fields: { uidNumber: "1000002", gidNumber: "1000001", homeDirectory: "/home/fixture_member", displayName: "示例成员", sn: "示例", givenName: "成员", employeeType: "member", loginShell: "/bin/sh", sshPublicKey: ["ssh-ed25519 FIXTURE-OLD"] },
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
async function checkHiddenFields(editor, names) {
  for (const name of names) {
    assert.equal(await editor.locator('[name="' + name + '"]').count(), 0, name + " must not be editable");
  }
}
let browser;
let page;
try {
  const screenshotDir = process.env.DIRECTORY_SCREENSHOT_DIR;
  if (screenshotDir) await mkdir(screenshotDir);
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
      if (path === "/admin/groups/501" && method === "PATCH") Object.assign(group, writes.at(-1).body);
      if (path === "/admin/users/21" && method === "PATCH" && writes.at(-1).body.directory) {
        Object.assign(userData.fields, writes.at(-1).body.directory.changes);
        if (writes.at(-1).body.email) user.email = writes.at(-1).body.email;
        if (writes.at(-1).body.real_name) user.real_name = writes.at(-1).body.real_name;
        userData.revision = "user-2";
      }
      body = {};
    } else if (path === "/setup") body = { initialized: true };
    else if (path === "/me") body = { id: 1, username: "fixture_admin", real_name: "示例管理员", role: "admin", department_id: null };
    else if (path === "/admin/settings") body = { shells: ["/bin/bash", "/bin/sh"], default_shell: "/bin/bash", directory_create: true, default_gid: 1000001 };
    else if (path === "/admin/departments") body = items([{ id: 10, name: "成像部门" }]);
    else if (path === "/admin/groups") body = { ...items([group]), page: Number(new URL(request.url()).searchParams.get("page") || 1), page_size: Number(new URL(request.url()).searchParams.get("page_size") || 25) };
    else if (path === "/admin/labs") body = items([{ id: 11, name: "成像课题组", department_id: 10, active: true }]);
    else if (path === "/admin/users") body = { ...items([user]), page: Number(new URL(request.url()).searchParams.get("page") || 1), page_size: Number(new URL(request.url()).searchParams.get("page_size") || 25) };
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
  await checkHiddenFields(editor, ["displayName", "description"]);
  await editor.getByRole("button", { name: "关闭" }).click();
  await list.getByRole("button", { name: "关闭" }).click();

  const groupRow = page.locator("tr").filter({ hasText: group.name });
  await groupRow.getByRole("button", { name: "编辑", exact: true }).click();
  const groupForm = page.getByRole("dialog", { name: "编辑用户组" });
  await groupForm.waitFor();
  await checkLabels(groupForm);
  await checkHiddenFields(groupForm.locator(".user-directory"), ["displayName", "description"]);
  await groupForm.getByLabel("简要说明").fill("用户组说明已更新");
  await groupForm.getByRole("button", { name: "保存用户组" }).click();
  await groupForm.waitFor({ state: "hidden" });
  assert.equal(writes.at(-1).path, "/admin/groups/501");
  assert.equal(writes.at(-1).method, "PATCH");
  assert.equal(writes.at(-1).body.description, "用户组说明已更新");
  assert.equal(Object.hasOwn(writes.at(-1).body, "directory"), false);

  await page.goto(base + "/#/admin/users");
  await page.locator("tr").filter({ hasText: user.username }).getByRole("button", { name: "编辑", exact: true }).click();
  const userForm = page.getByRole("dialog", { name: "编辑用户" });
  await userForm.waitFor();
  await checkLabels(userForm);
  await checkHiddenFields(userForm, ["displayName", "sn", "givenName", "employeeType"]);
  assert.equal(await userForm.getByRole("button", { name: "LDAP 属性与 SSH 公钥" }).count(), 0);
  await userForm.locator('[name="email"]').fill("updated@example.test");
  await userForm.getByLabel("真实姓名").fill("更新成员");
  await userForm.getByLabel("登录 Shell").selectOption("/bin/bash");
  await userForm.getByLabel("每行一条 OpenSSH 公钥").fill("ssh-ed25519 FIXTURE-NEW");
  await userForm.getByRole("button", { name: "保存用户" }).click();
  await userForm.waitFor({ state: "hidden" });
  const saved = writes.at(-1);
  assert.equal(saved.path, "/admin/users/21");
  assert.equal(saved.method, "PATCH");
  assert.equal(saved.body.email, "updated@example.test");
  assert.equal(saved.body.real_name, "更新成员");
  assert.deepEqual(saved.body.directory, { revision: "user-1", changes: {
    loginShell: "/bin/bash", sshPublicKey: ["ssh-ed25519 FIXTURE-NEW"],
  } });

  await page.locator("tr").filter({ hasText: user.username }).getByRole("button", { name: "编辑", exact: true }).click();
  await userForm.waitFor();
  await userForm.getByRole("button", { name: "重置密码" }).click();
  const reset = page.getByRole("dialog", { name: /^重置密码 · / });
  await reset.waitFor();
  await checkLabels(reset);
  const writesBeforeReset = writes.length;
  await reset.getByLabel(/^新密码/).fill("SyntheticOnly1!");
  await reset.getByLabel("确认新密码").fill("DifferentOnly1!");
  await reset.getByRole("button", { name: "确认重置" }).click();
  await reset.getByRole("alert").getByText("两次输入的密码不一致").waitFor();
  assert.equal(writes.length, writesBeforeReset);
  await reset.getByLabel("确认新密码").fill("SyntheticOnly1!");
  await reset.getByRole("button", { name: "确认重置" }).click();
  await reset.waitFor({ state: "hidden" });
  assert.deepEqual(writes.at(-1), { path: "/admin/users/21/reset-password", method: "POST", body: { revision: "user-2", new_password: "SyntheticOnly1!" } });
  await userForm.getByRole("button", { name: "关闭" }).click();

  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 900 });
    await page.getByRole("button", { name: /新增用户/ }).click();
    const create = page.getByRole("dialog", { name: "新增用户" });
    await create.waitFor();
    await checkLabels(create);
    await checkHiddenFields(create, ["displayName", "sn", "givenName", "employeeType"]);
    for (const name of ["username", "student_number", "loginShell", "uidNumber", "gidNumber", "sshPublicKey"]) {
      assert.equal(await create.locator('[name="' + name + '"]').isVisible(), true, width + " " + name + " must be visible");
    }
    assert.equal(await create.getByLabel("登录 Shell").inputValue(), "/bin/bash");
    const bounds = await create.evaluate((dialog) => ({
      viewport: innerWidth,
      document: document.documentElement.scrollWidth,
      dialog: dialog.clientWidth,
      dialogScroll: dialog.scrollWidth,
    }));
    assert.ok(bounds.document <= bounds.viewport + 1 && bounds.dialogScroll <= bounds.dialog + 1,
      width + " new user form has horizontal overflow: " + JSON.stringify(bounds));
    if (screenshotDir) {
      await page.screenshot({ path: join(screenshotDir, `new-user-${width}.png`), animations: "disabled" });
      await create.getByLabel("登录 Shell").scrollIntoViewIfNeeded();
      await page.screenshot({ path: join(screenshotDir, `new-user-directory-${width}.png`), animations: "disabled" });
    }
    if (width === 1440) {
      await create.getByLabel("真实姓名").fill("新建成员");
      await create.getByLabel("用户名").fill("fixture_new");
      await create.getByLabel("初始密码").fill("SyntheticOnly1!");
      await create.locator('[name="email"]').fill("new@example.test");
      await create.getByLabel("学号").fill("20260001");
      await create.getByLabel("登录 Shell").selectOption("/bin/sh");
      await create.getByLabel("每行一条 OpenSSH 公钥").fill("ssh-ed25519 FIXTURE-CREATE");
      assert.equal(await create.getByLabel("用户编号 UID").inputValue(), "");
      assert.equal(await create.getByLabel("组编号 GID").inputValue(), "1000001");
      await create.getByRole("button", { name: "保存用户" }).click();
      await create.waitFor({ state: "hidden" });
      const created = writes.at(-1);
      assert.equal(created.path, "/admin/users");
      assert.equal(created.method, "POST");
      assert.equal(created.body.username, "fixture_new");
      assert.equal(created.body.student_number, "20260001");
      assert.equal(created.body.directory.changes.loginShell, "/bin/sh");
      assert.equal(created.body.directory.changes.gidNumber, "1000001");
      assert.equal(Object.hasOwn(created.body.directory.changes, "uidNumber"), false);
      assert.deepEqual(created.body.directory.changes.sshPublicKey, ["ssh-ed25519 FIXTURE-CREATE"]);
    } else {
      await create.getByRole("button", { name: "关闭" }).click();
    }
  }
  assert.deepEqual(errors, []);
  console.log("PASS: directory group editing, unified user editing, password confirmation, and responsive user creation.");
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
