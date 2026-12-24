// Built frontend interaction check using synthetic requests. Backend scoped tests are separate.
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFile, mkdir } from "node:fs/promises";
import { resolve, sep } from "node:path";
import { chromium } from "playwright";
const dist = resolve(process.env.APP_DIST || "dist"),
  out = resolve(process.env.SCREENSHOT_DIR || "test-output/lab-admin");
await mkdir(out, { recursive: true });
const server = createServer(async (req, res) => {
  try {
    const fname = resolve(
      dist,
      "." +
        (req.url === "/"
          ? "/index.html"
          : new URL(req.url, "http://localhost").pathname),
    );
    if (!fname.startsWith(dist + sep)) throw Error();
    const file = await readFile(fname);
    res.writeHead(200, {
      "Content-Type": fname.endsWith(".js")
        ? "text/javascript"
        : fname.endsWith(".css")
          ? "text/css"
          : "text/html",
    });
    res.end(file);
  } catch {
    res.writeHead(404);
    res.end();
  }
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const base = `http://127.0.0.1:${server.address().port}`;
const b = await chromium.launch({
  executablePath: process.env.CHROMIUM_BIN,
  headless: true,
});
try {
  for (const width of [390, 1440]) {
    const page = await b.newPage({
      viewport: { width, height: 850 },
      colorScheme: width === 390 ? "dark" : "light",
    });
    page.setDefaultTimeout(7500);
    const errors = [],
      writes = [];
    page.on("pageerror", (err) => errors.push(err.message));
    const actor = {
      id: 205,
      username: "lab_manager",
      real_name: "课题组负责人",
      department_id: 2,
      lab_id: 11,
      department_name: "工程实验室",
      role: "lab_admin",
    };
    const member = {
      id: 21,
      username: "own_member",
      real_name: "本组成员",
      department_id: 2,
      lab_id: 11,
      role: "member",
      state: "active",
      email: "member@example.test",
      expires_on: "2027-11-30",
    };
    const depAdmin = { ...actor, role: "department_admin" };
    const restored = {
      ...member,
      id: 22,
      username: "existing_lab_manager",
      role: "lab_admin",
      real_name: "现课题组管理员",
      expires_on: null,
    };
    const labs = [
      { id: 11, department_id: 2, name: "显微成像组", active: true },
      { id: 12, department_id: 2, name: "信号分析组", active: true },
    ];
    const app = {
      id: 77,
      status: "pending",
      kind: "new",
      department_id: 2,
      snapshot: {
        real_name: "组内申请人",
        email: "example@example.test",
        lab_id: 11,
        expires_on: null,
      },
    };
    let active = actor;
    await page.route("**/api/v1/**", async (r) => {
      const path = new URL(r.request().url()).pathname.split("/api/v1")[1];
      const items = (arr) => ({ items: arr, total: arr.length });
      let val = items([]),
        status = 200;
      if (r.request().method() !== "GET")
        writes.push([path, r.request().method(), r.request().postDataJSON()]);
      if (path === "/setup") val = { initialized: true };
      else if (path === "/me") val = active;
      else if (path === "/admin/labs") val = items(labs);
      else if (path === "/admin/users")
        val = items(
          active.role === "lab_admin" ? [
            {...member, can_edit:true},
            {...member, id:23, real_name:"同部门其他组成员", lab_id:12, can_edit:false},
            {...member, id:24, real_name:"未分组成员", lab_id:null, can_edit:false},
          ] : [member, restored],
        );
      else if (path === "/admin/users/21")
        val = { ...member, group_ids: [], resource_ids: [] };
      else if (path === "/admin/applications") val = items([app]);
      else if (path === "/admin/applications/77/defaults")
        val = { username: "example_member", password: "DEMO-Only-123!" };
      else if (path === "/public/invitations/resolve")
        val = {
          department_id: 2,
          department_name: "工程实验室",
          lab_id: 11,
          labs: [labs[0]],
        };
      else if (path === "/admin/resources")
        val = items([
          {
            id: 91,
            department_ids: [2],
            name: "运算工作站",
            kind: "server",
            active: true,
          },
        ]);
      else if (path === "/admin/groups")
        val = items([
          {
            id: 98,
            department_ids: [2],
            name: "本部门访问组",
            user_ids: [21],
            resource_ids: [],
          },
        ]);
      if (status === 200 && r.request().method() === "GET" && ["/admin/users","/admin/applications","/admin/resources","/admin/labs"].includes(path) && new URL(r.request().url()).searchParams.has("sort") && Array.isArray(val.items)) {
        const q = new URL(r.request().url()).searchParams;
        val = { ...val, page: Number(q.get("page") || 1), page_size: Number(q.get("page_size") || 25) };
      }
      await r.fulfill({ status, json: val });
    });
    await page.goto(base);
    await page.waitForURL("**/#/profile");
    await page.goto(base + "/#/admin/applications");
    await page.getByRole("button", { name: "处理申请" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("heading", { name: "审批账号申请" }).waitFor();
    assert.equal(
      await dialog.getByText("应用与服务器", { exact: true }).count(),
      1,
    );
    await page.screenshot({ path: `${out}/${width}-lab-approval.png` });
    await page.goto(base + "/#/admin/users");
    await page.getByText("本组成员", { exact: true }).waitFor();
    for (const name of ["同部门其他组成员", "未分组成员"]) {
      const row = page.locator("tr").filter({hasText:name});
      await row.getByText("仅可查看").waitFor();
      assert.equal(await row.getByRole("button", {name:/编辑|授权/}).count(), 0);
    }
    assert.equal(
      await page.getByRole("button", { name: /设为课题组管理员/ }).count(),
      0,
    );
    await page.getByRole("button", { name: "编辑", exact: true }).click();
    await dialog.getByText("课题组与学籍资料", { exact: true }).click();
    await dialog.getByText("所属课题组固定为 显微成像组。").waitFor();
    assert.equal(await dialog.locator("select[name=lab_id]").count(), 0);
    assert.equal(await dialog.getByRole("button", { name: /课题组管理员/ }).count(), 0);
    await page.goto(base + "/#/admin/apps");
    await page.waitForURL("**/#/admin/applications");
    await page.goto(base + "/#apply=" + "a".repeat(64));
    await page.getByText("受邀课题组：显微成像组", { exact: true }).waitFor();
    assert.equal(await page.locator('select[name="lab_id"]').count(), 0);
    active = depAdmin;
    await page.goto(base + "/#/admin/users");
    await page.reload();
    const memberRow = page.locator("tr").filter({ hasText: "本组成员" });
    const managerRow = page.locator("tr").filter({ hasText: "现课题组管理员" });
    assert.equal(await memberRow.locator('td[data-label="过期日期"]').textContent(), "2027-11-30");
    assert.equal(await managerRow.locator('td[data-label="过期日期"]').textContent(), "不限期");
    await memberRow.getByRole("button", { name: "编辑", exact: true }).click();
    await dialog.getByRole("button", { name: "设为课题组管理员" }).click();
    await dialog.getByRole("button", { name: "确认授予" }).click();
    await page
      .getByRole("status")
      .filter({ hasText: "课题组管理员角色已更新" })
      .waitFor();
    assert.ok(
      writes.some(
        ([p, m, v]) =>
          p === "/admin/users/21/lab-administrator" &&
          m === "PUT" &&
          v.enabled === true,
      ),
    );
    assert.deepEqual(errors, []);
    await page.close();
  }
  console.log(
    "PASS: lab admin browser checks at 390/1440px; scoped user editing, approvals with grants, fixed lab invite, upper-role assignment.",
  );
} finally {
  await b.close();
  await new Promise((r) => server.close(r));
}
