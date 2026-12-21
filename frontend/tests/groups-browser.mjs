// Browser regression for group editing and grants using synthetic API responses.
import assert from "node:assert/strict";
import { createServer as createHttpServer } from "node:http";
import { createServer } from "vite";
import { chromium } from "playwright";

const server = await createServer({
  configFile: false,
  optimizeDeps: { noDiscovery: true, include: [] },
  server: { middlewareMode: true, hmr: false },
  logLevel: "error",
});
const httpServer = createHttpServer(server.middlewares);
await new Promise((resolve, reject) => {
  httpServer.once("error", reject);
  httpServer.listen(0, "127.0.0.1", resolve);
});
const base = "http://127.0.0.1:" + httpServer.address().port;
const initialMemberIds = [...Array.from({ length: 25 }, (_, index) => 40 + index), 66, 92];
const groups = [
  { id: 501, name: "未分配用户组", department_ids: [], posix_gid: null, user_ids: [], resource_ids: [] },
  { id: 502, name: "成像用户组", department_ids: [10], posix_gid: null, user_ids: initialMemberIds, resource_ids: [] },
];
const departments = [{ id: 10, name: "成像部门" }];
const resources = [{ id: 30, name: "计算资源", department_ids: [10], active: true }];
const members = Array.from({ length: 60 }, (_, index) => {
  const number = String(index + 1).padStart(2, "0");
  return { id: 40 + index, username: "example_member_" + number, real_name: "成像成员 " + number, department_id: 10 };
});
const items = (rows) => ({ items: rows, total: rows.length });
const problems = [];
const ldapReads = [];
const selectedReads = [];
const grantWrites = [];
let browser;
try {
  browser = await chromium.launch({ executablePath: process.env.CHROMIUM_BIN, headless: true });
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  page.setDefaultTimeout(7500);
  page.on("pageerror", (error) => problems.push(error.stack || error.message));
  const cdp = await page.context().newCDPSession(page);
  const caught = [];
  if (process.env.GROUP_TRACE) {
    cdp.on("Debugger.paused", async (event) => {
      const description = event.data?.description || "";
      if (description.includes("Cannot read properties of undefined")) caught.push(description);
      await cdp.send("Debugger.resume");
    });
    await cdp.send("Debugger.enable");
    await cdp.send("Debugger.setPauseOnExceptions", { state: "all" });
  }
  await page.route("**/api/v1/**", async (route) => {
    const url = new URL(route.request().url());
    const path = url.pathname.split("/api/v1")[1];
    let body = items([]);
    if (path === "/setup") body = { initialized: true };
    else if (path === "/me") body = { id: 1, username: "admin", real_name: "全局管理员", role: "admin", department_id: null };
    else if (path === "/admin/departments") body = items(departments);
    else if (path === "/admin/groups") body = { ...items(groups), page: Number(url.searchParams.get("page") || 1), page_size: Number(url.searchParams.get("page_size") || 25) };
    else if (/^\/admin\/groups\/\d+\/ldap-status$/.test(path)) {
      ldapReads.push(path);
      body = { state: "not_requested" };
    }
    else if (path === "/admin/resources") body = items(resources);
    else if (path === "/admin/users") {
      const ids = url.searchParams.get("filter.ids");
      const search = url.searchParams.get("q") || "";
      if (ids) selectedReads.push({ ids: ids.split(",").map(Number), search });
      const matching = members.filter((member) =>
        (!ids || ids.split(",").includes(String(member.id))) &&
        (!search || (member.real_name + " " + member.username).includes(search)));
      const size = Number(url.searchParams.get("page_size") || 25);
      const pageNumber = Number(url.searchParams.get("page") || 1);
      body = { items: matching.slice((pageNumber - 1) * size, pageNumber * size), total: matching.length, page: pageNumber, page_size: size };
    }
    else if (path === "/admin/groups/502/grants" && route.request().method() === "PUT") {
      grantWrites.push(route.request().postDataJSON());
      body = {};
    }
    await route.fulfill({ json: body });
  });
  await page.goto(base + "/#/admin/groups");
  const dialog = page.getByRole("dialog");
  for (const group of groups) {
    const row = page.locator("tr").filter({ hasText: group.name });
    await row.getByRole("button", { name: "编辑", exact: true }).click();
    await dialog.getByRole("heading", { name: "编辑用户组" }).waitFor();
    const alerts = await page.locator('[role="alert"]:visible').allTextContents();
    problems.push(...alerts.filter(Boolean).map((message) => group.name + " 编辑 " + message));
    const count = await dialog.locator("[data-group-dept-count]").textContent();
    const expected = group.department_ids.length ? "已选 1 个部门" : "尚未选择部门";
    if (count !== expected) problems.push(group.name + " 部门选择状态 " + JSON.stringify(count));
    else await dialog.getByText("未为此组配置 LDAP 补充 GID。", { exact: true }).waitFor();
    await dialog.getByRole("button", { name: "关闭" }).click();
    await row.getByRole("button", { name: "授权", exact: true }).click();
    await dialog.getByRole("heading", { name: "用户组授权" }).waitFor();
    if (group.department_ids.length) {
      await dialog.getByRole("checkbox", { name: "计算资源" }).waitFor();
      const picker = dialog.locator('lab-grant-picker[data-name="user_ids"]');
      const memberLabel = (n) => "成像成员 " + String(n).padStart(2, "0") + " · example_member_" + String(n).padStart(2, "0");
      const option = (n) => picker.getByRole("checkbox", { name: memberLabel(n), exact: true });
      await option(1).waitFor();
      for (const [width, height] of [[1920,970],[1280,640],[390,740],[1440,900]]) {
        await page.setViewportSize({ width, height });
        for (const label of ["最大化窗口", "还原窗口"]) {
          const bounds = await dialog.evaluate(d => ({
            width: d.getBoundingClientRect().width,
            overflow: d.scrollWidth - d.clientWidth,
            bottom: d.querySelector("[type=submit]").getBoundingClientRect().bottom,
          }));
          assert.ok(bounds.overflow <= 1 && bounds.bottom <= height);
          if (label === "还原窗口") assert.ok(bounds.width >= width - 17);
          await dialog.getByRole("button", { name: label }).click();
        }
      }
      assert.equal(await option(1).isChecked(), true);
      await picker.getByRole("button", { name: "下一页" }).click();
      await option(26).waitFor();
      await option(26).check();
      const search = picker.getByRole("searchbox", { name: "查找成员" });
      await search.fill("example_member_53");
      await option(53).waitFor();
      assert.equal(await option(53).isChecked(), true);
      const selectedResponse = (request) => {
        const url = new URL(request.url());
        return url.pathname.endsWith("/admin/users") && url.searchParams.has("filter.ids");
      };
      await Promise.all([
        page.waitForResponse(selectedResponse),
        picker.getByRole("button", { name: "已选 28" }).click(),
      ]);
      await page.waitForFunction(() => document.querySelector('lab-grant-picker[data-name="user_ids"]')?.getAttribute("aria-busy") === "false");
      assert.equal(await option(53).isChecked(), true);
      assert.equal(await picker.locator('[data-options] input[type="checkbox"]').count(), 1);
      assert.equal(selectedReads.at(-1).search, "example_member_53");
      const expectedIds = [...initialMemberIds, 65].sort((a, b) => a - b);
      assert.deepEqual([...selectedReads.at(-1).ids].sort((a, b) => a - b), expectedIds);
      await Promise.all([
        page.waitForResponse(selectedResponse),
        search.fill(""),
      ]);
      await page.waitForFunction(() => document.querySelector('lab-grant-picker[data-name="user_ids"]')?.getAttribute("aria-busy") === "false");
      await option(1).waitFor();
      assert.equal(await picker.locator('[data-options] input[type="checkbox"]').count(), 25);
      await Promise.all([
        page.waitForResponse(selectedResponse),
        picker.getByRole("button", { name: "下一页" }).click(),
      ]);
      await page.waitForFunction(() => document.querySelector('lab-grant-picker[data-name="user_ids"]')?.getAttribute("aria-busy") === "false");
      for (const n of [26, 27, 53]) {
        await option(n).waitFor();
        assert.equal(await option(n).isChecked(), true);
      }
      assert.equal(await picker.locator('[data-options] input[type="checkbox"]').count(), 3);
      assert.equal(await dialog.locator("[data-picked]").count(), 0);
      assert.equal(await picker.getByRole("button", { name: "已选 28" }).getAttribute("aria-pressed"), "true");
      if (process.env.GROUP_SCREENSHOT) {
        await picker.getByRole("button", { name: "已选 28" }).scrollIntoViewIfNeeded();
        await page.screenshot({ path: process.env.GROUP_SCREENSHOT });
      }
      await picker.getByRole("button", { name: "全部" }).click();
      await search.fill("example_member_26");
      await option(26).waitFor();
      assert.equal(await option(26).isChecked(), true);
      await Promise.all([
        page.waitForResponse(selectedResponse),
        picker.getByRole("button", { name: "已选 28" }).click(),
      ]);
      await page.waitForFunction(() => document.querySelector('lab-grant-picker[data-name="user_ids"]')?.getAttribute("aria-busy") === "false");
      assert.equal(await option(26).isChecked(), true);
      await dialog.getByRole("button", { name: "保存授权" }).click();
      await page.getByRole("status").filter({ hasText: "授权已保存" }).waitFor();
      assert.equal(grantWrites.length, 1);
      assert.deepEqual([...grantWrites[0].user_ids].sort((a, b) => a - b), expectedIds);
    } else {
      await dialog.getByText("历史未分配部门用户组不能新增授权。先设置所属部门。", { exact: true }).first().waitFor();
      await dialog.getByRole("button", { name: "关闭" }).click();
    }
    const grantAlerts = await page.locator('[role="alert"]:visible').allTextContents();
    problems.push(...grantAlerts.filter(Boolean).map((message) => group.name + " 授权 " + message));
  }
  if (!problems.length)
    assert.deepEqual(ldapReads, groups.map((group) => "/admin/groups/" + group.id + "/ldap-status"));
  if (caught.length) console.error(caught.join("\n"));
  assert.deepEqual(problems, []);
  console.log("PASS: group editing and grants for unassigned and single-department groups.");
} finally {
  await browser?.close();
  await new Promise((resolve) => httpServer.close(resolve));
  await server.close();
}
