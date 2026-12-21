// Built portal UI fixture. Use a deployed isolated virtual host for log ingestion acceptance.
// npm run build && CHROMIUM_BIN=/path/to/chromium node tests/resource-login-logs-browser.mjs
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFile, mkdir } from "node:fs/promises";
import { resolve, sep } from "node:path";
import { chromium } from "playwright";

const dist = resolve(process.env.APP_DIST || "dist");
const out = resolve(
  process.env.SCREENSHOT_DIR || "test-output/resource-login-logs",
);
await mkdir(out, { recursive: true });
const server = createServer(async (req, res) => {
  try {
    const path = new URL(req.url, "http://127.0.0.1").pathname;
    const file = resolve(dist, "." + (path === "/" ? "/index.html" : path));
    assert.ok(file.startsWith(dist + sep));
    const data = await readFile(file);
    res.writeHead(200, {
      "Content-Type": file.endsWith(".js")
        ? "text/javascript"
        : file.endsWith(".css")
          ? "text/css"
          : "text/html",
    });
    res.end(data);
  } catch {
    res.writeHead(404);
    res.end();
  }
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const base = "http://127.0.0.1:" + server.address().port;

let browser;
try {
  browser = await chromium.launch({
    executablePath: process.env.CHROMIUM_BIN,
    headless: true,
    args: ["--no-sandbox"],
  });
  for (const [role, width, colorScheme] of [
    ["admin", 1440, "light"],
    ["admin", 1440, "dark"],
    ["department_admin", 320, "dark"],
    ["department_admin", 320, "light"],
    ["lab_admin", 390, "light"],
    ["member", 390, "dark"],
    ["member", 320, "dark"],
  ]) {
    const context = await browser.newContext({
      viewport: { width, height: 850 },
      colorScheme,
      timezoneId: "Asia/Shanghai",
      reducedMotion: "reduce",
      hasTouch: width < 600,
    });
    const page = await context.newPage(),
      requests = [],
      errors = [];
    page.setDefaultTimeout(7000);
    page.on("pageerror", (e) => errors.push(e.message));
    let unavailable = false,
      days = 90;
    const rows = [
      {
        id: 1,
        occurred_at: "2026-12-18T03:20:10Z",
        user_id: 8,
        username: "synthetic",
        resource_id: 31,
        resource_name: "测试 SSH 节点",
        resource_kind: "server",
        source: "pam",
        kind: "session",
        service: "sshd-lab",
        result: "success",
        source_ip: "203.0.113.10",
      },
      {
        id: 2,
        occurred_at: "2026-12-18T03:10:10Z",
        user_id: 9,
        username: null,
        resource_id: 32,
        resource_name:
          '<img src=x onerror="document.body.dataset.unsafe=1">研究应用',
        resource_kind: "application",
        source: "sso_gate",
        kind: "authorization",
        service: "sso_gate",
        result: "denied",
        source_ip: null,
      },
    ];
    await page.route("**/api/v1/**", async (r) => {
      const url = new URL(r.request().url()),
        endpoint = url.pathname.split("/api/v1")[1];
      const method = r.request().method();
      requests.push({
        endpoint,
        method,
        params: Object.fromEntries(url.searchParams),
      });
      let body = { items: [], total: 0 },
        status = 200;
      if (endpoint === "/setup") body = { initialized: true };
      if (endpoint === "/me")
        body = {
          id: 8,
          username: "synthetic",
          real_name: "合成用户",
          role,
          department_id: role === "admin" ? null : 1,
          lab_id: role === "lab_admin" ? 2 : null,
        };
      if (endpoint === "/admin/settings")
        body = { default_shell: "/bin/bash", shells: ["/bin/bash"] };
      if (endpoint.endsWith("/resource-login-logs")) {
        const isAdmin = endpoint.startsWith("/admin/");
        if (unavailable) {
          status = 403;
          body = { error: { message: "fixture denial" } };
        } else {
          const p = Number(url.searchParams.get("page") || 1);
          const by =
            url.searchParams.get("sort") === "result"
              ? [rows[1], rows[0]]
              : rows;
          const selected = isAdmin ? by : by.filter((a) => a.user_id === 8);
          body = {
            items: p === 1 ? selected : [selected[0]],
            total: url.searchParams.has("filter.result") ? selected.length : 26,
            page: p,
            page_size: Number(url.searchParams.get("page_size") || 25),
          };
        }
      }
      if (endpoint === "/admin/settings/resource-login-retention") {
        assert.equal(role, "admin");
        if (method === "PUT") {
          days = r.request().postDataJSON().days;
          assert.equal(days, 30);
        }
        body = { days };
      }
      if (method === "GET" && ["/me/resources","/admin/applications"].includes(endpoint)) {
        body = { ...body, page: Number(url.searchParams.get("page") || 1), page_size: Number(url.searchParams.get("page_size") || 25) };
      }
      await r.fulfill({ status, json: body });
    });
    if (role === "member") {
      await page.goto(base + "/#/admin/resource-login-logs");
      await page.waitForURL("**/#/resources");
      assert.equal(
        requests.filter((r) => r.endpoint === "/admin/resource-login-logs")
          .length,
        0,
      );
      await page.getByRole("button", { name: "打开主导航" }).click();
      await page
        .getByRole("link", { name: "我的登录日志", exact: true })
        .click();
    } else {
      await page.goto(base + "/#/admin/resource-login-logs");
    }
    const logs = page.locator("lab-resource-login-logs");
    await logs
      .locator("tbody")
      .getByText("会话已打开", { exact: true })
      .waitFor();
    await logs.getByRole("cell").first().waitFor();
    await logs
      .locator("tbody")
      .getByText("sshd-lab", { exact: true })
      .first()
      .waitFor();
    const isAdmin = role !== "member";
    assert.ok(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    );
    assert.equal(await logs.locator("tbody em").count(), 0);
    assert.equal(await logs.getByRole("button", { name: /删除/ }).count(), 0);
    assert.equal(
      await logs.getByRole("columnheader", { name: "账号" }).count(),
      Number(isAdmin),
    );
    if (isAdmin) {
      await logs
        .locator("tbody")
        .getByText("访问授权检查", { exact: true })
        .waitFor();
      await logs
        .locator("tbody")
        .getByText("未记录", { exact: true })
        .first()
        .waitFor();
    }
    const locator = () =>
      requests
        .filter((r) => r.endpoint.endsWith("/resource-login-logs"))
        .at(-1);
    assert.equal(
      locator().endpoint,
      (isAdmin ? "/admin" : "/me") + "/resource-login-logs",
    );
    const waitLog = () =>
      page.waitForResponse((r) => r.url().includes("/resource-login-logs?"));
    let waiting = waitLog();
    await logs.getByRole("button", { name: "下一页" }).click();
    await waiting;
    if (width < 600) {
      await logs.locator(".page-n").filter({ hasText: /^2 \/ 2$/ }).waitFor();
    } else {
      await logs.locator('[data-page="2"][aria-current="page"]').waitFor();
    }
    assert.equal(locator().params.page, "2");
    const form = logs.locator("form");
    await form.locator("[name=from]").fill("2026-12-18T18:30");
    await form.locator("[name=to]").fill("2026-12-18T17:00");
    const before = requests.length;
    await form.getByRole("button", { name: "应用筛选" }).click();
    await form
      .getByRole("alert")
      .filter({ hasText: "起始时间不能晚于截止时间" })
      .waitFor();
    assert.equal(requests.length, before);
    await form.locator("[name=from]").fill("2026-12-18T11:30");
    await form.getByText("组合筛选", { exact: true }).click();
    await form.locator("[name=result]").selectOption("success");
    await form.locator("[name=resource_kind]").selectOption("server");
    await form.locator("[name=service]").fill("sshd-lab");
    await form.locator("[name=q]").fill("SSH");
    waiting = waitLog();
    await form.getByRole("button", { name: "应用筛选" }).click();
    await waiting;
    assert.deepEqual(locator().params, {
      page: "1",
      page_size: "25",
      sort: "occurred_at",
      order: "desc",
      q: "SSH",
      "filter.from": "2026-12-18T03:30:00.000Z",
      "filter.to": "2026-12-18T09:00:00.000Z",
      "filter.resource_kind": "server",
      "filter.service": "sshd-lab",
      "filter.result": "success",
    });
    assert.ok(!page.url().includes("filter") && !page.url().includes("SSH"));
    const result = logs.getByRole("columnheader", { name: "结果" });
    waiting = waitLog();
    await result.getByRole("button").click();
    await waiting;
    assert.equal(await result.getAttribute("aria-sort"), "ascending");
    assert.equal(locator().params.sort, "result");
    assert.equal(locator().params.order, "asc");
    waiting = waitLog();
    await result.getByRole("button").press("Enter");
    await waiting;
    assert.equal(await result.getAttribute("aria-sort"), "descending");
    // A restricted browser may decline to remember the page-size preference.
    // Clearing filters must still retain the current view's explicit choice.
    await page.evaluate(() => {
      const set = Storage.prototype.setItem;
      Storage.prototype.setItem = function (key, value) {
        if (key === "labspace.pageSize") throw new DOMException("fixture storage unavailable", "QuotaExceededError");
        return set.call(this, key, value);
      };
    });
    const sizeControl = logs.getByRole("combobox", { name: "每页显示条数" });
    waiting = waitLog();
    await sizeControl.selectOption("10");
    await waiting;
    await page.waitForFunction(() => !document.querySelector("lab-resource-login-logs").hasAttribute("aria-busy"));
    assert.equal(locator().params.page_size, "10");
    waiting = waitLog();
    await form.getByRole("button", { name: "清除筛选" }).click();
    await waiting;
    await page.waitForFunction(() => !document.querySelector("lab-resource-login-logs").hasAttribute("aria-busy"));
    assert.equal(locator().params.page_size, "10", "clear filters preserves current page size even if storage rejected it");
    assert.equal(await sizeControl.inputValue(), "10");
    assert.equal(locator().params.q, undefined);
    assert.ok(
      !Object.keys(locator().params).some((k) => k.startsWith("filter")),
    );
    await logs.locator("tbody tr").first().waitFor();
    await form.locator('[data-log-more][aria-expanded="true"]').click();
    await logs.screenshot({
      style: ".skip:not(:focus){visibility:hidden!important}",
      path: `${out}/${role}-${width}-${colorScheme}.png`,
    });
    unavailable = true;
    const reload = logs.getByRole("button", { name: "刷新日志" });
    await reload.click();
    await logs
      .getByRole("alert")
      .filter({ hasText: "没有查看这些日志的权限" })
      .waitFor();
    assert.equal(await logs.locator("tbody tr").count(), 0);
    unavailable = false;
    await reload.click();
    await logs
      .locator("tbody")
      .getByText("会话已打开", { exact: true })
      .waitFor();
    if (role === "admin") {
      await page.goto(base + "/#/admin/settings");
      await page.getByRole("button", { name: "日志保留" }).click();
      const settings = page.getByRole("region", { name: "资源登录日志保留" });
      const input = settings.getByRole("textbox", {
        name: "保留天数",
        exact: false,
      });
      await input.waitFor();
      assert.equal(await input.inputValue(), "90");
      await input.fill("1e2");
      await settings.getByRole("button", { name: "保存保留期限" }).click();
      await settings
        .getByRole("alert")
        .filter({ hasText: "请输入 1 至 3650 天" })
        .waitFor();
      assert.equal(requests.filter((r) => r.method === "PUT").length, 0);
      await input.fill("30");
      await settings.getByRole("button", { name: "保存保留期限" }).click();
      await page
        .locator("#toast")
        .filter({ hasText: "保留期限已保存" })
        .waitFor();
      assert.equal(days, 30);
      await settings.screenshot({ path: `${out}/retention-${width}-${colorScheme}.png` });
    } else {
      const calls = requests.filter(
        (r) => r.endpoint === "/admin/settings/resource-login-retention",
      ).length;
      await page.goto(base + "/#/admin/settings");
      await page.waitForURL(
        "**/#/" + (role === "member" ? "resources" : "admin/applications"),
      );
      assert.equal(
        await page.getByRole("button", { name: "日志保留" }).count(),
        0,
      );
      assert.equal(
        requests.filter(
          (r) => r.endpoint === "/admin/settings/resource-login-retention",
        ).length,
        calls,
      );
    }
    assert.deepEqual(errors, []);
    assert.ok(requests.every((r) => r.method !== "DELETE"));
    await context.close();
    console.log(
      `PASS ${role} ${width}px ${colorScheme}: scoped routing, filters, sort, pagination, retry/hidden stale rows, no deletion; global retention only.`,
    );
  }
} finally {
  await browser?.close();
  await new Promise((resolve) => server.close(resolve));
}
