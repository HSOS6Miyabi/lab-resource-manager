// Browser checks for audit records using synthetic API responses.
// APP_DIST=dist CHROMIUM_BIN=/path/to/chromium node tests/audit-browser.mjs
import assert from "node:assert/strict";
import { constants, setPriority } from "node:os";
import { createServer } from "node:http";
import { mkdir, readFile } from "node:fs/promises";
import { extname, join, resolve, sep } from "node:path";
import { chromium } from "playwright";

setPriority(0, constants.priority.PRIORITY_LOW);
const dist = resolve(process.env.APP_DIST || "dist");
const out = resolve(process.env.SCREENSHOT_DIR || "test-output/audit");
await mkdir(out, { recursive: true });
const mime = {
  ".html": "text/html", ".js": "text/javascript", ".css": "text/css",
  ".svg": "image/svg+xml", ".png": "image/png", ".webp": "image/webp",
  ".woff2": "font/woff2", ".wasm": "application/wasm",
};
const server = createServer(async (req, res) => {
  try {
    const path = new URL(req.url, "http://127.0.0.1").pathname;
    const file = resolve(dist, "." + (path === "/" ? "/index.html" : path));
    assert.ok(file.startsWith(dist + sep));
    const data = await readFile(file);
    res.writeHead(200, { "Content-Type": mime[extname(file)] || "application/octet-stream" });
    res.end(data);
  } catch {
    res.writeHead(404);
    res.end();
  }
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const base = "http://127.0.0.1:" + server.address().port;
const records = [
  { id: 1, occurred_at: "2026-12-19T12:20:00Z", action: "resource.created",
    action_label: "创建资源", actor_id: 1, actor_name: "张三", actor_username: "labadmin",
    target: "17", target_name: "MoeAlist", target_kind: "应用", department_name: "实验室" },
  { id: 2, occurred_at: "2026-12-19T11:10:00Z", action: "auth.login",
    action_label: "用户登录", actor_id: 2, actor_name: "李四", actor_username: "member",
    target: null, target_name: null, target_kind: null, department_name: null },
  { id: 3, occurred_at: "2026-12-19T10:10:00Z", action: "auth.login",
    action_label: "用户登录", actor_id: null, actor_name: null, actor_username: null,
    target: null, target_name: null, target_kind: null, department_name: null },
  { id: 4, occurred_at: "2026-12-19T09:10:00Z", action: "extension.custom",
    action_label: null, actor_id: 3, actor_name: null, actor_username: "service_fixture",
    target: "94", target_name: null, target_kind: null, department_name: null },
];

let browser;
try {
  browser = await chromium.launch({
    headless: true, executablePath: process.env.CHROMIUM_BIN || undefined, args: ["--no-sandbox"],
  });
  for (const [width,colorScheme] of [[1440,"light"],[1440,"dark"],[390,"light"],[390,"dark"],[320,"light"],[320,"dark"]]) {
    const context = await browser.newContext({
      viewport: { width, height: 850 }, colorScheme,
      locale: "zh-CN", timezoneId: "Asia/Shanghai", reducedMotion: "reduce",
    });
    const page = await context.newPage();
    page.setDefaultTimeout(10000);
    const errors = [], requests = []; let responseMode="good";
    page.on("pageerror", (error) => errors.push(error.message));
    await page.route("**/*", async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      if (url.origin !== base) {
        errors.push("Unexpected origin " + url.origin);
        return route.abort();
      }
      if (!url.pathname.startsWith("/api/v1/")) return route.continue();
      const path = url.pathname.slice("/api/v1".length);
      requests.push({ path, method: request.method(), params: Object.fromEntries(url.searchParams) });
      let body = {}, status = 200;
      if (path === "/setup") body = { initialized: true };
      else if (path === "/me/options") body = {avatar_policy:"none",default_shell:"/bin/bash",shells:["/bin/bash"]};
      else if (path === "/me") body = { id: 99, username: "fixture_admin", real_name: "测试管理员", role: "admin", has_avatar: false };
      else if (path === "/admin/departments")
        body = { items: [{ id: 1, name: "实验室" }], total: 1, page_size: 100 };
      else if (path === "/admin/audit") {
        const q = (url.searchParams.get("q") || "").toLowerCase();
        const found = q ? records.filter((record) =>
          Object.values(record).some((value) => String(value ?? "").toLowerCase().includes(q))) : records;
        const p = Number(url.searchParams.get("page") || 1);
        const size = Number(url.searchParams.get("page_size") || 25);
        if(responseMode==="malformed") body={notice:"synthetic invalid 200"};
        else if(responseMode==="metadata") body={items:[],total:"0",page:p,page_size:size};
        else if(responseMode==="empty") body={items:[],total:0,page:p,page_size:size};
        else if(responseMode==="unavailable") {status=503;body={error:{message:"暂时无法读取合成日志，请重试。"}};}
        else body = { items: found.slice((p - 1) * size, p * size), total: found.length, page: p, page_size: size };
      } else {
        errors.push("Unexpected API " + request.method() + " " + path);
        status = 404;
      }
      await route.fulfill({ status, json: body });
    });
    const noOverflow = async () => {
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1),
        width + "px document overflow");
    };
    const grid = page.locator('lab-data-grid[data-kind="audit"]');
    const row = (text) => grid.locator("tbody tr").filter({ hasText: text });
    await page.goto(base + "/#/admin/audit");
    const created = row("MoeAlist");
    await created.waitFor();
    const text = await created.innerText();
    for (const value of ["张三", "labadmin", "创建资源", "MoeAlist", "应用", "2026/12/19", "20:20:00"])
      assert.ok(text.includes(value), value);
    const login = row("李四");
    assert.ok((await login.innerText()).includes("用户登录"));
    const anonymous = grid.locator("tbody tr").filter({ hasText: "用户登录" }).nth(1);
    const anonymousText = await anonymous.innerText();
    assert.match(anonymousText, /系统|未知|未记录|匿名|无|—/);
    assert.doesNotMatch(anonymousText, /\bnull\b|\bundefined\b/);
    const unknown = await row("extension.custom").innerText();
    assert.ok(unknown.includes("service_fixture") && unknown.includes("94"));
    await noOverflow();
    await created.scrollIntoViewIfNeeded();
    await page.evaluate(() => document.activeElement?.blur());
    await page.screenshot({ path: join(out, "audit-" + width + "-" + colorScheme + ".png"), animations: "disabled" });

    await created.getByRole("button", { name: "详情", exact: true }).click();
    const dialog = page.locator("#modal");
    await dialog.waitFor({ state: "visible" });
    const details = await dialog.innerText();
    for (const value of ["resource.created", "张三", "labadmin", "MoeAlist", "实验室"])
      assert.ok(details.includes(value), value);
    assert.match(details, /\b1\b/);
    assert.match(details, /\b17\b/);
    await noOverflow();
    await page.screenshot({ path: join(out, "audit-detail-" + width + "-" + colorScheme + ".png"), animations: "disabled" });
    await dialog.locator('[data-a="dismiss"]').click();
    await dialog.waitFor({ state: "hidden" });

    // The audit grid has minute-precision end bounds; check the exact request
    // jointly with ordinary conditions and ensure invalid ranges stay local.
    await grid.getByRole("button", { name: /组合筛选/ }).click();
    const from = grid.locator("#flt-from"), to = grid.locator("#flt-to");
    const fromOnly = page.waitForResponse(response => {
      const u = new URL(response.url());
      return u.pathname === "/api/v1/admin/audit" && u.searchParams.get("filter.from") === "2026-12-19T13:01:00.000Z" && !u.searchParams.has("filter.to");
    });
    await from.fill("2026-12-19T21:01");
    await fromOnly;
    await page.waitForFunction(() => !document.querySelector('lab-data-grid[data-kind="audit"]').hasAttribute("aria-busy"));
    const beforeInvalid = requests.filter(r => r.path === "/admin/audit").length;
    await to.fill("2026-12-19T20:30");
    await grid.getByRole("alert").filter({hasText: "起始时间不能晚于截止时间"}).waitFor();
    assert.equal(requests.filter(r => r.path === "/admin/audit").length, beforeInvalid);
    const combined = page.waitForResponse(response => {
      const u = new URL(response.url());
      return u.pathname === "/api/v1/admin/audit" && u.searchParams.get("filter.category") === "admin" && u.searchParams.get("filter.source_ip") === "203.0.113.10" && u.searchParams.get("filter.min_occurrences") === "2";
    });
    await from.fill("2026-12-19T20:00");
    await grid.locator("#flt-category").selectOption("admin");
    await grid.locator("#flt-source_ip").fill("203.0.113.10");
    await grid.locator("#flt-min_occurrences").fill("2");
    await combined;
    await page.waitForFunction(() => !document.querySelector('lab-data-grid[data-kind="audit"]').hasAttribute("aria-busy"));
    const params = requests.at(-1).params;
    assert.deepEqual(params, { page: "1", page_size: "25", sort: "occurred_at", order: "desc", "filter.from": "2026-12-19T12:00:00.000Z", "filter.to": "2026-12-19T12:30:59.999Z", "filter.category": "admin", "filter.source_ip": "203.0.113.10", "filter.min_occurrences": "2" });
    await noOverflow();
    const sorted = page.waitForResponse(r => new URL(r.url()).searchParams.get("order") === "asc");
    await grid.locator('[data-sort="occurred_at"]').click();
    await sorted;
    await page.waitForFunction(() => !document.querySelector('lab-data-grid[data-kind="audit"]').hasAttribute("aria-busy"));
    assert.deepEqual(requests.at(-1).params, { ...params, order: "asc" });
    const cleared = page.waitForResponse(r => new URL(r.url()).pathname === "/api/v1/admin/audit");
    await grid.getByRole("button", {name: "清除筛选"}).click();
    await cleared;
    await page.waitForFunction(() => !document.querySelector('lab-data-grid[data-kind="audit"]').hasAttribute("aria-busy"));
    assert.deepEqual(requests.at(-1).params, {page: "1", page_size: "25", sort: "occurred_at", order: "desc"});

    const searched = page.waitForResponse((response) => {
      const url = new URL(response.url());
      return url.pathname === "/api/v1/admin/audit" && url.searchParams.get("q") === "MoeAlist";
    });
    await grid.locator("#grid-search").fill("MoeAlist");
    assert.equal((await searched).status(), 200);
    await page.waitForFunction(() => {
      const grid = document.querySelector('lab-data-grid[data-kind="audit"]');
      return grid && !grid.hasAttribute("aria-busy") && grid.querySelectorAll("tbody tr").length === 1;
    });
    assert.equal(requests.at(-1).params.q, "MoeAlist");
    const refresh=async mode=>{
      responseMode=mode;
      const response=page.waitForResponse(r=>new URL(r.url()).pathname==="/api/v1/admin/audit");
      await grid.getByRole("button",{name:"刷新当前列表"}).click();await response;
      await page.waitForFunction(()=>!document.querySelector('lab-data-grid[data-kind="audit"]').hasAttribute("aria-busy"));
    };
    for(const mode of ["malformed","metadata"]){
      await refresh(mode);
      assert.equal(await grid.locator(".grid-count").textContent(),"加载失败");
      assert.equal(await grid.locator(".grid-error").isVisible(),true);
      assert.match(await grid.locator(".grid-error").textContent(),/未取得有效的日志数据/);
      assert.equal(await grid.locator("tbody tr").count(),0);
      assert.equal(await grid.locator(".grid-pager").isVisible(),false);
    }
    await page.screenshot({path:join(out,"audit-invalid-"+width+"-"+colorScheme+".png"),animations:"disabled"});
    await refresh("empty");
    assert.equal(await grid.locator(".grid-error").isVisible(),false);
    assert.equal(await grid.locator(".grid-count").textContent(),"共 0 条");
    assert.match(await grid.locator("tbody").innerText(),/未找到记录|暂无记录/);
    await refresh("unavailable");
    assert.equal(await grid.locator(".grid-error").isVisible(),true);
    assert.equal(await grid.locator("tbody tr").count(),0);
    await refresh("good");
    assert.equal(await grid.locator(".grid-error").isVisible(),false);
    assert.ok((await grid.locator("tbody").innerText()).includes("MoeAlist"));
    assert.equal(await grid.locator(".grid-pager").isVisible(),true);
    assert.equal(requests.at(-1).params.q,"MoeAlist");
    assert.ok(requests.every((r) => r.method === "GET"));
    await noOverflow();
    assert.deepEqual(errors, []);
    await context.close();
    console.log("PASS audit at " + width + "px " + colorScheme);
  }
} finally {
  await browser?.close();
  await new Promise((resolve) => server.close(resolve));
}
