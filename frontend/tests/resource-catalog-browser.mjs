// Browser checks using a local Vite server and synthetic API responses.
// Run with: node tests/resource-catalog-browser.mjs
import assert from "node:assert/strict";
import { constants, setPriority } from "node:os";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { createServer } from "vite";

setPriority(0, constants.priority.PRIORITY_LOW);
const root = fileURLToPath(new URL("..", import.meta.url));
const records = [
  ...Array.from({ length: 10 }, (_, i) => ({
    id: i + 1, kind: "server", name: "Server " + (i + 1), active: true,
  })),
  ...Array.from({ length: 7 }, (_, i) => ({
    id: i + 11, kind: "application", name: "Application " + (i + 1), active: true,
  })),
];
const server = await createServer({
  root, configFile: false, logLevel: "error",
  optimizeDeps: { noDiscovery: true, include: [] },
  server: { host: "127.0.0.1", port: 0, hmr: false },
});
let browser;
try {
  await server.listen();
  const base = "http://127.0.0.1:" + server.httpServer.address().port;
  browser = await chromium.launch({ headless: true, executablePath: process.env.CHROMIUM_BIN || undefined });
  const page = await browser.newPage({ viewport: { width: Number(process.env.TEST_WIDTH || 1440), height: 850 } });
  page.setDefaultTimeout(10000);
  const errors = [], requests = [];
  let role = "admin";
  page.on("pageerror", (error) => errors.push(error.message));
  await page.route("**/*", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== base) {
      errors.push("Unexpected origin: " + url.origin);
      return route.abort();
    }
    if (!url.pathname.startsWith("/api/v1/")) return route.continue();
    const path = url.pathname.slice("/api/v1".length);
    const method = request.method();
    const query = Object.fromEntries(url.searchParams);
    const payload = method === "POST" ? request.postDataJSON() : undefined;
    requests.push({ path, method, query, payload });
    let body = {};
    if (method === "POST" && path === "/admin/resources") body = { id: 100 };
    else if (method !== "GET") errors.push("Unexpected " + method + " " + path);
    else if (path === "/setup") body = { initialized: true };
    else if (path === "/me") body = { id: 99, username: "fixture", real_name: "Fixture", role, has_avatar: false };
    else if (path === "/me/options") body = { shells: ["/bin/bash"], default_shell: "/bin/bash" };
    else if (path === "/admin/departments") body = { items: [], total: 0, page_size: 100 };
    else if (path === "/admin/settings") body = {};
    else if (path === "/admin/resources" || path === "/me/resources") {
      const matching = records.filter((item) =>
        (!query["filter.kind"] || item.kind === query["filter.kind"]) &&
        (!query.q || item.name.toLowerCase().includes(query.q.toLowerCase())));
      const size = Number(query.page_size || 25), pageNumber = Number(query.page || 1);
      body = { items: matching.slice((pageNumber - 1) * size, pageNumber * size), total: matching.length, page: pageNumber, page_size: size };
    } else errors.push("Unexpected GET " + path);
    return route.fulfill({ json: body });
  });

  const grid = page.locator("lab-data-grid");
  const dialog = page.locator("#modal");
  for (const scenario of [
    { route: "admin/resources", grid: "resources", kind: "server", role: "admin", count: 10 },
    { route: "admin/apps", grid: "apps", kind: "application", role: "admin", count: 7 },
    { route: "resources", grid: "mine", kind: "server", role: "member", count: 10 },
    { route: "apps", grid: "memberApps", kind: "application", role: "member", count: 7 },
  ]) {
    role = scenario.role;
    const start = requests.length;
    const opposite = scenario.kind === "server" ? "application" : "server";
    await page.goto(base + "/?fixture=" + encodeURIComponent(scenario.route) + "#/" + scenario.route + "?t_kind=" + opposite);
    await page.waitForFunction(({ kind, count }) => {
      const el = document.querySelector("lab-data-grid");
      return el?.dataset.kind === kind && !el.hasAttribute("aria-busy") &&
        el.querySelector(".grid-count")?.textContent === "共 " + count + " 条";
    }, { kind: scenario.grid, count: scenario.count });
    const names = await grid.locator("tbody tr td:first-child").allTextContents();
    assert.deepEqual(names, records.filter((r) => r.kind === scenario.kind).map((r) => r.name));
    const endpoint = scenario.role === "admin" ? "/admin/resources" : "/me/resources";
    const listRequests = () => requests.slice(start).filter((r) => r.path === endpoint && r.method === "GET");
    assert.ok(listRequests().length > 0);
    assert.ok(listRequests().every((r) => r.query["filter.kind"] === scenario.kind));

    // Search and clearing the search must preserve the catalog type.
    await grid.locator("#grid-search").fill(scenario.kind === "server" ? "Server 1" : "Application 1");
    await page.waitForFunction((count) => document.querySelector("lab-data-grid .grid-count")?.textContent === "共 " + count + " 条", scenario.kind === "server" ? 2 : 1);
    await grid.locator(".clear-grid").click();
    await page.waitForFunction((count) => document.querySelector("lab-data-grid .grid-count")?.textContent === "共 " + count + " 条", scenario.count);
    assert.ok(listRequests().every((r) => r.query["filter.kind"] === scenario.kind));

    if (scenario.role === "admin") {
      const action = scenario.kind === "server" ? "edit-resources" : "app-record";
      await page.locator('button[data-a="' + action + '"]').first().click();
      await dialog.locator('form[data-f="entity"]').waitFor();
      assert.equal(await dialog.locator('[name="kind"]').inputValue(), scenario.kind);
      assert.equal(await dialog.locator('select[name="kind"]').count(), 0);
      await dialog.locator('[name="name"]').fill("New " + scenario.kind);
      const response = page.waitForResponse((r) => r.request().method() === "POST" && new URL(r.url()).pathname === "/api/v1/admin/resources");
      const refreshed = page.waitForResponse((r) => r.request().method() === "GET" && new URL(r.url()).pathname === "/api/v1" + endpoint);
      await dialog.locator('button[type="submit"]').click();
      await refreshed;
      await response;
      const posted = requests.slice(start).filter((r) => r.method === "POST");
      assert.equal(posted.length, 1);
      assert.equal(posted[0].payload.kind, scenario.kind);
      await dialog.waitFor({ state: "hidden" });
    }
  }
  assert.deepEqual(errors, []);
  const geometry = await page.evaluate(() => ({ width: innerWidth, documentWidth: document.documentElement.scrollWidth }));
  assert.ok(geometry.documentWidth <= geometry.width + 1, JSON.stringify(geometry));
  console.log(JSON.stringify({ catalogRoutes: 4, fixedFilters: true, counts: true, creationKinds: true, ...geometry, noHorizontalOverflow: true }));
} finally {
  await browser?.close();
  await server.close();
}
