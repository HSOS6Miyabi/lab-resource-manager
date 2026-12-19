// Browser checks against the built SPA and a synthetic, paginated API.
// APP_DIST=dist CHROMIUM_BIN=/path/to/chromium node tests/pagination-browser.mjs
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdir, readFile } from "node:fs/promises";
import { extname, join, resolve, sep } from "node:path";
import { chromium } from "playwright";

const dist = resolve(process.env.APP_DIST || "dist");
const out = resolve(process.env.SCREENSHOT_DIR || "test-output/pagination");
await mkdir(out, { recursive: true });
const mime = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".css": "text/css",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".webp": "image/webp",
  ".woff2": "font/woff2",
  ".wasm": "application/wasm",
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

const username = (id) => (id <= 12 ? "single_" : "fixture_") + String(id).padStart(3, "0");
const users = Array.from({ length: 263 }, (_, index) => {
  const id = 263 - index;
  return {
    id,
    username: username(id),
    real_name: "合成用户 " + id,
    role: "member",
    state: "active",
    department_id: 1,
    department_name: "测试部门",
    email: username(id) + "@example.test",
  };
});

let browser;
try {
  browser = await chromium.launch({
    executablePath: process.env.CHROMIUM_BIN || undefined,
    headless: true,
    args: ["--no-sandbox"],
  });
  for (const width of [1440, 390]) {
    const context = await browser.newContext({
      viewport: { width, height: 850 },
      colorScheme: width === 390 ? "dark" : "light",
      reducedMotion: "reduce",
    });
    const page = await context.newPage();
    page.setDefaultTimeout(10000);
    const errors = [], requests = [];
    page.on("pageerror", (error) => errors.push(error.message));
    await page.route("**/api/v1/**", async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      const endpoint = url.pathname.split("/api/v1")[1];
      const params = Object.fromEntries(url.searchParams);
      requests.push({ endpoint, method: request.method(), params });
      let body = { items: [], total: 0, page: 1, page_size: 100 };
      let status = 200;
      if (endpoint === "/setup") body = { initialized: true };
      else if (endpoint === "/me")
        body = { id: 999, username: "fixture_admin", real_name: "测试管理员", role: "admin" };
      else if (endpoint === "/admin/departments")
        body = { items: [{ id: 1, name: "测试部门" }], total: 1, page: 1, page_size: 100 };
      else if (endpoint === "/admin/users") {
        const p = Number(params.page), size = Number(params.page_size);
        if (!Number.isSafeInteger(p) || p < 1 || ![10, 20, 25, 50, 100, 200].includes(size)) {
          errors.push("Invalid user list query: " + url.search);
          status = 400;
        } else {
          const matches = params.q
            ? users.filter((user) => user.username.includes(params.q))
            : users;
          body = {
            items: matches.slice((p - 1) * size, p * size),
            total: matches.length,
            page: p,
            page_size: size,
          };
        }
      }
      await route.fulfill({ status, json: body });
    });

    const grid = page.locator('lab-data-grid[data-kind="users"]');
    const pager = grid.locator(".grid-pager");
    const sizeInput = pager.locator("[data-page-size]");
    const jump = pager.locator("[data-jump]");
    const noOverflow = async () => {
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1),
        width + "px document overflow");
    };
    const act = async (action, { pageNumber, size, first, count, total = 263, q = "" }) => {
      const [response] = await Promise.all([
        page.waitForResponse((r) => {
          const url = new URL(r.url());
          return url.pathname === "/api/v1/admin/users" &&
            url.searchParams.get("page") === String(pageNumber) &&
            url.searchParams.get("page_size") === String(size) &&
            (url.searchParams.get("q") || "") === q;
        }),
        action(),
      ]);
      assert.equal(response.status(), 200);
      await page.waitForFunction(({ first, count, total }) => {
        const grid = document.querySelector('lab-data-grid[data-kind="users"]');
        if (!grid || grid.hasAttribute("aria-busy")) return false;
        const rows = grid.querySelectorAll("tbody tr");
        return rows.length === count &&
          rows[0]?.querySelector("td:nth-child(2)")?.textContent === first &&
          grid.querySelector(".grid-count")?.textContent === "共 " + total + " 条";
      }, { first: username(first), count, total });
      assert.equal(await sizeInput.inputValue(), String(size));
      await noOverflow();
    };
    const current = async (n) => {
      assert.equal(await pager.locator('[data-page][aria-current="page"]').getAttribute("data-page"), String(n));
    };

    await act(() => page.goto(base + "/#/admin/users"), {
      pageNumber: 1, size: 25, first: 263, count: 25,
    });
    await current(1);
    assert.equal(await pager.locator('[data-step="-1"]').isDisabled(), true);
    await act(() => pager.locator('[data-step="1"]').click(), {
      pageNumber: 2, size: 25, first: 238, count: 25,
    });
    await current(2);
    if (width < 600) {
      await pager.locator(".page-n").filter({ hasText: /^2 \/ 11$/ }).waitFor();
      await jump.fill("3");
      await act(() => jump.press("Enter"), {
        pageNumber: 3, size: 25, first: 213, count: 25,
      });
    } else {
      await act(() => pager.locator('[data-page="3"]').click(), {
        pageNumber: 3, size: 25, first: 213, count: 25,
      });
    }
    await current(3);
    await pager.scrollIntoViewIfNeeded();
    await page.evaluate(() => document.activeElement?.blur());
    await page.mouse.move(0, 0);
    await page.screenshot({ path: join(out, "pagination-" + width + ".png"), animations: "disabled" });

    await act(() => sizeInput.selectOption("50"), {
      pageNumber: 1, size: 50, first: 263, count: 50,
    });
    await current(1);
    await act(() => page.reload(), {
      pageNumber: 1, size: 50, first: 263, count: 50,
    });
    await current(1);
    await jump.fill("3");
    await act(() => jump.press("Enter"), {
      pageNumber: 3, size: 50, first: 163, count: 50,
    });
    await current(3);
    await jump.fill("999");
    await act(() => pager.locator("[data-go]").click(), {
      pageNumber: 6, size: 50, first: 13, count: 13,
    });
    await current(6);
    assert.equal(await pager.locator('[data-step="1"]').isDisabled(), true);
    await jump.fill("0");
    await act(() => jump.press("Enter"), {
      pageNumber: 1, size: 50, first: 263, count: 50,
    });
    await current(1);

    await act(() => grid.locator("#grid-search").fill("single"), {
      pageNumber: 1, size: 50, first: 12, count: 12, total: 12, q: "single",
    });
    assert.equal(await sizeInput.isVisible(), true);
    assert.equal(await pager.locator('[data-step="-1"]').isVisible(), false);
    assert.equal(await pager.locator('[data-step="1"]').isVisible(), false);
    assert.equal(await jump.isVisible(), false);
    await act(() => sizeInput.selectOption("25"), {
      pageNumber: 1, size: 25, first: 12, count: 12, total: 12, q: "single",
    });
    assert.ok(requests.every((r) => r.method === "GET"));
    assert.deepEqual(errors, []);
    await context.close();
    console.log("PASS pagination at " + width + "px");
  }
} finally {
  await browser?.close();
  await new Promise((resolve) => server.close(resolve));
}
