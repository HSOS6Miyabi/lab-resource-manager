// Synthetic fixtures only. Never substitutes for live API integration.
import { runControlGeometry } from "./control-geometry.mjs";
import { chromium } from "playwright";
import { randomBytes } from "node:crypto";
// Credentials are ephemeral and valid only in the in-memory browser fixture.
const fixturePassword = "aA!9" + randomBytes(6).toString("hex"),
  fixtureToken = randomBytes(24).toString("hex");
import { createServer } from "node:http";
import { readFile, mkdir, writeFile } from "node:fs/promises";
import { join, resolve, extname, sep } from "node:path";
import assert from "node:assert/strict";
const mount = process.env.APP_MOUNT || "/";
assert.match(mount, /^\/(?:[a-z0-9_-]+\/)*$/);
const root = resolve(process.env.APP_DIST || "dist"),
  dir = resolve(process.env.SCREENSHOT_DIR || "test-output/visual");
await mkdir(dir, { recursive: true });
const server = createServer(async (req, res) => {
  try {
    const u = new URL(req.url, "http://127.0.0.1");
    if (mount !== "/" && u.pathname === mount.slice(0, -1)) {
      res.writeHead(308, { Location: mount + u.search });
      res.end();
      return;
    }
    if (!u.pathname.startsWith(mount)) throw Error();
    const p = u.pathname.slice(mount.length),
      loc = join(root, p || "index.html");
    if (!loc.startsWith(root + sep)) throw Error();
    res.setHeader(
      "content-type",
      {
        ".js": "text/javascript",
        ".css": "text/css",
        ".wasm": "application/wasm",
        ".html": "text/html",
      }[extname(loc)] || "application/octet-stream",
    );
    res.end(await readFile(loc));
  } catch {
    res.statusCode = 404;
    res.end();
  }
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const localOrigin = "http://127.0.0.1:" + server.address().port;
const base = localOrigin + mount.slice(0, -1);
const browser = await chromium.launch({
  executablePath: process.env.CHROMIUM_BIN || "/tmp/chromium",
  headless: true,
  args: ["--no-sandbox"],
});
const rec = [],
  errors = [];
let page;
try {
  for (const width of process.env.WORKSPACE_LAYOUT_ONLY
    ? [1920, 1366, 390]
    : process.env.CONTROL_GEOMETRY_ONLY
    ? [1440, 320, 360, 390, 880, 881]
    : [1366, 390, 360]) {
    const cv = await browser.newContext({
      viewport: {
        width,
        height: process.env.WORKSPACE_LAYOUT_ONLY && width === 1366
          ? 600
          : width > 1000 ? 900 : 844,
      },
      isMobile: width < 1000,
      hasTouch: width < 1000,
    });
    await cv.grantPermissions(["clipboard-read", "clipboard-write"]);
    page = await cv.newPage();
    page.on("request", (request) => {
      const u = new URL(request.url());
      if (
        u.origin === localOrigin &&
        !u.pathname.startsWith(mount) &&
        u.pathname !== mount.slice(0, -1) &&
        u.pathname !== "/realms/lab/manage/2"
      )
        errors.push("Request escaped the mount: " + u.pathname);
    });
    const verifyToken = randomBytes(32).toString("hex"),
      resetToken = randomBytes(32).toString("hex");
    const inviteToken = randomBytes(32).toString("hex");
    const departments = [
      {
        id: 81,
        name: "测试科研部门",
        description: "研发",
        created_at: "2026-12-18T00:00:00Z",
      },
      {
        id: 82,
        name: "隔离部门",
        description: "别的部门",
        created_at: "2026-12-18T00:00:00Z",
      },
    ];
    const member = {
        id: 1,
        username: "test_member",
        state: "active",
        real_name: "测试成员",
        role: "member",
        department_id: 81,
        department_name: departments[0].name,
        email: "member@example.test",
        student_number: "A00123",
        enrollment_year: 2025,
        expires_on: "2030-05-01",
        shell: null,
        lab_id: 1,
        student_level: "graduate",
      },
      admin = {
        ...member,
        id: 9,
        username: "test_admin",
        real_name: "测试管理员",
        role: "admin",
        department_id: null,
        department_name: null,
        preferred_department_id: null,
      },
      labs = [
        { id: 1, name: "机器人课题组", active: true, department_id: 81 },
        { id: 2, name: "视觉课题组", active: true, department_id: 82 },
      ],
      resources = [
        {
          id: 1,
          name: "研究计算节点 A",
          department_id: 81,
          department_ids: [81, 82],
          description: "计算服务",
          kind: "server",
          instructions: "连接地址：compute.example.test，端口 22",
          url: "https://application.fixture.invalid/path/view",
          active: true,
        },
        {
          id: 2,
          name: "实验记录簿",
          department_id: 81,
          department_ids: [81],
          description: "实验记录系统",
          kind: "application",
          instructions: "进入应用后使用个人账号。",
          active: true,
        },
      ],
      groups = [
        {
          id: 3,
          name: "项目成员",
          department_id: 81,
          department_name: departments[0].name,
          description: "项目授权",
          resource_ids: [1],
          user_ids: [1],
        },
      ];
    let u = null,
      items = [],
      shot = 0,
      avatar = null,
      usernameConflict = false,
      linuxHome = null;
    const keys = [];
    let savedApp = { issuer: "https://identity.fixture.invalid/realms/lab", revision: "fixture-revision-1", protocol: "oidc", enabled: true, client_id: "fixture-oidc", callbacks: [], method: "client_secret_basic", secret_configured: false };
    let gateIssued = false;
    page.on("pageerror", (e) => errors.push(String(e)));
    // Current same-origin provider editor, only a generated fixture; never contact the external issuer.
    await page.route(localOrigin + "/realms/lab/manage/2", async rt => {
      const req = rt.request();
      assert.equal(req.method(), "POST");
      assert.equal(u?.role, "admin");
      const body = req.postDataJSON();
      if (body.action === "save") {
        assert.equal(body.revision, savedApp.revision);
        assert.equal(body.enabled, true);
        assert(["oidc", "saml"].includes(body.protocol));
        const oidc = body.protocol === "oidc";
        assert.equal(body.client_id, oidc ? "fixture-oidc" : "https://example.test/saml");
        assert.deepEqual(body.callbacks, [oidc ? "https://example.test/auth/callback" : "https://example.test/saml/acs"]);
        assert(oidc ? typeof body.secret === "string" && body.secret.length >= 32 : body.secret === "");
        savedApp = { ...savedApp, revision: savedApp.revision + "-next", enabled: body.enabled,
          protocol: body.protocol, client_id: body.client_id, callbacks: body.callbacks,
          method: body.method, secret_configured: oidc };
      } else assert.equal(body.action, "read");
      return rt.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(savedApp) });
    });
    await page.route("**/api/v1/**", async (rt) => {
      const req = rt.request(),
        z = new URL(req.url()),
        p = z.pathname.slice((mount + "api/v1").length),
        m = req.method();
      let body = {};
      if (req.headers()["content-type"]?.includes("application/json"))
        body = req.postDataJSON() || {};
      const ok = (d) =>
        rt.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify(d),
        });
      const list = (a) => {
        let rows = [...a];
        for (const [k, v] of z.searchParams)
          if (k.startsWith("filter.")) {
            rows = rows.filter((r) =>
              String({ ...r.snapshot, ...r }[k.slice(7)] ?? "").includes(v),
            );
          }
        if (z.searchParams.get("q"))
          rows = rows.filter((r) =>
            JSON.stringify(r).includes(z.searchParams.get("q")),
          );
        const key = z.searchParams.get("sort") || "id";
        rows.sort(
          (a, b) =>
            String({ ...a.snapshot, ...a }[key] ?? "").localeCompare(
              String({ ...b.snapshot, ...b }[key] ?? ""),
              "zh-CN",
            ) * (z.searchParams.get("order") === "asc" ? 1 : -1),
        );
        return ok({
          items: rows,
          total: rows.length,
          page: 1,
          page_size: Number(z.searchParams.get("page_size") || 50),
        });
      };
      const err = (code, msg, reason) =>
        rt.fulfill({
          status: code,
          contentType: "application/json",
          body: JSON.stringify({ error: { message: msg, code: reason } }),
        });
      if (p === "/setup") return ok({ initialized: true });
      if (!z.pathname.startsWith(mount + "api/v1/")) {
        errors.push("API escaped mount: " + z.pathname);
        return err(404, "mount");
      }
      if (p === "/auth/oidc/status") return ok({ enabled: true, provider_host: "identity.fixture.invalid" });
      if (p === "/auth/verify-email") {
        assert.equal(body.token, verifyToken);
        return ok({ ok: true });
      }
      if (p === "/auth/reset-password") {
        assert.equal(body.token, resetToken);
        return ok({ ok: true });
      }
      if (p === "/public/mail-capabilities")
        return ok({ password_reset: true, email_verification: true });
      if (p === "/auth/login") {
        u =
          body.username === "test_admin"
            ? admin
            : body.username === "test_department_admin"
              ? {
                  ...member,
                  id: 22,
                  role: "department_admin",
                  username: body.username,
                }
              : member;
        return ok(u);
      }
      if (p === "/auth/logout") {
        u = null;
        return ok({});
      }
      if (p === "/me" && m === "GET") return u ? ok(u) : err(401, "请登录");
      if (p === "/me/preferences" && m === "PATCH") {
        assert.equal(u.role, "admin");
        u.preferred_department_id = body.preferred_department_id;
        assert.equal(u.department_id, null);
        return ok(u);
      }
      if (p === "/admin/departments")
        return u?.role === "admin" ? list(departments) : err(403, "无权访问");
      if (p === "/admin/invitations" && m === "POST") {
        assert(
          u?.role === "admin"
            ? body.department_id === 81
            : !Object.hasOwn(body, "department_id"),
        );
        return ok({
          id: 1,
          url:
            "https://canonical-primary.fixture.invalid/#apply=" + inviteToken,
          department_id: 81,
          department_name: departments[0].name,
          expires_at: "2030-01-01T00:00:00Z",
        });
      }
      if (p === "/admin/invitations")
        return list([
          {
            id: 1,
            department_name: departments[0].name,
            status: "active",
            department_id: 81,
            url: "https://canonical-primary.fixture.invalid/#apply=" + inviteToken,
            expires_at: "2030-01-01T00:00:00Z",
            uses: 0,
          },
        ]);
      if (p === "/public/invitations/resolve")
        return body.token === inviteToken
          ? ok({
              department_id: 81,
              department_name: departments[0].name,
              labs,
            })
          : err(410, "链接不可用");
      if (p === "/me" && m === "PATCH") {
        Object.assign(u, body);
        return ok(u);
      }
      if (p === "/me/labs" || p === "/admin/labs") return list(labs);
      if (p === "/applications" || p === "/me/renewals") {
        if (p === "/applications") {
          assert.equal(body.invite_token, inviteToken);
          assert(!Object.hasOwn(body, "department_id"));
          delete body.invite_token;
        }
        items.unshift({
          id: items.length + 1,
          department_id: 81,
          department_name: departments[0].name,
          kind: p === "/applications" ? "new" : "renewal",
          snapshot: { ...body, lab_name: labs[0].name },
          status: "pending",
          submitted_at: "2026-12-18T12:00:00Z",
        });
        return ok({ ok: true });
      }
      if (p === "/admin/applications" || p === "/me/applications")
        return list(items);
      if (p.endsWith("/defaults"))
        return ok({
          username: usernameConflict ? "ceshichengyuan2" : "ceshichengyuan",
          password: fixturePassword,
        });
      if (p.endsWith("/approve")) {
        if (!usernameConflict) {
          usernameConflict = true;
          return err(409, "用户名不可用", "username_taken");
        }
        assert.equal(body.username, "ceshichengyuan2");
        assert.equal(body.password, fixturePassword);
        assert.deepEqual(body.resource_ids, [1]);
        items.find((i) => i.id == Number(p.split("/")[3])).status = "approved";
        return ok({});
      }
      if (p === "/me/resources") return list([resources[0]]);
      if (p === "/admin/resources") return list(resources);
      if (p === "/admin/resources/1" && m === "PATCH") {
        if (Object.hasOwn(body, "linux_home_template"))
          resources[0].linux_home_template = body.linux_home_template;
        return ok(resources[0]);
      }
      if (p === "/admin/users")
        return list(
          u?.role === "department_admin" ? [member] : [admin, member],
        );
      if (p === "/admin/groups") return list(groups);
      if (p.match(/^\/admin\/users\/\d+$/)) {
        const who = p.endsWith("/9") ? admin : member;
        if (m === "PATCH") {
          assert(!Object.hasOwn(body, "department_id"));
          assert.equal(admin.preferred_department_id, 81);
        }
        return ok({ ...who, group_ids: [3], resource_ids: [1] });
      }
      if (p === "/me/options")
        return ok({
          shells: ["/bin/sh", "/bin/bash"],
          default_shell: "/bin/bash",
        });
      if (p === "/me/passkeys" && m === "GET") {
        assert(u);
        return ok({ passkeys: [], suggested_name: "合成浏览器" });
      }
      if (p === "/me/ssh-keys") return list(keys);
      if (p === "/me/avatar" && m === "PUT") {
        avatar = req.postDataBuffer();
        assert.equal(req.headers()["content-type"], "image/avif");
        return ok({});
      }
      if (p === "/me/avatar")
        return avatar
          ? rt.fulfill({ status: 200, contentType: "image/avif", body: avatar })
          : err(404, "无");
      if (p === "/admin/sso/apps/2/status" && m === "GET") {
        assert.equal(u?.role, "admin");
        return ok({ active: true, name: resources[1].name, gate_issued: gateIssued,
          version: gateIssued ? "fixture-gate-version" : null });
      }
      if (p === "/admin/sso/apps/2/gate-token" && m === "POST") {
        assert.equal(u?.role, "admin");
        assert.equal(gateIssued, false);
        assert.deepEqual(body, {});
        gateIssued = true;
        return ok({ resource_id: 2, token: fixtureToken });
      }
      if (p.includes("/attachments"))
        return list([{ id: "attachment-fixture", name: "测试说明书.txt" }]);
      if (p === "/admin/audit")
        return list([
          {
            id: 1,
            action: "application.approved",
            department_id: 81,
            actor_id: 9,
            target: "1",
            occurred_at: "2026-12-18T12:12:12Z",
          },
        ]);
      if (p === "/admin/settings/storage")
        return ok({ kind: "local", root: "/data/lab" });
      if (p === "/admin/settings/smtp")
        return ok({
          host: "smtp.example.test",
          port: 587,
          from: "portal@example.test",
          mode: "starttls",
        });
      if (p === "/admin/settings/notifications") return ok({ approval: true });
      if (p === "/admin/settings") {
        if (m === "PATCH")
          linuxHome =
            body.linux_home_template === null
              ? null
              : body.linux_home_template.replace(/%u$/, "{username}");
        return ok({
          default_shell: "/bin/bash",
          shells: ["/bin/bash", "/bin/sh"],
          linux_home_template: linuxHome,
          effective_linux_home_template: linuxHome,
        });
      }
      return err(404, p);
    });
    const snap = async (label) => {
      await page.waitForTimeout(100);
      const dims = await page.evaluate(() => ({
        doc: document.documentElement.scrollWidth,
        width: innerWidth,
      }));
      assert(
        dims.doc <= dims.width + 1,
        label + " overflow " + JSON.stringify(dims),
      );
      const file =
        String(width) +
        "-" +
        String(++shot).padStart(2, "0") +
        "-" +
        label +
        ".png";
      await page.screenshot({
        path: join(dir, file),
        fullPage: true,
        style: `:is(input[type=password],input[name=password],input[name=bootstrap_token],input[name=client_secret],input[name=secret_key],input[name=access_key],textarea[name=app_registration],input[name=app_token],input[name=host_token],input[name=invitation_link],input[name=registered_client_secret],input[data-resource-secret]){color:transparent !important;-webkit-text-fill-color:transparent !important;text-shadow:none !important;caret-color:transparent !important;background:#c2cec5 !important;}`,
        maskColor: "#c2cec5",
        mask: [
          page.locator(
            "input[name=password],input[name=current_password],input[name=new_password],input[name=client_secret],input[name=secret_key],textarea[name=app_registration],input[name=app_token],input[name=host_token],input[name=invitation_link],input[name=registered_client_secret],input[data-resource-secret]",
          ),
        ],
      });
      rec.push({ width, label, file });
    };
    const open = async (route) => {
      await page.goto(base + "/#/" + route);
      await page.waitForFunction(() => document.querySelector("#main h1"));
    };
    const href = async (route) => {
      await page.evaluate((r) => (location.hash = "/" + r), route);
      await page.waitForTimeout(150);
    };
    const login = async (name) => {
      await open("login");
      await page.locator("[name=username]").fill(name);
      await page.locator("[name=password]").fill(fixturePassword);
      await page.locator("[data-testid=submit-login]").click();
      await page.waitForFunction(() => document.querySelector(".frame"));
    };
    if (process.env.WORKSPACE_LAYOUT_ONLY) {
      const checkOverflow = async (label) => {
        const dims = await page.evaluate(() => ({
          document: document.documentElement.scrollWidth,
          body: document.body.scrollWidth,
        }));
        assert(dims.document <= width + 1 && dims.body <= width + 1,
          label + " overflow " + JSON.stringify(dims));
      };
      const checkHeader = async (selector, label) => {
        const bounds = await page.evaluate((selector) => {
          const rect = (element) => {
            const { left, right, width } = element.getBoundingClientRect();
            return { left, right, width };
          };
          const main = document.querySelector(".mainpage");
          return {
            workspace: rect(document.querySelector(".workmain")),
            header: rect(main.querySelector(selector)),
            content: rect(main.querySelector(":scope > .card, :scope > .profile-settings")),
          };
        }, selector);
        assert(Math.abs(bounds.header.left - bounds.content.left) <= 2 &&
          Math.abs(bounds.header.right - bounds.content.right) <= 2,
          label + " header bounds " + JSON.stringify(bounds));
        assert(bounds.content.width / bounds.workspace.width >= 0.88,
          label + " workspace width usage " + JSON.stringify(bounds));
      };
      const capture = async (label, fullPage = true) => {
        const file = "workspace-" + width + "-" + label + ".png";
        await page.screenshot({ path: join(dir, file), fullPage });
        rec.push({ width, label, file });
      };
      await login("test_admin");
      for (const [route, title, label] of [
        ["admin/applications", "申请审批", "applications"],
        ["admin/apps", "应用管理", "apps"],
      ]) {
        await href(route);
        await page.getByRole("heading", { name: title, level: 1 }).waitFor();
        const grid = page.locator("lab-data-grid");
        await grid.locator(".grid-tools").waitFor();
        await checkOverflow(label);
        if (width > 1000) {
          await checkHeader(route === "admin/applications" ? ".portal-landing" : ".page-head", label);
          const controls = await grid.evaluate((element) => {
            const rect = (selector) => {
              const { top, bottom, left, right, width } = element.querySelector(selector).getBoundingClientRect();
              return { top, bottom, left, right, width };
            };
            return {
              department: rect("#grid-department"),
              search: rect("#grid-search"),
              toolbar: rect(".grid-tools"),
            };
          });
          assert(Math.abs(controls.department.top - controls.search.top) <= 2 &&
            Math.abs(controls.department.bottom - controls.search.bottom) <= 2,
            label + " input alignment " + JSON.stringify(controls));
          assert(controls.department.left >= controls.toolbar.left - 1 &&
            controls.search.right <= controls.toolbar.right + 1 && controls.search.width > 0,
            label + " toolbar bounds " + JSON.stringify(controls));
        }
        const toggle = grid.locator(".toggle-filters");
        const filters = grid.locator(".filters");
        assert.equal(await toggle.getAttribute("aria-expanded"), "false");
        await toggle.click();
        assert.equal(await toggle.getAttribute("aria-expanded"), "true");
        assert(await filters.isVisible());
        await checkOverflow(label + " filters");
        await capture(label);
        await toggle.click();
        assert.equal(await toggle.getAttribute("aria-expanded"), "false");
        assert(!(await filters.isVisible()));
      }
      await href("admin/resources");
      await page.locator('tbody [data-a="edit-resources"]').last().click();
      const modal = page.locator("dialog[open]");
      await modal.locator('[name="url"]').waitFor();
      const layout = await modal.evaluate(d => ({
        width: d.clientWidth, overflow: d.scrollWidth - d.clientWidth,
        columns: getComputedStyle(d.querySelector("form")).gridTemplateColumns,
      }));
      assert(layout.overflow < 2, JSON.stringify(layout));
      if (width > 1000) {
        assert(layout.width > 850, JSON.stringify(layout));
        assert.equal(layout.columns.split(" ").length, 2);
      }
      await capture("resource-dialog", false);
      await page.mouse.click(3, 3);
      await modal.waitFor({state: "hidden", timeout: 2500});
      await href("profile");
      await page.getByRole("heading", { name: "个人设置", level: 1 }).waitFor();
      await checkOverflow("profile");
      if (width > 1000) {
        await checkHeader(".page-head", "profile");
        await capture("profile");
      }
      if (width === 1366) {
        await href("admin/applications");
        await page.getByRole("heading", { name: "申请审批", level: 1 }).waitFor();
        const nav = page.locator("#sidebar nav");
        const before = await nav.evaluate((element) => {
          element.scrollTop = element.scrollHeight;
          return element.scrollTop;
        });
        assert(before > 0, "short desktop navigation should scroll");
        await nav.locator('a[href="#/admin/audit"]').click();
        await page.getByRole("heading", { name: "审计日志", level: 1 }).waitFor();
        const after = await nav.evaluate((element) => element.scrollTop);
        assert(after > 0 && Math.abs(after - before) <= 2,
          "navigation scroll position changed " + JSON.stringify({ before, after }));
        await checkOverflow("sidebar bottom");
        await capture("sidebar-bottom", false);
      }
      await cv.close();
      continue;
    }
    if (process.env.CONTROL_GEOMETRY_ONLY) {
      items.push({
        id: 1,
        department_id: 81,
        kind: "new",
        status: "pending",
        snapshot: { real_name: "测试成员", email: "member@example.test" },
      });
      await runControlGeometry({ page, width, dir, open, href, login, errors });
      await cv.close();
      continue;
    }
    if (mount !== "/") {
      await page.goto(base + "#/login");
      await page.getByTestId("submit-login").waitFor();
      assert.equal(new URL(page.url()).pathname, mount);
    }
    await open("login");
    assert.equal(
      await page
        .getByRole("link", { name: "使用其他身份服务登录（identity.fixture.invalid）" })
        .getAttribute("href"),
      mount + "api/v1/auth/oidc/start",
    );
    await snap("login");
    assert.equal(
      await page.getByRole("link", { name: "申请账号", exact: true }).count(),
      0,
    );
    await open("apply");
    await page.getByRole("heading", { name: "需要有效的邀请链接" }).waitFor();
    await snap("no-public-application");
    await login("test_admin");
    await href("admin/departments");
    const copyDepartmentInvitation = page.locator('[data-a="copy-dept-invite"][data-id="81"]');
    await copyDepartmentInvitation.waitFor();
    await snap("invite-copy-admin");
    await copyDepartmentInvitation.click();
    await page
      .getByRole("status")
      .filter({ hasText: "申请链接已复制" })
      .waitFor();
    const generated = await page.evaluate(() => navigator.clipboard.readText());
    assert.equal(generated, base + "/#apply=" + inviteToken);
    // The invitation-list input must use the normal control appearance, fit
    // both desktop cells and mobile cards, and retain its copy semantics.
    await href("admin/invitations");
    const invitationGrid = page.locator('lab-data-grid[data-kind="invitations"]');
    const invitationInput = invitationGrid.getByRole("textbox", {
      name: "邀请链接",
      exact: true,
    });
    await invitationInput.waitFor();
    assert.equal(await invitationInput.inputValue(), generated);
    await invitationInput.focus();
    const invitationGeometry = await invitationInput.evaluate((input) => {
      const cell = input.closest("td");
      const bounds = input.getBoundingClientRect();
      const cellBounds = cell.getBoundingClientRect();
      const style = getComputedStyle(input);
      // A hidden, ordinary shared field gives the live theme's reference
      // style; this is not a copy of hard-coded color/padding values.
      const reference = document.createElement("div");
      reference.className = "field";
      reference.style.cssText = "position:absolute;visibility:hidden;pointer-events:none";
      const ordinary = document.createElement("input");
      reference.append(ordinary);
      document.body.append(reference);
      const standard = getComputedStyle(ordinary);
      const props = [
        "minHeight", "paddingTop", "paddingRight", "paddingBottom", "paddingLeft",
        "borderTopWidth", "borderTopStyle", "borderTopColor", "borderRadius",
        "backgroundColor", "fontSize", "lineHeight", "boxSizing",
      ];
      const differences = props
        .filter((prop) => style[prop] !== standard[prop])
        .map((prop) => [prop, style[prop], standard[prop]]);
      reference.remove();
      return {
        readOnly: input.readOnly,
        focused: document.activeElement === input,
        focusVisible: style.outlineStyle !== "none" && parseFloat(style.outlineWidth) >= 2,
        differences,
        height: bounds.height,
        insideCell: bounds.left >= cellBounds.left - 1 && bounds.right <= cellBounds.right + 1,
        widthFraction: bounds.width / cellBounds.width,
        gridColumnStart: getComputedStyle(cell).gridColumnStart,
        gridColumnEnd: getComputedStyle(cell).gridColumnEnd,
      };
    });
    assert(invitationGeometry.readOnly && invitationGeometry.focused && invitationGeometry.focusVisible,
      JSON.stringify(invitationGeometry));
    assert.deepEqual(invitationGeometry.differences, []);
    assert(invitationGeometry.height >= 42 && invitationGeometry.insideCell,
      JSON.stringify(invitationGeometry));
    if (width <= 600) {
      assert(invitationGeometry.widthFraction >= .98 &&
        invitationGeometry.gridColumnStart === "1" && invitationGeometry.gridColumnEnd === "-1",
        JSON.stringify(invitationGeometry));
    }
    await snap("invitation-grid-link");
    // The full screenshot keeps the suite's usual masks. For inspecting the
    // actual field style, use a cropped grid screenshot with a plainly inert
    // example value, never the generated fixture invitation token.
    const visualFile = `${width}-invitation-grid-control.png`;
    try {
      await invitationInput.evaluate(input => {
        input.value = "https://example.test/#apply=visual-example-only";
      });
      await invitationGrid.screenshot({ path: join(dir, visualFile) });
      rec.push({ width, label: "invitation-grid-control", file: visualFile });
    } finally {
      await invitationInput.evaluate((input, value) => { input.value = value; }, generated);
    }
    const copyInvitation = invitationGrid.getByRole("button", { name: "复制链接", exact: true });
    assert((await copyInvitation.boundingBox()).height >= 44);
    await copyInvitation.click();
    await page.getByRole("status").filter({ hasText: "未核查撤销状态" }).waitFor();
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), generated);
    // Explicit clipboard failure must leave the readonly link focused and
    // completely selected for a manual copy; restore the browser stub.
    await page.evaluate(() => {
      window.__fixtureInviteClipboard = Object.getOwnPropertyDescriptor(navigator.clipboard, "writeText");
      Object.defineProperty(navigator.clipboard, "writeText", {
        configurable: true,
        value: async () => { throw Error("fixture clipboard unavailable"); },
      });
    });
    try {
      await copyInvitation.click();
      await page.getByRole("status").filter({ hasText: "已选中链接，请手动复制" }).waitFor();
      assert(await invitationInput.evaluate(input =>
        document.activeElement === input && input.selectionStart === 0 && input.selectionEnd === input.value.length
      ));
    } finally {
      await page.evaluate(() => {
        const previous = window.__fixtureInviteClipboard;
        if (previous) Object.defineProperty(navigator.clipboard, "writeText", previous);
        else delete navigator.clipboard.writeText;
        delete window.__fixtureInviteClipboard;
      });
    }
    assert.equal(await invitationInput.inputValue(), generated);
    // Focused invitation fixture; default full smoke still runs every step.
    if (process.env.INVITATION_LAYOUT_ONLY === "1") {
      await cv.close();
      continue;
    }
    await href("admin/users");
    await page.locator("#grid-department").selectOption("81");
    await page.locator("[data-a=save-dept-view]").click();
    await page.waitForFunction(
      () =>
        document.querySelector("#toast")?.textContent === "默认管理视图已保存",
    );
    assert.equal(admin.preferred_department_id, 81);
    await href("admin/departments");
    await page
      .locator("tr")
      .filter({ hasText: departments[0].name })
      .locator("[data-a=copy-dept-invite]")
      .waitFor();
    await snap("invite-copy-department-row");
    await page
      .locator("tr")
      .filter({ hasText: departments[0].name })
      .locator("[data-a=copy-dept-invite]")
      .click();
    await page
      .getByRole("status")
      .filter({ hasText: "申请链接已复制" })
      .waitFor();
    if (width < 880) await page.locator("[data-a=menu]").click();
    await page.locator("[data-a=logout]").click();
    await page.getByTestId("submit-login").waitFor();
    await page.goto(generated);
    await page.getByText("受邀部门：" + departments[0].name).waitFor();
    assert(!page.url().includes(inviteToken));
    assert.equal(await page.locator("[name=department_id]").count(), 0);
    await page.locator("[name=real_name]").fill(member.real_name);
    await page.locator("[name=email]").fill(member.email);
    await page.locator("[name=lab_id]").selectOption("1");
    await page.locator("[name=student_level]").selectOption("graduate");
    await page.locator("[name=student_number]").fill("A00123");
    await page.locator("[name=enrollment_year]").fill("2025");
    await page.locator("[name=expires_on]").fill("2030-05-01");
    await page.locator("[name=reason]").fill("课题项目计算到结题。");
    await snap("apply");
    await page.locator("[data-testid=submit-apply]").click();
    await page.getByRole("heading", { name: "申请已提交" }).waitFor();
    await snap("applied");
    assert.equal(items[0].snapshot.student_number, "A00123");
    assert.equal(items[0].snapshot.enrollment_year, 2025);
    await login("test_admin");
    await page.waitForURL("**/#/profile");
    await href("admin/applications");
    await page.getByRole("button", { name: "处理申请" }).waitFor();
    await snap("approvals");
    await page.getByRole("button", { name: "处理申请" }).click();
    await page.waitForSelector("dialog[open] [name=password]");
    assert.equal(
      await page.locator("dialog [name=password]").getAttribute("type"),
      "text",
    );
    const gp = page.locator("lab-grant-picker[data-name=resource_ids]");
    await gp.getByRole("button", { name: "服务器授权", exact: true }).click();
    await gp.getByLabel("研究计算节点 A").check();
    await gp.getByRole("button", { name: "应用授权", exact: true }).click();
    await gp.getByRole("searchbox", { name: "查找应用或服务器", exact: true }).fill("实验记录簿");
    await gp.getByLabel("实验记录簿").waitFor();
    await gp
      .locator("[data-options]")
      .getByLabel("研究计算节点 A")
      .waitFor({ state: "detached" });
    assert.deepEqual(
      await page
        .locator("form[data-f=approve]")
        .evaluate((f) => new FormData(f).getAll("resource_ids")),
      ["1"],
    );
    await gp.getByRole("button", { name: "服务器授权", exact: true }).click();
    await gp.getByLabel("研究计算节点 A").waitFor();
    assert(await gp.getByLabel("研究计算节点 A").isChecked());
    await snap("approval-editor");
    await page.locator("[data-testid=submit-approve]").click();
    await page.locator('[name="username"][aria-invalid=true]').waitFor();
    await snap("username-conflict");
    await page.getByRole("button", { name: "刷新可用用户名" }).click();
    await page.waitForFunction(
      () =>
        document.querySelector('dialog [name="username"]')?.value ===
        "ceshichengyuan2",
    );
    await page.locator("[data-testid=submit-approve]").click();
    await page.waitForFunction(() => !document.querySelector("dialog[open]"));
    assert.equal(items[0].status, "approved");
    await href("admin/users");
    await page.getByRole("button", { name: "真实姓名" }).click();
    await page.getByRole("button", { name: "真实姓名" }).click();
    await page.waitForSelector(
      "[data-sort-th=real_name][aria-sort=descending]",
    );
    await page.getByText("组合筛选", { exact: true }).click();
    await page.locator("[data-filter-key=state]").selectOption("active");
    await page.locator("[data-filter-key=role]").selectOption("member");
    await page.waitForTimeout(400);
    await snap("combined-filter");
    await page.getByRole("button", { name: "清除筛选" }).click();
    await page
      .locator("tr")
      .filter({ hasText: member.username })
      .getByRole("button", { name: "编辑", exact: true })
      .click();
    await page.locator("dialog [name=department_id]").selectOption("82");
    assert.deepEqual(
      await page
        .locator("dialog [name=lab_id] option")
        .evaluateAll((xs) => xs.map((x) => x.value)),
      ["", "2"],
    );
    await snap("transfer-scope");
    await page.getByRole("button", { name: "关闭", exact: true }).click();
    await page.locator("#grid-department").selectOption("");
    await page
      .locator("tr")
      .filter({ hasText: admin.username })
      .getByRole("button", { name: "编辑", exact: true })
      .click();
    assert.equal(
      await page.locator("dialog [name=department_id]").isDisabled(),
      true,
    );
    await page.getByTestId("submit-entity").click();
    await page.locator("dialog[open]").waitFor({ state: "hidden" });
    assert.equal(admin.preferred_department_id, 81);
    await href("admin/audit");
    await page.locator("td").first().waitFor();
    await snap("audit");
    if (width < 880) await page.locator("[data-a=menu]").click();
    await page.locator("[data-a=logout]").click();
    await page.locator("[data-testid=submit-login]").waitFor();
    await login("test_member");
    await page.waitForURL("**/#/profile");
    await href("resources");
    await page.getByRole("button", { name: "使用说明" }).waitFor();
    assert(!(await page.getByText("实验记录簿", { exact: true }).count()));
    await snap("resources");
    await page.getByRole("button", { name: "使用说明" }).click();
    await page.locator("dialog[open]").waitFor();
    assert.equal(
      await page.getByRole("link", { name: "打开资源" }).getAttribute("href"),
      "https://application.fixture.invalid/path/view",
    );
    await page.getByRole("button", { name: "查看附件" }).click();
    assert.equal(
      await page
        .getByRole("link", { name: "测试说明书.txt" })
        .getAttribute("href"),
      mount + "api/v1/attachments/attachment-fixture",
    );
    await snap("resource-detail");
    await page.getByRole("button", { name: "关闭", exact: true }).click();
    await href("renew");
    assert.equal(
      await page.locator("[name=student_number]").inputValue(),
      "A00123",
    );
    await page.locator("[name=expires_on]").fill("2031-05-01");
    await page.locator("[name=reason]").fill("研究延长一年。");
    await snap("renew");
    await page.locator("[data-testid=submit-renew]").click();
    await page.locator("lab-data-grid tbody tr").first().waitFor();
    assert.equal(items.length, 2);
    assert.equal(items[1].snapshot.expires_on, "2030-05-01");
    await snap("history");
    await href("profile");
    await page.getByRole("heading", { name: "SSH 公钥" }).waitFor();
    await page.getByText("尚未添加通行密钥。", {exact:true}).waitFor();
    await snap("profile");
    const png = await page.evaluate(() => {
      const c = document.createElement("canvas");
      c.width = 2048;
      c.height = 1536;
      const g = c.getContext("2d");
      g.fillStyle = "#f8c400";
      g.fillRect(0, 0, 2048, 1536);
      for (let i = 0; i < 2048; i += 8) {
        g.fillStyle = "#3b62bb";
        g.fillRect(i, 0, 3, 1536);
      }
      return c.toDataURL().split(",")[1];
    });
    await page.locator("#avatar-input").setInputFiles({
      name: "stripes.png",
      mimeType: "image/png",
      buffer: Buffer.from(png, "base64"),
    });
    await page.locator("#avatar-preview").waitFor({ state: "visible" });
    await page.locator("#avatar-crop [name=z]").fill("1.51");
    await snap("avatar-crop");
    await page.locator("[data-a=avatar-save]").click();
    await page.waitForFunction(
      () => document.querySelector("#toast")?.textContent === "头像已保存",
      {},
      { timeout: 40000 },
    );
    assert(avatar?.includes(Buffer.from("ftypavif")), "actual AVIF encoded");
    const saved = avatar;
    await writeFile(join(dir, width + "-fixture.avif"), saved);
    await page.waitForFunction(expectedPath => {
      const img = document.querySelector("[data-profile-avatar] > img");
      return img?.complete && img.naturalWidth === 256 && img.naturalHeight === 256 &&
        new URL(img.currentSrc).pathname === expectedPath;
    }, mount + "api/v1/me/avatar");
    await snap("avatar-saved");
    await page.reload();
    await page.waitForFunction(expectedPath => {
      const img = document.querySelector("[data-profile-avatar] > img");
      return img?.complete && img.naturalWidth === 256 && img.naturalHeight === 256 &&
        new URL(img.currentSrc).pathname === expectedPath;
    }, mount + "api/v1/me/avatar");
    if (width < 880) await page.locator("[data-a=menu]").click();
    await page.locator("[data-a=logout]").click();
    await page.locator("[data-testid=submit-login]").waitFor();
    await login("test_admin");
    await page.waitForURL("**/#/profile");
    await href("admin/settings");
    const globalHome = page.getByLabel("默认目录模板");
    await globalHome.fill("/srv/example-global/%u");
    await page.getByText("配置示例：/srv/example-global/lab_member").waitFor();
    await snap("linux-home-global");
    await page.getByTestId("submit-general").click();
    await page.waitForFunction(
      () => document.querySelector("#toast").textContent === "通用设置已保存",
    );
    assert.equal(linuxHome, "/srv/example-global/{username}");
    await href("admin/resources");
    const editServer = () =>
      page
        .locator("tr")
        .filter({ hasText: "研究计算节点 A" })
        .getByRole("button", { name: "编辑", exact: true })
        .click();
    await editServer();
    await page
      .getByText("继承全局配置示例：/srv/example-global/lab_member")
      .waitFor();
    await page.getByLabel("此服务器的目录模板").fill("/srv/example-server");
    await page.getByText("配置示例：/srv/example-server/lab_member").waitFor();
    await snap("linux-home-server");
    await page.getByTestId("submit-entity").click();
    await page.locator("dialog[open]").waitFor({ state: "hidden" });
    assert.equal(resources[0].linux_home_template, "/srv/example-server");
    await editServer();
    await page.getByLabel("此服务器的目录模板").fill("");
    await page
      .getByText("继承全局配置示例：/srv/example-global/lab_member")
      .waitFor();
    await page.getByTestId("submit-entity").click();
    await page.locator("dialog[open]").waitFor({ state: "hidden" });
    assert.equal(resources[0].linux_home_template, null);
    await page
      .getByRole("button", { name: "＋ 新增服务器", exact: true })
      .click();
    assert.equal(await page.locator('dialog [name="kind"]').inputValue(), "server");
    await page.getByRole("button", { name: "关闭", exact: true }).click();
    await href("admin/apps");
    await page.getByRole("button", { name: "＋ 新建应用", exact: true }).click();
    assert.equal(await page.locator('dialog [name="kind"]').inputValue(), "application");
    await page
      .locator("dialog [data-home-policy]")
      .waitFor({ state: "hidden" });
    assert.equal(
      await page
        .locator("dialog form")
        .evaluate((f) => new FormData(f).has("linux_home_template")),
      false,
    );
    await snap("linux-home-hidden-app");
    await page.getByRole("button", { name: "关闭", exact: true }).click();
    const openSso = async () => {
      await page
        .locator("tr")
        .filter({ hasText: "实验记录簿" })
        .getByRole("button", { name: "编辑应用", exact: true })
        .click();
      assert.equal(await page.locator("dialog [data-home-policy]").count(), 0);
      await page.getByRole("button", { name: "设置应用身份接入" }).click();
    };
    await openSso();
    const editor = page.locator(".client-editor");
    await editor.getByLabel("客户端 ID").fill("fixture-oidc");
    await editor.getByLabel("回调地址（每行一个 HTTPS 地址）").fill("https://example.test/auth/callback");
    await editor.getByRole("button", {name:"生成新密钥", exact:true}).click();
    await snap("app-oidc-registration");
    await editor.getByRole("button", {name:"保存并生效",exact:true}).click();
    await editor.getByRole("status").filter({hasText:"已保存，身份服务已更新"}).waitFor();
    assert.equal(savedApp.protocol,"oidc");
    await page.getByRole("button", { name: "关闭", exact: true }).click();
    await openSso();
    assert.equal(await editor.getByLabel("接入协议").inputValue(),"oidc");
    assert.equal(await editor.getByLabel("回调地址（每行一个 HTTPS 地址）").inputValue(),"https://example.test/auth/callback");
    await editor.getByLabel("接入协议").selectOption("saml");
    await editor.getByLabel("断言接收地址（ACS）").fill("https://example.test/saml/acs");
    await editor.getByLabel("服务提供方实体 ID（Entity ID）").fill("https://example.test/saml");
    assert.equal(await editor.locator('[name=secret]').isDisabled(),true);
    await snap("app-saml-registration");
    await editor.getByRole("button", {name:"保存并生效",exact:true}).click();
    await editor.getByRole("status").filter({hasText:"已保存，身份服务已更新"}).waitFor();
    assert.equal(savedApp.protocol,"saml");
    await page.getByRole("button", { name: "关闭", exact: true }).click();
    await openSso();
    assert.equal(await editor.getByLabel("接入协议").inputValue(),"saml");
    assert.equal(await editor.getByLabel("断言接收地址（ACS）").inputValue(),"https://example.test/saml/acs");
    await page.getByText("授权检查与令牌", { exact: true }).click();
    await page.getByRole("button", { name: "生成应用权限检查令牌", exact:true }).click();
    await snap("app-gate-confirm");
    await page.getByRole("button", { name: "确认生成应用权限检查令牌",exact:true }).click();
    await page.getByRole("textbox", { name: "应用权限检查令牌", exact: true }).waitFor();
    assert.equal(
      await page.getByRole("textbox", { name: "应用权限检查令牌", exact: true }).inputValue(),
      fixtureToken,
    );
    await snap("app-gate-result");
    await page.getByRole("button", { name: "关闭", exact: true }).click();
    if (width < 880) await page.locator("[data-a=menu]").click();
    await page.locator("[data-a=logout]").click();
    await page.getByTestId("submit-login").waitFor();
    await login("test_department_admin");
    await href("admin/users");
    await page
      .getByText(departments[0].name, { exact: true })
      .first()
      .waitFor();
    assert.equal(
      await page
        .locator(
          '[name=invite_department], #grid-department, a[href="#/admin/settings"], a[href="#/admin/departments"]',
        )
        .count(),
      0,
    );
    await href("admin/invitations");
    await page.getByRole("button", {name:"＋ 新建邀请",exact:true}).click();
    const departmentInvite = page.locator("dialog[open] form[data-f=invite-create]");
    await departmentInvite.waitFor();
    assert.equal(await departmentInvite.locator("[name=invite_department]").count(),0);
    await departmentInvite.getByText("受邀部门："+departments[0].name).waitFor();
    await snap("department-admin-invitation");
    await departmentInvite.getByTestId("submit-invite-create").click();
    const issuedDepartmentLink = page.locator('dialog[open] textarea[name=invitation_link]');
    await issuedDepartmentLink.waitFor();
    assert.equal(await issuedDepartmentLink.inputValue(),generated);
    await page.getByRole("button",{name:"复制邀请链接",exact:true}).click();
    await page.getByRole("status").filter({hasText:"已复制"}).waitFor();
    assert.equal(await page.evaluate(()=>navigator.clipboard.readText()),generated);
    await page.getByRole("button",{name:"关闭",exact:true}).click();
    await href("admin/resources");
    await page.getByRole("heading", { name: "本部门资源" }).waitFor();
    await page.locator("[data-a=resource-record]").first().waitFor();
    assert.equal(
      await page
        .locator("[data-a=edit-resources], [data-a=manage-files]")
        .count(),
      0,
    );
    await snap("department-resources-readonly");
    await href("admin/settings");
    await page.getByRole("heading", { name: "申请审批" }).waitFor();
    await page.goto(base + "/#apply=" + randomBytes(32).toString("hex"));
    await page.getByRole("heading", { name: "需要有效的邀请链接" }).waitFor();
    await snap("invalid-invitation");
    if (width < 880 && (await page.locator("[data-a=menu]").count()))
      await page.locator("[data-a=menu]").click();
    await page.goto(base + "/#verify_email=" + verifyToken);
    await page.getByTestId("submit-verify").click();
    await page.getByRole("status").filter({ hasText: "邮箱已验证" }).waitFor();
    assert(
      new URL(page.url()).pathname === mount &&
        !page.url().includes(verifyToken),
    );
    await page.goto(base + "/#reset_password=" + resetToken);
    await page.getByLabel("新密码").fill(fixturePassword);
    await page.getByTestId("submit-reset").click();
    await page.getByRole("status").filter({ hasText: "密码已重置" }).waitFor();
    assert(
      new URL(page.url()).pathname === mount &&
        !page.url().includes(resetToken),
    );

    await cv.close();
  }
  assert.deepEqual(errors, []);
  if (!process.env.CONTROL_GEOMETRY_ONLY && !process.env.WORKSPACE_LAYOUT_ONLY)
    await writeFile(
      join(dir, "ui-smoke.json"),
      JSON.stringify(
        {
          test: process.env.INVITATION_LAYOUT_ONLY === "1" ? "invitation layout synthetic API fixtures (not full smoke or integration)" : "browser frontend synthetic API fixtures (not integration)",
          widths: [1366, 390, 360],
          mount,
          steps: rec,
          errors,
        },
        null,
        2,
      ),
    );
  console.log(JSON.stringify({ steps: rec.length, errors, dir }));
} finally {
  await browser.close();
  await new Promise((r) => server.close(r));
}
