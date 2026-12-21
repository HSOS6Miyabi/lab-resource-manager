// Synthetic fixtures only. No real accounts or credentials. Run against built SPA.
import assert from "node:assert/strict";
import { readFile, mkdir } from "node:fs/promises";
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { chromium } from "playwright";

const browser = await chromium.launch({
  headless: true,
  executablePath: process.env.CHROMIUM_BIN || undefined,
  args: ["--no-sandbox"],
});
const dir = process.env.SCREENSHOT_DIR || "test-output/term";
await mkdir(dir, { recursive: true });
try {
  for (const width of [1440, 390]) {
    const mount = width === 1440 ? "/" : "/nested/lab/",
      host = "https://portal.example.test",
      base = host + mount;
    const ctx = await browser.newContext({
      viewport: { width, height: 880 },
      colorScheme: width === 390 ? "dark" : "light",
    });
    await ctx.grantPermissions(["clipboard-read", "clipboard-write"], {
      origin: host,
    });
    const page = await ctx.newPage(),
      errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    const labs = [
      { id: 3, department_id: 7, name: "光学", active: true },
      { id: 8, department_id: 9, name: "其他团队", active: true },
    ];
    const dept = { id: 7, name: "测试研究部" },
      member = {
        id: 2,
        role: "member",
        username: "sample",
        real_name: "测试成员",
        department_id: 7,
        email: "demo@example.test",
        student_level: "graduate",
        enrollment_year: 2026,
        lab_id: 3,
        expires_on: null,
      },
      cap = randomBytes(32).toString("hex");
    const user = () => ({
      ...member,
      role: "admin",
      department_id: null,
      preferred_department_id: 7,
    });
    let actor = user(),
      rows = [],
      posts = [],
      resolveCount = 0;
    await page.route("**/*", async (r) => {
      const req = r.request(),
        u = new URL(req.url()),
        path = u.pathname;
      if (u.origin !== host || !path.startsWith(mount)) {
        errors.push("unexpected host/path " + u.origin + path);
        return r.abort();
      }
      if (!path.startsWith(mount + "api/v1/")) {
        const asset = path.slice(mount.length) || "index.html";
        if (asset === "favicon.ico") return r.fulfill({ status: 204 });
        return r.fulfill({
          contentType: asset.endsWith(".js")
            ? "text/javascript"
            : asset.endsWith(".css")
              ? "text/css"
              : asset.endsWith(".wasm")
                ? "application/wasm"
                : "text/html",
          body: await readFile(join(process.env.APP_DIST || "dist", asset)),
        });
      }
      const p = path.slice((mount + "api/v1").length),
        m = req.method(),
        body = req.postData() ? req.postDataJSON() : {},
        ret = (v, status = 200) => r.fulfill({ status, json: v }),
        list = (xs) => ret({ items: xs, total: xs.length, page_size: 100, ...(["/admin/users","/admin/departments","/admin/applications","/admin/labs"].includes(p) && u.searchParams.has("sort") ? {page: Number(u.searchParams.get("page") || 1), page_size: Number(u.searchParams.get("page_size") || 25)} : {}) });
      if (m !== "GET") posts.push([p, body]);
      if (p === "/setup") return ret({ initialized: true });
      if (p === "/me") return actor ? ret(actor) : ret({}, 401);
      if (p === "/admin/departments")
        return list([dept, { id: 9, name: "其他部门" }]);
      if (p === "/admin/users") return list([member]);
      if (p === "/admin/users/2") {
        if (m === "PATCH") Object.assign(member, body);
        return ret(member);
      }
      if (p === "/admin/labs")
        return list(
          labs.filter(
            (l) =>
              !u.searchParams.has("filter.department_id") ||
              String(l.department_id) ===
                u.searchParams.get("filter.department_id"),
          ),
        );
      if (p === "/me/labs") return list(labs.slice(0, 1));
      if (p === "/admin/invitations")
        return ret({ url: "https://primary.example.test/#apply=" + cap });
      if (p === "/public/invitations/resolve") {
        resolveCount++;
        return body.token === cap
          ? ret({
              department_id: 7,
              department_name: dept.name,
              labs: labs.slice(0, 1),
            })
          : ret({}, 410);
      }
      if (p === "/applications" || p === "/me/renewals") {
        rows.unshift({
          id: rows.length + 1,
          status: "pending",
          kind: p === "/applications" ? "new" : "renewal",
          department_id: 7,
          snapshot: body,
        });
        return ret({ ok: true });
      }
      if (p === "/admin/applications" || p === "/me/applications")
        return list(rows);
      if (p.endsWith("/defaults"))
        return ret({ username: "sample", password: "SyntheticFixture1!" });
      if (p.endsWith("/approve")) {
        let row = rows.find((v) => v.id === Number(p.split("/")[3]));
        row.status = "approved";
        row.decision_term = {
          expires_on: Object.hasOwn(body, "expires_on")
            ? body.expires_on
            : row.snapshot.expires_on,
        };
        return ret({ ok: true });
      }
      return list([]);
    });
    const open = async (hash) => {
      await page.goto(base + hash);
      if (hash.startsWith("#/")) await page.locator("#main").waitFor();
    };
    const shot = async (label) => {
      assert(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth + 1,
        ),
        label + " overflow",
      );
      await page.screenshot({
        path: join(dir, width + "-" + label + ".png"),
        fullPage: true,
        // Opaque CSS also masks top-layer dialogs where overlay masks may sit underneath.
        style: 'input[name=password],input[name=invitation_link]{color:transparent!important;-webkit-text-fill-color:transparent!important;background:#64748b!important;text-shadow:none!important;} #toast:not(:focus){visibility:hidden!important;}',
        mask: [
          page.locator("input[name=password],input[name=invitation_link]"),
        ],
      });
    };
    const ui = (n) => page.locator("[name=" + n + "]");
    const check = () => page.locator("[data-term-unlimited]"),
      submit = (n) => page.getByTestId("submit-" + n);
    const action = async (f, p, m = "POST") => {
      const [r] = await Promise.all([
        page.waitForRequest(
          (req) =>
            new URL(req.url()).pathname.endsWith("/api/v1" + p) &&
            req.method() === m,
        ),
        f(),
      ]);
      return r.postDataJSON();
    };
    await open("#/admin/users");
    await ui("invite_department").waitFor();
    await ui("invite_department").selectOption("7");
    await page.locator("summary").filter({ hasText: "预填申请字段" }).click();
    await ui("pf_lab_id").selectOption("3");
    await ui("pf_student_level").selectOption("graduate");
    await ui("pf_enrollment_year").fill("2026");
    await ui("pf_term_mode").selectOption("finite");
    await ui("pf_expires_on").fill("2031-01-01");
    await ui("pf_term_mode").selectOption("unlimited");
    await shot("prefill-builder");
    const issued = await action(
      () => submit("invite-copy").click(),
      "/admin/invitations",
    );
    assert.deepEqual(issued, { department_id: 7 });
    await page
      .getByRole("status")
      .filter({ hasText: "申请链接已复制" })
      .waitFor();
    const generated = await page.evaluate(() => navigator.clipboard.readText());
    assert.equal(
      generated,
      base +
        "#apply=" +
        cap +
        "&pf_lab_id=3&pf_student_level=graduate&pf_enrollment_year=2026&pf_expires_on=unlimited",
    );
    await open("#/admin/departments");
    await page.locator("[data-a=prefill-dept-invite][data-id='7']").click();
    await ui("pf_lab_id").selectOption("3");
    await ui("pf_term_mode").selectOption("finite");
    await ui("pf_expires_on").fill("2031-07-01");
    await action(() => submit("invite-copy").click(), "/admin/invitations");
    await page.waitForSelector("dialog[open]", { state: "hidden" });
    assert(
      (await page.evaluate(() => navigator.clipboard.readText())).endsWith(
        "pf_expires_on=2031-07-01",
      ),
    );
    // No token: rendered invitation gate; malformed optional fields never grant authority.
    actor = null;
    await open("#/apply?pf_expires_on=unlimited");
    await page.getByRole("heading", { name: "需要有效的邀请链接" }).waitFor();
    const before = resolveCount;
    await open("#apply=" + "0".repeat(64) + "&pf_lab_id=3");
    await page.waitForFunction(() =>
      document.body.innerText.includes("此链接已失效"),
    );
    assert.equal(resolveCount, before + 1);
    await open(
      "#apply=" +
        cap +
        "&pf_lab_id=8&pf_expires_on=2031-02-30&department_id=9&pf_student_level=bad",
    );
    await ui("lab_id").waitFor();
    assert.equal(await ui("lab_id").inputValue(), "");
    assert.equal(await check().isChecked(), false);
    assert.equal(await ui("expires_on").inputValue(), "");
    assert.equal(await page.locator("[name=department_id]").count(), 0);
    await open("#apply=" + cap);
    await ui("lab_id").waitFor();
    assert.equal(await check().isChecked(), false);
    assert.equal(await ui("expires_on").isDisabled(), false);
    await page.goto(
      generated +
        "&pf_email=do-not-prefill@example.test&pf_role=admin&pf_department_id=9",
    );
    await page.waitForFunction(
      () => document.querySelector("[data-term-unlimited]")?.checked,
    );
    assert.equal(await ui("email").inputValue(), "");
    assert.equal(await ui("lab_id").inputValue(), "3");
    assert.equal(await ui("student_level").inputValue(), "graduate");
    assert.equal(await ui("enrollment_year").inputValue(), "2026");
    assert(!(await page.url()).includes(cap));
    await check().uncheck();
    assert.equal(await ui("expires_on").isEnabled(), true);
    await ui("expires_on").fill("2035-08-01");
    await check().check();
    await check().uncheck();
    assert.equal(await ui("expires_on").inputValue(), "2035-08-01");
    await check().check();
    await ui("real_name").fill("周川");
    await ui("email").fill("example@example.test");
    await ui("student_level").selectOption("undergraduate");
    await ui("reason").fill("长期处理样本。");
    await shot("application-unlimited");
    const posted = await action(() => submit("apply").click(), "/applications");
    assert.equal(posted.expires_on, null);
    assert.equal(posted.student_level, "undergraduate");
    assert.equal(posted.invite_token, cap);
    assert(
      !Object.keys(posted).some(
        (k) => k.startsWith("pf_") || k === "role" || k === "department_id",
      ),
    );
    await page.getByRole("heading", { name: "申请已提交" }).waitFor();
    actor = user();
    await open("#/admin/applications");
    await page.getByRole("button", { name: "处理申请" }).first().click();
    await check().waitFor();
    assert(await check().isChecked());
    await check().uncheck();
    await ui("expires_on").fill("2036-08-01");
    await shot("approval-change-term");
    assert.equal(
      (
        await action(
          () => submit("approve").click(),
          "/admin/applications/1/approve",
        )
      ).expires_on,
      "2036-08-01",
    );
    await page.waitForSelector("dialog[open]", { state: "hidden" });
    await page.locator("[data-a=show-snapshot]").first().click();
    await page.locator("dialog details").first().locator("summary").click();
    await page.getByText("核准使用时长：2036-08-01").waitFor();
    await page.getByText("预计使用时长：不限期").waitFor();
    await page.locator("dialog [data-a=dismiss]").click();
    await open("#/admin/users");
    await page.locator("[data-a=edit-users][data-id='2']").click();
    await check().waitFor();
    assert(await check().isChecked());
    assert(
      !Object.hasOwn(
        await action(() => submit("entity").click(), "/admin/users/2", "PATCH"),
        "expires_on",
      ),
    );
    await page.waitForSelector("dialog[open]", { state: "hidden" });
    await page.locator("[data-a=edit-users][data-id='2']").click();
    await check().uncheck();
    await ui("expires_on").fill("2032-02-29");
    assert.equal(
      (await action(() => submit("entity").click(), "/admin/users/2", "PATCH"))
        .expires_on,
      "2032-02-29",
    );
    await page.waitForSelector("dialog[open]", { state: "hidden" });
    await page.locator("[data-a=edit-users][data-id='2']").click();
    await check().check();
    assert.equal(
      (await action(() => submit("entity").click(), "/admin/users/2", "PATCH"))
        .expires_on,
      null,
    );
    await page.waitForSelector("dialog[open]", { state: "hidden" });
    // A real current unlimited term overrides an older finite application.
    rows[0].snapshot.expires_on = "2032-01-01";
    actor = member;
    await page.reload();
    await open("#/renew");
    await check().waitFor();
    assert(await check().isChecked());
    await ui("reason").fill("继续项目");
    const ren = await action(() => submit("renew").click(), "/me/renewals");
    assert.equal(ren.expires_on, null);
    await page.locator("lab-data-grid tbody tr").first().waitFor();
    assert(
      await page
        .getByRole("cell", { name: "不限期", exact: true })
        .first()
        .isVisible(),
    );
    assert.deepEqual(errors, []);
    console.log(
      "PASS mount " +
        mount +
        " width " +
        width +
        ": generation, old/invalid/revoked link, immutable scope, editable defaults, checkbox/draft, applicant/renewal/approval/admin persistence payloads, history, desktop/mobile geometry",
    );
    await ctx.close();
  }
} finally {
  await browser.close();
}
