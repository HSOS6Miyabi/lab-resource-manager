// Browser/layout fixture for the already built app, not live API integration.
// npm run build && CHROMIUM_BIN=/path/to/chromium node tests/profile-settings.mjs
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFile, mkdir, writeFile } from "node:fs/promises";
import { resolve, sep } from "node:path";
import { chromium } from "playwright";

const base = resolve(process.env.APP_DIST || "dist");
const out = resolve(process.env.SCREENSHOT_DIR || "test-output/profile");
await mkdir(out, { recursive: true });
const server = createServer(async (req, res) => {
  try {
    const key = decodeURIComponent(
      new URL(req.url, "http://localhost").pathname,
    );
    const file = resolve(base, "." + (key === "/" ? "/index.html" : key));
    if (!file.startsWith(base + sep)) throw Error();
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
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const url = "http://127.0.0.1:" + server.address().port;
let browser;
const receipts = [];
try {
  browser = await chromium.launch({
    executablePath: process.env.CHROMIUM_BIN,
    headless: true,
  });
  for (const width of [320, 390, 1024, 1440]) {
    for (const role of ["member", "admin", "department_admin"]) {
      const page = await browser.newPage({
        viewport: {
          width,
          height: width === 320 ? 600 : width > 880 ? 960 : 844,
        },
        hasTouch: width <= 880,
      });
      page.setDefaultTimeout(6500);
      const errors = [],
        requests = [];
      page.on("pageerror", (e) => errors.push(String(e)));
      let keys = [
        {
          id: 7,
          label: "实验工作站",
          public_key: "ssh-ed25519 TEST-FIXTURE-ONLY",
        },
      ];
      const actor = {
        id: 1,
        username: "lab_member",
        real_name:
          width === 320 && role === "admin"
            ? "名字比较长的实验室全局管理员"
            : "实验成员",
        role,
        is_admin: role === "admin",
        department_id: role === "admin" ? null : 5,
        department_name: role === "admin" ? null : "成像与分析实验室",
        expires_on: "2027-11-30",
        student_number: "A001234",
        enrollment_year: 2026,
        uid_number: 24005,
        email: "member@example.test",
        shell: "/bin/bash",
        directory_profile_sync: "pending",
      };
      await page.route("**/api/v1/**", async (r) => {
        const request = r.request();
        const path = new URL(request.url()).pathname.split("/api/v1")[1];
        let body = { items: [], total: 0 },
          status = 200;
        if (request.method() !== "GET") {
          const payload = request.postDataJSON();
          requests.push({ path, method: request.method(), payload });
          if (path === "/me") Object.assign(actor, payload);
          if (path === "/me/ssh-keys") keys.push({ ...payload, id: 8 });
          if (path === "/me/ssh-keys/7") keys = keys.filter((k) => k.id !== 7);
          if (
            path === "/me/password" &&
            payload.current_password === "test-failure"
          ) {
            status = 400;
            body = { error: { message: "当前密码不正确" } };
          }
        } else if (path === "/setup") body = { initialized: true };
        else if (path === "/me") body = actor;
        else if (path === "/me/options")
          body = {
            default_shell: "/bin/bash",
            shells: ["/bin/bash", "/bin/zsh"],
          };
        else if (path === "/me/ssh-keys")
          body = { items: keys, total: keys.length };
        else if (path === "/me/avatar") status = 404;
        else if (path === "/public/mail-capabilities")
          body = { email_verification: role !== "department_admin" };
        await r.fulfill({ status, json: body });
      });
      await page.goto(url);
      const entry = page.getByRole("link", { name: /打开个人设置/ });
      async function pinnedAccount() {
        await page.waitForFunction(() => {
          const rect = document.querySelector("#sidebar").getBoundingClientRect();
          return rect.left >= -1 && rect.right <= innerWidth + 1;
        });
        const nav = await page.locator("#sidebar nav").evaluate((el) => ({
          height: el.clientHeight,
          scroll: el.scrollHeight,
        }));
        const logoutButton = page.getByRole("button", { name: "退出登录" });
        const account = await entry.boundingBox();
        const logout = await logoutButton.boundingBox();
        const sidebar = await page.locator("#sidebar").boundingBox();
        assert.ok(account && logout && sidebar);
        assert.equal(await entry.getAttribute("aria-label"), actor.real_name + "，打开个人设置");
        assert.equal(await logoutButton.getAttribute("aria-label"), "退出登录");
        assert.equal(await entry.locator("strong").textContent(), actor.real_name);
        assert.equal(await entry.locator("small").textContent(), actor.username);
        if (width === 320 && role !== "member")
          assert.ok(nav.scroll > nav.height);
        const viewport = page.viewportSize();
        for (const box of [account, logout]) {
          assert.ok(box.x >= Math.max(0, sidebar.x) &&
            box.x + box.width <= Math.min(viewport.width, sidebar.x + sidebar.width) &&
            box.y >= 0 && box.y + box.height <= viewport.height,
          JSON.stringify({ box, sidebar, viewport }));
        }
        assert.ok(logout.x - (account.x + account.width) >= 8,
          JSON.stringify({ account, logout }));
        assert.ok(Math.abs(account.y + account.height / 2 - logout.y - logout.height / 2) <= 2,
          JSON.stringify({ account, logout }));
        const labels = await entry.locator("strong, small").evaluateAll((elements) =>
          elements.map((element) => {
            const range = document.createRange();
            range.selectNodeContents(element);
            const lines = new Set(Array.from(range.getClientRects(), (r) => Math.round(r.top))).size;
            const style = getComputedStyle(element);
            return {
              lines,
              clipped: element.scrollWidth > element.clientWidth + 1,
              ellipsis: style.textOverflow === "ellipsis" && style.overflowX === "hidden",
            };
          }),
        );
        assert.equal(labels.length, 2);
        for (const label of labels)
          assert.ok(label.lines === 1 && (!label.clipped || label.ellipsis), JSON.stringify(label));
      }
      const menu = page.locator("[data-a=menu]");
      if (width <= 880) {
        await menu.tap();
        assert.equal(await menu.getAttribute("aria-expanded"), "true");
        await entry.waitFor();
        await pinnedAccount();
        if (width === 390 && role === "member")
          await page.screenshot({ path: out + "/390-account-drawer.png" });
        await entry.tap();
      } else {
        await entry.waitFor();
        await pinnedAccount();
        await entry.focus();
        assert.equal(
          await entry.evaluate((el) => el === document.activeElement),
          true,
        );
        // A real keypress on the anchor, not a programmatic route change.
        await page.keyboard.press("Enter");
      }
      await page.waitForURL("**/#/profile");
      const title = page.getByRole("heading", {
        name: "个人设置",
        exact: true,
      });
      await title.waitFor();
      assert.equal(
        await page.locator(".profile-entry").getAttribute("aria-current"),
        "page",
      );
      assert.equal(await page.locator("#sidebar.open").count(), 0);
      if (width <= 880) {
        await menu.tap();
        await entry.tap();
        assert.equal(await menu.getAttribute("aria-expanded"), "false");
        assert.equal(
          await page.evaluate(() => document.activeElement.id),
          "main",
        );
      }
      assert.equal(
        await page.locator(".profile-account-name h2").textContent(),
        actor.real_name,
      );
      await page.getByRole("combobox", { name: "登录 Shell" }).waitFor();
      await page.getByText("实验工作站", { exact: true }).waitFor();
      if (role === "department_admin") {
        await page
          .getByText("管理员未启用邮箱验证", { exact: false })
          .waitFor();
        assert.equal(await page.getByLabel("要验证的邮箱").count(), 0);
      } else {
        await page.getByLabel("要验证的邮箱").waitFor();
      }
      await page
        .getByText("目录同步：门户已保存，等待目录同步", { exact: true })
        .waitFor();
      const quick = page.getByRole("navigation", { name: "个人设置快速定位" });
      assert.equal(await quick.getByRole("button").count(), 7);
      await quick.getByRole("button", { name: "个人 API 密钥" }).press("Enter");
      assert.equal(await page.evaluate(() => document.activeElement.id), "profile-api-keys");
      assert.equal(await page.locator("[data-personal-keys] input[name=scope]").count(), role==="member" ? 1 : 4);
      await quick.getByRole("button", { name: "SSH 公钥" }).press("Enter");
      assert.equal(
        await page.evaluate(() => document.activeElement.id),
        "profile-ssh",
      );
      assert.equal(
        new URL(page.url()).hash,
        "#/profile",
        "quick jump changed route",
      );
      await page.evaluate(() => {
        document.querySelector("#main").focus({ preventScroll: true });
        window.scrollTo(0, 0);
      });
      for (const mode of ["light", "dark"]) {
        await page.emulateMedia({ colorScheme: mode });
        const layout = await page.evaluate(() => ({
          totalWidth: document.documentElement.scrollWidth,
          columns: getComputedStyle(
            document.querySelector(".profile-columns"),
          ).gridTemplateColumns.split(" ").length,
          theme: matchMedia("(prefers-color-scheme:dark)").matches,
          selected: getComputedStyle(
            document.querySelector(".profile-entry[aria-current='page']"),
          ).backgroundColor,
        }));
        assert.ok(layout.totalWidth <= width, JSON.stringify(layout));
        assert.equal(layout.columns, width >= 1121 ? 2 : 1);
        assert.equal(layout.theme, mode === "dark");
        assert.notEqual(layout.selected, "rgba(0, 0, 0, 0)");
        if ([390, 1440].includes(width) && role === "member") {
          await page.screenshot({
            path: out + "/" + width + "-profile-" + mode + ".png",
            fullPage: true,
          });
        }
        receipts.push({
          width,
          role,
          mode,
          cols: layout.columns,
          noOverflow: true,
        });
      }
      if (width === 1440 && role === "member") {
        await page.getByLabel("真实姓名").fill("资料更新测试");
        await page
          .getByRole("combobox", { name: "登录 Shell" })
          .selectOption("/bin/zsh");
        await page.getByRole("button", { name: "保存资料" }).click();
        await page.getByRole("heading", { name: "资料更新测试" }).waitFor();
        assert.deepEqual(requests.at(-1), {
          path: "/me",
          method: "PATCH",
          payload: { real_name: "资料更新测试", shell: "/bin/zsh" },
        });
        await page
          .getByLabel("当前密码", { exact: false })
          .fill("test-failure");
        await page
          .getByLabel("新密码", { exact: false })
          .fill("example.TEST-ONLY!");
        await page.getByRole("button", { name: "更新密码" }).click();
        await page
          .locator('form[data-f="password"] [role="alert"]:not([hidden])')
          .waitFor();
        assert.match(
          await page
            .locator('form[data-f="password"] [role="alert"]')
            .textContent(),
          /当前密码/,
        );
        await page.getByLabel("公钥名称").fill("示例电脑");
        await page
          .getByLabel("SSH 公钥内容")
          .fill("ssh-ed25519 TEST-FIXTURE-ONLY");
        await page.getByRole("button", { name: "添加公钥" }).click();
        await page.getByText("示例电脑", { exact: true }).waitFor();
        assert.equal(requests.at(-1).path, "/me/ssh-keys");
      }
      assert.deepEqual(errors, []);
      await page.close();
    }
  }
  await writeFile(
    out + "/profile-receipt.json",
    JSON.stringify(receipts, null, 2),
  );
  console.log(
    "PASS: " +
      receipts.length +
      " profile samples; all three roles, keyboard/touch, settings round-trips.",
  );
} finally {
  await browser?.close();
  await new Promise((r) => server.close(r));
}
