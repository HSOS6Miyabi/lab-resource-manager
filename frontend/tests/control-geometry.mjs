// Browser layout gate for the built SPA using the regular integration-style fixture.
// CONTROL_GEOMETRY_ONLY=1 CHROMIUM_BIN=/path/to/chromium node tests/browser.mjs
// API data is synthetic. No network, access tokens, or passwords in the reports.
import { join } from "node:path";
import { writeFile } from "node:fs/promises";

export async function runControlGeometry({
  page,
  width,
  dir,
  open,
  href,
  login,
  errors,
}) {
  const audit = [];
  const loc = (s) => page.locator(s).first();
  const rect = (r) => ({ x: r.x, y: r.y, w: r.width, h: r.height });
  const pair = async (label, a, b, { bothTargets = true, minGap = 8 } = {}) => {
    const [ra, rb] = await Promise.all([
      loc(a).boundingBox(),
      loc(b).boundingBox(),
    ]);
    if (!ra || !rb) throw Error("Missing visible control: " + label);
    const dx = Math.max(rb.x - ra.x - ra.width, ra.x - rb.x - rb.width, 0);
    const dy = Math.max(rb.y - ra.y - ra.height, ra.y - rb.y - rb.height, 0);
    const gap = Math.hypot(dx, dy);
    const ok =
      gap >= minGap - 0.1 &&
      (bothTargets ? [ra, rb] : [ra]).every(
        (r) => r.height >= 43.9 && r.width >= 43.9,
      );
    audit.push({ label, a: rect(ra), b: rect(rb), gap, ok });
    if (!ok)
      errors.push(
        width +
          " " +
          label +
          " " +
          JSON.stringify({ gap, h1: ra.height, h2: rb.height }),
      );
  };
  const rhythm = async (label, a, b, minimum) => {
    const [ra, rb] = await Promise.all([
      loc(a).boundingBox(),
      loc(b).boundingBox(),
    ]);
    if (!ra || !rb) throw Error("Missing content: " + label);
    const gap = rb.y - ra.y - ra.height,
      ok = gap >= minimum - 0.1;
    audit.push({ label, gap, minimum, ok });
    if (!ok) errors.push(width + " " + label + " content gap: " + gap);
  };
  const shot = async (label, anchor) => {
    const node = loc(anchor);
    await node.scrollIntoViewIfNeeded();
    await page.screenshot({
      path: join(dir, width + "-" + label + ".png"),
      mask: [page.locator("input[name=password],input[type=password]")],
      maskColor: "#b8c6bf",
      animations: "disabled",
    });
    const out = await page.evaluate(() => ({
      w: innerWidth,
      doc: document.documentElement.scrollWidth,
      dlg: document.querySelector("dialog[open]")?.clientWidth,
      dlgScroll: document.querySelector("dialog[open]")?.scrollWidth,
    }));
    const ok =
      out.doc <= out.w + 1 && (!out.dlg || out.dlgScroll <= out.dlg + 1);
    audit.push({ label: label + " content bounds", ...out, ok });
    if (!ok)
      errors.push(width + " " + label + " overflow " + JSON.stringify(out));
  };
  await open("forgot");
  await pair(
    "forgot / return",
    "[data-testid=submit-forgot]",
    '.auth-card a[href="#/login"]',
  );
  await shot("forgot", "[data-testid=submit-forgot]");
  await login("test_admin");
  const menuVisible = await loc("[data-a=menu]").isVisible();
  audit.push({
    label: "menu trigger follows rail breakpoint",
    visible: menuVisible,
    ok: menuVisible === (width < 881),
  });
  if (menuVisible !== (width < 881))
    errors.push(width + " incorrect menu visibility");
  if (width < 881) await loc("[data-a=menu]").click();
  await pair(
    "navigation links",
    'a.navlink[href="#/resources"]',
    'a.navlink[href="#/history"]',
  );
  await shot("navigation", 'a.navlink[href="#/history"]');
  if (width < 881)
    await loc("[data-a=close-menu]").click({
      position: { x: width - 10, y: 45 },
    });
  await href("admin/applications");
  await loc("[data-a=review]").waitFor();
  await pair("table actions", "[data-a=review]", "[data-a=reject]");
  await loc(".grid-pager .page-size").waitFor();
  const pageLinks = loc(".grid-pager .page-links");
  if (await pageLinks.isVisible()) {
    await pair(
      "pagination",
      '.grid-pager [data-step="-1"]',
      '.grid-pager [data-step="1"]',
    );
  } else {
    const hidden = await pageLinks.evaluate((el) => el.hidden);
    audit.push({ label: "single-page navigation hidden", ok: hidden });
    if (!hidden) errors.push(width + " single-page navigation is not hidden");
  }
  await shot("applications", "[data-a=review]");
  await loc("[data-a=review]").click();
  await loc("dialog [data-a=copy-password]").waitFor();
  await pair(
    "approval helpers",
    "dialog [data-a=copy-password]",
    "dialog [data-a=username-suggestion]",
  );
  await pair(
    "approval group to next fieldset",
    "dialog [data-a=username-suggestion]",
    "dialog fieldset legend",
    { bothTargets: false },
  );
  await rhythm("dialog header to summary", "dialog > .row", "dialog > .note", 16);
  await rhythm(
    "summary to first field",
    "dialog > .note",
    'dialog label[for="f-username"]',
    16,
  );
  await rhythm(
    "username to password label",
    "dialog [name=username]",
    'dialog label[for="f-password"]',
    16,
  );
  await rhythm(
    "grant section heading to search",
    "dialog fieldset legend",
    "dialog lab-grant-picker label.field",
    10,
  );
  await rhythm(
    "grant sections",
    "dialog fieldset:nth-of-type(1)",
    "dialog fieldset:nth-of-type(2) legend",
    20,
  );
  await shot("approval", "dialog [data-a=copy-password]");
  await loc("[data-a=dismiss]").click();
  await href("admin/settings");
  await pair("settings tabs", "[data-tab=general]", "[data-tab=mail]");
  await loc("[data-tab=storage]").click();
  await loc("[data-a=storage-test]").waitFor();
  await pair(
    "storage save / test",
    "[data-testid=submit-storage]",
    "[data-a=storage-test]",
  );
  await shot("storage", "[data-a=storage-test]");
  await loc("[data-tab=mail]").click();
  await loc("[data-testid=submit-smtp]").waitFor();
  await pair(
    "SMTP form boundary",
    "[data-testid=submit-smtp]",
    "form[data-f=smtp-test] label",
    { bothTargets: false },
  );
  await rhythm(
    "SMTP heading to first form",
    "section h3:has(+ form[data-f=smtp])",
    "form[data-f=smtp] label",
    10,
  );
  await shot("smtp", "[data-testid=submit-smtp]");
  await writeFile(
    join(dir, width + "-geometry.json"),
    JSON.stringify(audit, null, 2),
  );
}
