import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { chromium } from "playwright";

const path = process.env.LAB_FIXTURE_DECLINE_HTML;
if (!path) throw Error("Set LAB_FIXTURE_DECLINE_HTML to the fresh artifact from the Rust MIME test first.");
const html = await readFile(path, "utf8");
assert(html.includes("资料需补充<br>&lt;导师&gt; &amp; 材料<br>第二项"),
  "Expected Rust-emitted fixed synthetic decline fixture.");
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_BIN, headless: true });
try {
  const page = await browser.newPage({ viewport: { width: 320, height: 480 }, colorScheme: "light" });
  let attemptedNetwork = 0;
  await page.route("**/*", (req) => { attemptedNetwork++; return req.abort(); });
  await page.setContent(html);
  const layout = await page.locator("main > p").last().locator("span").evaluate((node) => {
    const parts = Array.from(node.childNodes).filter((child) => child.nodeType === Node.TEXT_NODE);
    const tops = parts.map((part) => {
      const range = new Range();
      range.selectNodeContents(part);
      return range.getBoundingClientRect().top;
    });
    return { tops, breaks: node.querySelectorAll("br").length,
      text: parts.map((part) => part.textContent),
      overflow: document.documentElement.scrollWidth > innerWidth };
  });
  assert.equal(layout.breaks, 2);
  assert.deepEqual(layout.text, ["资料需补充", "<导师> & 材料", "第二项"]);
  assert(layout.tops[0] < layout.tops[1] && layout.tops[1] < layout.tops[2]);
  assert.equal(layout.overflow, false);
  assert.equal(attemptedNetwork, 0);
  // No mail, fixture payload, credential, or screenshots printed.
  console.log("PASS native MIME HTML preserves three separately visible lines at 320px.");
} finally {
  await browser.close();
}
