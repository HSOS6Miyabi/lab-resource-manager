import test from "node:test";
import assert from "node:assert/strict";
import { esc, field, picks, badge } from "../src/ui.js";
test("untrusted fields escaped in text, value & labels", () => {
  assert.equal(esc('<x a="&">'), "&lt;x a=&quot;&amp;&quot;&gt;");
  const a = field("t", "<script>", { value: '"><img onerror=x>' });
  assert(!a.includes("<script>"));
  assert(!a.includes("<img"));
  assert(a.includes('for="f-t"'));
});
test("selection preserves IDs without injecting labels", () => {
  const x = picks([{ id: 9, name: "<b>test</b>" }], "ids", [9]);
  assert(x.includes("checked"));
  assert(x.includes("&lt;b&gt;"));
  assert(!x.includes("<b>"));
});
test("unknown status text is escaped", () =>
  assert(!badge("<script>").includes("<script>")));
