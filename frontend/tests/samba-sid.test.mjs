import assert from "node:assert/strict";
import { test } from "node:test";
import { sambaSidPrefix } from "../src/samba-sid.js";

test("Samba SID prefix validates canonical uint32 components without an account RID", () => {
  assert.equal(
    sambaSidPrefix("S-1-5-21-4294967295-4294967295-4294967295"),
    "S-1-5-21-4294967295-4294967295-4294967295",
  );
  assert.equal(sambaSidPrefix(" S-1-5-21-0-123-456 "), "S-1-5-21-0-123-456");
  for (const rejected of [
    "",
    "s-1-5-21-1-2-3",
    "S-1-5-21-1-2-3-500",
    "S-1-5-21-0-0-0",
    "S-1-5-21-000-1-2",
    "S-1-5-21-4294967296-1-2",
    "S-1-5-21--1-1-2",
    "S-1-5-21-1.3-1-2",
  ])
    assert.throws(() => sambaSidPrefix(rejected), /请输入域 SID 前缀/);
});
