import test from "node:test";
import assert from "node:assert/strict";
import { groupDepartments, parsePosixGid } from "../src/group-model.js";

test("shared departments are canonical and legacy aliases remain supported", () => {
  assert.deepEqual(
    groupDepartments({ department_ids: [9, 4, 4, 0, -1] }),
    [4, 9],
  );
  assert.deepEqual(groupDepartments({ department_id: 7 }), [7]);
  assert.deepEqual(
    groupDepartments({ department_ids: [], department_id: 7 }),
    [],
  );
  assert.deepEqual(groupDepartments({ department_id: null }), []);
});
test("only canonical positive supplemental GID range; blank is explicit clear", () => {
  assert.equal(parsePosixGid(""), null);
  assert.equal(parsePosixGid("1000"), 1000);
  assert.equal(parsePosixGid("4294967294"), 4294967294);
  for (const value of [
    "0",
    "999",
    "65534",
    "4294967295",
    "-1",
    "65.5",
    "5e6",
    "65534 ",
    "１２３４",
    1234,
  ])
    assert.throws(() => parsePosixGid(value), /POSIX GID/);
});
