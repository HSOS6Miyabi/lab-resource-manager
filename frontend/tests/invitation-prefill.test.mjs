import test from "node:test";
import assert from "node:assert/strict";
import { invitationUrl } from "../src/app-location.js";
import {
  appendPrefill,
  parsePrefill,
  allowedPrefill,
} from "../src/invitation-prefill.js";
import { termLabel } from "../src/account-term.js";
const cap = "e".repeat(64),
  token = "#apply=" + cap;
for (const base of [
  "https://b.test/",
  "https://a.test/path/",
  "https://c.test/nested/lab/",
]) {
  test("root/subpath valid, legacy and capability scope at " + base, () => {
    const raw = invitationUrl(
      "https://primary.test/" + token,
      base + "#/admin/users",
    );
    assert.equal(appendPrefill(raw).href, base + token);
    const u = appendPrefill(raw, {
      lab_id: "4",
      student_level: "graduate",
      enrollment_year: "2026",
      expires_on: "unlimited",
      invite_token: "hidden",
      role: "admin",
      department_id: "4",
      email: "no@no.test",
      real_name: "no",
      reason: "no",
      student_number: "no",
      password: "secret",
    });
    assert.equal(
      u.href,
      base +
        token +
        "&pf_lab_id=4&pf_student_level=graduate&pf_enrollment_year=2026&pf_expires_on=unlimited",
    );
    assert.equal(u.search, "");
    assert.deepEqual(parsePrefill(u.hash), {
      lab_id: "4",
      student_level: "graduate",
      enrollment_year: "2026",
      expires_on: null,
    });
    assert.throws(() =>
      appendPrefill(new URL(base + "#reset_password=" + cap)),
    );
  });
}
test("defaults are strictly bounded and whitelisted, including duplicate, oversize, invalid calendar dates", () => {
  for (const suffix of [
    "",
    "&pf_student_level=xxx&pf_student_number=secret&pf_enrollment_year=0020&pf_expires_on=2030-02-29&pf_lab_id=-5",
    "&pf_expires_on=unlimited&pf_expires_on=2030-06-01",
    "&pf_expires_on=false",
    "&pad=" + "x".repeat(1050) + "&pf_expires_on=unlimited",
  ])
    assert.deepEqual(parsePrefill(token + suffix), {});
  for (const s of ["2032-02-29", "2030-06-01"])
    assert.deepEqual(parsePrefill(token + "&pf_expires_on=" + s), {
      expires_on: s,
    });
  assert.deepEqual(
    allowedPrefill({ lab_id: "3", expires_on: null }, [{ id: 1 }]),
    { expires_on: null },
  );
  assert.deepEqual(
    allowedPrefill({ lab_id: "1" }, [{ id: 1, active: false }]),
    {},
  );
  assert.deepEqual(allowedPrefill({ lab_id: "1" }, [{ id: 1 }]), {
    lab_id: "1",
  });
  assert.equal(termLabel(null), "不限期");
  assert.equal(termLabel(undefined), "未提供");
});
