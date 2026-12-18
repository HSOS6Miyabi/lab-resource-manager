import test from "node:test";
import assert from "node:assert/strict";
import { homeTemplateControl, sampleLinuxHome } from "../src/linux-home.js";
test("Linux home examples are identical for root and both documented template forms", () => {
  for (const value of [
    "/srv/lab-homes",
    "/srv/lab-homes/",
    "/srv/lab-homes/{username}",
    "/srv/lab-homes/%u",
  ])
    assert.equal(sampleLinuxHome(value), "/srv/lab-homes/lab_member");
  assert.equal(sampleLinuxHome(""), null);
});
test("preview rejects malformed and hidden path patterns; does not inject markup", () => {
  for (const rejected of [
    "../a",
    "/srv/../foo",
    "/srv/{uid}",
    "/srv//x",
    "/",
    "/srv/%u/foo",
  ])
    assert.equal(sampleLinuxHome(rejected), "");
  assert(
    !homeTemplateControl("<img src=x>", {
      server: true,
      inherit: "<svg/>",
    }).includes("<img"),
  );
});
