import assert from "node:assert/strict";
import test from "node:test";
import { providerAccountLookup } from "./accounts.js";

const clients = [
  { client_id: "oidc", resource_id: 1, protocol: "oidc" },
  { client_id: "saml", resource_id: 2, protocol: "saml" },
];
const issuer = "https://authority.invalid";
test("reserve only a selected authenticated OIDC account and use only its unique resulting identity", async () => {
  const calls = [];
  let subject = "existing-directory";
  const lookup = providerAccountLookup({ async query(sql, params) {
    calls.push([sql, params]);
    if (sql.includes("reserve_provider")) return { rowCount: 1 };
    return { rowCount: subject ? 1 : 2, rows: subject ? [{ subject }] : [] };
  } }, issuer, clients);
  assert.equal(await lookup("unknown", { id: 21 }), undefined);
  assert.equal(calls.length, 0);
  assert.equal((await lookup("oidc", { id: 21 })).subject, subject);
  assert.match(calls[0][0], /reserve_provider_portal_subject/);
  assert.deepEqual(calls[0][1], [1,issuer,"oidc",21]);
  assert.deepEqual(calls[1][1], [1,issuer,"oidc",21,undefined]);
  calls.length = 0;
  await lookup("oidc", { sub: subject });
  await lookup("saml", { id: 21 });
  assert.equal(calls.length, 2);
  assert.ok(calls.every(([sql]) => !sql.includes("reserve_provider")));
  subject = null;
  assert.equal(await lookup("oidc", { id: 22 }), undefined);
});
