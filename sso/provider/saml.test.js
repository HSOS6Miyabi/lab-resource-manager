import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { inflateRawSync, deflateRawSync } from "node:zlib";
import saml from "samlify";
import { federation } from "./saml.js";

// Generate a self-signed certificate entirely in memory for this test.
function testCertificate() {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const der = (tag, value) => {
    const b = Buffer.from(value);
    const length =
      b.length < 128
        ? Buffer.from([b.length])
        : (() => {
            let n = b.length,
              a = [];
            while (n) {
              a.unshift(n & 255);
              n >>>= 8;
            }
            return Buffer.from([128 + a.length, ...a]);
          })();
    return Buffer.concat([Buffer.from([tag]), length, b]);
  };
  const seq = (...v) => der(0x30, Buffer.concat(v));
  const oid = (hex) => der(6, Buffer.from(hex, "hex"));
  const alg = seq(oid("2a864886f70d01010b"), der(5, Buffer.alloc(0)));
  const name = seq(
    der(0x31, seq(oid("550403"), der(12, Buffer.from("Test SAML")))),
  );
  const validity = seq(
    der(23, Buffer.from("250101000000Z")),
    der(23, Buffer.from("491231235959Z")),
  );
  const tbs = seq(
    der(0xa0, der(2, Buffer.from([2]))),
    der(2, Buffer.from([1])),
    alg,
    name,
    validity,
    name,
    publicKey.export({ type: "spki", format: "der" }),
  );
  const cert = seq(
    tbs,
    alg,
    der(
      3,
      Buffer.concat([Buffer.from([0]), sign("RSA-SHA256", tbs, privateKey)]),
    ),
  );
  const pem =
    "-----BEGIN CERTIFICATE-----\n" +
    cert
      .toString("base64")
      .match(/.{1,64}/g)
      .join("\n") +
    "\n-----END CERTIFICATE-----";
  return {
    privateKey: privateKey.export({ type: "pkcs8", format: "pem" }),
    cert: pem,
  };
}

test("SAML signs and verifies responses and rejects an unregistered callback", async () => {
  const { privateKey, cert } = testCertificate();
  const issuer = "https://id.example.test";
  const client = {
    client_id: "https://sp.example.test/meta",
    callback_url: "https://sp.example.test/acs",
  };
  const fed = federation(issuer, privateKey, cert, [client]);
  const idp = saml.IdentityProvider({ metadata: fed.metadata });
  const sp = fed.providers[0].sp;
  const request = await sp.createLoginRequest(idp, "redirect");
  const url = new URL(request.context);
  const req = { method: "GET", query: Object.fromEntries(url.searchParams) };
  const parsed = await fed.parse(req);
  const response = await fed.sign(parsed, {
    username: "alice",
    email: "alice@example.test",
    uid_number: 1234,
  });
  const xml = Buffer.from(response.context, "base64").toString();
  assert.ok(
    xml.includes(
      'StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"',
    ),
  );
  const result = await sp.parseLoginResponse(idp, "post", {
    method: "POST",
    body: { SAMLResponse: response.context },
  });
  assert.equal(result.extract.nameID, "alice");
  assert.equal((xml.match(/<ds:Signature xmlns:ds=/g) || []).length, 2);
  const altered = Buffer.from(
    xml.replace("alice@example.test", "other@example.test"),
  ).toString("base64");
  await assert.rejects(() =>
    sp.parseLoginResponse(idp, "post", {
      method: "POST",
      body: { SAMLResponse: altered },
    }),
  );
  const authn = inflateRawSync(Buffer.from(req.query.SAMLRequest, "base64"))
    .toString()
    .replace(/ AssertionConsumerServiceURL="[^"]*"/, "")
    .replace(
      "<samlp:AuthnRequest ",
      '<samlp:AuthnRequest AssertionConsumerServiceURL="https://sp.example.test/other" ',
    );
  const bad = {
    ...req,
    query: {
      ...req.query,
      SAMLRequest: deflateRawSync(authn).toString("base64"),
    },
  };
  assert.ok(
    authn.includes(
      'AssertionConsumerServiceURL="https://sp.example.test/other"',
    ),
  );
  await assert.rejects(() => fed.parse(bad));
});
