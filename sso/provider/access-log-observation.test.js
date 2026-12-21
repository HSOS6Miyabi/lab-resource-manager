import test from "node:test";
import assert from "node:assert/strict";
import {
  createPrivateKey,
  generateKeyPairSync,
  randomBytes,
  sign,
} from "node:crypto";
import { createServer, request as httpRequest } from "node:http";
import { inflateRawSync, deflateRawSync } from "node:zlib";
import saml from "samlify";
import { federation } from "./saml.js";
import { server } from "./server.js";
import MemoryAdapter from "./node_modules/oidc-provider/lib/adapters/memory_adapter.js";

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

test("SAML ordinary synthetic access-log write observation (not a persistence proof)", async (t) => {
  const { privateKey, cert } = testCertificate();
  const issuer = "https://id.example.test/realms/lab";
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
  const picture =
    "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aX1cAAAAASUVORK5CYII=";
  const response = await fed.sign(parsed, {
    username: "alice",
    email: "alice@example.test",
    uid_number: 1234,
    picture,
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
  assert.ok(xml.includes(picture));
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

  const records = [];
  const observationMode=process.env.LRM_ACCESS_LOG_OBSERVATION||"slow";
  assert.ok(["control","slow","fault"].includes(observationMode));
  const completed=[], observed=[];
  const user = { user_id: 42, username: "alice", email: "alice@example.test", uid_number: 1234, picture };
  const listener = createServer(server({
    issuer,
    clients: [],
    jwk: { ...createPrivateKey(privateKey).export({ format: "jwk" }), kid: "test", use: "sig", alg: "RS256" },
    cookieKey: randomBytes(32).toString("hex"),
    adapter: MemoryAdapter,
    account: async (clientId, identity) => {
      if (clientId !== client.client_id) return;
      if (identity.id === "allowed") return user;
      if (identity.id === "no-email") return { ...user, email: undefined };
    },
    session: async req => req.headers["x-test-user"],
    saml: fed,
    remember: async () => true,
    record: async (...args) => {
      const index=observed.length;
      const start=performance.now();
      const entry={index, start, end:null, failed:false};
      observed.push(entry);
      if(observationMode!=="control") await new Promise(resolve=>setTimeout(resolve,220));
      entry.end=performance.now();
      if(observationMode==="fault" && index===2){
        entry.failed=true;
        throw Error("synthetic writer unavailable");
      }
      records.push(args);
      completed.push(index);
    },
  }));
  await new Promise(resolve => listener.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise(resolve => listener.close(resolve)));
  const target = new URL(request.context);
  async function authorize(identity) {
    return new Promise((resolve, reject) => {
      const req = httpRequest({
        hostname: "127.0.0.1", port: listener.address().port,
        path: target.pathname + target.search,
        headers: { host: new URL(issuer).host, "x-test-user": identity },
      }, res => {
        const chunks = [];
        res.on("data", chunk => chunks.push(chunk));
        res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString() }));
      });
      req.on("error", reject);
      req.end();
    });
  }
  const requestTimes=[];
  const observedRequest=async identity=>{
    const start=performance.now();
    const response=await authorize(identity);
    requestTimes.push({start,end:performance.now()});
    return response;
  };
  const denied = await observedRequest("denied");
  assert.equal(denied.status, 403);
  assert.match(denied.body, /应用授权/);
  const missing = await observedRequest("no-email");
  assert.equal(missing.status, 403);
  assert.match(missing.body, /需要邮箱/);
  assert.doesNotMatch(missing.body, /SAMLResponse/);
  const allowed = await observedRequest("allowed");
  assert.equal(allowed.status, 200);
  const assertion = allowed.body.match(/name="SAMLResponse" value="([^"]+)"/);
  assert.ok(assertion);
  assert.ok(Buffer.from(assertion[1], "base64").toString().includes(picture));
  const expected=[
    [client.client_id, "denied", "saml", false],
    [client.client_id, "no-email", "saml", false],
    [client.client_id, "allowed", "saml", true],
  ];
  assert.deepEqual(records,observationMode==="fault"?expected.slice(0,2):expected);
  assert.equal(observed.length,3);
  assert.deepEqual(completed,observationMode==="fault"?[0,1]:[0,1,2]);
  assert.ok(observed.every((entry,index)=>(observationMode==="control"||entry.end-entry.start>=200)&&requestTimes[index].end>=entry.end));
  // A failure observation is evidence of a delivery gap, NOT a desired product
  // contract or evidence of durable storage. No actual DB, real user or secret.
  console.log(JSON.stringify({source:"synthetic_writer_in_actual_provider",mode:observationMode,
    writesAttempted:observed.length,writerCompleted:completed.length,
    writeFailed:observed.filter(x=>x.failed).length,
    responseWaitedForWriter:observed.every((x,i)=>requestTimes[i].end>=x.end),
    writerMs:observed.map(x=>Math.round(x.end-x.start)),responseMs:requestTimes.map(x=>Math.round(x.end-x.start)),
    durableDatabaseVerified:false}));
});
