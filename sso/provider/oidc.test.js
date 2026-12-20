import MemoryAdapter from "./node_modules/oidc-provider/lib/adapters/memory_adapter.js";
import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { createServer, request as httpRequest } from "node:http";
import { server } from "./server.js";

for (const [dsm, profileScope] of [[false,true], [true,true], [false,false]])
test("OIDC discovery, code exchange, userinfo, replay and denial " + (dsm ? "DSM" : profileScope ? "OpenList" : "without profile"), async (t) => {
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = {
    ...privateKey.export({ format: "jwk" }),
    kid: "test",
    use: "sig",
    alg: "RS256",
  };
  const host = "issuer.example.test";
  const issuer = "https://" + host + "/realms/lab";
  const callback = "https://client.example.test/callback?method=login";
  const secret = randomBytes(32).toString("hex");
  const client = {
    protocol: "oidc",
    directory_username: dsm,
    directory_domain: "directory.example.test",
    method: dsm ? "client_secret_post" : "client_secret_basic",
    client_id: "client",
    secret,
    callback_url: callback,
  };
  const user = {
    user_id: 42,
    subject: "stable-1",
    username: "Alice",
    real_name: "Alice",
    uid_number: 1001,
    email: "alice@example.test",
    email_verified: true,
    picture: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aX1cAAAAASUVORK5CYII=",
  };
  const records = [];
  const app = server({
    issuer,
    clients: [client],
    adapter: MemoryAdapter,
    jwk,
    cookieKey: randomBytes(32).toString("hex"),
    account: async (c, identity) =>
      c === "client" &&
      (identity.id === "allowed" || identity.sub === user.subject)
        ? user
        : undefined,
    session: async (req) => req.headers["x-test-user"],
    saml: {},
    remember: async () => true,
    record: async (...args) => { records.push(args); },
  });
  const listener = createServer(app);
  await new Promise((resolve) => listener.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => listener.close(resolve)));
  const local = "http://127.0.0.1:" + listener.address().port;
  const cookies = new Map();
  async function request(path, options = {}) {
    const url = new URL(path, issuer);
    assert.equal(url.host, host);
    const headers = {
      host,
      "x-forwarded-proto": "https",
      cookie: [...cookies].map(([k, v]) => k + "=" + v).join("; "),
      ...options.headers,
    };
    const response = await new Promise((resolve, reject) => {
      const req = httpRequest(
        local + url.pathname + url.search,
        { method: options.method || "GET", headers },
        (res) => {
          const chunks = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () => {
            const h = new Headers();
            for (const [k, values] of Object.entries(res.headers)) {
              for (const v of Array.isArray(values) ? values : [values])
                if (v !== undefined) h.append(k, v);
            }
            resolve(
              new Response(Buffer.concat(chunks), {
                status: res.statusCode,
                headers: h,
              }),
            );
          });
        },
      );
      req.on("error", reject);
      req.end(options.body?.toString());
    });
    for (const c of response.headers.getSetCookie()) {
      const pair = c.split(";")[0],
        index = pair.indexOf("=");
      cookies.set(pair.slice(0, index), pair.slice(index + 1));
    }
    return response;
  }
  const discovery = await request(issuer + "/.well-known/openid-configuration");
  assert.equal(discovery.status, 200, await discovery.clone().text());
  const metadata = await discovery.json();
  assert.equal(metadata.issuer, issuer);
  assert.equal((await request(metadata.jwks_uri)).status, 200);
  const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
  const auth = new URL(metadata.authorization_endpoint);
  auth.search = new URLSearchParams({
    client_id: "client",
    redirect_uri: callback,
    response_type: "code",
    scope: profileScope ? "openid profile email" : "openid email",
    state: "state1",
    nonce: "nonce1",
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  if (dsm) {
    auth.searchParams.delete("code_challenge");
    auth.searchParams.delete("code_challenge_method");
  }
  const bad = new URL(auth);
  bad.searchParams.set(
    "redirect_uri",
    "https://attacker.example.test/callback",
  );
  const invalid = await request(bad);
  assert.equal(invalid.status, 400);
  assert.equal(invalid.headers.get("location"), null);
  async function authorize(identity) {
    let path = auth;
    for (let i = 0; i < 12; i++) {
      const response = await request(path, {
        headers: { "x-test-user": identity },
      });
      const location = response.headers.get("location");
      if (!location) return { response };
      const next = new URL(location, new URL(path, issuer));
      if (next.host === "client.example.test")
        return { response, redirect: next };
      path = next;
    }
    throw Error("Too many redirects");
  }
  const start = await request(auth);
  const prompt = await request(start.headers.get("location"));
  const login = new URL(prompt.headers.get("location"), issuer);
  assert.equal(login.origin, new URL(issuer).origin);
  assert.match(login.hash, /^#\/login\?flow=[a-f0-9-]{36}$/);
  const resume = issuer + "/resume/" + login.hash.split("=")[1];
  const next = await request(resume, { headers: { "x-test-user": "allowed" } });
  assert.equal(next.status, 303);
  assert.equal(
    next.headers.get("location"),
    new URL(start.headers.get("location"), issuer).pathname,
  );
  assert.equal((await request(resume)).status, 410);
  cookies.clear();
  const denied = await authorize("denied");
  assert.equal(denied.response.status, 403);
  assert.match(await denied.response.text(), /查看我的应用/);
  assert.deepEqual(records, [["client", "denied", "oidc", false]]);
  cookies.clear();
  const result = await authorize("allowed");
  assert.ok(
    result.redirect,
    "Expected callback, received " + result.response.status,
  );
  assert.equal(result.redirect.searchParams.get("state"), "state1");
  const code = result.redirect.searchParams.get("code");
  assert.ok(code);
  async function exchange() {
    return request(metadata.token_endpoint, {
      method: "POST",
      headers: {
        ...(dsm ? {} : { authorization: "Basic " + Buffer.from("client:" + secret).toString("base64") }),
        "content-type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: callback,
        ...(dsm ? {client_id: "client", client_secret: secret} : {code_verifier: verifier}),
      }),
    });
  }
  const token = await exchange();
  assert.equal(token.status, 200, await token.clone().text());
  const data = await token.json();
  assert.ok(data.id_token);
  const claims = JSON.parse(
    Buffer.from(data.id_token.split(".")[1], "base64url"),
  );
  assert.equal(claims.sub, user.subject);
  assert.equal(claims.preferred_username, profileScope ? "alice" : undefined);
  assert.equal(claims.picture, undefined);
  assert.equal(claims.dsm_username, dsm ? "Alice@directory.example.test" : undefined);
  assert.equal(claims.nonce, "nonce1");
  assert.equal(claims.iss, issuer);
  assert.deepEqual(records.at(-1), ["client", user.user_id, "oidc", true]);
  const info = await request(metadata.userinfo_endpoint, {
    headers: { authorization: "Bearer " + data.access_token },
  });
  assert.equal(info.status, 200);
  const profile = await info.json();
  assert.equal(profile.email, user.email);
  assert.equal(profile.picture, profileScope ? user.picture : undefined);
  assert.equal(profile.preferred_username, profileScope ? "alice" : undefined);
  assert.equal(profile.dsm_username, dsm ? "Alice@directory.example.test" : undefined);
  assert.equal((await exchange()).status, 400);
});
