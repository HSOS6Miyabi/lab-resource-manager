import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { createServer, request as httpRequest } from "node:http";
import test from "node:test";
import pg from "pg";
import { providerAccountLookup } from "./accounts.js";
import { server } from "./server.js";
import { storage } from "./store.js";

test("issued OIDC subject and UserInfo survive a legitimate later link and reject a duplicate owner",
  { skip: process.env.LAB_PROVIDER_CI_FIXTURE !== "exact-c3-upgrade", timeout: 30000 }, async (t) => {
  // Do not accept a DSN, host or account from the shell; these are synthetic
  // roles in the official disposable, private Docker Compose data network.
  const config = { host: "postgres", port: 5432, database: "lab", ssl: false, max: 2, connectionTimeoutMillis: 3000 };
  const control = new pg.Pool({ ...config, user: "lab_provider_ci", password: "synthetic-control-only-5002" });
  const provider = new pg.Pool({ ...config, user: "lab_provider", password: "synthetic-provider-only-5001" });
  let listener;
  t.after(async () => {
    try {
      if (listener) await new Promise((resolve) => listener.close(resolve));
    } finally {
      await Promise.all([provider.end(), control.end()]);
    }
  });

  const baseline = await control.query("select * from provider_ci_expected order by username");
  assert.equal(baseline.rowCount, 2);
  const [alice, bea] = baseline.rows;
  assert.equal(alice.username, "continuity_alice");
  assert.equal(bea.username, "continuity_bea");
  assert.match(alice.subject, /^portal:/);
  assert.equal(bea.subject, "synthetic-existing-directory-bea");
  assert.equal(alice.resource_id, bea.resource_id);

  const issuer = "https://issuer.example.test/realms/lab";
  const redirectUri = "https://rp.example.test/callback";
  const client = {
    client_id: "continuity", protocol: "oidc", method: "client_secret_basic",
    resource_id: alice.resource_id, callback_url: redirectUri,
    secret: randomBytes(32).toString("hex"),
  };
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  listener = createServer(server({
    issuer, clients: [client], adapter: storage(provider),
    jwk: { ...privateKey.export({ format: "jwk" }), kid: "provider-fixture", use: "sig", alg: "RS256" },
    cookieKey: randomBytes(32).toString("hex"), account: providerAccountLookup(provider, issuer, [client]),
    // Same isolated test-only authenticated session injection as oidc.test.js.
    session: async (req) => [alice.user_id, bea.user_id].includes(req.headers["x-test-user"])
      ? req.headers["x-test-user"] : undefined,
    saml: {}, remember: async () => true,
  }));
  await new Promise((resolve) => listener.listen(0, "127.0.0.1", resolve));

  async function request(path, cookies = new Map(), options = {}) {
    const url = new URL(path, issuer);
    assert.equal(url.origin, new URL(issuer).origin);
    const response = await new Promise((resolve, reject) => {
      const req = httpRequest({
        hostname: "127.0.0.1", port: listener.address().port, path: url.pathname + url.search,
        method: options.method || "GET",
        headers: {
          host: url.host, "x-forwarded-proto": "https",
          cookie: [...cookies].map(([key,value]) => key + "=" + value).join("; "),
          ...options.headers,
        },
      }, (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("error", reject);
        res.on("end", () => {
          const headers = new Headers();
          for (const [key, values] of Object.entries(res.headers))
            for (const value of Array.isArray(values) ? values : [values])
              if (value !== undefined) headers.append(key,value);
          resolve(new Response(Buffer.concat(chunks), { status: res.statusCode, headers }));
        });
      });
      req.setTimeout(4000, () => req.destroy(new Error("fixture HTTP timed out")));
      req.on("error", reject);
      req.end(options.body?.toString());
    });
    for (const header of response.headers.getSetCookie()) {
      const pair = header.split(";")[0], i = pair.indexOf("=");
      cookies.set(pair.slice(0,i),pair.slice(i+1));
    }
    return response;
  }

  const discovery = await request(issuer + "/.well-known/openid-configuration");
  assert.equal(discovery.status, 200);
  const metadata = await discovery.json();
  assert.equal(metadata.issuer, issuer);
  async function signIn(userId) {
    const cookies = new Map();
    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const auth = new URL(metadata.authorization_endpoint);
    const state = randomBytes(16).toString("hex");
    auth.search = new URLSearchParams({
      client_id: client.client_id, redirect_uri: redirectUri, response_type: "code",
      scope: "openid profile", state, nonce: state,
      code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      code_challenge_method: "S256",
    });
    let target = auth, redirect;
    for (let redirects = 0; redirects < 12; redirects++) {
      const response = await request(target, cookies, { headers: { "x-test-user": userId } });
      const location = response.headers.get("location");
      assert.ok(location, "OIDC returned a non-redirect status " + response.status);
      const next = new URL(location,target);
      if (next.origin === new URL(redirectUri).origin) { redirect = next; break; }
      target = next;
    }
    assert.ok(redirect);
    assert.equal(redirect.pathname, new URL(redirectUri).pathname);
    assert.equal(redirect.searchParams.get("state"), state);
    assert.ok(redirect.searchParams.get("code"));
    const result = await request(metadata.token_endpoint, cookies, {
      method: "POST",
      headers: {
        authorization: "Basic " + Buffer.from(client.client_id + ":" + client.secret).toString("base64"),
        "content-type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({ grant_type: "authorization_code", redirect_uri: redirectUri,
        code: redirect.searchParams.get("code"), code_verifier: verifier }),
    });
    assert.equal(result.status, 200, "authorized token fixture");
    const data = await result.json();
    assert.ok(data.id_token && data.access_token);
    const claims = JSON.parse(Buffer.from(data.id_token.split(".")[1], "base64url"));
    assert.equal(claims.iss, issuer);
    assert.equal(claims.nonce, state);
    return { token: data.access_token, sub: claims.sub };
  }

  async function subjectInfo(accessToken) {
    const result = await request(metadata.userinfo_endpoint, new Map(),
      { headers: { authorization: "Bearer " + accessToken } });
    assert.equal(result.status, 200, "authorized UserInfo fixture");
    return (await result.json()).sub;
  }

  const first = await signIn(alice.user_id);
  assert.equal(first.sub, alice.subject);
  assert.equal(await subjectInfo(first.token), alice.subject);
  assert.equal((await signIn(bea.user_id)).sub, bea.subject);

  const link = "insert into oidc_subject_link(issuer,subject,user_id) values ($1,$2,$3)";
  await control.query(link, [issuer, "synthetic-legitimate-alice-link", alice.user_id]);
  assert.equal(await subjectInfo(first.token), alice.subject);
  const second = await signIn(alice.user_id);
  assert.equal(second.sub, alice.subject);
  assert.equal(await subjectInfo(second.token), alice.subject);

  await assert.rejects(control.query(link, [issuer, alice.subject, bea.user_id]),
    (error) => error.code === "23505");
  const other = await signIn(bea.user_id);
  assert.equal(other.sub, bea.subject);
  assert.equal(await subjectInfo(other.token), bea.subject);
});
