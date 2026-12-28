import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, randomBytes } from "node:crypto";
import { createServer, request as httpRequest } from "node:http";
import { lookup } from "./portal.js";
import { server } from "./server.js";

test("SSH OIDC binds the terminal and requires fresh authentication", async (t) => {
  const { publicKey, privateKey: hostKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const listener = createServer();
  await new Promise((resolve) => listener.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => listener.close(resolve)));
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = {
    ...privateKey.export({ format: "jwk" }),
    kid: "test",
    use: "sig",
    alg: "RS256",
  };
  const host = "issuer.example.test";
  const issuer = "https://" + host + "/realms/lab";
  let username = "alice";
  const socketPath = process.platform === "win32"
    ? String.raw`\\.\pipe\lab-ssh-${process.pid}`
    : `/tmp/lab-ssh-${process.pid}.sock`;
  const api = createServer((req, res) => {
    assert.equal(req.url, "/api/v1/me");
    assert.equal(req.headers.host, host);
    assert.equal(req.headers["x-lab-public-base-path"], "/");
    assert.match(req.headers.cookie, /^lab_session=(old|fresh)$/);
    res.end(JSON.stringify({ id: 42, username, state: "active", uid_number: 1001, gid_number: 100 }));
  });
  await new Promise(resolve => api.listen(socketPath, resolve));
  t.after(() => new Promise(resolve => api.close(resolve)));
  const profile = req => lookup(req, "/me", issuer, socketPath);
  const app = server({
    issuer,
    jwk,
    adapter: class {
      constructor() {
        return new Proxy(
          {},
          {
            get() {
              throw Error("SSH used persistent storage");
            },
          },
        );
      }
    },
    clients: [],
    cookieKey: randomBytes(32).toString("hex"),
    session: async req => (await profile(req))?.id,
    account: async () => undefined,
    ssh: {
      hosts: { IN13: publicKey },
      port: listener.address().port,
      profile,
    },
  });
  listener.on("request", app);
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
  const post = (p, x) =>
    request(issuer + "/ssh/" + p, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(x),
    });
  for (const mode of ["stale", "other", "ok"]) {
    const message =
      "IN13|alice|1001|100|127.0.0.1|" +
      Math.floor(Date.now() / 1000) +
      "|" +
      randomBytes(32).toString("hex");
    const proof = {
      message,
      signature: sign("sha256", Buffer.from(message), hostKey).toString(
        "base64",
      ),
    };
    assert.equal(
      (
        await post("start", {
          ...proof,
          message: message.replace("alice", "bob"),
        })
      ).status,
      403,
    );
    const ticket = await (await post("start", proof)).json();
    assert.equal(ticket.state.length, 32);
    assert.equal((await post("start", proof)).status, 403);
    assert.equal((await post("poll", ticket)).status, 202);
    assert.equal(
      (await post("poll", { ...ticket, ticket: "bad" })).status,
      410,
    );
    cookies.set("lab_session", "old");
    let url = issuer + "/ssh/" + ticket.state;
    const link = url;
    const waiting =
      mode === "ok" ? post("poll", { ...ticket, wait: true }) : undefined;
    assert.equal((await request(link, { method: "HEAD" })).status, 200);
    let preview = link;
    for (let j = 0; j < 6 && !preview.includes("#/login?"); j++) {
      const page = await request(preview);
      assert.ok(page.headers.has("location"));
      preview = page.headers.get("location");
    }
    assert.match(preview, /#\/login\?/);
    cookies.clear();
    cookies.set("lab_session", "old");
    username = mode === "other" ? "bob" : "alice";
    for (let i = 0; i < 14; i++) {
      const res = await request(url);
      if (!res.headers.has("location")) {
        assert.equal(
          res.status,
          mode === "ok" ? 200 : 403,
          url + " " + (await res.text()).slice(0, 120),
        );
        break;
      }
      url = res.headers.get("location");
      if (url.includes("#/login?")) {
        const params = new URLSearchParams(url.split("?")[1]);
        assert.match(params.get("ssh"), /alice@IN13/);
        if (mode !== "stale") cookies.set("lab_session", "fresh");
        url = issuer + "/resume/" + params.get("flow");
      }
    }
    assert.equal(
      (await (waiting || post("poll", ticket))).status,
      mode === "ok" ? 200 : 202,
    );
    if (mode === "ok") {
      assert.equal((await post("poll", ticket)).status, 410);
      assert.equal((await request(link)).status, 410);
    }
  }
});
