import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { createServer, request as httpRequest } from "node:http";
import { gateway, seal, unseal, updateClient } from "./management.js";

function memoryDatabase() {
  const overrides = new Map();
  const changes = [];
  let inventory = [];
  let snapshot;
  const db = {
    overrides,
    changes,
    get inventory() { return inventory; },
    async query(sql, params = []) {
      const q = sql.trim();
      if (q === "BEGIN") {
        snapshot = { overrides: new Map(overrides), changes: [...changes], inventory };
      } else if (q === "ROLLBACK") {
        if (snapshot) {
          overrides.clear();
          for (const [id, value] of snapshot.overrides) overrides.set(id, value);
          changes.splice(0, changes.length, ...snapshot.changes);
          inventory = snapshot.inventory;
        }
        snapshot = undefined;
      } else if (q === "COMMIT") {
        snapshot = undefined;
      } else if (q.startsWith("SELECT resource_id,revision,payload")) {
        return { rows: [...overrides.values()].filter(row => row.issuer === params[0]) };
      } else if (q.startsWith("INSERT INTO provider_overrides")) {
        const [resource_id, issuer, revision, payload] = params;
        const previous = overrides.get(resource_id);
        if (previous && (previous.revision !== revision - 1 || previous.issuer !== issuer))
          return { rowCount: 0 };
        overrides.set(resource_id, { resource_id, issuer, revision, payload });
      } else if (q.startsWith("INSERT INTO provider_changes")) {
        changes.push([...params]);
      } else if (q.startsWith("INSERT INTO sso_provider_inventory")) {
        inventory = JSON.parse(params[0]);
      } else if (!q.startsWith("INSERT INTO sso_imported_client")) {
        throw new Error("Unexpected database operation");
      }
      return { rowCount: 1, rows: [] };
    },
    async connect() { return { query: db.query.bind(db), release() {} }; },
  };
  return db;
}

const issuer = "http://127.0.0.1/realms/lab";
const secret = "a".repeat(64);
const seeds = [
  { resource_id: 1, client_id: "first", protocol: "oidc", callback_url: "https://first.example.test/cb", secret },
  { resource_id: 2, client_id: "second", protocol: "oidc", callback_url: "https://second.example.test/cb", secret },
];

test("configuration encryption authenticates payload and associated data", () => {
  const key = randomBytes(32);
  const encoded = seal(key, "issuer:1:1", seeds[0]);
  assert.ok(Buffer.isBuffer(encoded));
  assert.ok(!encoded.includes(secret));
  assert.deepEqual(unseal(key, "issuer:1:1", encoded), seeds[0]);
  assert.throws(() => unseal(key, "issuer:2:1", encoded));
  assert.throws(() => unseal(randomBytes(32), "issuer:1:1", encoded));
});

test("configuration validation and secret preservation", () => {
  const input = {
    protocol: "oidc", client_id: "first", callbacks: ["https://first.example.test/cb"],
    enabled: true, method: "client_secret_basic", secret: "",
  };
  assert.equal(updateClient(seeds[0], input, 1).secret, secret);
  assert.throws(() => updateClient(seeds[0], { ...input, callbacks: ["http://first.example.test/cb"] }, 1));
  assert.throws(() => updateClient(seeds[0], { ...input, callbacks: ["https://*.example.test/cb"] }, 1));
  assert.throws(() => updateClient(seeds[0], { ...input, secret: "short" }, 1));
  assert.throws(() => updateClient(seeds[0], { ...input, protocol: "saml", callbacks: ["https://a.example.test", "https://b.example.test"] }, 1));
});

test("administrator edits are persisted, copied, and reloaded", async t => {
  const db = memoryDatabase();
  const key = randomBytes(32);
  const portal = async (req, path) =>
    req.headers.cookie === "lab_session=admin" && /^\/admin\/sso\/apps\/[12]\/status$/.test(path)
      ? { admin_id: 42 } : null;
  const build = clients => (req, res) => res.json({ clients: clients.map(c => c.client_id) });
  const start = async () => {
    const app = await gateway({ db, key, issuer, seeds, portal, build });
    const server = createServer(app);
    await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
    t.after(() => new Promise(resolve => server.close(resolve)));
    return "http://127.0.0.1:" + server.address().port;
  };
  const request = async (base, id, body, headers = {}) => {
    return new Promise((resolve, reject) => {
      const req = httpRequest(base + "/realms/lab/manage/" + id, {
        method: "POST",
        headers: { host: "127.0.0.1", "content-type": "application/json", origin: "http://127.0.0.1", cookie: "lab_session=admin", ...headers },
      }, res => {
        let body = "";
        res.setEncoding("utf8");
        res.on("data", chunk => { body += chunk; });
        res.on("end", () => resolve({ status: res.statusCode, cache: res.headers["cache-control"], body }));
        res.on("error", reject);
      });
      req.on("error", reject);
      req.end(JSON.stringify(body));
    });
  };
  const base = await start();
  assert.equal((await request(base, 1, { action: "read" }, { cookie: "" })).status, 403);
  assert.equal((await request(base, 1, { action: "read" }, { origin: "https://other.example.test" })).status, 403);
  const read = await request(base, 1, { action: "read" });
  assert.equal(read.status, 200);
  assert.equal(read.cache, "no-store");
  assert.equal(JSON.parse(read.body).client_id, "first");
  assert.ok(!read.body.includes(secret));

  const input = {
    action: "save", revision: 0, protocol: "oidc", client_id: "renamed",
    callbacks: ["https://first.example.test/new?mode=login"], enabled: true,
    method: "client_secret_post", secret: "",
  };
  assert.equal((await request(base, 1, { ...input, client_id: "second" })).status, 400);
  const saved = await request(base, 1, input);
  assert.equal(saved.status, 200);
  assert.equal(JSON.parse(saved.body).revision, 1);
  assert.ok(!saved.body.includes(secret));
  assert.equal(db.overrides.size, 1);
  assert.ok(Buffer.isBuffer(db.overrides.get(1).payload));
  assert.ok(!db.overrides.get(1).payload.includes(secret));
  assert.deepEqual(db.changes, [[42, 1, "save", 1]]);
  assert.equal(db.inventory.find(c => c.resource_id === 1).client_id, "renamed");
  assert.equal((await request(base, 1, input)).status, 409);
  assert.equal((await request(base, 1, { action: "copy", revision: 0 })).status, 409);
  const copied = await request(base, 1, { action: "copy", revision: 1 });
  assert.equal(copied.status, 200);
  assert.equal(JSON.parse(copied.body).secret, secret);
  assert.equal(copied.cache, "no-store");
  assert.deepEqual(db.changes[1], [42, 1, "copy", 1]);

  const reloaded = await start();
  const restored = await request(reloaded, 1, { action: "read" });
  assert.equal(JSON.parse(restored.body).client_id, "renamed");
  assert.equal(JSON.parse(restored.body).revision, 1);
  assert.equal(JSON.parse((await request(reloaded, 1, { action: "copy", revision: 1 })).body).secret, secret);
});

