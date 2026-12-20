import express from "express";
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

export function seal(key, aad, client) {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(aad));
  const data = Buffer.concat([
    cipher.update(JSON.stringify(client), "utf8"),
    cipher.final(),
  ]);
  return Buffer.concat([iv, cipher.getAuthTag(), data]);
}
export function unseal(key, aad, payload) {
  if (!Buffer.isBuffer(payload) || payload.length < 28) throw new TypeError("Invalid stored ciphertext");
  const data = payload;
  const cipher = createDecipheriv("aes-256-gcm", key, data.subarray(0, 12));
  cipher.setAAD(Buffer.from(aad));
  cipher.setAuthTag(data.subarray(12, 28));
  return JSON.parse(
    Buffer.concat([
      cipher.update(data.subarray(28)),
      cipher.final(),
    ]).toString(),
  );
}

class Invalid extends Error {}
export function updateClient(old, input, id) {
  const { protocol, client_id, callbacks, enabled, method, secret } = input;
  if (!["oidc", "saml"].includes(protocol) || typeof enabled !== "boolean")
    throw new Invalid("请选择接入协议和启用状态");
  if (
    typeof client_id !== "string" ||
    !/^[\x21-\x7e]{1,512}$/.test(client_id) ||
    /[<>"'\\]/.test(client_id)
  )
    throw new Invalid("请检查客户端 ID 或实体 ID，不能包含空白、引号或尖括号");
  if (
    !Array.isArray(callbacks) ||
    !callbacks.length ||
    callbacks.length > (protocol === "saml" ? 1 : 32) ||
    new Set(callbacks).size !== callbacks.length
  )
    throw new Invalid("请填写互不重复的回调地址，SAML 只使用一个 ACS 地址");
  for (const value of callbacks) {
    const url = typeof value === "string" && URL.parse(value);
    if (
      !url ||
      url.protocol !== "https:" ||
      url.username ||
      url.password ||
      value.length > 2048 ||
      !value.startsWith("https://") ||
      /[\s*#\\<>"\x00-\x1f]/.test(value)
    )
      throw new Invalid(
        "请填写完整的 HTTPS 地址，不能包含账号、通配符、空格或片段",
      );
  }
  const next = {
    resource_id: id,
    revision: (old?.revision || 0) + 1,
    client_id,
    protocol,
    callbacks,
    callback_url: callbacks[0],
    enabled,
  };
  if (protocol === "oidc") {
    if (!["client_secret_basic", "client_secret_post"].includes(method))
      throw new Invalid("请选择客户端认证方式");
    if (
      typeof secret !== "string" ||
      (secret && !/^[\x21-\x7e]{32,512}$/.test(secret))
    )
      throw new Invalid("新密钥应为 32 至 512 个可见 ASCII 字符");
    if (old?.directory_username === true) {
      next.directory_username = true;
      if (old.directory_domain) next.directory_domain = old.directory_domain;
    }
    next.method = method;
    next.secret = secret || old?.secret;
    if (!next.secret) throw new Invalid("请填写或生成客户端密钥");
  }
  return next;
}
export function describe(c, issuer) {
  return {
    issuer,
    resource_id: c.resource_id,
    revision: c.revision || 0,
    client_id: c.client_id,
    protocol: c.protocol,
    callbacks: c.callbacks || [c.callback_url],
    method: c.method || "client_secret_basic",
    enabled: c.enabled !== false,
    secret_configured: Boolean(c.secret),
  };
}

export async function gateway({ db, key, issuer, seeds, portal, build }) {
  const { origin, host, pathname } = new URL(issuer);
  const aad = (id, v) => JSON.stringify([issuer, id, v]);
  const configs = new Map(seeds.map((c) => [c.resource_id, c]));
  for (const row of (
    await db.query(
      "SELECT resource_id,revision,payload FROM provider_overrides WHERE issuer=$1",
      [issuer],
    )
  ).rows) {
    const id = Number(row.resource_id);
    configs.set(id, unseal(key, aad(id, row.revision), row.payload));
  }
  const active = (map) =>
    Array.from(map.values()).filter((c) => c.enabled !== false);
  let runtime = build(active(configs));
  async function report(sql, map) {
    await sql.query(
      "INSERT INTO sso_provider_inventory(singleton,reported_at,clients) VALUES(true,now(),$1::jsonb) ON CONFLICT(singleton) DO UPDATE SET reported_at=excluded.reported_at,clients=excluded.clients",
      [JSON.stringify(active(map).map((c) => describe(c, issuer)))],
    );
  }
  await report(db, configs);
  let busy = false;
  const timer = setInterval(async () => {
    if (busy) return;
    busy = true;
    try {
      await report(db, configs);
    } catch {
      console.error("Unable to publish application inventory");
    } finally {
      busy = false;
    }
  }, 30000);
  timer.unref();
  const app = express();
  app.disable("x-powered-by");
  app.disable("etag");
  app.post(
    pathname + "/manage/:id",
    (req, res, next) => {
      res.set("Cache-Control", "no-store");
      if (
        req.headers.host !== host ||
        req.headers.origin !== origin ||
        !req.is("application/json")
      )
        return res.sendStatus(403);
      next();
    },
    express.json({ limit: "80kb" }),
    async (req, res) => {
      const id = Number(req.params.id);
      if (!Number.isSafeInteger(id) || id < 1) return res.sendStatus(400);
      const status = await portal(req, "/admin/sso/apps/" + id + "/status");
      if (!status?.admin_id) return res.sendStatus(403);
      const old = configs.get(id);
      const revision = old?.revision || 0;
      const { action } = req.body;
      if (action === "read")
        return res.json(
          old ? describe(old, issuer) : { issuer, revision, enabled: false },
        );
      if (busy || req.body.revision !== revision)
        return res
          .status(409)
          .json({ error: "配置正在更新或已变更，请重新打开窗口" });
      const audit = (sql, version) =>
        sql.query(
          "INSERT INTO provider_changes(actor_id,resource_id,action,revision) VALUES($1,$2,$3,$4)",
          [status.admin_id, id, action, version],
        );
      if (action === "copy" && old?.secret) {
        await audit(db, revision);
        return res.json({ secret: old.secret });
      }
      if (action !== "save") return res.sendStatus(400);
      busy = true;
      let sql;
      try {
        const c = updateClient(old, req.body, id);
        const candidate = new Map(configs).set(id, c);
        if (
          [...candidate.values()].some(
            (v) => v.resource_id !== id && v.client_id === c.client_id,
          )
        )
          throw new Invalid("此 ID 已被其他应用使用");
        const next = build(active(candidate));
        sql = await db.connect();
        await sql.query("BEGIN");
        const saved = await sql.query(
          "INSERT INTO provider_overrides(resource_id,issuer,revision,payload) VALUES($1,$2,$3,$4) ON CONFLICT(resource_id) DO UPDATE SET revision=excluded.revision,payload=excluded.payload WHERE provider_overrides.revision=excluded.revision-1 AND provider_overrides.issuer=excluded.issuer",
          [id, issuer, c.revision, seal(key, aad(id, c.revision), c)],
        );
        if (!saved.rowCount) throw new Invalid("配置已变更，请重新加载");
        await sql.query(
          "INSERT INTO sso_imported_client(resource_id,issuer,client_id,protocol,callback_url,secret_verified) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(resource_id,issuer) DO UPDATE SET client_id=$3,protocol=$4,callback_url=$5,secret_verified=$6,verified_at=now()",
          [
            id,
            issuer,
            c.client_id,
            c.protocol,
            c.callback_url,
            c.protocol === "oidc",
          ],
        );
        await audit(sql, c.revision);
        await report(sql, candidate);
        await sql.query("COMMIT");
        configs.set(id, c);
        runtime = next;
        res.json(describe(c, issuer));
      } catch (e) {
        if (sql) await sql.query("ROLLBACK");
        if (e instanceof Invalid)
          return res.status(400).json({ error: e.message });
        if (e.code === "23505")
          return res.status(409).json({ error: "此 ID 已被其他应用使用" });
        console.error("Provider configuration rejected", e.code || e.name);
        res.status(500).json({ error: "身份服务无法保存配置，请检查应用参数" });
      } finally {
        sql?.release();
        busy = false;
      }
    },
  );
  app.use((req, res) => runtime(req, res));
  app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    res.sendStatus(err.status === 400 ? 400 : 503);
  });
  return app;
}
