import express from "express";
import { randomBytes, verify, createHash, createPublicKey } from "node:crypto";
import { request } from "node:http";
import { isIP } from "node:net";
import { jwtVerify } from "jose";

const random = () => randomBytes(32).toString("base64url");
const digest = (s) => createHash("sha256").update(s).digest("base64url");
const cookie = (req, name) =>
  req.headers.cookie
    ?.split(/;\s*/)
    .find((c) => c.startsWith(name + "="))
    ?.slice(name.length + 1);
const clientId = "lab-ssh-terminal";
const lifetime = 95000;

function exchange(issuer, port, form) {
  const url = new URL(issuer);
  return new Promise((resolve, reject) => {
    const call = request(
      {
        hostname: "127.0.0.1",
        port,
        method: "POST",
        path: url.pathname + "/protocol/openid-connect/token",
        headers: {
          host: url.host,
          "content-type": "application/x-www-form-urlencoded",
        },
        signal: AbortSignal.timeout(5000),
      },
      (res) => {
        let data = "";
        res.on("data", (chunk) => (data += chunk));
        res.on("error", reject);
        res.on("end", () => {
          try {
            resolve(JSON.parse(data).id_token);
          } catch (e) {
            reject(e);
          }
        });
      },
    );
    call.on("error", reject);
    call.end(new URLSearchParams(form).toString());
  });
}

export function terminal({ issuer, jwk, hosts, profile, port = 8080 }) {
  const base = new URL(issuer).pathname;
  const redirect = issuer + "/callback";
  const sessions = new Map(),
    attempts = new Map(),
    used = new Map();
  const secret = random();
  const key = createPublicKey({ key: jwk, format: "jwk" });
  const client = {
    client_id: clientId,
    client_secret: secret,
    redirect_uris: [redirect],
    token_endpoint_auth_method: "client_secret_post",
    grant_types: ["authorization_code"],
    response_types: ["code"],
  };
  let nextPrune = 0;
  function prune() {
    const now = Date.now();
    if (now < nextPrune) return;
    nextPrune = now + 1000;
    for (const [k, v] of sessions)
      if (v.until <= Date.now()) sessions.delete(k);
    for (const [k, v] of attempts)
      if (v.session.done || v.session.until <= Date.now()) attempts.delete(k);
    for (const [k, v] of used) if (v <= Date.now()) used.delete(k);
  }
  function bound(req, state) {
    prune();
    const s = attempts.get(state);
    if (
      s &&
      !s.session.done &&
      s.session.until > Date.now() &&
      cookie(req, "__Host-labssh-" + state) === s.browser
    )
      return s;
  }
  function install(app) {
    app.post(base + "/start", express.json({ limit: "3kb" }), (req, res) => {
      prune();
      const { message, signature } = req.body || {};
      if (typeof message !== "string" || typeof signature !== "string")
        return res.sendStatus(400);
      const [host, username, uid, gid, ip, time, nonce, ...rest] =
        message.split("|");
      if (
        rest.length ||
        !/^[a-zA-Z0-9.-]{1,64}$/.test(host) ||
        !Object.hasOwn(hosts, host) ||
        !/^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$/.test(username) ||
        username === "root" ||
        !/^\d{4,10}$/.test(uid) ||
        +uid < 1000 ||
        !/^[1-9]\d{0,9}$/.test(gid) ||
        !isIP(ip) ||
        !/^\d{10}$/.test(time) ||
        Math.abs(Date.now() - time * 1000) > 30000 ||
        !/^[a-f0-9]{64}$/.test(nonce) ||
        used.has(nonce) ||
        !verify(
          "sha256",
          Buffer.from(message),
          hosts[host],
          Buffer.from(signature, "base64"),
        )
      )
        return res.sendStatus(403);
      if (sessions.size >= 512 || used.size >= 2048) return res.sendStatus(429);
      used.set(nonce, Date.now() + 65000);
      const state = randomBytes(24).toString("base64url"),
        ticket = random();
      sessions.set(state, {
        host,
        username,
        uid,
        gid,
        ip,
        ticket,
        browsers: new Set(),
        until: Date.now() + lifetime,
      });
      res.json({ state, ticket });
    });
    app.post(
      base + "/poll",
      express.json({ limit: "1kb" }),
      async (req, res) => {
        prune();
        const { state, ticket } = req.body || {};
        const s = sessions.get(state);
        if (!s || s.ticket !== ticket || s.until <= Date.now())
          return res.sendStatus(410);
        if (s.wake) return res.sendStatus(409);
        if (!s.done && req.body.wait === true) {
          await new Promise((resolve) => {
            const wake = () => {
              clearTimeout(timer);
              res.off("close", wake);
              resolve();
            };
            const timer = setTimeout(
              wake,
              Math.min(12000, s.until - Date.now()),
            );
            s.wake = wake;
            res.once("close", wake);
          });
          delete s.wake;
          if (res.destroyed) return;
          if (sessions.get(state) !== s || s.until <= Date.now())
            return res.sendStatus(410);
        }
        if (!s.done) return res.status(202).json({ ok: false });
        sessions.delete(state);
        res.json({
          ok: true,
          username: s.username,
          uid: s.uid,
          gid: s.gid,
          host: s.host,
        });
      },
    );
    app.get(base + "/callback", async (req, res) => {
      const { state, code } = req.query,
        s = bound(req, state);
      if (!s?.subject || typeof code !== "string" || s.exchanging)
        return res.sendStatus(403);
      s.exchanging = true;
      const encoded = await exchange(issuer, port, {
        client_id: clientId,
        client_secret: secret,
        code,
        grant_type: "authorization_code",
        redirect_uri: redirect,
        code_verifier: s.verifier,
      });
      const { payload } = await jwtVerify(encoded, key, {
        issuer,
        audience: clientId,
        algorithms: ["RS256"],
        requiredClaims: ["exp", "iat"],
      });
      if (
        payload.nonce !== s.nonce ||
        payload.sub !== s.subject ||
        !bound(req, state)
      )
        return res.sendStatus(403);
      s.session.done = true;
      s.session.wake?.();
      res.clearCookie("__Host-labssh-" + state, { secure: true, path: "/" });
      res
        .type("text")
        .send("SSH 身份验证成功。请回到终端，若仍显示登录提示，请按回车键。");
    });
    app.get(base + "/:state", (req, res) => {
      prune();
      const session = sessions.get(req.params.state);
      if (!session || session.done || session.until <= Date.now())
        return res
          .status(410)
          .send("本次登录已结束或链接已过期，请重新连接 SSH。");
      if (req.method === "HEAD") return res.status(200).end();
      // A scanner may follow redirects before handing the link to a browser.
      // Only a validated callback completes the shared terminal request.
      const state = random();
      const s = {
        session,
        browser: random(),
        verifier: random(),
        nonce: random(),
        previous: digest(cookie(req, "lab_session") || ""),
      };
      if (session.browsers.size >= 16) {
        const oldest = session.browsers.values().next().value;
        attempts.delete(oldest);
        session.browsers.delete(oldest);
      }
      session.browsers.add(state);
      attempts.set(state, s);
      res.cookie("__Host-labssh-" + state, s.browser, {
        secure: true,
        httpOnly: true,
        path: "/",
        sameSite: "lax",
        maxAge: session.until - Date.now(),
      });
      res.redirect(
        303,
        issuer +
          "/protocol/openid-connect/auth?" +
          new URLSearchParams({
            client_id: clientId,
            redirect_uri: redirect,
            response_type: "code",
            scope: "openid",
            prompt: "login",
            state,
            nonce: s.nonce,
            code_challenge: digest(s.verifier),
            code_challenge_method: "S256",
          }),
      );
    });
  }
  async function interact(req, res, i, login) {
    const p = i.params,
      s = bound(req, p.state);
    if (
      !s ||
      s.nonce !== p.nonce ||
      digest(s.verifier) !== p.code_challenge ||
      p.scope !== "openid"
    )
      return;
    if (!s.started) {
      s.started = true;
      await login(res, {
        interaction: i.uid,
        ssh:
          s.session.username + "@" + s.session.host + " (" + s.session.ip + ")",
      });
      return;
    }
    const current = cookie(req, "lab_session");
    if (!current || digest(current) === s.previous) return;
    const u = await profile(req);
    if (
      !u ||
      u.verification_required ||
      u.password_change_required ||
      u.username !== s.session.username ||
      String(u.uid_number) !== s.session.uid ||
      String(u.gid_number) !== s.session.gid ||
      u.state !== "active"
    )
      return;
    s.subject = "ssh:" + p.state;
    return { subject: s.subject };
  }
  function account(sub) {
    prune();
    const s = attempts.get(sub?.slice(4));
    if (
      s &&
      s.subject === sub &&
      !s.session.done &&
      s.session.until > Date.now()
    )
      return { accountId: sub, claims: async () => ({ sub }) };
  }
  return { install, client, interact, account };
}
