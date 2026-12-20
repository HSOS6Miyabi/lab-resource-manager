import { accessContext } from "./store.js";
import { isIP } from "node:net";
import express from "express";
import { Provider, interactionPolicy } from "oidc-provider";
import { randomUUID } from "node:crypto";
import { escape } from "./saml.js";

export function server({
  issuer,
  clients,
  jwk,
  cookieKey,
  adapter,
  account,
  session,
  saml,
  remember,
  record=async()=>{},
}) {
  const app = express();
  const { pathname: base, origin } = new URL(issuer);
  const oidc = "/protocol/openid-connect";
  const policy = interactionPolicy.base();
  policy
    .get("login")
    .checks.add(
      new interactionPolicy.Check(
        "portal",
        "Portal login required",
        (ctx) => !ctx.oidc.result?.login && !ctx.oidc.result?.consent,
      ),
    );
  const provider = new Provider(issuer, {
    adapter,
    jwks: { keys: [jwk] },
    cookies: { keys: [cookieKey] },
    clients: clients
      .filter((c) => c.protocol === "oidc")
      .map((c) => ({
        client_id: c.client_id,
        client_secret: c.secret,
        redirect_uris: c.callbacks || [c.callback_url],
        token_endpoint_auth_method: c.method || "client_secret_basic",
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
      })),
    routes: {
      authorization: oidc + "/auth",
      token: oidc + "/token",
      jwks: oidc + "/certs",
      userinfo: oidc + "/userinfo",
      end_session: oidc + "/logout",
      revocation: oidc + "/revoke",
      introspection: oidc + "/token/introspect",
    },
    features: {
      devInteractions: { enabled: false },
      revocation: { enabled: true },
      introspection: { enabled: true },
    },
    claims: {
      openid: ["sub", "dsm_username", "preferred_username"],
      profile: ["name", "preferred_username", "given_name", "family_name", "picture"],
      email: ["email", "email_verified"],
    },
    interactions: { policy, url: (_, i) => base + "/interaction/" + i.uid },
    async findAccount(ctx, sub, token) {
      const client = token?.clientId || ctx.oidc.client?.clientId;
      const u = await account(client, { sub });
      if (!u) return;
      const directory = clients.find(c => c.client_id === client && c.directory_username === true);
      return {
        accountId: sub,
        portalUserId: u.user_id,
        claims: async (_use, scope) => ({
          sub,
          ...(directory ? {
            dsm_username: directory.directory_domain
              ? `${u.username}@${directory.directory_domain}`
              : u.username,
          } : {}),
          ...(scope.split(" ").includes("profile") ? { preferred_username: u.username.toLowerCase() } : {}),
          name: u.real_name,
          picture: u.picture || undefined,
          given_name: u.username,
          family_name: String(u.uid_number),
          email: u.email || undefined,
          email_verified: u.email_verified,
        }),
      };
    },
  });
  const log=(...args)=>record(...args).catch(()=>console.error("Application access log unavailable"));
  provider.on("grant.success",ctx=>{
    const {params,client,account}=ctx.oidc;
    if(params.grant_type==="authorization_code" && account?.portalUserId)
      void log(client.clientId,account.portalUserId,ctx.body?.id_token?"oidc":"oauth2",true);
  });
  provider.proxy = true;
  app.disable("x-powered-by");
  app.use((req, res, next) => {
    if (req.headers.host !== new URL(issuer).host) return res.sendStatus(400);
    req.headers["x-forwarded-host"] = req.headers.host;
    req.headers["x-forwarded-proto"] = "https";
    res.set({
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "X-Frame-Options": "DENY",
    });
    const ip = req.headers["x-forwarded-for"]?.trim();
    const request = {
      ip: process.env.LAB_TRUST_XFF === "true" && isIP(ip) ? ip : req.socket.remoteAddress,
      client: req.headers["user-agent"]?.slice(0, 384),
    };
    accessContext.run({ request }, next);
  });
  function denied(res, message = "当前账号没有此应用的登录权限或尚未绑定登录身份。请联系管理员核对应用授权和账号绑定。") {
    return res.status(403).set("Content-Security-Policy",
      "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
      .type("html").send(`<!doctype html><html lang="zh-CN"><meta charset="utf-8">
      <meta name="viewport" content="width=device-width,initial-scale=1">
      <title>无法登录应用 · 实验室资源中心</title>
      <style>
        body{margin:0;display:grid;place-items:center;min-height:100svh;background:#f3f7fb;color:#192e45;font:16px/1.7 system-ui,sans-serif}
        main{margin:1rem;padding:clamp(1.3rem,5vw,2.5rem);max-width:26rem;background:white;border:1px solid #cfdeec;border-radius:1rem}
        small{color:#09677b;font-weight:600}h1{font-size:1.6rem;margin:.6rem 0}p{color:#465e75;margin:0 0 1.5rem}
        a{display:inline-block;color:white;background:#095f74;border-radius:.55rem;padding:.55rem 1rem;text-decoration:none}
      </style><main><small>实验室资源中心 · 403</small><h1>无法登录应用</h1>
      <p>${escape(message)}</p><a href="/#/apps">查看我的应用</a></main></html>`);
  }
  const pending = adapter && new adapter("PortalLogin");
  async function login(res, payload) {
    const uid = randomUUID(),
      binding = randomUUID();
    await pending.upsert(uid, { binding, ...payload }, 300);
    res.cookie("lab_flow_" + uid, binding, {
      secure: true,
      httpOnly: true,
      sameSite: "lax",
      path: base + "/resume/" + uid,
      maxAge: 300000,
    });
    res.redirect(303, origin + "/#/login?flow=" + uid);
  }
  app.get(base + "/resume/:uid", async (req, res) => {
    const uid = req.params.uid;
    if (!/^[a-f0-9-]{36}$/.test(uid)) return res.sendStatus(400);
    const flow = await pending.find(uid);
    if (
      !flow ||
      flow.consumed ||
      !req.headers.cookie
        ?.split(/;\s*/)
        .includes("lab_flow_" + uid + "=" + flow.binding)
    )
      return res
        .status(410)
        .type("text")
        .send("登录请求已过期，请返回应用重新登录。");
    const id = await session(req);
    if (!id) return res.redirect(303, origin + "/#/login?flow=" + uid);
    await pending.consume(uid);
    res.clearCookie("lab_flow_" + uid, {
      path: base + "/resume/" + uid,
      secure: true,
      httpOnly: true,
      sameSite: "lax",
    });
    if (flow.interaction)
      return res.redirect(
        303,
        base + "/interaction/" + encodeURIComponent(flow.interaction),
      );
    const entry = saml.providers.find(
      (p) => p.client.client_id === flow.client,
    );
    if (!entry) return denied(res, "应用的单点登录配置已变更。请从应用重新登录，或联系管理员检查接入配置。");
    return finishSaml(
      res,
      id,
      { ...entry, info: { extract: { request: { id: flow.request } } } },
      flow.relay,
    );
  });
  app.get(base + "/interaction/:uid", async (req, res) => {
    const i = await provider.interactionDetails(req, res);
    if (i.uid !== req.params.uid) return res.sendStatus(400);
    const id = await session(req);
    if (!id) return login(res, { interaction: i.uid });
    const clientId = i.params.client_id;
    const u = await account(clientId, { id });
    if (!u) {
      await log(clientId,id,String(i.params.scope).split(" ").includes("openid")?"oidc":"oauth2",false);
      return denied(res);
    }
    let result;
    if (i.prompt.name === "login") result = { login: { accountId: u.subject } };
    else if (
      i.prompt.name === "consent" &&
      i.session?.accountId === u.subject
    ) {
      const grant = new provider.Grant({ clientId, accountId: u.subject });
      grant.addOIDCScope(i.params.scope);
      result = { consent: { grantId: await grant.save() } };
    } else return denied(res, "当前登录身份与请求不匹配。请返回应用重新登录。");
    await provider.interactionFinished(req, res, result, {
      mergeWithLastSubmission: i.prompt.name === "consent",
    });
  });
  app.get(base + "/protocol/saml/descriptor", (_, res) =>
    res.type("application/xml").send(saml.metadata),
  );
  app.all(
    base + "/protocol/saml",
    express.urlencoded({ extended: false, limit: "64kb" }),
    async (req, res) => {
      if (!["GET", "POST"].includes(req.method)) return res.sendStatus(405);
      const input = req.method === "GET" ? req.query : req.body;
      const relay = input.RelayState ?? "";
      if (typeof relay !== "string" || relay.length > 2048)
        return res.sendStatus(400);
      const flow = await saml.parse(req);
      const id = await session(req);
      if (!id)
        return login(res, {
          client: flow.client.client_id,
          request: flow.info.extract.request.id,
          relay,
        });
      return finishSaml(res, id, flow, relay);
    },
  );
  async function finishSaml(res, id, flow, relay) {
    const user = await account(flow.client.client_id, { id });
    if (!user?.email) {
      await log(flow.client.client_id,id,"saml",false);
      return user ? denied(res, "此应用需要邮箱才能登录。请联系管理员核对账号邮箱及其共享设置。") : denied(res);
    }
    if (!(await remember(flow.info.extract.request.id)))
      return res.sendStatus(409);
    const { context } = await saml.sign(flow, user);
    await log(flow.client.client_id,id,"saml",true);
    const nonce = randomUUID();
    const url = flow.client.callback_url;
    res.set(
      "Content-Security-Policy",
      "default-src 'none'; form-action " +
        new URL(url).origin +
        "; script-src 'nonce-" +
        nonce +
        "'",
    );
    res
      .type("html")
      .send(
        '<meta charset="utf-8"><form method="post" action="' +
          escape(url) +
          '"><input type="hidden" name="SAMLResponse" value="' +
          escape(context) +
          '"><input type="hidden" name="RelayState" value="' +
          escape(relay) +
          '"><noscript><button>继续登录</button></noscript></form><script nonce="' +
          nonce +
          '">document.forms[0].submit()</script>',
      );
  }
  app.use(base, provider.callback());
  app.use((err, req, res, next) => {
    if (!res.headersSent) res.sendStatus(400);
    else next(err);
  });
  return app;
}
