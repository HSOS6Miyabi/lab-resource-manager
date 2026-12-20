import { get } from "node:http";
import { Pool } from "pg";
import { readFileSync } from "node:fs";
import { createPrivateKey } from "node:crypto";
import { storage } from "./store.js";
import { federation } from "./saml.js";
import { server } from "./server.js";

const read = (name) => readFileSync("/run/provider/" + name, "utf8").trim();
const issuer = process.env.LAB_ISSUER;
const origin = new URL(issuer).origin;
const clients = JSON.parse(read("clients.json"));
const db = new Pool({
  host: "/run/postgresql",
  database: process.env.PGDATABASE,
  user: "lab_provider",
  password: read("database"),
  max: 8,
  statement_timeout: 5000,
});
const saml = federation(
  issuer,
  read("saml.key"),
  read("saml.crt"),
  clients.filter((c) => c.protocol === "saml"),
);
const jwk = {
  ...createPrivateKey(read("oidc.key")).export({ format: "jwk" }),
  kid: read("kid"),
  alg: "RS256",
  use: "sig",
};
async function session(req) {
  const cookie = req.headers.cookie
    ?.split(/;\s*/)
    .find((v) => v.startsWith("lab_session="));
  if (!cookie) return;
  return new Promise((resolve, reject) => {
    const call = get(
      "http://web:8080/api/v1/me",
      {
        headers: { cookie, host: new URL(origin).host },
        signal: AbortSignal.timeout(5000),
      },
      (response) => {
        if (response.statusCode !== 200) {
          response.resume();
          resolve();
          return;
        }
        let body = "";
        response.setEncoding("utf8");
        response.on("data", (part) => (body += part));
        response.on("error", reject);
        response.on("end", () => {
          try {
            resolve(JSON.parse(body).id);
          } catch (err) {
            reject(err);
          }
        });
      },
    );
    call.on("error", reject);
  });
}
async function account(client, { id, sub }) {
  const registration = clients.find((c) => c.client_id === client);
  if (!registration) return;
  const result = await db.query(
    `select subject,username,real_name,email,email_verified,uid_number
    from provider_accounts where resource_id=$1 and issuer=$2 and client_id=$3
    and (user_id=$4 or subject=$5)`,
    [registration.resource_id, issuer, client, id, sub],
  );
  if (result.rowCount === 1) return result.rows[0];
}
async function remember(id) {
  const result = await db.query(
    `insert into provider_state(model,id,body,expires)
    values('SAMLRequest',$1,'{}',now()+interval '11 minutes') on conflict do nothing`,
    [id],
  );
  return result.rowCount === 1;
}
await db.query("select 1 from provider_accounts,provider_state limit 0");
setInterval(
  () =>
    db
      .query("delete from provider_state where expires<now()")
      .catch(() => console.error("Provider storage unavailable")),
  60000,
).unref();
const app = server({
  issuer,
  clients,
  jwk,
  cookieKey: read("cookies"),
  adapter: storage(db),
  account,
  session,
  saml,
  remember,
});
const inventory = JSON.stringify(
  clients.map((c) => ({
    resource_id: c.resource_id,
    client_id: c.client_id,
    protocol: c.protocol,
    issuer,
    callbacks:
      c.protocol === "saml"
        ? [c.callback_url]
        : c.callbacks || [c.callback_url],
    secret_configured: c.protocol === "oidc" && Boolean(c.secret),
  })),
);
async function publishInventory() {
  try {
    await db.query(
      `INSERT INTO sso_provider_inventory(singleton,reported_at,clients)
      VALUES(true,now(),$1::jsonb) ON CONFLICT(singleton) DO UPDATE SET
      reported_at=excluded.reported_at,clients=excluded.clients`,
      [inventory],
    );
  } catch {
    console.error("Unable to publish application inventory");
  }
}
app.listen(8080, () => {
  void publishInventory();
  setInterval(publishInventory, 30000).unref();
});
