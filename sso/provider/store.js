import { AsyncLocalStorage } from "node:async_hooks";

export const accessContext = new AsyncLocalStorage();

export function storage(db) {
  return class Adapter {
    constructor(model) {
      this.model = model;
    }
    async upsert(id, data, ttl) {
      if (this.model === "AuthorizationCode" && accessContext.getStore()) {
        data = { ...data, loginOrigin: accessContext.getStore().request };
      }
      await db.query(
        `insert into provider_state(model,id,body,expires)
        values($1,$2,$3,now()+$4*interval '1 second')
        on conflict(model,id) do update set body=excluded.body,expires=excluded.expires`,
        [this.model, id, data, ttl],
      );
    }
    async lookup(key, value) {
      const { rows } = await db.query(
        `select body,consumed from provider_state
        where model=$1 and ${key}=$2 and expires>now()`,
        [this.model, value],
      );
      if (!rows.length) return;
      const { body, consumed } = rows[0];
      if (this.model === "AuthorizationCode") {
        const context = accessContext.getStore();
        if (context) context.browser = body.loginOrigin;
        delete body.loginOrigin;
      }
      if (consumed) body.consumed = Math.floor(consumed.getTime() / 1000);
      return body;
    }
    find(id) {
      return this.lookup("id", id);
    }
    findByUid(uid) {
      return this.lookup("body->>'uid'", uid);
    }
    findByUserCode(code) {
      return this.lookup("body->>'userCode'", code);
    }
    async consume(id) {
      const result = await db.query(
        "update provider_state set consumed=now() where model=$1 and id=$2 and consumed is null",
        [this.model, id],
      );
      if (result.rowCount !== 1) throw Error("Already consumed");
    }
    async destroy(id) {
      await db.query("delete from provider_state where model=$1 and id=$2", [
        this.model,
        id,
      ]);
    }
    async revokeByGrantId(id) {
      await db.query("delete from provider_state where body->>'grantId'=$1", [
        id,
      ]);
    }
  };
}
