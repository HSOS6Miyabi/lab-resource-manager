// All artifacts of the private terminal client expire with its SSH handshake.
export function terminalStore() {
  const entries = new Map();
  function get(key) {
    const item = entries.get(key);
    if (item?.until > Date.now()) return item;
    entries.delete(key);
  }
  return class TerminalAdapter {
    constructor(model) {
      this.model = model;
    }
    key(id) {
      return this.model + ":" + id;
    }
    async upsert(id, data, seconds = 120) {
      const key = this.key(id);
      entries.delete(key);
      if (entries.size >= 8192) entries.delete(entries.keys().next().value);
      entries.set(key, {
        model: this.model,
        data: structuredClone(data),
        until: Date.now() + Math.min(seconds, 120) * 1000,
      });
    }
    async find(id) {
      return structuredClone(get(this.key(id))?.data);
    }
    lookup(field, value) {
      for (const [key, item] of entries) {
        if (item.model === this.model && item.data[field] === value && get(key))
          return structuredClone(item.data);
      }
    }
    async findByUid(uid) {
      return this.lookup("uid", uid);
    }
    async findByUserCode(code) {
      return this.lookup("userCode", code);
    }
    async consume(id) {
      const item = get(this.key(id));
      if (!item || item.data.consumed) throw Error("Expired terminal request");
      item.data.consumed = Math.floor(Date.now() / 1000);
    }
    async destroy(id) {
      entries.delete(this.key(id));
    }
    async revokeByGrantId(id) {
      for (const [key, item] of entries)
        if (item.data.grantId === id) entries.delete(key);
    }
  };
}
