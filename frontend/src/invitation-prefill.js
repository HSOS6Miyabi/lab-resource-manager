// Invitation authority always comes from the server-issued token. The fragment
// below contains optional *editable* form suggestions and is never an API body.
const keys = {
  lab_id: (v) => /^[1-9]\d{0,14}$/.test(v),
  student_level: (v) => ["undergraduate","graduate","teacher","contractor","other"].includes(v),
  enrollment_year: (v) => /^[1-9]\d{3}$/.test(v),
  expires_on: (v) => {
    if (v === "unlimited") return true;
    if (!/^[1-9]\d{3}-\d{2}-\d{2}$/.test(v)) return false;
    const parsed = new Date(v + "T00:00:00Z");
    return Number.isFinite(+parsed) && parsed.toISOString().slice(0, 10) === v;
  },
};
const prefix = "pf_";
export function appendPrefill(url, suggestions = {}) {
  const out = new URL(url);
  if (!/^#apply=[0-9a-f]{64}$/.test(out.hash)) throw Error("邀请链接无效。");
  const args = new URLSearchParams(out.hash.slice(1));
  for (const [k, validate] of Object.entries(keys)) {
    const v = suggestions[k];
    if (typeof v === "string" && validate(v)) args.set(prefix + k, v);
  }
  out.hash = args.toString();
  return out;
}
export function parsePrefill(fragment) {
  if (fragment.length > 1024) return {};
  const args = new URLSearchParams(fragment.replace(/^#/, ""));
  const out = {};
  for (const [k, validate] of Object.entries(keys)) {
    const list = args.getAll(prefix + k);
    if (list.length === 1 && validate(list[0]))
      out[k] = k === "expires_on" && list[0] === "unlimited" ? null : list[0];
  }
  return out;
}
export function allowedPrefill(values, labs) {
  const out = { ...values };
  if (!labs.some((l) => l.active !== false && String(l.id) === out.lab_id))
    delete out.lab_id;
  return out;
}
