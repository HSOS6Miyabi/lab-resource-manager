import { apiUrl } from "./app-location.js";
export const esc = (v) =>
  String(v ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
export const id = (v) => encodeURIComponent(String(v));
export const icons = {
  favorite: '<path d="m12 3 2.85 5.8 6.4.93-4.63 4.51 1.09 6.36L12 17.59 6.29 20.6l1.09-6.36-4.63-4.51 6.4-.93z"/>',
  filter: '<path d="M3 5h18l-7 8v5l-4 2v-7z"/>',
  refresh: '<path d="M20 11a8 8 0 1 0-2 6M20 4v7h-7"/>',
  search: '<circle cx="10" cy="10" r="6.5"/><path d="m15 15 6 6"/>',
  lab: '<path d="M9 3h6m-5 0v6l-5.5 8.5A2 2 0 0 0 6 21h12a2 2 0 0 0 1.6-3.3L14 9V3"/><path d="M7.5 15h9"/>',
  grid: '<rect x="3" y="3" width="7" height="7" rx="2"/><rect x="14" y="3" width="7" height="7" rx="2"/><rect x="3" y="14" width="7" height="7" rx="2"/><rect x="14" y="14" width="7" height="7" rx="2"/>',
  server:
    '<rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><path d="M6 6.5h1M6 17.5h1"/>',
  user: '<circle cx="12" cy="8" r="4"/><path d="M4 21v-2a8 8 0 0 1 16 0v2"/>',
  file: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8m-8 4h6"/>',
  check: '<path d="m5 12 4 4L19 6"/>',
  right: '<path d="m9 18 6-6-6-6"/>',
  settings:
    '<path d="M4 7h16M4 17h16"/><circle cx="9" cy="7" r="3" fill="currentColor"/><circle cx="15" cy="17" r="3" fill="currentColor"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="m11 12 8-8m-2 2 2 2"/>',
  arrow: '<path d="M4 12h16m-7-7 7 7-7 7"/>',
  logout: '<path d="M13 4H5v16h8m2-13 5 5-5 5m-6-5h11"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  menu: '<path d="M3 6h18M3 12h18M3 18h18"/>',
  terminal: '<rect x="2" y="4" width="20" height="16" rx="3"/><path d="m6 9 3 3-3 3m6 0h5"/>',
  external: '<path d="M14 3h7v7m0-7L10 14m0-9H5a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-5"/>',
  mail: '<rect x="2" y="4" width="20" height="16" rx="2"/><path d="m3 6 9 7 9-7"/>',
  users:
    '<circle cx="9" cy="8" r="3"/><path d="M2 20v-2a7 7 0 0 1 14 0v2M16 5a3 3 0 0 1 0 6m2 3a5 5 0 0 1 4 5"/>',
  close: '<path d="m6 6 12 12M18 6 6 18"/>',
  book: '<path d="M4 4h6a3 3 0 0 1 2 1 3 3 0 0 1 2-1h6v15h-6a3 3 0 0 0-2 1 3 3 0 0 0-2-1H4z"/><path d="M12 5v15"/>',
  shield:
    '<path d="m12 2 8 4v6q0 6-8 10-8-4-8-10V6z"/><path d="m8 12 3 3 5-6"/>',
};
export function icon(n, s = 20) {
  return (
    '<svg aria-hidden="true" width="' +
    s +
    '" height="' +
    s +
    '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">' +
    (icons[n] || icons.file) +
    "</svg>"
  );
}
export function button(action, title, cls = "secondary", attrs = "") {
  return (
    '<button type="button" class="' +
    cls +
    '" data-a="' +
    esc(action) +
    '" ' +
    attrs +
    ">" +
    title +
    "</button>"
  );
}
export function link(path, title, cls = "secondary") {
  return '<a href="#/' + path + '" class="' + cls + '">' + title + "</a>";
}
export function field(
  name,
  label,
  {
    fieldId = name,
    type = "text",
    value = "",
    required = false,
    help = "",
    attrs = "",
    options = [],
    placeholder = "",
  } = {},
) {
  const t =
    'id="f-' +
    esc(fieldId) +
    '" name="' +
    esc(name) +
    '" ' +
    (required ? "required " : "") +
    (placeholder ? 'placeholder="' + esc(placeholder) + '" ' : "") +
    (help ? 'aria-describedby="help-' + esc(fieldId) + '" ' : "") +
    attrs;
  const inp =
    type === "select"
      ? "<select " +
        t +
        ">" +
        options
          .map(
            (o) =>
              '<option value="' +
              esc(o[0]) +
              '"' +
              (String(o[0]) === String(value) ? " selected" : "") +
              ">" +
              esc(o[1]) +
              "</option>",
          )
          .join("") +
        "</select>"
      : type === "textarea"
        ? '<textarea rows="3" ' + t + ">" + esc(value) + "</textarea>"
        : '<input type="' +
          esc(type) +
          '" ' +
          t +
          ' value="' +
          esc(value) +
          '">';
  return (
    '<div class="field"><label for="f-' +
    esc(fieldId) +
    '">' +
    esc(label) +
    (required ? ' <span aria-hidden="true" class="star">*</span>' : "") +
    "</label>" +
    inp +
    (help
      ? '<small id="help-' + esc(fieldId) + '">' + esc(help) + "</small>"
      : "") +
    "</div>"
  );
}
export function form(name, inside, submit, extra = "", secondaryActions = "") {
  return (
    '<form data-f="' +
    esc(name) +
    '" ' +
    extra +
    ">" +
    inside +
    '<div class="form-error" role="alert" tabindex="-1" hidden></div><div class="form-actions"><button class="primary" type="submit" data-testid="submit-' +
    esc(name) +
    '">' +
    esc(submit) +
    "</button>" +
    secondaryActions +
    "</div></form>"
  );
}
export function heading(k, title, sub, act = "") {
  return (
    '<div class="page-head"><div><div class="eyebrow">' +
    esc(k) +
    "</div><h1>" +
    esc(title) +
    "</h1>" +
    (sub ? "<p>" + esc(sub) + "</p>" : "") +
    "</div>" +
    act +
    "</div>"
  );
}
export function empty(title, detail, ico = "file") {
  return (
    '<div class="empty"><span class="empty-icon">' +
    icon(ico, 26) +
    "</span><h3>" +
    esc(title) +
    "</h3><p>" +
    esc(detail) +
    "</p></div>"
  );
}
export function badge(status) {
  const m = {
    pending: ["待审批", "amber"],
    approved: ["已通过", "green"],
    rejected: ["未通过", "red"],
    active: ["已启用", "green"],
    disabled: ["已停用", "gray"],
    expired: ["已到期", "amber"],
  };
  const item = m[status] || [status || "未知", "gray"];
  return '<span class="badge ' + item[1] + '">' + esc(item[0]) + "</span>";
}
export const brand =
  '<span class="brand"><i>' +
  icon("lab", 23) +
  "</i><span>实验室资源中心 <small>LABSPACE</small></span></span>";
export const arr = (x) => (Array.isArray(x?.items) ? x.items : []);
export const checkedAttrs = (name, v) =>
  'data-k="' + esc(name) + '" data-v="' + esc(v) + '"';
export function picks(items, name, sel = []) {
  return items.length
    ? '<div class="picks">' +
        items
          .map(
            (o) =>
              '<label><input type="checkbox" name="' +
              esc(name) +
              '" value="' +
              esc(o.id) +
              '" ' +
              (sel.map(String).includes(String(o.id)) ? "checked" : "") +
              ">" +
              esc(o.name || o.label || o.username) +
              "</label>",
          )
          .join("") +
        "</div>"
    : '<p class="muted">暂无可选项</p>';
}
let timer;
export function flash(s) {
  const t = document.querySelector("#toast");
  t.textContent = s;
  t.classList.add("show");
  clearTimeout(timer);
  timer = setTimeout(() => t.classList.remove("show"), 4500);
}
export function failure(f, e) {
  const a = f.querySelector(".form-error");
  if (!a) return;
  a.hidden = false;
  a.textContent = e.message || "操作未完成，请稍后重试。";
  a.focus();
}
export async function api(path, opt = {}) {
  const isJson =
    opt.body != null &&
    !(opt.body instanceof Blob) &&
    !(opt.body instanceof FormData);
  const res = await fetch(apiUrl(path), {
    credentials: "same-origin",
    signal: opt.signal,
    method: opt.method || "GET",
    headers: {
      Accept: "application/json",
      ...(isJson ? { "Content-Type": "application/json" } : {}),
      ...(opt.headers || {}),
    },
    body: isJson ? JSON.stringify(opt.body) : (opt.body ?? undefined),
  });
  const ct = res.headers.get("content-type") || "";
  let data = ct.includes("json") ? await res.json() : null;
  if (!res.ok) {
    let e = new Error(
      data?.error?.message ||
        {
          401: "登录已失效或凭据无效。",
          403: "没有执行此操作的权限。",
          404: "此功能尚未开放。",
          409: "数据已变化，请刷新后重试。",
          429: "请求过于频繁，请稍后重试。",
        }[res.status] ||
        "服务暂时不可用，请稍后重试。",
    );
    e.status = res.status;
    e.code = data?.error?.code;
    const seconds = data?.error?.retry_after;
    if (e.code === "login_blocked" && Number.isSafeInteger(seconds) && seconds > 0) {
      const until = new Date(Date.now() + seconds * 1000).toLocaleTimeString("zh-CN", {hour12:false});
      e.message += "请在 " + until + " 后重试（约 " +
        (seconds < 60 ? seconds + " 秒" : Math.ceil(seconds / 60) + " 分钟") + "）。";
    }
    if (
      e.status === 403 &&
      e.code === "password_change_required" &&
      typeof window !== "undefined"
    ) window.dispatchEvent(new Event("lab:password-change-required"));
    throw e;
  }
  return data ?? {};
}
export function val(form) {
  return Object.fromEntries(new FormData(form));
}
export const levels = [
  ["", "请选择"],
  ["undergraduate", "本科生"],
  ["graduate", "研究生"],
  ["teacher", "教师"],
  ["contractor", "外包人员"],
  ["other", "其他"],
];
export const mailTypes = [
  ["new_application", "新账号申请"],
  ["application_approved", "账号审批通过"],
  ["application_rejected", "申请未通过"],
  ["renewal_requested", "延期申请"],
  ["renewal_approved", "延期已通过"],
  ["expiry_reminder", "到期提醒"],
  ["email_verification", "邮箱验证"],
  ["password_reset", "密码重置"],
];

export function safeUrl(s) {
  try {
    const u = new URL(s);
    return ["https:", "http:"].includes(u.protocol) &&
      !u.username &&
      !u.password
      ? u.href
      : null;
  } catch {
    return null;
  }
}
