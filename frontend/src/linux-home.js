import { esc, field } from "./ui.js";
export const HOME_TEMPLATE_FIELD = "linux_home_template";
export function sampleLinuxHome(value, username = "lab_member") {
  const s = String(value ?? "").trim();
  if (!s) return null;
  // The preview deliberately isn't a policy validator; the server applies
  // the authoritative allowlist and canonicalization to anything submitted.
  if (
    !s.startsWith("/") ||
    s === "/" ||
    /[\\\n\r\t]|(?:^|\/)\.\.?(?:\/|$)|\/\//.test(s)
  )
    return "";
  const canonical = s.replace(/\/$/, "").replace(/%u$/, "{username}");
  if (canonical.endsWith("/{username}")) {
    const base = canonical.slice(0, -"/{username}".length);
    return base && !/[{}%]/.test(base) ? base + "/" + username : "";
  }
  return /[{}%]/.test(canonical) ? "" : canonical + "/" + username;
}
export function homeTemplateControl(
  value,
  { inherit = null, server = false } = {},
) {
  const hint = server
    ? "留空使用全局配置；如果全局也留空，保留目录中的家目录。服务器设置优先。"
    : "留空保留目录中的家目录；新建账号默认 /home/{username}。";
  const label = server ? "Linux 家目录覆盖" : "全局 Linux 家目录";
  return (
    '<fieldset data-home-policy data-inherit="' +
    esc(inherit ?? "") +
    '"><legend>' +
    label +
    "</legend>" +
    field(HOME_TEMPLATE_FIELD, server ? "此服务器的目录模板" : "默认目录模板", {
      value: value ?? "",
      placeholder: server ? "继承全局设置" : "例如 /srv/lab-homes/{username}",
      help: hint + " 可填绝对目录，或以 /{username}（也可写作 /%u）结尾。",
      attrs:
        'maxlength="500" autocomplete="off" autocapitalize="none" spellcheck="false"',
    }) +
    '<p class="muted">只改变配置，不会自动搬迁已有家目录。</p><p class="note" role="status" data-home-preview></p></fieldset>'
  );
}
export function wireHomeTemplate(root) {
  const box = root.querySelector("[data-home-policy]");
  if (!box) return;
  const f = box.closest("form"),
    kind = f?.elements.kind,
    input = box.querySelector("input"),
    note = box.querySelector("[data-home-preview]");
  const update = () => {
    const enabled = !kind || kind.value === "server";
    box.hidden = !enabled;
    input.disabled = !enabled;
    if (!enabled) return;
    const val = input.value.trim(),
      fallback = box.dataset.inherit,
      example = sampleLinuxHome(val || fallback);
    if (!val && !fallback)
      note.textContent =
        "未指定覆盖；保留既有账号的目录设置。新建账号示例：/home/lab_member";
    else if (example)
      note.textContent = (val ? "配置示例：" : "继承全局配置示例：") + example;
    else note.textContent = "请输入绝对目录，或以 /{username} 结尾的模板。";
  };
  input.addEventListener("input", update);
  kind?.addEventListener("change", update);
  update();
}
