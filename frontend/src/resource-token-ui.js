import { api, button, esc, field, form } from "./ui.js";

const kinds = {
  host: {
    label: "主机接入令牌",
    category: "服务器 / PAM",
    target: "目标服务器的 PAM 接入配置",
    impact: "在目标服务器更新前，新连接的认证或授权检查可能中断。",
    status: (id) => "/admin/resources/" + id + "/host-token",
    issue: (id) => "/admin/resources/" + id + "/host-token",
    configured: "configured",
  },
  app: {
    label: "应用权限检查令牌",
    category: "应用",
    target: "目标应用服务端的令牌配置",
    impact: "在应用端更新前，授权检查会拒绝使用旧令牌的请求。",
    status: (id) => "/admin/sso/apps/" + id + "/status",
    issue: (id) => "/admin/sso/apps/" + id + "/gate-token",
    configured: "gate_issued",
  },
};
const plans = new WeakMap();
function scope(kind, id) {
  id = Number(id);
  if (!Object.hasOwn(kinds, kind) || !Number.isSafeInteger(id) || id <= 0)
    throw Error("无法识别此资源。");
  return { kind, id, info: kinds[kind] };
}
export function resourceTokenPanel(kind, id) {
  const s = scope(kind, id);
  return '<section class="stack" data-resource-token="' + s.kind + '" data-resource-id="' + s.id +
    '" aria-label="' + s.info.label + '"><p role="status">正在读取令牌配置…</p></section>';
}
function statusValue(kind, id, raw) {
  const s = scope(kind, id);
  const configured = raw?.[s.info.configured];
  if (typeof configured !== "boolean" || typeof raw?.active !== "boolean" ||
      typeof raw?.name !== "string" || !raw.name.trim() ||
      (configured ? (typeof raw.version !== "string" || !raw.version.trim()) : raw.version !== null))
    throw Error("无法读取令牌配置。");
  return { ...s, configured, active: raw.active, name: raw.name, version: raw.version };
}
export async function readResourceToken(kind, id) {
  const s = scope(kind, id);
  return statusValue(kind, id, await api(s.info.status(s.id), {
    headers: { "Cache-Control": "no-cache" },
  }));
}
export function paintResourceToken(panel, status) {
  if (!panel?.isConnected) return;
  if (!status) {
    panel.innerHTML = '<p class="muted" role="status">无法读取令牌配置，请重新打开详情后再试。</p>';
    return;
  }
  if (!status.active) {
    panel.innerHTML = '<p class="muted" role="status">资源已停用，不能签发令牌。</p>';
    return;
  }
  const { configured, info } = status;
  panel.innerHTML = '<p role="status">' + info.label + '：<strong>' +
    (configured ? "已配置" : "未配置") + "</strong></p>" +
    button("resource-token-confirm", (configured ? "更换" : "生成") + info.label, "secondary",
      'data-id="' + status.id + '" data-token-configured="' + configured + '"');
}
export function paintResourceTokenRaw(panel, raw) {
  if (!panel?.isConnected) return;
  try { paintResourceToken(panel, statusValue(panel.dataset.resourceToken, panel.dataset.resourceId, raw)); }
  catch { paintResourceToken(panel, null); }
}
export async function refreshResourceToken(panel) {
  if (!panel?.isConnected) return;
  const path = location.hash;
  try {
    const status = await readResourceToken(panel.dataset.resourceToken, panel.dataset.resourceId);
    if (location.hash === path) paintResourceToken(panel, status);
  } catch {
    if (location.hash === path) paintResourceToken(panel, null);
  }
}
export function openResourceTokenConfirmation(modal, status) {
  const { name, info, configured } = status;
  const action = (configured ? "更换" : "生成") + info.label;
  const d = modal("确认" + action, form("resource-token-issue",
    '<p>资源：<strong>' + esc(name) + '</strong>（' + info.category + '）</p>' +
    (configured
      ? '<p><strong>旧令牌会立即失效。</strong>请先准备更新' + info.target + '。' +
        info.impact + '</p>' +
        field("confirm_name", "完整资源名称", { required: true, attrs: 'autocomplete="off" spellcheck="false"',
          help: "请准确输入上方显示的完整名称。关闭或取消不会更换令牌。" })
      : "<p>此资源目前没有令牌。</p>") +
    '<p>新令牌仅本次显示，请在关闭前妥善保存，不要分享给无关人员。</p>',
    "确认" + action));
  const f = d.querySelector('[data-f="resource-token-issue"]');
  plans.set(f, status);
  if (configured) {
    const input = f.elements.confirm_name;
    const submit = f.querySelector('[type="submit"]');
    const sync = () => { submit.disabled = Boolean(f.dataset.busy) || input.value !== name; };
    input.addEventListener("input", sync);
    sync();
  }
  return d;
}
export function resourceTokenPlan(form) {
  const s = plans.get(form);
  if (!s || !s.active) throw Error("令牌配置已变化，请重新打开资源详情。");
  if (s.configured && form.elements.confirm_name?.value !== s.name)
    throw Error("请准确输入完整资源名称，再确认更换。");
  return s;
}
export async function issueResourceToken(s) {
  const data = await api(s.info.issue(s.id), {
    method: "POST",
    headers: { "Cache-Control": "no-store" },
    body: s.configured ? { confirm_name: s.name, expected_version: s.version } : {},
  });
  if (Number(data.resource_id) !== s.id || typeof data.token !== "string" || !data.token.trim())
    throw Error("没有收到可确认的签发结果。");
  return data.token;
}
export function clearResourceTokenSecret(root) {
  root?.querySelectorAll("[data-resource-secret]").forEach((input) => { input.value = ""; });
}
export function showResourceToken(modal, s, token) {
  const d = modal(s.info.label + "，仅本次显示",
    "<p>请把新令牌安全配置到" + s.info.target + "，关闭后不能再次查看。</p>" +
    field("resource_token", s.info.label, {
      attrs: 'readonly autocomplete="off" spellcheck="false" data-copy-value data-resource-secret',
    }) + button("copy-visible-value", "复制令牌", "secondary"));
  d.querySelector("[data-resource-secret]").value = token;
  return d;
}
export function showResourceTokenFailure(modal, s, error) {
  let message = "签发结果尚未确认。不要立即重试，请核对目标端，本页只重新读取配置状态。";
  if (error?.code === "resource_token_confirmation_required")
    message = "资源名称或确认已变化，本次未签发。请重新核对资源名称。";
  else if (error?.code === "resource_token_state_changed")
    message = "配置已变化，本次未签发。请核对当前状态后手动重新操作。";
  else if (error?.status === 401 || error?.status === 403 || error?.status === 404)
    message = "当前会话或资源无权签发令牌，本次没有签发。";
  const d = modal("未能确认令牌签发",
    '<p class="form-error" role="alert">' + message + '</p>' + resourceTokenPanel(s.kind, s.id));
  void refreshResourceToken(d.querySelector("[data-resource-token]"));
  return d;
}
