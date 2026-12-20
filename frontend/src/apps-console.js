import { api, button, esc, heading, id } from "./ui.js";
import { allItems, displayGrid } from "./grid.js";
import { apiUrl } from "./app-location.js";
import {
  paintResourceTokenRaw,
  resourceTokenPanel,
} from "./resource-token-ui.js";
import "./apps-console.css";

const protocols = [
  ["oidc", "OpenID Connect（OIDC）", "让用户登录应用"],
  ["oauth2", "OAuth 2.0", "授权应用调用 API"],
  ["saml", "SAML 2.0", "对接支持 SAML 的应用"],
  ["ldap", "LDAP 目录联邦", "用现有目录账号登录"],
];

export async function appsPage(user) {
  const scope = {
    defaultId: user.preferred_department_id,
    items: await allItems("/admin/departments"),
  };
  return (
    heading(
      "APPLICATIONS",
      "应用管理",
      "为外部应用配置接入方式、所属部门和访问说明。",
      button("app-record", "＋ 新建应用", "primary"),
    ) +
    '<section class="card app-library" aria-label="应用目录">' +
    '<div class="app-section-title"><h2>应用目录</h2><p class="muted">选择“接入配置”查看应用的登录方式和回调地址。</p></div>' +
    displayGrid("apps", scope) +
    "</section>" +
    '<section class="card app-library"><h2>我该选哪种协议？</h2><dl class="app-protocols">' +
    protocols
      .map(
        ([, label, summary]) =>
          "<div><dt>" + esc(label) + "</dt><dd>" + esc(summary) + "</dd></div>",
      )
      .join("") +
    '</dl><p class="muted">LDAP 在身份提供方中配置，不会为每个应用签发目录绑定账号。</p></section>'
  );
}

function connection(status) {
  if (!status)
    return '<p role="alert">无法读取应用配置，请重新打开此窗口。</p>';
  const client = status.provider_client;
  const record = status.imported_client;
  const current = status.provider_current;
  const c = client || record;
  const conflict =
    client &&
    (!record ||
      ["client_id", "issuer", "protocol"].some((k) => client[k] !== record[k]));
  const state = !status.active
    ? "应用已停用"
    : !current
      ? "身份服务状态待确认"
      : !client
        ? record
          ? "仅有登记记录"
          : "尚未接入"
        : conflict
          ? "登记信息不一致"
          : "已加载";
  const protocol =
    protocols.find(([key]) => key === c?.protocol)?.[1] || c?.protocol;
  const detail = (label, value) =>
    '<div class="app-endpoint"><span>' +
    esc(label) +
    "</span><code>" +
    esc(value) +
    "</code></div>";
  const saml = c?.protocol === "saml";
  const callbacks = client?.callbacks || (record ? [record.callback_url] : []);
  const time = status.reported_at
    ? new Date(status.reported_at).toLocaleString("zh-CN", { hour12: false })
    : "";
  const ok = current && client && !conflict && status.active;
  return (
    '<div class="app-summary"><strong>' +
    esc(protocol || "单点登录") +
    '</strong><span class="app-state ' +
    (ok ? "is-loaded" : "") +
    '">' +
    state +
    "</span></div>" +
    (!status.active
      ? "<p>应用已停用，用户暂时无法登录。</p>"
      : !current
        ? "<p>未收到身份服务的最新报告，以下为上次保存的配置。</p>"
        : !client
          ? "<p>当前身份服务未加载此应用。</p>"
          : conflict
            ? "<p>身份服务加载的配置与门户登记信息不符，请核对客户端和签发者。</p>"
            : "") +
    (c
      ? '<div class="app-config-values">' +
        detail(saml ? "服务提供方实体 ID" : "客户端 ID", c.client_id) +
        detail(saml ? "身份提供方实体 ID" : "签发者", c.issuer) +
        callbacks
          .map((v) => detail(saml ? "断言接收地址（ACS）" : "回调地址", v))
          .join("") +
        (client
          ? detail(
              saml ? "SAML 元数据" : "OIDC 发现文档",
              c.issuer +
                (saml
                  ? "/protocol/saml/descriptor"
                  : "/.well-known/openid-configuration"),
            )
          : "") +
        (client && !saml
          ? detail("客户端密钥", client.secret_configured ? "已配置" : "未配置")
          : "") +
        "</div>"
      : "") +
    (time ? '<p class="muted">身份服务上次报告时间 ' + esc(time) + "</p>" : "")
  );
}

export async function openAppSetup(resourceId, originButton, modal) {
  const row = originButton
    .closest("lab-data-grid")
    ?.rows?.find((v) => String(v.id) === String(resourceId));
  const d = modal(
    row?.name ? row.name + " · 接入配置" : "应用身份接入",
    '<div class="app-setup"><section data-app-connection aria-live="polite">正在读取接入配置…</section>' +
      '<details class="app-grant"><summary>授权检查与令牌</summary>' +
      "<p>仅在应用服务器需要单独调用权限检查接口时生成令牌。使用资源中心单点登录时，无需额外签发。</p>" +
      '<div class="app-endpoint"><span>应用服务器接口</span><code>POST ' +
      esc(apiUrl("/sso/grants/check")) +
      "</code></div>" +
      "<p>使用本应用的 Bearer 令牌，提交已验证的 issuer 和 subject。仅当接口返回 200 且 allowed 为 true 时放行。</p>" +
      resourceTokenPanel("app", resourceId) +
      "</details></div>",
  );
  const status = await api("/admin/sso/apps/" + id(resourceId) + "/status", {
    headers: { "Cache-Control": "no-cache" },
  }).catch(() => null);
  if (!d.open) return;
  d.querySelector("[data-app-connection]").innerHTML = connection(status);
  paintResourceTokenRaw(d.querySelector("[data-resource-token=app]"), status);
}
