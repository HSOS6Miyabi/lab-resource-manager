import { api, button, esc, field, heading, id } from "./ui.js";
import { allItems, displayGrid } from "./grid.js";
import { apiUrl } from "./app-location.js";
import { paintResourceTokenRaw, resourceTokenPanel } from "./resource-token-ui.js";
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
    '<div class="app-section-title"><h2>应用目录</h2><p class="muted">选择“接入配置”查看或设置应用的登录方式。</p></div>' +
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

function grantStatus(status) {
  if (typeof status?.gate_issued !== "boolean")
    return "无法读取令牌状态；请打开页面重试。";
  return "权限检查令牌" + (status.gate_issued ? "已签发" : "尚未签发") +
    "。这不表示应用已配置完成或能够登录。";
}

function setupGuide(protocol, settings) {
  const issuer = settings?.enabled && typeof settings.issuer === "string"
    ? '<div class="app-endpoint"><span>门户当前 OIDC 签发者（供参考）</span><code>' +
      esc(settings.issuer) + "</code></div>" : "";
  const steps = (heading, items) =>
    "<h3>" + heading + "</h3><ol>" + items.map((x) => "<li>" + x + "</li>").join("") + "</ol>";
  if (protocol === "ldap")
    return steps("已有 LDAP 目录怎么接？", [
      "在所用身份提供方配置 LDAP 目录联邦。用受信 CA 校验 LDAPS 或 StartTLS，并限制目录账号和用户搜索范围。",
      "用测试账号核对登录和属性映射；再按应用实际支持的 OIDC 或 SAML 手工接入。",
      "门户不为第三方签发目录绑定账号；仅接受 LDAP bind 的应用不能在这里登记。",
    ]);
  if (protocol === "saml")
    return steps("配置 SAML 单点登录", [
      "在支持 SAML 的外部身份提供方登记应用的精确 ACS、SP Entity ID 和签名公证书；不要提交私钥。",
      "由应用从可信来源读取外部 IdP 元数据和公钥。门户不是 SAML 身份提供方，也不直接接受 SAML 登录。",
      "从应用发起登录并验证签名、请求关联、受众、接收地址与时限。只使用从已验证断言取得、与门户已绑定的稳定身份做门禁检查；若与门户 OIDC 身份不同，需先明确映射。",
    ]);
  if (protocol === "oauth2")
    return steps("配置 API 授权", [
      "到可信授权服务手工登记精确回调地址、应用凭据和权限。使用授权码与 S256 PKCE，不申请 openid scope。",
      "资源服务端依据该提供方的可信端点验证令牌、受众和权限；客户端密钥不放浏览器。",
      "纯 OAuth 2.0 不是登录协议。不要把 access token 当成 ID token 或未经验证的用户身份。",
    ]);
  return steps("配置应用登录", [
    "在受信任的 OIDC 提供方手工登记应用。使用应用自己的精确回调地址，不使用门户回调或通配符。",
    "在应用服务端配置该提供方的签发者、独立客户端 ID 和密钥；使用授权码、openid scope 和 S256 PKCE。",
    "验证 ID token 的签名、签发者、受众、有效期与 nonce，然后使用已验证的 issuer 和 sub 检查本系统的应用权限。",
  ]) + issuer;
}

export async function openAppSetup(resourceId, originButton, modal) {
  const row = originButton
    .closest("lab-data-grid")
    ?.rows?.find((v) => String(v.id) === String(resourceId));
  let settings = null;
  const d = modal(
    row?.name ? row.name + " · 接入配置" : "应用身份接入",
    '<div class="app-setup"><p class="muted">在外部身份提供方登记应用；本门户只管理资源授权，不创建或修改外部客户端。</p>' +
      field("protocol", "接入协议", {
        type: "select",
        options: protocols.map(([code, label]) => [code, label]),
      }) +
      '<section data-guide class="app-guide" aria-live="polite"></section>' +
      '<details class="app-progress"><summary>查看接入记录</summary><p data-app-receipts>正在查询…</p>' +
      "<p>请在应用端分别验证已授权、未授权、已撤权的账号。</p></details>" +
      '<details class="app-grant"><summary>授权检查与令牌</summary><p>先在用户或用户组管理中授予应用，再在应用服务端对受保护的请求进行检查。登录成功不等于获准使用。</p>' +
      '<div class="app-endpoint"><span>应用服务端请求（令牌只保存在服务端）</span><code>POST ' +
      esc(apiUrl("/sso/grants/check")) +
      "</code></div>" +
      "<p>携带仅限本应用的 Bearer 令牌，提交已验证身份的 issuer 和 subject。只有返回 200 且 allowed 为 true 才放行；拒绝或超时均不放行。</p>" +
      resourceTokenPanel("app", resourceId) +
      "</details></div>",
  );
  const p = d.querySelector('select[name="protocol"]');
  const guide = d.querySelector("[data-guide]");
  const grant = d.querySelector(".app-grant");
  const update = () => {
    guide.innerHTML = setupGuide(p.value, settings);
    grant.hidden = p.value === "ldap";
  };
  p.addEventListener("change", update);
  update();
  const [provider, status] = await Promise.all([
    api("/admin/sso/config").catch(() => null),
    api("/admin/sso/apps/" + id(resourceId) + "/status", {
      headers: { "Cache-Control": "no-cache" },
    }).catch(() => null),
  ]);
  if (!p.isConnected || !d.open) return;
  settings = provider;
  d.querySelector("[data-app-receipts]").textContent = grantStatus(status);
  paintResourceTokenRaw(d.querySelector("[data-resource-token=app]"), status);
  update();
}
