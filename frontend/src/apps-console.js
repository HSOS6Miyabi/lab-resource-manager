import { api, button, esc, field, form, heading, id } from "./ui.js";
import { allItems, displayGrid } from "./grid.js";
import { apiUrl } from "./app-location.js";
import "./apps-console.css";
import { clientEditor } from "./client-editor.js";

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

function receipts(status) {
  if (
    !status ||
    !Array.isArray(status.registration_receipts) ||
    typeof status.gate_issued !== "boolean"
  )
    return "无法读取接入记录；请刷新后重试。";
  const records = status.registration_receipts.flatMap((r) => {
    const p = protocols.find(([code]) => code === r.protocol);
    return p && typeof r.registered === "boolean"
      ? [p[1] + (r.registered ? " 已代建" : " 代建待确认")]
      : [];
  });
  if (status.imported_client) records.unshift(status.imported_client.imported === false ? "已注册到 Keycloak" : "已从群晖 SSO Server 导入");
  return (
    (records.length
      ? records.join("；")
      : "当前身份提供方暂无代建记录（手工导入不在此列）") +
    "。权限检查令牌" +
    (status.gate_issued ? "已签发" : "尚未签发") +
    "。"
  );
}

function setupGuide(protocol, broker) {
  const base =
    typeof broker?.issuer === "string" ? broker.issuer.replace(/\/$/, "") : "";
  const issuer = base
    ? '<div class="app-endpoint"><span>身份提供方（Issuer）</span><code>' +
      esc(base) +
      "</code></div>"
    : "";
  const endpoint = (label, path) =>
    base
      ? '<div class="app-endpoint"><span>' +
        esc(label) +
        "</span><code>" +
        esc(base + path) +
        "</code></div>"
      : "";
  const steps = (xs) =>
    "<ol>" + xs.map((x) => "<li>" + x + "</li>").join("") + "</ol>";
  const openidConfig = endpoint(
    "OIDC 发现文档",
    "/.well-known/openid-configuration",
  );
  if (protocol === "ldap")
    return (
      "<h3>已有 LDAP 目录怎么接？</h3>" +
      steps([
        "在 Keycloak 的「User federation」中添加 LDAP；使用受信任的 LDAPS 或 StartTLS，配置只读目录账号和用户搜索范围。",
        "在身份提供方测试连接，用测试账号验证属性映射和登录。再让应用通过 OIDC 或 SAML 接入这个身份提供方。",
        "这不是给旧应用的 LDAP 服务端点。只接受 LDAP bind 的应用不能在这里注册；门户不会下发通用绑定凭据。",
      ])
    );
  if (protocol === "saml")
    return (
      "<h3>配置 SAML 单点登录</h3>" +
      steps([
        "从应用的 SP 元数据复制精确的 ACS、Entity ID 和签名公认证书，仅填写公认证书。",
        "将生成的客户端配置导入 Keycloak，或使用已启用的代建。在应用端导入并校验对应 realm 的 IdP 元数据与签名证书。",
        "从应用发起登录，核对签名、有效期、受众和目标。使用签名断言中的 lab_subject 与应用权限检查对接。",
      ]) +
      endpoint(
        "Keycloak 的 IdP 元数据（仅适用于 Keycloak realm）",
        "/protocol/saml/descriptor",
      )
    );
  if (protocol === "oauth2")
    return (
      "<h3>配置 API 授权</h3>" +
      steps([
        "填入客户端实际接收授权码的精确回调地址；使用授权码流程和 PKCE S256，不申请 openid scope。",
        "将导出的配置导入 Keycloak，或使用代建。客户端密钥仅放在应用服务端，不能嵌入网页或移动端。",
        "资源服务器通过受信任的令牌自省端点检查 active、受众和权限。纯 OAuth 不返回 ID token，也不能把 access token 当登录凭据。",
      ]) +
      issuer +
      openidConfig
    );
  return (
    "<h3>配置应用登录</h3>" +
    steps([
      "从应用的登录设置复制精确的回调地址（含路径），不要填门户自己的回调或通配符。",
      "将客户端配置导入 Keycloak，或使用代建。在应用端填写 Issuer、客户端 ID 和密钥，使用带 openid scope 的授权码流程和 PKCE S256。",
      "应用端验证 ID token 的签名、颁发方、受众、有效期与 nonce，再用已验证的 issuer 和 sub 检查资源权限。",
    ]) +
    issuer +
    openidConfig
  );
}

export async function openAppSetup(resourceId, originButton, modal) {
  const row = originButton
    .closest("lab-data-grid")
    ?.rows?.find((v) => String(v.id) === String(resourceId));
  let broker = null;
  // The writable outputs still require backend-level, per-resource authorisation.
  const d = modal(
    row?.name ? row.name + " · 接入配置" : "应用身份接入",
    '<div class="app-setup"><section class="app-guide" data-imported-client hidden></section><details class="app-progress"><summary>查看接入记录</summary><p data-app-receipts>正在查询…</p>' +
      "<p>可在应用端分别验证已授权和未授权账号的访问权限。</p></details>" +
      form(
        "app-sso-export",
        '<input type="hidden" name="id" value="' +
          esc(resourceId) +
          '">' +
          field("protocol", "接入协议", {
            type: "select",
            options: protocols.map(([code, label]) => [code, label]),
          }) +
          "<div data-app-inputs>" +
          field("callback_url", "精确回调地址", {
            type: "url",
            required: true,
            placeholder: "https://app.example.edu/auth/callback",
          }) +
          "<div data-app-saml hidden>" +
          field("entity_id", "SAML 实体标识", {
            placeholder: "https://app.example.edu/saml",
          }) +
          field("sp_certificate", "服务提供方签名公认证书（PEM）", {
            type: "textarea",
            help: "只填写 SP 公认证书，不要提供私钥。",
          }) +
          "</div></div>",
        "生成注册配置",
      ) +
      '<section data-guide class="app-guide" aria-live="polite"></section>' +
      '<details class="app-grant"><summary>授权检查与令牌</summary><p>先在用户或用户组管理中授予应用，再在应用服务端对受保护的请求进行检查。登录成功不等于获准使用。</p>' +
      '<div class="app-endpoint"><span>应用服务端请求（令牌只保存在服务端）</span><code>POST ' +
      esc(apiUrl("/sso/grants/check")) +
      "</code></div>" +
      "<p>携带仅限本应用的 Bearer 令牌，提交已验证身份的 issuer 和 subject。只有返回 200 且 allowed 为 true 才放行；拒绝或超时均不放行。</p>" +
      button(
        "app-gate-confirm",
        "生成或轮换权限检查令牌",
        "secondary",
        'data-id="' + esc(resourceId) + '"',
      ) +
      "</details></div>",
  );
  const f = d.querySelector("form"),
    p = f.elements.protocol,
    inputs = f.querySelector("[data-app-inputs]"),
    saml = f.querySelector("[data-app-saml]"),
    actions = f.querySelector(".form-actions"),
    cb = f.elements.callback_url;
  const update = () => {
    const ldap = p.value === "ldap",
      isSaml = p.value === "saml";
    inputs.hidden = actions.hidden = ldap;
    cb.disabled = ldap;
    cb.placeholder = isSaml
      ? "https://app.example.edu/saml/acs"
      : "https://app.example.edu/auth/callback";
    cb.labels[0].firstChild.textContent = isSaml
      ? "精确回调地址（SAML ACS）"
      : "精确回调地址";
    saml.hidden = !isSaml;
    saml.querySelectorAll("input, textarea").forEach((el) => {
      el.disabled = !isSaml;
      el.required = isSaml;
    });
    d.querySelector("[data-guide]").innerHTML = setupGuide(p.value, broker);
    d.querySelector(".app-grant").hidden = ldap;
    for (const el of actions.querySelectorAll("button")) el.disabled = ldap;
  };
  p.addEventListener("change", update);
  f.addEventListener("submit", (e) => {
    if (p.value === "ldap") {
      e.preventDefault();
      e.stopPropagation();
    }
  });
  update();
  // A grid refresh may replace the clicked row while requests are in flight. Show the
  // wizard immediately; update this particular form only if it is still open.
  const [settings, status] = await Promise.all([
    api("/admin/sso/broker").catch(() => null),
    api("/admin/sso/apps/" + id(resourceId) + "/status").catch(() => null),
  ]);
  if (!f.isConnected || !d.open) return;
  broker = settings;
  d.querySelector("[data-app-receipts]").textContent = receipts(status);
  const client = status?.imported_client;
  if (client) {
    const info = d.querySelector("[data-imported-client]");
    void clientEditor(info, resourceId, client, updated => {
      cb.value = updated.callbacks[0];
      if (updated.protocol === "saml") f.elements.entity_id.value = updated.client_id;
    });
    p.value = client.protocol;
    cb.value = client.callback_url;
    if (client.protocol === "saml") f.elements.entity_id.value = client.client_id;
    const create = document.createElement("details");
    create.innerHTML = "<summary>另建客户端配置</summary>";
    f.before(create);
    create.append(f, d.querySelector("[data-guide]"));
  }
  if (!client && status?.client_management && row?.active !== false)
    actions.insertAdjacentHTML("beforeend",
      '<button type="submit" class="secondary" data-intent="managed">创建并管理客户端</button>');
  else if (broker?.enabled && !status?.client_management)
    actions.insertAdjacentHTML(
      "beforeend",
      '<button type="submit" class="secondary" data-intent="register">直接注册到 Keycloak</button>',
    );
  update();
}
