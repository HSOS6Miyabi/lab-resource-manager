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
    '<div class="app-section-title"><h2>应用目录</h2><p class="muted">选择“接入配置”编辑应用的登录方式和回调地址。</p></div>' +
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
  const root = d.querySelector("[data-app-connection]");
  const status = await api("/admin/sso/apps/" + id(resourceId) + "/status", {
    headers: { "Cache-Control": "no-cache" },
  }).catch(() => null);
  if (!d.open || !root.isConnected) return;
  if (status) void editConnection(root, resourceId, status);
  else root.innerHTML = connection(status);
  paintResourceTokenRaw(d.querySelector("[data-resource-token=app]"), status);
}
async function editConnection(root, resourceId, status) {
  const request = async (action, fields = {}) => {
    const res = await fetch("/realms/lab/manage/" + id(resourceId), {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action, ...fields }),
    });
    const data = await res.json().catch(() => null);
    if (!res.ok || !data)
      throw new Error(
        data?.error || "无法访问身份服务，请确认管理员登录状态后重试",
      );
    return data;
  };
  let saved;
  try {
    saved = await request("read");
  } catch {
    root.innerHTML = connection(status);
    root.insertAdjacentHTML(
      "beforeend",
      '<p role="alert">暂时无法打开编辑器。请检查身份服务连接后重新打开。</p>',
    );
    return;
  }
  if (!root.isConnected) return;
  const record = status.imported_client;
  const copy = (field, label = "复制") =>
    '<button type="button" class="secondary" data-copy="' +
    field +
    '">' +
    label +
    "</button>";
  root.innerHTML = `
 <form class="client-editor" autocomplete="off">
 <div class="app-summary wide"><strong>单点登录</strong><span class="app-state"></span></div>
 <label>接入协议<select name="protocol"><option value="oidc">OpenID Connect / OAuth 2.0</option><option value="saml">SAML 2.0</option></select></label>
 <label>登录状态<select name="enabled"><option value="yes">启用</option><option value="no">停用</option></select></label>
 <div><label for="client-id">客户端 ID</label><div class="client-line"><input id="client-id" name="client_id" required maxlength="512" spellcheck="false">${copy("client_id")}</div></div>
 <label data-oidc>客户端认证方式<select name="method"><option value="client_secret_basic">HTTP Basic（client_secret_basic）</option><option value="client_secret_post">请求正文（client_secret_post）</option></select></label>
 <div class="wide" data-oidc><label for="client-secret">客户端密钥</label>
 <div class="client-line"><input id="client-secret" type="password" name="secret" autocomplete="new-password" maxlength="512" minlength="32" spellcheck="false"><button type="button" class="secondary" data-generate>生成新密钥</button>${copy("secret", "复制密钥")}</div></div>
 <div class="wide"><label for="client-callbacks"></label><div class="client-line"><textarea id="client-callbacks" name="callbacks" required rows="2" spellcheck="false"></textarea>${copy("callbacks")}</div></div>
 <div class="wide form-actions"><button class="primary" type="submit">保存并生效</button><button type="button" class="secondary" data-reset>还原修改</button><span role="status"></span></div>
 <p class="muted wide">修改 ID、密钥或回调地址后，请同步更新应用端配置。</p>
 <div class="wide app-guide"><strong>身份服务公共参数</strong><div data-info></div></div>
 </form>`;
  const form = root.querySelector("form"),
    fields = form.elements,
    message = form.querySelector('[role="status"]');
  const state = form.querySelector(".app-state");
  const links = {};
  function protocol() {
    const saml = fields.protocol.value === "saml";
    form.querySelectorAll("[data-oidc]").forEach((el) => (el.hidden = saml));
    fields.secret.disabled = saml;
    fields.secret.required = !saml && !saved.secret_configured;
    form.querySelector('[for="client-id"]').textContent = saml
      ? "服务提供方实体 ID（Entity ID）"
      : "客户端 ID";
    form.querySelector('[for="client-callbacks"]').textContent = saml
      ? "断言接收地址（ACS）"
      : "回调地址（每行一个 HTTPS 地址）";
    const issuer = saved.issuer;
    links.issuer = issuer;
    links.metadata =
      issuer +
      (saml
        ? "/protocol/saml/descriptor"
        : "/.well-known/openid-configuration");
    links.login =
      issuer + (saml ? "/protocol/saml" : "/protocol/openid-connect/auth");
    form.querySelector("[data-info]").innerHTML = [
      ["issuer", saml ? "身份提供方实体 ID" : "签发者"],
      ["metadata", saml ? "SAML 元数据" : "OIDC 发现文档"],
      ["login", saml ? "单点登录地址" : "授权端点"],
    ]
      .map(
        ([k, title]) =>
          '<div class="app-endpoint"><span>' +
          title +
          '</span><div class="client-line"><textarea class="public-copy-textbox" readonly rows="2" spellcheck="false" autocomplete="off" aria-label="' +
          esc(title) +
          '">' +
          esc(links[k]) +
          "</textarea>" +
          copy(k) +
          "</div></div>",
      )
      .join("");
  }
  function reset() {
    state.textContent = !status.active
      ? "应用已停用"
      : saved.enabled
        ? "已加载"
        : saved.client_id
          ? "已停用"
          : record
            ? "仅有登记记录"
            : "尚未接入";
    state.classList.toggle("is-loaded", status.active && saved.enabled);
    fields.protocol.value = saved.protocol || record?.protocol || "oidc";
    fields.enabled.value =
      saved.enabled || (!saved.client_id && !record) ? "yes" : "no";
    fields.client_id.value = saved.client_id || record?.client_id || "";
    fields.callbacks.value =
      saved.callbacks?.join("\n") || record?.callback_url || "";
    fields.method.value = saved.method || "client_secret_basic";
    fields.secret.value = "";
    fields.secret.placeholder = saved.secret_configured
      ? "已配置，留空保留原密钥"
      : "填写至少 32 个字符，或生成新密钥";
    message.textContent = "";
    protocol();
  }
  reset();
  fields.protocol.onchange = protocol;
  form.querySelector("[data-reset]").onclick = reset;
  form.querySelector("[data-generate]").onclick = () => {
    fields.secret.value = Array.from(
      crypto.getRandomValues(new Uint8Array(32)),
      (v) => v.toString(16).padStart(2, "0"),
    ).join("");
    message.textContent = "新密钥已生成，保存后生效";
  };
  form.addEventListener("click", async (e) => {
    const key = e.target.closest("[data-copy]")?.dataset.copy;
    if (!key) return;
    try {
      let value = links[key] ?? fields.namedItem(key)?.value;
      if (key === "secret" && !value && saved.secret_configured)
        value = (await request("copy", { revision: saved.revision })).secret;
      if (!value) {
        message.textContent = "请先填写内容";
        return;
      }
      await navigator.clipboard.writeText(value);
      message.textContent = key === "secret" ? "已复制密钥" : "已复制";
    } catch {
      message.textContent = "复制失败，请检查剪贴板权限或重新打开配置";
    }
  });
  form.onsubmit = async (e) => {
    e.preventDefault();
    e.stopPropagation();
    const data = {
      revision: saved.revision,
      protocol: fields.protocol.value,
      enabled: fields.enabled.value === "yes",
      client_id: fields.client_id.value.trim(),
      callbacks: fields.callbacks.value
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean),
      secret: fields.secret.disabled ? "" : fields.secret.value,
      method: fields.method.value,
    };
    form.inert = true;
    message.textContent = "正在保存…";
    try {
      saved = await request("save", data);
      reset();
      message.textContent = "已保存，身份服务已更新";
    } catch (err) {
      message.textContent = err.message;
    } finally {
      form.inert = false;
    }
  };
}
