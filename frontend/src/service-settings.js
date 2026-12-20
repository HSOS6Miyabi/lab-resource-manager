import { api, esc, field, form, button, arr } from "./ui.js";
import { sambaSidPanel } from "./samba-sid.js";
import "./posix-id-cursors.js";

const mailLabels = {
  new_application: "收到新账号申请",
  approval: "账号审批通过",
  decline: "申请未通过",
  renewal: "延期申请和结果",
  expiry: "账号到期提醒",
  email_verification: "邮箱验证",
  password_reset: "密码重置",
  include_initial_password: "在新账号开通邮件中包含初始密码",
};
export async function settingsForm(tab) {
  if (tab === "mail") {
    const [m, ns] = await Promise.all([
      api("/admin/settings/smtp"),
      api("/admin/settings/notifications"),
    ]);
    const s = m.smtp || m,
      n = ns.notifications || ns;
    return (
      '<div class="stack"><section><h3>SMTP 发件设置</h3>' +
      form(
        "smtp",
        '<div class="cols">' +
          field("host", "SMTP 主机", { value: s.host, required: true }) +
          field("port", "端口", {
            type: "number",
            value: s.port || 587,
            required: true,
            attrs: 'min="1" max="65535"',
          }) +
          field("mode", "连接加密", {
            type: "select",
            value: s.mode || "starttls",
            options: [
              ["starttls", "STARTTLS"],
              ["tls", "TLS"],
              ["local_capture", "本地测试收件箱"],
            ],
          }) +
          field("from", "发件地址", {
            type: "email",
            value: s.from,
            required: true,
          }) +
          "</div>" +
          field("username", "SMTP 用户名", {
            value: s.username,
            attrs: 'autocomplete="off"',
          }) +
          field("password", "SMTP 密码", {
            type: "password",
            help: "留空以保留原凭据。",
            attrs: 'autocomplete="new-password"',
          }),
        "保存 SMTP",
      ) +
      form(
        "smtp-test",
        field("to", "测试收件地址", {
          type: "email",
          required: true,
          help: "只向所填地址发送一封测试邮件。",
        }),
        "发送测试邮件",
      ) +
      '</section><section><hr class="divider"><h3>发送哪些通知</h3>' +
      form(
        "notifications",
        '<div class="picks">' +
          Object.entries(mailLabels)
            .map(
              ([k, l]) =>
                '<label><input type="checkbox" name="' +
                k +
                '" ' +
                (n[k] ? "checked" : "") +
                ">" +
                l +
                "</label>",
            )
            .join("") +
          '</div><p class="muted">初始密码只用于首次审批通过邮件；不包含在延期或迁移邮件中。</p>',
        "保存通知规则",
      ) +
      "</section></div>"
    );
  }
  const v = await api("/admin/settings/storage"),
    s = v.storage || v;
  return form(
    "storage",
    field("kind", "存储方式", {
      type: "select",
      value: s.kind || "local",
      options: [
        ["local", "本地目录"],
        ["s3", "S3 兼容存储"],
      ],
    }) +
      '<div data-storage="local">' +
      field("root", "本地存储目录", {
        value: s.root,
        help: "使用部署允许的持久化数据目录。",
      }) +
      '</div><div data-storage="s3"><div class="cols">' +
      field("endpoint", "S3 兼容端点", {
        type: "url",
        value: s.endpoint,
        placeholder: "https://storage.example.edu",
      }) +
      field("bucket", "存储桶", { value: s.bucket }) +
      field("region", "区域", { value: s.region || "us-east-1" }) +
      field("access_key", "访问密钥 ID", {
        value: s.access_key,
        attrs: 'autocomplete="off"',
      }) +
      "</div>" +
      field("secret_key", "秘密访问密钥", {
        type: "password",
        attrs: 'autocomplete="new-password"',
        help: "不回显已保存的凭据，留空保留匹配的原凭据。",
      }) +
      '<div class="picks"><label><input type="checkbox" name="path_style" ' +
      (s.path_style !== false ? "checked" : "") +
      '>路径式访问</label><label><input type="checkbox" name="allow_http" ' +
      (s.allow_http ? "checked" : "") +
      ">允许内网 HTTP</label></div></div>",
    "保存存储设置",
    "",
    button("storage-test", "测试已保存的配置", "secondary"),
  );
}
export async function identityForm() {
  const [samba, oidc] = await Promise.all([
    sambaSidPanel(),
    oidcSettings().catch((error) =>
      '<p class="form-error" role="alert">未取得统一登录配置：' +
      esc(error.message) + "</p>"
    ),
  ]);
  return '<div class="stack">' + samba + '<hr class="divider">' +
    '<lab-posix-id-cursors></lab-posix-id-cursors><hr class="divider">' + oidc + "</div>";
}
// A migration inventory is not a sign-off for switching authentication or removing the old service.
export function legacySsoMigrationPanel(result) {
  if (result?.detected !== true) {
    return result?.detected === false && result.status === "not_detected"
      ? '<p class="muted" data-legacy-sso-help>未检测到旧登录记录，不等于未安装旧服务。来源未核实前，请先核对部署记录并保留旧服务。</p>'
      : "";
  }
  const c = result.counts;
  const valid = c && [
    c.identities, c.clients, c.linked_replacement_identities,
    c.registered_replacement_clients, c.unmatched_identities, c.unmatched_clients,
  ].every((count) => Number.isSafeInteger(count) && count >= 0);
  const safe = result.status === "removal_ready" &&
    result.data_verified === true && result.removal_ready === true &&
    Array.isArray(result.blockers) && result.blockers.length === 0 && valid &&
    c.identities === c.linked_replacement_identities &&
    c.clients === c.registered_replacement_clients &&
    c.unmatched_identities === 0 && c.unmatched_clients === 0;
  const states = {
    awaiting_inventory: "已发现旧单点登录记录。请从已确认的旧服务导出完整的身份和客户端清单，核对来源和数量。门户自身和基础设施客户端也应保留在清单。核验完成前请保留旧服务。",
    needs_replacement: "请验证替代登录和应用接入。若仍有未映射的客户端，请逐项复核。门户自身和基础设施客户端也应保留在清单，不要为匹配数量删项。核验完成前请保留旧服务。",
    blocked: "旧单点登录迁移未通过核验，请保留原服务。",
  };
  return '<hr class="divider"><section data-legacy-sso-migration aria-labelledby="legacy-sso-title">' +
    '<h3 id="legacy-sso-title">旧单点登录迁移</h3>' +
    (safe
      ? '<p class="notice" role="status" data-legacy-uninstall-ready>迁移与替代接入已通过核验。可由管理员按维护流程卸载旧 Keycloak 服务；本系统不会自动卸载。</p>'
      : '<p class="muted" role="status">' +
        (Object.hasOwn(states, result.status) ? states[result.status] : "尚未取得可卸载确认，请保留原服务。") +
        " 请勿卸载。</p>") +
    (valid
      ? '<p class="muted">替代身份已匹配 ' + c.linked_replacement_identities + " / " + c.identities +
        "；应用已匹配 " + c.registered_replacement_clients + " / " + c.clients + "。</p>"
      : "") +
    "</section>";
}

async function oidcSettings() {
  const [s, map, migration] = await Promise.all([
    api("/admin/sso/config"),
    api("/admin/sso/links"),
    api("/admin/sso/legacy-migration").catch(() => null),
  ]);
  const rows = arr(map);
  const callbacks = [
    ...new Set(
      [
        s.redirect_uri,
        ...(Array.isArray(s.redirect_uris) ? s.redirect_uris : []),
      ].filter((v) => typeof v === "string" && v),
    ),
  ];
  return (
    '<div class="stack"><section><h3>OpenID Connect 登录</h3><p class="muted">使用受信任的身份提供方；外部身份按主体标识绑定，不按邮箱自动合并。</p>' +
    form(
      "oidc-config",
      field("issuer", "签发者地址（Issuer）", {
        type: "url",
        value: s.issuer,
      }) +
        field("client_id", "客户端 ID", { value: s.client_id }) +
        field("client_secret", "客户端密钥", {
          type: "password",
          attrs: 'autocomplete="new-password"',
          placeholder: s.client_secret_set ? "已配置，留空保留原密钥" : "尚未配置",
          help: "留空保留已配置的密钥。",
        }) +
        '<label class="switch"><input type="checkbox" name="enabled" ' +
        (s.enabled ? "checked" : "") +
        ">启用统一登录入口</label>",
      "保存认证配置",
    ) +
    (callbacks.length
      ? field("oidc_callback_urls", "精确回调地址", {
          type: "textarea",
          value: callbacks.join("\n"),
          attrs: 'readonly spellcheck="false"',
          help: "逐条登记到身份提供方。不同站点的回调互不替用。",
        }) + button("copy-oidc-callbacks", "复制回调地址", "secondary")
      : "") +
    "</section>" +
    legacySsoMigrationPanel(migration) +
    '<hr class="divider"><section><h3>身份绑定</h3>' +
    form(
      "oidc-link",
      field("user_id", "本地用户编号", {
        type: "number",
        required: true,
        attrs: 'min="1"',
      }) + field("subject", "身份提供方的主体标识（sub）", { required: true }),
      "绑定身份",
    ) +
    rows
      .map(
        (r) =>
          '<div class="listitem"><div class="listtext"><strong>' +
          esc(r.subject) +
          "</strong><p>用户 " +
          esc(r.user_id) +
          "</p></div>" +
          button(
            "unlink-oidc",
            "解除绑定",
            "danger",
            'data-id="' + esc(r.id) + '"',
          ) +
          "</div>",
      )
      .join("") +
    "</section></div>"
  );
}
export const notificationKeys = Object.keys(mailLabels);
export function wireStorage(root) {
  const s = root.querySelector("form[data-f=storage]");
  if (!s) return;
  const update = () => {
    const which = s.elements.kind.value;
    s.querySelectorAll("[data-storage]").forEach((x) => {
      x.hidden = x.dataset.storage !== which;
      x.querySelectorAll("input,select,textarea").forEach(
        (i) => (i.disabled = x.hidden),
      );
    });
  };
  update();
  s.elements.kind.onchange = update;
}
