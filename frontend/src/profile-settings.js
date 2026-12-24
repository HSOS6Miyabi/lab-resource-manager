import { avatarControls } from "./avatar.js";
import { keyPanel } from "./api-keys.js";
import { profilePasskeys } from "./passkeys.js";
import { esc, field, form, heading, icon } from "./ui.js";
import { isGlobalAdmin, roleLabel } from "./roles.js";

const profileSections = [
  ["details", "个人资料", "user", "修改真实姓名和 Linux 登录 Shell。"],
  ["avatar", "头像", "user", "选择要显示的个人头像。"],
  ["email", "邮箱", "mail", "更换用于找回密码和接收通知的邮箱。"],
  ["password", "登录密码", "shield", "更新资源中心的登录密码。"],
  ["passkeys", "通行密钥", "key", "管理用于登录资源中心的通行密钥。"],
  ["api-keys", "个人 API 密钥", "key", "为自动化工具选择权限，有效期最长 90 天。"],
  ["ssh", "SSH 公钥", "key", "管理你用于登录已授权服务器的 SSH 公钥。"],
];

function section(key, content) {
  const [, label, glyph, copy] = profileSections.find(([id]) => id === key);
  return `<section class="card profile-panel" aria-labelledby="profile-${key}">
<header class="profile-panel-head"><span class="profile-panel-icon">${icon(glyph, 19)}</span><div>
<h2 id="profile-${key}" tabindex="-1">${label}</h2><p>${copy}</p></div></header>${content}</section>`;
}

export function accountProfileLink(u, selected) {
  const name = u.real_name || u.username;
  return `<a class="identity profile-entry" href="#/profile" aria-label="${esc(name)}，打开个人设置" title="${esc(name)} · ${esc(u.username)}"${selected ? ' aria-current="page"' : ""}>
<span class="monogram" aria-hidden="true">${esc(name.slice(0, 1))}</span>
<div><strong>${esc(name)}</strong><small>${esc(u.username)}</small></div>
</a>`;
}

export function profileSettings(u) {
  const {
    email,
    email_verified,
    enrollment_year,
    department_name,
    department_id,
    expires_on,
    real_name,
    student_number,
    uid_number,
    username,
  } = u;
  const name = real_name || username;
  const facts = [
    [
      "所属部门",
      isGlobalAdmin(u)
        ? "不归属部门"
        : department_name ||
          (department_id ? "部门 " + department_id : "未分配"),
    ],
    ["学号", student_number],
    ["入学年份", enrollment_year],
    ["数字 UID", uid_number],
    ["账号有效至", expires_on === null ? "不限期" : (expires_on ?? "未提供")],
  ]
    .map(
      ([label, value]) =>
        `<div><dt>${label}</dt><dd>${esc(value ?? "未填写")}</dd></div>`,
    )
    .join("");

  const details = form(
    "profile",
    field("real_name", "真实姓名", {
      required: true,
      value: real_name,
      attrs: 'autocomplete="name"',
    }) +
      field("shell", "登录 Shell", {
        value: u.shell || u.login_shell,
        help: "未设置时使用管理员的全局默认 Shell。",
        placeholder: "使用默认设置",
      }),
    "保存资料",
  );
  const emailChange =
    '<p class="profile-current-email"><span>当前邮箱</span><strong>' +
    esc(email || "未填写") +
    "</strong></p>" +
    (email
      ? '<p class="muted profile-email-status">' +
        (email_verified
          ? "已验证，可用此邮箱登录。"
          : u.contact_email_verified
            ? "管理员已验证此联系邮箱。多个账号共用该地址，请使用用户名登录。"
            : "尚未验证。可在下方填入同一个邮箱，重新发送验证邮件。") +
        "</p>"
      : "") +
    form(
      "change-email",
      field("new_email", "要验证的邮箱", {
        required: true,
        type: "email",
        attrs: 'autocomplete="email"',
      }),
      "发送验证邮件",
    );
  const password = form(
    "password",
    field("current_password", "当前密码", {
      required: true,
      type: "password",
      attrs: 'autocomplete="current-password"',
    }) +
      field("new_password", "新密码", {
        required: true,
        type: "password",
        attrs: 'autocomplete="new-password" minlength="12"',
      }),
    "更新密码",
  );
  const ssh =
    '<div id="profile-ssh-list" class="profile-keys" aria-live="polite"><p class="muted">正在读取已保存公钥…</p></div>' +
    form(
      "add-key",
      field("label", "公钥名称", {
        required: true,
        placeholder: "例如：个人笔记本",
      }) +
        field("public_key", "SSH 公钥内容", {
          required: true,
          type: "textarea",
          help: "以 ssh-ed25519 等公钥前缀开头；不要粘贴私钥。",
        }),
      "添加公钥",
    );
  return (
    heading(
      "PREFERENCES",
      "个人设置",
      "管理你的账号资料、联系方式与登录安全。",
    ) +
    `<div class="profile-settings"><section class="card profile-overview" aria-label="账号概况">
      <div class="profile-account">
        <span class="monogram profile-avatar" aria-hidden="true" data-profile-avatar>${esc(name.slice(0, 1))}</span>
        <div class="profile-account-name"><h2>${esc(name)}</h2><p>用户名：${esc(username)}</p></div>
        <span class="tag">${esc(roleLabel(u))}</span>
      </div><dl class="profile-overview-facts">${facts}</dl>
      <nav class="profile-shortcuts" aria-label="个人设置快速定位">${profileSections
        .map(
          ([key, title]) =>
            `<button type="button" class="secondary" data-profile-section="profile-${key}">${title}</button>`,
        )
        .join("")}</nav>
    </section><div class="profile-columns"><div class="profile-stack">
      ${section("details", details)}
      ${section("avatar", avatarControls)}
      ${section("email", emailChange)}
    </div><div class="profile-stack">
      ${section("password", password)}
      ${section("passkeys", profilePasskeys())}
      ${section("ssh", ssh)}
      ${section("api-keys", keyPanel(u))}
    </div></div></div>`
  );
}
