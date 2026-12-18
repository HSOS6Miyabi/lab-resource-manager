import {
  api,
  arr,
  esc,
  brand,
  field,
  form,
  heading,
  icon,
  link,
  button,
  empty,
  badge,
  levels,
  id,
} from "./ui.js";
import { avatarControls } from "./avatar.js";
import { displayGrid, allItems } from "./grid.js";
import {
  adminRoutes,
  canVisitAdmin,
  isDepartmentAdmin,
  roleLabel,
} from "./roles.js";
export const currentUser = (x) => x?.user ?? x;
export const names = {
  setup: "系统初始化",
  login: "登录",
  apply: "申请账号",
  forgot: "找回密码",
  reset: "重置密码",
  "verify-email": "验证邮箱",
  resources: "我的资源",
  history: "申请记录",
  renew: "申请延期",
  profile: "个人设置",
  "admin/applications": "申请审批",
  "admin/invitations": "邀请链接",
  "admin/users": "用户管理",
  "admin/groups": "用户组",
  "admin/resources": "资源管理",
  "admin/labs": "课题组",
  "admin/departments": "部门管理",
  "admin/settings": "系统设置",
  "admin/audit": "审计日志",
  "admin/directory": "目录迁移",
};
export const navs = [
  ["resources", "grid"],
  ["history", "clock"],
  ["renew", "file"],
  ["profile", "user"],
];

export function shell(u, path, body) {
  const visibleRoutes = adminRoutes.filter(
    ([p]) => p !== "admin/invitations" && canVisitAdmin(u, p),
  );
  const nav = (ls) =>
    ls
      .map(
        ([k, i]) =>
          '<a href="#/' +
          k +
          '" class="navlink ' +
          (path === k ? "active" : "") +
          '" ' +
          (path === k ? 'aria-current="page"' : "") +
          ">" +
          icon(i, 17) +
          esc(names[k]) +
          "</a>",
      )
      .join("");
  return (
    '<div class="frame"><aside id="sidebar" class="rail" aria-label="主导航">' +
    brand +
    '<nav><div class="navlabel">我的工作台</div>' +
    nav(navs) +
    (visibleRoutes.length
      ? '<div class="navlabel">' +
        (isDepartmentAdmin(u) ? "部门管理空间" : "管理空间") +
        "</div>" +
        nav(visibleRoutes)
      : "") +
    '</nav><div class="rail-foot"><div class="identity"><span class="monogram">' +
    esc((u?.real_name || u?.username || "U").slice(0, 1)) +
    "</span><div><strong>" +
    esc(u.real_name || u.username) +
    "</strong><small>" +
    esc(u.username) +
    "</small></div></div>" +
    button("logout", icon("logout", 16) + "退出登录", "ghost") +
    '</div></aside><button class="scrim" aria-label="关闭导航" data-a="close-menu"></button><div class="workmain"><header class="subbar"><div class="row">' +
    button(
      "menu",
      icon("menu", 17),
      "secondary menu-toggle",
      'aria-controls="sidebar" aria-expanded="false" aria-label="打开主导航"',
    ) +
    "<span>资源中心 / " +
    esc(names[path] || "工作台") +
    '</span></div><span class="tag">' +
    esc(roleLabel(u) + (u.department_name ? " · " + u.department_name : "")) +
    '</span></header><main class="mainpage" id="main" tabindex="-1">' +
    body +
    "</main></div></div>"
  );
}
function authShell(body, focus = "统一身份 · 资源授权") {
  return (
    '<header class="topbar">' +
    brand +
    '<span class="tag">实验室资源中心</span></header><main class="auth-wrap" id="main" tabindex="-1"><section class="hero" aria-label="实验室门户"><div class="eyebrow">LAB OPERATIONS / 01</div><div><h2>实验资源，<br>一处访问。</h2><p>从账号申请到资源开通，用自己的身份连接研究所需的服务器与应用。</p></div><div class="orbit" aria-hidden="true"><i></i><b></b></div><sig>' +
    esc(focus) +
    '</sig></section><section class="auth-card">' +
    body +
    "</section></main>"
  );
}
export function requestFields(labs, v = {}) {
  return (
    '<div class="cols">' +
    field("real_name", "真实姓名", {
      required: true,
      value: v.real_name,
      attrs: 'autocomplete="name" maxlength="100"',
    }) +
    field("email", "邮箱", {
      type: "email",
      required: true,
      value: v.email,
      attrs: 'autocomplete="email" maxlength="254"',
    }) +
    field("lab_id", "所在课题组", {
      type: "select",
      required: true,
      value: v.lab_id,
      options: [
        ["", "请选择课题组"],
        ...labs
          .filter(
            (l) => l.active !== false || String(l.id) === String(v.lab_id),
          )
          .map((l) => [l.id, l.name]),
      ],
    }) +
    field("student_level", "学生类别", {
      type: "select",
      required: true,
      value: v.student_level,
      options: levels,
    }) +
    field("student_number", "学号", {
      value: v.student_number,
      attrs: 'maxlength="80" autocomplete="off"',
    }) +
    field("enrollment_year", "入学年份", {
      value: v.enrollment_year,
      attrs: 'inputmode="numeric" pattern="[0-9]{4}" maxlength="4"',
      placeholder: "四位年份",
    }) +
    "</div>" +
    field("expires_on", "预计使用时长", {
      type: "date",
      required: true,
      value: v.expires_on,
      help: "请填写合理的预计使用截止日期，通常为项目结题日期。",
    }) +
    field("reason", "申请理由", {
      required: true,
      type: "textarea",
      value: v.reason,
      help: "请说明你需要用服务器做什么，以及为什么需要用到所选日期。",
      attrs: 'maxlength="3000"',
    })
  );
}
export async function authPage(path, token) {
  if (path === "setup")
    return authShell(
      heading(
        "FIRST RUN",
        "初始化工作空间",
        "创建第一位管理员，仅在首次启动时设置。",
      ) +
        form(
          "setup",
          field("bootstrap_token", "初始化令牌", {
            required: true,
            type: "password",
          }) +
            field("real_name", "管理员姓名", { required: true }) +
            field("username", "管理员用户名", {
              required: true,
              attrs: 'autocomplete="username"',
            }) +
            field("email", "管理员邮箱", { type: "email", required: true }) +
            field("password", "管理员密码", {
              type: "password",
              required: true,
              attrs: 'autocomplete="new-password" minlength="12"',
            }),
          "创建工作空间",
        ),
    );
  if (path === "apply") {
    const closed = (msg) =>
      authShell(
        heading("INVITATION", "需要有效的邀请链接", msg) +
          link("login", "返回登录", "secondary"),
      );
    if (!/^[0-9a-f]{64}$/.test(token || ""))
      return closed("请从管理员发给你的原始邀请链接打开申请。");
    let entry;
    try {
      entry = await api("/public/invitations/resolve", {
        method: "POST",
        body: { token },
      });
    } catch (e) {
      if ([400, 401, 403, 404, 409, 410].includes(e.status))
        return closed("此链接已失效、已撤销或不可用。请联系管理员获取新链接。");
      return closed("暂时无法验证邀请。请稍后重新打开管理员发给你的链接。");
    }
    const labs = entry.labs || [];
    return authShell(
      heading("MEMBERSHIP", "申请账号", "请填写资料，提交后由管理员审批。") +
        (entry.department_name
          ? '<p class="notice">受邀部门：' + esc(entry.department_name) + "</p>"
          : "") +
        (!labs.length
          ? '<p class="notice">暂无可选课题组，请联系发出邀请的管理员。</p>'
          : form("apply", requestFields(labs), "提交申请")) +
        '<div class="auth-foot">' +
        link("login", "返回登录", "ghost") +
        "</div>",
    );
  }
  if ((path === "reset" || path === "verify-email") && !token)
    return authShell(
      heading("LINK", "链接不可用", "请重新从邮件中打开原始链接。") +
        link("login", "返回登录", "secondary"),
    );
  if (path === "forgot")
    return authShell(
      heading(
        "ACCOUNT RECOVERY",
        "找回密码",
        "输入账号的已验证邮箱。若账号符合条件，将收到一次性重置链接。",
      ) +
        form(
          "forgot",
          field("email", "已验证邮箱", {
            required: true,
            type: "email",
            attrs: 'autocomplete="email"',
          }),
          "发送重置链接",
        ) +
        link("login", "返回登录", "ghost"),
    );
  if (path === "reset")
    return authShell(
      heading(
        "ACCOUNT RECOVERY",
        "设置新密码",
        "提交后，旧的重置链接将失效。",
      ) +
        form(
          "reset",

          field("new_password", "新密码", {
            required: true,
            type: "password",
            attrs: 'autocomplete="new-password" minlength="12"',
          }),
          "重置密码",
        ),
    );
  if (path === "verify-email")
    return authShell(
      heading("EMAIL VERIFY", "验证邮箱", "确认后将验证此邮箱。") +
        form("verify", "", "确认验证邮箱"),
    );
  return authShell(
    heading("MEMBER ACCESS", "登录资源中心", "使用实验室账号查看已授权资源。") +
      form(
        "login",
        field("username", "用户名", {
          required: true,
          attrs:
            'autocomplete="username" autocapitalize="none" spellcheck="false"',
        }) +
          field("password", "密码", {
            type: "password",
            required: true,
            attrs: 'autocomplete="current-password"',
          }),
        "登录",
      ) +
      '<div class="auth-foot">' +
      link("forgot", "忘记密码", "ghost") +
      "</div>",
  );
}
const statusName = {
  pending: "待审批",
  approved: "已通过",
  rejected: "未通过",
};
export function histItem(h) {
  h = {
    ...h.snapshot,
    ...h,
    created_at: h.submitted_at || h.created_at,
    rejection_reason: h.decision_reason || h.rejection_reason,
  };
  return (
    '<article class="listitem"><div class="listtext"><h3>' +
    esc(
      h.kind === "renewal" || h.type === "renewal" ? "账号延期" : "账号申请",
    ) +
    " " +
    badge(h.status) +
    "</h3><p>" +
    esc(h.real_name) +
    " · " +
    esc(h.created_at ?? "") +
    '</p><details><summary class="summary">查看当时填写的内容</summary><p>申请邮箱：' +
    esc(h.email) +
    "</p><p>学号：" +
    esc(h.student_number || "未填写") +
    " · 入学年份：" +
    esc(h.enrollment_year || "未填写") +
    "</p><p>课题组：" +
    esc(h.lab_name || "—") +
    " · 学生类别：" +
    esc(
      h.student_level === "graduate"
        ? "研究生"
        : h.student_level === "undergraduate"
          ? "本科生"
          : "—",
    ) +
    "</p><p>预计使用时长：" +
    esc(h.expires_on) +
    '</p><p class="pre">申请理由：' +
    esc(h.reason) +
    "</p>" +
    (h.review_reason || h.rejection_reason
      ? '<p class="pre">审批意见：' +
        esc(h.review_reason || h.rejection_reason) +
        "</p>"
      : "") +
    "</details></div></article>"
  );
}
export async function memberPage(path, u) {
  if (path === "renew") {
    const [l, h] = await Promise.all([
      allItems("/me/labs").then((items) => ({ items })),
      api("/me/applications?page=1&page_size=1&sort=id&order=desc"),
    ]);
    const last =
      arr(h).sort((a, b) => Number(b.id) - Number(a.id))[0]?.snapshot || {};
    return (
      heading(
        "MEMBERSHIP",
        "申请延期",
        "按最新情况编辑，提交后不会覆盖原申请。",
      ) +
      '<div class="card">' +
      form(
        "renew",
        requestFields(arr(l), {
          ...last,
          ...Object.fromEntries(Object.entries(u).filter(([, v]) => v != null)),
          reason: "",
        }),
        "提交延期申请",
      ) +
      "</div>"
    );
  }
  if (path === "history")
    return (
      heading(
        "HISTORY",
        "申请记录",
        "查看每次提交时的原始内容和审批结果。",
        link("renew", "申请延期", "secondary"),
      ) +
      '<section class="card">' +
      displayGrid("history") +
      "</section>"
    );
  if (path === "profile") {
    return (
      heading("PREFERENCES", "个人设置", "修改个人资料、登录方式和头像。") +
      '<div class="twocol"><div class="stack"><section class="card"><h2 class="card-head">个人资料</h2><dl class="profile-facts">' +
      [
        ["用户名", u.username],
        ["学号", u.student_number],
        ["入学年份", u.enrollment_year],
        ["数字 UID", u.uid_number],
        [
          "所属部门",
          u.department_name ||
            (u.department_id ? "部门 " + u.department_id : "未分配"),
        ],
      ]
        .map(
          ([k, v]) =>
            "<div><dt>" +
            esc(k) +
            "</dt><dd>" +
            esc(v ?? "未填写") +
            "</dd></div>",
        )
        .join("") +
      "</dl>" +
      form(
        "profile",
        field("real_name", "真实姓名", { required: true, value: u.real_name }) +
          field("shell", "登录 Shell", {
            value: u.shell || u.login_shell,
            help: "未设置时使用管理员的全局默认 Shell。",
            placeholder: "使用默认设置",
          }) +
          "",
        "保存资料",
      ) +
      '</section><section class="card"><h2 class="card-head">登录密码</h2>' +
      form(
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
      ) +
      '</section></div><div class="stack"><section class="card"><h2 class="card-head">头像</h2>' +
      avatarControls +
      '</section><section class="card"><h2 class="card-head">邮箱</h2><p class="muted">当前：' +
      esc(u.email) +
      "</p>" +
      form(
        "change-email",
        field("new_email", "新邮箱", { required: true, type: "email" }),
        "发送验证邮件",
      ) +
      "</section></div></div>"
    );
  }
  return (
    heading(
      "PERSONAL WORKSPACE",
      "我的资源",
      "只显示你已获授权的服务器和应用。",
      link("renew", "申请延期", "secondary"),
    ) +
    (u.suggest_password_change
      ? '<div class="notice">迁移账号建议自行设置新密码，不影响登录。 ' +
        link("profile", "前往设置", "ghost") +
        "</div>"
      : "") +
    '<div class="resource-banner"><div><span class="eyebrow">MEMBER ACCESS</span><h2>资源目录</h2><p>查看连接方式、使用说明与资源附件。</p></div><div class="resource-expire">账号有效至<strong>' +
    esc(u.expires_on || "未指定") +
    '</strong></div></div><section class="card">' +
    displayGrid("mine") +
    "</section>"
  );
}
export { authShell };
