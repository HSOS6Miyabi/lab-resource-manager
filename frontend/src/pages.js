import { accountTermStatus, termControl, termLabel } from "./account-term.js";
import { resourceLoginLogsPage } from "./resource-login-logs.js";
import { allowedPrefill } from "./invitation-prefill.js";
import { portalAuthShell, portalLanding } from "./portal-design.js";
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
import { accountProfileLink, profileSettings } from "./profile-settings.js";
import { displayGrid, allItems } from "./grid.js";
import {
  adminRoutes,
  canVisitAdmin,
  isManager,
  isDepartmentAdmin,
  isLabAdmin,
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
  apps: "我的应用",
  history: "申请记录",
  "resource-login-logs": "我的登录日志",
  renew: "申请延期",
  profile: "个人设置",
  "admin/applications": "申请审批",
  "admin/invitations": "邀请链接",
  "admin/users": "用户管理",
  "admin/groups": "用户组",
  "admin/resources": "资源管理",
  "admin/apps": "应用管理",
  "admin/labs": "课题组",
  "admin/departments": "部门管理",
  "admin/settings": "系统设置",
  "admin/audit": "审计日志",
  "admin/resource-login-logs": "资源登录日志",
  "admin/directory": "目录迁移",
};
export const navs = [
  ["resources", "server"],
  ["apps", "grid"],
  ["history", "clock"],
  ["resource-login-logs", "clock"],
  ["renew", "file"],
  ["profile", "user"],
];

export function shell(u, path, body) {
  const visibleRoutes = adminRoutes.filter(
    ([p]) => p !== "admin/directory" && canVisitAdmin(u, p),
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
        (isLabAdmin(u) ? "课题组管理空间" : isDepartmentAdmin(u) ? "部门管理空间" : "管理空间") +
        "</div>" +
        nav(visibleRoutes)
      : "") +
    '</nav><div class="rail-foot">' +
    accountProfileLink(u, path === "profile") +
    button("logout", icon("logout", 18), "ghost", 'aria-label="退出登录" title="退出登录"') +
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
const authShell = portalAuthShell;
export function requestFields(labs, v = {}, labExempt = false, approval = false, verified = false) {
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
      attrs: 'autocomplete="email" maxlength="254"' + (verified ? " readonly" : ""),
    }) +
    (labExempt
      ? ""
      : field("lab_id", "所在课题组", {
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
    })) +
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
    termControl(v.expires_on, { approval }) +
    field("reason", "申请理由", {
      required: true,
      type: "textarea",
      value: v.reason,
      help: "请说明资源用途和所申请使用时长的理由。",
      attrs: 'maxlength="3000"',
    })
  );
}
export async function authPage(path, token, suggestions = {}, verification = {}) {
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
        method: "POST", body: {token, proof: verification.proof},
      });
    } catch (e) {
      if (verification.proof && [400,422].includes(e.status))
        return authShell(heading("MEMBERSHIP","邮箱验证链接已失效","请重新发送验证邮件。") + button("invite-retry","重新验证邮箱"));
      if ([400, 401, 403, 404, 409, 410].includes(e.status))
        return closed("此链接已失效、已撤销或不可用。请联系管理员获取新链接。");
      return closed("暂时无法验证邀请。请稍后重新打开管理员发给你的链接。");
    }
    if (entry.email_policy === "before" && !entry.verified_email) {
      if (verification.email)
        return authShell(heading("MEMBERSHIP","请查收验证邮件","请在 24 小时内打开邮件中的链接，继续填写申请。") +
          '<p class="notice">' + esc(verification.email) + '</p>' + button("invite-retry","更换邮箱或重新发送","ghost"));
      return authShell(heading("MEMBERSHIP","验证邮箱","验证后即可填写账号申请资料。") +
        form("invite-verify",field("email","邮箱",{type:"email",required:true,attrs:'autocomplete="email"'}),"发送验证链接"));
    }
    const labs = entry.labs || [];
    const fixedLab = labs.find((lab) => lab.id === entry.lab_id);
    return authShell(
      heading("MEMBERSHIP", "申请账号", "请填写资料，提交后由管理员审批。") +
        (entry.department_name
          ? '<p class="notice">受邀部门：' + esc(entry.department_name) + "</p>"
          : "") +
        (fixedLab ? '<p class="notice">受邀课题组：' + esc(fixedLab.name) + "</p>" : "") +
        (!labs.length
          ? '<p class="notice">暂无可选课题组，请联系发出邀请的管理员。</p>'
          : form("apply", requestFields(labs, {...allowedPrefill(entry.suggestions || suggestions, labs),email:entry.verified_email || ""}, !!fixedLab, false, !!entry.verified_email), "提交申请")) +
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
        '<div class="auth-foot">' +
        link("login", "返回登录", "ghost") +
        "</div>",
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
        field("username", "用户名或邮箱", {
          required: true,
          attrs:
            'autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="254" placeholder="用户名或非共享邮箱"',
        }) +
          field("password", "密码", {
            type: "password",
            required: true,
            attrs: 'autocomplete="current-password"',
          }) +
          '<label class="remember-login"><input type="checkbox" name="remember_me" autocomplete="off">在此设备上保持登录 30 天</label>',
        "登录",
      ) +
      '<div class="auth-foot">' +
      link("forgot", "忘记密码", "ghost") +
      link("account-term", "账户到期续期", "ghost") +
      "</div>",
  );
}
const statusName = {
  pending: "待审批",
  approved: "已通过",
  rejected: "未通过",
};
function submissionTimeLabel(value) {
  if (typeof value !== "string" || !value.trim()) return "提交时间：未记录";
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/i.exec(value);
  if (match) {
    const [year, month, day, hour, minute, second] = match.slice(1).map(Number);
    const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
    const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    const date = new Date(value);
    if (month >= 1 && month <= 12 && day >= 1 && day <= days[month - 1] &&
        hour < 24 && minute < 60 && second < 60 && !isNaN(+date)) {
      const offset = -date.getTimezoneOffset();
      const zone = "UTC" + (offset < 0 ? "-" : "+") +
        String(Math.floor(Math.abs(offset) / 60)).padStart(2, "0") + ":" +
        String(Math.abs(offset) % 60).padStart(2, "0");
      return "提交时间（本地时区）：" + date.toLocaleString("zh-CN", { hour12: false }) + " " + zone;
    }
  }
  return "提交时间（原值）：" + value;
}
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
    esc(submissionTimeLabel(h.created_at)) +
    '</p><details><summary class="summary">查看当时填写的内容</summary><p>申请邮箱：' +
    esc(h.email) +
    "</p><p>学号：" +
    esc(h.student_number || "未填写") +
    " · 入学年份：" +
    esc(h.enrollment_year || "未填写") +
    "</p><p>课题组：" +
    esc(h.lab_name || "—") +
    " · 学生类别：" +
    esc(levels.find(([key]) => key && key === h.student_level)?.[1] ?? "—") +
    "</p><p>预计使用时长：" +
    esc(termLabel(h.expires_on)) +
    (h.status === "approved" && Object.hasOwn(h.decision_term || {}, "expires_on")
      ? "</p><p>核准使用时长：" + esc(termLabel(h.decision_term.expires_on))
      : "") +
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
// Only a presentation hint for a date already shown by the portal. Neither
// this local-clock label nor a renewal request changes resource authorization.
function memberTermAccessNotice(term, showRenewal = false) {
  if (term.status !== "期限已过") return "";
  return (
    '<section class="card account-term-status" aria-label="账号期限说明"><div class="term-summary"><strong>账号期限已过</strong>' +
    (showRenewal ? link("renew", "申请延期", "secondary") : "") +
    '</div><p class="muted">可在当前控制台申请延期。资源和应用登录状态以服务端为准；提交延期不会立即恢复相关登录权限。</p></section>'
  );
}
export async function memberPage(path, u) {
  if (path === "resource-login-logs") return resourceLoginLogsPage(false);
  if (path === "renew") {
    const [labs, h, latest] = await Promise.all([
      allItems("/me/labs"),
      api("/me/applications?page=1&page_size=1&sort=id&order=desc"),
      api("/me"),
    ]);
    const current = currentUser(latest);
      const term = accountTermStatus(current.expires_on);
    const labExempt = current.department_id === null;
    const last =
      arr(h).sort((a, b) => Number(b.id) - Number(a.id))[0]?.snapshot || {};
    // A cleared, inactive or old-department lab is not a current selection.
    const currentLab = labs.some((lab) => String(lab.id) === String(current.lab_id))
      ? current.lab_id
      : "";
    return (
      heading(
        "MEMBERSHIP",
        "申请延期",
        "按最新情况编辑，提交后不会覆盖原申请。",
      ) +
      '<section class="card account-term-status" aria-label="当前账号期限"><div class="term-summary"><strong>当前账号期限：' +
      esc(term.label) + "</strong><span>" + esc(term.status) +
      '</span></div><p class="muted">日期按当前 UTC 日期显示（截止日当天仍在期限内），实际状态以服务端为准。提交延期仅进入原审批流程，不会立即恢复资源或应用登录权限。</p></section>' +
      '<div class="card">' +
      (labExempt ? '<p class="notice">暂无所属部门，不选择课题组。</p>' : "") +
      (labs.length || labExempt
        ? form(
            "renew",
            requestFields(labs, {
              ...last,
              ...Object.fromEntries(Object.entries(current).filter(([, v]) => v != null)),
              lab_id: currentLab,
              expires_on: Object.hasOwn(current, "expires_on") ? current.expires_on : last.expires_on,
              reason: "",
            }, labExempt),
            "提交延期申请",
          )
        : '<p class="notice">你的部门暂无可选课题组，请联系管理员后再提交延期申请。</p>') +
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
  if (path === "profile") return profileSettings(u);
  if (path === "apps")
    return (
      heading("APPLICATIONS", "我的应用", "查看你获准使用的应用和登录说明。") +
      memberTermAccessNotice(accountTermStatus(u.expires_on), true) +
      '<section class="card" aria-label="我的应用">' +
      displayGrid("memberApps", null, false, false, [], isManager(u)) +
      "</section>"
    );
  // Presentation only: keep the original resource and renewal routes intact.
  const term = accountTermStatus(u.expires_on);
  return (
    portalLanding(false, link("renew", "申请延期", "secondary") +
      '<span class="portal-expiry">账号期限：<strong>' + esc(term.label) +
      '</strong> · ' + esc(term.status) +
      '<small>按 UTC 日期显示，实际状态以服务端为准。</small></span>') +
    memberTermAccessNotice(term) +
    (u.suggest_password_change
      ? '<div class="notice">迁移账号建议自行设置新密码，不影响登录。 ' +
        link("profile", "前往设置", "ghost") +
        "</div>"
      : "") +
    '<section class="card" aria-label="资源目录">' +
    displayGrid("mine") +
    "</section>"
  );
}
export { authShell };
