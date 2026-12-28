import "./login-protection.js";
import { renderFields } from "./directory-editor.js";
import { loadGlobalPasswordPolicy, loadUserPasswordPolicy, globalPasswordPolicyPanel, userPasswordPolicyPanel } from "./password-policy-admin.js";
import { userDirectory, directoryColumn, bindUserForm } from "./user-form.js";
import { sizeDialog } from "./dialog-size.js";
import { termControl } from "./account-term.js";
import { resourceLoginLogsPage, loginRetentionPanel } from "./resource-login-logs.js";
import { invitationBuilder } from "./invitation-builder.js";
import { portalLanding } from "./portal-design.js";
import {
  api,
  arr,
  esc,
  id,
  icon,
  button,
  field,
  form,
  heading,
  badge,
  empty,
  picks,
  levels,
} from "./ui.js";
import { histItem, requestFields } from "./pages.js";
import { appsPage } from "./apps-console.js";
import {
  groupDepartments,
  groupMetadata,
  wireGroupMetadata,
} from "./group-admin.js";
import { grantPicker } from "./grant-picker.js";
import { homeTemplateControl, wireHomeTemplate } from "./linux-home.js";
import { isDepartmentAdmin, isGlobalAdmin, isLabAdmin } from "./roles.js";
import { displayGrid, allItems } from "./grid.js";
import { settingsForm, identityForm } from "./service-settings.js";
import { avatarPolicyForm } from "./avatar-policy.js";
import { adminAvatarPanel, bindAdminAvatar, cleanupAdminAvatar } from "./admin-avatar.js";
import { createDialogIntent } from "./dialog-intent.js";
import { clearResourceTokenSecret, refreshResourceToken, resourceTokenPanel } from "./resource-token-ui.js";

const dialogIntent = createDialogIntent(() => location.hash);
export const beginDialogIntent = dialogIntent.begin;
export const invalidateDialogIntent = dialogIntent.invalidate;
const nms = {
  users: "用户",
  groups: "用户组",
  resources: "服务器",
  labs: "课题组",
  departments: "部门",
};
export const flatten = (a) => ({
  ...a.snapshot,
  ...a,
  created_at: a.submitted_at || a.created_at,
  rejection_reason: a.decision_reason || a.rejection_reason,
});
const dataid = (v) => 'data-id="' + esc(v) + '"';
export async function adminPage(p, u, tab = "general") {
  const k = p.split("/")[1];
  if (k === "apps" && isGlobalAdmin(u)) return appsPage(u);
  if (k === "resource-login-logs") return resourceLoginLogsPage(true);
  if (
    [
      "users",
      "groups",
      "labs",
      "resources",
      "applications",
      "audit",
      "departments",
      "invitations",
    ].includes(k)
  ) {
    const titles = {
      users: "用户管理",
      groups: "用户组",
      resources: isGlobalAdmin(u) ? "资源管理" : "本部门资源",
      labs: "课题组",
      departments: "部门管理",
      invitations: "邀请链接",
      applications: "申请审批",
      audit: "审计日志",
    };
    const descriptions = {
      users: isLabAdmin(u) ? "可查看本部门全部成员，仅可编辑本课题组的普通成员并为其授权。" : "管理账号、角色和个人授权。",
      groups:
        "对组批量授权。跨部门组由全局管理员管理，只能授予所有所属部门共有的资源。",
      resources: isGlobalAdmin(u)
        ? "管理服务器、连接信息和所属部门。"
        : "查看分配给本部门的服务器。可在成员或用户组管理中授予访问权限。",
      labs: "维护申请表里的课题组选项。",
      departments: "维护组织部门。部门不同于课题组和授权用户组。",
      invitations: "链接在有效期内不限使用次数。撤销后立即删除链接，已提交的申请不受影响。",
      applications: "核对信息、审批申请和延期。",
      audit: "追踪谁在什么时间做了哪些更改。",
    };
    const scope =
      isGlobalAdmin(u) && k !== "departments"
        ? {
            defaultId: u.preferred_department_id,
            items: await allItems("/admin/departments"),
          }
        : null;
    return (
      (k === "applications" ? portalLanding(true) : heading(
        "ADMINISTRATION",
        titles[k],
        descriptions[k],
        k === "invitations"
          ? button("invite-create", "＋ 新建邀请", "primary")
          : nms[k] && (k !== "resources" || isGlobalAdmin(u))
            ? (k === "groups" && isGlobalAdmin(u) ? button("directory-list", "LDAP 目录组") : "") +
              button("edit-" + k, "＋ 新增" + nms[k], "primary")
            : "",
      )) +
      '<div class="card">' +
      displayGrid(k, scope, !isGlobalAdmin(u), isLabAdmin(u), k === "users" ? await allItems("/admin/labs") : []) +
      "</div>"
    );
  }

  if (k === "directory") {
    return (
      heading(
        "DIRECTORY",
        "目录迁移",
        "保留旧用户名、UID/GID 和密码凭据；先预检再迁移。",
      ) +
      '<section class="card stack"><h2>群晖 LDAP 迁移预检</h2><p>导入前应核对用户名冲突、UID/GID、组关联和凭据格式。为避免浏览器接触密码哈希，此页面不会接收或显示原始 LDAP 导出。</p>' +
      form(
        "dir-preflight",
        field("source_id", "导入来源编号", {
          required: true,
          attrs: 'pattern="[a-zA-Z0-9_-]+" maxlength="100"',
          help: "使用部署时预置的来源编号，不要输入路径、密码或 LDAP 导出正文。",
        }),
        "运行只读预检",
      ) +
      '<div id="directory-out" role="status" aria-live="polite"></div></section>'
    );
  }
  return await settingsPage(tab);
}
export function modal(title, body) {
  invalidateDialogIntent();
  const d = document.querySelector("#modal");
  cleanupAdminAvatar(d);
  clearResourceTokenSecret(d);
  d.innerHTML =
    '<div class="row dialog-head"><h2 id="dialog-title">' +
    esc(title) +
    "</h2>" +
    button("dismiss", icon("close", 16), "ghost", 'aria-label="关闭"') +
    "</div>" +
    body;
  sizeDialog(d,d.querySelector(".dialog-head"));
  if (!d.open) d.showModal();
  d.scrollTop = 0;
  const focus = d.querySelector(
    "input:not([type=hidden]),select,textarea,[type=submit]",
  );
  focus?.focus();
  return d;
}
export async function reviewDialog(n, actor) {
  const current = beginDialogIntent();
  const [apps, df] = await Promise.all([
    Promise.resolve({
      items: document.querySelector("lab-data-grid")?.rows || [],
    }),
    api("/admin/applications/" + id(n) + "/defaults"),
  ]);
  if (!current()) return;
  const h = flatten(arr(apps).find((i) => String(i.id) === String(n)) || {});
  if (h.status !== "pending") throw Error("申请已处理，请刷新列表。");
  const renewal = h.kind === "renewal";
  const labs = h.department_id ? await allItems("/admin/labs?filter.department_id=" + id(h.department_id)) : [];
  if (!current()) return;
  const fixed = isLabAdmin(actor) || !h.department_id;
  return modal(
    renewal ? "审批延期" : "审批账号申请",
    '<details class="note"><summary>查看原始申请</summary>' +
      histItem(h) +
      "</details>" +
      form(
        "approve",
        '<input type="hidden" name="id" value="' +
          esc(n) +
          '"><input type="hidden" name="kind" value="' +
          esc(h.kind) +
          '">' +
          (renewal
            ? ""
            : field("username", "用户名", {
                required: true,
                value: df.username,
                attrs: 'autocapitalize="none" spellcheck="false"',
                help: "建议名通常来自真实姓名的无声调拼音，拼音使用小写拉丁字母；姓名中的空白转为下划线，已被占用时建议名会追加数字。可手动修改。",
              }) +
              field("password", "初始密码", {
                required: true,
                value: df.password || df.initial_password,
                attrs:
                  'autocomplete="off" autocapitalize="none" spellcheck="false" minlength="12"',
                help: "仅此次显示，可编辑或复制。",
              }) +
              '<div class="actions credential-actions">' +
              button("copy-password", "复制初始密码", "secondary") +
              button(
                "username-suggestion",
                "刷新可用用户名",
                "ghost",
                dataid(n),
              ) +
              '<span class="muted" role="status" aria-atomic="true" data-initial-password-copy-status></span></div>') +
          '<fieldset class="approval-profile"><legend>申请资料</legend>' +
          (fixed && h.lab_id ? hide("lab_id", h.lab_id) + '<p>课题组：' + esc(h.lab_name) + '</p>' : '') +
          requestFields(labs, h, fixed, true) + '</fieldset>' +
          (!renewal
            ? "<fieldset><legend>应用与服务器</legend>" +
              grantPicker("resource_ids", [], h.department_id) +
              "</fieldset><fieldset><legend>加入用户组</legend>" +
              grantPicker("group_ids", [], h.department_id) +
              "</fieldset>"
            : ""),
        renewal ? "批准延期" : "批准并开通",
      ),
  );
}
export function rejectDialog(n) {
  return modal(
    "拒绝申请",
    form(
      "reject",
      '<input type="hidden" name="id" value="' +
        esc(n) +
        '">' +
        field("reason", "拒绝原因", {
          type: "textarea",
          required: true,
          help: "说明需要补充或修正的信息。",
        }),
      "确认拒绝",
    ),
  );
}
const hide = (name, v) =>
  '<input type="hidden" name="' + esc(name) + '" value="' + esc(v) + '">';
export async function editDialog(k, n, actor, applicationOnly = false) {
  const current = beginDialogIntent();
  const o = n
    ? k === "users"
      ? await api("/admin/users/" + id(n))
      : (
          document.querySelector("lab-data-grid")?.rows ||
          (await allItems("/admin/" + k))
        ).find((o) => String(o.id) === String(n))
    : {};
  if (!current()) return;
  if (!o) throw Error("记录已变化，请刷新列表后重试。");
  const v = o.user || o;
  if (
    applicationOnly &&
    (k !== "resources" ||
      !isGlobalAdmin(actor) ||
      (n && v.kind !== "application"))
  )
    throw Error("没有管理此应用的权限。");
  const itemName = applicationOnly ? "应用" : nms[k];
  let out = hide("_id", n || "") + hide("_type", k);
  let labsForUser = [], directory, passwordPolicy;
  if (k === "users") {
    const canManageRole = n && !isGlobalAdmin(actor) && !isLabAdmin(actor) && (
      v.role === "lab_admin" ||
      (v.role === "member" && v.lab_id && v.department_id && v.state === "active")
    );
    const labRoleAction = () => button(
      "lab-administrator",
      v.role === "lab_admin" ? "撤销课题组管理员" : "设为课题组管理员",
      "secondary",
      dataid(n) + ' data-enabled="' + (v.role !== "lab_admin") + '"',
    );
    let roleAction = canManageRole ? labRoleAction() : "";
    if (n && !isGlobalAdmin(actor) && v.role !== "member") {
      if (!roleAction) throw Error("没有编辑此用户的权限。");
      return modal("编辑用户", "<p>" + esc(v.real_name) + "（" +
        esc(v.username) + "）</p>" + roleAction);
    }
    const [labs, departments, profile, accountPasswordPolicy] = await Promise.all([
      allItems("/admin/labs"),
      isGlobalAdmin(actor) ? allItems("/admin/departments") : [],
      isGlobalAdmin(actor) ? userDirectory(n,v) : null,
      n && isGlobalAdmin(actor) ? loadUserPasswordPolicy(n) : null,
    ]);
    if (
      n && isGlobalAdmin(actor) && v.role === "member" &&
      v.state === "active" && v.department_id && v.lab_id &&
      v.can_edit !== false &&
      labs.some(l => l.id === v.lab_id && l.department_id === v.department_id && l.active === true)
    ) roleAction = labRoleAction();
    labsForUser = labs;
    directory = profile;
    passwordPolicy = accountPasswordPolicy;
    out += '<section class="user-basics"><h3>账号信息</h3><div class="cols">';
    out +=
      field("real_name", "真实姓名", { required: true, value: v.real_name }) +
      (!n
        ? field("username", "用户名", {
            required: true,
            help: "请手动填写 1 至 64 个字符，使用小写拉丁字母、数字、点、下划线或连字符，并以字母或数字开头。此处不自动使用姓名生成用户名。",
          }) +
          field("password", "初始密码", {
            required: true,
            type: "password", attrs: 'autocomplete="new-password" minlength="12"',
          })
        : field("username", "用户名", { value: v.username, attrs: "readonly disabled" })) +
      field("email", "邮箱", {
        required: !n || !!v.email,
        type: "email",
        value: v.email,
      }) +
      (isGlobalAdmin(actor) ? field("email_verified", "邮箱验证状态", {
        type:"select", value:String(!!v.email_verified), options:[["false","未验证"],["true","已验证"]],
      }) : "") +
      "</div>" +
      (isGlobalAdmin(actor)
        ? '<div class="cols">' +
          field("role", "角色", {
            type: "select",
            value: v.role || "member",
            options: [
              ["member", "成员"],
              ["lab_admin", "课题组管理员"],
              ["department_admin", "部门管理员"],
              ["admin", "全局管理员"],
            ],
            help: v.role === "lab_admin" ? "更换部门或课题组会撤销课题组管理员权限。" : "",
          }) +
          field("department_id", "所属部门", {
            type: "select",
            value: v.department_id ?? "",
            options: [
              ["", "未分配部门"],
              ...departments.map((d) => [d.id, d.name]),
            ],
          }) +
          "</div>"
        : "") +
      '<h3>课题组与学籍资料</h3><div class="cols">' +
      (isLabAdmin(actor) ? '<p class="notice">所属课题组固定为 ' +
        esc(labs.find((lab) => lab.id === actor.lab_id)?.name || "本课题组") + "。</p>" :
      field("lab_id", "所在课题组", {
        type: "select",
        value: v.lab_id ?? "",
        options: [
          ["", "未设置"],
          ...labs
            .filter((l) => l.department_id != null)
            .filter(
              (l) =>
                (l.department_id ?? null) ===
                  (v.department_id ?? actor?.department_id ?? null) &&
                (l.active !== false || l.id === v.lab_id),
            )
            .map((l) => [l.id, l.name + (l.active === false ? "（已停用）" : "")]),
        ],
      })) +
      field("student_level", "学生类别", {
        type: "select",
        value: v.student_level ?? "",
        options: [["", "未设置"], ...levels.filter(([k]) => k)],
      }) +
      field("student_number", "学号", {
        value: v.student_number ?? "",
        attrs: 'maxlength="80" autocomplete="off"',
      }) +
      field("enrollment_year", "入学年份", {
        value: v.enrollment_year ?? "",
        attrs: 'inputmode="numeric" pattern="[0-9]{4}" maxlength="4"',
      }) +
      "</div><h3>账号状态与服务期限</h3><div class=\"cols\">" +
      '<div class="account-status"><strong>账号状态</strong>' +
      '<label><input type="checkbox" role="switch" aria-label="启用账号" data-account-enabled' +
      (v.state === "disabled" ? "" : " checked") +
      (directory?.creating && directory.managed ? " disabled" : "") +
      '><span data-state-caption></span></label><small data-state-help></small></div>' +
      termControl(n ? v.expires_on : null) + "</div>" +
      '<div class="directory-actions">' + roleAction +
      (n && isDepartmentAdmin(actor) && v.role === "member" && !roleAction
        ? '<p class="muted">仅可将已启用且已关联部门、课题组的成员设为课题组管理员。此处以已保存的账号信息为准。</p>'
        : "") +
      (n && isGlobalAdmin(actor) ? button("directory-reset", "重置密码", "secondary", dataid(n)) : "") +
      '</div><div data-user-grants></div></section>' + directoryColumn(directory);
  } else {
    out += field("name", itemName + "名称", { required: true, value: v.name });
    if (k === "resources")
      out +=
        hide("kind", applicationOnly ? "application" : "server") +
        field("url", "访问地址", {
          value: v.url,
          placeholder: applicationOnly ? "例如 https://app.example.edu" : "填写 WebMux 节点地址显示“连接”，其他网页显示“查看”",
        }) +
        field("instructions", "使用说明", {
          type: "textarea",
          value: v.instructions,
          help: applicationOnly
            ? "向已授权成员说明如何登录和使用应用。请在接入配置中填写回调地址。"
            : "仅对获授权成员显示，例如主机地址、端口和连接步骤。",
        });
    if (k === "groups") {
      const global = isGlobalAdmin(actor);
      if (
        !global &&
        n &&
        (groupDepartments(v).length !== 1 ||
          groupDepartments(v)[0] !== actor.department_id)
      )
        throw Error("你只能编辑本部门的单部门用户组。");
      out += groupMetadata(
        v,
        global ? await allItems("/admin/departments") : [],
        actor,
        global,
        !!n,
      );
    }
    if (k === "labs" || k === "departments")
      out += field("display_order", "显示顺序", {
        type: "number", required: true, value: v.display_order ?? 100,
        attrs: 'min="0" max="999999" step="1"',
        help: k === "departments" ? "数字越小越靠前。顺序相同时，新建的部门排在前面。" : "数字越小越靠前。顺序相同时按课题组名称排列。",
      });
    if (k === "labs" && isGlobalAdmin(actor)) {
      const deps = await allItems("/admin/departments");
      out += n
        ? '<p class="note">所属部门：' +
          esc(
            v.department_name ||
              deps.find((d) => d.id === v.department_id)?.name ||
              "未分配",
          ) +
          "</p>"
        : field("department_id", "所属部门", {
            type: "select",
            required: true,
            options: [
              ["", "请选择部门"],
              ...deps.map((d) => [d.id, d.name]),
            ],
          });
    }
    if (k === "resources" || k === "groups" || k === "departments")
      out += field("description", "简要说明", {
        type: "textarea",
        value: v.description,
      });
    if (k === "resources" && applicationOnly)
      out += '<div class="account-status"><strong>工作台显示</strong>' +
        '<label><input type="checkbox" role="switch" data-app-hidden' + (v.hidden ? " checked" : "") +
        '><span>隐藏应用</span></label><small>从“我的应用”中隐藏，保留访问权限和服务器连接入口。</small></div>';
    if (k === "resources" || (k === "labs" && !n))
      out += field("active", "状态", {
        type: "select",
        value: v.active === false ? "false" : "true",
        options: [
          ["true", "启用"],
          ["false", "停用"],
        ],
      });
  }
  if (k === "resources" && isGlobalAdmin(actor)) {
    const [deps, linuxPolicy, terminals] = await Promise.all([
      allItems("/admin/departments"),
      !applicationOnly && (!n || v.kind === "server")
        ? api("/admin/settings")
        : null,
      !applicationOnly && (!n || v.kind === "server") ? api("/admin/terminal-applications") : null,
    ]);
    if (terminals?.items.length) {
      const linked = terminals.items.filter(a => n && String(a.server_id) === String(n));
      const selected = linked[0]?.id ?? "";
      out += field("terminal_application_id", "WebMux 远程终端", {
        type: "select", value: selected,
        attrs: 'data-previous="' + esc(selected) + '"' + (linked.length > 1 ? " disabled" : ""),
        options: [["", "不关联"], ...terminals.items
          .filter(a => linked.includes(a) || (a.active && a.server_id == null))
          .map(a => [a.id, a.name + (a.active ? "" : "（已停用）")])],
        help: linked.length > 1 ? "该服务器关联了多个应用，请先检查现有配置。" :
          "关联后，服务器授权同步适用于该应用。解除关联后，应用恢复独立授权。列表仅显示当前应用和未绑定的可用应用。",
      });
    }
    if (linuxPolicy)
      out += homeTemplateControl(v.linux_home_template, {
        server: true,
        inherit:
          linuxPolicy.effective_linux_home_template ??
          linuxPolicy.linux_home_template,
      });
    out +=
      '<fieldset><legend>所属部门</legend><p class="muted">可以选择多个部门，也可以不选。</p>' +
      picks(deps, "department_ids", v.department_ids || []) +
      "</fieldset>";
  }
  let groupDirectory;
  if (k==="groups" && n && isGlobalAdmin(actor) && v.directory_gid!=null) {
    groupDirectory=await api("/admin/directory/groups/"+id(v.directory_gid));
    out='<section class="user-basics"><h3>用户组信息</h3>'+out+'</section>'+
      '<section class="user-directory"><h3>LDAP 属性</h3>'+
      renderFields(groupDirectory)+'</section>';
  }
  const div=form("entity",out,"保存"+itemName,k==="users" || groupDirectory ? 'class="user-form"' : "");
  if (!current()) return;
  const d = modal(
    (n ? "编辑" : "新增") + itemName,
    div +
      (k === "users" && n && v.state !== "deleted" && (isGlobalAdmin(actor) || v.role === "member") ? adminAvatarPanel(v, n) : "") +
      (k === "users" && isGlobalAdmin(actor) ? userPasswordPolicyPanel(n,passwordPolicy,!!directory?.managed) : "") +
      (n && !(k === "labs" && isLabAdmin(actor))
        ? '<hr class="divider">' +
          button(
            "delete-confirm",
            "删除" + itemName,
            "danger",
            'data-id="' + esc(n) + '" data-type="' + esc(k) + '"',
          )
        : "") +
      (n && k === "resources" && v.kind === "server" && isGlobalAdmin(actor)
        ? '<hr class="divider">' + resourceTokenPanel("host", n)
        : "") +
      (n &&
      k === "resources" &&
      v.kind === "application" &&
      v.active !== false &&
      isGlobalAdmin(actor)
        ? '<hr class="divider">' +
          button("app-sso", "设置应用身份接入", "secondary", dataid(n))
        : ""),
  );
  if (k === "users" && n && v.state !== "deleted")
    bindAdminAvatar(d, n, actor);
  void refreshResourceToken(d.querySelector("[data-resource-token=host]"));
  if (k === "users") {
    const toggle = d.querySelector("[data-account-enabled]");
    const f = toggle.form;
    const updateStatus = () => {
      const until = f.elements.expires_on.value;
      const expired = !f.querySelector("[data-term-unlimited]").checked && until &&
        until < new Date().toISOString().slice(0,10);
      toggle.disabled = Boolean(expired || (directory?.creating && directory.managed));
      toggle.checked = !expired && toggle.dataset.manual === "active";
      d.querySelector("[data-state-caption]").textContent = toggle.checked ? "已启用" :
        expired && toggle.dataset.manual === "active" ? "已到期" : "已停用";
      d.querySelector("[data-state-help]").textContent = expired
        ? (toggle.dataset.manual === "active" ? "账号已自动停用。延长有效期后即可恢复使用。" : "管理员已停用账号。续期后仍需手动启用。")
        : directory?.creating && directory.managed ? "新建 LDAP 账号后可手动停用。" :
          "截止日期当天仍可使用，次日零时（UTC）自动停用。";
    };
    toggle.dataset.manual = v.state || "active";
    toggle.addEventListener("change", () => {
      toggle.dataset.manual = toggle.checked ? "active" : "disabled";
    });
    f.addEventListener("change", updateStatus);
    updateStatus();
  }
  if (k === "users" && isGlobalAdmin(actor)) {
    const r = d.querySelector("[name=role]"),
      s = d.querySelector("[name=department_id]"),
      l = d.querySelector("[name=lab_id]");
    const f = r.form;
    bindUserForm(f,directory);
    f.elements.email.addEventListener("input", () => {
      f.elements.email_verified.value = String(!!v.email_verified &&
        f.elements.email.value.trim().toLowerCase() === (v.email || "").toLowerCase());
    });
    f.dataset.originalDept = String(v.department_id ?? "");
    f.dataset.originalLab = String(v.lab_id ?? "");
    const sync = () => {
      if (r.value === "admin") s.value = "";
      s.disabled = r.value === "admin";
      const current = l.value,
        dep = s.value ? Number(s.value) : null;
      l.replaceChildren(new Option("未设置", ""));
      for (const x of labsForUser) {
        if (
          dep === null ||
          x.department_id !== dep ||
          (x.active === false && String(x.id) !== f.dataset.originalLab)
        )
          continue;
        l.append(
          new Option(
            x.name + (x.active === false ? "（已停用）" : ""),
            String(x.id),
          ),
        );
      }
      if (Array.from(l.options).some((x) => x.value === current))
        l.value = current;
      const moved = !!n && s.value !== f.dataset.originalDept;
      const changedLab = v.role === "lab_admin" && (moved || l.value !== f.dataset.originalLab);
      r.querySelector('option[value="lab_admin"]').disabled = changedLab;
      if (changedLab && r.value === "lab_admin") r.value = "member";
      l.required = r.value === "lab_admin";
      s.required = l.required || r.value === "department_admin";
      const state = f.querySelector("[data-account-enabled]");
      state.setCustomValidity(l.required && !state.checked
        ? "课题组管理员须使用已启用的账号。" : "");
      let warning = f.querySelector("[data-department-change]");
      if (moved && !warning) {
        warning = document.createElement("p");
        warning.className = "notice";
        warning.dataset.departmentChange = "";
        warning.textContent =
          "转移部门会清除不再适用的资源和用户组授权，请在保存后重新授权。";
        s.closest(".cols").after(warning);
      }
      if (!moved) warning?.remove();
    };
    for (const control of [r, s, l]) control.addEventListener("change", sync);
    f.addEventListener("change", ({target}) => {
      if (target.matches("[data-account-enabled], [data-term-unlimited], [name=expires_on]")) sync();
    });
    sync();
    // A historical orphan remains stored, but is not a current selectable lab.
    // If no actual choice changes, omit lab_id rather than erasing history.
    f.dataset.originalLab = l.value;
  }
  if (k === "users" && !isGlobalAdmin(actor) && !isLabAdmin(actor)) {
    const lab = d.querySelector("[name=lab_id]");
    if (lab) lab.form.dataset.originalLab = lab.value;
  }
  if (k === "resources") wireHomeTemplate(d);
  if (k === "groups") {
    const form=d.querySelector("form");
    form.groupDirectory=groupDirectory;
    wireGroupMetadata(form);
  }
  if (k==="users") {
    const form=d.querySelector("form"), holder=form.querySelector("[data-user-grants]");
    const refresh=()=>{
      const dept=isGlobalAdmin(actor) ? Number(form.elements.department_id.value)||null : actor.department_id;
      const admin=form.elements.role?.value==="admin";
      const key=admin ? "admin" : String(dept);
      if(holder.dataset.scope===key)return;
      holder.dataset.scope=key;
      const original=n && dept===(v.department_id??null);
      holder.innerHTML=admin ? '<p class="muted">全局管理员自动获得所有已启用的应用和服务器的访问权限，包括以后新增的应用和服务器。</p>' :
        '<h3>应用与服务器</h3>' + (dept || original ? grantPicker("resource_ids",original ? v.resource_ids : [],dept) :
          '<p class="muted">请先选择所属部门，再分配应用和服务器。</p>');
    };
    form.elements.department_id?.addEventListener("change",refresh);
    form.elements.role?.addEventListener("change",refresh);
    refresh();
  }
  return d;
}
export async function grantsDialog(k, n, actor) {
  const current = beginDialogIntent();
  const o =
    k === "users"
      ? await api("/admin/users/" + id(n))
      : { items: document.querySelector("lab-data-grid")?.rows || [] };
  if (!current()) return;
  const v =
    k === "users" ? o : arr(o).find((j) => String(j.id) === String(n)) || {};
  if (k === "users" && v.role === "admin")
    return modal("全局管理员权限", "<p>全局管理员自动获得所有已启用的应用和服务器的访问权限。</p>");
  const deps = k === "groups" ? groupDepartments(v) : [];
  if (
    k === "groups" &&
    !isGlobalAdmin(actor) &&
    (deps.length !== 1 || deps[0] !== actor.department_id)
  )
    throw Error("你只能给本部门的单部门用户组授权。");
  return modal(
    k === "users" ? "成员授权" : "用户组授权",
    (k === "groups" && isLabAdmin(actor)
      ? '<p class="notice">此处只调整本课题组的成员。资源授权对这个用户组的全部成员生效。</p>'
      : "") + form(
      "grants",
      hide("_id", n) +
        hide("_type", k) +
        "<fieldset><legend>应用与服务器</legend>" +
        (k === "groups" && deps.length > 1
          ? '<p class="group-resource-note">只列出同时分配给该组所有所属部门的资源。找不到资源时，请先调整资源的所属部门。</p>'
          : "") +
        grantPicker(
          "resource_ids",
          v.resource_ids || [],
          k === "groups" ? deps : (v.department_id ?? null),
        ) +
        "</fieldset>" +
        (k === "users"
          ? "<fieldset><legend>所属用户组</legend>" +
            grantPicker(
              "group_ids",
              v.group_ids || [],
              v.department_id ?? null,
            ) +
            "</fieldset>"
          : "<fieldset><legend>组内成员</legend>" +
            grantPicker("user_ids", v.user_ids || v.member_ids || [], deps, isLabAdmin(actor) ? actor.lab_id : null) +
            "</fieldset>"),
      "保存授权",
    ),
  );
}
export function deleteDialog(k, n) {
  const record = document.querySelector("lab-data-grid")?.rows?.find(row=>String(row.id)===String(n));
  const user = k === "users" && record;
  return modal(
    "确认删除" + nms[k],
    form(
      "delete",
      hide("_type", k) +
        hide("_id", n) +
        (k === "labs" ? "<p>确认删除课题组“" + esc(record?.name || n) + "”？删除后无法恢复。临时停用请使用列表中的状态开关。</p>" :
        user ? "<p>确认删除 " + esc(user.real_name) + "（" + esc(user.username) + "）？账号将失去门户访问权限。" +
          (user.migrated || user.directory_managed ? "对应的 LDAP 用户条目及其登录凭据也将删除。" : "") + "</p>" :
          "<p>删除前请核对目标。需要暂时停止使用时，建议改为停用。</p>"),
      "确认删除",
    ),
  );
}
const tabs = {
  general: "通用",
  mail: "邮件通知",
  storage: "附件存储",
  identity: "认证接入",
  "login-protection": "登录防护",
  "login-retention": "日志保留",
};
async function settingsPage(tab) {
  const lead =
    heading(
      "CONFIGURATION",
      "系统设置",
      "在此管理系统选项，无需手改配置文件。",
    ) +
    '<nav class="tabstrip" aria-label="设置分类">' +
    Object.entries(tabs)
      .map(([k, v]) =>
        button(
          "settings-tab",
          v,
          "secondary",
          'data-tab="' + k + '" aria-pressed="' + String(k === tab) + '"',
        ),
      )
      .join("") +
    "</nav>";
  let c;
  try {
    if (tab === "login-protection") {
      c = "<lab-login-protection></lab-login-protection>";
    } else if (tab === "login-retention") {
      c = await loginRetentionPanel();
    } else if (tab === "general") {
      const [s,passwordPolicy] = await Promise.all([api("/admin/settings"),loadGlobalPasswordPolicy()]);
      c = form(
        "general",
        field("invite_email_policy", "受邀用户邮箱验证", {
          type: "select", value: s.invite_email_policy || "self",
          options: [
            ["approval","审批通过后直接视为已验证"],
            ["before","先验证邮箱，再填写申请资料"],
            ["self","用户自行验证，可跳过"],
            ["required","先登录，再验证邮箱，验证后开放访问权限"],
          ],
          help:"适用于新提交的邀请申请。使用邮件验证前请先配置 SMTP。",
        }) +
        field("default_shell", "全局默认 Shell", {
          required: true,
          value: s.default_shell,
        }) +
          field("shells", "允许使用的 Shell", {
            type: "textarea",
            value: (s.shells || []).join("\n"),
            help: "每行一个绝对路径。",
          }) +
          homeTemplateControl(s.linux_home_template) +
          field("samba_rid_base", "用户 RID 起始值", {
            value: String(s.samba_rid_base ?? 1000),
            type: "number", required: true, attrs: 'min="1000" max="294967294" step="2"',
            help: "新用户 RID 等于起始值加上 UID 的两倍。修改设置不会重写已有用户的 SID。",
          }),
        "保存通用设置",
      ) + avatarPolicyForm(s.avatar_policy) + globalPasswordPolicyPanel(passwordPolicy);
    } else if (tab === "mail" || tab === "storage") {
      c = await settingsForm(tab);
    } else {
      c = await identityForm();
    }
  } catch (e) {
    c =
      '<div role="alert" class="form-error">未取得此配置：' +
      esc(e.message) +
      " 未保存任何更改。</div>";
  }
  return (
    lead +
    '<section class="card"><h2 class="card-head">' +
    esc(tabs[tab] || "配置") +
    "</h2>" +
    c +
    "</section>"
  );
}
