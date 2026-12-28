import { ipCell, clientCell } from "./log-origin.js";
import { captureGridScroll } from "./page-refresh.js";
import { checkLogTimeOrder, checkPositiveLogInt64, localLogTime, logWindowHint } from "./log-time.js";
import { appendPrefill } from "./invitation-prefill.js";
import { invitationUrl, webmuxPath } from "./app-location.js";
import { actorLabel, actionLabel, targetLabel } from "./audit.js";
import { captureLogPagerFocus, pageSize, pager, restoreLogPagerFocus, updatePager } from "./pagination.js";
import { personCell } from "./person-cell.js";
import { api, arr, esc, safeUrl, button, badge, empty, icon, levels } from "./ui.js";
const col = (key, label, opt = {}) => ({ key, label, ...opt }),
  opts = (o) => Object.entries(o),
  lookup = (o, k) => o[k] || k;
const st = { pending: "待审批", approved: "已通过", rejected: "未通过" },
  us = { active: "已启用", disabled: "已停用", expired: "已到期" },
  at = { new: "首次申请", renewal: "延期申请" },
  rl = { member: "成员", lab_admin: "课题组管理员", department_admin: "部门管理员", admin: "全局管理员" },
  enabled = { true: "已启用", false: "已停用" };
const invitationStates = { active: "可用", expired: "已到期", used: "已使用", revoked: "已撤销" };
const inviteContextId = (id) => "invite-row-context-" + esc(id);
const inviteContext = (o) => "所属部门：" + (o.department_name || "未记录") +
  "；邀请编号 " + o.id + "；列表状态：" +
  (Object.hasOwn(invitationStates, o.status) ? invitationStates[o.status] : "未知");
const appName = col("name", "名称", {
  fmt: (v, row) => esc(v) + (row.hidden ? ' <span class="muted">（已隐藏）</span>' : ""),
});
const al = {
  id: col("id", "编号", { numeric: true }),
  name: col("name", "名称"),
  status: col("status", "状态", { options: opts(st), fmt: (v) => badge(v) }),
  app: col("kind", "申请类型", {
    options: opts(at),
    fmt: (v) => esc(lookup(at, v)),
  }),
  active: col("active", "状态", {
    options: opts(enabled),
    fmt: (v) => esc(lookup(enabled, v)),
  }),
  state: col("state", "账号状态", { options: opts(us), fmt: (v, row) => badge(row.effective_state || v) }),
  role: col("role", "角色", {
    options: opts(rl),
    fmt: (v) => esc(lookup(rl, v)),
  }),
  date: col("expires_on", "预计使用时长", { date: true }),
  real: col("real_name", "真实姓名"),
  num: col("student_number", "学号"),
  year: col("enrollment_year", "入学年份", { numeric: true }),
  username: col("username", "用户名"),
  dept: col("department_name", "所属部门"),
  email: col("email", "邮箱"),
  desc: col("description", "说明"),
  lab: col("lab_name", "课题组"),
  created: col("submitted_at", "提交时间"),
  act: col("action_label", "操作", { fmt: actionLabel }),
  tgt: col("target_name", "操作对象", { fmt: targetLabel }),
  actor: col("actor_display", "操作人", { fmt: actorLabel }),
  time: col("occurred_at", "时间"),
};
const defs = {
  users: {
    path: "/admin/users",
    cols: [
      col("real_name", "真实姓名", {
        fmt: (v, o) => personCell(v || o.username, null, o.id, o.has_avatar),
      }),
      al.username,
      al.role,
      col("student_level", "学生类别", {
        options: levels.filter(([key]) => key),
        fmt: (v) => esc(levels.find(([key]) => key === v)?.[1] || "—"),
      }),
      al.dept,
      al.lab,
      al.state,
      col("uid_number","UID",{numeric:true}),
      col("expires_on", "过期日期", { date: true }),
      al.num,
      al.year,
      al.email,
    ],
    name: "用户",
  },
  departments: {
    path: "/admin/departments",
    cols: [
      col("display_order", "显示顺序", { numeric: true }),
      al.name,
      al.desc,
      col("created_at", "创建时间", { fmt: dateFmt }),
      al.id,
    ],
    name: "部门",
  },
  invitations: {
    path: "/admin/invitations",
    cols: [
      al.id,
      col("department_name", "所属部门", {
        fmt: (v,o) => esc(v) + (o.url ? '<div class="field invite-link-field">' +
          '<span hidden id="' + inviteContextId(o.id) + '">' + esc(inviteContext(o)) + '</span>' +
          '<textarea rows="2" class="invite-url" name="invitation_link" data-invite-link readonly aria-label="邀请链接" aria-describedby="' +
          inviteContextId(o.id) + '" spellcheck="false" autocomplete="off">' +
          esc(appendPrefill(invitationUrl(o.url), o.suggestions || {}).href) + '</textarea></div>' : ""),
      }),
      col("uses","已使用次数",{numeric:true}),
      col("created_at", "创建时间", { fmt: dateFmt }),
      col("expires_at", "有效期至", { fmt: v => v == null ? "永久有效" : dateFmt(v) }),
      col("status", "状态", {
        options: [
          ["active", "可用"],
          ["expired", "已到期"],
          ["revoked", "已撤销"],
        ],
        fmt: (v) => esc(Object.hasOwn(invitationStates, v) ? invitationStates[v] : v),
      }),
    ],
    name: "邀请",
  },
  groups: {
    path: "/admin/groups",
    cols: [
      al.name,
      col("department_name", "所属部门", {
        fmt: (v, o) => esc(o.department_names?.join("、") || v || "未分配"),
      }),
      col("posix_gid", "POSIX GID", {
        numeric: true,
        fmt: (v, o) => esc(o.directory_gid ?? v ?? "未配置"),
      }),
      al.desc,
    ],
    name: "用户组",
  },
  apps: {
    path: "/admin/resources",
    fixedFilters: { kind: "application" },
    cols: [appName, { ...al.active, label: "应用状态" }, al.desc],
    name: "应用",
  },
  resources: {
    path: "/admin/resources",
    fixedFilters: { kind: "server" },
    cols: [al.name, al.active, al.desc],
    name: "服务器",
  },
  labs: {
    path: "/admin/labs",
    cols: [col("display_order", "显示顺序", { numeric: true }), al.name, al.dept, {
      ...al.active,
      fmt: (v, o) => o.can_edit === false ? esc(lookup(enabled, v)) : button(
        "toggle-lab",
        '<span aria-hidden="true"></span>' + (v ? "已启用" : "已停用"),
        "lab-switch",
        'role="switch" aria-checked="' + Boolean(v) + '" aria-label="' + esc(o.name + "启用状态") + '" data-id="' + esc(o.id) + '"',
      ),
    }, al.id],
    name: "课题组",
  },
  applications: {
    path: "/admin/applications",
    cols: [
      al.real,
      al.app,
      al.status,
      al.dept,
      al.date,
      al.num,
      al.year,
      al.email,
    ],
    name: "申请",
  },
  history: {
    path: "/me/applications",
    cols: [al.app, al.status, al.date, al.num, al.year, al.email],
    name: "申请记录",
  },
  audit: {
    path: "/admin/audit",
    cols: [al.time, al.actor, al.act, col("occurrences","次数"), al.tgt, col("client","客户端",{fmt:clientCell}), col("source_ip","来源 IP",{fmt:ipCell})],
    filters: [
      col("from","起始时间",{datetime:true}),col("to","截止时间",{datetime:true}),
      col("category","操作类别",{options:opts({portal:"门户登录",pam:"PAM 检查",session:"服务器会话",oidc:"OIDC",oauth2:"OAuth2",saml:"SAML",gate:"应用授权检查",admin:"管理操作"})}),
      al.actor,al.act,col("target_kind","对象类型",{options:["账号","服务器","应用","课题组","用户组","LDAP 用户组","部门","申请","邀请链接","系统设置","通行密钥","服务","附件","SSH 公钥"].map(x=>[x,x])}),
      al.tgt,col("source_ip","来源 IP"),col("service","服务"),col("min_occurrences","最少次数",{numeric:true}),
    ],
    name: "审计记录",
  },
  mine: {
    path: "/me/resources",
    fixedFilters: { kind: "server" },
    cols: [al.name, al.desc],
    name: "我的资源",
  },
  memberApps: {
    path: "/me/resources",
    fixedFilters: { kind: "application" },
    cols: [appName, al.desc],
    name: "我的应用",
  },
};
const qsPrefix = "t_";
function dateFmt(v) {
  if (typeof v !== "string" || !v.includes("T")) return esc(v);
  const d = new Date(v);
  return isNaN(+d) ? esc(v) : esc(d.toLocaleString("zh-CN", { hour12: false }));
}
export const displayGrid = (k, scope, readonly = false, labAdmin = false, labs = [], canShowHidden = false) =>
  '<lab-data-grid data-kind="' +
  esc(k) +
  '"' +
  (labs.length ? ' data-labs="' + esc(JSON.stringify(labs.map(({id,name,department_id,active})=>({id,name,department_id,active})))) + '"' : "") +
  (canShowHidden ? ' data-can-show-hidden' : "") +
  (scope ? ' data-department-scope="' + esc(JSON.stringify(scope)) + '"' : "") +
  (readonly ? ' data-readonly="true"' : "") + (labAdmin ? ' data-lab-admin="true"' : "") +
  "></lab-data-grid>";
export const grids = defs;
export async function allItems(path) {
  let out = [],
    page = 1,
    prev = null;
  while (true) {
    const d = await api(
      path +
        (path.includes("?") ? "&" : "?") +
        "page=" +
        page +
        "&page_size=100",
    );
    const batch = arr(d);
    if (!batch.length) return out;
    if (prev === batch[0]?.id)
      throw Error("数据分页未生效，已停止加载，请重试。");
    prev = batch[0]?.id;
    out.push(...batch);
    if (
      out.length >= Number(d.total ?? batch.length) ||
      batch.length < Number(d.page_size || 100)
    )
      return out;
    if (page++ >= 500) throw Error("可选项过多，请先缩小管理范围。");
  }
}
export function terminalLink(resource) {
  if (resource.kind !== "server" || !resource.active || !resource.terminal_url) return "";
  const path = webmuxPath(safeUrl(resource.terminal_url));
  if (!path) return "";
  return '<a class="primary" target="_blank" rel="noopener noreferrer" href="' + esc(path) + '">' + icon("terminal", 18) + '连接</a>';
}
export function serverLinks(resource) {
  const href = resource.kind === "server" && resource.active && safeUrl(resource.url);
  if (!resource.terminal_url && href && webmuxPath(href)) {
    return terminalLink({ ...resource, terminal_url: href });
  }
  const connect = terminalLink(resource);
  if (!href) return connect;
  return connect + '<a class="' + (connect ? "secondary" : "primary") +
    '" target="_blank" rel="noopener noreferrer" href="' + esc(href) + '">' + icon("external", 18) + '查看</a>';
}
export function appLink(resource) {
  const canonical = safeUrl(resource.url);
  const href = webmuxPath(canonical) || canonical;
  return href
    ? '<a class="primary" target="_blank" rel="noopener noreferrer" href="' + esc(href) + '">' + icon("external", 18) + '打开</a>'
    : '<span class="muted">未设置访问地址</span>';
}
function rowActions(k, o, readonly, labAdmin) {
  const at = 'data-id="' + esc(o.id) + '"';
  if (k === "applications" || k === "history")
    return (
      button("show-snapshot", "详情", "ghost", at) +
      (k === "applications" && o.status === "pending"
        ? button("review", "处理申请", "primary", at) +
          button("reject", "拒绝", "ghost", at)
        : "")
    );
  if (k === "labs") {
    if (o.can_edit === false) return '<span class="muted">仅可查看</span>';
    return button("edit-labs", "编辑", "secondary", at) +
      (labAdmin ? "" : button("delete-confirm", "删除", "danger", at + ' data-type="labs"'));
  }
  if (k === "apps")
    return (
      appLink(o) + button("app-sso", "接入配置", "primary", at) +
      button("app-record", "编辑应用", "secondary", at)
    );
  if (k === "invitations")
    return (o.url ? button("copy-invitation", "复制链接", "secondary", at +
      ' aria-describedby="' + inviteContextId(o.id) + '" data-invite-status="' + esc(o.status) + '"' +
      (o.expires_at == null ? "" : ' data-invite-expires-at="' + esc(o.expires_at) + '"')) : "") +
      button("invite-revoke", o.status === "active" ? "撤销邀请" : "删除", "danger", at);
  if (k === "departments")
    return (
      button("edit-departments", "编辑", "secondary", at) +
      button("copy-dept-invite", "复制申请链接", "secondary", at) +
      button("prefill-dept-invite", "预填申请链接", "ghost", at)
    );
  if (k === "resources" && (readonly || o.can_edit === false))
    return serverLinks(o) + button("resource-record", "详情", "secondary", at);
  if (k === "users" && labAdmin && o.can_edit !== true)
    return '<span class="muted">仅可查看</span>';
  if (k === "users" && readonly && o.role !== "member") {
    if (!labAdmin && o.role === "lab_admin")
      return button("edit-users", "编辑", "secondary", at);
    return '<span class="muted">仅可查看</span>';
  }
  if (k === "audit") return button("audit-detail", "详情", "ghost", at);
  if (k === "mine" || k === "memberApps") {
    return (k === "memberApps" ? appLink(o) : serverLinks(o)) + button("resource-details", "使用说明", "secondary", at);
  }
  return (
    (k === "resources" ? serverLinks(o) : "") +
    button("edit-" + k, "编辑", "secondary", at) +
    (k === "resources" ? button("manage-files", "附件", "secondary", at) : "") +
    (k === "users" && o.role === "admin"
      ? '<span class="muted">自动授权全部应用和服务器</span>'
      : k === "users" || k === "groups"
      ? button("grant-" + k, "授权", "secondary", at)
      : "")
  );
}
// Preserve keyboard position when a current ordinary list row is replaced.
// Never select/copy invitation text or restore a destructive action by name.
function rowFocusIntent(grid) {
  if (!["groups", "resources", "invitations"].includes(grid.dataset.kind)) return null;
  const focused = document.activeElement;
  if (!(focused instanceof HTMLElement) || !grid.querySelector("tbody")?.contains(focused)) return null;
  if (focused.matches("textarea[data-invite-link]")) {
    const copy = focused.closest("tr")?.querySelector('button[data-a="copy-invitation"][data-id]');
    return copy ? { invitation: true, id: copy.dataset.id } : {};
  }
  if (focused.matches("button[data-a][data-id]") &&
      ["edit-groups", "edit-resources", "resource-record", "manage-files"].includes(focused.dataset.a)) {
    return { action: focused.dataset.a, id: focused.dataset.id, type: focused.dataset.type, label: focused.textContent };
  }
  return {};
}
function restoreRowFocus(grid, intent) {
  if (!intent || document.activeElement !== document.body || !grid.isConnected) return;
  const controls = [...grid.querySelectorAll("tbody button[data-a][data-id]")];
  const matching = controls.filter(button => !button.disabled && button.dataset.id === intent.id &&
    (intent.invitation ? button.dataset.a === "copy-invitation" :
      intent.action && button.dataset.a === intent.action && button.dataset.type === intent.type &&
      button.textContent === intent.label));
  const target = matching.length === 1 && (intent.invitation ?
    matching[0].closest("tr")?.querySelector("textarea[data-invite-link]") : matching[0]);
  (target || grid.querySelector(".refresh-grid"))?.focus({ preventScroll: true });
}
export class DataGrid extends HTMLElement {
  connectedCallback() {
    const k = this.dataset.kind;
    this.def = defs[k];
    if (!this.def) return;
    this.page = 1;
    this.size = pageSize();
    const ordered = k === "labs" || k === "departments";
    this.defaultSort = ordered ? "display_order" : k==="audit" ? "occurred_at" : "id";
    this.defaultOrder = ordered ? "asc" : "desc";
    this.sort = this.defaultSort;
    this.order = this.defaultOrder;
    this.search = "";
    this.filters = {};
    this.generation = 0;
    this.departmentScope = this.dataset.departmentScope
      ? JSON.parse(this.dataset.departmentScope)
      : null;
    this.department = this.departmentScope?.defaultId
      ? String(this.departmentScope.defaultId)
      : "";
    this.labs = JSON.parse(this.dataset.labs || "[]");
    this.readUrl();
    const view = this.initialPageView;
    delete this.initialPageView;
    if (view) {
      this.page = view.page;
      this.size = view.size;
      this.sort = view.sort;
      this.order = view.order;
      this.search = view.search;
      this.filters = { ...view.filters };
      if (this.departmentScope && (view.department === "" || view.department === "unassigned" || (k === "users" && view.department === "global_admin") ||
          this.departmentScope.items.some(d => String(d.id) === view.department))) this.department = view.department;
    }
    this.build();
    if (view) {
      this.querySelector(".toggle-filters").setAttribute("aria-expanded", String(view.expanded));
      this.updateToolbar();
      this.writeUrl();
    }
    this.initialPageReady = this.refresh();
    this.onVisible = () => {
      if (document.visibilityState === "visible" && this.isConnected)
        this.refresh();
    };
    document.addEventListener("visibilitychange", this.onVisible);
  }
  capturePageView() {
    return { page: this.page, size: this.size, sort: this.sort, order: this.order,
      search: this.search, filters: { ...this.filters }, department: this.department,
      expanded: this.querySelector(".toggle-filters")?.getAttribute("aria-expanded") === "true" };
  }
  disconnectedCallback() {
    document.removeEventListener("visibilitychange", this.onVisible);
    clearTimeout(this.delay);
    this.generation++;
  }
  readUrl() {
    const u = new URLSearchParams(location.hash.split("?")[1] || "");
    if (this.departmentScope && u.has("view_department")) {
      const v = u.get("view_department");
      this.department =
        v === "unassigned" || (this.dataset.kind === "users" && v === "global_admin") ||
        this.departmentScope.items.some((d) => String(d.id) === v)
          ? v
          : "";
    }
    for (const [n, v] of u) {
      if (!n.startsWith(qsPrefix)) continue;
      const k = n.slice(qsPrefix.length);
      if (
        k === "sort" &&
        (v === "id" || this.def.cols.some((c) => c.key === v))
      )
        this.sort = v;
      else if (k === "order") this.order = v === "asc" ? "asc" : "desc";
      else if (k === "page") this.page = Math.max(1, parseInt(v) || 1);
      else if (k === "q") this.search = v.slice(0, 160);
      else if (k === "lab_id" && this.dataset.kind === "users") this.filters.lab_id = v;
      else if (!["lab_name", "department_name"].includes(k) && (this.def.filters || this.def.cols).some((c) => c.key === k))
        this.filters[k] = v.slice(0, 160);
    }
  }
  writeUrl() {
    const p = location.hash.split("?")[0];
    const a = new URLSearchParams();
    if (this.search) a.set("t_q", this.search);
    if (this.departmentScope)
      a.set("view_department", this.department || "all");
    for (const [k, v] of Object.entries(this.filters))
      if (v) a.set(qsPrefix + k, v);
    if (this.sort !== this.defaultSort) a.set("t_sort", this.sort);
    if (this.order !== this.defaultOrder) a.set("t_order", this.order);
    if (this.page !== 1) a.set("t_page", this.page);
    history.replaceState(null, "", p + (a.size ? "?" + a : ""));
  }
  syncLabs() {
    const select = this.querySelector("#flt-lab_id");
    if (!select) return;
    const departments = new Map((this.departmentScope?.items || []).map(d => [String(d.id), d.name]));
    select.replaceChildren(new Option("不限", ""), new Option("未设置课题组", "unassigned"));
    for (const lab of this.labs) {
      if (this.department && String(lab.department_id) !== this.department) continue;
      const dept = !this.department && departments.get(String(lab.department_id));
      select.add(new Option((dept ? dept + " / " : "") + lab.name + (lab.active === false ? "（已停用）" : ""), String(lab.id)));
    }
    select.value = this.filters.lab_id || "";
    if (!select.value) {
      delete this.filters.lab_id;
      select.value = "";
    }
  }
  build() {
    const d = this.def;
    const filters = (d.filters || d.cols)
      .filter(c => c.key !== "department_name")
      .map(c => c.key === "lab_name" ? {...c, key:"lab_id", options:[]} : c)
      .map(
        (c) =>
          '<div class="field"><label for="flt-' +
          c.key +
          '">' +
          esc(c.label) +
          "</label>" +
          (c.options
            ? '<select id="flt-' +
              c.key +
              '" data-filter-key="' +
              c.key +
              '"><option value="">不限</option>' +
              c.options
                .map(
                  ([v, l]) =>
                    '<option value="' +
                    esc(v) +
                    '" ' +
                    (this.filters[c.key] === v ? "selected" : "") +
                    ">" +
                    esc(l) +
                    "</option>",
                )
                .join("") +
              "</select>"
            : '<input id="flt-' +
              c.key +
              '" data-filter-key="' +
              c.key +
              '" type="' +
              (c.datetime ? "datetime-local" : c.date ? "date" : "search") +
              '" ' +
              (c.numeric ? 'inputmode="numeric"' : "") +
              ' value="' +
              esc(this.filters[c.key] || "") +
              '" maxlength="160">') +
          "</div>",
      )
      .join("");
    const dept = this.departmentScope
      ? '<div class="field grid-dept"><label for="grid-department">查看部门</label><div class="dept-control"><select id="grid-department"><option value="">所有部门</option><option value="unassigned">未分配部门</option>' +
        (this.dataset.kind === "users" ? '<option value="global_admin">全局管理员</option>' : "") +
        this.departmentScope.items
          .map(
            (d) =>
              '<option value="' +
              esc(d.id) +
              '" ' +
              (this.department === String(d.id) ? "selected" : "") +
              ">" +
              esc(d.name) +
              "</option>",
          )
          .join("") +
        '</select>' + button("save-dept-view", icon("favorite", 18), "secondary") + '</div></div>'
      : "";
    this.innerHTML =
      '<div class="grid-tools">' + dept +
      '<div class="field grid-query"><label for="grid-search">搜索' + esc(d.name) +
      '</label><div class="query-control">' + icon("search", 16) +
      '<input type="search" id="grid-search" placeholder="' + (this.dataset.kind === "audit" ? "姓名、账号、应用、服务器或操作" : "输入关键词") + '" maxlength="160" value="' +
      esc(this.search) + '"></div></div>' +
      (this.hasAttribute("data-can-show-hidden")
        ? '<label class="show-hidden-apps"><input type="checkbox" data-show-hidden>显示隐藏应用</label>' : "") +
      '<div class="grid-commands"><button type="button" class="secondary toggle-filters" aria-expanded="' +
      Boolean(Object.keys(this.filters).length) + '">' + icon("filter", 16) +
      '<span>组合筛选</span><span class="filter-total" hidden></span></button>' +
      '<button class="ghost clear-grid" type="button">清除筛选</button>' +
      '<button class="secondary refresh-grid" type="button" title="刷新" aria-label="刷新当前列表">' +
      icon("refresh", 17) + '</button></div>' +
      '<p class="grid-count muted" role="status" aria-live="polite">正在加载…</p></div>' +
      (this.dataset.kind === "audit" ? '<p class="muted log-window-hint">' + esc(logWindowHint) + '</p>' : "") +
      '<div class="filters" hidden><div class="filter-fields">' + filters +
      '</div></div><div class="grid-error form-error" role="alert" hidden></div><div class="table-wrap" tabindex="0" aria-label="可横向滚动的' +
      esc(d.name) +
      '表格"><table><caption class="screen-reader">' +
      esc(d.name) +
      "</caption><thead><tr>" +
      d.cols
        .map(
          (c) =>
            '<th scope="col" data-sort-th="' +
            c.key +
            '"><button type="button" data-sort="' +
            c.key +
            '">' +
            esc(c.label) +
            ' <span aria-hidden="true"></span></button></th>',
        )
        .join("") +
      (this.dataset.kind === "audit" ? '<th scope="col">详情</th>' : '<th scope="col">操作</th>') +
      '</tr></thead><tbody></tbody></table></div>' + pager("列表分页");
    // Narrow application cards use CSS grid. Pin the native table semantics for
    // browsers that drop them when a table descendant changes its display mode.
    {
      this.querySelector("table").setAttribute("role", "table");
      this.querySelectorAll("thead,tbody").forEach((e) =>
        e.setAttribute("role", "rowgroup"),
      );
      this.querySelector("thead tr").setAttribute("role", "row");
      this.querySelectorAll("thead th").forEach((e) =>
        e.setAttribute("role", "columnheader"),
      );
    }
    this.syncLabs();
    if (["unassigned", "global_admin"].includes(this.department))
      this.querySelector("#grid-department").value = this.department;
    this.updateToolbar();
    this.onclick = (e) => {
      const b = e.target.closest("button");
      if (!b) return;
      if (b.classList.contains("toggle-filters")) {
        b.setAttribute("aria-expanded", String(b.getAttribute("aria-expanded") !== "true"));
        this.updateToolbar();
        return;
      }
      if (b.dataset.sort) {
        this.order =
          this.sort === b.dataset.sort && this.order === "asc" ? "desc" : "asc";
        this.sort = b.dataset.sort;
        this.page = 1;
        this.apply();
      }
      if (b.classList.contains("refresh-grid")) {
        this.refresh();
        return;
      }
      if (b.classList.contains("clear-grid")) {
        this.search = "";
        this.filters = {};
        this.department = String(this.departmentScope?.defaultId || "");
        this.page = 1;
        this.sort = this.defaultSort;
        this.order = this.defaultOrder;
        this.build();
        this.querySelector(".clear-grid").focus({ preventScroll: true });
        this.apply();
      }
    };
    this.oninput = (e) => {
      if (e.target.hasAttribute("data-show-hidden")) {
        this.page = 1;
        return this.apply();
      }
      if (e.target.id === "grid-department") {
        this.department = e.target.value;
        this.syncLabs();
        this.page = 1;
        return this.apply();
      }
      if (e.target.id === "grid-search") this.search = e.target.value.trim();
      else if (e.target.dataset.filterKey) {
        if (e.target.value)
          this.filters[e.target.dataset.filterKey] = e.target.value.trim();
        else delete this.filters[e.target.dataset.filterKey];
      } else return;
      this.page = 1;
      clearTimeout(this.delay);
      this.delay = setTimeout(() => this.apply(), 230);
    };
  }
  updateToolbar() {
    const favorite = this.querySelector('[data-a="save-dept-view"]');
    if (favorite) {
      const saved = this.department === String(this.departmentScope.defaultId || "");
      const temporary = ["unassigned", "global_admin"].includes(this.department);
      const title = temporary ? "此选项仅用于临时筛选" : saved ? "当前为默认视图" : "设为默认视图";
      favorite.title = title;
      favorite.setAttribute("aria-label", title);
      favorite.setAttribute("aria-pressed", String(saved));
      favorite.disabled = saved || temporary;
    }
    const toggle = this.querySelector(".toggle-filters");
    this.querySelector(".filters").hidden = toggle.getAttribute("aria-expanded") !== "true";
    const count = Object.values(this.filters).filter(Boolean).length;
    const badge = toggle.querySelector(".filter-total");
    badge.textContent = String(count);
    badge.hidden = !count;
  }
  apply(previousPagerFocus = null) {
    this.updateToolbar();
    clearTimeout(this.delay);
    this.writeUrl();
    return this.refresh(previousPagerFocus);
  }
  async refresh(previousPagerFocus = null) {
    const token = ++this.generation;
    const url = new URLSearchParams({
      page: String(this.page),
      page_size: String(this.size),
      sort: this.sort,
      order: this.order,
    });
    if (this.querySelector("[data-show-hidden]:checked")) url.set("show_hidden", "true");
    if (this.search) url.set("q", this.search);
    if (this.departmentScope && this.department)
      url.set("filter.department_id", this.department);
    this.setAttribute("aria-busy", "true");
    const nav = this.querySelector(".grid-pager");
    const pageFocus = captureLogPagerFocus(nav) ?? previousPagerFocus;
    nav.inert = true;
    const warn = this.querySelector(".grid-error");
    warn.hidden = true;
    let validatingAuditFilters = this.dataset.kind === "audit";
    try {
      for (const [k, v] of Object.entries(this.filters))
        if (v) url.set("filter." + k, this.dataset.kind === "audit" && ["from", "to"].includes(k)
          ? localLogTime(v, k === "to") : v);
      for (const [k, v] of Object.entries(this.def.fixedFilters || {}))
        url.set("filter." + k, v);
      if (this.dataset.kind === "audit") {
        checkLogTimeOrder(url);
        if (url.has("filter.min_occurrences"))
          checkPositiveLogInt64(url.get("filter.min_occurrences"), "最少次数", { allowLeadingZeros: true });
      }
      validatingAuditFilters = false;
      const d = await api(this.def.path + "?" + url);
      if (token !== this.generation || !this.isConnected) return;
      if (
        !Array.isArray(d?.items) || !Number.isSafeInteger(d.total) || d.total < 0 ||
        !Number.isSafeInteger(d.page) || d.page < 1 ||
        !Number.isSafeInteger(d.page_size) || d.page_size < 1
      ) throw Error(this.dataset.kind === "audit" ? "未取得有效的日志数据，请刷新重试。" : "未取得有效的列表数据，请刷新重试。");
      let rows = arr(d).map((o) => ({ ...o.snapshot, ...o }));
      this.rows = rows;
      const total = Number(d.total ?? rows.length),
        pages = Math.max(
          1,
          Math.ceil(total / Number(d.page_size || this.size)),
        );
      if (this.page > pages) {
        this.page = pages;
        return this.apply(pageFocus);
      }
      this.querySelector(".grid-count").textContent = "共 " + total + " 条";
      const rowFocus = rowFocusIntent(this);
      const restoreScroll = captureGridScroll(this, !this.revealPage && !pageFocus);
      this.querySelector("tbody").innerHTML = rows.length
        ? rows
            .map(
              (o) =>
                "<tr>" +
                this.def.cols
                  .map(
                    (c) =>
                      '<td data-label="' + esc(c.label) + '">' +
                      (o[c.key] == null
                        ? c.key === "expires_on" && o[c.key] === null
                          ? "不限期"
                          : (["groups","audit"].includes(this.dataset.kind) || c.key === "real_name" || (this.dataset.kind === "invitations" && c.key === "expires_at" && o[c.key] === null)) && c.fmt
                            ? c.fmt(o[c.key], o)
                            : "—"
                        : c.fmt
                          ? c.fmt(o[c.key], o)
                          : c.key === "submitted_at" || c.key === "occurred_at"
                            ? dateFmt(o[c.key])
                            : esc(o[c.key])) +
                      "</td>",
                  )
                  .join("") +
                ('<td><div class="table-actions">' +
                    rowActions(
                      this.dataset.kind,
                      o,
                      this.dataset.readonly === "true",
                      this.dataset.labAdmin === "true",
                    ) +
                    "</div></td>") +
                "</tr>",
            )
            .join("")
        : '<tr><td colspan="' +
          (this.def.cols.length + 1) +
          '">' +
          (this.search || this.department || Object.keys(this.filters).length
            ? empty("未找到记录", "可以清除筛选或更换关键词。")
            : empty("暂无记录", "")) +
          "</td></tr>";
      {
        this.querySelectorAll("tbody tr").forEach((e) =>
          e.setAttribute("role", "row"),
        );
        this.querySelectorAll("tbody td").forEach((e) =>
          e.setAttribute("role", "cell"),
        );
      }
      nav.inert = false;
      updatePager(this, this.page, pages, this.size, (page, size) => {
        this.page = page;
        this.size = size;
        this.revealPage = true;
        this.apply();
      });
      if (this.revealPage) {
        this.revealPage = false;
        const table = this.querySelector(".table-wrap");
        if (table.getBoundingClientRect().top < 0)
          table.scrollIntoView({ block: "start" });
      }
      if (pageFocus) restoreLogPagerFocus(nav, pageFocus);
      restoreRowFocus(this, rowFocus);
      this.querySelectorAll("[data-sort-th]").forEach((th) => {
        const selected = th.dataset.sortTh === this.sort;
        th.setAttribute(
          "aria-sort",
          selected
            ? this.order === "asc"
              ? "ascending"
              : "descending"
            : "none",
        );
        th.querySelector("span").textContent = selected
          ? this.order === "asc"
            ? "↑"
            : "↓"
          : "↕";
      });
      restoreScroll();
    } catch (e) {
      if (token !== this.generation) return;
      nav.hidden = true;
      warn.hidden = false;
      warn.textContent = e.message;
      this.querySelector(".grid-count").textContent = validatingAuditFilters ? "筛选条件无效" : "加载失败";
      const rowFocus = rowFocusIntent(this);
      this.querySelector("tbody").replaceChildren();
      restoreRowFocus(this, rowFocus);
      if (this.dataset.kind !== "audit" && pageFocus && this.isConnected && document.activeElement === document.body)
        this.querySelector(".refresh-grid")?.focus({ preventScroll: true });
    } finally {
      if (token === this.generation) this.removeAttribute("aria-busy");
    }
  }
}
if (
  typeof customElements !== "undefined" &&
  !customElements.get("lab-data-grid")
)
  customElements.define("lab-data-grid", DataGrid);
