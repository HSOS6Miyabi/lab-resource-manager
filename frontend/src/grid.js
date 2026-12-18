import { api, arr, esc, button, badge, empty } from "./ui.js";
const col = (key, label, opt = {}) => ({ key, label, ...opt }),
  opts = (o) => Object.entries(o),
  lookup = (o, k) => o[k] || k;
const st = { pending: "待审批", approved: "已通过", rejected: "未通过" },
  us = { active: "已启用", disabled: "已停用", deleted: "已删除" },
  kind = { server: "服务器", application: "应用程序" },
  at = { new: "首次申请", renewal: "延期申请" },
  rl = { member: "成员", lab_admin: "课题组管理员", department_admin: "部门管理员", admin: "全局管理员" },
  enabled = { true: "已启用", false: "已停用" };
const al = {
  id: col("id", "编号", { numeric: true }),
  name: col("name", "名称"),
  status: col("status", "状态", { options: opts(st), fmt: (v) => badge(v) }),
  kind: col("kind", "类型", {
    options: opts(kind),
    fmt: (v) => esc(lookup(kind, v)),
  }),
  app: col("kind", "申请类型", {
    options: opts(at),
    fmt: (v) => esc(lookup(at, v)),
  }),
  active: col("active", "状态", {
    options: opts(enabled),
    fmt: (v) => esc(lookup(enabled, v)),
  }),
  state: col("state", "账号状态", { options: opts(us), fmt: (v) => badge(v) }),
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
  act: col("action", "操作"),
  tgt: col("target", "对象"),
  actor: col("actor_id", "操作人", { numeric: true }),
  time: col("occurred_at", "时间"),
};
const defs = {
  users: {
    path: "/admin/users",
    cols: [
      al.real,
      al.username,
      al.role,
      al.state,
      al.dept,
      al.num,
      al.year,
      al.email,
    ],
    name: "用户",
  },
  departments: {
    path: "/admin/departments",
    cols: [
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
      col("department_name", "所属部门"),
      col("created_at", "创建时间", { fmt: dateFmt }),
      col("expires_at", "有效期至", { fmt: dateFmt }),
      col("status", "状态", {
        options: [
          ["active", "可用"],
          ["expired", "已到期"],
          ["revoked", "已撤销"],
        ],
        fmt: (v) =>
          esc(
            {
              active: "可用",
              expired: "已到期",
              used: "已使用",
              revoked: "已撤销",
            }[v] || v,
          ),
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
        fmt: (v) => esc(v ?? "未配置"),
      }),
      al.desc,
    ],
    name: "用户组",
  },
  apps: {
    path: "/admin/resources",
    fixedFilters: { kind: "application" },
    cols: [al.name, { ...al.active, label: "资源状态" }, al.desc],
    name: "应用",
  },
  resources: {
    path: "/admin/resources",
    cols: [al.name, al.kind, al.active, al.desc],
    name: "资源",
  },
  labs: {
    path: "/admin/labs",
    cols: [al.name, al.dept, al.active, al.id],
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
    cols: [al.time, al.act, al.tgt, al.actor],
    name: "审计记录",
  },
  mine: {
    path: "/me/resources",
    cols: [al.name, al.kind, al.desc],
    name: "我的资源",
  },
};
const qsPrefix = "t_";
function dateFmt(v) {
  if (typeof v !== "string" || !v.includes("T")) return esc(v);
  const d = new Date(v);
  return isNaN(+d) ? esc(v) : esc(d.toLocaleString("zh-CN", { hour12: false }));
}
export const displayGrid = (k, scope, readonly = false, labAdmin = false) =>
  '<lab-data-grid data-kind="' +
  esc(k) +
  '"' +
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
  if (k === "apps")
    return (
      (o.active === true
        ? button("app-sso", "接入配置", "primary", at)
        : '<span class="muted">启用后可配置接入</span>') +
      button("app-record", "编辑应用", "secondary", at)
    );
  if (k === "invitations")
    return o.status === "active"
      ? button("invite-revoke", "撤销邀请", "danger", at)
      : "";
  if (k === "departments")
    return (
      button("edit-departments", "编辑", "secondary", at) +
      button("copy-dept-invite", "复制申请链接", "secondary", at) +
      button("prefill-dept-invite", "预填申请链接", "ghost", at)
    );
  if (k === "resources" && (readonly || o.can_edit === false))
    return button("resource-record", "详情", "secondary", at);
  const roleAction = k === "users" && !labAdmin && (
    o.role === "lab_admin" || (o.role === "member" && o.lab_id && o.department_id && o.state === "active")
  ) ? button("lab-administrator", o.role === "lab_admin" ? "撤销课题组管理员" : "设为课题组管理员", "ghost",
    at + ' data-enabled="' + (o.role !== "lab_admin") + '"') : "";
  if (k === "users" && readonly && o.role !== "member")
    return roleAction || '<span class="muted">仅可查看</span>';
  if (k === "audit") return "";
  if (k === "mine")
    return button("resource-details", "使用说明", "secondary", at);
  return (
    button("edit-" + k, "编辑", "secondary", at) + roleAction +
    (k === "resources" ? button("manage-files", "附件", "secondary", at) : "") +
    (k === "users" || k === "groups"
      ? button("grant-" + k, "授权", "secondary", at)
      : "")
  );
}
export class DataGrid extends HTMLElement {
  connectedCallback() {
    const k = this.dataset.kind;
    this.def = defs[k];
    if (!this.def) return;
    this.page = 1;
    this.size = 25;
    this.sort = "id";
    this.order = "desc";
    this.search = "";
    this.filters = {};
    this.generation = 0;
    this.departmentScope = this.dataset.departmentScope
      ? JSON.parse(this.dataset.departmentScope)
      : null;
    this.department = this.departmentScope?.defaultId
      ? String(this.departmentScope.defaultId)
      : "";
    this.readUrl();
    this.build();
    this.refresh();
    this.onVisible = () => {
      if (document.visibilityState === "visible" && this.isConnected)
        this.refresh();
    };
    document.addEventListener("visibilitychange", this.onVisible);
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
        v === "unassigned" ||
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
      else if (this.def.cols.some((c) => c.key === k))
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
    if (this.sort !== "id") a.set("t_sort", this.sort);
    if (this.order !== "desc") a.set("t_order", this.order);
    if (this.page !== 1) a.set("t_page", this.page);
    history.replaceState(null, "", p + (a.size ? "?" + a : ""));
  }
  build() {
    const d = this.def;
    const filters = d.cols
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
              (c.date ? "date" : "search") +
              '" ' +
              (c.numeric ? 'inputmode="numeric"' : "") +
              ' value="' +
              esc(this.filters[c.key] || "") +
              '" maxlength="160">') +
          "</div>",
      )
      .join("");
    const dept = this.departmentScope
      ? '<div class="field"><label for="grid-department">查看部门</label><select id="grid-department"><option value="">所有部门</option><option value="unassigned">未分配部门</option>' +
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
        '</select><button type="button" class="ghost" data-a="save-dept-view">设为默认视图</button></div>'
      : "";
    this.innerHTML =
      '<div class="grid-tools">' +
      dept +
      '<div class="field"><label for="grid-search">搜索' +
      esc(d.name) +
      '</label><input type="search" id="grid-search" placeholder="输入关键词" maxlength="160" value="' +
      esc(this.search) +
      '"></div><details class="filters" ' +
      (Object.keys(this.filters).length ? "open" : "") +
      '><summary>组合筛选</summary><p class="muted">仅显示同时满足以下条件的记录。</p><div class="filter-fields">' +
      filters +
      '</div></details><button class="ghost clear-grid" type="button">清除筛选</button><button class="secondary refresh-grid" type="button" aria-label="刷新当前列表">刷新</button></div><p class="grid-count muted" role="status" aria-live="polite">正在加载…</p><div class="grid-error form-error" role="alert" hidden></div><div class="table-wrap" tabindex="0" aria-label="可横向滚动的' +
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
      (this.dataset.kind === "audit" ? "" : '<th scope="col">操作</th>') +
      '</tr></thead><tbody></tbody></table></div><div class="grid-pager"><button type="button" class="secondary" data-step="-1">上一页</button><span class="page-n"></span><button type="button" class="secondary" data-step="1">下一页</button></div>';
    // Narrow application cards use CSS grid. Pin the native table semantics for
    // browsers that drop them when a table descendant changes its display mode.
    if (["apps", "groups"].includes(this.dataset.kind)) {
      this.querySelector("table").setAttribute("role", "table");
      this.querySelectorAll("thead,tbody").forEach((e) =>
        e.setAttribute("role", "rowgroup"),
      );
      this.querySelector("thead tr").setAttribute("role", "row");
      this.querySelectorAll("thead th").forEach((e) =>
        e.setAttribute("role", "columnheader"),
      );
    }
    if (this.department === "unassigned")
      this.querySelector("#grid-department").value = "unassigned";
    this.onclick = (e) => {
      const b = e.target.closest("button");
      if (!b) return;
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
        this.page = 1;
        this.sort = "id";
        this.order = "desc";
        this.build();
        this.apply();
      }
      if (b.dataset.step) {
        this.page += Number(b.dataset.step);
        this.apply();
      }
    };
    this.oninput = (e) => {
      if (e.target.id === "grid-department") {
        this.department = e.target.value;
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
  apply() {
    clearTimeout(this.delay);
    this.writeUrl();
    this.refresh();
  }
  async refresh() {
    const token = ++this.generation;
    const url = new URLSearchParams({
      page: String(this.page),
      page_size: String(this.size),
      sort: this.sort,
      order: this.order,
    });
    if (this.search) url.set("q", this.search);
    if (this.departmentScope && this.department)
      url.set("filter.department_id", this.department);
    for (const [k, v] of Object.entries(this.filters))
      if (v) url.set("filter." + k, v);
    for (const [k, v] of Object.entries(this.def.fixedFilters || {}))
      url.set("filter." + k, v);
    this.setAttribute("aria-busy", "true");
    const warn = this.querySelector(".grid-error");
    warn.hidden = true;
    try {
      const d = await api(this.def.path + "?" + url);
      if (token !== this.generation || !this.isConnected) return;
      let rows = arr(d).map((o) => ({ ...o.snapshot, ...o }));
      this.rows = rows;
      const total = Number(d.total ?? rows.length),
        pages = Math.max(
          1,
          Math.ceil(total / Number(d.page_size || this.size)),
        );
      if (this.page > pages) {
        this.page = pages;
        return this.apply();
      }
      this.querySelector(".grid-count").textContent = "共 " + total + " 条";
      this.querySelector("tbody").innerHTML = rows.length
        ? rows
            .map(
              (o) =>
                "<tr>" +
                this.def.cols
                  .map(
                    (c) =>
                      "<td>" +
                      (o[c.key] == null
                        ? c.key === "expires_on" && o[c.key] === null
                          ? "不限期"
                          : this.dataset.kind === "groups" && c.fmt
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
                (this.dataset.kind === "audit"
                  ? ""
                  : '<td><div class="table-actions">' +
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
          empty("未找到记录", "可以清除筛选或更换关键词。") +
          "</td></tr>";
      if (["apps", "groups"].includes(this.dataset.kind)) {
        this.querySelectorAll("tbody tr").forEach((e) =>
          e.setAttribute("role", "row"),
        );
        this.querySelectorAll("tbody td").forEach((e) =>
          e.setAttribute("role", "cell"),
        );
      }
      this.querySelector(".page-n").textContent = this.page + " / " + pages;
      this.querySelector('[data-step="-1"]').disabled = this.page <= 1;
      this.querySelector('[data-step="1"]').disabled = this.page >= pages;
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
    } catch (e) {
      if (token !== this.generation) return;
      warn.hidden = false;
      warn.textContent = e.message;
      this.querySelector(".grid-count").textContent = "加载失败";
      this.querySelector("tbody").replaceChildren();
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
