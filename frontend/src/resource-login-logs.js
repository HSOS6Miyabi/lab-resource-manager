import { ipCell, clientCell } from "./log-origin.js";
import { captureGridScroll } from "./page-refresh.js";
import { checkLogTimeOrder, checkPositiveLogInt64, localLogTime, logWindowHint } from "./log-time.js";
export { localLogTime } from "./log-time.js";
import { personCell } from "./person-cell.js";
import { captureLogPagerFocus, pageSize, pager, restoreLogPagerFocus, updatePager } from "./pagination.js";
import { api, esc, field, form, heading, empty as emptyState, icon } from "./ui.js";

const memberPath = "/me/resource-login-logs";
const adminPath = "/admin/resource-login-logs";
export const loginRetentionEndpoint =
  "/admin/settings/resource-login-retention";

const kinds = {
  login:"登录资源中心",
  issued:"已签发登录凭据",
  session: "会话已打开",
  authentication: "身份认证",
  authorization: "访问授权检查",
};
const sources = { oidc:"OIDC",oauth2:"OAuth2",saml:"SAML",portal:"资源中心", pam: "Linux PAM", sso_gate: "应用授权网关" };
const results = { success: "成功", allowed: "已允许", denied: "已拒绝" };
const resourceKinds = { portal:"门户", server: "服务器", application: "应用程序" };
const services = {
  "auth.login":"账号密码", "auth.passkey.login":"通行密钥", "sso.login":"单点登录",
  sshd: "SSH（sshd）",
  login: "系统登录",
  pam: "其他 PAM 服务",
  sso_gate: "应用授权网关",
};
const empty = "未记录";
const pamServiceCode = /^[A-Za-z0-9._-]{1,48}$/;
const columns = [
  ["occurred_at", "最近时间"],
  ["username", "账号"],
  ["resource_name", "资源"],
  ["kind", "事件"],
  ["result", "结果"],
  ["occurrences", "次数"],
  ["source", "来源"],
  ["client", "客户端"],
  ["source_ip", "来源 IP"],
];

const lookup = (labels, key) =>
  Object.hasOwn(labels, key) ? labels[key] : empty;
const filterList = {
  from: "起始时间",
  to: "截止时间",
  id: "记录编号",
  user_id: "账号编号",
  username: "用户名",
  resource_id: "资源编号",
  resource_name: "资源名称",
  resource_kind: "资源类型",
  source: "记录来源",
  kind: "事件类型",
  result: "结果",
  service: "服务",
  source_ip: "来源 IP",
  min_occurrences:"最少次数",
};

const filtersFor = (admin) =>
  Object.keys(filterList).filter(
    (k) => admin || !["username", "user_id"].includes(k),
  );
const zone =
  Intl.DateTimeFormat().resolvedOptions().timeZone || "浏览器本地时间";
const timeFormat = new Intl.DateTimeFormat("zh-CN", {
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hourCycle: "h23",
});

export function logFilterParams(data, admin, state) {
  const p = new URLSearchParams({
    page: String(state.page),
    page_size: String(state.size),
    sort: state.sort,
    order: state.order,
  });
  const search = String(data.get("q") ?? "").trim();
  if (search) p.set("q", search);
  for (const key of filtersFor(admin)) {
    let value = String(data.get(key) ?? "").trim();
    if (!value) continue;
    if (key === "from" || key === "to") value = localLogTime(value);
    if (key === "service" && !pamServiceCode.test(value)) {
      throw Error(
        "服务名只允许英文、数字、点、短横线和下划线，最多 48 个字符。",
      );
    }
    if (["id", "user_id", "resource_id", "min_occurrences"].includes(key))
      checkPositiveLogInt64(value, filterList[key]);
    p.set("filter." + key, value);
  }
  checkLogTimeOrder(p);
  return p;
}

export function retentionDays(value) {
  if (!/^[1-9][0-9]{0,3}$/.test(String(value)) || Number(value) > 3650) {
    throw Error("请输入 1 至 3650 天的整数。");
  }
  return Number(value);
}

export async function loginRetentionPanel() {
  const response = await api(loginRetentionEndpoint);
  const days = retentionDays(response?.days);
  return (
    '<section class="stack login-retention-panel" aria-labelledby="login-retention-title">' +
    '<header><h3 id="login-retention-title">资源登录日志保留</h3>' +
    '<p class="muted">登录与访问日志只读。到期记录由系统定期清理，不提供手动删除。</p></header>' +
    form(
      "resource-login-retention",
      field("days", "保留天数", {
        value: days,
        required: true,
        attrs: 'inputmode="numeric" maxlength="4" autocomplete="off"',
        help: "可设 1 到 3650 天。缩短期限会让旧记录在之后的清理中到期。",
      }),
      "保存保留期限",
    ) +
    "</section>"
  );
}

export function resourceLoginLogsPage(admin) {
  const title = admin ? "资源登录日志" : "我的登录日志";
  const sub = admin
    ? "查看管理范围内的门户登录、应用登录和服务器访问记录。"
    : "查看门户登录、应用登录和服务器访问记录。";
  return (
    heading("ACCESS HISTORY", title, sub) +
    '<details class="resource-login-explainer"><summary>如何解读登录记录？</summary>' +
    '<p>应用登录凭据签发后，应用还需完成本地登录。</p><p>主机报告“会话已打开”时，表示会话已建立。身份认证通过不代表已登录，应用授权检查通过也不代表用户打开了应用。</p>' +
    '<p>同一账号在同一服务器上的 PAM 记录按事件、结果、来源 IP 和客户端分别计数。相邻记录间隔不超过 5 分钟就合并显示，每次从最新记录重新计时。会话明细逐条保留。</p><p>地区根据来源 IP 估算。控制台登录可能没有远端 IP。时间按本地时区显示。</p></details>' +
    '<section class="card resource-login-card" aria-label="' +
    esc(title) +
    '列表">' +
    "<lab-resource-login-logs" +
    (admin ? ' data-admin="true"' : "") +
    "></lab-resource-login-logs></section>"
  );
}

function searchControls(admin) {
  const select = (key, opts) =>
    field(key, filterList[key], {
      type: "select",
      options: [["", "不限"], ...Object.entries(opts)],
    });
  const search = (key, placeholder) =>
    field(key, filterList[key], {
      type: "search",
      placeholder,
      attrs: 'maxlength="100" autocomplete="off"',
    });
  const ident = (key) =>
    field(key, filterList[key], {
      attrs: 'inputmode="numeric" maxlength="19" autocomplete="off"',
    });
  return (
    '<form class="login-log-filter-form"><div class="grid-tools">' +
    field("q", "搜索日志", {
      type: "search",
      placeholder: admin ? "姓名、账号、应用、服务器、协议或 IP" : "应用、服务器、登录方式或 IP",
      attrs: 'maxlength="100" autocomplete="off"',
    }) +
    field("from", "起始时间", {
      type: "datetime-local",
      attrs: 'step="1"',

    }) +
    field("to", "截止时间", { type: "datetime-local", attrs: 'step="1"' }) +
    '<div class="grid-commands"><button class="secondary" type="button" data-log-more aria-expanded="false">' +
    icon("filter", 16) + '组合筛选</button>' +
    '<button type="submit" class="primary">应用筛选</button>' +
    '<button type="button" class="ghost" data-log-reset>清除筛选</button>' +
    '<button class="secondary" type="button" data-log-refresh>刷新日志</button></div></div>' +
    '<p class="muted log-window-hint">' + esc(logWindowHint) + '</p>' +
    '<div class="filters" hidden>' +
    '<p class="muted">只显示同时满足所有条件的记录。</p><div class="login-log-filter-fields">' +
    (admin ? search("username", "按用户名查找") + ident("user_id") : "") +
    search("resource_name", "按资源名称查找") +
    select("resource_kind", resourceKinds) +
    select("source", sources) +
    select("kind", kinds) +
    select("result", results) +
    field("service", "服务", {
      type: "search",
      placeholder: "输入完整服务名",
      attrs:
        'list="resource-login-service-options" maxlength="48" autocomplete="off"',
      help: "精确匹配，例如 sshd 或 sshd-lab。",
    }) +
    '<datalist id="resource-login-service-options">' +
    Object.entries(services)
      .map(
        ([code, label]) =>
          '<option value="' +
          esc(code) +
          '" label="' +
          esc(label) +
          '"></option>',
      )
      .join("") +
    "</datalist>" +
    search("source_ip", "例如 203.0.113.10") +
    ident("min_occurrences") +
    ident("resource_id") +
    ident("id") +
    '</div>' +
    '</div><p class="form-error" role="alert" tabindex="-1" hidden></p></form>'
  );
}

export function timestamp(value) {
  const date = new Date(typeof value === "string" ? value : NaN);
  if (isNaN(+date)) return empty;
  // PostgreSQL can supply microseconds; Date is only used to normalize the zone
  // and render the compact local label, not to replace the exact fraction.
  const fraction = /\.(\d{4,6})(?:Z|[+-]\d{2}:\d{2})$/.exec(value)?.[1];
  const iso = date.toISOString();
  const exact = fraction ? iso.replace(/\.\d{3}Z$/, "." + fraction + "Z") : iso;
  return '<time datetime="' + esc(iso) + '" title="' + esc(exact) + '"' +
    (fraction ? ' data-exact-time="' + esc(exact) + '"' : "") + ">" +
    esc(timeFormat.format(date)) + "</time>";
}

function cell(key, row) {
  switch (key) {
    case "client": return clientCell(row.client,row);
    case "source_ip": return ipCell(row.source_ip,row);
    case "username":
      return row.user_id ? personCell(row.real_name, row.username, row.user_id, row.has_avatar) : esc(row.username || empty);
    case "occurred_at":
      return timestamp(row.occurred_at) + (row.occurrences>1 && row.first_occurred_at
        ? "<small>首次 "+timestamp(row.first_occurred_at)+"</small>" : "");
    case "occurrences":
      return esc(String(row.occurrences ?? 1));
    case "resource_name":
      return (
        esc(row.resource_name || empty) +
        (Object.hasOwn(resourceKinds, row.resource_kind)
          ? "<small>" + esc(resourceKinds[row.resource_kind]) + "</small>"
          : "")
      );
    case "kind":
      return esc(
        row.kind === "session" && row.result !== "success"
          ? "会话事件（未确认已打开）"
          : lookup(kinds, row.kind),
      );
    case "result": {
      const t =
        row.result === "denied"
          ? "red"
          : ["success", "allowed"].includes(row.result)
            ? "green"
            : "gray";
      return (
        '<span class="badge ' +
        t +
        '">' +
        esc(lookup(results, row.result)) +
        "</span>"
      );
    }
    case "source":
      return (
        esc(lookup(sources, row.source)) +
        (row.service && !(row.source === "pam" && row.client) && !["sso_gate","oidc","saml","oauth2"].includes(row.source)
          ? "<small>" +
            esc(
              Object.hasOwn(services, row.service)
                ? services[row.service]
                : pamServiceCode.test(row.service)
                  ? row.service
                  : empty,
            ) +
            "</small>"
          : "")
      );
    default:
      return esc(row[key] ?? empty);
  }
}

export function revealFocusedLogSort(row, target) {
  if (!target.matches("button:focus-visible") ||
      row.scrollWidth <= row.clientWidth) return;
  const rowBox = row.getBoundingClientRect();
  const buttonBox = target.getBoundingClientRect();
  const left = rowBox.left + row.clientLeft + 6;
  const right = left + row.clientWidth - 12;
  const delta = buttonBox.left < left ? buttonBox.left - left :
    buttonBox.right > right ? buttonBox.right - right : 0;
  if (delta) row.scrollBy({ left: delta, behavior: "instant" });
}

export function registerResourceLoginLogs() {
  if (customElements.get("lab-resource-login-logs")) return;
  customElements.define(
    "lab-resource-login-logs",
    class extends HTMLElement {
      connectedCallback() {
        this.admin = this.hasAttribute("data-admin");
        this.columns = columns.filter(
          ([key]) => this.admin || key !== "username",
        );
        this.generation = 0;
        this.state = { page: 1, size: pageSize(), sort: "occurred_at", order: "desc" };
        this.filters = new FormData();
        this.innerHTML =
          searchControls(this.admin) +
          '<div class="login-log-toolbar"><span data-log-count role="status"></span><span>本地时区：' +
          esc(zone) + '</span></div>' +
          '<p class="form-error" role="alert" data-log-error hidden></p>' +
          '<div class="table-wrap login-log-table">' +
          '<table role="table"><caption class="screen-reader">资源登录与访问记录</caption>' +
          '<thead role="rowgroup"><tr role="row">' +
          this.columns
            .map(
              ([key, name]) =>
                '<th role="columnheader" scope="col" data-log-sort-header="' +
                key +
                '"><button type="button" data-log-sort="' +
                key +
                '">' +
                esc(name) +
                '<span aria-hidden="true"></span></button></th>',
            )
            .join("") +
          '</tr></thead><tbody role="rowgroup"></tbody></table></div>' +
          pager("日志分页");

        const sortRow = this.querySelector(".login-log-table thead tr");
        sortRow.addEventListener("focusin", ({ target }) => revealFocusedLogSort(sortRow, target));
        const f = this.querySelector("form");
        const view = this.initialPageView;
        delete this.initialPageView;
        if (view) {
          this.state = { ...view.state };
          for (const [name, value] of view.filters) {
            if (f.elements.namedItem(name)) this.filters.append(name, value);
          }
          for (const [name, value] of view.draft) {
            const control = f.elements.namedItem(name);
            if (control) control.value = value;
          }
          f.querySelector(".filters").hidden = !view.expanded;
          f.querySelector("[data-log-more]").setAttribute("aria-expanded", String(view.expanded));
        }
        f.onsubmit = (event) => {
          event.preventDefault();
          const filters = new FormData(f);
          const alert = f.querySelector('[role="alert"]');
          alert.hidden = true;
          try {
            logFilterParams(filters, this.admin, this.state);
            this.filters = filters;
            this.state.page = 1;
            this.refresh();
          } catch (e) {
            alert.textContent = e.message;
            alert.hidden = false;
            alert.focus();
          }
        };
        this.onclick = (event) => {
          const b = event.target.closest("button");
          if (!b || b.disabled) return;
          if (b.hasAttribute("data-log-more")) {
            const panel = f.querySelector(".filters");
            panel.hidden = !panel.hidden;
            b.setAttribute("aria-expanded", String(!panel.hidden));
          } else if (b.hasAttribute("data-log-reset")) {
            f.reset();
            f.querySelector('[role="alert"]').hidden = true;
            this.filters = new FormData();
            this.state = {
              page: 1,
              size: this.state.size,
              sort: "occurred_at",
              order: "desc",
            };
            this.refresh();
          } else if (b.hasAttribute("data-log-refresh")) {
            this.refresh();
          } else if (b.dataset.logSort) {
            const key = b.dataset.logSort;
            this.state.order =
              this.state.sort === key && this.state.order === "asc"
                ? "desc"
                : "asc";
            this.state.sort = key;
            this.state.page = 1;
            this.refresh();
          }
        };
        this.initialPageReady = this.refresh();
      }

      capturePageView() {
        const f = this.querySelector("form");
        return { state: { ...this.state }, filters: [...this.filters], draft: [...new FormData(f)],
          expanded: !f.querySelector(".filters").hidden };
      }
      disconnectedCallback() {
        this.generation++;
      }

      async refresh() {
        const token = ++this.generation;
        const find = (selector) => this.querySelector(selector);
        const error = find("[data-log-error]"),
          count = find("[data-log-count]");
        const table = find(".login-log-table"),
          rows = find("tbody");
        this.setAttribute("aria-busy", "true");
        error.hidden = true;
        count.textContent = "正在加载日志…";
        const pagination = find(".grid-pager");
        const pageFocus = captureLogPagerFocus(pagination);
        pagination.inert = true;
        this.querySelectorAll("[data-log-sort-header]").forEach((th) => {
          const sorted = th.dataset.logSortHeader === this.state.sort;
          if (sorted)
            th.setAttribute(
              "aria-sort",
              this.state.order === "asc" ? "ascending" : "descending",
            );
          else th.removeAttribute("aria-sort");
          th.querySelector("span").textContent = sorted
            ? this.state.order === "asc"
              ? " ↑"
              : " ↓"
            : " ↕";
        });
        try {
          const filters = logFilterParams(this.filters, this.admin, this.state);
          const response = await api(
            (this.admin ? adminPath : memberPath) + "?" + filters,
          );
          if (!this.isConnected || token !== this.generation) return;
          const { items, total, page, page_size: limit } = response || {};
          if (
            !Array.isArray(items) ||
            !Number.isSafeInteger(total) ||
            total < 0 ||
            !Number.isSafeInteger(page) ||
            page < 1 ||
            !Number.isSafeInteger(limit) ||
            limit < 1
          ) {
            throw Error("未取得有效的日志数据。");
          }
          const pages = Math.max(1, Math.ceil(total / limit));
          if (page > pages && this.state.page > pages) {
            this.state.page = pages;
            return this.refresh();
          }
          this.state.page = Math.min(page, pages);
          const restoreScroll = captureGridScroll(this, !pageFocus);
          rows.innerHTML = items
            .map(
              (row) =>
                '<tr role="row">' +
                this.columns
                  .map(
                    ([key, name]) =>
                      '<td role="cell" data-label="' + esc(name) + '"><span>' +
                      cell(key, row) +
                      "</span></td>",
                  )
                  .join("") +
                "</tr>",
            )
            .join("");
          if (!items.length)
            rows.innerHTML = '<tr role="row"><td role="cell" colspan="' + this.columns.length + '">' +
              emptyState("暂无日志", "可以调整时间范围或清除筛选条件。") + "</td></tr>";
          count.textContent = "共 " + total + " 条记录";
          updatePager(this, this.state.page, pages, this.state.size, (page, size) => {
            this.state.page = page;
            this.state.size = size;
            if (table.getBoundingClientRect().top < 0) table.scrollIntoView({ block: "start" });
            this.refresh();
          });
          pagination.inert = false;
          table.hidden = false;
          if (pageFocus) restoreLogPagerFocus(pagination, pageFocus);
          restoreScroll();
        } catch (e) {
          if (!this.isConnected || token !== this.generation) return;
          count.textContent = "";
          error.textContent =
            {
              401: "登录已失效，请重新登录。",
              403: "没有查看这些日志的权限。",
            }[e.status] || "暂时无法读取日志，请刷新重试。";
          error.hidden = false;
          rows.replaceChildren();
          table.hidden = true;
          pagination.hidden = true;
        } finally {
          if (token === this.generation && this.isConnected)
            this.removeAttribute("aria-busy");
        }
      }
    },
  );
}
