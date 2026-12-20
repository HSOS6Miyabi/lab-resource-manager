import { pageSize, pager, updatePager } from "./pagination.js";
import { api, arr, esc } from "./ui.js";
import "./approval-group-picker.css";
const kinds = {
  resource_ids: ["resources", "应用或服务器", "name"],
  group_ids: ["groups", "用户组", "name"],
  user_ids: ["users", "成员", "username"],
};
export function grantPicker(name, ids = [], department, labId = null) {
  if (!kinds[name]) throw new Error("未知授权类别");
  return (
    '<lab-grant-picker data-name="' +
    name +
    '" data-ids="' +
    esc(ids.map(Number).filter(Number.isSafeInteger).join(",")) +
    '"' +
    (labId ? ' data-lab-id="' + esc(labId) + '"' : "") +
    (Array.isArray(department)
      ? ' data-department-list="' +
        esc(
          department
            .map(Number)
            .filter((n) => Number.isSafeInteger(n) && n > 0)
            .join(","),
        ) +
        '"'
      : department === null
        ? ' data-department-id="unassigned"'
        : Number.isSafeInteger(department) && department > 0
          ? ' data-department-id="' + esc(department) + '"'
          : "") +
    ">" +
    "</lab-grant-picker>"
  );
}
// Keep original off-page memberships when a grant form replaces a full set.
export class GrantPicker extends HTMLElement {
  connectedCallback() {
    const k = this.dataset.name;
    this.kind = kinds[k];
    if (!this.kind) return;
    this.nameKey = k;
    this.selected = new Set(
      (this.dataset.ids || "").split(",").filter(Boolean).map(String),
    );
    this.seq = 0;
    this.size = pageSize();
    this.page = 1;
    this.term = "";
    this.visible = new Set();
    const label = this.kind[1];
    this.approvalGroups =
      this.nameKey === "group_ids" && !!this.closest('form[data-f="approve"]');
    this.groupGrant = this.hasAttribute("data-department-list");
    this.manage = k==="resource_ids" || !!this.closest('form[data-f="grants"]');
    this.reviewSelection = this.approvalGroups;
    if (this.reviewSelection) {
      this.classList.add("approval-groups");
      this.selectedNames = new Map(
        Array.from(this.selected, (n) => [n, label + " #" + n]),
      );
    }
    this.selectionLabel = this.approvalGroups
      ? "已选用户组"
      : this.nameKey === "resource_ids"
        ? "已选资源"
        : "已选成员";
    this.resourceKind=k==="resource_ids" ? "application" : null;
    this.innerHTML =
      '<div class="grant-picker">' +
      (this.resourceKind ? '<div class="grant-tabs" role="group" aria-label="授权类型"><button type="button" class="ghost" data-kind="application" aria-pressed="true">应用授权</button><button type="button" class="ghost" data-kind="server" aria-pressed="false">服务器授权</button></div>' : "") +
      '<label class="field">查找' +
      label +
      '<input type="search" maxlength="160" placeholder="' +
      (this.approvalGroups ? "输入用户组名称" : "输入名称筛选") +
      '" aria-label="查找' +
      label +
      '"></label>' +
      (this.manage ? '<div class="grant-tabs"><button type="button" class="ghost" data-view="all" aria-pressed="true">全部</button><button type="button" class="ghost" data-view="selected" aria-pressed="false">已选</button></div>' : "") +
      (this.reviewSelection
        ? '<p class="approval-groups-hint">可多选。搜索和翻页不会清除已选项。</p><div data-picked class="approval-groups-picked" hidden></div>'
        : "") +
      '<div class="picks" data-options aria-live="polite">正在读取…</div><div data-hidden hidden></div><div class="row grant-picker-foot"><small role="status" data-count></small></div>' + pager("授权选项分页") + '<p role="alert" class="form-error" hidden></p></div>';
    this.querySelectorAll("[data-kind]").forEach(button => {
      button.onclick = () => {
        this.resourceKind = button.dataset.kind;
        for (const item of this.querySelectorAll("[data-kind]")) item.setAttribute("aria-pressed",String(item===button));
        this.querySelector("[type=search]").value=this.term="";
        clearTimeout(this.delay);
        this.page=1;
        this.reload();
      };
    });
    this.querySelectorAll("[data-view]").forEach(button => {
      button.onclick = () => {
        this.onlySelected = button.dataset.view === "selected";
        this.querySelectorAll("[data-view]").forEach(item => item.setAttribute("aria-pressed", String(item === button)));
        this.page = 1;
        this.reload();
      };
    });
    this.querySelector("[type=search]").oninput = (e) => {
      clearTimeout(this.delay);
      // Invalidate a slow reply before debounce, not when the next request starts.
      this.seq++;
      this.querySelector(".grid-pager").inert = true;
      this.term = e.target.value.trim();
      this.page = 1;
      this.delay = setTimeout(() => this.reload(), 170);
    };
    this.querySelector("[data-options]").onchange = (e) => {
      const b = e.target;
      if (b.type !== "checkbox") return;
      if (b.checked) {
        this.selected.add(b.value);
        if (this.reviewSelection)
          this.selectedNames.set(b.value, b.labels[0].textContent);
      } else {
        this.selected.delete(b.value);
        this.selectedNames?.delete(b.value);
      }
      this.sync();
      if (this.onlySelected && !b.checked) this.reload();
    };
    if (this.reviewSelection) {
      const picked = this.querySelector("[data-picked]");
      picked.onclick = (e) => {
        const choice = e.target.closest("[data-remove-group]");
        if (!choice) return;
        const idx = Array.from(picked.querySelectorAll("button")).indexOf(
          choice,
        );
        const key = choice.dataset.removeGroup;
        this.selected.delete(key);
        this.selectedNames.delete(key);
        const checkbox = Array.from(
          this.querySelectorAll("[data-options] input"),
        ).find((el) => el.value === key);
        if (checkbox) checkbox.checked = false;
        this.sync();
        const rest = picked.querySelectorAll("button");
        (
          rest[Math.min(idx, rest.length - 1)] ||
          this.querySelector("[type=search]")
        ).focus();
      };
    }
    this.sync();
    this.reload();
  }
  disconnectedCallback() {
    clearTimeout(this.delay);
    this.seq++;
  }
  sync() {
    if (this.manage) this.querySelector('[data-view="selected"]').textContent = "已选 " + this.selected.size;
    if (this.reviewSelection) {
      const picked = this.querySelector("[data-picked]");
      picked.hidden = !this.selectedNames.size;
      picked.innerHTML = this.selectedNames.size
        ? "<p>" +
          esc(this.selectionLabel) +
          "</p><ul>" +
          Array.from(
            this.selectedNames,
            ([key, name]) =>
              '<li><button class="secondary" type="button" data-remove-group="' +
              esc(key) +
              '" aria-label="移除 ' +
              esc(name) +
              '">' +
              esc(name) +
              '<span aria-hidden="true">×</span></button></li>',
          ).join("") +
          "</ul>"
        : "";
    }
    this.querySelector("[data-hidden]").innerHTML = Array.from(this.selected)
      .filter((x) => !this.visible.has(x))
      .map(
        (x) =>
          '<input type="hidden" name="' +
          this.nameKey +
          '" value="' +
          esc(x) +
          '">',
      )
      .join("");
    this.querySelector("[data-count]").textContent =
      "已选 " +
      this.selected.size +
      (this.approvalGroups ? " 个用户组" : " 项") +
      (this.pages > 1 ? " · " + this.page + " / " + this.pages + " 页" : "");
  }
  async reload() {
    clearTimeout(this.delay);
    const n = ++this.seq;
    if (!this.onlySelected && this.groupGrant && !this.dataset.departmentList) {
      this.visible.clear();
      this.sync();
      this.querySelector("[data-options]").textContent =
        "历史未分配部门用户组不能新增授权。先设置所属部门。";
      this.querySelector(".grid-pager").hidden = true;
      return;
    }
    const err = this.querySelector(".form-error");
    err.hidden = true;
    this.setAttribute("aria-busy", "true");
    const qs = new URLSearchParams({
      page: String(this.page),
      page_size: String(this.size ?? pageSize()),
      sort: this.kind[2],
      order: "asc",
    });
    if (this.resourceKind) qs.set("filter.kind",this.resourceKind);
    if (this.term) qs.set("q", this.term);
    if (this.nameKey === "user_ids" && this.dataset.labId) {
      qs.set("filter.lab_id", this.dataset.labId);
      qs.set("filter.role", "member");
    }
    // Filter before the server paginates so inactive rows cannot hide valid choices.
    if (this.nameKey === "resource_ids") qs.set("filter.active", "true");
    if (this.groupGrant)
      qs.set("filter.department_ids", this.dataset.departmentList);
    if (this.dataset.departmentId)
      qs.set("filter.department_id", this.dataset.departmentId);
    try {
      const endpoint = "/admin/" + this.kind[0] + "?";
      let r;
      if (this.onlySelected) {
        const ids = [...this.selected];
        const items = [];
        const size = this.size;
        const page = this.page;
        qs.delete("filter.department_ids");
        qs.delete("filter.department_id");
        qs.delete("filter.active");
        qs.set("page", "1");
        qs.set("page_size", "200");
        for (let start = 0; start < ids.length; start += 200) {
          qs.set("filter.ids", ids.slice(start, start + 200).join(","));
          const reply = await api(endpoint + qs);
          if (!this.isConnected || n !== this.seq) return;
          items.push(...arr(reply).filter(item => this.selected.has(String(item.id))));
        }
        r = { items: items.slice((page-1)*size, page*size), total: items.length, page_size:size };
      } else r = await api(endpoint + qs);
      if (!this.isConnected || n !== this.seq) return;
      const all = arr(r);
      const rows =
        !this.onlySelected && this.nameKey === "resource_ids"
          ? all.filter((o) => o.active !== false)
          : all;
      this.pages = Math.max(
        1,
        Math.ceil(Number(r.total ?? all.length) / Number(r.page_size || this.size || pageSize())),
      );
      if (this.page > this.pages) {
        this.page = this.pages;
        return this.reload();
      }
      this.visible = new Set(rows.map((o) => String(o.id)));
      const labelFor = (o) =>
        (o.real_name && o.username ? o.real_name + " · " + o.username : o.name || o.username) +
        (this.nameKey === "group_ids" && o.department_ids?.length > 1
          ? "（跨部门）"
          : "");
      if (this.reviewSelection)
        for (const row of rows)
          if (this.selected.has(String(row.id)))
            this.selectedNames.set(String(row.id), labelFor(row));
      this.querySelector("[data-options]").innerHTML =
        rows
          .map(
            (o) =>
              '<label><input type="checkbox" name="' +
              this.nameKey +
              '" value="' +
              esc(o.id) +
              '" ' +
              (this.selected.has(String(o.id)) ? "checked" : "") +
              ">" +
              esc(labelFor(o)) +
              "</label>",
          )
          .join("") ||
        (this.onlySelected ? "<small>没有符合条件的已选项</small>" : this.groupGrant && this.nameKey === "resource_ids"
          ? "<small>没有符合的资源。请核对资源是否已启用，并分配给该组所有部门。</small>"
          : "<small>没有符合的选项</small>");
      this.querySelector("[data-options]").scrollTop = 0;
      this.querySelector("[data-prev]").disabled = this.page <= 1;
      this.querySelector("[data-next]").disabled = this.page >= this.pages;
      if (Number(r.total ?? all.length) > 10) {
        this.querySelector(".grid-pager").inert = false;
        updatePager(this, this.page, this.pages, this.size, (page, size) => {
          this.page = page;
          this.size = size;
          this.reload();
        });
      } else this.querySelector(".grid-pager").hidden = true;
      this.sync();
    } catch (e) {
      if (n === this.seq && this.isConnected) {
        err.textContent = "未能读取选项，原有授权保留。";
        const b = document.createElement("button");
        b.type = "button";
        b.className = "ghost";
        b.textContent = "重试";
        b.onclick = () => this.reload();
        err.append(" ", b);
        err.hidden = false;
      }
    } finally {
      if (n === this.seq) this.setAttribute("aria-busy", "false");
    }
  }
}
if (
  typeof customElements !== "undefined" &&
  !customElements.get("lab-grant-picker")
)
  customElements.define("lab-grant-picker", GrantPicker);
