import { api, arr, esc } from "./ui.js";
const kinds = {
  resource_ids: ["resources", "资源", "name"],
  group_ids: ["groups", "用户组", "name"],
  user_ids: ["users", "成员", "username"],
};
export function grantPicker(name, ids = [], department) {
  if (!kinds[name]) throw new Error("未知授权类别");
  return (
    '<lab-grant-picker data-name="' +
    name +
    '" data-ids="' +
    esc(ids.map(Number).filter(Number.isSafeInteger).join(",")) +
    '"' +
    (department === null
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
    this.page = 1;
    this.term = "";
    this.visible = new Set();
    const label = this.kind[1];
    this.innerHTML =
      '<div class="grant-picker"><label class="field">查找' +
      label +
      '<input type="search" maxlength="160" placeholder="输入名称筛选" aria-label="查找' +
      label +
      '"></label><div class="picks" data-options aria-live="polite">正在读取…</div><div data-hidden hidden></div><div class="row grant-picker-foot"><small role="status" data-count></small><div class="row"><button type="button" class="ghost" data-prev>上一页</button><button type="button" class="ghost" data-next>下一页</button></div></div><p role="alert" class="form-error" hidden></p></div>';
    this.querySelector("[type=search]").oninput = (e) => {
      clearTimeout(this.delay);
      this.term = e.target.value.trim();
      this.page = 1;
      this.delay = setTimeout(() => this.reload(), 170);
    };
    this.querySelector("[data-prev]").onclick = () => {
      if (this.page > 1) {
        this.page--;
        this.reload();
      }
    };
    this.querySelector("[data-next]").onclick = () => {
      if (this.page < this.pages) {
        this.page++;
        this.reload();
      }
    };
    this.querySelector("[data-options]").onchange = (e) => {
      const b = e.target;
      if (b.type !== "checkbox") return;
      if (b.checked) this.selected.add(b.value);
      else this.selected.delete(b.value);
      this.sync();
    };
    this.sync();
    this.reload();
  }
  disconnectedCallback() {
    clearTimeout(this.delay);
    this.seq++;
  }
  sync() {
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
      " 项" +
      (this.pages > 1 ? " · " + this.page + " / " + this.pages + " 页" : "");
  }
  async reload() {
    const n = ++this.seq;
    const err = this.querySelector(".form-error");
    err.hidden = true;
    this.setAttribute("aria-busy", "true");
    const qs = new URLSearchParams({
      page: String(this.page),
      page_size: "25",
      sort: this.kind[2],
      order: "asc",
    });
    if (this.term) qs.set("q", this.term);
    if (this.dataset.departmentId)
      qs.set("filter.department_id", this.dataset.departmentId);
    try {
      const r = await api("/admin/" + this.kind[0] + "?" + qs);
      if (!this.isConnected || n !== this.seq) return;
      const all = arr(r);
      const rows =
        this.nameKey === "resource_ids"
          ? all.filter((o) => o.active !== false)
          : all;
      this.pages = Math.max(
        1,
        Math.ceil(Number(r.total ?? all.length) / Number(r.page_size || 25)),
      );
      this.visible = new Set(rows.map((o) => String(o.id)));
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
              esc(o.name || o.username) +
              "</label>",
          )
          .join("") || "<small>没有符合的选项</small>";
      this.querySelector("[data-prev]").disabled = this.page <= 1;
      this.querySelector("[data-next]").disabled = this.page >= this.pages;
      this.querySelector("[data-prev]").parentElement.hidden = this.pages <= 1;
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
