
import { api } from "./ui.js";
import "./posix-id-cursors.css";

const endpoint = "/admin/settings/posix-id-cursors";
const min = 1000, max = 2_000_000_000;
const rangeText = "请输入 1,000 至 2,000,000,000 之间的整数。";
const keys = ["next_uid", "next_gid"];
const labels = { next_uid: "新用户 UID", next_gid: "新建组 GID" };

function parseField(raw) {
  const trimmed = raw.trim();
  if (!/^[0-9]{1,10}$/.test(trimmed)) return null;
  const number = Number(trimmed);
  return Number.isSafeInteger(number) && number >= min && number <= max ? number : null;
}
function checkedSnapshot(value) {
  if (!value || !keys.every((key) => value[key] === null ||
      (Number.isSafeInteger(value[key]) && value[key] >= min && value[key] <= max))) {
    throw new Error("服务器没有返回可核对的分配编号。");
  }
  return { next_uid: value.next_uid, next_gid: value.next_gid };
}
function field(key, text) {
  return '<div class="field"><label for="posix-' + key + '">' + text + '</label>' +
    '<input id="posix-' + key + '" name="' + key + '" inputmode="numeric" type="text"' +
    ' autocomplete="off" maxlength="10" aria-describedby="posix-' + key + '-error" required>' +
    '<small class="form-error" id="posix-' + key + '-error" hidden></small></div>';
}
const markup =
  '<section class="stack" aria-labelledby="posix-id-cursors-heading">' +
  '<div><div class="eyebrow">Linux 账户与目录</div><h3 id="posix-id-cursors-heading">下一个自动分配的 UID / GID</h3></div>' +
  '<p class="muted">UID 用于新 Linux 用户，GID 用于新建的 Linux 组。设置的号码已使用或保留时，系统会向上逐号查找，保存后显示实际可用的号码。</p>' +
  '<p class="muted">可设置 1,000 至 2,000,000,000 之间的整数，默认从 1,000,000 开始。这里只核对系统和目录登记的编号，请避开各服务器本地账号使用的 UID/GID 区间。</p>' +
  '<p class="muted">若 LDAP 对新用户 UID 有更严限制（默认下限 10,000），请同时遵守目录的限制。已有或已导入的编号不变。</p>' +
  '<p class="muted">这不是 Samba SID/RID，也不是数据库内部编号。不会更改已有或导入的账号、组或编号。只有创建成功才推进对应编号；失败或复用已有组不会消耗编号。</p>' +
  '<p class="muted" data-posix-current>正在读取当前可用编号…</p>' +
  '<form data-posix-form novalidate><div class="posix-id-inputs">' +
  field("next_uid", "下一个新用户 UID") + field("next_gid", "下一个新建组 GID") +
  '</div><div class="form-actions">' +
  '<button class="primary" type="submit" disabled>保存分配编号</button>' +
  '<button class="secondary" type="button" data-posix-refresh>重新读取编号</button></div></form>' +
  '<p class="form-error" role="alert" tabindex="-1" data-posix-error hidden></p>' +
  '<p class="muted" role="status" aria-atomic="true" data-posix-status></p></section>';

class PosixIdCursors extends HTMLElement {
  connectedCallback() {
    this.disconnect?.();
    this.innerHTML = markup;
    const form = this.querySelector("[data-posix-form]");
    const current = this.querySelector("[data-posix-current]");
    const general = this.querySelector("[data-posix-error]");
    const status = this.querySelector("[data-posix-status]");
    const save = form.querySelector('button[type="submit"]');
    const refresh = form.querySelector("[data-posix-refresh]");
    const inputs = Object.fromEntries(keys.map((key) => [key, form.elements.namedItem(key)]));
    const issues = Object.fromEntries(keys.map((key) => [key, form.querySelector("#posix-" + key + "-error")]));
    const lifetime = new AbortController();
    this.disconnect = () => lifetime.abort();
    const alive = () => !lifetime.signal.aborted && this.isConnected;
    let busy = false, loaded = false;
    function controls() {
      save.disabled = !loaded || busy;
      refresh.disabled = busy;
      for (const input of Object.values(inputs)) input.readOnly = busy || !loaded;
      form.setAttribute("aria-busy", String(busy));
    }
    function failure(text, focus = true) {
      general.textContent = text;
      general.hidden = !text;
      if (text && focus) general.focus();
    }
    function issue(key, text) {
      issues[key].textContent = text;
      issues[key].hidden = !text;
      if (text) inputs[key].setAttribute("aria-invalid", "true");
      else inputs[key].removeAttribute("aria-invalid");
    }
    function show(snapshot) {
      for (const key of keys) {
        inputs[key].value = snapshot[key] === null ? "" : String(snapshot[key]);
        issue(key, "");
      }
      const describe = (key) => labels[key] + " " + (snapshot[key] === null ? "已耗尽" : snapshot[key]);
      current.textContent = "当前可用： " + keys.map(describe).join("、") + "。";
    }
    async function read(manual = false) {
      if (busy || !alive()) return;
      busy = true;
      controls();
      status.textContent = "";
      failure("");
      try {
        const result = checkedSnapshot(await api(endpoint, { signal: lifetime.signal }));
        if (!alive()) return;
        show(result);
        loaded = true;
        if (manual) status.textContent = "已重新读取分配编号。";
      } catch (e) {
        if (!alive()) return;
        if (!loaded) current.textContent = "当前编号未确认。";
        failure(e?.status === 403 ? "只有全局管理员可以读取和设置分配编号。" :
          e?.status === 404 ? "当前服务尚未提供自动分配编号设置。" :
          "暂时无法读取分配编号。可重新读取，原有配置没有更改。", manual);
      } finally {
        busy = false;
        if (alive()) controls();
      }
    }
    for (const key of keys) inputs[key].addEventListener("input", () => { issue(key, ""); status.textContent = ""; });
    refresh.addEventListener("click", () => { read(true); });
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      event.stopPropagation();
      if (!loaded || busy || !alive()) return;
      failure("");
      status.textContent = "";
      const request = Object.fromEntries(keys.map((key) => [key, parseField(inputs[key].value)]));
      for (const key of keys)
        issue(key, request[key] === null ? rangeText : "");
      const invalid = keys.find((key) => request[key] === null);
      if (invalid) { inputs[invalid].focus(); return; }
      busy = true;
      controls();
      try {
        const result = checkedSnapshot(await api(endpoint, { method: "PUT", body: request, signal: lifetime.signal }));
        if (!alive()) return;
        if (keys.some((key) => result[key] == null || result[key] < request[key]))
          throw new Error("无法核对实际保存的分配编号。");
        show(result);
        status.textContent = keys.some((key) => result[key] !== request[key])
          ? "已保存并跳过已使用或保留的编号。下一可用：UID " + result.next_uid + "、GID " + result.next_gid + "。"
          : "已保存。下一可用：UID " + result.next_uid + "、GID " + result.next_gid + "。";
      } catch (e) {
        if (!alive()) return;
        failure(e?.code === "posix_id_exhausted" ? "至少一个编号范围已无可用号。本次没有保存任何更改。" :
          e?.status === 403 ? "没有更改分配编号的权限。" :
          e?.status === 422 && e?.code === "invalid" ? "服务器未接受分配编号。" + rangeText + "已保留你填写的值。" :
          "未能确认保存结果。已保留你填写的值，可重新读取当前设置。");
      } finally {
        busy = false;
        if (alive()) controls();
      }
    });
    controls();
    read();
  }
  disconnectedCallback() { this.disconnect?.(); }
}
if (typeof customElements !== "undefined" && !customElements.get("lab-posix-id-cursors")) customElements.define("lab-posix-id-cursors", PosixIdCursors);
