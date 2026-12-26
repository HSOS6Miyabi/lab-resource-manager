
import { api } from "./ui.js";
import { capturePartialScroll } from "./page-refresh.js";
import "./passkeys.css";

const listPath = "/me/passkeys";
const errors = {
  passkey_reauthentication_required: "请验证当前密码后继续。",
  passkey_not_verified: "未能验证通行密钥，请重试或使用密码登录。",
  passkey_duplicate: "这把通行密钥已经登记。",
  passkey_limit: "此账号最多可登记 20 把通行密钥。",
  last_sign_in_method: "删除最后一把通行密钥前，请验证其他可用的登录方式。当前需要本地或目录密码。",
};
function errorText(err, fallback) {
  if (err?.name === "NotAllowedError" || err?.name === "AbortError")
    return "通行密钥操作已取消或超时，可以重试。";
  if (err?.name === "InvalidStateError") return errors.passkey_duplicate;
  if (Object.hasOwn(errors, err?.code)) return errors[err.code];
  return err?.status && err.message ? err.message : fallback;
}
const preservesPassword = (err) =>
  err?.code === "passkey_reauthentication_required" || err?.code === "last_sign_in_method";
function capable() {
  return globalThis.isSecureContext === true && typeof globalThis.PublicKeyCredential === "function" &&
    typeof navigator.credentials?.get === "function" && typeof navigator.credentials?.create === "function";
}
// The fallbacks only serialize WebAuthn's public browser protocol fields.
function fromBase64url(value) {
  return Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), (ch) => ch.charCodeAt(0));
}
function toBase64url(value) {
  let base = "";
  for (const byte of new Uint8Array(value)) base += String.fromCharCode(byte);
  return btoa(base).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function publicKeyOptions(json, create) {
  const parse = create
    ? PublicKeyCredential.parseCreationOptionsFromJSON
    : PublicKeyCredential.parseRequestOptionsFromJSON;
  if (typeof parse === "function") return parse.call(PublicKeyCredential, json);
  const options = { ...json, challenge: fromBase64url(json.challenge) };
  if (create) options.user = { ...json.user, id: fromBase64url(json.user.id) };
  const key = create ? "excludeCredentials" : "allowCredentials";
  if (Array.isArray(json[key]))
    options[key] = json[key].map((item) => ({ ...item, id: fromBase64url(item.id) }));
  return options;
}
function publicCredential(credential, create) {
  if (!credential) throw new DOMException("", "NotAllowedError");
  if (typeof credential.toJSON === "function") return credential.toJSON();
  const source = credential.response;
  const response = { clientDataJSON: toBase64url(source.clientDataJSON) };
  if (create) {
    response.attestationObject = toBase64url(source.attestationObject);
    response.transports = source.getTransports?.() || [];
  } else {
    response.authenticatorData = toBase64url(source.authenticatorData);
    response.signature = toBase64url(source.signature);
    if (source.userHandle) response.userHandle = toBase64url(source.userHandle);
  }
  return {
    id: credential.id, rawId: toBase64url(credential.rawId), type: credential.type,
    response, clientExtensionResults: credential.getClientExtensionResults(),
    authenticatorAttachment: credential.authenticatorAttachment,
  };
}
function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text) node.textContent = text;
  if (className) node.className = className;
  return node;
}
function button(text, style = "secondary") {
  const node = element("button", text, style);
  node.type = "button";
  return node;
}
function message(node, text = "", failed = false) {
  node.classList.toggle("form-error", failed);
  node.classList.toggle("muted", !failed);
  node.textContent = text;
}
async function ceremony(prefix, payload, { signal, create = false, remember = false, onOptions } = {}) {
  const { flow_id, publicKey, suggested_name } = await api(prefix + "/options", { method: "POST", body: payload, signal });
  signal?.throwIfAborted();
  onOptions?.(suggested_name);
  const options = { publicKey: publicKeyOptions(publicKey, create), signal };
  const credential = create ? await navigator.credentials.create(options) : await navigator.credentials.get(options);
  signal?.throwIfAborted();
  return api(prefix + "/verify", {
    method: "POST", body: { flow_id, credential: publicCredential(credential, create), ...(remember ? { remember_me: true } : {}) }, signal,
  });
}
export function wireLoginPasskeys(form, signal, onAuthenticated, { termRecovery = false } = {}) {
  if (!form || !capable()) return;
  const anchor = form.querySelector(".form-actions");
  if (!anchor) return;
  const control = button(termRecovery ? "使用通行密钥验证续期" : "使用通行密钥登录");
  if (termRecovery) control.dataset.termPasskey = "";
  control.insertAdjacentHTML("afterbegin", '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="7" r="3.5"/><path d="M2 20v-2a6 6 0 0 1 10-4.5"/><circle cx="17.5" cy="11" r="3.5"/><path d="M17.5 14.5V21l2-1.5-1-1.5 1.5-1.5-2.5-2"/></svg>');
  const status = element("p", "", "muted");
  status.setAttribute("role", "status");
  status.setAttribute("aria-atomic", "true");
  const group = element("div", "", "passkey-signin");
  group.append(control, status);
  anchor.after(group);
  let pending = false;
  form.addEventListener("submit", (event) => {
    if (!pending) {
      message(status);
      return;
    }
    event.preventDefault();
    event.stopPropagation();
  });
  control.addEventListener("click", async () => {
    if (pending || signal.aborted || (termRecovery && form.querySelector('button[type="submit"]:disabled'))) return;
    const alert = form.querySelector('[role="alert"]');
    if (alert) alert.hidden = true;
    pending = control.disabled = true;
    message(status, "请在浏览器提示中使用通行密钥。");
    try {
      const result = await ceremony(termRecovery ? "/account-term/passkey" : "/auth/passkey", {}, {
        signal, remember: !termRecovery && form.elements.namedItem("remember_me")?.checked,
      });
      if (!signal.aborted && form.isConnected) onAuthenticated(result);
    } catch (err) {
      if (!signal.aborted) {
        const text = errorText(err, "无法使用通行密钥，请重试或使用密码登录。");
        if (alert) {
          message(status);
          alert.hidden = false;
          alert.textContent = text;
          alert.focus();
        } else message(status, text, true);
      }
    } finally {
      pending = control.disabled = false;
    }
  });
}

export function profilePasskeys() {
  return '<div class="passkeys-panel" data-passkeys>' +
    '<div class="passkeys-actions"><button class="primary" type="button" data-passkey-add>添加通行密钥</button>' +
    '<select data-passkey-order aria-label="按使用时间排序" hidden><option value="desc">最近使用优先</option>' +
    '<option value="asc">最早使用优先</option><option value="never">从未使用优先</option></select></div>' +
    '<p class="muted" role="status" data-passkey-status aria-atomic="true">正在读取通行密钥…</p>' +
    '<button class="secondary passkeys-retry" type="button" data-passkey-retry hidden>重试读取通行密钥</button>' +
    '<div class="passkeys-editor" data-passkey-editor hidden></div>' +
    '<ul class="passkeys-list" data-passkey-list aria-label="已登记的通行密钥"></ul></div>';
}
function validSuggestion(value) {
  if (typeof value !== "string") return "";
  const name = value.trim();
  return name.length > 0 && name.length <= 60 ? name : "";
}
const time = new Intl.DateTimeFormat("zh-CN", { dateStyle: "medium", timeStyle: "short" });
function showTime(value, missing = "未记录") {
  if (!value) return missing;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? missing : time.format(date);
}
function labeledInput(text, input) {
  const label = element("label", text, "field");
  label.append(input);
  return label;
}
export function wireProfilePasskeys(root, signal) {
  if (!root) return;
  const add = root.querySelector("[data-passkey-add]");
  const order = root.querySelector("[data-passkey-order]");
  const status = root.querySelector("[data-passkey-status]");
  const retry = root.querySelector("[data-passkey-retry]");
  const editor = root.querySelector("[data-passkey-editor]");
  const list = root.querySelector("[data-passkey-list]");
  const supported = capable();
  let records = [], version = 0, pending = false, loading = false, loadFailed = false, active = null, suggestedName = "";
  add.disabled = !supported;
  if (!supported) add.title = "请在支持通行密钥的安全浏览器中添加。";

  function updateActions() {
    const listUnavailable = loading || loadFailed;
    add.disabled = pending || listUnavailable || !supported;
    order.disabled = pending || listUnavailable;
    retry.hidden = !loadFailed;
    retry.disabled = pending || loading;
    order.hidden = records.length < 2;
    editor.querySelectorAll("button").forEach((b) => { b.disabled = pending; });
    list.querySelectorAll("button").forEach((b) => { b.disabled = pending || listUnavailable; });
  }
  function row(item) {
    const li = element("li", "", "passkeys-row");
    const info = element("div");
    info.append(
      element("strong", item.name),
      element("p", "添加：" + showTime(item.created_at), "muted"),
      element("p", "最近使用：" + showTime(item.last_used_at, "从未使用"), "muted"),
    );
    const actions = element("div", "", "passkeys-row-actions");
    for (const [kind, name] of [["rename", "改名"], ["delete", "删除"]]) {
      const trigger = button(name, kind === "delete" ? "danger" : "secondary");
      trigger.setAttribute("aria-label", name + "通行密钥：" + item.name);
      trigger.addEventListener("click", () => edit(kind, item, trigger));
      actions.append(trigger);
    }
    li.append(info, actions);
    return li;
  }
  async function load(orderValue, notice = "") {
    const current = ++version;
    loading = true;
    updateActions();
    try {
      // Keep the existing server sort contract. This extra presentation order
      // only groups never-used metadata ahead of the already oldest-first list.
      const result = await api(listPath + "?order=" + (orderValue === "never" ? "asc" : orderValue), { signal });
      if (signal.aborted || current !== version) return;
      if (!Array.isArray(result.passkeys)) throw new Error();
      records = orderValue === "never" ? [
        ...result.passkeys.filter((item) => item.last_used_at == null),
        ...result.passkeys.filter((item) => item.last_used_at != null),
      ] : result.passkeys;
      loadFailed = false;
      list.classList.toggle("passkeys-empty", !records.length);
      suggestedName = validSuggestion(result.suggested_name);
      if (!pending && suggestedName) active?.fillSuggested?.(suggestedName);
      const restoreScroll = notice ? capturePartialScroll(list) : null;
      list.replaceChildren(...records.map(row));
      if (!records.length) list.append(element("li", "尚未添加通行密钥。", "muted"));
      message(status, notice || (!supported ? "此浏览器不能添加通行密钥，仍可管理已登记的通行密钥。" : ""));
      updateActions();
      restoreScroll?.();
    } catch (err) {
      if (signal.aborted || current !== version) return;
      loadFailed = true;
      message(status, notice ? notice + " 通行密钥列表暂时无法刷新。" :
        errorText(err, "通行密钥列表暂时无法读取。"), true);
    } finally {
      if (!signal.aborted && current === version) {
        loading = false;
        updateActions();
      }
    }
  }
  function closeEditor(restore = true) {
    const prev = active;
    editor.replaceChildren();
    editor.hidden = true;
    root.classList.remove("passkeys-adding");
    active = null;
    if (restore && prev?.trigger.isConnected) prev.trigger.focus();
  }
  function edit(kind, item, trigger) {
    if (signal.aborted || pending || loading || loadFailed || (kind === "add" && !supported)) return;
    const changes = { trigger };
    root.classList.toggle("passkeys-adding", kind === "add");
    active = changes;
    editor.hidden = false;
    const title = kind === "add" ? "添加通行密钥" : kind === "rename" ? "修改通行密钥名称" : "删除通行密钥";
    const box = element("form");
    const titleNode = element("h3", title);
    titleNode.id = "passkeys-edit-title";
    box.setAttribute("aria-labelledby", titleNode.id);
    box.append(titleNode);
    const name = element("input");
    name.type = "text";
    name.maxLength = 60;
    name.autocomplete = "off";
    let nameChanged = false;
    if (kind === "add") {
      changes.fillSuggested = (suggestion) => {
        if (!nameChanged) name.value = suggestion;
      };
      name.addEventListener("input", () => { nameChanged = true; });
    }
    if (kind !== "delete") {
      name.value = kind === "add" ? suggestedName : item.name;
      name.required = kind === "rename";
      const label = labeledInput("名称", name);
      box.append(label);
      if (kind === "add") {
        const help = element("small", "留空时使用设备和浏览器名称。", "muted");
        help.id = "passkeys-name-help";
        name.setAttribute("aria-describedby", help.id);
        label.append(help);
      }
    } else {
      box.append(element("p", "要删除「" + item.name + "」吗？删除后这把通行密钥将无法用于此账号。"));
    }
    const pw = element("input");
    pw.type = "password";
    pw.autocomplete = "current-password";
    const pwLabel = labeledInput("当前密码", pw);
    const note = element("p", "", "muted");
    note.setAttribute("role", "status");
    note.setAttribute("aria-atomic", "true");
    pw.addEventListener("input", () => {
      if (!pending && !lastKey) message(note);
    });
    function requirePassword(reason) {
      pwLabel.hidden = false;
      pw.disabled = false;
      pw.required = true;
      message(note, reason, Boolean(pw.value));
      pw.focus();
    }
    const lastKey = kind === "delete" && records.length === 1;
    pwLabel.hidden = pw.disabled = !lastKey;
    pw.required = lastKey;
    if (lastKey) message(note, errors.last_sign_in_method);
    const actions = element("div", "", "passkeys-row-actions");
    const confirm = button(kind === "add" ? "继续添加" : kind === "rename" ? "保存名称" : "确认删除", kind === "delete" ? "danger" : "primary");
    confirm.type = "submit";
    const cancel = button("取消");
    cancel.addEventListener("click", closeEditor);
    actions.append(confirm, cancel);
    box.append(pwLabel, note, actions);
    editor.replaceChildren(box);
    (kind !== "delete" ? name : lastKey ? pw : confirm).focus();
    box.addEventListener("submit", async (event) => {
      event.preventDefault();
      event.stopPropagation();
      if (pending || signal.aborted || active !== changes) return;
      const value = name.value.trim();
      if (kind === "rename" && !value) {
        message(note, "请输入通行密钥名称。", true);
        name.focus();
        return;
      }
      pending = true;
      name.readOnly = true;
      updateActions();
      message(note, kind === "add" ? "请在浏览器提示中确认添加通行密钥。" : "正在处理…");
      try {
        const password = pwLabel.hidden ? {} : { password: pw.value };
        if (kind === "add") {
          // Untouched suggestions are display only; the authorized server decides the default.
          const payload = { ...(nameChanged && value ? { name: value } : {}), ...password };
          await ceremony(listPath + "/register", payload, {
            signal, create: true,
            onOptions(serverName) {
              const suggestion = validSuggestion(serverName);
              if (suggestion && active === changes) changes.fillSuggested(suggestion);
            },
          });
        } else {
          const method = kind === "rename" ? "PATCH" : "DELETE";
          const body = kind === "rename" ? { name: value } : password;
          await api(listPath + "/" + encodeURIComponent(item.id), { method, body, signal });
        }
        if (signal.aborted || active !== changes) return;
        const restoreScroll = capturePartialScroll(editor);
        closeEditor(false);
        restoreScroll();
        await load(order.value, kind === "add" ? "已添加通行密钥。" : kind === "rename" ? "已保存通行密钥名称。" : "已删除通行密钥。");
      } catch (err) {
        if (signal.aborted || active !== changes) return;
        const copy = errorText(err, "通行密钥操作未完成，请重试。");
        if (kind !== "rename" && preservesPassword(err)) requirePassword(copy);
        else message(note, copy, true);
      } finally {
        name.readOnly = false;
        pw.value = "";
        if (!signal.aborted) {
          pending = false;
          updateActions();
          if (!active && document.activeElement === document.body) {
            const target = loadFailed ? retry : add.disabled ? (order.hidden ? list.querySelector("button") : order) : add;
            // The editor was removed but the user may have scrolled or focused
            // elsewhere while the real list reload was pending.
            if (loadFailed) target?.focus();
            else target?.focus({ preventScroll: true });
          }
        }
      }
    });
  }
  add.addEventListener("click", () => edit("add", null, add));
  order.addEventListener("change", () => { closeEditor(false); load(order.value); });
  retry.addEventListener("click", async () => {
    const hadFocus = document.activeElement === retry;
    await load(order.value);
    if (!signal.aborted && !loadFailed && hadFocus &&
        [retry, document.body].includes(document.activeElement)) {
      (add.disabled ? (order.hidden ? list.querySelector("button") : order) : add)?.focus();
    }
  });
  return load(order.value);
}
