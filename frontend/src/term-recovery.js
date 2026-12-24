import { api, esc, field, heading, link } from "./ui.js";

const root = "/account-term";
const back = () => '<div class="auth-foot">' + link("login", "返回普通登录", "ghost") + "</div>";
const alert = '<p class="form-error" role="alert" hidden></p>';
const submit = (label) => '<button type="submit" class="primary">' + label + "</button>";

export function termRecoveryLoginPage(wrap = (body) => body) {
  return wrap(heading("ACCOUNT TERM", "账户到期续期", "验证已到期账户后，只能查看期限和提交本人续期申请，不能访问实验室资源或应用。") +
    '<form method="post" data-term-action="login">' +
    field("username", "用户名或非共享邮箱", { required: true, attrs: 'autocomplete="username" maxlength="254" autocapitalize="none" spellcheck="false"' }) +
    field("password", "密码", { type: "password", required: true, attrs: 'autocomplete="current-password" maxlength="200"' }) +
    alert + '<div class="form-actions">' + submit("验证账户") + "</div></form>" + back());
}

export function recoveryStatus(value) {
  if (value?.status !== "expired" || typeof value.expires_on !== "string" || !/^\d{4}-\d\d-\d\d$/.test(value.expires_on))
    throw Error("未取得有效的账户期限。");
  const when = new Date(value.expires_on + "T00:00:00Z");
  if (!Number.isFinite(+when) || when.toISOString().slice(0, 10) !== value.expires_on)
    throw Error("未取得有效的账户期限。");
  return value.expires_on;
}

export function termRecoveryStatusPage(term, sent = false, wrap = (body) => body) {
  return wrap(heading("ACCOUNT TERM", "账户已到期", "到期日：" + esc(term) + "（UTC）。续期审批通过后，请重新普通登录。") +
    (sent ? '<p role="status" class="notice">续期申请已提交，等待审批。</p>' :
      '<form method="post" data-term-action="renew">' +
      field("expires_on", "申请续期至", {type:"date", required:true}) +
      field("reason", "续期原因", {type:"textarea", required:true, attrs:'maxlength="6000"'}) +
      alert + submit("提交续期申请") + "</form>") +
    '<form method="post" data-term-action="logout">' + alert + submit("退出续期") + "</form>");
}

export function wireTermRecovery({onReset, container, mount, current, go, wrap, signal, wirePasskey, request = api}) {
  const alive = (node) => current() && (!node || node.isConnected);
  let term;
  const showStatus = (value, sent) => {
    term = recoveryStatus(value);
    if (!alive()) return;
    mount(termRecoveryStatusPage(term, sent, wrap));
    bind();
  };
  const bind = () => {
    const loginForm = container.querySelector('form[data-term-action="login"]');
    if (signal && wirePasskey && loginForm) wirePasskey(loginForm, signal, (status) => {
      if (alive(loginForm)) showStatus(status);
    }, {termRecovery: true});
    for (const form of container.querySelectorAll("form[data-term-action]"))
      form.onsubmit = async (event) => {
        event.preventDefault();
        const button = form.querySelector("button");
        if (button.disabled || form.querySelector("[data-term-passkey]:disabled") || !alive(form)) return;
        button.disabled = true;
        const warning = form.querySelector("[role=alert]");
        warning.hidden = true;
        const data = new FormData(form);
        const action = form.dataset.termAction;
        try {
          if (action === "login") {
            const body = {username: data.get("username"), password: data.get("password")};
            form.elements.password.value = "";
            const status = await request(root + "/login", {method:"POST", body});
            if (alive(form)) showStatus(status);
          } else if (action === "renew") {
            const body = {expires_on: data.get("expires_on"), reason: data.get("reason")};
            const result = await request(root + "/renew", {method:"POST", body});
            if (!alive(form)) return;
            if (result?.status !== "pending") throw Error("未确认提交成功，请重试。");
            showStatus({status:"expired", expires_on:term}, true);
          } else if (action === "logout") {
            await request(root + "/logout", {method:"POST", body:{}});
            if (alive(form)) go("login");
          }
        } catch (error) {
          if (!alive(form)) return;
          if (action === "login" && error.status === 403 && error.code === "directory_password_change_required" && onReset) {
            onReset(data.get("username"));
            return;
          }
          if (error.status === 401 && action !== "login") {
            mount(termRecoveryLoginPage(wrap));
            bind();
            return;
          }
          warning.textContent = action === "login" ? "无法验证续期身份，请核对账号与密码或联系管理员。" : (error.message || "暂时无法完成，请重试。");
          warning.hidden = false;
        } finally {
          if (alive(form)) button.disabled = false;
        }
      };
  };
  bind();
  void request(root + "/status").then((status) => {
    // Do not let a slower initialization overwrite a typed or submitted login.
    const form = container.querySelector('form[data-term-action="login"]');
    if (alive(form) && form && !form.elements.username.value && !form.querySelector("button").disabled && !form.querySelector("[data-term-passkey]:disabled"))
      showStatus(status);
  }).catch(() => { /* No prior restricted session: keep login visible. */ });
}
