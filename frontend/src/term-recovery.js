import { api, esc, field, heading, link } from "./ui.js";

const root = "/account-term";
const back = () => '<div class="auth-foot">' + link("login", "返回普通登录", "ghost") + "</div>";
const alert = '<p class="form-error" role="alert" hidden></p>';
const submit = (label) => '<button type="submit" class="primary">' + label + "</button>";

export function termRecoveryLoginPage(wrap = (body) => body) {
  return wrap(heading("ACCOUNT TERM", "账户到期续期", "验证已到期账户后，只能查看期限、提交本人续期申请和查看本人续期记录，不能访问实验室资源或应用。") +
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

const renewalLabels = { pending: "待审批", approved: "已通过", rejected: "已拒绝" };
function dateLabel(recorded, value) {
  if (!recorded) return "未记录";
  if (value === null) return "不限期";
  if (typeof value !== "string" || !/^\d{4}-\d\d-\d\d$/.test(value)) return "未确认";
  const date = new Date(value + "T00:00:00Z");
  return Number.isFinite(+date) && date.toISOString().slice(0,10) === value ? value : "未确认";
}
function timeLabel(value) {
  if (value === null) return "未记录";
  if (typeof value !== "string" || value.length > 64) return "未确认";
  const date = new Date(value);
  return Number.isFinite(+date) ? date.toISOString().slice(0,19).replace("T"," ") + " (UTC)" : "未确认";
}
// Only presentation of the restricted endpoint; never derive session access.
export function renewalHistory(value) {
  if (!value || typeof value.pending !== "boolean" || !Array.isArray(value.items) || value.items.length > 20)
    throw Error("未取得有效的续期记录。");
  const ids = new Set();
  const rows = value.items.map(row => {
    if (!row || typeof row.id !== "string" || !/^[1-9]\d{0,18}$/.test(row.id) || ids.has(row.id) ||
        !Object.hasOwn(renewalLabels,row.status) || typeof row.requested_term_recorded !== "boolean" ||
        typeof row.decision_term_recorded !== "boolean" || (row.status !== "approved" && row.decision_term_recorded))
      throw Error("未取得有效的续期记录。");
    ids.add(row.id);
    return '<li class="listitem"><div class="listtext"><strong>' + esc(renewalLabels[row.status]) +
      '</strong><p>提交：' + esc(timeLabel(row.submitted_at)) + '</p><p>申请期限：' +
      esc(dateLabel(row.requested_term_recorded,row.requested_expires_on)) +
      (row.status === "approved" ? '</p><p>核准期限：' + esc(dateLabel(row.decision_term_recorded,row.decision_expires_on)) : "") +
      (row.decided_at ? '</p><p>处理：' + esc(timeLabel(row.decided_at)) : "") + '</p></div></li>';
  });
  if (value.items.some(row=>row.status === "pending") && !value.pending) throw Error("未取得有效的续期记录。");
  return { pending: value.pending, markup: rows.length ? '<ul class="list">' + rows.join("") + '</ul>' :
    '<p class="muted">暂无续期申请记录。</p>' };
}

export function termRecoveryStatusPage(term, sent = false, wrap = (body) => body) {
  return wrap(heading("ACCOUNT TERM", "账户已到期", "到期日：" + esc(term) + "（UTC）。续期审批通过后，请重新普通登录。") +
    (sent ? '<p role="status" class="notice">续期申请已提交，等待审批。</p>' :
      '<form method="post" data-term-action="renew">' +
      field("expires_on", "申请续期至", {type:"date", required:true}) +
      field("reason", "续期原因", {type:"textarea", required:true, attrs:'maxlength="6000"'}) +
      alert + submit("提交续期申请") + "</form>") +
    '<section data-term-history aria-labelledby="term-history-title"><h2 id="term-history-title">本人续期记录（最近 20 条）</h2>' +
    '<p role="status" data-term-history-status>正在读取续期记录…</p><div data-term-history-list></div></section>' +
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
    const history = container.querySelector("[data-term-history]");
    if (!history) return;
    const form = container.querySelector('form[data-term-action="renew"]');
    void request(root + "/renewals").then(value => {
      if (!alive(history)) return;
      const result = renewalHistory(value);
      history.querySelector("[data-term-history-list]").innerHTML = result.markup;
      history.querySelector("[data-term-history-status]").textContent = result.pending
        ? "已有待审批续期申请，请等待处理。" : "";
      // One pending renewal is already a server constraint. Avoid prompting
      // the user to submit it again after reload; don't infer it on read error.
      if (result.pending && form?.isConnected) form.hidden = true;
    }).catch(error => {
      if (!alive(history)) return;
      if (error.status === 401) {
        mount(termRecoveryLoginPage(wrap));
        bind();
        return;
      }
      history.querySelector("[data-term-history-status]").textContent = "暂时无法读取本人续期记录，请稍后重新进入续期页面查看。";
    });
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
