import { wireKeys } from "./api-keys.js";
import { capturePageView, mountPageView, pageFocusIntent, replacePolicyPanel } from "./page-refresh.js";
import { termRecoveryLoginPage, wireTermRecovery } from "./term-recovery.js";
import { userChanges } from "./user-form.js";
import { directoryDialog } from "./directory-editor.js";
import {globalPasswordPolicyEndpoint,userPasswordPolicyEndpoint,
  globalPasswordPolicyPayload,userPasswordPolicyPayload,globalPasswordPolicyPanel,userPasswordPolicyPanel
} from "./password-policy-admin.js";
import { auditDetails } from "./audit.js";
import "./style.css";
import "./account-term.css";
import "./resource-login-logs.css";
import { sambaSidEndpoint, sambaSidPrefix } from "./samba-sid.js";
import { readTerm, toggleTerm } from "./account-term.js";
import {
  registerResourceLoginLogs,
  loginRetentionEndpoint,
  retentionDays,
} from "./resource-login-logs.js";
import { appendPrefill, parsePrefill } from "./invitation-prefill.js";
import { invitationBuilder, wireInviteBuilders, readSuggestions } from "./invitation-builder.js";
import "./grid.css";
import "./portal-design.css";
import "./profile-settings.css";
import "./login-protection.css";
import { wireLoginPasskeys, wireProfilePasskeys } from "./passkeys.js";
import {
  needsPasswordRenewal,
  isPasswordRenewalError,
  passwordRenewalPage,
  passwordRenewalPayload,
  createPasswordRenewalRecovery,
} from "./password-renewal.js";
import {
  api,
  arr,
  esc,
  id,
  button,
  field,
  form,
  heading,
  icon,
  link,
  empty,
  val,
  failure,
  flash,
  checkedAttrs,
} from "./ui.js";
import {
  currentUser,
  names,
  shell,
  authPage,
  authShell,
  memberPage,
  histItem,
} from "./pages.js";
import {
  adminPage,
  reviewDialog,
  rejectDialog,
  editDialog,
  grantsDialog,
  deleteDialog,
  modal,
  beginDialogIntent,
  invalidateDialogIntent,
} from "./admin.js";
import { groupMutation } from "./group-admin.js";
import { openAppSetup } from "./apps-console.js";
import {
  clearResourceTokenSecret, issueResourceToken, openResourceTokenConfirmation, paintResourceToken,
  readResourceToken, resourceTokenPlan, showResourceToken, showResourceTokenFailure,
} from "./resource-token-ui.js";
import { wireAvatar, cleanAvatar } from "./avatar.js";
import { cleanupAdminAvatar } from "./admin-avatar.js";
import { createAvatarPolicyPrompt } from "./avatar-policy.js";
import { allItems, appLink, serverLinks } from "./grid.js";
import { wireHomeTemplate } from "./linux-home.js";
import { apiUrl, invitationUrl, loadSite, appLocation } from "./app-location.js";
import { notificationKeys, wireStorage } from "./service-settings.js";
import { canVisitAdmin, managerLanding, isGlobalAdmin, isLabAdmin } from "./roles.js";
const app = document.getElementById("app"),
  dialog = document.getElementById("modal");
document.addEventListener("load", (event) => {
  if (event.target.matches?.(".user-name-cell img")) {
    event.target.classList.add("loaded");
  }
}, true);

let user = null,
  seq = 0,
  tab = "general",
  initialized = null,
  path = "",
  q = new URLSearchParams();
const norm = (o, ...keys) =>
  Object.fromEntries(
    keys.filter((k) => o[k] !== undefined).map((k) => [k, o[k]]),
  );
const checkedList = (f, k) =>
  new FormData(f).getAll(k).map(Number).filter(Number.isSafeInteger);
const hide = (k, v) =>
  '<input type="hidden" name="' + esc(k) + '" value="' + esc(v) + '">';
function go(p) {
  if (location.hash === "#/" + p) return render();
  location.hash = "/" + p;
}
function close() {
  invalidateDialogIntent();
  cleanupAdminAvatar(dialog);
  clearResourceTokenSecret(dialog);
  if (dialog.open) dialog.close();
  dialog.replaceChildren();
}
function onBackdrop(event) {
  if (event.target !== dialog) return false;
  const { left, top, right, bottom } = dialog.getBoundingClientRect();
  return event.clientX < left || event.clientX >= right ||
    event.clientY < top || event.clientY >= bottom;
}
let backdropPress = false;
dialog.addEventListener("pointerdown", (event) => {
  backdropPress = event.button === 0 && onBackdrop(event);
});
dialog.addEventListener("click", (event) => {
  if (backdropPress && onBackdrop(event)) close();
  backdropPress = false;
});
dialog.addEventListener("cancel", (event) => {
  event.preventDefault();
  close();
});
registerResourceLoginLogs();
wireInviteBuilders(document);
document.addEventListener("change", ({target}) => {
  if (target.matches?.("[data-term-unlimited]")) toggleTerm(target);
});
let presentedLink = null;
function readRoute() {
  const hash = location.hash.slice(1),
    args = new URLSearchParams(hash);
  const keys = {
    apply: "apply",
    verify_email: "verify-email",
    reset_password: "reset",
  };
  for (const k of Object.keys(keys))
    if (hash.startsWith(k + "=") && args.has(k)) {
      presentedLink = { route: keys[k], token: args.get(k),
        verification: k === "apply" && args.has("proof") ? {proof:args.get("proof")} : undefined,
        suggestions: k === "apply" ? parsePrefill(hash) : {} };
      history.replaceState(null, "", "#/" + keys[k]);
      return [keys[k], new URLSearchParams()];
    }
  const [p, search] = hash.replace(/^\//, "").split("?");
  if (p !== presentedLink?.route) presentedLink = null;
  return [p, new URLSearchParams(search || "")];
}
const authPaths = [
  "login",
  "setup",
  "apply",
  "forgot",
  "reset",
  "verify-email",
];
let mountedView = null, activeRestore = null, lastPageControl = null;
app.addEventListener("focusin", ({ target }) => { lastPageControl = target; });
function viewKey() {
  return JSON.stringify([path, path === "admin/settings" ? tab : "",
    user?.id ?? null, user?.role ?? null, user?.department_id ?? null, user?.lab_id ?? null]);
}
function mountPage(markup, snapshot = null) {
  activeRestore?.cancel();
  activeRestore = null;
  mountedView = null;
  const previous = app.querySelector("#sidebar nav")?.scrollTop;
  lastPageControl = null;
  if (snapshot) return mountPageView(app, markup, snapshot);
  app.innerHTML = markup;
  const nav = app.querySelector("#sidebar nav");
  if (!nav) return;
  if (previous !== undefined) nav.scrollTop = previous;
  else nav.querySelector("[aria-current=page]")?.scrollIntoView({ block: "nearest" });
}

let passkeyPage;
const avatarPolicyPrompt = createAvatarPolicyPrompt({
  readPolicy: () => api("/me/options"),
  readUser: async () => currentUser(await api("/me")),
});

const directoryChallenges = new WeakMap();
function mountDirectoryRenewal(username, termRecovery = false) {
  passkeyPage?.abort();
  mountPage(passwordRenewalPage({password_change_reason:"directory"}));
  const form = app.querySelector('form[data-f="password-renewal"]');
  directoryChallenges.set(form, {username, term_recovery:termRecovery});
  document.title = "更新目录密码 · 实验室资源中心";
  form.elements.current_password.focus();
}

function mountPasswordRenewal() {
  mountPage(passwordRenewalPage(user));
  document.title = "设置新密码 · 实验室资源中心";
  window.scrollTo(0, 0);
  app.querySelector("#main")?.focus({ preventScroll: true });
}

// The authoritative status is re-read once per current account and page.
const refreshPasswordRenewal = createPasswordRenewalRecovery({
  snapshot: () => ({ seq, user }),
  readUser: async () => currentUser(await api("/me")),
  onRequired: (fresh) => {
    user = fresh;
    return render();
  },
  onChanged: () => {
    user = null;
    go("login");
  },
  onError: (error) => {
    user = null;
    if (error.status === 401) {
      go("login");
      return;
    }
    mountPage(authShell(
      heading("ACCOUNT SECURITY", "暂时无法确认账号状态", "请重新加载或退出后登录。") +
      button("reload", "重新加载", "primary") +
      button("logout", "退出登录", "secondary"),
    ));
    app.querySelector("#main")?.focus({ preventScroll: true });
  },
});

window.addEventListener("lab:password-change-required", () => {
  if (!needsPasswordRenewal(user)) void refreshPasswordRenewal();
});

function showEmailVerification(signal) {
  document.title = "验证邮箱 · 实验室资源中心";
  mountPage(authShell(
    heading("ACCOUNT SECURITY", "登录成功，请验证邮箱",
      "确认邮箱后即可使用资源中心和已授权的应用。") +
    form("change-email", field("new_email", "接收验证邮件的邮箱", {
      type: "email", required: true, value: user.email || "",
    }), "发送验证邮件", "", button("logout", "退出登录", "ghost")) +
    '<p role="status" class="muted" data-verification-status>打开邮件中的链接确认邮箱，回到此页后会自动继续。</p>' +
    button("check-verification", "检查验证状态", "secondary")
  ));
  const account = user;
  const unavailable = () => {
    if (signal.aborted) return;
    const status = app.querySelector("[data-verification-status]");
    if (status) status.textContent = "系统尚未启用验证邮件。请联系管理员开通邮件服务或核实你的邮箱。";
    app.querySelector('form[data-f="change-email"] button[type="submit"]')?.setAttribute("disabled", "");
  };
  api("/public/mail-capabilities").then(
    (r) => { if (r.email_verification === false) unavailable(); },
    (e) => { if (e.status === 404) unavailable(); },
  );
  let checking = false;
  const check = async () => {
    if (checking || signal.aborted || document.hidden) return;
    checking = true;
    try {
      const updated = currentUser(await api("/me"));
      if (signal.aborted || user !== account) return;
      if (updated.id !== account.id) {
        user = null;
        go("login");
        return;
      }
      if (!updated.verification_required) {
        user = updated;
        finishLogin();
      }
    } catch (error) {
      if (!signal.aborted && error.status === 401) {
        user = null;
        go("login");
      }
    } finally {
      checking = false;
    }
  };
  window.addEventListener("focus", check, { signal });
  document.addEventListener("visibilitychange", check, { signal });
  if (typeof BroadcastChannel === "function") {
    const channel = new BroadcastChannel("lab-email-confirmed");
    channel.onmessage = check;
    signal.addEventListener("abort", () => channel.close(), { once: true });
  }
}

function finishLogin() {
  const flow = q.get("flow");
  if (needsPasswordRenewal(user) || user?.verification_required) return render();
  if (path === "login" && /^[a-f0-9-]{36}$/.test(flow)) {
    location.replace("/realms/lab/resume/" + flow);
    return;
  }
  if (path === "login" && q.get("app") === "webmux") {
    location.replace(new URL("webmux/", appLocation()));
    return;
  }
  go("profile");
}

async function render() {
  const settingsTabFocus = arguments[0] ?? null;
  // Hash navigation (even to the same route with different query parameters)
  // is intentional navigation. Grid replaceState updates are not navigation.
  const navigation = settingsTabFocus?.type === "hashchange" || !!settingsTabFocus?.tab;
  // If another same-view refresh starts before the previous grid has filled,
  // keep its layout reservation until the next real mount captures position.
  activeRestore?.cancel({ holdLayout: !navigation });
  if (navigation) activeRestore = null;
  passkeyPage?.abort();
  passkeyPage = new AbortController();
  const { signal: passkeySignal } = passkeyPage;
  let now = ++seq;
  avatarPolicyPrompt.hide();
  if (!user) avatarPolicyPrompt.reset();
  cleanAvatar();
  const modalPosition = dialog.open && !navigation ? [window.scrollX, window.scrollY] : null;
  const modalFocus = dialog.open ? pageFocusIntent(app, lastPageControl) : null;
  close();
  // Native dialog focus restoration can otherwise move the underlying page.
  if (modalPosition) window.scrollTo({ left: modalPosition[0], top: modalPosition[1], behavior: "instant" });
  [path, q] = readRoute();
  try {
    if (initialized == null) {
      const [setup] = await Promise.all([api("/setup"), loadSite()]);
      initialized = setup.initialized;
    }
    if (now !== seq) return;
    if (!initialized && path !== "setup") {
      go("setup");
      return;
    }
    if (initialized && path === "setup") {
      go("login");
      return;
    }
    if (path === "account-term") {
      if (needsPasswordRenewal(user)) {
        mountPasswordRenewal();
        return;
      }
      mountPage(termRecoveryLoginPage(authShell));
      document.title = "账户到期续期 · 实验室资源中心";
      wireTermRecovery({onReset: (username) => mountDirectoryRenewal(username,true), container:app, mount:mountPage, current:() => now === seq && location.hash === "#/account-term", go, wrap:authShell, signal:passkeySignal, wirePasskey:wireLoginPasskeys});
      return;
    }
    if (
      !user &&
      !["setup", "apply", "forgot", "reset", "verify-email"].includes(path)
    ) {
      try {
        user = currentUser(await api("/me"));
      } catch (e) {
        if (e.status !== 401 && e.status !== 403) throw e;
      }
    }
    if (now !== seq) return;
    if (needsPasswordRenewal(user)) {
      mountPasswordRenewal();
      return;
    }
    if (!path) {
      go(user ? "profile" : "login");
      return;
    }
    if (user?.verification_required && path !== "verify-email") {
      showEmailVerification(passkeySignal);
      return;
    }
    if (path === "login" && user && !q.has("ssh")) {
      try {
        user = currentUser(await api("/me"));
      } catch (e) {
        if (e.status !== 401 && e.status !== 403) throw e;
        user = null;
      }
      if (now !== seq) return;
      if (user) {
        finishLogin();
        return;
      }
    }
    if (!authPaths.includes(path) && !user) {
      go("login");
      return;
    }
    let out;
    if (authPaths.includes(path)) {
      out = await authPage(
        path,
        presentedLink?.route === path ? presentedLink.token : null,
        presentedLink?.route === "apply" ? presentedLink.suggestions : {},
        presentedLink?.verification,
      );
    } else if (path.startsWith("admin/")) {
      if (!canVisitAdmin(user, path)) {
        go(managerLanding(user));
        return;
      }
      out = shell(user, path, await adminPage(path, user, tab));
    } else {
      if (!names[path]) {
        go("resources");
        return;
      }
      out = shell(user, path, await memberPage(path, user));
    }
    if (now !== seq) return;
    const restoreSettingsTab = path === "admin/settings" && settingsTabFocus?.tab === tab &&
      document.activeElement === settingsTabFocus.origin;
    // Capture at the real mount, not while a save/read is still pending.
    const key = viewKey();
    const sameView = !navigation && !authPaths.includes(path) && mountedView === key;
    const focus = document.activeElement === document.body ? modalFocus || pageFocusIntent(app, lastPageControl) : pageFocusIntent(app, lastPageControl);
    const snapshot = sameView ? capturePageView(app, lastPageControl, focus) : null;
    const restoration = mountPage(out, snapshot);
    activeRestore = restoration || null;
    mountedView = key;
    const portraits = app.querySelectorAll(".profile-entry .monogram, [data-profile-avatar]");
    if (portraits.length && user?.has_avatar !== false) {
      const portrait = new Image();
      portrait.alt = "";
      portrait.onload = () => portraits.forEach((node) => {
        if (node.isConnected) node.replaceChildren(portrait.cloneNode());
      });
      portrait.src = apiUrl("/me/avatar");
    }
    document.title = (names[path] || "工作台") + " · 实验室资源中心";
    wireStorage(app);
    wireHomeTemplate(app);
    wireAvatar(
      app.querySelector(".avatar-flow"),
      async (blob) => {
        await api("/me/avatar", {
          method: "PUT",
          body: blob,
          headers: { "Content-Type": "image/avif" },
        });
      },
      () => {
        user.has_avatar = true;
        flash("头像已保存");
        render();
      },
    );
    const filt = app.querySelector("#list-filter");
    if (filt) {
      filt.oninput = () => {
        const s = filt.value.trim().toLowerCase();
        app
          .querySelectorAll("[data-filter]")
          .forEach(
            (i) => (i.hidden = !i.dataset.filter.toLowerCase().includes(s)),
          );
      };
      if (snapshot?.listFilter !== undefined) {
        filt.value = snapshot.listFilter;
        filt.oninput();
      }
    }
    if (!snapshot) {
      window.scrollTo({ left: 0, top: 0, behavior: "instant" });
      const selectedSettingsTab = restoreSettingsTab && [...app.querySelectorAll('[data-a="settings-tab"][aria-pressed="true"]')]
        .find(button => button.dataset.tab === tab);
      (selectedSettingsTab || document.querySelector("#main"))?.focus({ preventScroll: true });
    }
    const ready = restoration?.ready || [];
    if (path === "profile") {
      ready.push(wireProfile(now));
      ready.push(wireKeys(app.querySelector("[data-personal-keys]"),passkeySignal));
      ready.push(wireProfilePasskeys(app.querySelector("[data-passkeys]"), passkeySignal));
      ready.push(wireCapabilities(now));
    }
    if (!authPaths.includes(path) && user) {
      const account = user;
      void avatarPolicyPrompt.show({
        user: account,
        current: () => now === seq && user === account,
        upload: (blob) => api("/me/avatar", {
          method: "PUT", body: blob, headers: { "Content-Type": "image/avif" },
        }),
        confirmed: () => {
          user.has_avatar = true;
          flash("头像已保存");
          render();
        },
      });
    }
    if (path === "resources" || path === "apps") wireDownloads(now);
    if (path === "login") {
      if (q.has("ssh")) {
        app.querySelector("h1").textContent = "登录 SSH";
        const target = document.createElement("p");
        target.className = "notice";
        target.textContent = "正在授权终端 " + q.get("ssh").slice(0,200) + "。仅在本人发起连接时登录。";
        app.querySelector('form[data-f="login"]').before(target);
      } else {
        wireCapabilities(now);
        wireOidc(now);
      }
      wireLoginPasskeys(app.querySelector('form[data-f="login"]'), passkeySignal, (result) => {
        user = currentUser(result);
        finishLogin();
      });
    }
    if (restoration) {
      await restoration.finish(ready, () => now === seq && mountedView === key);
      if (now === seq && activeRestore === restoration) activeRestore = null;
    }
  } catch (e) {
    if (now !== seq) return;
    activeRestore?.cancel();
    activeRestore = null;
    if (isPasswordRenewalError(e)) {
      await refreshPasswordRenewal();
      return;
    }
    if (e.status === 401 && !authPaths.includes(path)) {
      user = null;
      go("login");
      return;
    }
    const body =
      heading("STATUS", "暂时无法打开此页面", "请检查连接，然后重试。") +
      '<p class="form-error" role="alert">' +
      esc(e.message) +
      '</p><div class="form-actions">' +
      button("reload", "重新加载", "primary") +
      "</div>";
    mountPage(user ? shell(user, path, body) : authShell(body));
  }
}
window.addEventListener("hashchange", render);
async function wireOidc(now) {
  try {
    const x = await api("/auth/oidc/status");
    if (
      now !== seq ||
      x.enabled !== true ||
      typeof x.provider_host !== "string" ||
      !x.provider_host
    ) return;
    const foot = app.querySelector(".auth-foot");
    if (!foot) return;
    const link = document.createElement("a");
    link.className = "secondary";
    link.style.marginTop = "12px";
    link.style.width = "100%";
    link.style.overflowWrap = "anywhere";
    link.href = apiUrl("/auth/oidc/start");
    link.textContent = "使用其他身份服务登录（" + x.provider_host + "）";
    foot.before(link);
  } catch {}
}
async function wireCapabilities(now) {
  try {
    const r = await api("/public/mail-capabilities");
    if (now !== seq) return;
    if (r.password_reset === false)
      app.querySelector('a[href="#/forgot"]')?.setAttribute("hidden", "");
    if (r.email_verification === false && path === "profile") {
      const f = app.querySelector("form[data-f=change-email]");
      if (f) {
        const p = document.createElement("p");
        p.className = "muted";
        p.textContent = "管理员未启用邮箱验证，当前不能自助更换邮箱。";
        f.replaceWith(p);
      }
    }
  } catch {}
}
async function wireProfile(now) {
  const fetched = Promise.allSettled([api("/me/options"), api("/me/ssh-keys")]);
  const [opt, keys] = await fetched;
  if (now !== seq) return;
  const old = app.querySelector("form[data-f=profile]");
  if (!old) return;
  if (opt.status === "fulfilled" && Array.isArray(opt.value.shells)) {
    const s = old.querySelector("[name=shell]").closest(".field");
    s.outerHTML = field("shell", "登录 Shell", {
      type: "select",
      value: user.shell || user.login_shell || "",
      options: [
        ["", "使用全局默认（" + opt.value.default_shell + "）"],
        ...opt.value.shells.map((p) => [p, p]),
      ],
    });
  }
  if (
    user.directory_profile_sync &&
    user.directory_profile_sync !== "not_applicable"
  ) {
    old.insertAdjacentHTML(
      "afterend",
      '<p class="notice" role="status">目录同步：' +
        esc(
          {
            unchanged: "没有待同步的更改",
            pending: "门户已保存，等待目录同步",
            applied: "目录已写入并读回核对",
            needs_review: "目录同步待管理员处理",
          }[user.directory_profile_sync] || "未确认",
        ) +
        (user.directory_managed ? "。SMB 账号状态：" + esc({
          imported: "已导入，尚未验证共享登录",
          provider_managed_not_verified: "由目录服务同步密码，尚未验证共享登录",
          initialized: "已初始化，尚未验证共享登录",
          disabled: "已禁用",
          verified: "已验证",
        }[user.state === "disabled" ? "disabled" : user.smb_state] || "尚未验证") : "") +
        "</p>",
    );
  }
  const keyList = app.querySelector("#profile-ssh-list");
  if (!keyList) return;
  if (keys.status !== "fulfilled") {
    keyList.innerHTML = '<p class="form-error">公钥列表暂时无法读取。</p>';
    return;
  }
  keyList.innerHTML = arr(keys.value).map((k) =>
    '<div class="profile-key-row"><div class="listtext"><strong>' +
    esc(k.label) + "</strong><p>" + esc((k.public_key || "").split(" ")[0]) +
    "</p></div>" + button("remove-key", "删除", "danger", 'data-id="' + esc(k.id) + '"') + "</div>",
  ).join("") || '<p class="muted">尚未添加 SSH 公钥。</p>';

}
function mailStage(k) {
  return (
    {
      awaiting_verification: "等待申请人验证邮箱",
      pending: "已入队，等待发送",
      claimed: "已交给邮件发送器，结果待确认",
      accepted: "SMTP 已接受，不代表已到达收件箱",
      unconfirmed: "结果未确认，未自动重复发送初始密码",
      suppressed: "已按通知规则停止发送",
      disabled: "未启用通知",
      expired: "已过期，未发送",
      not_queued: "尚未入队",
      submitted: "已交给通知服务",
      requires_attention: "发送请求未完成，请查看通知状态",
      not_applicable: "不涉及初始密码邮件",
    }[k] || "尚未确认"
  );
}
function summaryCounts(v) {
  if (!v || typeof v !== "object") return "";
  const names = {
    users: "用户",
    groups: "用户组",
    total: "总数",
    user_count: "用户数",
    group_count: "用户组数",
    uid_collisions: "UID 冲突",
    missing_credentials: "缺失凭据",
  };
  return (
    "<dl>" +
    Object.entries(v)
      .filter(([, n]) => typeof n === "number" || typeof n === "boolean")
      .map(([k, n]) => "<div>" + esc(names[k] || k) + "：" + esc(n) + "</div>")
      .join("") +
    "</dl>"
  );
}

function wireDownloads(now) {
  if (now !== seq) return;
  document.querySelectorAll("[data-resource-files]").forEach((target) => {
    target.addEventListener(
      "click",
      async () => {
        target.disabled = true;
        try {
          const d = await api(
            "/resources/" + id(target.dataset.resourceFiles) + "/attachments",
          );
          if (!target.isConnected) return;
          if (!Array.isArray(d?.items)) throw Error("未取得有效的附件列表，请重试。");
          const rows = arr(d)
            .map(
              (o) =>
                '<a class="listitem" href="' +
                esc(apiUrl("/attachments/" + id(o.id || o.uuid))) +
                '" download>' +
                esc(o.name || o.filename || "下载附件") +
                "</a>",
            )
            .join("");
          target.parentElement.insertAdjacentHTML(
            "beforeend",
            rows || "<small>暂无附件</small>",
          );
          target.remove();
        } catch (e) {
          target.disabled = false;
          flash(e.message);
        }
      },
      { once: false },
    );
  });
}
document.querySelector(".skip")?.addEventListener("click", (e) => {
  e.preventDefault();
  app.querySelector("#main")?.focus();
});
function setMenu(open, focus = true) {
  const side = app.querySelector("#sidebar"),
    main = app.querySelector(".workmain"),
    toggle = app.querySelector("[data-a=menu]");
  if (!side || !main) return;
  side.classList.toggle("open", open);
  main.inert = open;
  toggle?.setAttribute("aria-expanded", String(open));
  if (focus) {
    if (open) (side.querySelector("nav [aria-current=page]") || side.querySelector("nav a"))?.focus();
    else toggle?.focus();
  }
}
matchMedia("(max-width:880px)").addEventListener("change", (e) => {
  if (!e.matches) setMenu(false, false);
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && app.querySelector("#sidebar.open")) {
    e.preventDefault();
    setMenu(false);
  }
});
document.addEventListener("click", async (e) => {
  const sidebarLink = e.target.closest("#sidebar.open a");
  if (sidebarLink) {
    setMenu(false, false);
    // Following the active link does not fire a hashchange to move focus.
    if (sidebarLink.hash === location.hash) app.querySelector("#main")?.focus();
  }
  const profileJump = e.target.closest("[data-profile-section]");
  if (profileJump) {
    const heading = document.getElementById(profileJump.dataset.profileSection);
    heading?.focus({ preventScroll: true });
    heading?.scrollIntoView({ block: "start" });
    return;
  }
  const b = e.target.closest("[data-a]");
  if (!b || b.disabled) return;
  if (app.contains(b)) lastPageControl = b;
  const a = b.dataset.a,
    i = b.dataset.id || "",
    k = b.dataset.type || "";
  if (a === "avatar-save") return;
  if (a === "menu" || a === "close-menu") {
    setMenu(a === "menu");
    return;
  }
  if (a === "dismiss") {
    close();
    return;
  }
  if (a === "settings-tab") {
    tab = b.dataset.tab;
    render({tab, origin: b});
    return;
  }
  b.disabled = true;
  try {
    if (a === "invite-retry") {
      if (presentedLink) delete presentedLink.verification;
      return render();
    }
    if (a === "check-verification") {
      const updated = currentUser(await api("/me"));
      if (updated.id !== user?.id) {
        user = null;
        return go("login");
      }
      if (updated.verification_required) return flash("邮箱尚未验证，请打开邮件中的链接。");
      user = updated;
      return finishLogin();
    }
    if (a === "copy-invitation") {
      const input = b.closest("tr").querySelector("[data-invite-link]");
      const expiresAt = Date.parse(b.dataset.inviteExpiresAt || "");
      const feedback = copied => {
        const stale = b.dataset.inviteStatus === "revoked" ? "已撤销" :
          b.dataset.inviteStatus === "expired" || (Number.isFinite(expiresAt) && Date.now() >= expiresAt) ? "已到期" : "";
        if (stale) return "链接" + stale + (copied ? "，已复制，仅供记录。" : "，已选中，仅供记录；请手动复制。");
        return copied ? "链接已复制；未核查撤销状态，发送前请在邀请链接页确认。" :
          "已选中链接，请手动复制；发送前请在邀请链接页确认仍可用。";
      };
      try { await navigator.clipboard.writeText(input.value); flash(feedback(true)); }
      catch { input.focus(); input.select(); flash(feedback(false)); }
      return;
    }
    if (a === "reload") return render();
    if (a === "toggle-lab") {
      const grid = b.closest("lab-data-grid");
      const lab = grid?.rows.find(row => String(row.id) === i);
      if (!lab) return;
      if (lab.active && !confirm("确认停用“" + lab.name + "”？该组将从申请选单中移除，课题组管理员权限将被撤销，重新启用后须重新授予。")) return;
      await api("/admin/labs/" + id(i), { method: "PATCH", body: {active: !lab.active} });
      if (isLabAdmin(user) && user.lab_id === lab.id && lab.active) return location.reload();
      await grid.refresh();
      flash(lab.active ? "课题组已停用" : "课题组已启用");
      return;
    }
    if (a === "save-dept-view" && isGlobalAdmin(user)) {
      const value = b
        .closest("lab-data-grid")
        ?.querySelector("#grid-department")?.value;
      if (value === undefined) return;
      if (value === "unassigned" || value === "global_admin") {
        flash("此选项仅用于临时筛选，默认视图请选择某个部门或所有部门。");
        return;
      }
      user = currentUser(
        await api("/me/preferences", {
          method: "PATCH",
          body: { preferred_department_id: value ? Number(value) : null },
        }),
      );
      const grid = b.closest("lab-data-grid");
      if (grid?.isConnected) {
        grid.departmentScope.defaultId = value;
        grid.updateToolbar();
      }
      flash("默认管理视图已保存");
      return;
    }
    if (a === "logout") {
      await api("/auth/logout", { method: "POST", body: {} });
      user = null;
      go("login");
      return;
    }
    if (["directory-user","directory-reset","directory-list","directory-group"].includes(a)) {
      await directoryDialog(a, i);
      return;
    }
    if (a === "audit-detail") {
      const record = b.closest("lab-data-grid")?.rows?.find(row => String(row.id) === i);
      if (record) modal("审计详情", auditDetails(record));
      return;
    }
    if (a === "lab-administrator") {
      const enabled = b.dataset.enabled === "true";
      modal(enabled ? "设为课题组管理员" : "撤销课题组管理员", form(
        "lab-administrator",
        hide("id", i) + hide("enabled", enabled) +
        '<p class="notice">' + (enabled ? "成员将能管理本课题组的用户及审批，并拥有部门管理员的相关授权操作。" : "成员将恢复普通成员权限。") +
        '账号会退出当前会话，下次登录后生效。</p>',
        enabled ? "确认授予" : "确认撤销",
      ));
    } else if (a === "show-snapshot") {
      const rec = b
        .closest("lab-data-grid")
        ?.rows?.find((v) => String(v.id) === i);
      if (!rec) throw Error("当前记录已变化，请刷新。");
      const d = modal("申请记录", histItem(rec));
      if (!isLabAdmin(user) && path === "admin/applications" && rec.status !== "pending") {
        const receipt = document.createElement("p");
        receipt.className = "notice";
        receipt.setAttribute("role", "status");
        receipt.textContent = "正在查询通知状态…";
        d.append(receipt);
        try {
          const out = await api(
            "/admin/applications/" + id(i) + "/notification",
          );
          if (receipt.isConnected) {
            receipt.textContent = "通知状态：" + mailStage(out.stage);
            if (
              rec.kind === "new" &&
              ["pending", "awaiting_verification"].includes(out.stage)
            ) {
              const retry = document.createElement("button");
              retry.type = "button";
              retry.className = "secondary";
              retry.textContent =
                out.stage === "awaiting_verification"
                  ? "重新发送邮箱验证"
                  : "重试待发送通知";
              retry.onclick = async () => {
                retry.disabled = true;
                try {
                  await api(
                    "/admin/applications/" + id(i) + "/notification/retry",
                    { method: "POST", body: {} },
                  );
                  receipt.textContent =
                    "重试请求已提交；打开详情可查询最新状态。";
                } catch (e) {
                  receipt.textContent = e.message;
                }
              };
              receipt.append(" ", retry);
            }
          }
        } catch {
          if (receipt.isConnected)
            receipt.textContent = "通知状态暂时无法获取；没有重复发送。";
        }
      }
    } else if (a === "resource-details" || a === "resource-record") {
      const rec = b
        .closest("lab-data-grid")
        ?.rows?.find((v) => String(v.id) === i);
      if (!rec) throw Error("当前资源不可用。");
      modal(
        rec.name,
        '<div class="stack"><p class="muted">' +
          esc(rec.description || "") +
          '</p><section><h3>使用说明</h3><p class="pre">' +
          esc(rec.instructions || "管理员尚未填写说明。") +
          "</p></section>" +
          (rec.kind === "application" ? appLink(rec) : serverLinks(rec)) +
          (a === "resource-details"
            ? '<section><h3>资源附件</h3><button class="secondary" data-resource-files="' +
              esc(rec.id) +
              '">查看附件</button></section>'
            : "") +
          "</div>",
      );
      wireDownloads(seq);
    } else if (a === "review") await reviewDialog(i,user);
    else if (a === "reject") rejectDialog(i);
    else if (a.startsWith("edit-")) {
      if (a === "edit-resources" && !isGlobalAdmin(user)) return;
      await editDialog(a.slice(5), i, user);
    } else if (a.startsWith("grant-")) await grantsDialog(a.slice(6), i, user);
    else if (a === "delete-confirm") deleteDialog(k, i);
    else if (a === "username-suggestion") {
      const fname = dialog.querySelector("form[data-f=approve]"),
        input = fname?.elements.username;
      if (!input) return;
      const v = await api("/admin/applications/" + id(i) + "/defaults");
      if (!fname.isConnected) return;
      if (v.username) {
        input.value = v.username;
        input.removeAttribute("aria-invalid");
        input.removeAttribute("aria-describedby");
        fname.querySelector(".form-error").hidden = true;
        input.focus();
      }
    } else if (a === "copy-password") {
      const form = b.closest("form[data-f=approve]");
      const inp = form?.elements.namedItem("password");
      const status = form?.querySelector("[data-initial-password-copy-status]");
      if (!inp || !status || !dialog.open) return;
      const value = inp.value;
      const current = () => dialog.open && form.isConnected && inp.value === value;
      status.textContent = "";
      if (navigator.clipboard?.writeText) {
        try {
          await navigator.clipboard.writeText(value);
          if (current()) status.textContent = "已复制初始密码";
          return;
        } catch {
          // A focused, selected input lets users copy without the clipboard API.
        }
      }
      if (current()) {
        inp.focus();
        inp.select();
        status.textContent = "已选中初始密码，可以手动复制。";
      }
    } else if (a === "unlink-oidc") {
      modal(
        "解除身份绑定",
        form(
          "unlink-oidc",
          hide("id", i) + "<p>此身份将不能再用于统一登录。</p>",
          "确认解除",
        ),
      );
    } else if (a === "remove-key") {
      modal(
        "删除 SSH 公钥",
        form(
          "remove-key",
          hide("id", i) + "<p>确认移除此公钥？此密钥将不再用于新登录。</p>",
          "确认删除公钥",
        ),
      );
    } else if (a === "storage-test") {
      await api("/admin/settings/storage/test", { method: "POST", body: {} });
      flash("存储连接测试通过");
    } else if (a === "copy-dept-invite" && isGlobalAdmin(user)) {
      const copied = await issueInvitation({ department_id: Number(i) }, true);
      if (copied && b.isConnected && document.activeElement === document.body) {
        b.disabled = false;
        b.focus({ preventScroll: true });
      }
    } else if (a === "prefill-dept-invite" && isGlobalAdmin(user)) {
      const dep = (b.closest("lab-data-grid")?.rows || []).find((row) => String(row.id) === String(i));
      if (!dep) throw Error("部门列表已变化，请刷新后重试。");
      modal("复制预填申请链接", form("invite-copy",
        hide("invite_department", dep.id) + '<p class="note">受邀部门：' +
        esc(dep.name) + '</p>' + invitationBuilder(dep.id, true), "复制申请链接"));
    } else if (a === "invite-create") {
      const current = beginDialogIntent();
      const departments = isGlobalAdmin(user)
        ? await allItems("/admin/departments")
        : [];
      if (!current() || !b.isConnected) return;
      // The async toolbar handler disabled the opener; native dialog focus
      // restoration needs the enabled opener focused before showModal().
      b.disabled = false;
      b.focus({ preventScroll: true });
      modal(
        "新建邀请链接",
        form(
          "invite-create",
          (isGlobalAdmin(user)
            ? field("invite_department", "受邀部门", {
                type: "select",
                required: true,
                value: "",
                options: [
                  ["", "请选择部门"],
                  ...departments.map((d) => [d.id, d.name]),
                ],
              })
            : '<p class="notice">受邀部门：' +
              esc(user.department_name || "本部门") +
              "</p>") +
            '<label class="check"><input type="checkbox" name="permanent"> 永久有效</label>' +
            field("valid_days", "有效天数", {
              type: "number",
              value: 7,
              required: true,
              attrs: 'min="1" step="1"',
            }) +
            invitationBuilder(isGlobalAdmin(user) ? "" : user.department_id, false, isLabAdmin(user) ? user.lab_id : "") +
            "<p>链接可重复使用，撤销后立即失效。创建后请复制并自行发送。</p>",
          "生成邀请链接",
        ),
      );
      const permanent = dialog.querySelector('[name="permanent"]');
      const days = dialog.querySelector('[name="valid_days"]');
      permanent.onchange = () => {
        days.disabled = permanent.checked;
        days.closest(".field").hidden = permanent.checked;
      };
    } else if (a === "invite-revoke") {
      modal(
        "撤销邀请链接",
        form(
          "invite-revoke",
          hide("id", i) +
            "<p>撤销后不能再用此链接提交申请，已提交的记录不变。</p>",
          "确认撤销邀请",
        ),
      );
    } else if (a === "app-record" && isGlobalAdmin(user)) {
      await editDialog("resources", i, user, true);
    } else if (a === "app-sso" && isGlobalAdmin(user)) {
      await openAppSetup(i, b, modal);
    } else if (a === "copy-visible-value" || a === "copy-oidc-callbacks") {
      const input =
        a === "copy-oidc-callbacks"
          ? b.closest("section")?.querySelector("[name=oidc_callback_urls]")
          : dialog.querySelector("[data-copy-value]");
      if (!input) throw Error("可复制内容已关闭。");
      const invitation = input.matches("textarea.invite-url");
      const invitationExpired = () => input.dataset.inviteExpiresAt !== undefined &&
        Date.now() >= Number(input.dataset.inviteExpiresAt);
      try {
        await navigator.clipboard.writeText(input.value);
        flash(invitation ? (invitationExpired()
          ? "链接已到期，已复制，仅供记录。"
          : "链接已复制；未核查撤销状态，发送前请在邀请链接页确认。") : "已复制");
      } catch {
        if (invitation) input.focus();
        input.select();
        flash(invitation ? (invitationExpired()
          ? "链接已到期，已选中，仅供记录；请手动复制。"
          : "已选中链接，请手动复制；发送前请在邀请链接页确认仍可用。") : "已选中，请使用系统复制操作");
      }
    } else if (a === "resource-token-confirm" && isGlobalAdmin(user)) {
      const panel = b.closest("[data-resource-token]");
      if (!panel) return;
      const current = beginDialogIntent();
      let status;
      try {
        status = await readResourceToken(panel.dataset.resourceToken, i);
      } catch {
        if (current()) paintResourceToken(panel, null);
        return;
      }
      if (!current() || !isGlobalAdmin(user)) return;
      if (!status.active || String(status.configured) !== b.dataset.tokenConfigured) {
        paintResourceToken(panel, status);
        flash("令牌配置已变化，请核对最新状态后再操作。");
        return;
      }
      openResourceTokenConfirmation(modal, status);
    } else if (a === "manage-files") {
      b.parentElement?.querySelectorAll("[data-attachment-read-error]").forEach(warn => warn.remove());
      await fileDialog(i);
    }
  } catch (err) {
    const host = b.closest("dialog") || b.parentElement;
    if (host?.isConnected) {
      const warn = document.createElement("div");
      warn.setAttribute("role", "alert");
      warn.className = "form-error";
      if (a === "manage-files") warn.dataset.attachmentReadError = "";
      warn.textContent = err.message;
      host.append(warn);
    } else flash(err.message);
  } finally {
    if (b.isConnected) b.disabled = false;
  }
});
async function issueInvitation(data, autoCopy, suggestions = {}, current = beginDialogIntent()) {
  if (!current()) return;
  const v = await api("/admin/invitations", { method: "POST", body: {...data,suggestions} });
  if (!current()) return;
  let u;
  try {
    u = appendPrefill(invitationUrl(v.url), suggestions);
  } catch {
    throw Error("邀请已创建，但服务器未返回可用链接。请撤销后重新生成。");
  }
  app.querySelector("lab-data-grid[data-kind=invitations]")?.refresh();
  if (autoCopy && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(u.href);
      if (!current()) return;
      if (dialog.open) close();
      flash("申请链接已复制");
      return true;
    } catch {}
  }
  if (!current()) return;
  const expiresAt = typeof v.expires_at === "string" ? Date.parse(v.expires_at) : NaN;
  const result = modal(
    "邀请已生成",
    (autoCopy ? '<p role="status">未能自动复制，已选中链接，可手动复制。</p>' : "") +
    "<p>只发送给受邀人。弹框不会随撤销更新，发送前请在邀请链接页确认仍可用。</p>" +
      (Number.isFinite(expiresAt)
        ? "<p>有效期至：" + esc(new Date(expiresAt).toLocaleString("zh-CN")) + "</p>"
        : v.expires_at === null ? "<p>永久有效，撤销后失效。</p>"
        : "<p>有效期未确认。</p>") +
      field("invitation_link", "邀请链接", {
        type: "textarea",
        value: u.href,
        attrs: 'class="invite-url" readonly spellcheck="false" autocomplete="off" data-copy-value' +
          (Number.isFinite(expiresAt) ? ' data-invite-expires-at="' + expiresAt + '"' : ""),
      }) +
      button("copy-visible-value", "复制邀请链接", "primary"),
  );
  if (autoCopy) result.querySelector("textarea.invite-url").select();
}
async function fileDialog(n, current = beginDialogIntent()) {
  if (!current()) return;
  const r = await api("/resources/" + id(n) + "/attachments");
  if (!current()) return;
  if (!Array.isArray(r?.items)) throw Error("未取得有效的附件列表，请重试。");
  const files = arr(r)
    .map(
      (o) =>
        '<div class="listitem"><a href="' +
        esc(apiUrl("/attachments/" + id(o.id || o.uuid))) +
        '" download>' +
        esc(o.name || o.filename || "附件") +
        "</a>" +
        form(
          "delete-file",
          hide("id", o.id || o.uuid) + hide("resource", n),
          "删除附件",
        ) +
        "</div>",
    )
    .join("");
  modal(
    "资源附件",
    (files || '<p class="muted">暂无附件。</p>') +
      form(
        "upload-file",
        hide("resource", n) +
          field("file", "选择文件", { required: true, type: "file" }),
        "上传附件",
      ),
  );
}
document.addEventListener("submit", async (e) => {
  const f = e.target.closest("form[data-f]");
  if (!f) return;
  e.preventDefault();
  if (f.dataset.busy) return;
  let o = val(f),
    a = f.dataset.f;
  const btn = e.submitter || f.querySelector("[type=submit]");
  const focusBeforeSubmit = f.contains(document.activeElement) ? document.activeElement : null;
  if (app.contains(btn)) lastPageControl = btn;
  const alternatives = [...f.querySelectorAll('button[type="submit"]')].filter(
    (n) => n !== btn && !n.disabled,
  );
  alternatives.forEach((n) => (n.disabled = true));
  const err = f.querySelector(".form-error");
  err.hidden = true;
  f.dataset.busy = "1";
  btn.disabled = true;
  const text = btn.textContent;
  btn.textContent = "处理中…";
  const current = f.closest("#modal") ? beginDialogIntent() : () => true;
  const post = (p, d) => api(p, { method: "POST", body: d }),
    patch = (p, d) => api(p, { method: "PATCH", body: d }),
    put = (p, d) => api(p, { method: "PUT", body: d });
  try {
    if (a === "setup") {
      await post("/setup", o);
      initialized = true;
      flash("初始化完成，请以管理员身份登录");
      go("login");
      return;
    }
    if (a === "login") {
      o.remember_me = f.elements.namedItem("remember_me").checked;
      user = currentUser(await post("/auth/login", o));
      finishLogin();
      return;
    }
    if (a === "invite-verify") {
      const link=presentedLink;
      if (link?.route !== "apply") throw Error("请重新打开邀请链接");
      await post("/public/invitations/email",{token:link.token,...o});
      if (presentedLink!==link) return;
      link.verification={email:o.email};
      return render();
    }
    if (a === "apply" || a === "renew") {
      Object.assign(o, readTerm(f));
      if (a === "apply") {
        if (presentedLink?.route !== "apply")
          throw Error("请打开管理员发给你的邀请链接。");
        o.invite_token = presentedLink.token;
        o.email_proof = presentedLink.verification?.proof;
      }
      o.lab_id = a === "renew" && !f.elements.namedItem("lab_id") ? null : Number(o.lab_id);
      if (o.enrollment_year) o.enrollment_year = Number(o.enrollment_year);
      else delete o.enrollment_year;
      if (!o.student_number) delete o.student_number;
      await post(a === "apply" ? "/applications" : "/me/renewals", o);
      if (a === "renew") {
        flash("延期申请已提交");
        go("history");
      } else {
        presentedLink = null;
        history.replaceState(null, "", "#/apply-complete");
        app.innerHTML = authShell(
          heading(
            "SUBMITTED",
            "申请已提交",
            "管理员审批后会按通知设置告知结果，无需重复提交。",
          ) + link("login", "返回登录", "primary"),
        );
        app.querySelector("#main").focus();
      }
      return;
    }
    if (a === "forgot") {
      await post("/auth/forgot-password", o);
      app.innerHTML = authShell(
        heading(
          "ACCOUNT RECOVERY",
          "请求已提交",
          "若此邮箱可接收重置邮件，请查看收件箱或垃圾邮件。",
        ) + link("login", "返回登录", "primary"),
      );
      return;
    }
    if (a === "reset") {
      await post("/auth/reset-password", {
        token: presentedLink?.route === "reset" ? presentedLink.token : null,
        password: o.new_password,
      });
      flash("密码已重置，请登录");
      history.replaceState(null, "", "#/login");
      return render();
    }
    if (a === "verify") {
      await post("/auth/verify-email", {
        token:
          presentedLink?.route === "verify-email" ? presentedLink.token : null,
      });
      if (typeof BroadcastChannel === "function") {
        const channel = new BroadcastChannel("lab-email-confirmed");
        channel.postMessage("confirmed");
        channel.close();
      }
      user = null;
      flash("邮箱已验证");
      history.replaceState(null, "", "#/login");
      return render();
    }
    if (a === "profile") {
      await patch("/me", { real_name: o.real_name, shell: o.shell || null });
      user = currentUser(await api("/me"));
      flash("资料已保存");
      return render();
    }
    if (a === "password-renewal") {
      const challenge = directoryChallenges.get(f);
      if (challenge) {
        await post("/auth/directory-reset", {...challenge, ...passwordRenewalPayload(o)});
        f.reset();
        if (!f.isConnected) return;
        flash("目录密码已更新，请使用新密码重新登录。");
        go(challenge.term_recovery ? "account-term" : "login");
        return;
      }
      if (!needsPasswordRenewal(user)) throw Error("账号状态已变化，请重新登录。");
      // The source application must be opened again; retain no flow token.
      const fromApplication = path === "login" && /^[a-f0-9-]{36}$/.test(q.get("flow") || "");
      await post("/me/password", passwordRenewalPayload(o));
      f.reset();
      user = null;
      flash(fromApplication ? "密码已更新，请使用新密码从原应用重新发起登录。" : "密码已更新，请用新密码登录");
      go("login");
      return;
    }
    if (a === "password") {
      await post("/me/password", o);
      f.reset();
      user = null;
      flash("密码已更新，请用新密码登录");
      go("login");
      return;
    }
    if (a === "change-email") {
      await post("/me/email", { email: o.new_email });
      const status = app.querySelector("[data-verification-status]");
      if (status) status.textContent = "请查收验证邮件。链接在 24 小时内有效，确认后回到此页即可继续。";
      else flash("已提交验证请求，请检查新邮箱");
      return;
    }
    if (a === "add-key") {
      if (/PRIVATE KEY/.test(o.public_key))
        throw Error("不能上传私钥，请选择 SSH 公钥。");
      await post("/me/ssh-keys", o);
      user = currentUser(await api("/me"));
      flash("公钥已添加到门户");
      return render();
    }
    if (a === "remove-key") {
      await api("/me/ssh-keys/" + id(o.id), { method: "DELETE", body: {} });
      user = currentUser(await api("/me"));
      flash("公钥已从门户删除");
      return render();
    }
    if (a === "approve" || a === "reject") {
      const data =
        a === "reject"
          ? { reason: o.reason }
          : o.kind === "renewal"
            ? {}
            : {
                username: o.username,
                password: o.password,
                group_ids: checkedList(f, "group_ids"),
                resource_ids: checkedList(f, "resource_ids"),
              };
      if (a === "approve") {
        Object.assign(data, readTerm(f, true));
        data.profile={real_name:o.real_name,email:o.email,lab_id:o.lab_id ? Number(o.lab_id) : null,
          student_level:o.student_level,student_number:o.student_number || null,
          enrollment_year:o.enrollment_year ? Number(o.enrollment_year) : null,reason:o.reason};
      }
      const result = await post(
        "/admin/applications/" + id(o.id) + "/" + a,
        data,
      );
      if (!current()) return;
      flash(
        a === "approve"
          ? "审批已通过" +
              (result.mail_status
                ? "。邮件：" + mailStage(result.mail_status)
                : "")
          : "已拒绝申请",
      );
      return render();
    }
    if (a === "lab-administrator") {
      await put("/admin/users/" + id(o.id) + "/lab-administrator", {enabled:o.enabled==="true"});
      if (!current()) return;
      flash("课题组管理员角色已更新");
      return render();
    }
    if (a === "entity") {
      const k = o._type,
        n = o._id;
      delete o._type;
      delete o._id;
      const visibility = f.querySelector("[data-app-hidden]");
      if (visibility) o.hidden = visibility.checked;
      if ("active" in o) o.active = o.active === "true";
      if (k === "users") {
        const enabled = f.querySelector("[data-account-enabled]");
        if (enabled && (!n || enabled.dataset.manual !== (enabled.defaultChecked ? "active" : "disabled")))
          o.state = enabled.dataset.manual;
        const picker=f.querySelector('[data-user-grants] lab-grant-picker');
        delete o.resource_ids;
        if (picker) {
          const selected=checkedList(f,"resource_ids").sort((a,b)=>a-b);
          const original=picker.dataset.ids.split(",").filter(Boolean).map(Number).sort((a,b)=>a-b);
          if (selected.join()!==original.join()) o.resource_ids=selected;
        }
        delete o.expires_on;
        Object.assign(o, readTerm(f, !!n));
        if (isGlobalAdmin(user) && !userChanges(f,o,n)) return;
        if ("email_verified" in o) {
          if (n && !("email" in o) && f.elements.email_verified.selectedOptions[0].defaultSelected) delete o.email_verified;
          else o.email_verified = o.email_verified === "true";
        }
      }
      if (k === "groups") {
        delete o.department_ids;
        if (f.groupDirectory) {
          const {revision,fields}=f.groupDirectory,changes={};
          for(const [key,old] of Object.entries(fields)){
            if(key==="description" || key==="displayName") continue;
            const name=key;
            if(name in o && o[name]!==old) changes[key]=o[name];
            delete o[name];
          }
          if(("gidNumber" in changes || "sambaSID" in changes) &&
            !confirm("修改组编号或 SID 会影响文件访问权限。确认保存？")) return;
          if(Object.keys(changes).length)o.directory={revision,changes};
        }
        delete o.posix_gid;
        delete o._confirm_group_scope;
        Object.assign(o, groupMutation(f, !!n));
      }
      if (k === "labs" || k === "departments") o.display_order = Number(o.display_order);
      if (k === "labs" && o.department_id)
        o.department_id = Number(o.department_id);
      if (k === "labs" && o.department_id === "") delete o.department_id;
      if (k === "resources" && isGlobalAdmin(user)) {
        o.department_ids = checkedList(f, "department_ids");
        const terminal = f.elements.terminal_application_id;
        if (terminal && !terminal.disabled && terminal.value !== terminal.dataset.previous) {
          o.terminal_binding = {
            previous: Number(terminal.dataset.previous) || null,
            application_id: Number(terminal.value) || null,
          };
        }
        delete o.terminal_application_id;
        if (
          f.elements.kind?.value === "server" &&
          typeof o.linux_home_template === "string"
        )
          o.linux_home_template = o.linux_home_template.trim() || null;
        else delete o.linux_home_template;
      }
      if (k === "users") {
        for (const k of [
          "student_number",
          "enrollment_year",
          "lab_id",
          "student_level",
        ])
          if (o[k] === "") o[k] = null;
        if (o.enrollment_year != null)
          o.enrollment_year = Number(o.enrollment_year);
        if (o.lab_id != null) o.lab_id = Number(o.lab_id);
        if (isGlobalAdmin(user)) {
          const sameDept =
            String(o.department_id ?? "") === (f.dataset.originalDept ?? "");
          if (f.elements.role.value === "admin" || (n && sameDept)) delete o.department_id;
          else
            o.department_id = o.department_id ? Number(o.department_id) : null;
          if (
            n &&
            sameDept &&
            String(o.lab_id ?? "") === (f.dataset.originalLab ?? "")
          )
            delete o.lab_id;
        } else if (n && String(o.lab_id ?? "") === (f.dataset.originalLab ?? "")) {
          delete o.lab_id;
        }
      }
      await (n
        ? patch("/admin/" + k + "/" + id(n), o)
        : post("/admin/" + k, o));
      if (!current()) return;
      flash("更改已保存");
      return render();
    }
    if (a === "grants") {
      const k = o._type,
        n = o._id;
      const changes = {};
      for (const key of ["resource_ids", k === "users" ? "group_ids" : "user_ids"]) {
        const picker = f.querySelector('lab-grant-picker[data-name="' + key + '"]');
        const selected = checkedList(f, key).sort((a,b) => a-b);
        const original = picker.dataset.ids.split(",").filter(Boolean).map(Number).sort((a,b) => a-b);
        if (k === "users" || selected.join() !== original.join()) changes[key] = selected;
      }
      if (Object.keys(changes).length) await put("/admin/" + k + "/" + id(n) + "/grants", changes);
      if (!current()) return;
      flash("授权已保存");
      return render();
    }
    if (a === "delete") {
      await api("/admin/" + o._type + "/" + id(o._id), {
        method: "DELETE",
        body: {},
      });
      if (!current()) return;
      flash("已删除");
      return render();
    }
    if (a === "invite-create" || a === "invite-copy") {
      const data = {
        ...(a === "invite-create" ? (f.elements.permanent.checked
          ? { permanent: true } : { valid_days: Number(o.valid_days) }) : {}),
        ...(isGlobalAdmin(user)
          ? { department_id: Number(o.invite_department) }
          : {}),
      };
      if (f.closest("#modal"))
        await issueInvitation(data, a === "invite-copy", readSuggestions(f), current);
      else await issueInvitation(data, a === "invite-copy", readSuggestions(f));
      return;
    }
    if (a === "invite-revoke") {
      await api("/admin/invitations/" + id(o.id), {
        method: "DELETE",
        body: {},
      });
      if (!current()) return;
      flash("邀请已撤销");
      return render();
    }
    if (a === "dir-preflight") {
      const out = document.querySelector("#directory-out");
      out.replaceChildren();
      const r = await post("/admin/directory/preflight", {
        source_id: o.source_id,
      });
      out.innerHTML =
        '<div class="note"><h3>预检完成</h3>' +
        summaryCounts(r.summary) +
        (r.apply_enabled
          ? form(
              "dir-apply",
              hide("plan_id", r.plan_id) +
                "<p>本次预检计划五分钟内有效。确认后将写入账号数据。</p>",
              "确认应用迁移",
            )
          : "<p>此来源目前只允许预检，未启用正式导入。</p>") +
        "</div>";
      return;
    }
    if (a === "dir-apply") {
      const r = await post("/admin/directory/apply", { plan_id: o.plan_id });
      document.querySelector("#directory-out").innerHTML =
        '<div class="notice"><h3>导入完成</h3>' +
        summaryCounts(r.summary) +
        "</div>";
      return;
    }
    if (a === "resource-login-retention" && isGlobalAdmin(user)) {
      const days = retentionDays(o.days);
      const stored = await put(loginRetentionEndpoint, { days });
      if (stored?.days !== days) throw Error("未确认保留期限已保存，请刷新后重试。");
      flash("保留期限已保存，到期日志由系统定期清理");
      return render();
    }
    if (a === "samba-sid") {
      await put(sambaSidEndpoint, { prefix: sambaSidPrefix(o.prefix) });
      flash("Samba SID 前缀已保存");
      return render();
    }
    if (a === "oidc-config") {
      o.enabled = !!f.elements.enabled.checked;
      if (!o.client_secret) delete o.client_secret;
      await put("/admin/sso/config", o);
      flash("认证配置已保存");
      return render();
    }
    if (a === "oidc-link") {
      o.user_id = Number(o.user_id);
      await post("/admin/sso/links", o);
      flash("身份绑定已保存");
      return render();
    }
    if (a === "unlink-oidc") {
      await api("/admin/sso/links/" + id(o.id), { method: "DELETE", body: {} });
      flash("绑定已解除");
      return render();
    }
    if (a === "global-password-policy") {
      if (!isGlobalAdmin(user)) throw Error("没有管理密码策略的权限。");
      const panel=f.closest("[data-global-password-policy]");
      await put(globalPasswordPolicyEndpoint,globalPasswordPolicyPayload(o));
      let fresh;
      try { fresh=await api(globalPasswordPolicyEndpoint); }
      catch {
        replacePolicyPanel(panel,globalPasswordPolicyPanel({savedButUnread:true}),"[data-global-password-policy]",focusBeforeSubmit);
        flash("本地密码策略已保存，请重新打开设置以确认状态");
        return;
      }
      replacePolicyPanel(panel,globalPasswordPolicyPanel(fresh),"[data-global-password-policy]",focusBeforeSubmit);
      flash("本地密码策略已保存");
      return;
    }
    if (a === "user-password-policy") {
      if (!isGlobalAdmin(user)) throw Error("没有管理密码策略的权限。");
      const panel=f.closest("[data-user-password-policy]");
      const uid=panel?.dataset.userPasswordPolicy;
      const endpoint=userPasswordPolicyEndpoint(uid);
      await put(endpoint,userPasswordPolicyPayload(o));
      let fresh;
      try { fresh=await api(endpoint); }
      catch {
        if (current()) replacePolicyPanel(panel,userPasswordPolicyPanel(uid,{savedButUnread:true}),"[data-user-password-policy]",focusBeforeSubmit);
        flash("账号密码策略已保存，请重新打开用户以确认状态");
        return;
      }
      if (current()) replacePolicyPanel(panel,userPasswordPolicyPanel(uid,fresh),"[data-user-password-policy]",focusBeforeSubmit);
      flash("账号密码策略已保存");
      return;
    }
    if (a === "avatar-policy") {
      await patch("/admin/settings/avatar-policy", { avatar_policy: o.avatar_policy });
      avatarPolicyPrompt.invalidate();
      flash("头像策略已保存");
      return render();
    }
    if (a === "general") {
      await patch("/admin/settings", {
        invite_email_policy: o.invite_email_policy,
        default_shell: o.default_shell,
        samba_rid_base: Number(o.samba_rid_base),
        linux_home_template: o.linux_home_template?.trim() || null,
        shells: o.shells
          .split("\n")
          .map((s) => s.trim())
          .filter(Boolean),
      });
      flash("通用设置已保存");
      return render();
    }
    if (a === "notifications") {
      await put(
        "/admin/settings/notifications",
        Object.fromEntries(
          notificationKeys.map((k) => [k, !!f.elements[k].checked]),
        ),
      );
      flash("通知规则已保存");
      return;
    }
    if (a === "smtp") {
      o.port = Number(o.port);
      if (o.mode === "local_capture" || !(o.username || "").trim())
        delete o.username;
      if (o.mode === "local_capture" || !o.password) delete o.password;
      await put("/admin/settings/smtp", o);
      f.elements.password.value = "";
      flash("SMTP 已保存");
      return;
    }
    if (a === "smtp-test") {
      await post("/admin/settings/smtp/test", o);
      flash("测试邮件已提交");
      return;
    }
    if (a === "storage") {
      if (o.kind === "s3") {
        o.path_style = !!f.elements.path_style.checked;
        o.allow_http = !!f.elements.allow_http.checked;
      }
      await put("/admin/settings/storage", o);
      flash("存储设置已保存");
      return render();
    }
    if (a === "resource-token-issue") {
      if (!isGlobalAdmin(user)) throw Error("没有配置资源令牌的权限。");
      const plan = resourceTokenPlan(f);
      try {
        const token = await issueResourceToken(plan);
        if (current() && isGlobalAdmin(user)) showResourceToken(modal, plan, token);
      } catch (error) {
        if (current() && isGlobalAdmin(user)) showResourceTokenFailure(modal, plan, error);
      }
      return;
    }
    if (a === "upload-file") {
      const file = f.elements.file.files[0];
      if (!file) throw Error("请选择文件。");
      await api(
        "/resources/" + id(o.resource) + "/attachments?name=" + id(file.name),
        {
          method: "POST",
          headers: { "Content-Type": "application/octet-stream" },
          body: file,
        },
      );
      if (!current()) return;
      flash("附件已上传");
      return await fileDialog(o.resource, current);
    }
    if (a === "delete-file") {
      await api("/attachments/" + id(o.id), { method: "DELETE", body: {} });
      if (!current()) return;
      flash("附件已删除");
      return await fileDialog(o.resource, current);
    }
  } catch (ex) {
    if (!current()) return;
    if (a === "login" && !ex.status) {
      failure(f, Error("无法连接认证中心，请检查网络连接后重试。"));
      return;
    }
    if (a === "login" && ex.status === 401 && (!ex.code || ex.code === "unauthenticated")) {
      failure(f, Error(o.username.includes("@")
        ? "登录失败。请检查邮箱和密码，或改用用户名登录。多人共用的邮箱不能用于登录。"
        : "登录失败。请检查用户名和密码。账号已到期时，请选择账户到期续期。"));
      return;
    }
    if (a === "login" && ex.status === 403 && ex.code === "directory_password_change_required" && f.isConnected) {
      f.reset();
      mountDirectoryRenewal(o.username);
      return;
    }
    if (a === "password-renewal" && ex.status === 401) {
      if (directoryChallenges.has(f)) {
        failure(f, Error("当前密码无效或目录状态已变化，请重新登录。"));
        return;
      }
      f.reset();
      user = null;
      flash("登录状态已失效，请重新登录");
      go("login");
      return;
    }
    failure(f, ex);
    if (a === "approve" && ex.code === "username_taken") {
      const input = f.elements.username;
      if (input) {
        input.setAttribute("aria-invalid", "true");
        f.querySelector(".form-error").id = "approve-error";
        input.setAttribute("aria-describedby", "approve-error");
        f.querySelector(".form-error").textContent =
          "该用户名已不可用。请刷新可用用户名或输入另一个，再提交。";
        input.focus();
      }
    }
  } finally {
    alternatives.forEach((n) => (n.disabled = false));
    delete f.dataset.busy;
    if (btn.isConnected) {
      btn.disabled = false;
      btn.textContent = text;
    }
  }
});
render();
