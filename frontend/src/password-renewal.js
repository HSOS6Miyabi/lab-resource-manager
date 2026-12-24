import { button, field, form, heading } from "./ui.js";
import { portalAuthShell } from "./portal-design.js";

// This flag is supplied by the authenticated server response; never infer expiry
// from account dates, missing fields, or ordinary authentication failures.
export const needsPasswordRenewal = (user) =>
  user?.password_change_required === true;
export const isPasswordRenewalError = (error) =>
  error?.status === 403 && error?.code === "password_change_required";

export function passwordRenewalPage(user) {
  const expired = user?.password_change_reason === "expired";
  return portalAuthShell(
    heading(
      "ACCOUNT SECURITY",
      "设置新密码",
      user?.password_change_reason === "directory"
        ? "目录要求修改密码。请填写当前密码和新密码，更新后重新登录。"
        : expired
        ? "登录密码已过期。请更新密码，然后使用新密码重新登录资源中心。"
        : "账号需要更新登录密码。更新后请使用新密码重新登录资源中心。",
    ) +
      form(
        "password-renewal",
        field("current_password", "当前密码", {
          required: true,
          type: "password",
          attrs: 'autocomplete="current-password"',
        }) +
          field("new_password", "新密码", {
            required: true,
            type: "password",
            attrs: 'autocomplete="new-password" minlength="12"',
            help: "至少 12 位，包含大小写字母、数字和符号。",
          }) +
          field("confirm_password", "确认新密码", {
            required: true,
            type: "password",
            attrs: 'autocomplete="new-password" minlength="12"',
          }),
        "更新密码",
        "",
        button("logout", "退出登录", "secondary"),
      ),
  );
}

// Confirmation stays local. Passwords are not normalized, trimmed or persisted.
export function passwordRenewalPayload(values) {
  const { current_password, new_password, confirm_password } = values;
  if (
    typeof current_password !== "string" || !current_password ||
    typeof new_password !== "string" || !new_password
  ) throw Error("请输入当前密码和新密码。");
  if (new_password !== confirm_password)
    throw Error("两次输入的新密码不一致。");
  if (new_password === current_password)
    throw Error("新密码不能与当前密码相同。");
  return { current_password, new_password };
}

// A recovery belongs to the exact user object and page generation that issued
// it. A logout/account switch can replace the user before hashchange fires.
export function createPasswordRenewalRecovery({ snapshot, readUser, onRequired, onChanged, onError }) {
  let active = null;
  const same = (a, b) => a.seq === b.seq && a.user === b.user;
  return function refresh() {
    const start = snapshot();
    if (active && same(active.start, start)) return active.promise;
    const promise = Promise.resolve().then(async () => {
      if (!same(start, snapshot())) return;
      let fresh;
      try {
        fresh = await readUser();
      } catch (error) {
        if (same(start, snapshot())) return onError(error);
        return;
      }
      if (!same(start, snapshot())) return;
      if (needsPasswordRenewal(fresh)) return onRequired(fresh);
      return onChanged(fresh);
    });
    const entry = { start, promise };
    active = entry;
    const clear = () => { if (active === entry) active = null; };
    promise.then(clear, clear);
    return promise;
  };
}
