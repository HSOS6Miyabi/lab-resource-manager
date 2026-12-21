import { esc, field } from "./ui.js";

// Absence is deliberately distinct from an explicitly unlimited term.
export function termLabel(value) {
  return value === null ? "不限期" : value || "未提供";
}
// Presentation only. These labels use the local clock's UTC date and are not
// authorization, authentication, or a replacement for the server's decision.
export function accountTermStatus(value, now = new Date()) {
  if (value === null) return { label: "不限期", status: "无截止日期" };
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value))
    return { label: "未提供", status: "暂时无法确认期限" };
  const date = new Date(value + "T00:00:00Z");
  if (Number.isNaN(date.getTime()) || date.toISOString().slice(0, 10) !== value)
    return { label: "未提供", status: "暂时无法确认期限" };
  const utc = now.toISOString().slice(0, 10);
  return {
    label: value,
    status: value < utc ? "期限已过" : value === utc ? "今日截止" : "未到截止日",
  };
}

export function termControl(value, { approval = false } = {}) {
  const unlimited = value === null;
  return (
    '<fieldset class="account-term" data-account-term data-original="' +
    esc(unlimited ? "unlimited" : value || "") +
    '"><legend>' +
    (approval ? "核准使用时长" : "预计使用时长") +
    "</legend>" +
    '<label class="term-option"><input type="checkbox" data-term-unlimited' +
    (unlimited ? " checked" : "") +
    ">不限期</label><div data-term-date" +
    (unlimited ? " hidden" : "") +
    ">" +
    field("expires_on", "截止日期", {
      type: "date",
      required: !unlimited,
      value: value || "",
      attrs: unlimited ? "disabled" : "",
      help: approval
        ? "可以按审批结果调整期限。"
        : "使用时长应合理，通常选项目结题日期。",
    }) +
    "</div></fieldset>"
  );
}
export function toggleTerm(box) {
  const container = box.closest("[data-account-term]");
  if (!container) return;
  const input = container.querySelector("input[name=expires_on]");
  container.querySelector("[data-term-date]").hidden = box.checked;
  input.disabled = box.checked;
  input.required = !box.checked;
}
// For PATCH and approval, omitting an unchanged value also avoids stomping an
// unrelated concurrent update or treating acceptance as an explicit override.
export function readTerm(f, changedOnly = false) {
  const control = f.querySelector("[data-account-term]");
  if (!control) throw new Error("缺少使用时长选项，请刷新后重试。");
  const v = control.querySelector("[data-term-unlimited]").checked
    ? null
    : control.querySelector("[name=expires_on]").value;
  if (v === "") throw new Error("请选择截止日期，或勾选不限期。");
  return changedOnly && (v ?? "unlimited") === control.dataset.original
    ? {}
    : { expires_on: v };
}
