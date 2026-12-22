import { esc, field, levels } from "./ui.js";
import { allItems } from "./grid.js";

export function invitationBuilder(fixedDepartment = "", open = false, fixedLab = "") {
  return (
    '<details class="invitation-prefill" data-prefill-builder data-fixed-department="' +
    esc(fixedDepartment ?? "") +
    '" data-fixed-lab="' + esc(fixedLab ?? "") + '"' +
    (open ? " open" : "") +
    "><summary>预填申请字段（可选）</summary>" +
    '<div class="prefill-body"><p class="muted">这些默认值会随链接分享；申请人可以修改。姓名、邮箱和学号不会写入链接。</p><div class="cols">' +
    field("pf_lab_id", "课题组", {
      type: "select",
      options: [["", "不预填"]],
      attrs: "disabled",
    }) +
    field("pf_student_level", "学生类别", {
      type: "select",
      options: [["", "不预填"], ...levels.filter(([v]) => v)],
    }) +
    field("pf_enrollment_year", "入学年份", {
      placeholder: "不预填",
      attrs: 'inputmode="numeric" pattern="[1-9][0-9]{3}" maxlength="4"',
    }) +
    field("pf_term_mode", "预计使用时长", {
      type: "select",
      options: [
        ["", "不预填"],
        ["finite", "指定截止日期"],
        ["unlimited", "不限期"],
      ],
    }) +
    '</div><p data-prefill-lab-status class="muted" role="status"></p><div data-prefill-date hidden>' +
    field("pf_expires_on", "预填截止日期", {
      type: "date",
      attrs: "disabled",
    }) +
    "</div></div></details>"
  );
}
export function readSuggestions(f) {
  const input = (k) => f.elements.namedItem("pf_" + k)?.value || "";
  const mode = input("term_mode");
  return {
    lab_id: input("lab_id"),
    student_level: input("student_level"),
    enrollment_year: input("enrollment_year"),
    expires_on:
      mode === "unlimited"
        ? "unlimited"
        : mode === "finite"
          ? input("expires_on")
          : "",
  };
}
async function loadLabs(d) {
  const dep =
    d.dataset.fixedDepartment ||
    d.closest("form").elements.invite_department?.value ||
    "";
  if (d.dataset.loadedDepartment === dep) return;
  d.dataset.loadedDepartment = dep;
  const select = d.querySelector("[name=pf_lab_id]"),
    status = d.querySelector("[data-prefill-lab-status]");
  select.replaceChildren(new Option("不预填", ""));
  select.disabled = true;
  if (d.dataset.fixedLab) {
    status.textContent = "课题组由邀请权限固定，申请人不可更改。";
    return;
  }
  status.textContent = dep
    ? "正在读取本部门课题组…"
    : "选定受邀部门后，可预填该部门的课题组。";
  if (!dep) return;
  const generation = (d._labGeneration || 0) + 1;
  d._labGeneration = generation;
  try {
    const items = await allItems(
      "/admin/labs?filter.department_id=" + encodeURIComponent(dep),
    );
    if (
      !d.isConnected ||
      d.dataset.loadedDepartment !== dep ||
      generation !== d._labGeneration
    )
      return;
    for (const l of items)
      if (l.active !== false && String(l.department_id) === dep)
        select.add(new Option(l.name, l.id));
    select.disabled = select.options.length === 1;
    status.textContent = select.disabled ? "本部门暂无可预填的课题组。" : "";
  } catch {
    if (
      !d.isConnected ||
      d.dataset.loadedDepartment !== dep ||
      generation !== d._labGeneration
    )
      return;
    delete d.dataset.loadedDepartment;
    status.textContent = "课题组未加载。可收起再展开重试，或不预填此项。";
  }
}
export function wireInviteBuilders(doc) {
  // A collapsed section hides its invalid field from native focus/feedback.
  doc.addEventListener("invalid", ({ target }) => {
    const details = target.closest?.("details[data-prefill-builder]");
    if (details) details.open = true;
  }, true);
  doc.addEventListener(
    "toggle",
    ({ target: d }) => {
      if (d.matches?.("details[data-prefill-builder]") && d.open)
        void loadLabs(d);
    },
    true,
  );
  doc.addEventListener("change", ({ target: input }) => {
    if (input.name === "invite_department") {
      const d = input.form.querySelector("[data-prefill-builder]");
      // Clear a previously selected lab even when the chooser is collapsed.
      if (d && (d.open || d.dataset.loadedDepartment !== undefined))
        void loadLabs(d);
    } else if (input.name === "pf_term_mode") {
      const wrap = input
        .closest("details")
        .querySelector("[data-prefill-date]");
      const date = wrap.querySelector("input");
      wrap.hidden = date.disabled = input.value !== "finite";
      date.required = !wrap.hidden;
    }
  });
}
