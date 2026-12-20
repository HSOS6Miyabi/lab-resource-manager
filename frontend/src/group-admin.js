// A user group may span departments. A research lab remains a single-department application field.
import { api, esc, field, id, picks } from "./ui.js";
import "./group-admin.css";

import { positiveId, groupDepartments, parsePosixGid } from "./group-model.js";
export { groupDepartments } from "./group-model.js";

export function groupMetadata(group, depts, actor, global, existing) {
  const ids = groupDepartments(group);
  const policy = global
    ? '<fieldset class="group-policy" data-group-departments data-original="' +
      esc(ids.join(",")) +
      '">' +
      '<legend>所属部门</legend><p class="muted">至少选择一个部门。跨部门组只有全局管理员可管理；组的资源必须同时分配给所有所选部门。</p>' +
      (existing && !ids.length
        ? '<p class="notice">这是历史上未分配部门的用户组。可保留原状，或为它设置部门。</p>'
        : "") +
      picks(depts, "department_ids", ids) +
      '<p data-group-dept-count role="status"></p>' +
      (existing
        ? '<label class="group-revoke-hint" data-group-revoke hidden><input type="checkbox" name="_confirm_group_scope"> <span>确认调整部门，并撤销不再符合部门范围的成员及资源授权。适用的现有授权会保留。</span></label>'
        : "") +
      "</fieldset>"
    : '<p class="note">所属部门：' +
      esc(actor.department_name || "本部门") +
      "。部门管理员只能管理本部门的单部门组。</p>";
  if (group.directory_gid != null) {
    return '<div class="group-metadata">' + policy +
      (global ? '' : '<p>POSIX GID · ' + esc(group.directory_gid) + '</p>')+'</div>';
  }
  const posix = global
    ? field("posix_gid", "POSIX GID", {
        value: group.posix_gid ?? "",
        attrs:
          'inputmode="numeric" pattern="[0-9]{1,10}" maxlength="10" autocomplete="off" data-original-posix="' +
          esc(group.posix_gid ?? "") +
          '"',
        placeholder: "留空则不配置",
        help: "用于 Linux 的补充组编号，不是用户的主 GID 或 UID。填写 1000 至 4294967294（不含 65534）的整数，选择目标系统中未使用的组编号。",
      })
    : '<p class="note"><strong>POSIX GID：</strong>' +
      esc(group.posix_gid ?? "未配置") +
      "。只有全局管理员可修改。</p>";
  const sync = global && existing
    ? '<p class="muted group-directory-status" data-group-directory-status role="status">正在读取 LDAP 同步状态…</p>'
    : "";
  return '<div class="group-metadata">' + policy + posix + sync + "</div>";
}

function selectedDepartments(form) {
  return [
    ...new Set(
      new FormData(form)
        .getAll("department_ids")
        .map(Number)
        .filter(positiveId),
    ),
  ].sort((a, b) => a - b);
}

export function wireGroupMetadata(form) {
  const scope = form.querySelector("[data-group-departments]");
  const syncStatus = form.querySelector("[data-group-directory-status]");
  if (syncStatus) {
    const stateLabel = {
      not_requested: "未为此组配置 LDAP 补充 GID。",
      disabled: "未启用 LDAP 组同步。当前设置未确认写入目录。",
      pending: "LDAP 同步待确认。",
      failed: "LDAP 同步未成功，系统将重试。请检查专用目录权限或 GID 冲突。",
      applied: "LDAP 已写入并读回确认。",
      retired: "已确认撤销 LDAP 补充组。",
    };
    void api("/admin/groups/" + id(form.elements._id.value) + "/ldap-status")
      .then((result) => {
        const show = Object.hasOwn(stateLabel, result?.state);
        if (syncStatus.isConnected)
          syncStatus.textContent = show ? stateLabel[result.state] : "无法确认 LDAP 同步状态。";
      })
      .catch(() => {
        if (syncStatus.isConnected) syncStatus.textContent = "无法读取 LDAP 同步状态。";
      });
  }
  const clearError = () => {
    const error = form.querySelector(".form-error");
    if (error) error.hidden = true;
  };
  form.elements.posix_gid?.addEventListener("input", clearError);
  if (!scope) return;
  const hint = scope.querySelector("[data-group-revoke]"),
    confirmation = hint?.querySelector("input");
  const sync = () => {
    const ids = selectedDepartments(form);
    scope.querySelector("[data-group-dept-count]").textContent = ids.length
      ? "已选 " + ids.length + " 个部门"
      : "尚未选择部门";
    if (confirmation) {
      const changed = ids.join(",") !== scope.dataset.original;
      hint.hidden = !changed;
      confirmation.disabled = !changed;
      confirmation.required = changed;
      confirmation.checked = false;
    }
  };
  scope.addEventListener("change", (e) => {
    if (e.target.name === "department_ids") {
      clearError();
      sync();
    }
  });
  sync();
}

export function groupMutation(form, existing) {
  const payload = {};
  const gid = form.elements.posix_gid;
  if (gid && (!existing || gid.value !== gid.dataset.originalPosix))
    payload.posix_gid = parsePosixGid(gid.value);
  const scope = form.querySelector("[data-group-departments]");
  if (!scope) return payload;
  const ids = selectedDepartments(form);
  if (existing && ids.join(",") === scope.dataset.original) return payload;
  if (!ids.length) throw Error("请为用户组选择至少一个部门。");
  const confirm = scope.querySelector("[name=_confirm_group_scope]");
  if (confirm && !confirm.checked)
    throw Error("调整所属部门可能撤销不再适用的授权，请先确认。");
  return { ...payload, department_ids: ids };
}
