import { ipCell, clientCell } from "./log-origin.js";
import { personCell } from "./person-cell.js";
import { esc } from "./ui.js";

export function actorLabel(_, row) {
  const { actor_name: name, actor_username: account, actor_id: id } = row;
  if (name || account) return personCell(name, account, id, row.actor_has_avatar);
  return esc(name || account || (id == null ? "未记录操作人" : "账号 #" + id));
}
export function actionLabel(_, row) {
  const label = row.action_label;
  return esc(label && label !== "其他操作" ? label : row.action || "未记录操作");
}
export function targetLabel(_, row) {
  const kind = row.target_kind || "对象";
  if (row.target == null && !row.target_name) return "—";
  if (row.target_kind === "账号" && String(row.target) === String(row.actor_id))
    return "本人账号";
  const label = row.target_name || (String(row.target).match(/^\d+$/) ? "#" : "") + row.target;
  return '<span class="audit-kind">' + esc(kind) + "</span> " + esc(label);
}
export function auditDetails(row) {
  const fields = [
    ["时间", esc(new Date(row.occurred_at).toLocaleString("zh-CN", {hour12:false}))],
    ["次数", esc(String(row.occurrences || 1))],
    ...(row.occurrences>1 ? [["首次时间",esc(new Date(row.first_occurred_at).toLocaleString("zh-CN",{hour12:false}))]] : []),
    ["操作人", actorLabel(null,row)],
    ["操作", actionLabel(null,row)],
    ["操作对象", targetLabel(null,row)],
    ["所属部门", esc(row.department_name || "未记录")],
    ...(row.service ? [["服务",esc(row.service)]] : []),
    ["客户端",clientCell(row.client,row)],
    ["来源 IP",ipCell(row.source_ip,row)],
    ["事件代码", esc(row.action)],
    ["对象标识", esc(row.target ?? "—")],
    ["操作人编号", esc(row.actor_id ?? "—")],
    ["记录编号", esc(row.id)],
  ];
  return '<dl class="audit-details">' + fields.map(([label,value]) =>
    "<dt>" + label + "</dt><dd>" + value + "</dd>").join("") +
    '</dl><p class="muted">时间按浏览器所在时区显示。姓名和对象名称取自当前记录。</p>';
}
