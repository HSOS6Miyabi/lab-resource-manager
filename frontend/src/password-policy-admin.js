import { api, esc, field, form, id } from "./ui.js";

// These endpoints edit exactly one authoritative local policy. LDAP users
// continue to use the existing directory editor; derived status is read-only.
export const globalPasswordPolicyEndpoint = "/admin/settings/password-policy";
export function userPasswordPolicyEndpoint(uid) {
  const value=String(uid??"");
  if (!/^[1-9][0-9]*$/.test(value)) throw Error("用户编号无效。");
  return "/admin/users/"+id(value)+"/password-policy";
}
const MAX=999999;
const validDays = n => Number.isSafeInteger(n) && n>=1 && n<=MAX;
function daysInput(v) {
  if (typeof v!=="string" || !/^[1-9][0-9]*$/.test(v)) throw Error("请输入正整数密码有效天数。");
  const n=Number(v);
  if (!validDays(n)) throw Error("密码有效天数须在 1 至 999999 之间。");
  return n;
}
export function globalPasswordPolicyPayload(values) {
  const mode=values.password_policy_mode;
  if (mode==="unlimited") return {password_max_age_days:null};
  if (mode==="days") return {password_max_age_days:daysInput(values.password_policy_days)};
  throw Error("请选择密码有效期。");
}
export function userPasswordPolicyPayload(values) {
  const force=values.password_force_change;
  if (force!=="true" && force!=="false") throw Error("请选择是否要求下次修改密码。");
  const mode=values.password_policy_mode;
  let override;
  if (mode==="inherit") override=null;
  else if (mode==="unlimited") override=0;
  else if (mode==="days") override=daysInput(values.password_policy_days);
  else throw Error("请选择账号密码有效期。");
  return {password_force_change:force==="true",password_age_override_days:override};
}
function timestampLabel(t) {
  if (typeof t!=="string" || !t) return "未记录";
  // Display only a server-provided timestamp; never infer policy from dates.
  const time=new Date(t);
  return Number.isNaN(time.getTime()) ? "未记录" :
    new Intl.DateTimeFormat("zh-CN",{year:"numeric",month:"2-digit",day:"2-digit",
      hour:"2-digit",minute:"2-digit",second:"2-digit",hourCycle:"h23",timeZone:"UTC"}).format(time)+" (UTC)";
}
function availability(policy) {
  return '<p class="notice" role="status">'+(policy?.savedButUnread
    ? "密码策略已保存，但未能重新取得当前状态。请重新打开此页面后继续修改。"
    : "暂未取得密码策略。没有保存或猜测任何设置。")+"</p>";
}
export async function loadGlobalPasswordPolicy() {
  try { return await api(globalPasswordPolicyEndpoint); }
  catch { return {unavailable:true}; }
}
export async function loadUserPasswordPolicy(uid) {
  try { return await api(userPasswordPolicyEndpoint(uid)); }
  catch { return {unavailable:true}; }
}
function durationField(prefix,value,mode) {
  return field("password_policy_days","密码有效天数",{
    fieldId:prefix+"-days",type:"number",value:value??"",
    attrs:'min="1" max="999999" step="1"'+(mode==="days"?"":" disabled"),
    help:"仅选择「指定天数」时可编辑，不设置默认天数。"
  });
}
globalThis.document?.addEventListener("change",event=>{
  const mode=event.target,form=mode?.form;
  if(mode?.name!=="password_policy_mode"||
      !form?.matches('[data-f="global-password-policy"],[data-f="user-password-policy"]'))return;
  // An inactive draft stays available when switching back, but does not block a different mode.
  const days=form.elements.namedItem("password_policy_days");
  if(days)days.disabled=mode.value!=="days";
});
export function globalPasswordPolicyPanel(policy) {
  const head='<hr class="divider"><section class="stack" data-global-password-policy aria-labelledby="global-password-policy-title">'+
    '<h3 id="global-password-policy-title">本地登录密码策略</h3>'+
    '<p class="muted">只适用于本地密码账号。目录账号使用其 LDAP 权威策略，不在这里重复配置。本设置不会改变账号的服务截止日期。</p>';
  if (!policy || policy.unavailable || policy.savedButUnread ||
      !(policy.password_max_age_days===null || validDays(policy.password_max_age_days)))
    return head+availability(policy)+"</section>";
  const max=policy.password_max_age_days;
  const mode=max===null?"unlimited":"days";
  return head+'<p>当前全局政策：<strong>'+esc(max===null?"不限期":max+" 天")+
    '</strong>；政策启用时间：'+esc(timestampLabel(policy.password_policy_since))+"</p>"+
    form("global-password-policy",'<div class="cols">'+
      field("password_policy_mode","全局密码有效期",{fieldId:"global-password-mode",type:"select",value:mode,
        options:[["unlimited","不限期"],["days","指定天数"]],help:"不限期不会因密码年龄要求修改，也不会默认强制任何账号改密。"})+
      durationField("global-password",max,mode)+"</div>","保存本地密码策略")+"</section>";
}
function userStatus(policy) {
  const required=policy.password_change_required===true;
  const status=required?(policy.password_change_reason==="expired"?"已过期，须设置新密码":"须设置新密码"):
    policy.password_change_required===false?"当前无需强制修改":"状态未确认";
  return '<div class="stack" aria-live="polite"><p>登录密码状态：<strong>'+esc(status)+'</strong></p>'+
    '<p>实际最后改密时间：'+esc(timestampLabel(policy.password_last_changed_at))+
    '；密码到期时间：'+esc(timestampLabel(policy.password_expires_at))+"</p></div>";
}
export function userPasswordPolicyPanel(uid,policy,managed=false) {
  const head='<hr class="divider"><section class="stack" data-user-password-policy="'+esc(uid??"")+
    '" aria-labelledby="user-password-policy-title"><h3 id="user-password-policy-title">账号密码策略</h3>';
  if (managed || policy?.policy_authority==="ldap")
    return head+'<p class="muted">此账号的密码规则以 LDAP 目录为准，与账号服务期限分开。可在 LDAP 目录区查看已有密码属性；门户不推断密码是否已过期或必须修改，也不在此配置本地密码策略。</p></section>';
  if (!uid)
    return head+'<p class="muted">新账号默认不要求强制修改密码；创建后可在此编辑其本地密码策略。</p></section>';
  if (policy?.policy_authority==="none")
    return head+'<p class="muted">此账号没有本地密码，不能在此配置本地密码期限。</p></section>';
  if (!policy || policy.unavailable || policy.savedButUnread || policy.policy_authority!=="local" ||
      typeof policy.password_force_change!=="boolean" ||
      !(policy.password_age_override_days===null || policy.password_age_override_days===0 || validDays(policy.password_age_override_days)))
    return head+availability(policy)+"</section>";
  const age=policy.password_age_override_days,mode=age===null?"inherit":age===0?"unlimited":"days";
  return head+userStatus(policy)+
    form("user-password-policy",'<div class="cols">'+
      field("password_policy_mode","此账号密码有效期",{fieldId:"user-password-mode",type:"select",value:mode,
       options:[["inherit","继承全局设置"],["unlimited","显式不限期"],["days","指定天数"]],
       help:"继承、明确不限期、指定天数是三种不同的策略，与账号有效期无关。"})+
      durationField("user-password",age>0?age:null,mode)+
      field("password_force_change","下次登录必须设置新密码",{fieldId:"user-password-force",type:"select",
        value:String(policy.password_force_change),options:[["false","不额外要求"],["true","必须修改"]],
        help:"独立于密码年龄。仅在管理员明确要求时启用，完成经验证的正常改密后清除。"})+
      "</div>","保存账号密码策略")+"</section>";
}
