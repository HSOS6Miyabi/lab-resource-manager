import { sizeDialog } from "./dialog-size.js";
import { api, button, esc, field as inputField, flash } from "./ui.js";
import "./directory-editor.css";

function field(name,label,options){
  return inputField(name,label,{...options,fieldId:"directory-"+name});
}

function formatTimestamp(value) {
  const date=new Date(Number(value)*1000);
  return Number.isFinite(date.getTime()) && Number(value)>0 ? date.toISOString().slice(0,19).replace("T"," ") : "未知";
}
const sections = [
  ["POSIX", {uidNumber:"用户编号 UID", gidNumber:"组编号 GID", homeDirectory:"主目录", loginShell:"登录 Shell", gecos:"账号说明（GECOS）"}],
  ["Samba", {sambaSID:"SMB SID", sambaPrimaryGroupSID:"主组 SID", sambaGroupType:"组类型", sambaHomePath:"网络主目录",sambaHomeDrive:"网络驱动器",sambaProfilePath:"配置文件路径",sambaLogonScript:"登录脚本"}],
  ["目录资料", {displayName:"显示名称",sn:"姓",givenName:"名",title:"职务",employeeNumber:"员工编号",telephoneNumber:"电话",mobile:"手机",postalAddress:"地址",description:"说明",departmentNumber:"部门编号 / 入学年份",employeeType:"人员类别",homePhone:"家庭电话","apple-birthday":"生日（LDAP Generalized Time）"}],
  ["LDAP 目录密码期限（天）", {shadowMin:"密码最短使用期限",shadowMax:"密码最长使用期限",shadowWarning:"密码到期前提醒",shadowInactive:"密码过期宽限期"}],
  ["SSH 公钥", {sshPublicKey:"每行一条 OpenSSH 公钥"}],
];
const statusLabels = {
  shadowExpire: "目录账号到期属性（shadowExpire）",
  shadowLastChange: "目录密码最近修改属性（shadowLastChange）",
  pwdChangedTime: "目录密码修改时间属性（pwdChangedTime）",
  pwdAccountLockedTime: "目录账号锁定记录（pwdAccountLockedTime）",
  pwdPolicySubentry: "目录密码策略引用（pwdPolicySubentry）",
};
export function renderFields({fields,shells=[],creating=false,groups=[],status={}}) {
  const passwordInfo=status.objectClass?.some(x=>x.toLowerCase()==="sambasamaccount")
    ? (status.sambaPwdLastSet?.length ? "SMB 密码最近更新时间（UTC）"+formatTimestamp(status.sambaPwdLastSet[0]) : "暂无 SMB 密码更新时间。请在门户修改密码以初始化 SMB 凭据。")
    : "";
  const rows=Object.entries(status).filter(([,v])=>v.length).map(([k,v])=>
    "<dt>"+esc(Object.hasOwn(statusLabels,k)?statusLabels[k]:k)+"</dt><dd>"+v.map(x=>esc(x)).join("<br>")+"</dd>").join("");
  return (passwordInfo ? '<p class="muted">'+esc(passwordInfo)+'</p>' : "") + sections.map(([title,labels]) => {
    const inputs = Object.entries(labels).filter(([k])=>Object.hasOwn(fields,k)).map(([k,label])=>{
      if (["displayName","sn","givenName","employeeType"].includes(k) ||
          (k==="description" && !Object.hasOwn(fields,"uidNumber"))) return "";
      const value = fields[k];
      const opt = {value, attrs:'autocomplete="off" maxlength="1024"'};
      if (k==="sshPublicKey") return field(k,label,{value:value.join("\n"), type:"textarea",attrs:'spellcheck="false"'});
      if (k==="loginShell" || k==="sambaGroupType") {
        opt.type="select";
        opt.options = k==="loginShell" ? shells.map(x=>[x,x]) : [["2","域组"],["4","本地组"],["5","内置组"]];
        if(!opt.options.some(([x])=>x===value)) opt.options.unshift([value,value||"未设置"]);
      }
      if(k==="uidNumber" || k==="gidNumber") opt.attrs='inputmode="numeric" pattern="[0-9]{1,10}" required';
      if (creating && k==="uidNumber") {
        opt.attrs='inputmode="numeric" pattern="[0-9]{1,10}"';
        opt.placeholder="自动分配";
      }
      if (creating && k==="sambaSID") opt.placeholder="按域 SID 和 UID 自动生成";
      if (creating && k==="sambaPrimaryGroupSID") opt.placeholder="使用所选主组的 SID";
      if (creating && k==="homeDirectory") opt.placeholder="按用户名自动生成";
      if (k==="gidNumber" && groups.length) {
        opt.type="select";
        opt.options=groups.map(g=>[String(g.gid),g.name+" · "+g.gid]);
        if(!opt.options.some(([id])=>id===value)) opt.options.unshift([value,value||"选择主组"]);
      }
      return field(k,label,opt);
    }).join("");
    const guidance = Object.hasOwn(labels,"shadowMax")
      ? '<p class="muted">这些是 LDAP 目录密码属性，不是门户账号服务截止日期。实际密码状态以目录的策略判定为准。</p>' : "";
    return inputs ? '<fieldset><legend>'+title+'</legend>'+guidance+'<div class="directory-fields">'+inputs+'</div></fieldset>' : "";
  }).join("") + (rows ? '<details><summary>目录标识、组成员关系与账号状态</summary><dl style="overflow-wrap:anywhere">'+rows+'</dl></details>' : "");
}
function panel(title, body) {
  const d = document.createElement("dialog");
  d.className="directory-panel";
  d.setAttribute("aria-label",title);
  d.innerHTML='<header><h2>'+esc(title)+'</h2><button type="button" class="ghost" aria-label="关闭">×</button></header>'+body;
  document.body.append(d);
  d.querySelector("header button").onclick=()=>d.close();
  d.onclose=()=>d.remove();
  d.onclick=e=>{
    const r=d.getBoundingClientRect();
    if(e.target===d && (e.clientX<r.left || e.clientX>r.right || e.clientY<r.top || e.clientY>r.bottom)) d.close();
  };
  sizeDialog(d,d.querySelector("header"));
  d.showModal();
  return d;
}
export async function directoryDialog(action,id) {
  const parent = document.querySelector("dialog[open]:last-of-type") || document.querySelector("dialog[open]");
  const groups="/admin/directory/groups";
  if(action==="directory-list"){
    const {items}=await api(groups);
    const d=panel("LDAP 目录组（"+items.length+"）",'<input type="search" aria-label="搜索目录组" placeholder="搜索组名或 GID"><div class="directory-list">'+
      items.map(x=>button("directory-group",esc(x.name)+"<small>GID "+esc(x.gid)+"</small>","secondary",'data-id="'+esc(x.gid)+'"')).join("")+'</div>');
    d.querySelector("input").oninput=e=>{
      for(const b of d.querySelectorAll(".directory-list button")) b.hidden=!b.textContent.toLowerCase().includes(e.target.value.trim().toLowerCase());
    };
    return;
  }
  const reset=action==="directory-reset", group=action==="directory-group";
  const user="/admin/users/"+Number(id);
  const path=group ? groups+"/"+Number(id) : user+"/directory";
  const data=await api(path);
  if(parent && !parent.open) return;
  const password={type:"password",required:true,attrs:'autocomplete="new-password" minlength="12"'};
  const html=reset ? field("new_password","新密码",{...password,help:"至少 12 位，包含大小写字母、数字和特殊字符。"})+
    field("confirmation","确认新密码",password)+'<p class="muted">保存后，该账号的门户会话将失效。</p>' : renderFields(data);
  const d=panel((reset?"重置密码":data.dn?"LDAP 属性":"SSH 公钥")+" · "+data.name,
    '<form><div class="directory-body">'+html+'</div><footer><span role="alert"></span><button class="primary" type="submit">'+(reset?"确认重置":"保存更改")+'</button></footer></form>');
  if(reset)d.classList.add("directory-password");
  const form=d.querySelector("form"), save=form.querySelector("[type=submit]");
  form.onsubmit=async e=>{
    e.preventDefault(); e.stopPropagation();
    if(save.disabled)return;
    const values=new FormData(form);
    const body={revision:data.revision};
    try {
      if(reset){
        body.new_password=values.get("new_password");
        if(body.new_password!==values.get("confirmation"))throw Error("两次输入的密码不一致");
      }else{
        const changes={};
        for(const [k,v] of values){
          const val=k==="sshPublicKey"?v.split(/\r?\n/).map(x=>x.trim()).filter(Boolean):v;
          if(JSON.stringify(val)!==JSON.stringify(data.fields[k]))changes[k]=val;
        }
        if(!Object.keys(changes).length)throw Error("尚未修改任何属性");
        if(["uidNumber","gidNumber","sambaSID","sambaPrimaryGroupSID"].some(k=>k in changes) &&
          !confirm("编号变更会影响现有文件的访问权限，系统不会更改文件归属。确认保存？"))return;
        body.changes=changes;
      }
      save.disabled=true;
      await api(reset?user+"/reset-password":path,{method:reset?"POST":"PUT",body});
      d.close();
      if(group && body.changes.gidNumber) parent?.close();
      document.querySelector("lab-data-grid")?.refresh();
      flash(reset?"密码已重置":"已保存目录属性");
    } catch(err){d.querySelector("[role=alert]").textContent=err.message;}
    finally{save.disabled=false;}
  };
}
