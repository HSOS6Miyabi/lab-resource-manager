import { api, esc, id } from "./ui.js";
import { renderFields } from "./directory-editor.js";
import "./user-form.css";

const profiles = new WeakMap();

export async function userDirectory(n, user) {
  try {
    const [data, groupList] = await Promise.all([
      api(n ? "/admin/users/" + id(n) + "/directory" : "/admin/settings"),
      api("/admin/directory/groups").catch(() => ({ items: [] })),
    ]);
    if (n) return {...data, groups: groupList.items || [], managed: !!(user.migrated || user.directory_managed)};
    const managed = !!data.directory_create;
    const fields = managed ? {
      uidNumber:"", gidNumber:String(data.default_gid ?? ""), homeDirectory:"",
      loginShell:data.default_shell, gecos:"", sambaSID:"", sambaPrimaryGroupSID:"",
      sambaHomePath:"", displayName:"", sn:"", givenName:"", title:"",
      employeeType:"", description:"", homePhone:"", "apple-birthday":"",
      shadowMin:"0", shadowMax:"99999", shadowWarning:"7", shadowInactive:"0",
      sambaHomeDrive:"", sambaProfilePath:"", sambaLogonScript:"",
      telephoneNumber:"", mobile:"", postalAddress:"", sshPublicKey:[],
    } : {loginShell:data.default_shell,sshPublicKey:[]};
    return {creating:true, managed, fields, shells:data.shells || [], groups:groupList.items || []};
  } catch(error) {
    if (!n) throw error;
    return {error:error.message};
  }
}
export function directoryColumn(data) {
  if (!data) return "";
  if (data.error) return '<section class="user-directory"><h3>LDAP 目录</h3><p class="notice">'+esc(data.error)+'</p></section>';
  return '<section class="user-directory"><h3>' + (data.managed ? "LDAP 目录" : "本地账号") +
    '</h3>' + renderFields(data) + '</section>';
}
export function bindUserForm(form, data) {
  profiles.set(form, data);
  if (data.creating && data.managed) {
    const input=form.elements.username;
    const home=form.elements.homeDirectory;
    input.addEventListener("input",()=>{home.placeholder=input.value?"/home/"+input.value:"按用户名自动生成";});
  }
  const shell=form.elements.loginShell;
  if (shell) {
    const hint=document.createElement("small");
    hint.textContent="当前 Shell 不提供交互式登录。";
    shell.after(hint);
    const update=()=>{hint.hidden=!/\/(nologin|false)$/.test(shell.value);};
    shell.addEventListener("change",update);
    update();
  }
}
export function userChanges(form, body, n) {
  const profile=profiles.get(form);
  if (n) {
    for (const key of ["real_name","email","student_number","enrollment_year","student_level","role","state"]) {
      const el=form.elements[key];
      if (!el) continue;
      const original=el.options ? [...el.options].find(o=>o.defaultSelected)?.value : el.defaultValue;
      if (body[key]===original) delete body[key];
    }
  }
  if (!profile?.fields) return true;
  const changes={};
  for (const [key,old] of Object.entries(profile.fields)) {
    const raw=body[key];
    delete body[key];
    if (raw===undefined) continue;
    const value=key==="sshPublicKey" ? raw.split(/\r?\n/).map(x=>x.trim()).filter(Boolean) : raw;
    if (n ? JSON.stringify(value)!==JSON.stringify(old) : value.length>0) changes[key]=value;
  }
  if (!Object.keys(changes).length) return true;
  if (n && ["uidNumber","gidNumber","sambaSID","sambaPrimaryGroupSID"].some(k=>k in changes) &&
      !confirm("编号变更会影响文件访问权限，系统不会更改文件归属。确认保存？")) return false;
  if (!n && !profile.managed) {
    body.shell=changes.loginShell;
    if(changes.sshPublicKey)body.ssh_public_keys=changes.sshPublicKey;
  } else body.directory={revision:profile.revision,changes};
  return true;
}
