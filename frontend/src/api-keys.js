import { api, esc } from "./ui.js";
import { apiUrl } from "./app-location.js";
import { isManager } from "./roles.js";

const scopes = {resources:"查看我的资源和应用", applications:"查看待审及历史申请", approve:"通过申请", reject:"拒绝申请"};
const endpoint = "/me/api-keys";
export function keyPanel(user) {
  const choices = Object.entries(scopes).filter(([name]) => name === "resources" || isManager(user))
    .map(([key,label]) => '<label class="check"><input type="checkbox" name="scope" value="'+key+'" '+(key==="resources"?"checked":"")+'>'+label+'</label>').join("");
  return '<div data-personal-keys style="overflow-wrap:anywhere"><p><a href="'+esc(apiUrl("/openapi.json"))+'" target="_blank" rel="noopener">OpenAPI 文档</a> · MCP 地址 <code>'+esc(new URL(apiUrl("/mcp"),location.href).href)+'</code></p>'+
    '<form><label>密钥名称<input required name="label" maxlength="80" placeholder="例如，个人工作台"></label>'+
    '<label>有效天数<input type="number" name="days" min="1" max="90" required value="30"></label>'+
    '<fieldset style="min-width:0"><legend>权限范围</legend>'+choices+'</fieldset><button class="primary" type="submit">创建密钥</button></form>'+
    '<div hidden data-secret><label>密钥仅显示一次，请妥善保管<input readonly autocomplete="off"></label>'+
    '<button type="button" class="secondary" data-copy>复制密钥</button> <button type="button" class="ghost" data-dismiss>关闭</button></div>'+
    '<p role="status"></p><div data-keys-list></div></div>';
}
export function wireKeys(panel,signal) {
  if (!panel) return;
  const form=panel.querySelector("form"), list=panel.querySelector("[data-keys-list]"), status=panel.querySelector("[role=status]");
  const box=panel.querySelector("[data-secret]"), secret=box.querySelector("input");
  const clear=()=>{ secret.value=""; box.hidden=true; };
  signal.addEventListener("abort",clear,{once:true});
  const showError=e=>{if (!signal.aborted) status.textContent=e.message;};
  async function reload() {
    const {items}=await api(endpoint,{signal});
    list.innerHTML=items.map(k=>'<div class="notice"><strong>'+esc(k.name)+'</strong> · '+esc(new Date(k.expires_at).toLocaleDateString())+' 到期<p>'+
      k.scopes.map(n=>esc(scopes[n])).join("、")+'</p><button type="button" class="danger" data-revoke="'+esc(k.id)+'">撤销密钥</button></div>').join("") || '<p class="muted">暂无有效密钥</p>';
  }
  form.onsubmit=async e=>{
    e.preventDefault(); e.stopPropagation();
    const data=new FormData(form), button=form.querySelector("button");
    if (!data.has("scope")) {status.textContent="请至少选择一项权限。";return;}
    button.disabled=true;
    try {
      const {key}=await api(endpoint,{method:"POST",signal,body:{name:data.get("label"),days:Number(data.get("days")),scopes:data.getAll("scope")}});
      if(signal.aborted)return;
      form.reset(); secret.value=key; box.hidden=false; secret.select(); status.textContent="已创建密钥。";
      await reload();
    }catch(err){showError(err);}finally{button.disabled=false;}
  };
  box.querySelector("[data-copy]").onclick=async()=>{
    try { await navigator.clipboard.writeText(secret.value); status.textContent="密钥已复制。"; }
    catch {secret.select();status.textContent="请手动复制所选密钥。";}
  };
  box.querySelector("[data-dismiss]").onclick=clear;
  list.onclick=async e=>{
    const b=e.target.closest("[data-revoke]");
    if (!b || !confirm("撤销后，使用此密钥的客户端将无法继续访问。确认撤销？")) return;
    b.disabled=true;
    try {
      await api(endpoint+"/"+b.dataset.revoke,{method:"DELETE",body:{},signal});
      clear(); status.textContent="已撤销密钥。"; await reload();
    } catch(err){showError(err); b.disabled=false;}
  };
  reload().catch(showError);
}
