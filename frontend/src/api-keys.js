import { api, esc, field, icon } from "./ui.js";
import { apiUrl } from "./app-location.js";
import { isManager } from "./roles.js";

const scopes = {
  resources: "查看我的资源和应用",
  applications: "查看待审及历史申请",
  approve: "通过申请",
  reject: "拒绝申请",
};
const endpoint = "/me/api-keys";
const copyIcon =
  '<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><rect x="8" y="8" width="13" height="13" rx="2"/><path d="M4 16a2 2 0 0 1-1-2V5a2 2 0 0 1 2-2h9a2 2 0 0 1 2 1"/></svg>';

export function keyPanel(user) {
  const choices = Object.entries(scopes)
    .filter(([name]) => name === "resources" || isManager(user))
    .map(
      ([key, label]) =>
        `<label><input type="checkbox" name="scope" value="${key}" ${key === "resources" ? "checked" : ""}>${label}</label>`,
    )
    .join("");
  const mcp = new URL(apiUrl("/mcp"), location.href).href;
  return `<div data-personal-keys>
    <div class="api-endpoint">
      <div class="api-key-line">
        <strong>MCP 地址</strong>
        <a href="${esc(apiUrl("/openapi.json"))}" target="_blank" rel="noopener">${icon("book", 16)} OpenAPI 文档</a>
      </div>
      <div class="api-key-line">
        <code data-mcp>${esc(mcp)}</code>
        <button type="button" class="secondary" aria-label="复制 MCP 地址" data-copy-mcp>${copyIcon}复制</button>
      </div>
    </div>
    <form>
      <div class="api-key-fields">
        ${field("label", "密钥名称", { fieldId: "api-key-name", required: true, attrs: 'maxlength="80" autocomplete="off"', placeholder: "例如个人工作台" })}
        ${field("days", "有效期（天）", { fieldId: "api-key-days", type: "number", required: true, value: 30, attrs: 'min="1" max="90" step="1"' })}
      </div>
      <fieldset>
        <legend>权限范围</legend>
        <div class="api-scopes">${choices}</div>
      </fieldset>
      <div class="api-key-line">
        <span class="muted" data-count></span>
        <button class="primary" type="submit">${icon("key", 17)}创建密钥</button>
      </div>
    </form>
    <div hidden data-secret>
      <div class="field"><label for="personal-key-value">密钥仅显示一次，请立即复制并妥善保管。</label>
        <input id="personal-key-value" readonly autocomplete="off" spellcheck="false"></div>
      <div class="form-actions"><button type="button" class="secondary" data-copy>${copyIcon}复制密钥</button>
        <button type="button" class="ghost" data-dismiss>关闭</button></div>
    </div>
    <p role="status"></p>
    <section class="api-key-library" aria-label="有效密钥">
      <h3>有效密钥</h3>
      <div data-keys-list><p class="muted">正在加载…</p></div>
    </section>
  </div>`;
}

function keyRow(key) {
  const expiry = new Date(key.expires_at).toLocaleDateString();
  return `<div class="profile-key-row">
    <div class="listtext">
      <strong>${esc(key.name)}</strong>
      <p>${esc(expiry)} 到期</p>
      <p>${key.scopes.map((n) => esc(scopes[n])).join("、")}</p>
    </div>
    <button type="button" class="danger" data-revoke="${esc(key.id)}">撤销密钥</button>
  </div>`;
}

export function wireKeys(panel, signal) {
  if (!panel) return;
  const form = panel.querySelector("form");
  const list = panel.querySelector("[data-keys-list]");
  const status = panel.querySelector("[role=status]");
  const box = panel.querySelector("[data-secret]");
  const secret = box.querySelector("input");
  const create = form.querySelector('[type="submit"]');
  const clear = () => {
    secret.value = "";
    box.hidden = true;
  };
  const updateCount = () => {
    const count = form.querySelectorAll('input[name="scope"]:checked').length;
    form.querySelector("[data-count]").textContent = `已选 ${count} 项权限`;
  };
  form.addEventListener("change", updateCount, { signal });
  updateCount();
  signal.addEventListener("abort", clear, { once: true });
  const showError = (e) => {
    if (!signal.aborted) status.textContent = e.message;
  };
  async function reload() {
    const { items } = await api(endpoint, { signal });
    if (signal.aborted) return;
    list.innerHTML =
      items.map(keyRow).join("") || '<p class="muted">暂无有效密钥</p>';
  }
  form.onsubmit = async (e) => {
    e.preventDefault();
    e.stopPropagation();
    const data = new FormData(form);
    const name = data.get("label").trim();
    if (!name) {
      status.textContent = "请输入密钥名称。";
      form.elements.namedItem("label").focus();
      return;
    }
    if (!data.has("scope")) {
      status.textContent = "请至少选择一项权限。";
      form.querySelector("[name=scope]").focus();
      return;
    }
    create.disabled = true;
    try {
      const { key } = await api(endpoint, {
        method: "POST",
        signal,
        body: {
          name,
          days: Number(data.get("days")),
          scopes: data.getAll("scope"),
        },
      });
      if (signal.aborted) return;
      form.reset();
      updateCount();
      secret.value = key;
      box.hidden = false;
      secret.focus();
      secret.select();
      status.textContent = "已创建密钥。";
      await reload();
    } catch (err) {
      showError(err);
    } finally {
      create.disabled = false;
    }
  };
  const copyMcp = panel.querySelector("[data-copy-mcp]");
  const mcp = panel.querySelector("[data-mcp]");
  let resetCopy;
  signal.addEventListener("abort", () => clearTimeout(resetCopy), {
    once: true,
  });
  copyMcp.onclick = async () => {
    try {
      await navigator.clipboard.writeText(mcp.textContent);
      if (signal.aborted) return;
      copyMcp.innerHTML = icon("check", 16) + "已复制";
      clearTimeout(resetCopy);
      resetCopy = setTimeout(() => {
        copyMcp.innerHTML = copyIcon + "复制";
      }, 1800);
    } catch {
      window.getSelection()?.selectAllChildren(mcp);
      status.textContent = "请手动复制所选 MCP 地址。";
    }
  };
  box.querySelector("[data-copy]").onclick = async () => {
    try {
      await navigator.clipboard.writeText(secret.value);
      status.textContent = "密钥已复制。";
    } catch {
      secret.select();
      status.textContent = "请手动复制所选密钥。";
    }
  };
  box.querySelector("[data-dismiss]").onclick = () => {
    clear();
    status.textContent = "";
    create.focus();
  };
  list.onclick = async (e) => {
    const b = e.target.closest("[data-revoke]");
    if (!b || !confirm("撤销后，使用此密钥的客户端将无法继续访问。确认撤销？"))
      return;
    b.disabled = true;
    try {
      await api(endpoint + "/" + b.dataset.revoke, {
        method: "DELETE",
        body: {},
        signal,
      });
      clear();
      status.textContent = "已撤销密钥。";
      await reload();
    } catch (err) {
      showError(err);
      b.disabled = false;
    }
  };
  return reload().catch(showError);
}
