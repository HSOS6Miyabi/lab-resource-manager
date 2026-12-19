import { api, esc, field, id } from "./ui.js";

const lines = (text) =>
  text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

export async function clientEditor(host, resourceId, registration, onSaved) {
  const path = "/admin/sso/apps/" + id(resourceId) + "/client";
  host.hidden = false;
  host.textContent = "正在读取客户端配置…";
  let client;
  try {
    client = await api(path);
  } catch (error) {
    host.innerHTML =
      "<h3>" +
      esc(registration.client_id) +
      "</h3><p>" +
      esc(error.message) +
      '</p><button type="button" class="secondary">重试</button>';
    host.querySelector("button").onclick = () =>
      clientEditor(host, resourceId, registration, onSaved);
    return;
  }
  if (!host.isConnected) return;
  const saml = client.protocol === "saml";
  const copy = (key, label) =>
    '<button type="button" class="secondary" data-copy="' +
    key +
    '">' +
    label +
    "</button>";
  function render(message = "") {
    host.innerHTML =
      '<form data-client-editor autocomplete="off"><h3>' +
      (saml ? "SAML 2.0" : "OpenID Connect") +
      '</h3><div class="client-fields">' +
      '<div class="client-value">' +
      field("client_id", saml ? "服务提供方实体 ID" : "客户端 ID", {
        required: true,
        value: client.client_id,
        attrs: 'maxlength="255" spellcheck="false"',
      }) +
      copy("client_id", "复制 ID") +
      "</div>" +
      (saml
        ? field("certificate", "更新签名公认证书（PEM）", {
            type: "textarea",
            placeholder: "留空保留当前证书",
          })
        : '<div class="client-value">' +
          field("client_secret", "客户端密钥", {
            type: "password",
            placeholder: "留空保留当前密钥",
            attrs:
              'autocomplete="new-password" minlength="16" maxlength="255" spellcheck="false"',
          }) +
          copy("client_secret", "复制密钥") +
          "</div>") +
      field(
        "callbacks",
        saml ? "断言接收地址（ACS），首行为默认地址" : "回调地址（每行一个）",
        {
          type: "textarea",
          required: true,
          value: client.callbacks.join("\n"),
          attrs: 'spellcheck="false"',
        },
      ) +
      (saml
        ? '<div class="client-value">' +
          field("metadata", "身份提供方元数据", {
            value: client.issuer + "/protocol/saml/descriptor",
            attrs: "readonly",
          }) +
          copy("metadata", "复制地址") +
          "</div>"
        : field("origins", "允许跨域访问的来源（每行一个）", {
            type: "textarea",
            value: (client.origins || []).join("\n"),
            attrs: 'spellcheck="false"',
          })) +
      field("name", "客户端名称", {
        value: client.name || client.client_id,
        required: true,
        attrs: 'maxlength="255"',
      }) +
      field("base_url", "客户端主页", {
        type: "url",
        value: client.base_url || "",
        placeholder: "https://app.example.edu/",
      }) +
      field("description", "客户端说明", {
        value: client.description || "",
        attrs: 'maxlength="2048"',
      }) +
      field("enabled", "单点登录状态", {
        type: "select",
        value: String(client.enabled),
        options: [
          ["true", "启用"],
          ["false", "停用"],
        ],
      }) +
      '<div class="client-value issuer">' +
      field("issuer", "签发者（在系统设置中修改）", {
        value: client.issuer,
        attrs: "readonly",
      }) +
      copy("issuer", "复制签发者") +
      '</div></div><div class="form-actions">' +
      '<button type="submit" class="primary">保存接入配置</button><span role="status">' +
      esc(message) +
      "</span></div></form>";
    const form = host.querySelector("form");
    const status = form.querySelector('[role="status"]');
    const read = (key) => form.elements.namedItem(key).value;
    form.onclick = async (event) => {
      const b = event.target.closest("[data-copy]");
      if (!b) return;
      const key = b.dataset.copy;
      b.disabled = true;
      try {
        if (!navigator.clipboard?.writeText)
          throw Error("请在 HTTPS 页面中允许访问剪贴板。");
        let value = read(key);
        if (key === "client_secret" && !value) {
          const result = await api(path + "/secret", {
            method: "POST",
            body: {},
          });
          if (!form.isConnected) return;
          value = result.client_secret;
          if (!value) throw Error("未读取到密钥。");
        }
        await navigator.clipboard.writeText(value);
        status.textContent =
          key === "client_secret" && read(key)
            ? "已复制尚未保存的新密钥"
            : "已复制到剪贴板";
      } catch (error) {
        status.textContent = error.message;
      } finally {
        b.disabled = false;
      }
    };
    form.onsubmit = async (event) => {
      event.preventDefault();
      event.stopPropagation();
      if (
        !confirm(
          "保存后立即生效。更改 ID、密钥或回调地址时，请同步更新应用端配置。确认保存？",
        )
      )
        return;
      const body = {
        protocol: client.protocol,
        revision: client.revision,
        client_id: read("client_id").trim(),
        name: read("name").trim(),
        base_url: read("base_url").trim(),
        description: read("description"),
        enabled: read("enabled") === "true",
        callbacks: lines(read("callbacks")),
      };
      if (saml) body.certificate = read("certificate");
      else {
        body.origins = lines(read("origins"));
        if (read("client_secret")) body.client_secret = read("client_secret");
      }
      const submit = form.querySelector('[type="submit"]');
      submit.disabled = true;
      status.textContent = "正在保存…";
      try {
        client = await api(path, { method: "PUT", body });
        if (!form.isConnected) return;
        onSaved(client);
        render("已保存接入配置");
      } catch (error) {
        status.textContent = error.message;
        submit.disabled = false;
      }
    };
  }
  render();
}
