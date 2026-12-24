import { api, esc, field, icon } from "./ui.js";

const endpoint = "/admin/settings/login-protection";

function controls(key, rule) {
  const ssh = key === "ssh";
  const title = ssh ? "SSH 登录" : "网页登录";
  const number = (name, label, max) =>
    field(key + "_" + name, label, {
      type: "number",
      value: rule[name],
      required: true,
      attrs: 'min="1" step="1" max="' + max + '"',
    });
  return `<section class="guard-rule">
    <div class="guard-heading"><h3>${icon(ssh ? "server" : "shield")} ${title}</h3>
      <div class="account-status"><label><input type="checkbox" role="switch"
        name="${key}_enabled" aria-label="启用${title}防护" ${rule.enabled ? "checked" : ""}>
        <span>${rule.enabled ? "已启用" : "已停用"}</span></label></div>
    </div>
    <p class="muted">${ssh ? "各主机分别计数。密码失败或二维码请求达到上限时，暂停这两种登录方式，公钥登录不受影响。" : "同一 IP 的密码和通行密钥验证失败次数合并计算，达到上限时暂停网页登录。"}</p>
    <div class="guard-inputs">
      ${number("window_minutes", "统计时长（分钟）", 60)}
      ${number("ban_minutes", "封禁时长（分钟）", 1440)}
      ${number("failures", ssh ? "密码失败上限（次）" : "验证失败上限（次）", 1000)}
      ${ssh ? number("starts", "二维码请求上限（次）", 1000) : ""}
    </div>
  </section>`;
}

export function policyFields(policy) {
  return (
    '<div class="guard-pair">' +
    controls("web", policy.web) +
    controls("ssh", policy.ssh) +
    "</div>" +
    field("allowlist", "IP 白名单", {
      type: "textarea",
      value: policy.allowlist.join("\n"),
      placeholder: "每行一个 IPv4 或 IPv6 地址",
      help: "最多 128 个地址。白名单中的 IP 免于上述两种封禁，仍需正常验证身份。",
      attrs: 'spellcheck="false" autocomplete="off"',
    })
  );
}

function payload(form) {
  const input = new FormData(form);
  const rule = (key) => ({
    enabled: input.has(key + "_enabled"),
    window_minutes: Number(input.get(key + "_window_minutes")),
    ban_minutes: Number(input.get(key + "_ban_minutes")),
    failures: Number(input.get(key + "_failures")),
  });
  const allowlist = [
    ...new Set(input.get("allowlist").split(/\s+/).filter(Boolean)),
  ];
  if (allowlist.length > 128) throw Error("白名单最多可添加 128 个 IP 地址。");
  for (const ip of allowlist) {
    const validV4 =
      /^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(ip) &&
      ip.split(".").every((n) => Number(n) < 256);
    if (validV4) continue;
    try {
      if (!ip.includes(":") || !/^[0-9a-f:.]+$/i.test(ip)) throw Error();
      new URL("https://[" + ip + "]/");
    } catch {
      throw Error("请检查白名单中的 IP 地址 " + ip);
    }
  }
  return {
    web: rule("web"),
    ssh: { ...rule("ssh"), starts: Number(input.get("ssh_starts")) },
    allowlist,
  };
}

export function statusPanel({ hosts, bans, revision }) {
  const names = new Map(hosts.map((h) => [h.id, h.name]));
  const sorted = [...hosts].sort((a, b) =>
    a.name.localeCompare(b.name, "zh-CN", { numeric: true }),
  );
  const hostList = sorted
    .map((h) => {
      const label =
        h.age > 65 ? "同步超时" : h.revision === revision ? "已同步" : "待同步";
      return `<li><strong>${esc(h.name)}</strong><span class="${label === "已同步" ? "guard-ok" : ""}">${label}</span>
       <small>${h.age} 秒前</small></li>`;
    })
    .join("");
  const rows = bans
    .map(
      (b, i) =>
        `<tr><td><code>${esc(b.ip)}</code></td><td>${esc(b.host ? names.get(b.host) : "网页")}</td>
      <td>${Math.ceil(b.remaining / 60)} 分钟</td>
      <td>${b.pending ? "等待主机解封" : '<button class="secondary" type="button" data-release="' + i + '" aria-label="解封 ' + esc(b.ip) + '">解封</button>'}</td></tr>`,
    )
    .join("");
  return `<div class="guard-heading"><h3>当前封禁</h3>
      <button type="button" class="secondary" data-sync>${icon("refresh", 16)} 刷新状态</button></div>
    ${rows ? '<div class="guard-scroll"><table><thead><tr><th>来源 IP</th><th>登录入口</th><th>剩余时间</th><th>操作</th></tr></thead><tbody>' + rows + "</tbody></table></div>" : '<p class="muted">暂无封禁记录。</p>'}
    ${hosts.some((h) => h.total > 64) ? '<p class="muted">每台主机最多展示 64 条封禁记录。</p>' : ""}
    <h3>SSH 主机同步状态</h3>
    ${hosts.length ? '<ul class="guard-hosts">' + hostList + "</ul>" : '<p class="muted">暂未收到 SSH 主机上报的状态。</p>'}`;
}

if (
  typeof customElements !== "undefined" &&
  !customElements.get("lab-login-protection")
) {
  customElements.define(
    "lab-login-protection",
    class extends HTMLElement {
      disconnectedCallback() {
        this.controller?.abort();
      }
      connectedCallback() {
        this.controller?.abort();
        this.controller = new AbortController();
        const { signal } = this.controller;
        this.innerHTML = `<p class="muted">网页策略保存后立即生效。SSH 主机每 20 秒同步一次，连接中断时沿用上次的策略。</p>
        <form hidden>
          <div data-fields></div>
          <div class="form-actions"><button type="submit" class="primary">保存登录防护设置</button></div>
        </form>
        <div role="status" aria-live="polite"></div>
        <div role="alert" class="form-error" hidden></div>
        <section data-state><button type="button" class="secondary" data-sync>重新加载</button></section>`;
        const form = this.querySelector("form");
        const status = this.querySelector('[role="status"]');
        const error = this.querySelector('[role="alert"]');
        const report = this.querySelector("[data-state]");
        let saved,
          snapshot,
          busy = false;
        const request = async (action, index) => {
          if (busy) return;
          busy = true;
          error.hidden = true;
          status.textContent = "正在加载…";
          try {
            let body;
            if (action === "save") {
              const policy = payload(form);
              if (
                ["web", "ssh"].some(
                  (k) => saved.policy[k].enabled && !policy[k].enabled,
                ) &&
                !window.confirm(
                  "停用防护会解除该登录方式的现有封禁，确定保存吗？",
                )
              ) {
                status.textContent = "";
                return;
              }
              body = { policy, revision: saved.revision };
            } else if (action === "release") {
              const { host, ip, id } = snapshot.bans[index];
              body = { host, ip, id };
            }
            this.querySelectorAll("button,input,textarea").forEach(
              (el) => (el.disabled = true),
            );
            const data = await api(
              endpoint + (action === "release" ? "/release" : ""),
              {
                method:
                  action === "save"
                    ? "PUT"
                    : action === "release"
                      ? "POST"
                      : "GET",
                body,
                signal,
              },
            );
            if (signal.aborted) return;
            snapshot = data;
            if (!saved || action === "save" || action === "reload") {
              saved = data;
              form.querySelector("[data-fields]").innerHTML = policyFields(
                data.policy,
              );
              form.hidden = false;
            }
            report.innerHTML = statusPanel(data);
            status.textContent =
              action === "save"
                ? "已保存登录防护设置。"
                : action === "release"
                  ? body.host
                    ? "已提交解封请求，请在主机同步后刷新状态。"
                    : "已解除网页封禁。"
                  : "";
            if (saved.revision !== data.revision) {
              error.hidden = false;
              error.textContent = "其他管理员已更新策略。";
              error.insertAdjacentHTML(
                "beforeend",
                ' <button type="button" class="secondary" data-reload>加载最新策略</button>',
              );
            }
          } catch (e) {
            if (signal.aborted) return;
            status.textContent = "";
            error.hidden = false;
            error.textContent = e.message;
            if (e.status === 409)
              error.insertAdjacentHTML(
                "beforeend",
                ' <button class="secondary" type="button" data-reload>加载最新策略</button>',
              );
          } finally {
            busy = false;
            if (!signal.aborted)
              this.querySelectorAll("button,input,textarea").forEach(
                (el) => (el.disabled = false),
              );
          }
        };
        form.addEventListener(
          "submit",
          (e) => {
            e.preventDefault();
            request("save");
          },
          { signal },
        );
        form.addEventListener(
          "change",
          (e) => {
            if (e.target.matches('[role="switch"]'))
              e.target.nextElementSibling.textContent = e.target.checked
                ? "已启用"
                : "已停用";
          },
          { signal },
        );
        this.addEventListener(
          "click",
          (e) => {
            const b = e.target.closest("button");
            if (b?.hasAttribute("data-release"))
              request("release", Number(b.dataset.release));
            if (b?.hasAttribute("data-sync")) request("refresh");
            if (b?.hasAttribute("data-reload")) request("reload");
          },
          { signal },
        );
        request("refresh");
      }
    },
  );
}
