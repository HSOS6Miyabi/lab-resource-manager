import { avatarControlsFor, cleanAvatar, wireAvatar } from "./avatar.js";
import { api, esc, id } from "./ui.js";
import { apiUrl } from "./app-location.js";
import "./admin-avatar.css";

export function adminAvatarPanel(user, target) {
  const name = user.real_name || user.username || "用户";
  return '<section class="admin-avatar-editor" data-admin-avatar-editor data-avatar-target="' +
    esc(target) + '" aria-labelledby="admin-avatar-title"><h3 id="admin-avatar-title">用户头像</h3>' +
    '<div class="row admin-avatar-current"><span class="monogram" data-admin-avatar-current aria-hidden="true">' +
    esc(Array.from(name)[0]) + '</span><span>' + esc(name) +
    '</span></div><p class="muted">仅修改此用户的头像；与上方账号信息的保存独立。</p>' +
    avatarControlsFor("admin-") +
    '<p data-admin-avatar-status role="status" aria-live="polite"></p></section>';
}

export function cleanupAdminAvatar(dialog) {
  if (dialog?.querySelector("[data-admin-avatar-editor]")) cleanAvatar();
}

export function bindAdminAvatar(dialog, target, actor) {
  const panel = dialog.querySelector("[data-admin-avatar-editor]");
  if (!panel || panel.dataset.avatarTarget !== String(target)) return;
  const flow = panel.querySelector(".avatar-flow");
  const status = panel.querySelector("[data-admin-avatar-status]");
  const portrait = panel.querySelector("[data-admin-avatar-current]");
  const fallback = portrait.textContent;
  const route = location.hash;
  const active = () => dialog.open && panel.isConnected && dialog.contains(panel) &&
    panel.dataset.avatarTarget === String(target) && location.hash === route;
  const path = "/admin/users/" + id(target) + "/avatar";

  let portraitGeneration = 0;
  function loadPortrait(refresh = false) {
    const generation = ++portraitGeneration;
    const image = new Image();
    image.alt = "";
    image.onload = () => { if (active() && generation === portraitGeneration) portrait.replaceChildren(image); };
    image.onerror = () => { if (active() && generation === portraitGeneration) portrait.textContent = fallback; };
    image.src = apiUrl(path) + (refresh ? "?v=" + Date.now() : "");
  }
  dialog.addEventListener("close", () => {
    if (dialog.contains(panel) && !dialog.open) cleanAvatar();
  }, { once: true });
  loadPortrait();
  wireAvatar(flow, async blob => {
    if (!active()) throw Error("编辑窗口已关闭，未上传头像。");
    await api(path, {
      method: "PUT", body: blob, headers: { "Content-Type": "image/avif" },
    });
  }, () => {
    if (String(actor?.id) === String(target)) actor.has_avatar = true;
    if (!active()) return;
    cleanAvatar();
    flow.querySelector("#admin-avatar-input").value = "";
    flow.querySelector("#admin-avatar-crop").hidden = true;
    status.textContent = "该用户的头像已保存。";
    loadPortrait(true);
    // Keep unrelated unsaved account fields and the edit dialog open.
    const grid = document.querySelector("lab-data-grid");
    if (grid?.isConnected) void grid.refresh();
  }, "admin-");
}