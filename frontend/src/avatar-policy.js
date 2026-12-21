import { avatarControls, cleanAvatar, wireAvatar } from "./avatar.js";
import { button, field, form } from "./ui.js";
import "./avatar-policy.css";

const modes = [
  ["none", "不做要求（默认）"],
  ["recommended", "建议设置头像"],
  ["required", "必须设置头像"],
];

export function avatarPolicyForm(value) {
  return '<section class="avatar-policy-settings"><h3>头像策略</h3>' +
    form("avatar-policy", field("avatar_policy", "登录后的头像设置", {
      type: "select", value: modes.some(([mode]) => mode === value) ? value : "none",
      options: modes,
      help: "仅影响正常网页工作台登录后的显示。建议可关闭；必须设置将在头像保存成功前保留提示。不会影响统一登录、目录服务或资源登录。",
    }), "保存头像策略") + "</section>";
}

export function createAvatarPolicyPrompt({ readPolicy, readUser }) {
  let session = null, dialog = null;
  function hide() {
    if (!dialog) return;
    cleanAvatar();
    dialog.close();
    dialog.remove();
    dialog = null;
  }
  function reset() {
    hide();
    session = null;
  }
  function invalidate() {
    if (session) session.policy = null;
  }
  async function show({ user, current, upload, confirmed }) {
    if (!user || user.id == null || user.has_avatar !== false) return;
    if (!session || session.id !== user.id) session = { id: user.id, policy: null, dismissed: false };
    const active = session;
    if (!active.policy) {
      const reading = Promise.resolve().then(readPolicy);
      active.policy = reading;
      reading.catch(() => { if (active.policy === reading) active.policy = null; });
    }
    let settings;
    try { settings = await active.policy; } catch { return; }
    if (!current() || active !== session || dialog) return;
    const mode = settings?.avatar_policy;
    if (!['recommended', 'required'].includes(mode) || (mode === 'recommended' && active.dismissed)) return;
    const required = mode === 'required';
    const element = document.createElement('dialog');
    dialog = element;
    element.className = 'avatar-policy-dialog';
    element.dataset.avatarPolicy = mode;
    element.setAttribute('aria-labelledby', 'avatar-policy-title');
    element.setAttribute('aria-describedby', 'avatar-policy-description');
    element.innerHTML = '<div class="row dialog-head"><h2 id="avatar-policy-title" tabindex="-1">设置个人头像</h2>' +
      (required ? '' : button('avatar-policy-dismiss', '关闭', 'secondary', 'aria-label="关闭头像提示"')) +
      '</div><p id="avatar-policy-description" class="muted">' +
      (required ? '管理员要求在网页工作台设置个人头像。请选择图片并保存成功后继续。' : '管理员建议设置个人头像，便于在资源中心识别你。你也可以稍后在个人设置中完成。') +
      '</p>' + avatarControls.replaceAll('id="avatar-', 'id="policy-avatar-').replaceAll('for="avatar-', 'for="policy-avatar-');
    const dismiss = () => {
      if (required || active !== session || dialog !== element) return;
      active.dismissed = true;
      hide();
    };
    element.querySelector('[data-a="avatar-policy-dismiss"]')?.addEventListener('click', dismiss);
    element.addEventListener('cancel', event => { event.preventDefault(); dismiss(); });
    let backdrop = false;
    const outside = event => {
      const r = element.getBoundingClientRect();
      return event.target === element && (event.clientX < r.left || event.clientX >= r.right || event.clientY < r.top || event.clientY >= r.bottom);
    };
    element.addEventListener('pointerdown', event => { backdrop = event.button === 0 && outside(event); });
    element.addEventListener('click', event => { if (backdrop && outside(event)) dismiss(); backdrop = false; });
    document.body.append(element);
    element.showModal();
    element.querySelector('#avatar-policy-title').focus();
    let fresh;
    wireAvatar(element.querySelector('.avatar-flow'), async blob => {
      await upload(blob);
      if (!current() || active !== session || dialog !== element) throw Error('页面已切换，请在个人设置中确认头像。');
      fresh = await readUser();
      if (!current() || active !== session || dialog !== element || fresh?.id !== active.id || fresh?.has_avatar !== true)
        throw Error('尚未确认头像已保存，请重试。');
    }, () => {
      if (current() && active === session && dialog === element && fresh?.has_avatar === true) {
        hide();
        confirmed(fresh);
      }
    }, 'policy-');
  }
  return { show, hide, reset, invalidate };
}
