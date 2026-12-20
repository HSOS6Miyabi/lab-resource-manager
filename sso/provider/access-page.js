import { randomUUID } from "node:crypto";

const reasons = {
  access: ["暂无访问权限", "当前账号无法登录此应用。请联系管理员核对应用授权和账号绑定。"],
  email: ["需要补充邮箱", "此应用需要邮箱才能登录。请在个人设置中确认邮箱已验证。若仍无法登录，请联系管理员检查邮箱共享设置。"],
  config: ["应用配置已变更", "请返回应用重新发起登录。若仍无法登录，请联系管理员检查单点登录配置。"],
  identity: ["登录账号不一致", "登录过程中使用了不同的账号。请确认当前账号后，返回应用重新登录。"],
};

const artwork = `<svg class="art" aria-hidden="true" viewBox="0 0 360 360" fill="none">
<defs>
  <linearGradient id="body" x2=".8" y2="1"><stop stop-color="#2cc9bc"/><stop offset="1" stop-color="#08669a"/></linearGradient>
  <linearGradient id="metal" x1="0" y1="0" x2=".8" y2="1"><stop stop-color="#b5e7f7"/><stop offset=".4" stop-color="white"/><stop offset="1" stop-color="#74b0da"/></linearGradient>
  <filter id="depth" x="-70%" y="-70%" width="240%" height="260%"><feDropShadow dx="0" dy="12" stdDeviation="12" flood-color="#2b689b" flood-opacity=".21"/></filter>
</defs>
<circle cx="180" cy="180" r="146" stroke="#97bedc" stroke-dasharray="3 6"/>
<circle cx="180" cy="180" r="119" fill="#d4eff9" stroke="white" stroke-width="2"/>
<circle cx="180" cy="180" r="94" fill="#c2e7f4"/>
<ellipse cx="180" cy="180" rx="171" ry="63" transform="rotate(-30 180 180)" stroke="#77b8d2"/>
<g filter="url(#depth)" transform="rotate(-8 180 180)">
  <path d="M138 166v-32a42 42 0 0 1 84 0v32" stroke="#5489ad" stroke-width="21"/>
  <path d="M138 163v-32a42 42 0 0 1 84 0v32" stroke="url(#metal)" stroke-width="17"/>
  <rect x="110" y="145" width="140" height="110" rx="28" fill="#09547c"/>
  <rect x="110" y="139" width="140" height="110" rx="28" fill="url(#body)" stroke="#49d4cd" stroke-width="2"/>
  <path d="M120 165q2-17 20-17h78" stroke="#fff" stroke-opacity=".55" stroke-width="3" stroke-linecap="round"/>
  <path d="M173 196a14 14 0 1 1 14 0l4 19a4 4 0 0 1-4 5h-14a4 4 0 0 1-4-5Z" fill="white"/>
</g>
<g stroke="#16769a" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round">
  <g transform="translate(49 73) rotate(-10 24 24)"><rect width="48" height="48" rx="14" fill="white" stroke="none" filter="url(#depth)"/>
  <rect x="12" y="13" width="24" height="16" rx="3"/><path d="M24 29v6m-7 0h14"/></g>
  <g transform="translate(263 234) rotate(10 25 25)"><rect width="50" height="50" rx="15" fill="white" stroke="none" filter="url(#depth)"/>
  <path d="M14 14h8v8h-8zm14 0h8v8h-8zM14 28h8v8h-8zm14 0h8v8h-8z"/></g>
</g>
<circle cx="78" cy="284" r="6" fill="#248cb6"/><circle cx="281" cy="75" r="6" fill="#22b8a9"/>
<path d="M291 136h18m-9-9v18M92 223H78m7-7v14" stroke="#279ab1" stroke-width="3" stroke-linecap="round"/>
</svg>`;

export function denied(res, reason = "access") {
  const [title, message] = reasons[reason];
  const nonce = randomUUID();
  return res.status(403).set("Content-Security-Policy",
    `default-src 'none'; style-src 'nonce-${nonce}'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`)
    .type("html").send(`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title} · 实验室资源中心</title>
<style nonce="${nonce}">
*{box-sizing:border-box}
body{margin:0;min-height:100svh;display:grid;place-items:center;padding:24px;color:#142d47;background:radial-gradient(ellipse at 15% 5%,#e0f6f6,transparent 55%),linear-gradient(135deg,#f7fafc,#e6edfc);font:16px/1.75 system-ui,"Microsoft YaHei",sans-serif}
main{width:min(100%,920px);display:grid;grid-template-columns:1.2fr 1fr;border-radius:28px;background:white;box-shadow:0 24px 76px #264a7a1a,0 3px 12px #264a7a08;overflow:hidden;border:1px solid #fff}
section{padding:clamp(32px,5vw,60px)}
header,.actions,a,small{display:flex;align-items:center;gap:10px}
header{font-weight:700;font-size:15px}
header svg{background:#dcf3f6;border-radius:11px;padding:7px;color:#09647a}
small{margin-top:48px;color:#176883;letter-spacing:.11em;font-weight:700;font-size:13px}
small:before{content:"";width:26px;height:2px;background:#2aa3a5}
h1{font-size:clamp(30px,4vw,42px);line-height:1.3;margin:10px 0 16px;letter-spacing:-.03em}
p{color:#4f657a;margin:0 0 32px}
.actions{flex-wrap:wrap;gap:12px}
a{font-weight:600;text-decoration:none;color:#18576b;border-radius:11px;padding:11px 16px;font-size:15px;justify-content:center;border:1px solid #c8dbe5}
a:first-child{background:#09657b;color:white;border-color:transparent}
a:hover{background:#eaf6fa}a:first-child:hover{background:#054f66}a:focus-visible{outline:3px solid #308acf;outline-offset:3px}
aside{display:grid;place-items:center;background:radial-gradient(#85b3d33d .8px,transparent .9px) 0 0/16px 16px,linear-gradient(145deg,#e4faf7,#dce9ff);margin:12px;border-radius:20px}
.art{width:min(100%,390px)}
@media(max-width:740px){body{padding:14px}main{display:flex;flex-direction:column;max-width:480px;border-radius:22px}aside{order:-1;margin:9px;border-radius:16px}.art{width:clamp(126px,39vw,184px)}section{padding:18px 24px 30px}small{margin-top:22px}p{font-size:15px;margin-bottom:24px}.actions{gap:8px}a{font-size:14px;padding:10px 12px}}
@media(max-width:370px){a{width:100%}}
</style></head><body><main><section>
<header><svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 3h6m-5 0v7L4 19q-1 2 2 2h12q3 0 2-2l-6-9V3M7 15h10"/></svg>实验室资源中心</header>
<small>HTTP 403</small><h1>${title}</h1><p>${message}</p>
<div class="actions"><a href="/#/apps">查看我的应用<svg width="17" height="17" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M2 10h15m-6-6 6 6-6 6"/></svg></a><a href="/#/profile">个人设置</a></div>
</section><aside>${artwork}</aside></main></body></html>`);
}
