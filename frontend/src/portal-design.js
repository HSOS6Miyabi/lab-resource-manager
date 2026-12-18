// Lightweight vector artwork. Motion is declarative; no JavaScript render loop.
import { brand, esc } from "./ui.js";

function sphereSegment(meridian, fixed) {
  const points = [];
  let pen = false;
  for (let j = 0; j <= 150; j++) {
    const angle = (j / 150) * (meridian ? Math.PI : 2 * Math.PI) - (meridian ? Math.PI / 2 : Math.PI);
    const lat = meridian ? angle : fixed, lon = meridian ? fixed : angle;
    const x = Math.cos(lat) * Math.sin(lon), y = Math.sin(lat), z = Math.cos(lat) * Math.cos(lon);
    const yb = y * .93 - z * .368, zb = y * .368 + z * .93;
    if (zb < -.003) { pen = false; continue; }
    points.push((pen ? 'L' : 'M') + (180 + 87 * x).toFixed(1) + ',' + (117 - 87 * yb).toFixed(1));
    pen = true;
  }
  return points.join('');
}

const mesh = [...Array(18)].map((_, i) => sphereSegment(true, i * Math.PI / 9)).concat(
  [...Array(9)].map((_, i) => sphereSegment(false, (i - 4) * Math.PI / 11))
).join('');
const globe = `<svg class="orbital-map" viewBox="0 0 360 238" aria-hidden="true" focusable="false" fill="none">
<g class="map-cross" stroke="currentColor"><path d="M16 18h12m-6-6v12m304-6h12m-6-6v12M16 217h12m-6-6v12m304-6h12m-6-6v12"/></g>
<circle cx="180" cy="117" r="87" class="planet-face"/><g transform="rotate(-20 180 117)" class="planet-grid"><path d="${mesh}"/><circle cx="180" cy="117" r="87"/></g>
<g class="orbit-arc" transform="rotate(-23 180 117)"><ellipse cx="180" cy="117" rx="142" ry="48"/><circle cx="38" cy="117" r="4"/><circle cx="322" cy="117" r="3"/></g>
<g class="orbit-secondary" transform="rotate(31 180 117)"><ellipse cx="180" cy="117" rx="120" ry="58" stroke-dasharray="3 7"/></g>
<g class="signals" fill="currentColor"><circle cx="145" cy="80" r="3"/><circle cx="224" cy="162" r="2.5"/><circle cx="195" cy="128" r="2.5"/></g></svg>`;

const satellite = `<g class="login-satellite" transform="rotate(-23 180 117)">
<g data-login-satellite>
  <circle r="12" class="satellite-halo"/><circle r="4.5" class="satellite-core"/>
  <animateMotion path="M322 117 A142 48 0 0 1 38 117 A142 48 0 0 1 322 117" dur="7s" repeatCount="indefinite"/>
</g></g>`;

export function portalAuthShell(body) {
  const login = body.includes('data-f="login"');
  return `<main class="portal-public portal-gateway" id="main" tabindex="-1">
<section class="portal-intro" aria-label="实验室门户">
<div class="portal-mast">${brand}<span class="portal-endmark" aria-hidden="true">RESEARCH ACCESS</span></div>
<div class="portal-figure" aria-hidden="true">${login ? globe.replace("</svg>", satellite + "</svg>") : globe}</div>
<div class="portal-intro-copy"><span class="portal-kicker"><b></b> LAB RESOURCE NETWORK</span>
<h2>连接实验室，<br><span>从这里开始。</span></h2><p>访问获授权的服务器和研究应用。</p></div>
<span class="figure-caption" aria-hidden="true">FIG. 01 &nbsp; / &nbsp; ACCESS NETWORK</span>
</section><section class="portal-form-panel"><div class="portal-mobile-mast">${brand}<span aria-hidden="true" class="mobile-motif">${login ? '<i class="mobile-satellite"></i>' : ""}</span></div><div class="auth-card portal-auth-card">${body}</div></section></main>`;
}

export function portalLanding(manager, action = '') {
 const [key,title,description] = manager ?
 ['ADMIN CONSOLE','申请审批','审核成员的账号与延期申请。你可以按条件筛选，再逐项核对申请资料。'] :
 ['PERSONAL WORKSPACE','我的资源','查看你获准使用的实验室服务器、应用与连接说明。'];
 return `<header class="portal-landing"><div class="portal-landing-copy"><span class="portal-kicker"><b></b> ${key}</span>
<h1>${esc(title)}</h1><p>${esc(description)}</p>${action ? '<div class="portal-landing-actions">'+ action +'</div>' : ''}</div><div class="landing-art" aria-hidden="true">${globe}</div></header>`;
}
