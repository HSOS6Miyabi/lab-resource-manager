import { esc } from "./ui.js";

function pair(first, second, raw) {
  return '<span class="log-origin" title="' + esc(raw || first) + '">' +
    '<span>' + esc(first) + '</span>' +
    (second ? '<small>' + esc(second) + '</small>' : '') + '</span>';
}

export function ipCell(ip, row) {
  if (!ip) return "未记录";
  const attribution = row.region && !["本机", "内网", "未知地区"].includes(row.region)
    ? '<a class="geo-credit" href="https://db-ip.com/" target="_blank" rel="noreferrer">DB-IP</a>' : "";
  return pair(ip, row.region || "未知地区", ip).replace("</small>", attribution + "</small>");
}

export function clientCell(value, row) {
  const isPam = row.source === "pam" || row.action?.startsWith("host.");
  const service = isPam && value?.startsWith("PAM/") ? value.slice(4) :
    !value && isPam ? row.service : null;
  if (service) {
    const label = /^(sshd|ssh|sshd-session)$/.test(service) ? "SSH" :
      /^(login|console|agetty|gdm-password|sddm|lightdm)$/.test(service) ? "控制台" : "PAM";
    return pair(label, service, "PAM/" + service);
  }
  if (!value) return "未记录";
  const os = /Android/.test(value) ? "Android" : /iPhone|iPad/.test(value) ? "iOS" :
    /Windows/.test(value) ? "Windows" : /Macintosh/.test(value) ? "macOS" :
    /CrOS/.test(value) ? "ChromeOS" : /Linux/.test(value) ? "Linux" : "";
  for (const [token, name] of [["Edg(?:A|iOS)?","Edge"],["OPR","Opera"],["Firefox|FxiOS","Firefox"],
    ["Chrome|CriOS","Chrome"],["Version","Safari"]]) {
    const version = value.match(new RegExp("(?:" + token + ")/([0-9]+)"));
    if (version) return pair(name + " " + version[1], os, value);
  }
  return pair(value.split(" ")[0] || value, os, value);
}
