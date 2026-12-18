// The proxy serves index.html at the canonical directory URL including its slash.
// Derive from the real browsing location, never URL parameters or supplied headers.
export function appLocation(href = globalThis.location.href) {
  const page = new URL(href);
  if (
    !["https:", "http:"].includes(page.protocol) ||
    page.username ||
    page.password
  ) {
    throw new Error("不支持这个门户地址。");
  }
  const u = new URL(".", page);
  // new URL(".", page) preserves an existing slash-terminated nested base;
  // it also removes index.html, search parameters and private hash routes.
  return u;
}

export function apiUrl(path, href) {
  if (
    typeof path !== "string" ||
    !path.startsWith("/") ||
    path.startsWith("//") ||
    /[\\#]/.test(path)
  ) {
    throw new Error("无效的门户接口路径。");
  }
  const base = appLocation(href);
  const api = new URL("api/v1/", base);
  const target = new URL(api.pathname + path.slice(1), api.origin);
  if (
    target.origin !== api.origin ||
    !target.pathname.startsWith(api.pathname)
  ) {
    throw new Error("门户接口超出了站点路径。");
  }
  return target.pathname + target.search;
}

// Approval links contain one capability. Use only its valid invitation fragment
// and the active site's base. Never apply this to links supplied by resources or
// identity providers: those are their own intentional destinations.
export function invitationUrl(raw, href) {
  const home = appLocation(href);
  const issued = new URL(raw, home);
  if (
    !["https:", "http:"].includes(issued.protocol) ||
    issued.username ||
    issued.password ||
    issued.search ||
    !/^#apply=[0-9a-f]{64}$/.test(issued.hash)
  ) {
    throw new Error("邀请已创建，但服务器未返回可用链接。请撤销后重新生成。");
  }
  home.hash = issued.hash;
  return home;
}
