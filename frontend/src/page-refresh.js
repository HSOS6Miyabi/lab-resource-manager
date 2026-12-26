// Same-view refresh only. Retain list filters, never editable account/form values.
// A page may temporarily become shorter while its new grids load; keep enough
// layout height to avoid clamping the viewport until those real reads settle.
const components = "lab-data-grid, lab-resource-login-logs";
const scrollables = "#sidebar nav, .workmain, .table-wrap, .table-wrap thead tr, .guard-scroll, [data-scroll-key]";

function componentKey(node) {
  return node.localName + ":" + (node.dataset.kind || "") + ":" + node.hasAttribute("data-admin");
}
function uniqueComponents(root) {
  const result = new Map(), duplicates = new Set();
  for (const node of root.querySelectorAll(components)) {
    const key = componentKey(node);
    if (result.has(key)) duplicates.add(key);
    result.set(key, node);
  }
  for (const key of duplicates) result.delete(key);
  return result;
}
function scrollNodes(root) {
  const nodes = new Map();
  // Within a grid, the table and its mobile sortable header are distinct.
  for (const selector of scrollables.split(", ")) {
    const groups = new Map();
    for (const node of root.querySelectorAll(selector)) {
      const host = node.closest(components);
      const key = selector + ":" + (host ? componentKey(host) : node.id || node.dataset.scrollKey || "");
      const list = groups.get(key) || [];
      list.push(node); groups.set(key, list);
    }
    for (const [key, list] of groups) {
      if (list.length === 1) nodes.set(key, list[0]);
    }
  }
  return nodes;
}
function comparableFocus(node) {
  if (!(node instanceof HTMLElement)) return null;
  const form = node.closest("form[data-f]");
  if (node.id) return ["id", node.id];
  if (node.dataset.a) return ["action", node.dataset.a, node.dataset.id || "",
    node.dataset.type || "", node.dataset.tab || "", node.dataset.enabled || ""];
  if (node.matches("[data-page], [data-next], [data-prev], [data-page-size], [data-jump], [data-go]")) {
    return ["pager", componentKey(node.closest(components) || node), ...["page", "next", "prev", "pageSize", "jump", "go"].map(k => node.dataset[k] ?? null)];
  }
  if (form && node.matches("input:not([type=hidden]),select,textarea,button[type=submit]")) {
    return ["form", form.dataset.f, node.localName, node.getAttribute("name") || "", node.getAttribute("type") || ""];
  }
  if (node.matches(".table-wrap, .refresh-grid, .toggle-filters")) {
    return ["grid", componentKey(node.closest(components) || node), node.className];
  }
  return null;
}
export function pageFocusIntent(root, fallback) {
  const active = document.activeElement;
  const node = active && root.contains(active) ? active : fallback;
  return root.contains(node) ? comparableFocus(node) : null;
}
function focusTarget(root, intent) {
  if (!intent) return null;
  const candidates = [...root.querySelectorAll("button, input, select, textarea, a, [tabindex]")].filter(node =>
    JSON.stringify(comparableFocus(node)) === JSON.stringify(intent) &&
    !node.disabled && !node.closest("[hidden], [inert]") && node.getClientRects().length);
  return candidates.length === 1 ? candidates[0] : null;
}
export function capturePageView(root, fallback, focus = pageFocusIntent(root, fallback)) {
  const scroll = new Map([...scrollNodes(root)].map(([key, node]) =>
    [key, { left: node.scrollLeft, top: node.scrollTop }]));
  const views = new Map([...uniqueComponents(root)].map(([key, node]) => [key, node.capturePageView?.()]));
  const filter = root.querySelector("#list-filter");
  return { x: window.scrollX, y: window.scrollY, height: root.getBoundingClientRect().height,
    scroll, views, focus, listFilter: filter?.value };
}
function restoreScroll(root, snapshot) {
  for (const [key, node] of scrollNodes(root)) {
    const saved = snapshot.scroll.get(key);
    if (saved) node.scrollTo({ left: saved.left, top: saved.top, behavior: "instant" });
  }
  window.scrollTo({ left: snapshot.x, top: snapshot.y, behavior: "instant" });
}
// A grid can also refresh its rows without replacing the page. Capture at
// the actual row update; preserve its inner scroll, and preserve the viewport
// unless a pager action deliberately reveals the beginning of the new page.
export function captureGridScroll(grid, viewport) {
  const x = window.scrollX, y = window.scrollY;
  const nodes = [...grid.querySelectorAll(".table-wrap, .table-wrap thead tr")]
    .map(node => [node, node.scrollLeft, node.scrollTop]);
  return () => {
    if (!grid.isConnected) return;
    for (const [node, left, top] of nodes) {
      if (node.isConnected) node.scrollTo({ left, top, behavior: "instant" });
    }
    if (viewport) window.scrollTo({ left: x, top: y, behavior: "instant" });
  };
}
// Partial updates do not pass through mountPageView. Preserve the viewport
// and any actual ancestor scroller (including a modal) at the mutation itself.
export function capturePartialScroll(node) {
  const x = window.scrollX, y = window.scrollY, ancestors = [];
  for (let parent = node.parentElement; parent && parent !== document.body && parent !== document.documentElement; parent = parent.parentElement) {
    if (parent.scrollTop || parent.scrollLeft || parent.scrollHeight > parent.clientHeight || parent.scrollWidth > parent.clientWidth)
      ancestors.push([parent, parent.scrollLeft, parent.scrollTop]);
  }
  return () => {
    for (const [parent, left, top] of ancestors)
      if (parent.isConnected) parent.scrollTo({ left, top, behavior: "instant" });
    window.scrollTo({ left: x, top: y, behavior: "instant" });
  };
}
export function replacePolicyPanel(panel, markup, selector, focusBeforeSubmit) {
  if (!panel?.isConnected || !panel.matches(selector)) return;
  const template = document.createElement("template");
  template.innerHTML = markup;
  const sections = template.content.querySelectorAll(selector);
  if (sections.length !== 1 || sections[0].tagName !== panel.tagName) return;
  const next = sections[0], dialog = panel.closest("dialog");
  const active = document.activeElement;
  const displaced = panel.contains(active) || ((active === document.body || active === dialog) && panel.contains(focusBeforeSubmit));
  const intent = displaced ? pageFocusIntent(panel, focusBeforeSubmit) : null;
  const restoreScroll = capturePartialScroll(panel);
  // Panel factories also render a leading divider on initial mount. Replace
  // only their section; inserting that divider again would accumulate drift.
  panel.replaceWith(next);
  if (displaced) {
    const target = focusTarget(next, intent) || next.querySelector("h3");
    if (target?.tagName === "H3") target.tabIndex = -1;
    target?.focus({ preventScroll: true });
  }
  restoreScroll();
}
export function mountPageView(root, markup, snapshot) {
  const previousMin = root.style.minHeight;
  if (snapshot) root.style.minHeight = Math.max(root.getBoundingClientRect().height, snapshot.height) + "px";
  try {
    const template = document.createElement("template");
    template.innerHTML = markup;
    if (snapshot) for (const [key, node] of uniqueComponents(template.content)) {
      if (snapshot.views.has(key)) node.initialPageView = snapshot.views.get(key);
    }
    root.replaceChildren(template.content);
    if (snapshot) restoreScroll(root, snapshot);
  } catch (error) {
    root.style.minHeight = previousMin;
    throw error;
  }
  let cancelled = false, cleaned = false, interrupted = false, holdLayout = false;
  const signal = new AbortController();
  const interrupt = event => {
    if (event.type !== "pointermove" || event.buttons) interrupted = true;
  };
  if (snapshot) for (const event of ["wheel", "touchstart", "touchmove", "pointerdown", "pointermove", "keydown"]) {
    window.addEventListener(event, interrupt, { capture: true, passive: true, signal: signal.signal });
  }
  function cleanup() {
    if (cleaned) return;
    cleaned = true;
    signal.abort();
    if (snapshot) root.style.minHeight = previousMin;
  }
  return {
    ready: [...uniqueComponents(root).values()].map(node => node.initialPageReady).filter(Boolean),
    cancel(options = {}) {
      cancelled = true;
      holdLayout = options.holdLayout === true;
      signal.abort();
      if (!holdLayout) cleanup();
    },
    async finish(promises, current) {
      try { await Promise.allSettled(promises); }
      finally {
        if (!holdLayout) cleanup();
        if (!cancelled && current() && snapshot && !interrupted) {
          // Only restore displaced focus, never steal a deliberate new target.
          if ([document.body, root.querySelector("#main")].includes(document.activeElement)) {
            (focusTarget(root, snapshot.focus) || root.querySelector("#main"))?.focus({ preventScroll: true });
          }
          // Focus handlers may reveal a sortable header; restore coordinates last.
          restoreScroll(root, snapshot);
        }
      }
    },
  };
}
