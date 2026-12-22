import { icon } from "./ui.js";

const sizes = [10, 20, 25, 50, 100, 200];
const storageKey = "labspace.pageSize";

export function pageSize() {
  try {
    const value = Number(localStorage.getItem(storageKey));
    if (sizes.includes(value)) return value;
  } catch {
    // Storage may be unavailable in a restricted browser.
  }
  return 25;
}

export function pageNumbers(page, pages) {
  if (pages <= 7) return Array.from({ length: pages }, (_, i) => i + 1);
  if (page <= 4) return [1, 2, 3, 4, 5, null, pages];
  if (page >= pages - 3)
    return [1, null, pages - 4, pages - 3, pages - 2, pages - 1, pages];
  return [1, null, page - 1, page, page + 1, null, pages];
}

export function pager(label) {
  return `<nav class="grid-pager" aria-label="${label}" hidden>
    <label class="page-size">每页<select data-page-size aria-label="每页显示条数">${sizes.map((n) => `<option value="${n}">${n} 条</option>`).join("")}</select></label>
    <div class="page-links">
      <button type="button" class="secondary" data-prev data-step="-1" aria-label="上一页" title="上一页">${icon("right", 16)}</button>
      <span class="page-numbers"></span>
      <span class="page-n" aria-live="polite"></span>
      <button type="button" class="secondary" data-next data-step="1" aria-label="下一页" title="下一页">${icon("right", 16)}</button>
    </div>
    <div class="page-jump"><label>跳至<input data-jump type="text" inputmode="numeric" autocomplete="off" aria-label="目标页码" maxlength="10">页</label>
    <button type="button" class="secondary" data-go>跳转</button></div>
  </nav>`;
}

// Log views disable their pager during an asynchronous fetch. Browsers can
// drop focus as soon as it becomes inert, before updatePager runs.
export function captureLogPagerFocus(nav) {
  const active = document.activeElement;
  if (!nav.contains(active)) return null;
  return active.matches("[data-page]") ? "number" :
    active.matches("[data-next]") ? "next" :
    active.matches("[data-prev]") ? "prev" :
    active.matches("[data-page-size]") ? "size" :
    active.matches("[data-jump]") ? "jump" :
    active.matches("[data-go]") ? "go" : null;
}

export function restoreLogPagerFocus(nav, previous) {
  if (!previous || document.activeElement !== document.body || nav.hidden) return;
  const selectors = {
    number: ['[aria-current="page"]', "[data-next]", "[data-prev]"],
    next: ["[data-next]", "[data-prev]", '[aria-current="page"]'],
    prev: ["[data-prev]", "[data-next]", '[aria-current="page"]'],
    size: [],
    jump: ["[data-jump]"],
    go: ["[data-go]"],
  };
  for (const selector of [...selectors[previous], "[data-page-size]"]) {
    const target = nav.querySelector(selector);
    if (target && !target.disabled && !target.closest("[hidden]") && target.getClientRects().length) {
      target.focus();
      return;
    }
  }
}

export function updatePager(host, page, pages, size, change) {
  const nav = host.querySelector(".grid-pager");
  const get = (selector) => nav.querySelector(selector);
  const sizeInput = get("[data-page-size]");
  const jump = get("[data-jump]");
  nav.hidden = false;
  get(".page-links").hidden = get(".page-jump").hidden = pages <= 1;
  sizeInput.value = String(size);
  get("[data-prev]").disabled = page <= 1;
  get("[data-next]").disabled = page >= pages;
  get(".page-n").textContent = page + " / " + pages;
  jump.placeholder = String(page);
  jump.value = "";
  jump.title = "输入 1 至 " + pages + " 的页码";
  const numbers = get(".page-numbers");
  const focused = numbers.contains(document.activeElement);
  numbers.innerHTML = pageNumbers(page, pages)
    .map((n) =>
      n === null
        ? '<span aria-hidden="true">…</span>'
        : `<button type="button" data-page="${n}" aria-label="第 ${n} 页" ${n === page ? 'aria-current="page"' : ""}>${n}</button>`,
    )
    .join("");
  if (focused) get('[aria-current="page"]').focus({ preventScroll: true });

  function go(value) {
    const next = Math.max(1, Math.min(pages, value));
    if (Number.isSafeInteger(next) && next !== page) change(next, size);
  }
  function submit() {
    const value = jump.value.trim();
    if (!/^\d+$/.test(value)) {
      jump.setCustomValidity("请输入整数页码");
      jump.reportValidity();
      jump.setCustomValidity("");
      return;
    }
    jump.value = "";
    go(Number(value));
  }
  sizeInput.onchange = () => {
    const value = Number(sizeInput.value);
    if (!sizes.includes(value)) return;
    try {
      localStorage.setItem(storageKey, String(value));
    } catch {
      // The current view still honors the selection.
    }
    change(1, value);
  };
  nav.onclick = (e) => {
    const b = e.target.closest("button");
    if (!b || b.disabled) return;
    if (b.hasAttribute("data-go")) submit();
    else if (b.dataset.page) go(Number(b.dataset.page));
    else if (b.dataset.step) go(page + Number(b.dataset.step));
  };
  jump.onkeydown = (e) => {
    if (e.key === "Enter" && !e.isComposing) {
      e.preventDefault();
      e.stopPropagation();
      submit();
    }
  };
}
