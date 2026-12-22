import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { test } from "node:test";

// Run the actual frontend modules with a minimal DOM and a synthetic,
// read-only response fixture. No live address or third-party data is used.
const css = registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.endsWith(".css"))
      return { url: "data:text/javascript,export%20{}", shortCircuit: true };
    return nextResolve(specifier, context);
  },
});
globalThis.HTMLElement = class {
  setAttribute() {}
};
const { reviewDialog, rejectDialog, invalidateDialogIntent } =
  await import("../src/admin.js");
const { GrantPicker } = await import("../src/grant-picker.js");
const { captureLogPagerFocus, restoreLogPagerFocus } =
  await import('../src/pagination.js');
css.deregister();

const response = (data) =>
  new Response(JSON.stringify(data), { headers: { "Content-Type": "application/json" } });

function fakePage() {
  const dialog = {
    open: false, innerHTML: "",
    classList: { remove() {}, contains: () => false },
    querySelector: selector => selector === ".dialog-head" ? { append() {}, lastElementChild: {} } : null,
    querySelectorAll(selector) {
      if (selector === "[data-resource-secret]") return [];
      throw Error("fixture does not recognize " + selector);
    },
    showModal() { this.open = true; },
  };
  const rows = [11, 12].map((id) => ({
    id, status: "pending", kind: "new", snapshot: { real_name: "合成申请 " + id },
  }));
  globalThis.location = new URL("http://127.0.0.1/#/admin/applications");
  globalThis.document = {
    createElement: () => ({ append() {}, setAttribute() {} }),
    querySelector(selector) {
      if (selector === "#modal") return dialog;
      if (selector === "lab-data-grid") return { rows };
      throw Error("fixture does not recognize " + selector);
    },
  };
  const pending = new Map();
  globalThis.fetch = (path) => new Promise((resolve) => pending.set(path, resolve));
  return {
    dialog,
    resolve(id) {
      const send = pending.get("/api/v1/admin/applications/" + id + "/defaults");
      assert.ok(send, "review must request that record's defaults");
      send(response({ username: "synthetic_case_" + id, password: "synthetic-fixture-only" }));
    },
  };
}

test("delayed approval defaults do not open on the next hash before its event", async () => {
  const t = fakePage();
  const pending = reviewDialog(11);
  globalThis.location.hash = "#/admin/users";
  t.resolve(11);
  await pending;
  assert.equal(t.dialog.open, false);
  assert.equal(t.dialog.innerHTML, "");
});

test("same-route confirmation is not replaced by delayed approval defaults", async () => {
  const t = fakePage();
  const pending = reviewDialog(11);
  rejectDialog(12);
  const confirmation = t.dialog.innerHTML;
  assert.match(confirmation, /拒绝申请/);
  t.resolve(11);
  await pending;
  assert.equal(t.dialog.innerHTML, confirmation);
  assert.doesNotMatch(t.dialog.innerHTML, /synthetic_case_11/);
});

test("reversed responses never overwrite the newer approval", async () => {
  const t = fakePage();
  const earlier = reviewDialog(11);
  const latest = reviewDialog(12);
  t.resolve(12);
  await latest;
  assert.match(t.dialog.innerHTML, /synthetic_case_12/);
  t.resolve(11);
  await earlier;
  assert.match(t.dialog.innerHTML, /synthetic_case_12/);
  assert.doesNotMatch(t.dialog.innerHTML, /synthetic_case_11/);
});

test("explicit cancellation invalidates even same-route pending work", async () => {
  const t = fakePage();
  const pending = reviewDialog(11);
  invalidateDialogIntent();
  t.resolve(11);
  await pending;
  assert.equal(t.dialog.open, false);
});

function fakePicker({ page = 1, groupGrant = false, name = "resource_ids" } = {}) {
  const el = new GrantPicker();
  const nodes = new Map();
  Object.assign(el, {
    dataset: groupGrant ? { departmentList: "2,3" } : { departmentId: "2" },
    seq: 0, page, term: "", groupGrant, isConnected: true, reviewSelection: false,
    nameKey: name, selected: new Set(["999"]), visible: new Set(),
    kind: name === "resource_ids" ? ["resources", "资源", "name"] : ["groups", "用户组", "name"],
    querySelector(selector) {
      if (!nodes.has(selector)) nodes.set(selector, { parentElement: {} });
      return nodes.get(selector);
    },
  });
  return el;
}

test("authorization sees the active row on the first page, not after 25 disabled rows", async () => {
  const disabled = Array.from({ length: 25 }, (_, i) => ({
    id: i + 1, name: "归档 " + i, active: false,
  }));
  const active = { id: 26, name: "活跃资源", active: true };
  const requests = [];
  globalThis.fetch = async (path) => {
    const url = new URL(path, globalThis.location);
    requests.push(url);
    const q = url.searchParams;
    const filtered = q.get("filter.active") === "true" ? [active] : [...disabled, active];
    const page = Number(q.get("page")), size = Number(q.get("page_size"));
    return response({ items: filtered.slice((page - 1) * size, page * size),
                      total: filtered.length, page, page_size: size });
  };
  const el = fakePicker();
  await el.reload();
  assert.equal(requests[0].searchParams.get("filter.active"), "true");
  assert.equal(requests[0].searchParams.get("filter.department_id"), "2");
  assert.match(el.querySelector("[data-options]").innerHTML, /活跃资源/);
  assert.doesNotMatch(el.querySelector("[data-options]").innerHTML, /归档/);
  assert.match(el.querySelector("[data-hidden]").innerHTML, /999/);
  assert.equal(el.querySelector("[data-next]").disabled, true);
});

test("a formerly valid page is clamped when the filtered result shrinks", async () => {
  const seen = [];
  globalThis.fetch = async (path) => {
    const q = new URL(path, globalThis.location).searchParams;
    const page = Number(q.get("page"));
    seen.push(page);
    const items = page === 1 ? [{ id: 26, name: "仅剩的活跃资源", active: true }] : [];
    return response({ items, total: 1, page, page_size: 25 });
  };
  const el = fakePicker({ page: 3, groupGrant: true });
  el.selectedNames = new Map();
  await el.reload();
  assert.deepEqual(seen, [3, 1]);
  assert.match(el.querySelector("[data-options]").innerHTML, /仅剩的活跃资源/);
});

test("non-resource pickers keep their existing query contract", async () => {
  const paths = [];
  globalThis.fetch = async (path) => {
    paths.push(new URL(path, globalThis.location));
    return response({ items: [], total: 0, page: 1, page_size: 25 });
  };
  await fakePicker({ name: "group_ids" }).reload();
  assert.equal(paths[0].pathname, "/api/v1/admin/groups");
  assert.equal(paths[0].searchParams.has("filter.active"), false);
});

test("an asynchronous log pager restores keyboard controls without stealing focus", () => {
  const originalDocument = globalThis.document;
  const body = {};
  let current;
  const handle = (selector, hidden = false) => ({
    disabled: false,
    matches: (value) => value === selector,
    closest: (value) => value === "[hidden]" && hidden ? {} : null,
    getClientRects: () => [{}],
    focus() { current = this; },
  });
  const size = handle("[data-page-size]");
  const jump = handle("[data-jump]");
  const go = handle("[data-go]");
  const outside = handle("#outside");
  const controls = new Map([["[data-page-size]", size], ["[data-jump]", jump], ["[data-go]", go]]);
  const nav = {
    hidden: false,
    contains: (node) => [...controls.values()].includes(node),
    querySelector: (selector) => controls.get(selector) || null,
  };
  globalThis.document = { body, get activeElement() { return current; } };
  try {
    for (const [control, key] of [[size, "size"], [jump, "jump"], [go, "go"]]) {
      current = control;
      const saved = captureLogPagerFocus(nav);
      assert.equal(saved, key);
      current = body;
      restoreLogPagerFocus(nav, saved);
      assert.equal(current, control);
    }
    for (const [selector, key] of [["[data-jump]", "jump"], ["[data-go]", "go"]]) {
      controls.set(selector, handle(selector, true));
      current = body;
      restoreLogPagerFocus(nav, key);
      assert.equal(current, size);
    }
    current = outside;
    restoreLogPagerFocus(nav, "size");
    assert.equal(current, outside);
    assert.equal(captureLogPagerFocus(nav), null);
    nav.hidden = true;
    current = body;
    restoreLogPagerFocus(nav, "jump");
    assert.equal(current, body);
  } finally {
    globalThis.document = originalDocument;
  }
});
