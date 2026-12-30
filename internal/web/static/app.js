"use strict";

const token = new URLSearchParams(location.search).get("t") || "";
const $ = (id) => document.getElementById(id);

const ICONS = {
  chevron: "M9 6l6 6-6 6",
  folder: "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z",
  file: "M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8zM14 3v5h5",
  disk: "M3 12h18M5 5h14l2 7v5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-5zM7 15.5h.01",
  broom: "M20 4l-8.5 8.5M6.5 11.5l6 6M4 20c0-4 1.5-7 4.5-8.5l4 4C11 18.5 8 20 4 20zM8 20l1.5-2.5",
};

function icon(name) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
  p.setAttribute("d", ICONS[name]);
  svg.append(p);
  return svg;
}

// el("div", "class", child, "text", ...)
function el(tag, cls, ...children) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  e.append(...children.filter((c) => c !== null && c !== undefined));
  return e;
}

function size(n) {
  if (n < 0) return "-" + size(-n);
  if (n < 1024) return n + " B";
  const units = ["KB", "MB", "GB", "TB"];
  let v = n / 1024, i = 0;
  while (v >= 1024 && i < 3) { v /= 1024; i++; }
  return v.toFixed(1) + " " + units[i];
}

const count = (n) => n.toLocaleString("vi-VN");
const date = (s) => (s > 0 ? new Date(s * 1000).toLocaleDateString("vi-VN") : "");
const safetyClass = { "an toàn": "s-ok", "tải lại được": "s-re", "MẤT DỮ LIỆU": "s-loss", "gián đoạn": "s-disrupt" };

function showError(message) {
  $("error").textContent = message;
  $("error").hidden = !message;
}

let elevating = false;

async function api(method, path, body) {
  const headers = { "X-Disksweep-Token": token };
  if (body) headers["Content-Type"] = "application/json";
  const res = await fetch(path, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const text = await res.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch (e) {
    if (res.ok) throw new Error("phản hồi không phải JSON: " + text, { cause: e });
  }
  if (!res.ok) throw new Error(`HTTP ${res.status}: ${data?.error || text}`);
  return data;
}

// Reports a failed action on the page instead of losing it in the console.
function guard(f) {
  return async (...args) => {
    try {
      await f(...args);
    } catch (e) {
      console.error(e);
      showError(e.message);
    }
  };
}

let state = null;
let lists = { smart: [], big: [] };
const picked = new Map(); // id -> {size, path}
const nodes = new Map(); // path -> {data, children, open, loading}
let focused = null; // row key
let visible = []; // rows of the tree as drawn

/* ---------- selection ---------- */

const windows = () => (state?.drives[0]?.root || "").includes(":");
const norm = (p) => (windows() ? p.toLowerCase() : p);

function inside(path, dir) {
  const p = norm(path), d = norm(dir).replace(/[\\/]+$/, "");
  return p.length > d.length && p.startsWith(d) && (p[d.length] === "\\" || p[d.length] === "/");
}

function coveredBy(id, path) {
  if (!path) return false;
  for (const [other, v] of picked) {
    if (other !== id && other.startsWith("dir:") && inside(path, v.path)) return true;
  }
  return false;
}

const pathOf = (id) => (id.startsWith("dir:") ? id.slice(4) : id.startsWith("file:") ? id.slice(5) : "");

function toggle(id, bytes) {
  if (picked.has(id)) picked.delete(id);
  else picked.set(id, { size: bytes, path: pathOf(id) });
  renderAll();
}

function renderAll() {
  renderPicked();
  renderSmart();
  renderTree();
}

function renderPicked() {
  let total = 0, n = 0;
  for (const [id, v] of picked) {
    if (coveredBy(id, v.path)) continue;
    total += v.size;
    n++;
  }
  $("picked").textContent = n ? `Đã chọn ${n} mục, tổng ${size(total)}` : "Chưa chọn mục nào";
  // Ticked entries come from finished scans, so deleting need not wait for the rest.
  $("delete").disabled = !n || !state || state.executing;
  $("clear").disabled = !picked.size;
}

function checkbox(id, bytes, protectedReason, path) {
  const box = el("input");
  box.type = "checkbox";
  box.tabIndex = -1;
  const covered = coveredBy(id, path);
  box.checked = covered || picked.has(id);
  box.disabled = covered || Boolean(protectedReason);
  if (protectedReason) box.title = "Được bảo vệ: " + protectedReason;
  box.addEventListener("click", (e) => e.stopPropagation());
  box.addEventListener("change", () => toggle(id, bytes));
  return box;
}

/* ---------- drives ---------- */

// Level of a drive by its free share: yellow from 80% used, red from 90% (user feedback 2026-12-30).
const freeLevel = (freePct) => (freePct <= 10 ? "bad" : freePct <= 20 ? "warn" : "good");

/**
 * Drive cards: meter of used space coloured by the free share, and only "free / total".
 * Why: the user only cares how much is free; scan counters are shown while a drive is still being scanned.
 */
function renderDrives() {
  $("drives").replaceChildren(...state.drives.map((d) => {
    const used = d.total - d.free;
    const percent = d.total ? (used * 100) / d.total : 0;
    const bar = el("i");
    bar.style.width = percent + "%";
    const progress = state.noScan || d.done ? null
      : el("div", "muted", `đang quét: ${count(d.files)} tệp, ${size(d.bytes)}, ${(d.elapsedMs / 1000).toFixed(0)} giây`);
    const free = d.total ? (d.free * 100) / d.total : 100;
    return el("div", "card",
      el("div", "title", icon("disk"), d.root),
      el("div", "meter " + (d.diskError ? "" : freeLevel(free)), bar),
      el("div", "", d.diskError ? el("span", "err", d.diskError)
        : el("span", "", "Trống ", el("b", "free " + freeLevel(free), size(d.free)), " / " + size(d.total))),
      progress,
      d.error ? el("div", "err", d.error) : null);
  }));
}

/* ---------- tree ---------- */

const childPath = (dir, name) => dir.replace(/[\\/]+$/, "") + (windows() ? "\\" : "/") + name;

async function load(path) {
  let node = nodes.get(path);
  if (!node) nodes.set(path, (node = { open: false }));
  if (node.loading) return;
  node.loading = true;
  try {
    const data = await api("GET", "/api/tree?path=" + encodeURIComponent(path));
    node.data = data.self;
    node.children = data.children;
  } catch (e) {
    node.open = false;
    throw e;
  } finally {
    node.loading = false;
    renderTree();
  }
}

// Reloads every open folder, after the lists or the trees changed.
const reload = guard(async () => {
  for (const [path, node] of [...nodes]) {
    if (!node.open) continue;
    try {
      await load(path);
    } catch (e) {
      if (!e.message.startsWith("HTTP 404")) throw e;
      nodes.delete(path); // the folder was deleted
      renderTree();
    }
  }
});

const open = guard(async (path, value) => {
  let node = nodes.get(path);
  if (!node) nodes.set(path, (node = { open: false }));
  node.open = value;
  if (value && !node.children) await load(path);
  renderTree();
});

/**
 * Rows of the single tree view. With the "Chỉ hiện Dọn thông minh" switch on, the tree keeps only the smart items and
 * the folders leading to them, in the same columns: one screen instead of two tabs (user feedback 2026-12-30).
 * Row: {r, depth, key, parentKey, exp (can open), isOpen, setOpen(v), tick()}.
 */
function treeRows() {
  return smartOnly ? smartRows() : folderRows();
}

function folderRows() {
  const rows = [];
  const walk = (r, depth, parentKey) => {
    const key = r.path || parentKey + "|" + r.name;
    const node = r.path && nodes.get(r.path);
    rows.push({ r, depth, key, parentKey, exp: r.type === "dir" && r.expand, isOpen: Boolean(node?.open),
      setOpen: (v) => open(r.path, v), tick: r.id && (r.type === "dir" || r.type === "file") ? () => toggle(r.id, r.size) : null });
    if (r.type === "dir" && node?.open) {
      if (!node.children) rows.push({ r: { type: "note", name: "Đang tải..." }, depth: depth + 1, key: key + "|load", parentKey: key });
      else for (const c of node.children) walk(c, depth + 1, key);
    }
  };
  for (const d of state.drives) {
    const node = nodes.get(d.root);
    if (d.scanned) {
      const self = node?.data;
      // A drive has no parent: its row shows how full the disk is (100% read as "disk full", feedback 2026-12-30).
      const used = d.total ? ((d.total - d.free) * 100) / d.total : 0;
      walk({ ...(self || { type: "dir", expand: true, size: d.bytes, files: d.files }), type: "dir", name: d.root, path: d.root,
        percent: used, expand: true, root: true }, 0, "");
      continue;
    }
    rows.push({ r: { type: "note", name: d.done ? `${d.root}: không có cây thư mục` : `${d.root} đang quét (chưa tick được)` }, depth: 0, key: d.root, parentKey: "" });
    for (const t of d.tops || []) {
      rows.push({ r: { type: "partial", name: t.name, size: t.bytes, percent: d.bytes ? (t.bytes * 100) / d.bytes : 0 },
        depth: 1, key: d.root + "|" + t.name, parentKey: d.root });
    }
  }
  return rows;
}

let smartOnly = false; // the "Chỉ hiện Dọn thông minh" switch
let smartById = new Map(); // id -> smart item, for the mark in the folder tree
const closedSmart = new Set(); // folders collapsed in the filtered tree (all open by default)

// Pattern folders are titled "<kind>: <path>" (detect.Patterns).
const groupOf = (it) => (it.id.startsWith("dir:") && it.title.includes(": ") ? it.title.slice(0, it.title.indexOf(": ")) : "");
const sep = () => (windows() ? "\\" : "/");
const canTick = (it) => !it.protected && !coveredBy(it.id, pathOf(it.id));

// "C:\a\b" -> ["C:\", "a", "b"], "/a/b" -> ["/", "a", "b"].
function splitPath(p) {
  const parts = p.split(/[\\/]+/).filter(Boolean);
  if (/^[A-Za-z]:$/.test(parts[0] || "")) parts[0] += "\\";
  else parts.unshift("/");
  return parts;
}

function smartRow(it, name, depth, parentKey) {
  const note = [it.needsAdmin ? "(cần quyền admin)" : "", it.note].filter(Boolean).join(" ");
  // Pattern folders share their ID with the tree, the others have no path.
  return { r: { type: "smart", id: it.id, name, size: it.size, safety: it.safety, note, protected: it.protected,
    path: pathOf(it.id), commands: it.commands }, depth, key: "smart|" + it.id, parentKey, tick: () => toggle(it.id, it.size) };
}

function tickMany(items, off) {
  for (const it of items) {
    if (off) picked.delete(it.id);
    else picked.set(it.id, { size: it.size, path: pathOf(it.id) });
  }
  renderAll();
}

/**
 * Folder tree filtered to the smart items: drives at the root, then only the folders leading to an item.
 * Why: with the switch on the user wants the same tree, showing the cleanable leaves and their parents
 * (feedback 2026-12-30). Built from the items' paths, so no folder has to be loaded from the server.
 * Flow: place each item under the parent of its first path -> items without a path go to the command group, shown
 * first because it frees the most with one tick (feedback 2026-12-30) -> folders with a
 * single sub-folder collapse into one row (a\b\c) -> children sorted by cleanable size.
 * A folder row's checkbox ticks the items below it, never the folder itself.
 */
function smartRows() {
  const roots = new Map();
  const other = { name: "Dọn bằng lệnh (Docker, WSL, thùng rác...)", path: "", kids: new Map(), items: [] };
  for (const it of lists.smart) {
    if (!it.paths?.length) {
      other.items.push(it);
      continue;
    }
    let level = roots, n = null, path = "";
    for (const seg of splitPath(it.paths[0]).slice(0, -1)) {
      path = path ? childPath(path, seg) : seg;
      if (!level.has(norm(seg))) level.set(norm(seg), { name: seg, path, kids: new Map(), items: [] });
      n = level.get(norm(seg));
      level = n.kids;
    }
    (n || other).items.push(it);
  }
  const leaves = (n) => [...n.items, ...[...n.kids.values()].flatMap(leaves)];
  const total = (items) => items.reduce((s, it) => s + it.size, 0);
  const leafName = (it) => {
    const g = groupOf(it);
    return g ? splitPath(it.paths[0]).pop() + " (" + g + ")" : it.title;
  };
  const rows = [];
  const branch = (node, depth, parentKey) => {
    let n = node, name = node.name;
    if (depth > 0) {
      while (n.kids.size === 1 && !n.items.length) {
        n = [...n.kids.values()][0];
        name += sep() + n.name;
      }
    }
    const all = leaves(n);
    const free = all.filter(canTick);
    const on = free.filter((it) => picked.has(it.id)).length;
    const key = "smart|" + (n.path || "other");
    const isOpen = !closedSmart.has(key);
    rows.push({
      r: { type: "branch", name, path: n.path, size: total(all), note: `${all.length} mục dọn được`, free: free.length, on },
      depth, key, parentKey, exp: true, isOpen,
      setOpen: (v) => {
        if (v) closedSmart.delete(key);
        else closedSmart.add(key);
        renderTree();
      },
      tick: free.length ? () => tickMany(free, on === free.length) : null,
    });
    if (!isOpen) return;
    const kids = [...[...n.kids.values()].map((c) => ({ c, size: total(leaves(c)) })), ...n.items.map((it) => ({ it, size: it.size }))];
    kids.sort((a, b) => b.size - a.size);
    for (const k of kids) {
      if (k.c) branch(k.c, depth + 1, key);
      else rows.push(smartRow(k.it, leafName(k.it), depth + 1, key));
    }
  };
  const order = (n) => {
    const i = state.drives.findIndex((d) => norm(d.root).replace(/[\\/]+$/, "") === norm(n.name).replace(/[\\/]+$/, ""));
    return i < 0 ? 999 : i;
  };
  if (other.items.length) branch(other, 0, "");
  for (const n of [...roots.values()].sort((a, b) => order(a) - order(b) || a.name.localeCompare(b.name))) branch(n, 0, "");
  const note = state.scanning ? "Đang dò và quét, danh sách còn cập nhật..." : rows.length ? "" : "Không có mục nào đáng dọn.";
  if (note) rows.push({ r: { type: "note", name: note }, depth: 0, key: "smart|note", parentKey: "" });
  return rows;
}

function groupBox(v) {
  const box = el("input");
  box.type = "checkbox";
  box.tabIndex = -1;
  box.checked = v.r.free > 0 && v.r.on === v.r.free;
  box.indeterminate = v.r.on > 0 && v.r.on < v.r.free;
  box.disabled = !v.r.free;
  box.addEventListener("click", (e) => e.stopPropagation());
  box.addEventListener("change", () => v.tick());
  return box;
}

function treeRow(v) {
  const { r, depth, key } = v;
  const smart = !smartOnly && r.id && smartById.get(r.id);
  // Cleanable rows get their own tint (and the broom icon) in both views.
  const row = el("div", "row" + (key === focused ? " focus" : "") + (smart || r.type === "smart" ? " cleanable" : ""));
  row.dataset.key = key;
  const arrow = el("span", "toggle");
  if (v.exp) {
    const chevron = icon("chevron");
    if (v.isOpen) chevron.classList.add("open");
    arrow.append(chevron);
    arrow.addEventListener("click", (e) => {
      e.stopPropagation();
      focused = key;
      v.setOpen(!v.isOpen);
    });
  }
  let mark = null;
  if (smart) {
    // Folders the smart list also offers get a mark, so they stand out among the ones that lose data.
    mark = el("span", "mark " + (safetyClass[smart.safety] || ""), icon("broom"));
    mark.title = "Có trong Dọn thông minh: " + smart.title + " (" + smart.safety + ")";
  }
  const kind = { dir: "folder", partial: "folder", branch: "folder", file: "file", smart: "broom" }[r.type];
  const text = el("span", r.type === "other" || r.type === "note" ? "muted" : "", r.name);
  const name = el("span", "name", arrow, kind ? icon(kind) : null, text, mark);
  name.style.paddingLeft = depth * 18 + "px";
  name.title = r.commands?.length ? r.commands.join("\n") : r.path || r.name;

  let box = el("span");
  if (r.type === "branch") box = groupBox(v);
  else if (r.id && v.tick) box = checkbox(r.id, r.size, r.protected, r.path);
  const note = r.type === "note";
  let pct = el("span");
  if (r.percent !== undefined) {
    const bar = el("i");
    bar.style.width = r.percent + "%";
    // Yellow from 80%, red from 90% (user feedback 2026-12-30); drive rows show the used share of the disk.
    const level = r.percent >= 90 ? " bad" : r.percent >= 80 ? " warn" : "";
    pct = el("span", "pct" + level, el("span", "meter", bar), r.percent.toFixed(1) + "%");
    if (r.root) pct.title = "Đã dùng của ổ";
  }
  const label = el("span", "label " + (r.protected ? "protected" : safetyClass[r.safety] || ""),
    r.protected ? "Được bảo vệ: " + r.protected : [r.safety, r.note].filter(Boolean).join(" - "));
  label.title = label.textContent;
  row.append(box, name,
    el("span", "num", note ? "" : size(r.size)),
    pct,
    el("span", "num", r.files === undefined ? "" : count(r.files)),
    el("span", "", date(r.modified)),
    label);
  row.addEventListener("click", () => {
    focused = key;
    $("tree").focus({ preventScroll: true });
    renderTree();
  });
  row.addEventListener("dblclick", () => v.exp && v.setOpen(!v.isOpen));
  return row;
}

function renderTree() {
  if (!state) return;
  visible = treeRows();
  if (!visible.some((v) => v.key === focused)) focused = visible[0]?.key ?? null;
  $("tree").replaceChildren(...visible.map(treeRow));
}

$("tree").addEventListener("keydown", (e) => {
  let i = visible.findIndex((v) => v.key === focused);
  if (i < 0) return;
  const v = visible[i];
  switch (e.key) {
    case "ArrowDown": i = Math.min(i + 1, visible.length - 1); break;
    case "ArrowUp": i = Math.max(i - 1, 0); break;
    case "Home": i = 0; break;
    case "End": i = visible.length - 1; break;
    case "ArrowRight":
      if (v.exp && !v.isOpen) v.setOpen(true);
      else if (v.isOpen) i = Math.min(i + 1, visible.length - 1);
      break;
    case "ArrowLeft":
      if (v.isOpen) v.setOpen(false);
      else if (v.parentKey) i = Math.max(visible.findIndex((x) => x.key === v.parentKey), 0);
      break;
    case " ":
      if (v.tick && !v.r.protected && !(v.r.id && coveredBy(v.r.id, v.r.path))) v.tick();
      break;
    default: return;
  }
  e.preventDefault();
  if (e.key !== " ") focused = visible[i].key;
  renderTree();
  $("tree").querySelector(".focus")?.scrollIntoView({ block: "nearest" });
});

// Count on the switch and the ids marked in the folder tree; call before renderTree.
function renderSmart() {
  $("smartCount").textContent = `(${lists.smart.length})`;
  smartById = new Map(lists.smart.map((it) => [it.id, it]));
}

// Drops ticks whose item no longer exists in a list (tree ticks are checked by the server).
function pruneTicks() {
  const known = new Set([...lists.smart, ...lists.big].map((it) => it.id));
  for (const id of picked.keys()) {
    if (!pathOf(id) && !known.has(id) && !state?.scanning) picked.delete(id);
  }
}

/* ---------- confirm and execution ---------- */

function modal(title, body, buttons) {
  $("modalTitle").textContent = title;
  $("modalBody").replaceChildren(...body);
  $("modalButtons").replaceChildren(...buttons);
  $("modal").hidden = false;
}

const closeModal = () => { $("modal").hidden = true; };

function button(text, action, cls) {
  const b = el("button", cls || "", text);
  b.addEventListener("click", action);
  return b;
}

const confirmDelete = guard(async () => {
  showError("");
  const ids = [...picked.keys()];
  const p = await api("POST", "/api/resolve", { ids });
  const body = [el("p", "", `Sẽ dọn ${p.items.length} mục, tổng khoảng ${size(p.total)}.` + (state.dryRun ? " Chế độ dry-run: không xoá gì." : ""))];
  for (const it of p.items) {
    body.push(el("div", "item",
      el("div", "body", el("div", "", it.title), el("div", "muted", (it.commands || []).join(" ; "))),
      el("span", "label " + (safetyClass[it.safety] || ""), it.safety), el("span", "num", size(it.size))));
  }
  const input = el("input");
  input.type = "text";
  input.autocomplete = "off";
  const go = button("Xoá", guard(async () => {
    go.disabled = true;
    try {
      await api("POST", "/api/execute", { ids, confirm: input.value });
    } catch (e) {
      closeModal();
      throw e;
    }
  }), "danger");
  if (p.needConfirm) {
    go.disabled = true;
    input.addEventListener("input", () => { go.disabled = input.value !== p.confirm; });
    body.push(el("p", "err", `Có mục MẤT DỮ LIỆU hoặc gián đoạn. Gõ ${p.confirm} để xác nhận:`), input);
  }
  modal("Xác nhận xoá", body, [button("Huỷ", closeModal), go]);
  if (p.needConfirm) input.focus();
});

let exec = null; // {steps: Map, total, done, dryRun}
let finishedShown = false;

function onExec(e) {
  if (e.type === "start") {
    exec = { steps: new Map(), total: e.total, done: null, dryRun: e.dryRun };
  } else if (!exec) {
    return;
  } else if (e.type === "step") {
    exec.steps.set(e.index, e);
  } else {
    exec.done = e;
    if (!e.dryRun) picked.clear();
    renderPicked();
    reload();
  }
  renderExec();
}

function renderExec() {
  const words = { running: "đang chạy", ok: "xong", error: "lỗi", skipped: "bỏ qua (dry-run)" };
  const body = [...exec.steps.values()].map((s) => el("div", "step",
    el("div", "", `[${s.index}/${s.total}] ${s.title}: ${words[s.outcome] || s.outcome}`),
    s.sub && s.outcome === "running" ? el("div", "muted", s.sub) : null,
    s.error && s.outcome === "error" ? el("div", "err", s.error) : null));
  const done = exec.done;
  if (!done) {
    modal(exec.dryRun ? "Đang chạy thử (dry-run)" : "Đang xoá", body, []);
    return;
  }
  body.push(el("h2", "", "Kết quả"));
  if (done.error) body.push(el("div", "err", done.error));
  for (const d of done.drives || []) {
    const freed = d.before >= 0 && d.after >= 0 ? size(d.after - d.before) : "không đo được";
    body.push(el("div", "", `${d.path} giải phóng ${freed}`));
  }
  if (done.errors || done.failedCount) {
    body.push(el("p", "err", `Bước lỗi: ${done.errors || 0}, đường dẫn không xoá được: ${done.failedCount || 0}`));
    for (const f of done.failed || []) body.push(el("div", "step", el("div", "", f.path), el("div", "err", f.error)));
  }
  body.push(el("p", "", "Báo cáo (bấm để mở): ", reportLink(done.reportHtml || done.report)));
  modal(done.dryRun ? "Đã chạy thử xong (không xoá gì)" : "Đã dọn xong", body, [
    button("Mở thư mục báo cáo", openReport),
    button("Quét lại", () => { closeModal(); rescan(); }),
    button("Đóng", closeModal),
  ]);
}

/**
 * Report path in the result dialog, opening the HTML report in a new tab.
 * Why: the user wants a click to a new tab, not a preview in the dialog (feedback 2026-12-30). A plain link cannot
 * carry the token header, so the page fetches the HTML and links to it as a blob: URL; the blob page keeps this
 * page's CSP, so no script runs in it (the server also escapes every text).
 * Flow: GET /api/report when the dialog opens -> blob URL on the link -> click opens a new tab.
 */
function reportLink(path) {
  const a = el("a", "", path);
  a.href = "#";
  a.addEventListener("click", (e) => { if (a.target !== "_blank") e.preventDefault(); });
  api("GET", "/api/report").then((r) => {
    a.href = URL.createObjectURL(new Blob([r.html], { type: "text/html" }));
    a.target = "_blank";
  }, (e) => {
    console.error(e);
    a.replaceWith(el("span", "err", path + " (không tải được báo cáo: " + e.message + ")"));
  });
  return a;
}

/* ---------- events ---------- */

let scanId = 0;
let lastScanned = "";

function onState(s) {
  if (s.scanId !== scanId) {
    scanId = s.scanId;
    nodes.clear();
    picked.clear();
  }
  state = s;
  $("status").textContent = (s.scanning ? "Đang quét..." : "Sẵn sàng") + (s.dryRun ? " (dry-run)" : "") + (s.elevated ? " (quyền admin)" : "");
  $("rescan").disabled = s.scanning || s.executing;
  $("slow").hidden = !s.slow;
  $("elevate").disabled = elevating || s.executing;
  renderDrives();
  // Open a drive as soon as its tree is ready.
  for (const d of s.drives) {
    if (d.scanned && !nodes.has(d.root)) {
      if (s.drives.length === 1) open(d.root, true);
      else load(d.root).catch((e) => showError(e.message));
      if (!nodes.has(d.root)) nodes.set(d.root, { open: false });
    }
  }
  const scanned = s.drives.map((d) => d.scanned).join() + s.scanning;
  if (scanned !== lastScanned) {
    lastScanned = scanned;
    renderSmart();
  }
  renderTree();
  renderPicked();
}

function onItems(data) {
  lists = data;
  pruneTicks();
  renderSmart();
  renderTree();
  renderPicked();
  reload();
}

let stopped = false;

async function listen() {
  const res = await fetch("/api/events", { headers: { "X-Disksweep-Token": token } });
  if (!res.ok) throw new Error(`HTTP ${res.status}: ${await res.text()}`);
  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
  const handlers = { state: onState, items: onItems, exec: onExec };
  let buffer = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += value;
    let end;
    while ((end = buffer.indexOf("\n\n")) >= 0) {
      const block = buffer.slice(0, end);
      buffer = buffer.slice(end + 2);
      const name = /^event: (.*)$/m.exec(block)?.[1];
      const data = /^data: (.*)$/m.exec(block)?.[1];
      if (name && data) handlers[name]?.(JSON.parse(data));
    }
  }
  throw new Error("máy chủ đã đóng luồng sự kiện");
}

const rescan = guard(async () => {
  showError("");
  await api("POST", "/api/rescan");
});
const openReport = guard(() => api("POST", "/api/open-report"));

$("elevate").addEventListener("click", guard(async () => {
  elevating = true;
  $("elevate").disabled = true;
  try {
    const { url } = await api("POST", "/api/elevate");
    stopped = true;
    location.replace(url);
  } finally {
    elevating = false;
    $("elevate").disabled = false;
  }
}));
$("rescan").addEventListener("click", rescan);
$("report").addEventListener("click", openReport);
$("quit").addEventListener("click", guard(async () => {
  await api("POST", "/api/quit");
  stopped = true;
  modal("Đã thoát", [el("p", "", "disksweep đã dừng, có thể đóng thẻ này."), el("p", "", "Báo cáo: " + (state?.report || ""))], []);
}));
$("clear").addEventListener("click", () => {
  picked.clear();
  renderAll();
});
$("delete").addEventListener("click", confirmDelete);
$("smartOnly").addEventListener("change", (e) => {
  smartOnly = e.target.checked;
  document.querySelector("main").classList.toggle("smart", smartOnly);
  focused = null;
  renderTree();
});

listen().catch((e) => {
  if (stopped) return;
  console.error(e);
  $("status").textContent = "Mất kết nối";
  showError("Mất kết nối tới disksweep (" + e.message + "). Nếu chương trình còn chạy, hãy tải lại trang.");
});
