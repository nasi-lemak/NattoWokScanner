"use strict";
// State, helpers and loading data from the server.

// Before anything renders, so every change is seen (see i18n.js).
startTranslating();

const TOKEN = document.querySelector('meta[name="nattowok-token"]').content;
// "owner" at the computer itself; "viewer" or "admin" on a paired phone.
const ROLE = document.querySelector('meta[name="nattowok-role"]')?.content || "owner";
const DEVICE_NAME = document.querySelector('meta[name="nattowok-device"]')?.content || "";
const READ_ONLY = ROLE === "viewer";
document.documentElement.classList.add(`role-${ROLE}`);
if (ROLE !== "owner") document.documentElement.classList.add("paired");
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

const state = {
  data: null,
  tab: "overview",
  filter: "all",
  sort: "group",
  query: "",
  openDevice: null,
  pollTimer: null,
  // Where each tab was scrolled to, so coming back finds the same place.
  scroll: {},
  // Live mode: id -> { up, rtt, since, changed, everUp }
  live: { on: false, timer: null, status: {} },
};

// ---------- updating the page in place ----------
//
// Panels are re-rendered on every poll. Replacing them wholesale would drop
// keyboard focus, close open sections, lose a text selection and reset
// what someone is typing, so setHTML changes only what differs: nodes that
// stay the same are kept, and with them focus, selection and state.

const SAME_HTML = new WeakMap();
const TR_CACHE = new Map();

// The text as it will look once translated (the page shows translations,
// the render code writes English).
function shown(text, node) {
  if (I18N.lang === "en" || !text.trim() || (node && node.closest && node.closest(SKIP))) return text;
  let tr = TR_CACHE.get(text);
  if (tr === undefined) {
    if (TR_CACHE.size > 5000) TR_CACHE.clear();
    tr = translateText(text);
    TR_CACHE.set(text, tr);
  }
  return tr;
}

// Sets text only when it differs from what's shown (translated).
function setText(el, text) {
  if (!el) return;
  const want = shown(String(text), el);
  if (el.textContent !== want) el.textContent = text;
}

function setHTML(el, html) {
  if (!el) return;
  if (SAME_HTML.get(el) === html && el.childNodes.length) return;
  SAME_HTML.set(el, html);
  if (!el.childNodes.length) { el.innerHTML = html; return; }
  const tpl = document.createElement("template");
  tpl.innerHTML = html;
  morphChildren(el, tpl.content);
}

// Elements that can be told apart by more than their position.
function keyOf(n) {
  if (n.nodeType !== Node.ELEMENT_NODE) return null;
  return n.id ? `#${n.id}` : n.dataset.device ? `d:${n.dataset.device}` : n.dataset.key ? `k:${n.dataset.key}` : null;
}

function sameKind(a, b) {
  return a.nodeType === b.nodeType && a.nodeName === b.nodeName && (a.nodeName !== "INPUT" || a.type === b.type);
}

function morphChildren(from, to) {
  const byKey = new Map();
  for (const c of from.childNodes) { const k = keyOf(c); if (k) byKey.set(k, c); }
  let cursor = from.firstChild;
  for (const next of [...to.childNodes]) {
    const key = keyOf(next);
    let match = null;
    if (key) {
      const found = byKey.get(key);
      if (found && sameKind(found, next)) { match = found; byKey.delete(key); }
    } else if (cursor && !keyOf(cursor) && sameKind(cursor, next)) {
      match = cursor;
    }
    if (match) {
      if (match === cursor) cursor = cursor.nextSibling;
      else from.insertBefore(match, cursor);
      morphNode(match, next);
    } else {
      from.insertBefore(next, cursor);
    }
  }
  while (cursor) { const n = cursor.nextSibling; cursor.remove(); cursor = n; }
}

function morphNode(a, b) {
  if (a.nodeType === Node.TEXT_NODE) {
    const want = shown(b.nodeValue, a.parentElement);
    if (a.nodeValue !== want) a.nodeValue = want;
    return;
  }
  if (a.nodeType !== Node.ELEMENT_NODE) {
    if (a.nodeValue !== b.nodeValue) a.nodeValue = b.nodeValue;
    return;
  }
  const isDetails = a.nodeName === "DETAILS";
  for (const { name, value } of [...b.attributes]) {
    if (isDetails && name === "open") continue; // the reader opens and closes these
    const want = ATTRS.includes(name) ? shown(value, a) : value;
    if (a.getAttribute(name) !== want) a.setAttribute(name, want);
  }
  for (const { name } of [...a.attributes]) {
    if (isDetails && name === "open") continue;
    if (!b.hasAttribute(name)) a.removeAttribute(name);
  }
  // Leave what someone is typing alone.
  if (a.nodeName === "INPUT" || a.nodeName === "TEXTAREA" || a.nodeName === "SELECT") {
    if (a !== document.activeElement) {
      if (a.type === "checkbox" || a.type === "radio") a.checked = b.hasAttribute("checked");
      else if (a.nodeName === "TEXTAREA") a.value = b.textContent;
      else if (a.nodeName === "INPUT") a.value = b.getAttribute("value") ?? "";
    }
    if (a.nodeName === "TEXTAREA") return;
  }
  morphChildren(a, b);
  if (a.nodeName === "SELECT" && a !== document.activeElement) {
    const chosen = [...b.options].findIndex((o) => o.hasAttribute("selected"));
    if (chosen >= 0) a.selectedIndex = chosen;
  }
}

// ---------- helpers ----------

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

async function api(path, options = {}) {
  let resp;
  try {
    resp = await fetch(path, {
      ...options,
      headers: { "x-nattowok-token": TOKEN, ...(options.body ? { "content-type": "application/json" } : {}), ...(options.headers || {}) },
    });
  } catch (_) {
    // The browser's own words for this ("Failed to fetch") explain nothing.
    throw new Error("Can't reach NattoWok. Is it still running?");
  }
  return answer(resp);
}

// The JSON in a response, or an error saying what the server said.
async function answer(resp) {
  if (!resp.ok) {
    let msg = resp.statusText;
    let body = null;
    try { body = await resp.json(); msg = body.error || msg; } catch (_) { /* not JSON */ }
    // This phone's pairing was removed or has expired: pair again.
    if (resp.status === 401 && body && body.pair) location.replace("/pair");
    const err = new Error(msg);
    err.status = resp.status;
    throw err;
  }
  const type = resp.headers.get("content-type") || "";
  return type.includes("application/json") ? resp.json() : resp;
}

// Asks before something that can't simply be undone. Resolves to true or false.
function ask({ title, text = "", ok, danger = true }) {
  const dlg = $("#ask");
  dlg.innerHTML = `<h2 id="ask-title">${esc(title)}</h2>
    ${text ? `<p>${esc(text)}</p>` : ""}
    <div class="dialog-actions"><button class="btn ${danger ? "danger-solid" : "primary"}" id="ask-yes">${esc(ok)}</button>
    <button class="btn" id="ask-no" autofocus>Cancel</button></div>`;
  dlg.returnValue = "";
  $("#ask-yes").onclick = () => dlg.close("yes");
  $("#ask-no").onclick = () => dlg.close("");
  dlg.showModal();
  return new Promise((done) => { dlg.onclose = () => done(dlg.returnValue === "yes"); });
}

let toastTimer;
function toast(message, action, ms = action ? 10000 : 3500) {
  const el = $("#toast");
  $("#toast-text").textContent = message;
  const btn = $("#toast-action");
  btn.hidden = !action;
  if (action) {
    btn.textContent = action.label;
    btn.onclick = () => { el.hidden = true; action.run(); };
  }
  el.hidden = false;
  const hideLater = () => { clearTimeout(toastTimer); toastTimer = setTimeout(() => (el.hidden = true), ms); };
  // It waits while someone is reading it or reaching for its button.
  el.onmouseenter = el.onfocusin = () => clearTimeout(toastTimer);
  el.onmouseleave = el.onfocusout = hideLater;
  hideLater();
}

// What went wrong stays on screen until it's closed: it may take a while to
// read, and nothing else says it.
function toastError(message) {
  setText($("#error-text"), errorText(message));
  $("#error-toast").hidden = false;
}

// Server errors often end in their cause ("couldn't save: disk full"): when
// the whole isn't known, each part is translated on its own.
function errorText(message) {
  const s = String(message);
  const tr = t(s);
  return I18N.lang === "en" || tr !== s ? tr : s.split(": ").map((part) => t(part)).join(": ");
}

function secondsAgo(ms) {
  const s = Math.round((Date.now() - ms) / 1000);
  return s < 60 ? `${s}s ago` : `${Math.floor(s / 60)} min ago`;
}

function ago(iso) {
  if (!iso) return "never";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  if (s < 86400 * 30) return `${Math.floor(s / 86400)} days ago`;
  return new Date(iso).toLocaleDateString(LOCALE());
}

function until(iso) {
  const s = (new Date(iso).getTime() - Date.now()) / 1000;
  if (s < 60) return "soon";
  if (s < 3600) return `in ${Math.round(s / 60)} min`;
  return `in ${Math.round(s / 3600)} h`;
}

function when(iso) {
  return iso ? new Date(iso).toLocaleString(LOCALE()) : "—";
}

// How sure we are a device is online (from the server's presence rules).
const STATUS_LABELS = {
  online: "Online",
  not_responding: "Not responding",
  asleep: "Probably asleep",
  offline: "Probably offline",
  outside_coverage: "Outside the scanned range",
  not_watched: "Not checked recently",
};
const STATUS_HINTS = {
  not_responding: "Didn't answer the latest scan. One missed answer isn't proof it left.",
  asleep: "Phones, tablets and watches sleep to save battery and stop answering for a while.",
  offline: "Didn't answer several scans in a row.",
  outside_coverage: "Its last address is outside the part of the network scanned last, so its state is unknown.",
  not_watched: "No scan has run for a while, so whether it's online now is unknown.",
};
function statusOf(d) {
  return d.status || (d.online ? "online" : "offline");
}
// The latest scan is too old to say what's online now.
function staleReport(report) {
  return !!report && Date.now() - new Date(report.finished_at) > 6 * 3600 * 1000;
}

// Results within this long of a scan are "now"; older ones say when.
function recentReport(report) {
  return !!report && Date.now() - new Date(report.finished_at) < 30 * 60 * 1000;
}

// Says results are old, with a Scan now button. The header always shows how
// long ago the scan was, so recent ones need no line of their own.
function asOfLine(report) {
  if (!staleReport(report)) return "";
  const when = esc(ago(report.finished_at));
  const scanning = state.data?.scan?.running;
  return `<p class="as-of stale" role="status"><span>These results are from the scan ${when}, so they may be out of date.</span>
    ${scanning ? "" : `<button type="button" class="btn small" data-scan-now>Scan now</button>`}</p>`;
}

const KIND_LABELS = {
  router: "Router / access point", computer: "Computer", phone: "Phone", tablet: "Tablet", wearable: "Wearable",
  tv: "TV / streaming", speaker: "Speaker / voice assistant", printer: "Printer / scanner", camera: "Camera",
  smart_home: "Smart home", game_console: "Game console", nas: "Network storage",
  server: "Server / single-board computer", virtual_machine: "Virtual machine", unknown: "Unknown",
};

const ICONS = {
  router: '<path d="M4 15h16v4H4z"/><path d="M8 17h.01M12 17h.01"/><path d="M8 11a6 6 0 0 1 8 0M5.5 8.5a10 10 0 0 1 13 0"/>',
  computer: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
  phone: '<rect x="7" y="2.5" width="10" height="19" rx="2.5"/><path d="M11 18.5h2"/>',
  tablet: '<rect x="4.5" y="2.5" width="15" height="19" rx="2.5"/><path d="M11 18.5h2"/>',
  wearable: '<rect x="7" y="6" width="10" height="12" rx="3"/><path d="M9 6l1-3h4l1 3M9 18l1 3h4l1-3"/>',
  tv: '<rect x="2.5" y="5" width="19" height="12" rx="2"/><path d="M8 21h8M9 2l3 3 3-3"/>',
  speaker: '<rect x="6" y="2.5" width="12" height="19" rx="3"/><circle cx="12" cy="14" r="3.5"/><path d="M12 7h.01"/>',
  printer: '<path d="M7 8V3h10v5"/><rect x="3" y="8" width="18" height="9" rx="2"/><path d="M7 14h10v7H7z"/>',
  camera: '<path d="M3 7h12l3-2v14l-3-2H3z"/><circle cx="9" cy="12" r="2.5"/>',
  smart_home: '<path d="M3 11l9-7 9 7"/><path d="M5 10v10h14V10"/><path d="M10 20v-5h4v5"/>',
  game_console: '<path d="M6 8h12a4 4 0 0 1 4 4l-1 5a2 2 0 0 1-3.5 1L15 16H9l-2.5 2A2 2 0 0 1 3 17l-1-5a4 4 0 0 1 4-4z"/><path d="M7 11v3M5.5 12.5h3M16 12h.01M18 13.5h.01"/>',
  nas: '<rect x="4" y="3" width="16" height="7" rx="1.5"/><rect x="4" y="14" width="16" height="7" rx="1.5"/><path d="M8 6.5h.01M8 17.5h.01"/>',
  server: '<rect x="5" y="3" width="14" height="18" rx="2"/><path d="M9 7h6M9 11h6M12 17h.01"/>',
  virtual_machine: '<rect x="3" y="3" width="13" height="13" rx="2" stroke-dasharray="2 2"/><rect x="8" y="8" width="13" height="13" rx="2"/>',
  unknown: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1 .9-1 1.7M12 17h.01"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  wifi: '<path d="M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0M2 9a15 15 0 0 1 20 0"/><path d="M12 19.5h.01"/>',
  book: '<path d="M4 4h6a2 2 0 0 1 2 2v14a2 2 0 0 0-2-2H4zM20 4h-6a2 2 0 0 0-2 2v14a2 2 0 0 1 2-2h6z"/>',
};

function icon(kind) {
  return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[kind] || ICONS.unknown}</svg>`;
}

// Names NattoWok makes up when a device gives none; shown translated.
const MADE_UP_NAMES = ["Private device", "Your router", "This computer"];

function name(d) {
  if (!d.custom_name && MADE_UP_NAMES.includes(d.name)) return t(d.name);
  return d.custom_name || d.name;
}

// A device's own findings plus network-wide ones about it (e.g. a port the
// router forwards to it).
function deviceFindings(d) {
  const network = (state.data?.report?.findings || []).filter((f) => f.device_id === d.id);
  const order = ["high", "medium", "low", "info"];
  return [...(d.findings || []), ...network].sort((a, b) => !!a.ignored - !!b.ignored || order.indexOf(a.severity) - order.indexOf(b.severity));
}

function activeFindings(d) {
  return deviceFindings(d).filter((f) => !f.ignored && f.severity !== "info");
}

function mappingsFor(d) {
  return (state.data?.report?.exposure?.mappings || []).filter((m) => m.enabled && m.internal_ip === d.ip);
}

const SEVERITY_LABELS = { high: "High risk", medium: "Medium risk", low: "Low risk", info: "Good to know" };

// Whose a device is. The server decides (Device::review in src/model.rs), so
// every counter, filter, badge and queue agrees. See docs/ux-review.md.
const needsReview = (d) => d.review === "to_review";
const isUnrecognised = (d) => d.review === "unrecognised";
const UNRECOGNISED = "unrecognised";
const ownTags = (d) => (d.tags || []).filter((x) => x !== UNRECOGNISED);

// How sure the identification is, in words. Below 60 it's only a guess (the
// security checks draw the same line).
function sureness(d) {
  if (d.kind === "unknown") return "";
  if (d.detected_kind) return "You chose this type";
  return d.confidence >= 80 ? "Very likely" : d.confidence >= 60 ? "Probably" : "Best guess";
}

function worstSeverity(findings) {
  const order = ["info", "low", "medium", "high"];
  return findings.reduce((w, f) => (order.indexOf(f.severity) > order.indexOf(w) ? f.severity : w), "info");
}

function warningBadge(d) {
  const n = activeFindings(d);
  return n.length ? `<span class="badge ${worstSeverity(n)}">${n.length} warning${n.length > 1 ? "s" : ""}</span>` : "";
}

// ---------- data ----------

async function refresh() {
  const before = state.data;
  try {
    const resp = await fetch("/api/state", {
      headers: { "x-nattowok-token": TOKEN, ...(state.etag ? { "if-none-match": state.etag } : {}) },
    });
    // 304: nothing changed, so only the ages on screen need another look.
    if (resp.status !== 304) {
      state.data = await answer(resp);
      state.etag = resp.headers.get("etag");
    }
  } catch (e) {
    // Expected while handing over to the background copy, which reloads the page itself.
    if (state.reconnecting) return;
    // NattoWok restarted and has a new access token; this page has the old one.
    if (e.status === 401) return reloadForNewToken();
    // Asleep, restarting or a network blip: keep the last data on screen, say
    // so, and keep trying, less often the longer it lasts.
    state.failures = (state.failures || 0) + 1;
    showOffline(true);
    clearTimeout(state.pollTimer);
    state.pollTimer = setTimeout(refresh, Math.min(30000, 2000 * 2 ** (state.failures - 1)));
    return;
  }
  state.failures = 0;
  state.updatedAt = new Date();
  showOffline(false);
  render();
  settleRecheck();
  if (before?.scan?.running && !state.data.scan.running) scanFinished(before);
  schedulePoll();
}

async function startScan() {
  state.askedScan = true;
  try { await api("/api/scan", { method: "POST" }); } catch (e) { state.askedScan = false; toastError(e.message); }
  return refresh();
}

// What a scan someone started came to. One that failed or was stopped says so
// itself (renderScanError).
function scanFinished(before) {
  const { report, scan, network_key: key } = state.data;
  const asked = state.askedScan;
  state.askedScan = false;
  if (scan.error || !report || report.finished_at === before.report?.finished_at) return;
  if (before.report && before.network_key && key && before.network_key !== key) {
    return toast(t("This is a different network from before. Each network keeps its own devices and names."),
      ROLE === "owner" ? { label: t("See networks"), run: () => openSettings(true, "sh-networks") } : undefined, 12000);
  }
  if (!asked || state.checking) return;
  const online = report.devices.filter((d) => d.online);
  const fresh = online.filter((d) => d.is_new).length;
  if (!before.report) toast(t("Scan finished: {n} devices found.", { n: online.length }), undefined, 6000);
  else if (fresh) toast(t("Scan finished: {n} connected, {m} new.", { n: online.length, m: fresh }), { label: t("See what's new"), run: () => gotoFilter("new") });
  else toast(t("Scan finished: {n} connected, nothing new.", { n: online.length }), undefined, 6000);
}

function showOffline(on) {
  const bar = $("#offline");
  if (!bar) return;
  bar.hidden = !on;
  if (!on) return;
  const since = state.updatedAt ? state.updatedAt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : null;
  $("#offline-text").textContent = since
    ? t("Can't reach NattoWok. Showing what it knew at {time}; trying again…", { time: since })
    : "Can't reach NattoWok; trying again…";
}

function reloadForNewToken() {
  let last = 0;
  try { last = Number(sessionStorage.getItem("nattowok-reloaded")) || 0; } catch (_) { /* storage off */ }
  // Once is enough; if that didn't help, don't loop.
  if (Date.now() - last > 30000) {
    try { sessionStorage.setItem("nattowok-reloaded", String(Date.now())); } catch (_) { /* storage off */ }
    location.reload();
    return;
  }
  showOffline(true);
  $("#offline-text").textContent = "NattoWok restarted. Reload this page to reconnect.";
}

const JOBS = ["scan", "doctor", "speed", "room"];

function schedulePoll() {
  clearTimeout(state.pollTimer);
  // Nobody is looking at a hidden tab; it catches up when it's shown again.
  if (document.hidden) return;
  const busy = JOBS.some((j) => state.data?.[j]?.running);
  state.pollTimer = setTimeout(busy ? pollJobs : refresh, busy ? 800 : 20000);
}

document.addEventListener("visibilitychange", () => {
  if (document.hidden) clearTimeout(state.pollTimer);
  else if (!state.reconnecting) refresh();
});

// While something runs only its progress is fetched; everything else is once
// a job starts or ends.
async function pollJobs() {
  let jobs;
  try { jobs = await api("/api/jobs"); } catch (_) { return refresh(); }
  if (JOBS.some((j) => !!jobs[j]?.running !== !!state.data[j]?.running)) return refresh();
  Object.assign(state.data, jobs);
  state.etag = null; // no longer exactly what the server sent
  renderHeader(state.data);
  // A first scan has nothing else to show yet: list devices as they answer.
  if (!state.data.report) {
    renderOverview(state.data);
    renderDevices(null);
  }
  schedulePoll();
}

// Says something was removed, with a button that brings it back. `r` is the
// server's answer to the removal.
function removedToast(message, r) {
  toast(message, {
    label: t("Undo"),
    run: async () => {
      try {
        await api(`/api/undo/${encodeURIComponent(r.undo)}`, { method: "POST" });
        toast(t("Undone"));
      } catch (e) { toastError(e.message); }
      refresh();
    },
  });
}
