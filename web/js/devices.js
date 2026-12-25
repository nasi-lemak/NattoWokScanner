"use strict";
// Rendering the header, settings page and the device list, and Live view.

// ---------- rendering ----------

function render() {
  const d = state.data;
  const report = d.report;
  $("#demo-bar").hidden = !d.demo;
  document.body.classList.toggle("demo", !!d.demo);
  renderHeader(d);
  renderOverview(d);
  renderCounts(report);
  renderDevices(report);
  renderSecurity(report);
  renderDoctor(d);
  renderTimeline(d.events);
  renderRoom(d);
  if (state.openDevice) {
    const dev = report?.devices.find((x) => x.id === state.openDevice);
    const a = document.activeElement;
    const editing = $("#drawer").contains(a) && (a.tagName === "TEXTAREA" || (a.tagName === "INPUT" && a.type !== "checkbox"));
    if (dev && !editing) renderDrawer(dev);
  }
}

function renderSettings(d) {
  renderUpdate(d);
  const s = d.settings || {};
  const menu = $("#tab-settings");
  if (!menu.contains(document.activeElement)) {
    const auto = $("#set-auto");
    if (![...auto.options].some((o) => Number(o.value) === s.auto_scan_minutes)) {
      auto.add(new Option(`Every ${s.auto_scan_minutes} minutes`, s.auto_scan_minutes));
    }
    auto.value = String(s.auto_scan_minutes || 0);
    $("#set-notify").checked = !!s.notifications;
    const forget = $("#set-forget");
    const days = s.forget_after_days || 0;
    if (![...forget.options].some((o) => Number(o.value) === days)) forget.add(new Option(new Intl.NumberFormat(LOCALE(), { style: "unit", unit: "day", unitDisplay: "long" }).format(days), days));
    forget.value = String(days);
  }
  const alerts = s.alerts || [];
  setHTML($("#alert-list"), alerts.length
    ? alerts.map((a) => `<li><span translate="no">${esc(a.description)}</span><button class="btn small ghost" data-alert-remove="${esc(a.id)}" aria-label="${esc(t("Remove {name}", { name: a.description }))}">✕</button></li>`).join("")
      + `<li><button class="btn small" id="alert-test">Send a test alert</button></li>`
      + (s.auto_scan_minutes ? "" : `<li class="hint">Alerts come from automatic scans; turn on "Scan automatically" above.</li>`)
    : `<li class="hint">None yet.</li>`);
  const perDay = s.speed_tests_per_day || 0;
  setHTML($("#bg-list"), [
    ["outages", "Outage log", s.outage_log ? "on, checking every minute" : "off"],
    ["speed", "Scheduled speed tests", perDay ? `${{ 1: "once", 2: "twice", 4: "4 times" }[perDay] || `${perDay} times`} a day${s.speed_tests_here ? "" : " (on another network)"}` : "off"],
  ].map(([id, label, value]) => `<li><span>${label}: <strong>${esc(value)}</strong></span><button type="button" class="btn small ghost" data-goto-internet="${id}">Change</button></li>`).join(""));
  const bg = d.background || {};
  const busy = state.bgBusy ? "disabled" : "";
  const watching = !!s.auto_scan_minutes;
  setHTML($("#set-bg"), `${watching ? "" : `<p>Automatic scans are off, so NattoWok won't notice new devices on its own.</p>`}${bg.service_mode || bg.installed
    ? `<p class="hint">${watching ? "✓ NattoWok runs in the background: it keeps watching after you close this tab and starts again when you log in." : "✓ NattoWok runs in the background and starts again when you log in."}</p>
       <button class="btn small" data-background="uninstall" ${busy}>Stop running in the background</button>`
    : `<p class="hint">${watching ? "Right now NattoWok only watches while it's open. Run it in the background to keep watching after you close it, and after restarts." : "Running in the background keeps NattoWok going after you close it and after restarts. It also turns on a scan every 15 minutes."}</p>
       <button class="btn small primary" data-background="install" ${busy}>${state.bgBusy ? "Setting up…" : "Run in the background"}</button>`}`);
  // The background copy is stopped with the button above instead.
  $("#quit-section").hidden = !!bg.service_mode;
  const lists = d.lists || {};
  setHTML($("#set-lists"), `<p class="hint">Device makers: ${esc(lists.vendors || "")}<br>Security flaws: ${esc(lists.flaws || "")}</p>
    ${lists.can_update ? `<button class="btn small" id="update-lists" ${state.listsBusy ? "disabled" : ""}>${state.listsBusy ? "Downloading…" : "Check for updated lists"}</button>` : ""}`);
}

// The page goes quiet while the server hands over to the background copy,
// then reloads once that copy answers (it has a new access token).
async function waitForServer() {
  state.reconnecting = true;
  toast("Moving NattoWok to the background… this page reconnects in a few seconds.");
  await new Promise((r) => setTimeout(r, 2500));
  for (let i = 0; i < 60; i++) {
    try {
      const resp = await fetch("/", { cache: "no-store" });
      if (resp.ok) { location.reload(); return; }
    } catch (_) { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 1000));
  }
  state.reconnecting = false;
  toastError("The background copy didn't start. Open NattoWok again, or run `nattowok service status` in a terminal.");
}

// Nothing on the page is true any more once NattoWok has stopped, so none of
// it shows. It's hidden, not removed: a refresh may still be on its way.
function showStopped() {
  state.reconnecting = true;
  clearTimeout(state.timer);
  document.body.classList.add("has-stopped");
  document.body.insertAdjacentHTML("beforeend", `<main class="stopped" tabindex="-1"><h1>NattoWok has stopped</h1>
    <p>You can close this page. To use NattoWok again, open it from the app menu, or run this in a terminal:</p>
    <p><code>nattowok</code></p></main>`);
  document.title = t("NattoWok has stopped");
  $(".stopped").focus();
}

async function quit() {
  const watching = state.data.settings?.auto_scan_minutes || state.data.settings?.outage_log;
  const text = watching ? "NattoWok stops watching your network until you open it again." : "You can open it again at any time.";
  if (!await ask({ title: "Quit NattoWok?", text, ok: "Quit", danger: false })) return;
  try {
    await api("/api/quit", { method: "POST" });
    showStopped();
  } catch (e) {
    toastError(`Couldn't quit: ${e.message}`);
  }
}
$("#quit").onclick = quit;

async function setBackground(action) {
  if (action === "uninstall" && !await ask({ title: "Stop running in the background?", text: "NattoWok will only watch while it's open, and won't start when you log in.", ok: "Stop it", danger: false })) return;
  state.bgBusy = true;
  renderSettings(state.data);
  try {
    const r = await api("/api/service", { method: "POST", body: JSON.stringify({ action }) });
    if (r.handover) return waitForServer();
    if (r.closing) {
      showStopped();
      return;
    }
    toast(action === "install" ? "NattoWok now runs in the background" : "NattoWok no longer runs in the background");
  } catch (e) {
    toastError(`Couldn't change that: ${e.message}`);
  }
  state.bgBusy = false;
  await refresh();
}

// ---------- new versions ----------
function dismissedUpdate() {
  try { return localStorage.getItem("nattowok-update-later"); } catch (_) { return null; }
}

function renderUpdate(d) {
  const u = d.update || {};
  const st = u.status;
  const s = d.settings || {};
  if (!$("#tab-settings").contains(document.activeElement)) $("#set-update").checked = !!s.update_check;
  $("#update-controls").hidden = !u.can_check;
  const btn = $("#update-check");
  btn.disabled = !!(u.checking || state.updateBusy);
  setText(btn, btn.disabled ? "Checking…" : "Check now");
  let line;
  if (!st) line = "Not checked yet.";
  else if (st.newer) line = `<a href="${esc(st.url)}" target="_blank" rel="noopener">Version ${esc(st.latest)} is out: download it</a>`;
  else if (st.latest) line = "You have the latest version.";
  else line = "No newer version yet.";
  setHTML($("#set-version"), `<p class="hint">You have version ${esc(d.version)}.</p>
    <p class="hint">${line}</p>
    ${st ? `<p class="hint">Last checked ${esc(ago(st.checked_at))}.</p>` : ""}`);
  const banner = $("#update-banner");
  const show = st?.newer && dismissedUpdate() !== st.latest;
  banner.hidden = !show;
  if (show && banner.dataset.version !== st.latest) {
    banner.dataset.version = st.latest;
    setHTML(banner, `<span>NattoWok ${esc(st.latest)} is out. You have ${esc(d.version)}.</span>
      <span class="actions"><a class="btn small primary" href="${esc(st.url)}" target="_blank" rel="noopener">See what's new and download</a>
      <button class="btn small ghost" id="update-later">Not now</button></span>`);
  }
}

async function checkUpdateNow() {
  state.updateBusy = true;
  renderUpdate(state.data);
  try {
    const st = await api("/api/update-check", { method: "POST" });
    toast(st.newer ? t("NattoWok {v} is out.", { v: st.latest }) : "You have the latest version.");
  } catch (e) {
    toastError(`Couldn't check: ${e.message}`);
  }
  state.updateBusy = false;
  await refresh();
}

async function updateLists() {
  state.listsBusy = true;
  renderSettings(state.data);
  try {
    const r = await api("/api/update-lists", { method: "POST" });
    const failed = [r.vendors, r.flaws].filter((x) => !x.ok).map((x) => x.message);
    toast(failed.length ? `Some lists couldn't be updated: ${failed.join("; ")}` : "Lists updated. The next scan uses them.");
  } catch (e) {
    toastError(`Couldn't update: ${e.message}`);
  }
  state.listsBusy = false;
  await refresh();
}

function renderHeader(d) {
  renderSettings(d);
  const net = d.report?.network;
  if (net) {
    const via = net.interface_label || net.interface;
    const next = d.next_scan_at ? ` · next scan ${until(d.next_scan_at)}` : "";
    const known = d.report.network_name;
    const label = $("#net-label");
    const where = known ? `<span translate="no">${esc(known)}</span>` : `<span>${net.wireless ? "Wi-Fi network" : "Wired network"}</span>`;
    setHTML(label, `${where} · <span>scanned ${esc(ago(d.report.finished_at))}</span>${next ? ` · <span>${esc(next.replace(/^ · /, ""))}</span>` : ""}`);
    const title = `${net.scan_range} via ${via}, this computer is ${net.ip}`;
    if (label.title !== shown(title, label)) label.title = title;
  }
  const scan = d.scan;
  const btn = $("#scan-btn");
  btn.disabled = scan.running;
  setText(btn.querySelector(".scan-label"), scan.running ? "Scanning…" : "Scan network");
  const jobName = scan.running ? "scan" : d.doctor.running ? "doctor" : d.speed?.running ? "speed" : d.room?.running ? "room" : null;
  const job = jobName && (jobName === "scan" ? scan : d[jobName]);
  $("#progress").hidden = !job;
  $("#progress-stop").dataset.job = jobName || "";
  if (job) {
    $("#progress-fill").style.width = `${Math.round(job.progress * 100)}%`;
    $("#progress-bar").setAttribute("aria-valuenow", String(Math.round(job.progress * 100)));
    // How many have answered so far, while that number still grows.
    const found = jobName === "scan" ? (scan.found || []).length : 0;
    setText($("#progress-text"), found ? `${t(`${job.phase}…`)} · ${t("{n} found", { n: found })}` : `${job.phase}…`);
  }
  renderScanError(scan);
}

// A scan that failed is said until the next one works, or it's hidden. One
// that someone stopped only gets a short word.
function renderScanError(scan) {
  const error = !scan.running && scan.error;
  const stopped = error && error.startsWith("Stopped.");
  if (stopped && state.stoppedAt && state.stoppedAt !== scan.finished_at) toast(error);
  state.stoppedAt = stopped ? scan.finished_at : state.stoppedAt || "none";
  const show = !!error && !stopped && state.hiddenError !== scan.finished_at;
  const bar = $("#scan-error");
  bar.dataset.at = scan.finished_at || "";
  if (show) setText($("#scan-error-text"), t("The last scan didn't work: {t_error}", { t_error: errorText(error) }));
  if (bar.hidden !== !show) {
    bar.hidden = !show;
    // Scrolled down, the bar is out of sight above.
    if (show && bar.getBoundingClientRect().bottom < 80) toastError(bar.firstElementChild.textContent);
  }
}

// Notes about how a scan went that only matter when something is missing.
const TECHNICAL_NOTE = /`ping` command|neighbor \(ARP\)/;

function scanNotes(report) {
  const notes = (report.notes || []).filter((n) => !(state.data.demo && n.startsWith("Demo data:")));
  const technical = notes.filter((n) => TECHNICAL_NOTE.test(n));
  return notes.filter((n) => !TECHNICAL_NOTE.test(n)).map((n) => `<div class="note"><span aria-hidden="true">ⓘ</span> ${esc(n)}</div>`).join("")
    + (technical.length ? `<details class="fold" data-key="scan-notes"><summary>This scan may have missed some details</summary>${technical.map((n) => `<p class="note">${esc(n)}</p>`).join("")}</details>` : "");
}

// The tab counts, the line under the Devices title and the filters.
function renderCounts(report) {
  if (!report) return;
  const online = report.devices.filter((x) => x.online).length;
  const offline = report.devices.length - online;
  setHTML($("#device-summary"), [
    `<span>${esc(t(staleReport(report) ? "{n} connected at the last scan" : "{n} connected", { n: online }))}</span>`,
    offline ? `<span>${esc(t("{n} offline", { n: offline }))}</span>` : "",
  ].filter(Boolean).join(" · "));
  const recovered = (state.data.recovered || []).map((n) => `<div class="note warn" role="status">⚠ <span translate="no">${esc(n)}</span></div>`);
  setHTML($("#notes"), asOfLine(report) + recovered.join("") + scanNotes(report));

  // A filter that would show nothing (or everything) isn't offered.
  for (const chip of $$("#filters .chip")) {
    const id = chip.dataset.filter;
    const n = report.devices.filter(FILTERS[id]).length;
    setText(chip.querySelector(".count"), n);
    chip.hidden = id !== "all" && id !== state.filter && (!n || n === report.devices.length);
  }
  setText($("#tab-devices-count"), online || "");
  const warnings = activeAll(report).filter((f) => f.severity !== "info").length;
  const tsc = $("#tab-security-count");
  setText(tsc, warnings || "");
  tsc.classList.toggle("alert", warnings > 0);
}

// What each filter shows. The words are explained in docs/ux-review.md.
const FILTERS = {
  all: () => true,
  online: (d) => d.online,
  new: (d) => d.online && d.is_new,
  unreviewed: (d) => needsReview(d),
  unknown: (d) => isUnrecognised(d),
  issues: (d) => activeFindings(d).length > 0,
  offline: (d) => !d.online,
};

function matches(d) {
  if (!(FILTERS[state.filter] || FILTERS.all)(d)) return false;
  if (!state.query) return true;
  const q = state.query.toLowerCase();
  return [name(d), d.name, d.ip, d.mac, d.vendor, d.hostname, d.model, d.netbios_name, KIND_LABELS[d.kind], t(KIND_LABELS[d.kind]), ...ownTags(d)]
    .some((v) => v && String(v).toLowerCase().includes(q));
}

// Shows one group of devices on the Devices tab, from anywhere.
function gotoFilter(filter) {
  clearSearch();
  state.scroll.devices = 0;
  selectTab("devices");
  setFilter(filter);
}

function clearSearch() {
  state.query = "";
  $("#search").value = "";
}

function ipKey(ip) {
  return ip.split(".").reduce((acc, o) => acc * 256 + Number(o), 0);
}

// Groups for the default view, in display order.
const GROUPS = [
  ["network", "Your network", ["router"]],
  ["people", "Phones and computers", ["phone", "tablet", "wearable", "computer", "virtual_machine"]],
  ["media", "TV, audio and games", ["tv", "speaker", "game_console"]],
  ["home", "Smart home and cameras", ["smart_home", "camera"]],
  ["office", "Printers, storage and servers", ["printer", "nas", "server"]],
  ["unknown", "Not identified yet", ["unknown"]],
];

function groupOf(d) {
  if (!d.online) return ["not_responding", "asleep"].includes(statusOf(d)) ? "quiet" : "offline";
  if (d.is_self || d.is_gateway) return "network";
  return GROUPS.find(([, , kinds]) => kinds.includes(d.kind))?.[0] || "unknown";
}

function groupedRows(devices) {
  const label = Object.fromEntries([...GROUPS.map(([id, l]) => [id, l]), ["quiet", "Not answering right now"], ["offline", "Offline"]]);
  const order = [...GROUPS.map(([id]) => id), "quiet", "offline"];
  const byGroup = new Map(order.map((id) => [id, []]));
  for (const d of devices) byGroup.get(groupOf(d)).push(d);
  return order.filter((id) => byGroup.get(id).length).map((id) => {
    const list = byGroup.get(id).sort((a, b) => (b.is_gateway - a.is_gateway) || name(a).localeCompare(name(b)));
    const head = `<h3 class="group-head" id="group-${id}">${label[id]} <span class="count">${list.length}</span></h3>`;
    const rows = `<div class="device-list">${someRows(list, id)}</div>`;
    if (id !== "offline") return `<section class="device-group" aria-labelledby="group-${id}">${head}${rows}</section>`;
    // Everything that ever visited adds up; folded, it doesn't bury the rest.
    const fold = list.length > FOLD_OVER && state.filter === "all" && !state.query;
    return fold
      ? `<details class="device-group sec-more" data-key="offline-fold" ${state.offlineOpen ? "open" : ""}><summary>${head}</summary>${longGoneNote()}${rows}</details>`
      : `<section class="device-group" data-key="offline-group" aria-labelledby="group-${id}">${head}${longGoneNote()}${rows}</section>`;
  }).join("");
}

const FOLD_OVER = 10;
const ROWS = 150;

// The first rows of a long list, and a button for more.
function someRows(list, id) {
  const most = state.rows?.[id] || ROWS;
  const left = list.length - most;
  return list.slice(0, most).map(deviceRow).join("")
    + (left > 0 ? `<button type="button" class="btn more-rows" data-more-rows="${esc(id)}">${esc(t("Show {n} more", { n: Math.min(left, ROWS) }))}</button>` : "");
}

function longGoneNote() {
  const n = state.data?.long_gone || 0;
  if (!n || state.query) return "";
  return `<p class="tidy changes"><span>${esc(n === 1 ? t("One of these hasn't been seen for 3 months, and you never named it.") : t("{n} of these haven't been seen for 3 months, and you never named them.", { n }))}</span>
    <button type="button" class="btn small" data-forget-gone>${n === 1 ? "Forget it" : "Forget them"}</button></p>`;
}

async function forgetLongGone() {
  try {
    const r = await api("/api/forget-long-gone", { method: "POST" });
    removedToast(r.count === 1 ? t("Forgot 1 device") : t("Forgot {n} devices", { n: r.count }), r);
  } catch (e) { toastError(e.message); }
  await refresh();
}

function sorted(devices) {
  const by = {
    ip: (a, b) => ipKey(a.ip) - ipKey(b.ip),
    name: (a, b) => name(a).localeCompare(name(b)),
    seen: (a, b) => new Date(b.last_seen || 0) - new Date(a.last_seen || 0),
  }[state.sort] || ((a, b) => ipKey(a.ip) - ipKey(b.ip));
  // Online devices always come first.
  return [...devices].sort((a, b) => (b.online - a.online) || by(a, b));
}

function deviceRow(d) {
  const badges = [];
  if (d.is_self) badges.push('<span class="badge good">This computer</span>');
  if (d.is_gateway) badges.push('<span class="badge info">Router</span>');
  if (d.is_new) badges.push('<span class="badge new">New</span>');
  if (activeFindings(d).length) badges.push(warningBadge(d));
  // Yours is the normal case, so it isn't badged; what still needs a look is.
  if (isUnrecognised(d)) badges.push('<span class="badge bad">Not recognised</span>');
  else if (needsReview(d)) badges.push('<span class="badge to-review">To review</span>');
  if (d.possible_match) badges.push(`<span class="badge info">Looks like ${esc(d.possible_match.name)}?</span>`);
  if (d.merged?.automatic && d.merged.unconfirmed) badges.push(`<span class="badge warn">${esc(t("Is this really {name}?", { name: d.merged.name }))}</span>`);
  // Interface words can be translated; the device's own details can't.
  const what = [
    d.model ? [d.model, false] : [`${t(KIND_LABELS[d.kind])}${sureness(d) === "Best guess" ? ` (${t("best guess")})` : ""}`, true],
    d.vendor ? [d.vendor, false] : d.private_mac ? ["Private address", true] : null,
  ].filter(Boolean).filter(([text], i, all) => all.findIndex(([x]) => x === text) === i);
  const meta = what.map(([text, ui]) => (ui ? `<span>${esc(text)}</span>` : `<span translate="no">${esc(text)}</span>`)).join(" · ");
  const status = state.live.on ? liveCell(d)
    : d.online ? ""
    : `<span>seen ${esc(ago(d.last_seen))}</span>`;
  const right = `<span class="mono">${esc(d.ip)}</span>${status}`;
  const live = state.live.status[d.id];
  const flash = state.live.on && live?.changed && Date.now() - live.changed < 15000 ? (live.up ? "flash-up" : "flash-down")
    : state.live.on && review.lookingFor === d.id ? "looking-for" : "";
  // Buttons may only hold phrasing content, so the row is built from spans.
  // Its name is the device name; the rest is read as its description.
  const rid = `dev-${String(d.id).replace(/[^A-Za-z0-9_-]/g, "-")}`;
  return `<button class="device ${d.online ? "" : "offline"} ${flash}" data-device="${esc(d.id)}" aria-labelledby="${rid}-n" aria-describedby="${rid}-b ${rid}-m ${rid}-r">
      <span class="kind-icon" aria-hidden="true">${icon(d.kind)}</span>
      <span class="device-main">
        <span class="title"><span class="name" id="${rid}-n" translate="no">${esc(name(d))}</span><span class="badges" id="${rid}-b">${badges.join("")}</span></span>
        <span class="meta" id="${rid}-m">${meta}${d.online && statusOf(d) === "online" ? "" : ` · <span title="${esc(t(STATUS_HINTS[statusOf(d)] || ""))}">${esc(t(STATUS_LABELS[statusOf(d)]))}</span>`}</span>
      </span>
      <span class="right" id="${rid}-r">${right}</span>
      <span class="chev" aria-hidden="true">›</span>
    </button>`;
}

function liveCell(d) {
  if (d.is_self) return '<span class="live on">● this computer</span>';
  const s = state.live.status[d.id];
  if (!s) return '<span class="live">checking…</span>';
  if (s.up) return `<span class="live on">● answering${s.rtt != null ? ` · ${s.rtt} ms` : ""}</span>`;
  if (s.everUp) return `<span class="live off">● stopped answering ${secondsAgo(s.since)}</span>`;
  return '<span class="live" title="Offline, or it doesn\'t answer quick checks, so live mode can\'t follow it">○ not answering</span>';
}

async function livePoll() {
  if (!state.live.on) return;
  try {
    const r = await api("/api/presence");
    const now = Date.now();
    for (const [id, rtt] of Object.entries(r.devices)) {
      const up = rtt !== null;
      const prev = state.live.status[id];
      if (!prev) {
        state.live.status[id] = { up, rtt, since: now, changed: null, everUp: up };
        continue;
      }
      if (prev.up !== up) {
        prev.since = now;
        prev.changed = now;
        const d = state.data?.report?.devices.find((x) => x.id === id);
        if (d && !up && prev.everUp) {
          toast(`${name(d)} just stopped answering. Is that what you unplugged?`, { label: "Name it", run: () => openDrawer(d.id) });
        } else if (d && up) {
          toast(`${name(d)} is answering again`, { label: "Open", run: () => openDrawer(d.id) });
        }
      }
      prev.up = up;
      prev.rtt = rtt;
      prev.everUp ||= up;
    }
    renderLiveBanner();
    if (state.data) renderDevices(state.data.report);
  } catch (e) {
    toastError(`Live check failed: ${e.message}`);
  }
  if (state.live.on) state.live.timer = setTimeout(livePoll, 2000);
}

function renderLiveBanner() {
  const d = review.lookingFor && reviewDevice(review.lookingFor);
  const seen = d && state.live.status[d.id];
  const hint = !seen || seen.up ? "Unplug or switch off things one at a time. When it stops answering, you've found it."
    : seen.everUp ? "It stopped answering: it's what you just switched off."
    : "It isn't answering right now, so switch it on or wake it first.";
  setHTML($("#live-banner"), `<span role="status">${d ? `<strong>${esc(t("Looking for {name}.", { name: name(d) }))}</strong> <span>${hint}</span>`
    : `<strong>Live view is on.</strong> <span>Every device is checked every 2 seconds. Unplug or switch off something and watch which one stops answering.</span>`}</span>
    <span class="actions">${review.paused ? `<button class="btn small primary" id="live-review">Back to review</button>` : ""}<button class="btn small" id="live-stop">Stop live view</button></span>`);
}

function setLive(on) {
  state.live.on = on;
  clearTimeout(state.live.timer);
  state.live.status = {};
  if (!on) Object.assign(review, { lookingFor: null, paused: false });
  $("#live-btn").setAttribute("aria-pressed", String(on));
  $("#live-btn").classList.toggle("active", on);
  $("#live-banner").hidden = !on;
  renderLiveBanner();
  document.body.classList.toggle("live-on", on);
  if (on) livePoll();
  if (state.data) renderDevices(state.data.report);
}

function renderDevices(report) {
  const list = $("#device-list");
  if (!report) {
    const scanning = state.data.scan.running;
    setHTML(list, `<div class="welcome">
      <h2>Welcome to NattoWok</h2>
      <p class="hint">It shows what's on your network, explains each device, and tells you when something needs your attention. Your network data stays on this computer.</p>
      <ol class="welcome-steps">
        <li class="${scanning ? "now" : ""}"><strong>Find your devices.</strong> ${scanning ? "Happening now, usually in less than a minute. NattoWok asks each device what it is." : "Press “Scan network” to start. It usually takes less than a minute."}</li>
        <li><strong>Say which are yours.</strong> A quick one-by-one review, so anything new stands out later.</li>
        <li><strong>Keep watching, if you like.</strong> Settings (the gear button) turns on automatic scans and alerts for new devices and security problems.</li>
      </ol>
    </div>${foundList(state.data)}`);
    $("#review-banner").hidden = true;
    // Nothing to search or filter yet.
    for (const id of ["#device-toolbar", "#live-btn", "#filter-status"]) $(id).hidden = true;
    return;
  }
  $("#device-toolbar").hidden = $("#live-btn").hidden = false;
  const shown = report.devices.filter(matches);
  renderFilterStatus(shown.length, report.devices.length);
  list.classList.toggle("grouped", state.sort === "group");
  setHTML(list, !shown.length ? nothingShown()
    : aloneNote(report) + (state.sort === "group" ? groupedRows(shown) : (state.filter === "offline" ? longGoneNote() : "") + someRows(sorted(shown), "all")));
  renderDeviceBanner(report);
}

// While something is filtered out: how much, and the way back.
function renderFilterStatus(shown, total) {
  const on = state.filter !== "all" || !!state.query;
  $("#filter-status").hidden = !on || !shown; // an empty list says it itself
  setText($("#search-count"), on ? t("Showing {n} of {total} devices", { n: shown, total }) : "");
}

function nothingShown() {
  const [title, text] = state.query ? [t("Nothing matches “{q}”", { q: state.query }), "Search looks at names, addresses, makers, types and tags."]
    : state.filter === "unreviewed" ? ["Nothing left to review", "You've answered for every connected device."]
    : state.filter === "issues" ? ["No warnings about single devices", "The Security tab also lists warnings about your network as a whole."]
    : state.filter === "new" ? ["Nothing new in the last scan", ""]
    : ["No devices match", ""];
  return `<div class="empty"><h3>${esc(title)}</h3>${text ? `<p>${esc(text)}</p>` : ""}<button type="button" class="btn" data-clear-filters>Show all devices</button></div>`;
}

// Nobody else answered: usually something stands between them, not an empty home.
const aloneOn = (report) => !report.devices.some((d) => d.online && !d.is_self && !d.is_gateway);

function aloneNote(report) {
  if (state.filter !== "all" || state.query || !aloneOn(report)) return "";
  return `<section class="panel" data-key="alone"><h3>No other devices answered</h3>
    <p>If you expected some, one of these is the usual reason:</p>
    <ul><li>This computer is on a guest network, which keeps devices from seeing each other.</li>
      <li>A VPN or firewall on this computer is blocking the scan. Turn it off for a moment and scan again.</li>
      <li>On a Mac, NattoWok needs to be allowed under System Settings, Privacy &amp; Security, Local Network.</li></ul>
    <button type="button" class="btn small changes" data-scan-now>Scan again</button></section>`;
}

// At most one thing to do, above the list: review what's open, then what to
// do about devices nobody knows.
function renderDeviceBanner(report) {
  const banner = $("#review-banner");
  const open = report.devices.filter(needsReview).length;
  const unknown = report.devices.filter((d) => d.online && isUnrecognised(d));
  let html = "";
  if (state.live.on) html = "";
  else if (state.filter === "unknown") {
    html = `<div class="unknown-help"><strong>What to do about a device you don't recognise</strong>${unknownAdvice()}</div>`;
  } else if (open && ["all", "unreviewed"].includes(state.filter)) {
    html = `<span><strong>${esc(open === 1 ? t("1 device to review") : t("{n} devices to review", { n: open }))}</strong> <span>Say which are yours, and anything you don't know stands out.</span></span>
    <span class="actions"><button class="btn small primary" id="review-start">Review one by one</button>
    ${open > 1 ? `<button class="btn small" id="trust-all">Choose several at once</button>` : ""}</span>`;
  } else if (unknown.length && state.filter === "all") {
    html = `<span><strong>${esc(unknown.length === 1 ? t("You don't recognise {name}", { name: name(unknown[0]) }) : t("You don't recognise {n} connected devices", { n: unknown.length }))}</strong> <span>Still connected.</span></span>
    <button class="btn small" data-goto-filter="unknown">What to do</button>`;
  }
  banner.hidden = !html;
  setHTML(banner, html);
}
