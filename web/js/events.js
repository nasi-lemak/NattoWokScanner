"use strict";
// Event handlers, phone access, settings, theme and start-up. Loaded last.

// ---------- events ----------

// Pages that aren't in the tab list; closing one goes back to the last tab.
const PAGES = ["settings", "room"];

function selectTab(tab, focus = false, remember = true) {
  const page = PAGES.includes(tab);
  if (!page) state.lastTab = tab;
  const from = state.tab;
  if (from !== tab) state.scroll[from] = window.scrollY;
  state.tab = tab;
  // The last tab stays the one the Tab key reaches.
  const keyTab = page ? state.lastTab || "overview" : tab;
  $$(".tabs [role=tab]").forEach((b) => {
    const on = b.dataset.tab === tab;
    b.setAttribute("aria-selected", String(on));
    b.tabIndex = b.dataset.tab === keyTab ? 0 : -1;
    if (on && focus) b.focus();
  });
  $$(".tab-panel").forEach((p) => (p.hidden = p.id !== `tab-${tab}`));
  $("#settings-btn").setAttribute("aria-pressed", String(tab === "settings"));
  // The tab is in the address, so Back works and a tab can be bookmarked.
  if (remember && location.hash.slice(1).split("/")[0] !== tab) history.pushState(null, "", `#${tab}`);
  // Each tab keeps its own place; pressing the current one goes to its top.
  window.scrollTo(0, from === tab ? 0 : state.scroll[tab] || 0);
}
// Tabs are told apart by their address, not by the browser's idea of where
// one long page was scrolled to.
history.scrollRestoration = "manual";
// A reload closes the details panel, so its step in the history goes too.
if (history.state?.device) history.replaceState(null, "", location.href);

function tabFromHash() {
  const [tab, section] = location.hash.slice(1).split("/");
  if (tab === "doctor" && section) state.internetSection = section;
  return /^[a-z]+$/.test(tab) && document.getElementById(`tab-${tab}`) ? tab : null;
}
function showTabFromHash() {
  const device = history.state?.device;
  if (device && device !== state.openDevice) return openDrawer(device, false);
  if (!device) closeDrawer(false);
  const tab = tabFromHash() || "overview";
  if (tab === state.tab) return tab === "doctor" ? renderDoctor(state.data) : undefined;
  // Back, Forward and opening a link follow the address; they don't add to it.
  if (tab === "settings") openSettings(false);
  else if (tab === "room") openRoom(false);
  else selectTab(tab, false, false);
}
window.addEventListener("popstate", showTabFromHash);

// Arrow keys move between tabs, as screen-reader users expect of a tab list.
$(".tabs").addEventListener("keydown", (e) => {
  const tabs = $$(".tabs [role=tab]").map((b) => b.dataset.tab);
  const i = tabs.indexOf(state.tab);
  const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
  if (next === undefined) return;
  e.preventDefault();
  selectTab(tabs[(next + tabs.length) % tabs.length], true);
});

function setFilter(filter) {
  state.filter = filter;
  $$("#filters .chip").forEach((c) => { c.classList.toggle("active", c.dataset.filter === filter); c.setAttribute("aria-pressed", String(c.dataset.filter === filter)); });
  if (!state.data) return;
  renderCounts(state.data.report);
  renderDevices(state.data.report);
}

document.addEventListener("click", async (e) => {
  const t = e.target.closest("[data-device],[data-tab],[data-filter],[data-goto-filter],[data-goto-tab],[data-ignore],[data-unignore],[data-export],#trust-all,#review-start,#doctor-btn,#speed-btn,#room-btn,#room-forget,[data-outage-log],#outage-report,[data-cov-remove],[data-internet-section],[data-goto-internet],[data-background],#update-lists,#update-check,#update-later,[data-scan-now],[data-start-review],[data-open-settings],[data-open-phone],[data-hide-guide],[data-open-room],[data-set-auto],[data-set-notify],[data-check-finding],[data-more-rows],[data-forget-gone],[data-clear-filters],#live-stop,#live-review");
  if (!e.target.closest(".menu")) {
    if (!$("#export-menu").hidden) setExportMenu(false);
    if (!$("#phone-menu").hidden && !e.target.closest("dialog")) setPhoneMenu(false);
  }
  if (!t) return;
  if (t.dataset.device) return openDrawer(t.dataset.device);
  if (t.dataset.tab) return selectTab(t.dataset.tab);
  if (t.dataset.internetSection) return selectInternetSection(t.dataset.internetSection);
  if (t.dataset.moreRows) {
    state.rows = { ...state.rows, [t.dataset.moreRows]: (state.rows?.[t.dataset.moreRows] || ROWS) + ROWS };
    return renderDevices(state.data.report);
  }
  if ("forgetGone" in t.dataset) return forgetLongGone();
  if ("clearFilters" in t.dataset) { clearSearch(); setFilter("all"); return $("#search").focus({ preventScroll: true }); }
  if (t.id === "live-stop") { setLive(false); return $("#live-btn").focus(); }
  if (t.id === "live-review") return backToReview();
  if (t.dataset.background) return setBackground(t.dataset.background);
  if (t.id === "update-lists") return updateLists();
  if (t.id === "update-check") return checkUpdateNow();
  if (t.id === "update-later") {
    try { localStorage.setItem("nattowok-update-later", $("#update-banner").dataset.version); } catch (_) { /* storage blocked */ }
    $("#update-banner").hidden = true;
    return;
  }
  if (t.dataset.gotoInternet) {
    selectTab("doctor");
    return selectInternetSection(t.dataset.gotoInternet);
  }
  if (t.dataset.filter) return setFilter(t.dataset.filter);
  if (t.dataset.gotoFilter) return gotoFilter(t.dataset.gotoFilter);
  if (t.dataset.gotoTab) { state.scroll[t.dataset.gotoTab] = 0; return selectTab(t.dataset.gotoTab); }
  if (t.dataset.export) {
    if (t.closest("#export-menu")) { setExportMenu(false); $("#export-btn").focus(); }
    try {
      const resp = await api(`/api/export/${t.dataset.export}`);
      const blob = await resp.blob();
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = (resp.headers.get("content-disposition") || "").match(/filename="([^"]+)"/)?.[1] || `network.${t.dataset.export}`;
      a.click();
      URL.revokeObjectURL(a.href);
    } catch (err) { toastError(err.message); }
    return;
  }
  try {
    if (t.dataset.ignore) return await setAccepted(t.dataset.ignore, true);
    if (t.dataset.unignore) return await setAccepted(t.dataset.unignore, false);
    if (t.id === "review-start") return startReview();
    if (t.id === "trust-all") return chooseSeveral();
    if ("startReview" in t.dataset) return startReview();
    if ("openRoom" in t.dataset) return openRoom();
    if (t.dataset.checkFinding) return checkFinding(t.dataset.checkFinding);
    if (t.dataset.setAuto) {
      if (await saveSettings({ auto_scan_minutes: Number(t.dataset.setAuto) })) toast("NattoWok now scans every hour. Settings can change that.");
      return;
    }
    if ("setNotify" in t.dataset) {
      if (await saveSettings({ notifications: true })) toast("Desktop notifications on");
      return;
    }
  if ("openSettings" in t.dataset) return openSettings(true, t.dataset.openSettings);
  if ("openPhone" in t.dataset) { window.scrollTo(0, 0); return $("#phone-btn").click(); }
  if ("hideGuide" in t.dataset) {
    setGuideHidden(true);
    renderOverview(state.data);
    toast("Hidden. Settings → About NattoWok shows it again.");
    return;
  }
    if ("scanNow" in t.dataset) return startScan();
    if (t.id === "doctor-btn") await api("/api/doctor", { method: "POST" });
    if (t.id === "speed-btn") await api("/api/speedtest", { method: "POST" });
    if (t.id === "room-btn") await api("/api/room-check", { method: "POST" });
    if (t.id === "room-forget") {
      if (!await ask({ title: "Delete every kept room check?", text: "This can't be undone.", ok: "Delete them" })) return;
      await api("/api/room-check", { method: "DELETE" });
      toast("Room checks deleted");
    }
    if (t.dataset.outageLog) {
      await api("/api/settings", { method: "PATCH", body: JSON.stringify({ outage_log: t.dataset.outageLog === "on" }) });
      toast(t.dataset.outageLog === "on" ? "Outage log on: checking once a minute" : "Outage log paused");
    }
    if (t.dataset.covRemove) {
      const room = t.dataset.covRemove;
      const r = await api(`/api/coverage/${encodeURIComponent(room)}`, { method: "DELETE" });
      removedToast(window.t("Removed {name}", { name: room }), r);
    }
    if (t.id === "outage-report") {
      const resp = await api("/api/outages/report?days=30");
      const a = document.createElement("a");
      a.href = URL.createObjectURL(await resp.blob());
      a.download = (resp.headers.get("content-disposition") || "").match(/filename="([^"]+)"/)?.[1] || "outage-report.md";
      a.click();
      URL.revokeObjectURL(a.href);
      return;
    }
    await refresh();
  } catch (err) { toastError(err.message); }
});

document.addEventListener("change", (e) => {
  if (e.target.id === "room-keep") {
    const hours = Number(e.target.value);
    saveSettings({ room_keep_hours: hours }).then((ok) =>
      ok && toast(hours ? "Room checks will be deleted automatically" : "Room checks won't be kept"));
  }
  if (e.target.id === "plan-schedule") {
    const n = Number(e.target.value);
    e.target.blur();
    saveSettings({ speed_tests_per_day: n }).then((ok) =>
      ok && toast(n ? "Scheduled speed tests on for this network" : "Scheduled speed tests off"));
  }
});
document.addEventListener("input", (e) => {
  if (e.target.id === "cov-room") state.covRoom = e.target.value;
});
document.addEventListener("submit", async (e) => {
  if (e.target.id === "plan-form") {
    e.preventDefault();
    const down = Number($("#plan-down").value);
    const up = Number($("#plan-up").value || 0);
    if (!(down > 0)) { toast("Enter your plan's download speed in Mbps"); return; }
    document.activeElement?.blur();
    if (await saveSettings({ plan_down_mbps: down, plan_up_mbps: up })) toast("Plan saved");
    return;
  }
  if (e.target.id !== "cov-form") return;
  e.preventDefault();
  const room = (state.covRoom || "").trim();
  if (!room) { toast("Type the room's name first"); $("#cov-room")?.focus(); return; }
  state.covBusy = true;
  document.activeElement?.blur();
  renderDoctor(state.data);
  try {
    await api("/api/coverage", { method: "POST", body: JSON.stringify({ room }) });
    toast(`Measured ${room}. Off to the next room!`);
    state.covRoom = "";
  } catch (err) { toastError(err.message); }
  state.covBusy = false;
  await refresh();
});

$("#scan-btn").onclick = startScan;
$("#offline-retry").onclick = () => refresh();
$("#error-close").onclick = () => { $("#error-toast").hidden = true; };
$("#scan-error-close").onclick = () => {
  state.hiddenError = $("#scan-error").dataset.at;
  $("#scan-error").hidden = true;
};
$("#progress-stop").onclick = async (e) => {
  const job = e.currentTarget.dataset.job;
  if (!job) return;
  try { await api(`/api/jobs/${job}/stop`, { method: "POST" }); } catch (err) { toastError(err.message); }
  refresh();
};
// ---------- phone access ----------

const ROLE_LABELS = { viewer: "View only", admin: "Can make changes" };

function pairedList(p) {
  if (!p.sessions.length) return `<p class="hint">No phones paired yet.</p>`;
  return `<ul class="paired-list">${p.sessions.map((x) => `<li>
      <div><strong translate="no">${esc(x.name)}</strong> <span class="badge">${esc(t(ROLE_LABELS[x.role] || x.role))}</span>
        <div class="hint">${esc(t("Last used {when}", { when: ago(x.last_used) }))}${x.last_ip ? ` · <span class="mono" translate="no">${esc(x.last_ip)}</span>` : ""}</div></div>
      <button class="btn small ghost" data-unpair="${esc(x.id)}" aria-label="${esc(t("Remove {name}", { name: x.name }))}">Remove</button>
    </li>`).join("")}</ul>`;
}

function clockTime(iso) {
  return new Date(iso).toLocaleTimeString(LOCALE(), { hour: "2-digit", minute: "2-digit" });
}

async function renderPhone(code) {
  const body = $("#phone-body");
  let p;
  try { p = await api("/api/phone"); } catch (e) { body.innerHTML = `<p class="hint">${esc(e.message)}</p>`; return; }
  if (!p.enabled) {
    body.innerHTML = `<p>See your network from your phone's browser. No app needed; the phone just has to be on the same Wi-Fi.</p>
      <button class="btn small primary" id="phone-on">Turn on</button>
      <p class="hint">Each phone pairs once with a code that works one time. You choose whether it can only look or can also make changes, and you can remove it at any time. It only works on the network you turn it on for.</p>
      ${p.sessions.length ? `<h5>Paired phones</h5>${pairedList(p)}` : ""}`;
    $("#phone-on").onclick = () => setPhone({ enabled: true });
    wireUnpair(body);
    return;
  }
  const paused = p.paused === "other_network" ? `<div class="pair-paused">
      <p>Paused: this computer is on a different network than the one you turned phone access on for.</p>
      <button class="btn small" id="phone-here">Allow on this network</button>
    </div>` : "";
  const pairing = code ? `<div class="pair-code-box">
      <div class="qr">${code.qr_svg || ""}</div>
      <p class="hint">Scan with the phone's camera, or open this on the phone and enter the code:</p>
      <p class="phone-url mono" translate="no">${esc(code.address || "")}</p>
      <p class="pair-code-big mono" translate="no">${esc(code.code)}</p>
      <p class="hint">${esc(t(ROLE_LABELS[code.role] || code.role))} · ${esc(t("Works once, until {time}", { time: clockTime(code.expires) }))}</p>
      <button class="btn small ghost" id="pair-done">Done</button>
    </div>` : `<div class="pair-start">
      <label for="pair-role">The phone can</label>
      <select id="pair-role"><option value="viewer">View only</option><option value="admin">Can make changes</option></select>
      <button class="btn small primary" id="pair-new">Pair a phone</button>
      ${p.code ? `<p class="hint">${esc(t("A code is waiting to be used until {time}. Making a new one cancels it.", { time: clockTime(p.code.expires) }))}</p>` : ""}
    </div>`;
  body.innerHTML = `${paused}${pairing}
    <h5>Paired phones</h5>${pairedList(p)}
    <div class="actions">
      ${p.sessions.length ? `<button class="btn small" id="unpair-all">Remove all</button>` : ""}
      ${p.always_on ? "" : `<button class="btn small danger" id="phone-off">Turn off</button>`}
    </div>
    <p class="hint">${p.always_on ? "NattoWok was started to be reachable from other devices, so this is always on." : "Turning it off keeps paired phones; they work again when you turn it back on."}</p>
    <p class="hint">The connection to phones isn't encrypted, so someone else on the same Wi-Fi could read what's shown. Use it on networks you trust, such as your home Wi-Fi.</p>`;
  $("#pair-new")?.addEventListener("click", async () => {
    try {
      const c = await api("/api/phone/code", { method: "POST", body: JSON.stringify({ role: $("#pair-role").value }) });
      await renderPhone(c);
    } catch (e) { toastError(e.message); }
  });
  $("#pair-done")?.addEventListener("click", () => renderPhone());
  $("#phone-here")?.addEventListener("click", () => setPhone({ here: true }));
  $("#phone-off")?.addEventListener("click", () => setPhone({ enabled: false }));
  $("#unpair-all")?.addEventListener("click", async () => {
    if (!await ask({ title: "Remove every paired phone?", text: "Each will need a new code to open NattoWok again.", ok: "Remove all" })) return;
    try { await api("/api/phone/sessions", { method: "DELETE" }); await renderPhone(); } catch (e) { toastError(e.message); }
  });
  wireUnpair(body);
}

function wireUnpair(body) {
  body.querySelectorAll("[data-unpair]").forEach((b) => b.addEventListener("click", async () => {
    if (!await ask({ title: "Unpair this phone?", text: "It will need a new code to open NattoWok again.", ok: "Unpair it" })) return;
    try { await api(`/api/phone/sessions/${encodeURIComponent(b.dataset.unpair)}`, { method: "DELETE" }); await renderPhone(); } catch (e) { toastError(e.message); }
  }));
}

async function setPhone(change) {
  try {
    await api("/api/phone", { method: "POST", body: JSON.stringify(change) });
    await renderPhone();
  } catch (e) { toastError(e.message); }
}

$("#delete-data").onclick = async () => {
  if (!await ask({ title: "Delete everything NattoWok remembers?", text: "Devices, names, notes, history, settings and paired phones. This can't be undone.", ok: "Delete everything" })) return;
  try {
    await api("/api/data", { method: "DELETE" });
    // This browser's own leftovers: theme, language, hidden guide.
    try {
      for (const k of Object.keys(localStorage)) if (k.startsWith("nattowok")) localStorage.removeItem(k);
    } catch (_) { /* storage off */ }
    location.replace("/");
  } catch (e) { toastError(e.message); }
};

if (ROLE !== "owner") {
  // Pairing more phones is done at the computer itself.
  $("#phone-btn").parentElement.hidden = true;
  // A paired phone can see how it's paired, and unpair itself.
  $("#paired-self").hidden = false;
  $("#paired-self-text").textContent = window.t(READ_ONLY ? "Paired as {name}: view only." : "Paired as {name}: can make changes.", { name: DEVICE_NAME });
  $("#unpair-self").onclick = async () => {
    if (!await ask({ title: "Unpair this phone?", text: "You'll need a new code from the computer to open NattoWok again.", ok: "Unpair it" })) return;
    try { await fetch("/api/pair", { method: "DELETE", headers: { "x-nattowok-token": TOKEN } }); } catch (_) { /* go anyway */ }
    location.replace("/pair");
  };
}

// The phone panel is a disclosure: the button says whether it's open, and
// Escape closes it and puts focus back on the button.
function setPhoneMenu(open) {
  const m = $("#phone-menu");
  const was = !m.hidden;
  m.hidden = !open;
  $("#phone-btn").setAttribute("aria-expanded", String(open));
  if (open && !was) {
    $("#export-menu").hidden = true;
    $("#export-btn").setAttribute("aria-expanded", "false");
    renderPhone();
  }
}
$("#phone-btn").onclick = () => setPhoneMenu($("#phone-menu").hidden);
$("#phone-menu").addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !e.target.closest("select")) {
    e.stopPropagation();
    setPhoneMenu(false);
    $("#phone-btn").focus();
  }
});

// Settings is a page of its own; the gear opens it and Done goes back.
function openSettings(remember = true, section = "") {
  selectTab("settings", false, remember);
  const title = (section && document.getElementById(section)) || $("#settings-title");
  title.focus();
  title.scrollIntoView({ block: section ? "center" : "nearest" });
  renderNetworks();
}
function closeSettings() {
  selectTab(state.lastTab || "overview");
  $("#settings-btn").focus();
}
function openRoom(remember = true) {
  selectTab("room", false, remember);
  $("#room-title").focus();
  window.scrollTo(0, 0);
}
function closeRoom() {
  selectTab(state.lastTab || "overview", true);
  $("[data-open-room]")?.focus();
}
$("#room-close").onclick = closeRoom;
$("#tab-room").addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !e.target.closest("select")) closeRoom();
});
$("#settings-btn").onclick = () => (state.tab === "settings" ? closeSettings() : openSettings());
$("#settings-close").onclick = closeSettings;
$("#tab-settings").addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !e.target.closest("select")) closeSettings();
});
$("#guide-show").onclick = () => {
  setGuideHidden(false);
  selectTab("overview");
  if (state.data) renderOverview(state.data);
  $("#guide")?.scrollIntoView({ block: "start" });
};

async function renderNetworks() {
  const el = $("#set-networks");
  if (ROLE !== "owner") return;
  let nets;
  try { nets = await api("/api/networks"); } catch (e) { setHTML(el, `<p class="hint">${esc(e.message)}</p>`); return; }
  setHTML(el, nets.length
    ? `<ul class="net-list">${nets.map((n) => `<li data-key="${esc(n.key)}"><span class="net-name"><strong translate="no">${esc(n.name || n.scan_range || n.key)}</strong>${n.current ? ` <span class="badge">${esc(t("This network"))}</span>` : ""}</span>
        <span class="hint">${n.name ? `<span translate="no">${esc(n.scan_range)}</span> · ` : ""}${esc(t("{n} devices", { n: n.devices }))} · ${n.last_scan ? esc(t("scanned {t_ago}", { t_ago: ago(n.last_scan) })) : esc(t("Not scanned yet"))}</span>
        <details class="fold changes" data-key="rename-${esc(n.key)}"><summary>${n.name ? "Rename" : "Give it a name"}</summary>
          <form data-rename="${esc(n.key)}"><input name="name" maxlength="60" autocomplete="off" aria-label="${esc(t("Name for {name}", { name: n.name || n.scan_range || n.key }))}" value="${esc(n.name || "")}">
          <button class="btn small">Save</button>${n.named ? `<button type="button" class="linklike" data-unname="${esc(n.key)}">Remove my name for it</button>` : ""}</form></details></li>`).join("")}</ul>`
    : `<p class="hint">No networks scanned yet.</p>`);
}
async function renameNetwork(key, name) {
  try {
    await api(`/api/networks/${encodeURIComponent(key)}`, { method: "PATCH", body: JSON.stringify({ name }) });
    const open = $(`#set-networks [data-key="rename-${key}"]`);
    if (open) open.open = false;
    await refresh();
    await renderNetworks();
    toast(name.trim() ? "Name saved" : "Name removed");
  } catch (e) {
    toastError(`Couldn't save: ${e.message}`);
  }
}
$("#set-networks").addEventListener("submit", (e) => {
  e.preventDefault();
  renameNetwork(e.target.dataset.rename, e.target.elements.name.value);
});
$("#set-networks").addEventListener("click", (e) => {
  const key = e.target.closest("[data-unname]")?.dataset.unname;
  if (key) renameNetwork(key, "");
});
async function saveSettings(patch) {
  try {
    await api("/api/settings", { method: "PATCH", body: JSON.stringify(patch) });
    await refresh();
    return true;
  } catch (e) {
    toastError(`Couldn't save: ${e.message}`);
    return false;
  }
}
$("#set-auto").onchange = (e) => saveSettings({ auto_scan_minutes: Number(e.target.value) }).then((ok) =>
  ok && toast(Number(e.target.value) ? "Automatic scans on" : "Automatic scans off"));
$("#set-notify").onchange = (e) => saveSettings({ notifications: e.target.checked });
$("#set-update").onchange = (e) => saveSettings({ update_check: e.target.checked }).then((ok) =>
  ok && toast(e.target.checked ? "NattoWok will check for a new version once a day" : "Daily version checks off"));
$("#set-forget").onchange = (e) => saveSettings({ forget_after_days: Number(e.target.value) }).then((ok) =>
  ok && toast(Number(e.target.value) ? "They'll be forgotten after a scan, once they've been gone that long" : "NattoWok keeps every device it has seen"));
$("#set-lang").innerHTML = Object.entries(I18N.languages)
  .map(([code, label]) => `<option value="${esc(code)}" ${code === I18N.lang ? "selected" : ""}>${esc(label)}</option>`).join("");
$("#set-lang").onchange = (e) => setLanguage(e.target.value);
const ALERT_FIELDS = {
  ntfy: `<p class="hint">Install the free ntfy app, then subscribe to the address below. Keep it private: anyone who knows it can read your alerts.</p>
    <input id="af-url" class="tags-input" aria-label="ntfy address">`,
  telegram: `<p class="hint">Create a bot with @BotFather, send it a message, then enter its token and your chat id.</p>
    <input id="af-token" class="tags-input" placeholder="Bot token (123456:ABC…)" aria-label="Bot token">
    <input id="af-chat" class="tags-input" placeholder="Chat id" aria-label="Chat id">`,
  discord: `<p class="hint">Channel settings → Integrations → Webhooks → New Webhook → Copy URL.</p>
    <input id="af-url" class="tags-input" placeholder="https://discord.com/api/webhooks/…" aria-label="Discord webhook address">`,
  webhook: `<p class="hint">NattoWok POSTs JSON with a title, message and the events. For Home Assistant, use an automation with a webhook trigger.</p>
    <input id="af-url" class="tags-input" placeholder="http://homeassistant.local:8123/api/webhook/…" aria-label="Webhook address">`,
};
$("#alert-kind").onchange = (e) => {
  const kind = e.target.value;
  $("#alert-fields").innerHTML = kind ? `${ALERT_FIELDS[kind]}<button class="btn small primary" id="alert-save">Save</button>` : "";
  if (kind === "ntfy") {
    const bytes = crypto.getRandomValues(new Uint8Array(10));
    $("#af-url").value = `https://ntfy.sh/nattowok-${[...bytes].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
  }
  $("#alert-save")?.addEventListener("click", async () => {
    const target = kind === "telegram"
      ? { kind, bot_token: $("#af-token").value.trim(), chat_id: $("#af-chat").value.trim() }
      : kind === "discord" ? { kind, webhook_url: $("#af-url").value.trim() } : { kind, url: $("#af-url").value.trim() };
    try {
      await api("/api/alerts", { method: "POST", body: JSON.stringify(target) });
      $("#alert-kind").value = "";
      $("#alert-fields").innerHTML = "";
      toast("Saved. Send a test to check it arrives.");
      await refresh();
    } catch (err) { toastError(err.message); }
  });
};
$("#alert-list").onclick = async (e) => {
  const remove = e.target.closest("[data-alert-remove]");
  try {
    if (remove) {
      const r = await api(`/api/alerts/${encodeURIComponent(remove.dataset.alertRemove)}`, { method: "DELETE" });
      removedToast("Alert removed", r);
      await refresh();
    } else if (e.target.id === "alert-test") {
      const results = await api("/api/alerts/test", { method: "POST" });
      const failed = results.filter((r) => r.error);
      if (failed.length) toastError(failed.map((r) => errorText(r.error)).join(" · "));
      else toast("Test sent. Check your phone.");
    }
  } catch (err) { toastError(err.message); }
};
$("#set-test").onclick = async () => {
  try { await api("/api/notify-test", { method: "POST" }); toast("Test notification sent"); } catch (e) { toastError(e.message); }
};
// Export is a menu: arrow keys move between items, Escape or Tab closes it.
function setExportMenu(open, focusItem = 0) {
  const m = $("#export-menu");
  m.hidden = !open;
  $("#export-btn").setAttribute("aria-expanded", String(open));
  if (open) {
    setPhoneMenu(false);
    const items = $$("#export-menu [role=menuitem]");
    items[(focusItem + items.length) % items.length]?.focus();
  }
}
new ResizeObserver(([x]) => document.documentElement.style.setProperty("--topbar", `${x.target.offsetHeight}px`)).observe($(".topbar"));
$("#export-btn").onclick = () => setExportMenu($("#export-menu").hidden);
$("#export-btn").addEventListener("keydown", (e) => {
  if (e.key === "ArrowDown" || e.key === "ArrowUp") {
    e.preventDefault();
    setExportMenu(true, e.key === "ArrowDown" ? 0 : -1);
  }
});
$("#export-menu").addEventListener("keydown", (e) => {
  const items = $$("#export-menu [role=menuitem]");
  const i = items.indexOf(document.activeElement);
  const next = { ArrowDown: i + 1, ArrowUp: i - 1, Home: 0, End: items.length - 1 }[e.key];
  if (next !== undefined) {
    e.preventDefault();
    items[(next + items.length) % items.length].focus();
  } else if (e.key === "Escape") {
    e.preventDefault();
    e.stopPropagation();
    setExportMenu(false);
    $("#export-btn").focus();
  } else if (e.key === "Tab") {
    setExportMenu(false);
  }
});
$("#scrim").onclick = () => closeDrawer();
// A search replaces the folded group; it opens again if it was open.
$("#device-list").addEventListener("toggle", (e) => {
  if (e.target.dataset.key === "offline-fold" && e.target.isConnected) state.offlineOpen = e.target.open;
}, true);
// One shared tooltip for chart segments.
document.addEventListener("mousemove", showChartTip);
// Touch screens have no hover: a tap shows the same.
document.addEventListener("pointerdown", (e) => { if (e.pointerType !== "mouse") showChartTip(e); });
document.addEventListener("scroll", () => { $("#chart-tip").hidden = true; }, { passive: true, capture: true });
function showChartTip(e) {
  const tip = $("#chart-tip");
  const target = e.target.closest?.("[data-tip]");
  if (!target) { tip.hidden = true; return; }
  tip.textContent = target.dataset.tip;
  tip.hidden = false;
  const x = Math.min(e.clientX + 12, window.innerWidth - tip.offsetWidth - 8);
  tip.style.left = `${x}px`;
  tip.style.top = `${e.clientY + 14}px`;
}
$("#live-btn").onclick = () => setLive(!state.live.on);
$("#search").oninput = (e) => { state.query = e.target.value.trim(); renderDevices(state.data?.report); };
$("#sort").onchange = (e) => { state.sort = e.target.value; renderDevices(state.data?.report); };

document.addEventListener("keydown", (e) => {
  // An open dialog closes itself first.
  if (document.querySelector("dialog[open]")) return;
  if (e.key === "Escape") closeDrawer();
  if (e.key === "/" && !["INPUT", "TEXTAREA"].includes(document.activeElement.tagName)) {
    e.preventDefault();
    // "/" searches what's on screen: changes there, devices everywhere else.
    if (state.tab === "timeline" && !$("#timeline-toolbar").hidden) return $("#event-search").focus();
    selectTab("devices");
    $("#search").focus();
  }
});

// Theme: follow the system unless the person chose one.
function applyTheme(theme) {
  if (theme) document.documentElement.dataset.theme = theme;
  else delete document.documentElement.dataset.theme;
  // The button says what it will do, so its name changes with the theme.
  const dark = theme ? theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
  const label = dark ? "Switch to light theme" : "Switch to dark theme";
  $("#theme-btn").setAttribute("aria-label", label);
  $("#theme-btn").title = label;
}
try { applyTheme(localStorage.getItem("nattowok-theme")); } catch (_) { /* storage blocked */ }
$("#theme-btn").onclick = () => {
  const dark = document.documentElement.dataset.theme
    ? document.documentElement.dataset.theme === "dark"
    : matchMedia("(prefers-color-scheme: dark)").matches;
  const next = dark ? "light" : "dark";
  applyTheme(next);
  try { localStorage.setItem("nattowok-theme", next); } catch (_) { /* storage blocked */ }
  $("#set-theme").value = next;
};
$("#set-theme").value = document.documentElement.dataset.theme || "";
$("#set-theme").onchange = (e) => {
  applyTheme(e.target.value);
  try { localStorage.setItem("nattowok-theme", e.target.value); } catch (_) { /* storage blocked */ }
};

// ---------- use it like an app ----------
// Browsers that can install the page say so with beforeinstallprompt; the
// others (Safari, Firefox on phones) need a few taps, which we spell out.
let installPrompt = null;
const runningAsApp = () => matchMedia("(display-mode: standalone)").matches || navigator.standalone === true;

function renderAppSection() {
  const section = $("#app-section");
  if (runningAsApp()) { section.hidden = true; return; }
  const ua = navigator.userAgent;
  const ios = /iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1);
  const android = /Android/.test(ua);
  let html;
  if (installPrompt) {
    html = `<p class="hint">Add NattoWok to your apps so it opens with one tap, in its own window.</p>
      <button class="btn small" id="install-app">Install as an app</button>`;
  } else if (ios) {
    html = `<p class="hint">In Safari, tap the Share button, then “Add to Home Screen”. NattoWok then opens from its own icon, full screen.</p>`;
  } else if (android) {
    html = `<p class="hint">Open the browser menu (⋮), then “Add to Home screen” or “Install app”.</p>`;
  } else {
    section.hidden = true;
    return;
  }
  if (!["localhost", "127.0.0.1", "[::1]"].includes(location.hostname)) {
    html += `<p class="hint">If the computer running NattoWok gets a new address on your network, scan its QR code again.</p>`;
  }
  $("#set-app").innerHTML = html;
  section.hidden = false;
  $("#install-app")?.addEventListener("click", async () => {
    const p = installPrompt;
    installPrompt = null;
    p.prompt();
    await p.userChoice.catch(() => null);
    renderAppSection();
  });
}

addEventListener("beforeinstallprompt", (e) => {
  e.preventDefault();
  installPrompt = e;
  renderAppSection();
});
addEventListener("appinstalled", () => { installPrompt = null; toast("NattoWok was added to your apps"); renderAppSection(); });
renderAppSection();

if (tabFromHash()) showTabFromHash();
// Opened on Settings, the network's name is only known once the data is here.
refresh().then(() => state.tab === "settings" && renderNetworks());
