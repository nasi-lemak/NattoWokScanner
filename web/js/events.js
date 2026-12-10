"use strict";
// Event handlers, phone access, settings, theme and start-up. Loaded last.

// ---------- events ----------

function selectTab(tab, focus = false) {
  state.tab = tab;
  $$(".tabs [role=tab]").forEach((b) => {
    const on = b.dataset.tab === tab;
    b.setAttribute("aria-selected", String(on));
    b.tabIndex = on ? 0 : -1;
    if (on && focus) b.focus();
  });
  $$(".tab-panel").forEach((p) => (p.hidden = p.id !== `tab-${tab}`));
}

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
  if (state.data) renderDevices(state.data.report);
}

document.addEventListener("click", async (e) => {
  const t = e.target.closest("[data-device],[data-tab],[data-filter],[data-goto-filter],[data-goto-tab],[data-ignore],[data-unignore],[data-export],#trust-all,#review-start,#doctor-btn,#speed-btn,#room-btn,#room-forget,[data-outage-log],#outage-report,[data-cov-remove],[data-internet-section],[data-goto-internet],[data-background],#update-lists,#update-check,#update-later");
  if (!e.target.closest(".menu")) {
    $("#export-menu").hidden = true;
    $("#settings-menu").hidden = true;
    $("#phone-menu").hidden = true;
  }
  if (!t) return;
  if (t.dataset.device) return openDrawer(t.dataset.device);
  if (t.dataset.tab) return selectTab(t.dataset.tab);
  if (t.dataset.internetSection) return selectInternetSection(t.dataset.internetSection);
  if (t.dataset.background) return setBackground(t.dataset.background);
  if (t.id === "update-lists") return updateLists();
  if (t.id === "update-check") return checkUpdateNow();
  if (t.id === "update-later") {
    try { localStorage.setItem("nattowok-update-later", $("#update-banner").dataset.version); } catch (_) { /* storage blocked */ }
    $("#update-banner").hidden = true;
    return;
  }
  if (t.dataset.gotoInternet) {
    $("#settings-menu").hidden = true;
    selectTab("doctor");
    return selectInternetSection(t.dataset.gotoInternet);
  }
  if (t.dataset.filter) return setFilter(t.dataset.filter);
  if (t.dataset.gotoFilter) { selectTab("devices"); return setFilter(t.dataset.gotoFilter); }
  if (t.dataset.gotoTab) return selectTab(t.dataset.gotoTab);
  if (t.dataset.export) {
    $("#export-menu").hidden = true;
    try {
      const resp = await api(`/api/export/${t.dataset.export}`);
      const blob = await resp.blob();
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = (resp.headers.get("content-disposition") || "").match(/filename="([^"]+)"/)?.[1] || `network.${t.dataset.export}`;
      a.click();
      URL.revokeObjectURL(a.href);
    } catch (err) { toast(err.message); }
    return;
  }
  try {
    if (t.dataset.ignore) { await api(`/api/findings/${encodeURIComponent(t.dataset.ignore)}/ignore`, { method: "POST" }); toast("Dismissed"); }
    if (t.dataset.unignore) await api(`/api/findings/${encodeURIComponent(t.dataset.unignore)}/ignore`, { method: "DELETE" });
    if (t.id === "review-start") return startReview();
    if (t.id === "trust-all") { const r = await api("/api/trust-all", { method: "POST" }); toast(`Marked ${r.trusted} devices as trusted`); }
    if (t.id === "doctor-btn") await api("/api/doctor", { method: "POST" });
    if (t.id === "speed-btn") await api("/api/speedtest", { method: "POST" });
    if (t.id === "room-btn") await api("/api/room-check", { method: "POST" });
    if (t.id === "room-forget") {
      if (!confirm(window.t("Delete every kept room check? This can't be undone."))) return;
      await api("/api/room-check", { method: "DELETE" });
      toast("Room checks deleted");
    }
    if (t.dataset.outageLog) {
      await api("/api/settings", { method: "PATCH", body: JSON.stringify({ outage_log: t.dataset.outageLog === "on" }) });
      toast(t.dataset.outageLog === "on" ? "Outage log on: checking once a minute" : "Outage log paused");
    }
    if (t.dataset.covRemove) await api(`/api/coverage/${encodeURIComponent(t.dataset.covRemove)}`, { method: "DELETE" });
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
  } catch (err) { toast(err.message); }
});

document.addEventListener("change", (e) => {
  if (e.target.id === "room-keep") {
    const hours = Number(e.target.value);
    saveSettings({ room_keep_hours: hours }).then(() =>
      toast(hours ? "Room checks will be deleted automatically" : "Room checks won't be kept"));
  }
  if (e.target.id === "plan-schedule") {
    const n = Number(e.target.value);
    e.target.blur();
    saveSettings({ speed_tests_per_day: n }).then(() =>
      toast(n ? "Scheduled speed tests on for this network" : "Scheduled speed tests off"));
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
    await saveSettings({ plan_down_mbps: down, plan_up_mbps: up });
    toast("Plan saved");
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
  } catch (err) { toast(err.message); }
  state.covBusy = false;
  await refresh();
});

$("#scan-btn").onclick = async () => {
  try { await api("/api/scan", { method: "POST" }); } catch (e) { toast(e.message); }
  refresh();
};
// ---------- phone access ----------

async function renderPhone() {
  const body = $("#phone-body");
  let p;
  try { p = await api("/api/phone"); } catch (e) { body.innerHTML = `<p class="hint">${esc(e.message)}</p>`; return; }
  if (!p.enabled) {
    body.innerHTML = `<p>See your network from your phone's browser. No app needed; the phone just has to be on the same Wi-Fi.</p>
      <button class="btn small primary" id="phone-on">Turn on</button>
      <p class="hint">NattoWok makes a private link for it. Anyone on your Wi-Fi with that link can use the dashboard, so only share it with people you trust.</p>`;
    $("#phone-on").onclick = () => setPhone({ enabled: true });
    return;
  }
  body.innerHTML = `<div class="qr">${p.qr_svg || ""}</div>
    <p class="hint">Scan with your phone's camera, or open:</p>
    <p class="phone-url mono">${esc(p.url)}</p>
    <div class="actions">
      <button class="btn small" id="phone-copy">Copy link</button>
      ${p.always_on ? "" : `<button class="btn small" id="phone-new">Make a new link</button>
      <button class="btn small danger" id="phone-off">Turn off</button>`}
    </div>
    <p class="hint">${p.always_on ? "NattoWok was started to be reachable from other devices, so this is always on." : "A new link stops the old one working."}</p>
    <p class="hint">Once it's open on the phone, add it to the home screen to open it like an app (see the bell menu there).</p>`;
  $("#phone-copy").onclick = async () => {
    try { await navigator.clipboard.writeText(p.url); toast("Link copied"); } catch (_) { toast(p.url); }
  };
  $("#phone-new")?.addEventListener("click", () => setPhone({ new_key: true }));
  $("#phone-off")?.addEventListener("click", () => setPhone({ enabled: false }));
}

async function setPhone(change) {
  try {
    await api("/api/phone", { method: "POST", body: JSON.stringify(change) });
    await renderPhone();
  } catch (e) { toast(e.message); }
}

// On the phone itself there's nothing to set up.
if (!["localhost", "127.0.0.1", "[::1]"].includes(location.hostname)) $("#phone-btn").parentElement.hidden = true;

$("#phone-btn").onclick = () => {
  const m = $("#phone-menu");
  m.hidden = !m.hidden;
  $("#phone-btn").setAttribute("aria-expanded", String(!m.hidden));
  $("#settings-menu").hidden = true;
  $("#export-menu").hidden = true;
  if (!m.hidden) renderPhone();
};

$("#settings-btn").onclick = () => {
  const m = $("#settings-menu");
  m.hidden = !m.hidden;
  $("#export-menu").hidden = true;
  $("#phone-menu").hidden = true;
  $("#settings-btn").setAttribute("aria-expanded", String(!m.hidden));
};
async function saveSettings(patch) {
  try {
    await api("/api/settings", { method: "PATCH", body: JSON.stringify(patch) });
    await refresh();
  } catch (e) { toast(`Couldn't save: ${e.message}`); }
}
$("#set-auto").onchange = (e) => saveSettings({ auto_scan_minutes: Number(e.target.value) }).then(() =>
  toast(Number(e.target.value) ? "Automatic scans on" : "Automatic scans off"));
$("#set-notify").onchange = (e) => saveSettings({ notifications: e.target.checked });
$("#set-update").onchange = (e) => saveSettings({ update_check: e.target.checked }).then(() =>
  toast(e.target.checked ? "NattoWok will check for a new version once a day" : "Daily version checks off"));
// Each language is listed in its own name, so anyone can find theirs.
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
    } catch (err) { toast(err.message); }
  });
};
$("#alert-list").onclick = async (e) => {
  const remove = e.target.closest("[data-alert-remove]");
  try {
    if (remove) {
      await api(`/api/alerts/${remove.dataset.alertRemove}`, { method: "DELETE" });
      await refresh();
    } else if (e.target.id === "alert-test") {
      const results = await api("/api/alerts/test", { method: "POST" });
      const failed = results.filter((r) => r.error);
      toast(failed.length ? failed.map((r) => r.error).join(" · ") : "Test sent. Check your phone.");
    }
  } catch (err) { toast(err.message); }
};
$("#set-test").onclick = async () => {
  try { await api("/api/notify-test", { method: "POST" }); toast("Test notification sent"); } catch (e) { toast(e.message); }
};
$("#export-btn").onclick = () => {
  const m = $("#export-menu");
  m.hidden = !m.hidden;
  $("#settings-menu").hidden = true;
  $("#phone-menu").hidden = true;
  $("#export-btn").setAttribute("aria-expanded", String(!m.hidden));
};
$("#scrim").onclick = closeDrawer;
// One shared tooltip for chart segments.
document.addEventListener("mousemove", (e) => {
  const tip = $("#chart-tip");
  const target = e.target.closest?.("[data-tip]");
  if (!target) { tip.hidden = true; return; }
  tip.textContent = target.dataset.tip;
  tip.hidden = false;
  const x = Math.min(e.clientX + 12, window.innerWidth - tip.offsetWidth - 8);
  tip.style.left = `${x}px`;
  tip.style.top = `${e.clientY + 14}px`;
});
$("#live-btn").onclick = () => setLive(!state.live.on);
$("#live-stop").onclick = () => setLive(false);
$("#search").oninput = (e) => { state.query = e.target.value.trim(); renderDevices(state.data?.report); };
$("#sort").onchange = (e) => { state.sort = e.target.value; renderDevices(state.data?.report); };

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") closeDrawer();
  if (e.key === "/" && !["INPUT", "TEXTAREA"].includes(document.activeElement.tagName)) {
    e.preventDefault();
    selectTab("devices");
    $("#search").focus();
  }
});

// Theme: follow the system unless the person chose one.
function applyTheme(theme) {
  if (theme) document.documentElement.dataset.theme = theme;
  else delete document.documentElement.dataset.theme;
}
try { applyTheme(localStorage.getItem("nattowok-theme")); } catch (_) { /* storage blocked */ }
$("#theme-btn").onclick = () => {
  const dark = document.documentElement.dataset.theme
    ? document.documentElement.dataset.theme === "dark"
    : matchMedia("(prefers-color-scheme: dark)").matches;
  const next = dark ? "light" : "dark";
  applyTheme(next);
  try { localStorage.setItem("nattowok-theme", next); } catch (_) { /* storage blocked */ }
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

refresh();
