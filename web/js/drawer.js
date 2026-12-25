"use strict";
// The device details panel.

// ---------- device drawer ----------

function webLinks(d) {
  const httpPorts = { 80: "http", 81: "http", 8080: "http", 8000: "http", 8123: "http", 5000: "http", 3000: "http", 443: "https", 8443: "https", 5001: "https", 9443: "https", 32400: "http" };
  return (d.open_ports || []).filter((p) => httpPorts[p.port]).map((p) => {
    const scheme = httpPorts[p.port];
    const port = (scheme === "http" && p.port === 80) || (scheme === "https" && p.port === 443) ? "" : `:${p.port}`;
    return `<a class="btn small" target="_blank" rel="noopener noreferrer" href="${scheme}://${esc(d.ip)}${port}/">Open ${scheme === "https" ? "secure " : ""}web page${port}</a>`;
  });
}

// Devices people print, cast or play to: connection help goes first for these.
const CONNECT_KINDS = ["printer", "tv", "speaker", "game_console", "nas"];

// "a printer", "an access point".
function withArticle(noun) {
  return `${/^[aeiou]/.test(noun) ? "an" : "a"} ${noun}`;
}

// Whose it is: the question, the answer so far, and what each means.
function answerSection(d) {
  if (d.is_self || (d.is_gateway && !isUnrecognised(d))) return "";
  const yours = d.review === "yours";
  const unknown = isUnrecognised(d);
  const means = yours ? "NattoWok won't point it out again. That doesn't mean it's safe: security checks carry on as for any device."
    : unknown ? "It stays marked until you change that, and takes up to 8 points off the health score while it's connected."
    : "Not sure? The clues below may help.";
  return `<div class="section answer" role="group" aria-labelledby="answer-title">
      <h3 id="answer-title">Is it yours?</h3>
      <div class="actions changes">
        <button type="button" class="btn small" id="dev-mine" aria-pressed="${yours}">${yours ? "✓ " : ""}<span>Yes, it's mine</span></button>
        <button type="button" class="btn small" id="dev-unknown" aria-pressed="${unknown}">${unknown ? "✓ " : ""}<span>I don't recognise it</span></button>
        ${!yours && d.online ? `<button type="button" class="btn small" id="dev-find">Help me find it</button>` : ""}
        ${yours || unknown ? `<button type="button" class="linklike" id="dev-clear">Take the answer back</button>` : ""}
      </div>
      <p class="hint"><strong class="viewer-only">${yours ? "Marked as yours." : unknown ? "Not recognised." : "Not reviewed yet."}</strong> <span>${means}</span></p>
      ${unknown ? `<details class="fold" open data-key="unknown-help"><summary>What to do about it</summary>${unknownAdvice()}</details>` : ""}
    </div>`;
}

// What happened to this device, newest first, and the way to all of it.
function deviceHistory(d) {
  const mine = (changes.all || state.data.events || []).filter((e) => e.device_id === d.id).slice(0, 4);
  if (!mine.length) return "";
  return `<div class="section"><h3>What changed</h3>
      <ul class="ov-events">${mine.map((e) => `<li><span class="time">${esc(ago(e.at))}</span><span>${esc(e.message)}</span></li>`).join("")}</ul>
      <button type="button" class="linklike" id="dev-events">See all its changes</button></div>`;
}

function detailRows(rows) {
  return `<dl class="kv">${rows.filter(([, v]) => v).map(([k, v, ui]) => `<dt>${esc(k)}</dt><dd${ui ? "" : ' translate="no"'}>${esc(v)}</dd>`).join("")}</dl>`;
}

function renderDrawer(d) {
  const ev = d.evidence || [];
  const now = statusOf(d) === "online" && recentReport(state.data.report);
  const main = [
    ["Model", d.model],
    ["Manufacturer", d.vendor || (d.private_mac ? "Hidden. This device uses a private Wi-Fi address, so its maker isn't visible. That's a normal privacy feature on phones and laptops." : null), !d.vendor],
    ["IP address", d.ip],
    ["MAC address", d.mac],
    ["First seen", when(d.first_seen)],
    ["Last seen", now ? "Now" : `${when(d.last_seen)} (${t(ago(d.last_seen))})`, true],
  ];
  const technical = [
    ["Hostname", d.hostname],
    ["Windows name", d.netbios_name],
    ["UPnP name", d.upnp?.friendly_name],
    ["Response time", d.latency_ms != null ? `${d.latency_ms} ms` : null],
  ];
  const announces = (d.advertised || []).length
    ? `<h4>Announces itself as</h4><ul class="ports">${d.advertised.map((a) => `<li><span class="mono">${a.port ?? ""}</span><span>${esc(a.description)}</span><span></span>${a.instance ? `<span class="banner-text" translate="no">${esc(a.instance)}</span>` : ""}</li>`).join("")}</ul>` : "";
  const more = technical.some(([, v]) => v) || announces
    ? `<details class="fold" data-key="technical"><summary>More technical details</summary>${detailRows(technical)}${announces}</details>` : "";
  const issues = deviceFindings(d);
  const exposed = mappingsFor(d);
  const links = webLinks(d);
  const status = statusOf(d);
  const sure = sureness(d);
  const locked = READ_ONLY ? "disabled" : "";
  setHTML($("#drawer-body"), `
    <h2 class="sr-only" translate="no">${esc(name(d))}</h2>
    <div class="drawer-head">
      <div class="kind-icon">${icon(d.kind)}</div>
      <div class="drawer-id">
        <input class="name-input" id="dev-name" value="${esc(name(d))}" aria-label="Device name" placeholder="${esc(d.name)}" autocomplete="off" ${locked}>
        <div class="kind-line"><select id="dev-kind" aria-label="Device type" ${locked}>${kindOptions(d)}</select></div>
        <p class="state-line"><strong>${esc(t(STATUS_LABELS[status]))}</strong> · <span class="mono" translate="no">${esc(d.ip)}</span> <button type="button" class="linklike" id="act-copy">Copy IP</button></p>
      </div>
      <button class="btn ghost icon-only close" id="drawer-close" aria-label="Close">✕</button>
    </div>
    ${status !== "online" && STATUS_HINTS[status] ? `<p class="hint">${esc(t(STATUS_HINTS[status]))}</p>` : ""}
    ${d.possible_match ? `<div class="match-card">
      <strong>Is this ${esc(d.possible_match.name)}?</strong>
      <p>It looks like a device you've seen before that's now offline. Devices can come back under a new hardware address, for example when a phone changes its private Wi-Fi address.</p>
      <ul>${d.possible_match.reasons.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
      <div class="actions changes"><button class="btn small primary" id="match-yes">Yes, same device</button><button class="btn small" id="match-no">No, it's a different one</button></div>
    </div>` : ""}
    ${mergedCard(d)}
    ${answerSection(d)}
    ${issues.length ? `<div class="section"><h3>Security</h3>${issues.map((f) => findingCard(f, [], d)).join("")}</div>` : ""}
    ${exposed.length ? `<div class="section"><h3>Reachable from the internet</h3><ul class="ports">${exposed.map((m) => `<li><span class="mono">${m.external_port}</span><span>${esc(m.protocol)} → port ${m.internal_port}</span><span></span>${m.description ? `<span class="banner-text">Opened by "${esc(m.description)}"</span>` : ""}</li>`).join("")}</ul></div>` : ""}
    ${!d.is_self && CONNECT_KINDS.includes(d.kind) ? whySection(d) : ""}

    <div class="section">
      <h3>${d.kind === "unknown" ? "What we know about it" : `Why we think it's ${d.kind === "smart_home" ? "a smart-home device" : withArticle((KIND_LABELS[d.kind] || "").split(" /")[0].toLowerCase())}`}</h3>
      ${d.kind === "unknown"
        ? `<p>This device didn't reveal much about itself. That's common for small gadgets, and not a sign of trouble. Try “Check all ports” below, or open its web page if it has one.</p>`
        : `<p><strong>${esc(sure)}</strong>${d.detected_kind ? "" : ` <span class="hint">${d.confidence}% sure</span>`}${sure === "Best guess" ? `<br><span class="hint">Few clues, so this may be wrong. You can pick the right type at the top.</span>` : ""}</p>`}
      <ul class="evidence">${ev.map((e) => `<li><span class="src">${esc(e.source)}</span><span>${esc(e.detail)}</span></li>`).join("")}</ul>
    </div>

    ${!d.is_self ? `<div class="section"><h3>When it's around</h3><p>${esc(presenceSummary(d))}</p>${presenceChart(d)}</div>` : ""}
    ${deviceHistory(d)}

    <div class="section"><h3>Details</h3>${detailRows(main)}${more}</div>

    <div class="section">
      <h3>Open services</h3>
      ${(d.open_ports || []).length
        ? `<ul class="ports">${d.open_ports.map((p) => `<li><span class="mono">${p.port}</span><span>${esc(p.service)}</span><span></span>${p.banner ? `<span class="banner-text" translate="no">${esc(p.banner)}</span>` : ""}</li>`).join("")}</ul>`
        : `<p class="hint">${state.data.report.scope?.ports === false ? "Open ports weren't checked in this scan." : "None of the common ports are open."}</p>`}
      ${links.length ? `<div class="actions spaced">${links.join("")}</div>` : ""}
    </div>

    <div class="section">
      <h3>Your notes</h3>
      <label class="field-label" for="dev-tags">Tags, separated by commas</label>
      <input class="tags-input" id="dev-tags" placeholder="kids, upstairs" value="${esc(ownTags(d).join(", "))}" ${locked}>
      <label class="field-label" for="dev-notes">Notes</label>
      <textarea id="dev-notes" placeholder="Where it is, who owns it…" ${locked}>${esc(d.notes || "")}</textarea>
    </div>

    <div class="section">
      <h3>Actions</h3>
      <div class="actions">
        ${d.mac && !d.is_self ? `<button class="btn small changes" id="act-wake" title="Send a Wake-on-LAN packet">Wake up</button>` : ""}
        ${d.online ? `<button class="btn small changes" id="act-deep" ${state.deepScan === d.id ? "disabled" : ""}>${state.deepScan === d.id ? "Checking ~1,100 ports…" : "Check all ports"}</button>` : ""}
        ${!d.is_self ? `<button class="btn small danger changes" id="act-forget">Forget device</button>` : ""}
      </div>
    </div>
    ${!d.is_self && !CONNECT_KINDS.includes(d.kind) ? whySection(d) : ""}`);
  wireDrawer(d);
}

// "Why can't I print or cast to it?" Results are kept per device so the
// drawer's periodic re-render doesn't wipe them.
function whySection(d) {
  const w = state.why?.[d.id];
  const intro = `<div class="why-head"><div><h3>Can't print, cast or connect to it?</h3>
      <p class="hint">Checks whether it's on, where it went, whether its service answers, and whether phones can find it.</p></div>
      <button class="btn small ${w && !w.running ? "" : "primary"}" id="act-why" ${w?.running ? "disabled" : ""}>${w?.running ? "Checking…" : w ? "Check again" : "Find out why"}</button></div>`;
  if (!w || w.running || !w.help) return `<div class="section why">${intro}${w?.error ? `<p class="badge bad">${esc(errorText(w.error))}</p>` : ""}</div>`;
  const h = w.help;
  const tone = { pass: "pass", skip: "pass", warn: "warn", fail: "fail" }[h.status];
  const checks = h.checks.map((c) => `<div class="check">
      <div class="head"><strong>${esc(c.title)}</strong><span class="badge ${{ pass: "good", warn: "warn", fail: "bad", skip: "" }[c.status]}">${esc({ pass: "ok", warn: "problem", fail: "problem", skip: "note" }[c.status])}</span></div>
      <p>${esc(c.detail)}</p>${c.advice ? `<p class="advice">💡 ${esc(c.advice)}</p>` : ""}</div>`).join("");
  return `<div class="section why">${intro}
    <div class="verdict ${tone}"><p><strong>${esc(h.headline)}</strong></p></div>
    ${checks}
    <p class="hint" style="margin-top:10px"><strong>Also check on the phone or computer that can't connect:</strong></p>
    <ul class="reasons hint">${h.tips.map((t) => `<li>${esc(t)}</li>`).join("")}</ul>
  </div>`;
}

// A merge with an earlier entry: ask about one NattoWok made on its own,
// and offer to undo any recent one.
function mergedCard(d) {
  const m = d.merged;
  if (!m) return "";
  if (m.automatic && m.unconfirmed) {
    return `<div class="match-card" id="merged-card">
      <strong>${esc(t("Is this really {name}?", { name: m.name }))}</strong>
      <p>NattoWok thinks it's the same device with a new hardware address, so it kept the name and history.${m.was_trusted ? ` <span>It was marked as recognised; that comes back once you confirm.</span>` : ""}</p>
      <ul>${m.reasons.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
      <div class="actions"><button class="btn small primary" id="merged-yes">${esc(t("Yes, it's {name}", { name: m.name }))}</button><button class="btn small" id="merged-undo">No, it's a different device</button></div>
    </div>`;
  }
  // Older merges are history; the CLI can still undo them.
  if (Date.now() - new Date(m.at) > 7 * 86400000) return "";
  return `<p class="hint merged-note"><span>${esc(t("Merged with {name} {when}.", { name: m.name, when: t(ago(m.at)) }))}</span> <button class="linklike" id="merged-undo">Undo</button></p>`;
}

async function undoMerge(d) {
  try {
    const r = await api(`/api/devices/${encodeURIComponent(d.id)}/undo-merge`, { method: "POST" });
    toast(t("Separated: {name} is its own device again.", { name: r.earlier }));
    await refresh();
  } catch (e) { toastError(e.message); }
}

// Says it's saved only once it is.
async function saveDevice(id, patch, saved) {
  try {
    await api(`/api/devices/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify(patch) });
    toast(saved);
    await refresh();
  } catch (e) {
    toastError(`Couldn't save: ${e.message}`);
  }
}

function wireDrawer(d) {
  $("#drawer-close").onclick = () => closeDrawer();
  const yes = $("#match-yes");
  if (yes) yes.onclick = async () => {
    try {
      const r = await api(`/api/devices/${encodeURIComponent(d.id)}/merge`, { method: "POST", body: JSON.stringify({ other: d.possible_match.id }) });
      toast(t("Got it: this is {name}. Its name and history carry over.", { name: r.name }), { label: t("Undo"), run: () => undoMerge(d) });
      await refresh();
    } catch (e) { toastError(e.message); }
  };
  const mergedYes = $("#merged-yes");
  if (mergedYes) mergedYes.onclick = async () => {
    try {
      const r = await api(`/api/devices/${encodeURIComponent(d.id)}/confirm-match`, { method: "POST" });
      toast(t("Confirmed: this is {name}.", { name: r.name }));
      await refresh();
    } catch (e) { toastError(e.message); }
  };
  const mergedUndo = $("#merged-undo");
  if (mergedUndo) mergedUndo.onclick = () => undoMerge(d);
  const no = $("#match-no");
  if (no) no.onclick = async () => {
    try {
      await api(`/api/devices/${encodeURIComponent(d.id)}/not-same`, { method: "POST", body: JSON.stringify({ other: d.possible_match.id }) });
      toast("Noted. Give this one its own name.");
      await refresh();
      $("#dev-name")?.focus();
    } catch (e) { toastError(e.message); }
  };
  const nameInput = $("#dev-name");
  nameInput.onchange = () => {
    const v = nameInput.value.trim();
    saveDevice(d.id, { custom_name: v === d.name ? "" : v }, "Name saved");
  };
  // Braces matter: a handler that returns false cancels the key.
  nameInput.onkeydown = (e) => { if (e.key === "Enter") nameInput.blur(); };
  for (const [id, answer] of [["#dev-mine", "yours"], ["#dev-unknown", "unrecognised"], ["#dev-clear", ""]]) {
    const b = $(id);
    if (b) b.onclick = () => { if (b.getAttribute("aria-pressed") !== "true") answerFor(d, answer); };
  }
  const find = $("#dev-find");
  if (find) find.onclick = () => findByUnplugging(d);
  const all = $("#dev-events");
  if (all) all.onclick = () => { leaveDrawer("timeline"); showChangesOf(name(d)); };
  $("#dev-kind").onchange = (e) => saveDevice(d.id, { kind: e.target.value }, "Type saved");
  // The answer is kept as a tag of its own; it isn't shown as one.
  $("#dev-tags").onchange = (e) => saveDevice(d.id, { tags: [...e.target.value.split(","), ...(isUnrecognised(d) ? [UNRECOGNISED] : [])] }, "Tags saved");
  $("#dev-notes").onchange = (e) => saveDevice(d.id, { notes: e.target.value }, "Notes saved");
  $("#act-copy").onclick = async () => {
    try { await navigator.clipboard.writeText(d.ip); toast(`Copied ${d.ip}`); } catch (_) { toast(d.ip); }
  };
  const wake = $("#act-wake");
  if (wake) wake.onclick = async () => {
    try { await api(`/api/devices/${encodeURIComponent(d.id)}/wake`, { method: "POST" }); toast("Wake-up packet sent. Give it a minute to boot."); } catch (e) { toastError(e.message); }
  };
  const why = $("#act-why");
  if (why) why.onclick = async () => {
    state.why = state.why || {};
    state.why[d.id] = { running: true };
    renderDrawer(d);
    try {
      state.why[d.id] = { help: await api(`/api/devices/${encodeURIComponent(d.id)}/why`, { method: "POST" }) };
    } catch (e) {
      state.why[d.id] = { error: e.message };
    }
    const fresh = state.data.report?.devices.find((x) => x.id === d.id) || d;
    if (state.openDevice === d.id) renderDrawer(fresh);
  };
  const deep = $("#act-deep");
  if (deep) deep.onclick = async () => {
    // Kept in state, so a refresh while it runs doesn't re-enable the button.
    state.deepScan = d.id;
    renderDrawer(d);
    try {
      const ports = await api(`/api/devices/${encodeURIComponent(d.id)}/deep-scan`, { method: "POST" });
      toast(`${ports.length} open port${ports.length === 1 ? "" : "s"} found`);
    } catch (e) { toastError(e.message); }
    state.deepScan = null;
    await refresh();
  };
  const forget = $("#act-forget");
  if (forget) forget.onclick = async () => {
    if (!await ask({ title: t("Forget {name}?", { name: name(d) }), text: "Its name, notes and history are removed. If it's still connected, the next scan shows it as new.", ok: "Forget it" })) return;
    try {
      const r = await api(`/api/devices/${encodeURIComponent(d.id)}`, { method: "DELETE" });
      closeDrawer();
      removedToast(t("Forgot {name}", { name: name(d) }), r);
      await refresh();
    } catch (e) { toastError(e.message); }
  };
}

// Opening it adds a step to the browser's history, so Back (the button most
// phones have) closes it instead of leaving the page.
function openDrawer(id, remember = true) {
  const d = state.data?.report?.devices.find((x) => x.id === id);
  if (!d) return toast("That device was forgotten, so there's nothing more to show.");
  const already = state.openDevice;
  state.openDevice = id;
  renderDrawer(d);
  const drawer = $("#drawer");
  drawer.classList.add("open");
  drawer.setAttribute("aria-hidden", "false");
  drawer.inert = false;
  if (already !== id) drawer.scrollTop = 0;
  $("#scrim").hidden = false;
  setBackgroundInert(true);
  drawer.focus();
  if (remember) history[already ? "replaceState" : "pushState"]({ device: id }, "", location.hash || "#overview");
}

// While the drawer is open, nothing behind it can be reached with Tab or a
// screen reader; the toast stays reachable for its Undo button.
function setBackgroundInert(on) {
  for (const el of document.body.children) {
    if (["drawer", "scrim", "toast", "errors"].includes(el.id) || el.tagName === "SCRIPT" || el.tagName === "DIALOG") continue;
    el.inert = on;
  }
}

function closeDrawer(back = true) {
  const id = state.openDevice;
  if (!id) return;
  state.openDevice = null;
  const drawer = $("#drawer");
  drawer.classList.remove("open");
  drawer.setAttribute("aria-hidden", "true");
  drawer.inert = true;
  $("#scrim").hidden = true;
  setBackgroundInert(false);
  // Empty it once it has slid away, so stale details can't be read.
  setTimeout(() => { if (!state.openDevice) $("#drawer-body").innerHTML = ""; }, 400);
  // Back to the row it was opened from, so keyboard users keep their place.
  $$("[data-device]").find((el) => el.dataset.device === id && el.offsetParent)?.focus({ preventScroll: true });
  if (back && history.state?.device) history.back();
}

// Closes it and goes to a tab, which takes its place in the history.
function leaveDrawer(tab) {
  closeDrawer(false);
  state.scroll[tab] = 0;
  history.replaceState(null, "", `#${tab}`);
  selectTab(tab);
}
