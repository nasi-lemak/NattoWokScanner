"use strict";
// The Internet tab: diagnosis, speed and plan, outage log, Wi-Fi rooms.

const HOPS = [
  { id: "local", label: "This computer", icon: "computer" },
  { id: "wifi", label: "Wi-Fi", icon: "wifi" },
  { id: "router", label: "Router", icon: "router" },
  { id: "internet", label: "Internet", icon: "globe" },
  { id: "dns", label: "DNS", icon: "book" },
];

function speedPanel(d) {
  const job = d.speed || {};
  const history = d.speed_history || [];
  const last = history[0];
  const button = `<button class="btn ${last ? "" : "primary"}" id="speed-btn" ${job.running ? "disabled" : ""}>${job.running ? "Testing…" : last ? "Test again" : "Test my speed"}</button>`;
  const head = `<div class="speed-head"><div><h3>Speed and lag under load</h3>
    <p class="hint">Measures download and upload speed, and how much delay grows while the line is busy (the reason calls stutter while someone streams). Uses Cloudflare's speed test: about 15 seconds and up to ~450 MB of data.</p></div>${button}</div>`;
  if (job.error && !job.running) return `<div class="panel">${head}<p class="badge bad">${esc(errorText(job.error))}</p></div>`;
  if (!last) return `<div class="panel">${head}${planSection(d)}</div>`;
  const busyMs = Math.max(last.loaded_down_ms, last.loaded_up_ms);
  const gradeClass = { A: "good", B: "good", C: "warn", D: "bad", F: "bad" }[last.grade];
  const tiles = `<div class="speed-tiles">
    <div><span class="label">Download</span><span class="big">${last.download_mbps}</span><span class="unit">Mbps</span></div>
    <div><span class="label">Upload</span><span class="big">${last.upload_mbps}</span><span class="unit">Mbps</span></div>
    <div><span class="label">Delay when idle</span><span class="big">${last.idle_ms}</span><span class="unit">ms</span></div>
    <div><span class="label">Delay when busy</span><span class="big">${busyMs}</span><span class="unit">ms</span></div>
    <div><span class="label">Responsiveness</span><span class="big"><span class="badge ${gradeClass}" style="font-size:20px;padding:2px 12px">${esc(last.grade)}</span></span><span class="unit">grade</span></div>
  </div>`;
  const older = history.slice(1, 6).map((r) => `<tr><td>${esc(new Date(r.at).toLocaleString(LOCALE(), { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }))}</td><td>${r.download_mbps}</td><td>${r.upload_mbps}</td><td>${Math.max(r.loaded_down_ms, r.loaded_up_ms)} ms</td><td>${esc(r.grade)}</td></tr>`).join("");
  return `<div class="panel">${head}${tiles}
    <p>${esc(last.verdict)}</p>
    ${last.advice ? `<p class="advice-box">💡 ${esc(last.advice)}</p>` : ""}
    ${["C", "D", "F"].includes(last.grade) ? routerHelp("sqm") : ""}
    <p class="hint">Tested ${esc(ago(last.at))} · used ${Math.round(last.data_used_mb)} MB${last.location ? ` · Cloudflare ${esc(last.location)}` : ""}</p>
    ${older ? `<table class="dns-table"><thead><tr><th>Earlier</th><th>↓ Mbps</th><th>↑ Mbps</th><th>Busy delay</th><th>Grade</th></tr></thead><tbody>${older}</tbody></table>` : ""}
    ${planSection(d)}
  </div>`;
}

// "Are you getting what you pay for?"
function planSection(d) {
  const s = d.settings || {};
  const p = d.plan;
  const n = s.speed_tests_per_day || 0;
  const form = `<form class="plan-form" id="plan-form">
      <label>Your plan <input id="plan-down" type="number" min="1" step="any" inputmode="decimal" placeholder="500" value="${s.plan_down_mbps ?? ""}" aria-label="Plan download speed"> Mbps down</label>
      <label>/ <input id="plan-up" type="number" min="0" step="any" inputmode="decimal" placeholder="optional" value="${s.plan_up_mbps ?? ""}" aria-label="Plan upload speed"> up</label>
      <button class="btn small">${p ? "Update" : "Compare"}</button>
    </form>`;
  const schedule = `<label class="plan-sched">Test automatically
      <select id="plan-schedule" aria-label="Scheduled speed tests">
        ${[[0, "Off"], [1, "Once a day"], [2, "Twice a day"], [4, "4 times a day"]].map(([v, l]) => `<option value="${v}" ${v === n ? "selected" : ""}>${l}</option>`).join("")}
      </select></label>
    <p class="hint">${n && !s.speed_tests_here ? "Scheduled tests were set up on another network, so they don't run on this one. Choose again to run them here." : "At different times of day, only on this network and only while NattoWok runs. Each test uses up to ~450 MB, so leave this off on capped plans."}</p>`;
  if (!p) {
    return `<div class="plan"><h4>Are you getting what you pay for?</h4>
      <p class="hint">Enter the speed your plan promises and NattoWok compares every test with it, by time of day.</p>${form}${schedule}</div>`;
  }
  const rows = p.windows.map((w) => {
    const cls = w.down_pct >= 80 ? "good" : w.down_pct >= 50 ? "warn" : "bad";
    const tip = `${w.label}: ${w.median_down} Mbps down${w.up_pct != null ? `, ${w.median_up} Mbps up (${w.up_pct}%)` : ""} · median of ${w.tests} test${w.tests === 1 ? "" : "s"}`;
    return `<div class="plan-row" role="listitem">
      <span>${esc(w.label)}</span>
      <div class="cov-track plan-track" aria-hidden="true" data-tip="${esc(tip)}"><div class="cov-bar ${cls}" style="width:${Math.max(2, Math.min(100, w.down_pct))}%"></div></div>
      <span class="cov-val"><strong>${w.down_pct}%</strong> <span class="hint">${w.median_down} Mbps</span></span>
      <span class="hint">${w.tests} test${w.tests === 1 ? "" : "s"}</span>
    </div>`;
  }).join("");
  return `<div class="plan"><h4>${esc(p.headline)}</h4>
    ${rows ? `<div class="plan-rows" role="list" aria-label="Download speed as a share of your plan, by time of day">${rows}</div><p class="hint">Median download as a share of your plan's ${p.plan_down} Mbps, last ${p.days} days. The full bar is 100%.</p>` : ""}
    ${p.notes.map((x) => `<p class="advice-box">💡 ${esc(x)}</p>`).join("")}
    ${form}${schedule}
  </div>`;
}

// ---------- outage log ----------

const OUTAGE_CLASS = { provider: "out-provider", dns: "out-provider", router: "out-home", local: "out-home", router_or_provider: "out-unclear" };

function fmtSecs(s) {
  if (s < 60) return t("{n} s", { n: s });
  const m = Math.round(s / 60);
  if (m < 60) return t("{n} min", { n: m });
  return m % 60 ? t("{h} h {m} min", { h: Math.floor(m / 60), m: m % 60 }) : t("{h} h", { h: m / 60 });
}

function outageChart(o) {
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  const causeLabel = Object.fromEntries(o.causes.map((c) => [c.cause, c.label]));
  const watched = o.watched.map((w) => [new Date(w.from).getTime(), new Date(w.to).getTime()]);
  const outs = o.summary.outages.map((x) => [new Date(x.started).getTime(), x.ended ? new Date(x.ended).getTime() : Date.now(), x]);
  const rows = [];
  for (let i = 6; i >= 0; i--) {
    const start = today.getTime() - i * DAY;
    const end = start + DAY;
    const seg = (a, b, cls, tip, min = 0) => {
      const from = Math.max(a, start);
      const to = Math.min(b, end);
      if (to < from || from >= end) return "";
      const left = ((from - start) / DAY) * 100;
      const width = Math.max(min, ((to - from) / DAY) * 100);
      return `<span class="seg ${cls}" style="left:${left.toFixed(2)}%;width:${Math.min(width, 100 - left).toFixed(2)}%" data-tip="${esc(tip)}"></span>`;
    };
    const ok = watched.map(([a, b]) => seg(a, b, "watched", `Checked ${fmtTime(Math.max(a, start))}–${fmtTime(Math.min(b, end))}: internet working`)).join("");
    const down = outs.map(([a, b, x]) => seg(a, b, OUTAGE_CLASS[x.cause], `${causeLabel[x.cause]}: down ${fmtWhen(a)}${x.ended ? ` for ${fmtSecs(Math.round((b - a) / 1000))}` : ", still down"}`, 0.8)).join("");
    const future = end > Date.now() ? seg(Date.now(), end, "future", "Later today") : "";
    const label = i === 0 ? "Today" : new Date(start).toLocaleDateString(LOCALE(), { weekday: "short" });
    rows.push(`<div class="pres-row"><span class="pres-day">${esc(label)}</span><div class="pres-track" data-tip="Not checking (computer off or asleep, or NattoWok closed)">${ok}${down}${future}</div></div>`);
  }
  const axis = `<div class="pres-row axis"><span class="pres-day"></span><div class="pres-axis"><span>00</span><span>06</span><span>12</span><span>18</span><span>24</span></div></div>`;
  const key = `<div class="pres-key"><span><i class="sw watched"></i>Working</span><span><i class="sw out-provider"></i>Internet provider or DNS</span><span><i class="sw out-home"></i>Inside your home</span><span><i class="sw out-unclear"></i>Router or provider</span><span><i class="sw"></i>Not checking</span></div>`;
  return `<div class="presence" role="img" aria-label="${esc(outageText(o))}">${rows.join("")}${axis}</div>${key}`;
}

function outageText(o) {
  const s = o.summary;
  if (!s.outages.length) return "No outages in the last 7 days.";
  return `${s.outages.length} outage${s.outages.length === 1 ? "" : "s"} in the last 7 days, ${fmtSecs(s.down_secs)} in total. ` +
    o.by_cause.map((c) => `${c.label}: ${c.count} (${fmtSecs(c.secs)})`).join("; ") + ".";
}

function outagePanel(d) {
  const o = d.outages;
  if (!o) return "";
  if (!o.enabled && !o.summary.watched_secs) {
    return `<div class="panel"><div class="speed-head"><div><h3>Outage log</h3>
      <p class="hint">Find out how often the internet really drops, for how long, and whether it's your Wi-Fi, your router or your internet provider, with a report you can send them. While NattoWok runs, it checks once a minute (a connection to Cloudflare, Google and Quad9, and a DNS lookup).</p></div>
      <button class="btn primary" data-outage-log="on">Start the outage log</button></div></div>`;
  }
  const s = o.summary;
  const live = o.live || {};
  const status = live.down
    ? `<div class="verdict fail"><h2>The internet is down right now</h2><p>Since ${esc(fmtWhen(new Date(live.down.started).getTime()))}. ${esc(o.causes.find((c) => c.cause === live.down.cause)?.explain || "")}</p></div>`
    : "";
  const coverage = s.period_secs ? Math.round((100 * s.watched_secs) / s.period_secs) : 0;
  const tiles = `<div class="speed-tiles">
    <div><span class="label">Outages, last 7 days</span><span class="big">${s.outages.length}</span><span class="unit">${s.outages.length ? `${fmtSecs(s.down_secs)} in total` : "none"}</span></div>
    <div><span class="label">Internet worked</span><span class="big">${s.uptime_pct != null ? `${s.uptime_pct}%` : "–"}</span><span class="unit">of the time checked</span></div>
    <div><span class="label">Checked</span><span class="big">${coverage}%</span><span class="unit">of the week</span></div>
  </div>`;
  const list = [...s.outages].reverse().slice(0, 8).map((x) => {
    const label = o.causes.find((c) => c.cause === x.cause)?.label || x.cause;
    const dur = x.ended ? fmtSecs(Math.round((new Date(x.ended) - new Date(x.started)) / 1000)) : "still down";
    return `<tr><td>${esc(fmtWhen(new Date(x.started).getTime()))}</td><td>${esc(dur)}${x.cut_short ? " <span class=\"hint\">(monitoring stopped)</span>" : ""}</td><td><i class="sw ${OUTAGE_CLASS[x.cause]}"></i> ${esc(label)}</td></tr>`;
  }).join("");
  const running = o.enabled
    ? `Checking every minute${live.last_check ? ` · last check ${esc(ago(live.last_check))}` : ""} · <button type="button" class="linklike" data-outage-log="off">Stop</button>`
    : `Paused · <button type="button" class="linklike" data-outage-log="on">Start again</button>`;
  const bg = o.enabled && !d.service_mode && !d.background?.installed
    ? `<br><span>It only checks while NattoWok is open. To keep it going, choose “Run in the background” in Settings.</span>` : "";
  return `<div class="panel"><div class="speed-head"><div><h3>Outage log</h3><p class="hint"><span>Network:</span> <span translate="no">${esc(o.network)}</span> · ${running}${bg}</p></div>
      <button class="btn" id="outage-report" ${s.watched_secs ? "" : "disabled"}>Report for your provider</button></div>
    ${status}${tiles}
    ${outageChart(o)}
    <p class="hint" style="margin-top:8px">${esc(outageText(o))}</p>
    ${list ? `<table class="dns-table"><thead><tr><th>Started</th><th>How long</th><th>Where the fault was</th></tr></thead><tbody>${list}</tbody></table>` : ""}
  </div>`;
}

// ---------- Wi-Fi coverage walk ----------

const ROOM_SUGGESTIONS = ["Living room", "Kitchen", "Bedroom", "Office", "Hallway", "Bathroom", "Upstairs", "Downstairs", "Garden", "Garage"];

function coveragePanel(d) {
  const c = d.coverage;
  if (!c) return "";
  const rooms = c.spots.map((s) => s.room);
  const options = [...new Set([...rooms, ...ROOM_SUGGESTIONS])].map((r) => `<option value="${esc(r)}">`).join("");
  const form = `<form class="cov-form" id="cov-form">
      <input id="cov-room" list="cov-rooms" placeholder="Room name, e.g. Kitchen" aria-label="Room name" value="${esc(state.covRoom || "")}" autocomplete="off">
      <datalist id="cov-rooms">${options}</datalist>
      <button class="btn ${c.spots.length ? "" : "primary"}" id="cov-measure" ${state.covBusy ? "disabled" : ""}>${state.covBusy ? "Measuring…" : "Measure here"}</button>
    </form>`;
  const head = `<div class="speed-head"><div><h3>Wi-Fi in each room</h3>
      <p class="hint">Carry this laptop to a room, type its name and press “Measure here” (about 4 seconds). Start next to the router, then the rooms where Wi-Fi is a problem. Measuring a room again replaces its reading, so you can see whether moving the router helped.</p></div></div>`;
  if (!c.spots.length) return `<div class="panel">${head}${form}</div>`;
  const rows = c.spots.map((s) => {
    const q = s.quality || "unknown";
    const cls = { weak: "bad", fair: "warn", good: "good", excellent: "good" }[q] || "";
    const details = [
      s.band,
      s.router_ms != null ? t("router {ms} ms", { ms: s.router_ms }) + (s.loss_pct ? `, ${t("{n}% lost", { n: s.loss_pct })}` : "") : "",
      s.bssid ? t("access point …{id}", { id: s.bssid.slice(-5) }) : "",
    ].filter(Boolean).join(" · ");
    const tip = `${s.room}: ${s.reading} (${t(q)})${details ? ` · ${details}` : ""}${s.previous_reading ? ` · ${t("before: {r}", { r: s.previous_reading })}` : ""} · ${t("measured {t_ago}", { t_ago: ago(s.at) })}`;
    return `<div class="cov-row" role="listitem">
      <span class="cov-room" translate="no">${esc(s.room)}</span>
      <div class="cov-track" aria-hidden="true" data-tip="${esc(tip)}"><div class="cov-bar ${cls}" style="width:${Math.max(2, s.strength ?? 0)}%"></div></div>
      <span class="cov-val">${esc(s.reading)} <span class="badge ${cls}">${esc(q)}</span></span>
      <span class="cov-meta hint">${esc(details)}</span>
      <button class="btn small ghost" data-cov-remove="${esc(s.room)}" aria-label="${esc(t("Remove {name}", { name: s.room }))}">✕</button>
    </div>`;
  }).join("");
  const advice = c.advice.map((a) => `<p class="advice-box">💡 ${esc(a)}</p>`).join("");
  return `<div class="panel">${head}${form}
    <h4 class="cov-headline">${esc(c.headline)}</h4>
    <div class="cov-list" role="list" aria-label="Wi-Fi signal by room">${rows}</div>
    <p class="hint">Bars show signal strength: longer is stronger. Good is about -67 dBm or better; weak is below -75 dBm.</p>
    ${advice}
  </div>`;
}

// The Internet tab's sections, so each tool has room instead of one long page.
const INTERNET_SECTIONS = [
  ["diagnose", "Diagnose"],
  ["outages", "Outages"],
  ["speed", "Speed"],
  ["wifi", "Wi-Fi rooms"],
];

function internetSection() {
  if (!state.internetSection) {
    try { state.internetSection = localStorage.getItem("nattowok-internet-section"); } catch (_) { /* storage blocked */ }
  }
  return INTERNET_SECTIONS.some(([id]) => id === state.internetSection) ? state.internetSection : "diagnose";
}

function selectInternetSection(id) {
  state.internetSection = id;
  try { localStorage.setItem("nattowok-internet-section", id); } catch (_) { /* storage blocked */ }
  // Its own address, so it can be bookmarked and comes back after a reload.
  if (state.tab === "doctor") history.replaceState(null, "", `#doctor/${id}`);
  renderDoctor(state.data);
}

// A short status next to each section's name.
function sectionStatus(id, d) {
  if (id === "diagnose") {
    if (d.doctor.running) return "running";
    return d.diagnosis ? { pass: "ok", skip: "ok", warn: "check", fail: "problem" }[d.diagnosis.status] || "" : "";
  }
  if (id === "outages") {
    const o = d.outages;
    if (!o || (!o.enabled && !o.summary.watched_secs)) return "off";
    if (o.live?.down) return "down now";
    return String(o.summary.outages.length);
  }
  if (id === "speed") {
    if (d.speed?.running) return "running";
    const g = d.speed_history?.[0]?.grade;
    return g ? t("grade {g}", { g }) : "";
  }
  if (id === "wifi") return d.coverage?.spots.length ? String(d.coverage.spots.length) : "";
  return "";
}

function renderDoctor(d) {
  const el = $("#tab-doctor-body");
  // Don't wipe what's being typed (room names, plan speeds).
  const a = document.activeElement;
  if (a && el.contains(a) && (a.tagName === "INPUT" || a.tagName === "SELECT")) return;
  const current = internetSection();
  const nav = `<div class="chips subnav" role="group" aria-label="Internet tools">${INTERNET_SECTIONS.map(([id, label]) => {
    const status = sectionStatus(id, d);
    return `<button class="chip ${id === current ? "active" : ""}" aria-pressed="${id === current}" data-internet-section="${id}">${label}${status ? ` <span class="count">${esc(status)}</span>` : ""}</button>`;
  }).join("")}</div>`;
  const body = current === "outages" ? outagePanel(d)
    : current === "speed" ? speedPanel(d)
    : current === "wifi" ? coveragePanel(d)
    : diagnoseSection(d);
  const down = d.outages?.live?.down && current !== "outages"
    ? `<div class="banner down-banner"><span><strong>The internet is down right now</strong> (since ${esc(fmtTime(new Date(d.outages.live.down.started).getTime()))}).</span><button class="btn small" data-internet-section="outages">See the outage log</button></div>`
    : "";
  setHTML(el, nav + down + body);
}

const CHECK_WORDS = { pass: "Working", warn: "Worth a look", fail: "Not working", skip: "Not checked" };

function diagnoseSection(d) {
  const diag = d.diagnosis;
  const running = d.doctor.running;
  const intro = `<div class="banner" style="background:var(--surface-2)">
      <span><strong>Is the internet slow or broken?</strong> <span>This tests each step between you and the internet, and tells you which one is the problem and what to try.</span></span>
      <button class="btn primary" id="doctor-btn" ${running ? "disabled" : ""}>${running ? "Checking…" : diag ? "Check again" : "Check my connection"}</button>
    </div>`;
  if (!diag) return intro + (d.doctor.error ? `<p class="badge bad">${esc(errorText(d.doctor.error))}</p>` : "");
  const byId = Object.fromEntries(diag.checks.map((c) => [c.id, c]));
  const hops = HOPS.filter((h) => h.id !== "wifi" || byId.wifi);
  const configuredDns = diag.dns.find((x) => x.configured)?.median_ms;
  const wifiReading = diag.wifi ? (diag.wifi.rssi_dbm != null ? `${diag.wifi.rssi_dbm} dBm` : diag.wifi.signal_percent != null ? `${diag.wifi.signal_percent}%` : "") : "";
  const chain = hops.map((h) => {
    const c = byId[h.id];
    const ms = c?.latency?.received ? `${c.latency.avg_ms} ms`
      : h.id === "dns" && configuredDns != null ? `${configuredDns} ms`
      : h.id === "wifi" ? wifiReading : "";
    const said = CHECK_WORDS[c?.status];
    return `<div class="hop ${c ? c.status : ""}"><div class="dot" aria-hidden="true">${icon(h.icon)}</div><div class="label">${h.label}</div><div class="ms">${esc(ms)}</div>${said ? `<span class="hop-state">${esc(t(said))}</span>` : ""}</div>`;
  }).join("");
  const card = (c) => `<div class="check">
      <div class="head"><strong>${esc(c.title)}</strong><span class="badge ${{ pass: "good", warn: "warn", fail: "bad", skip: "" }[c.status]}">${esc(CHECK_WORDS[c.status])}</span></div>
      <p>${esc(c.detail)}</p>
      ${c.advice && c.advice !== diag.summary ? `<p class="advice"><strong>What to try:</strong> <span>${esc(c.advice)}</span></p>` : ""}
      ${routerHelp(c.topic)}
      ${c.latency && c.latency.received ? `<details class="fold" data-key="lat-${esc(c.id)}"><summary>Measurements</summary><p class="mono">min ${c.latency.min_ms} · avg ${c.latency.avg_ms} · max ${c.latency.max_ms} ms · jitter ${c.latency.jitter_ms} ms · loss ${c.latency.loss_pct}%</p></details>` : ""}
    </div>`;
  // What needs doing first; what works is one line until it's opened.
  const wrong = diag.checks.filter((c) => ["warn", "fail"].includes(c.status));
  const fine = diag.checks.filter((c) => c.status === "pass");
  const skipped = diag.checks.filter((c) => c.status === "skip");
  const checks = wrong.map(card).join("") + (fine.length
    ? `<details class="sec-more" data-key="fine" ${wrong.length ? "" : "open"}><summary><h3 class="sec-head">Nothing wrong here <span class="count">${fine.length}</span></h3></summary>${fine.map(card).join("")}</details>` : "") + (skipped.length
    ? `<details class="sec-more" data-key="skipped"><summary><h3 class="sec-head">Not checked <span class="count">${skipped.length}</span></h3></summary>${skipped.map(card).join("")}</details>` : "");
  const maxMs = Math.max(1, ...diag.dns.map((x) => x.median_ms || 0));
  const dns = diag.dns.length ? `<details class="sec-more" data-key="dns"><summary><h3 class="sec-head">DNS speed comparison</h3></summary>
    <p class="hint">DNS looks up website names. A few milliseconds make no difference you'd notice; consider switching only if yours is much slower than the others, or fails.</p><table class="dns-table"><thead><tr><th>Server</th><th>Answer time</th><th style="width:40%"><span class="sr-only">Compared with the others</span></th></tr></thead><tbody>
      ${[...diag.dns].sort((a, b) => (a.median_ms ?? 1e9) - (b.median_ms ?? 1e9)).map((x) => `<tr>
        <td>${esc(x.label)} <span class="mono" style="color:var(--muted)">${esc(x.server)}</span> ${x.configured ? '<span class="badge info">in use</span>' : ""}</td>
        <td>${x.median_ms != null ? `${x.median_ms} ms` : "no answer"}${x.failures ? ` <span class="badge warn">${x.failures} failed</span>` : ""}</td>
        <td><div class="bar" style="width:${x.median_ms != null ? Math.max(2, (x.median_ms / maxMs) * 100) : 0}%"></div></td></tr>`).join("")}
      </tbody></table></details>` : "";
  const old = Date.now() - new Date(diag.at) > 6 * 3600 * 1000;
  return `${intro}
    <div class="verdict ${diag.status}"><h2>${esc(diag.headline)}</h2><p>${esc(diag.summary)}</p><p class="hint">${esc(old ? t("Checked {t_ago}. Check again to see how it is now.", { t_ago: ago(diag.at) }) : t("Checked {t_ago}", { t_ago: ago(diag.at) }))}</p></div>
    <div class="chain" style="grid-template-columns:repeat(${hops.length},1fr)">${chain}</div>
    ${checks}${dns}`;
}
