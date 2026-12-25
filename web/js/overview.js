"use strict";
// The Overview tab: the state of things at a glance, and the one thing to
// do next. Every figure says how old it is.

function overviewNext(d) {
  const report = d.report;
  const scanning = d.scan?.running;
  const scanNow = scanning ? "" : `<button type="button" class="btn primary changes" data-scan-now>Scan now</button>`;
  if (!report) {
    return scanning
      ? { tone: "info", title: "Looking at your network", text: "Usually less than a minute. Devices appear below as they answer.", action: "" }
      : { tone: "info", title: "Scan your network to see what's on it", text: "Usually less than a minute. It only talks to devices on your own network.", action: scanNow };
  }
  const live = d.outages?.live;
  if (d.outages?.enabled && live?.down) {
    return { tone: "bad", title: "Your internet is down", text: t("Since {t_ago}", { t_ago: ago(live.down.started) }), action: `<button type="button" class="btn primary" data-goto-internet="outages">See what's failing</button>` };
  }
  const fresh = report.devices.filter((x) => FILTERS.new(x) && needsReview(x));
  if (fresh.length === 1) {
    return { key: "review", tone: "warn", title: t("A new device joined: {name}", { name: name(fresh[0]) }), text: "Take a look and say whether it's yours.", action: `<button type="button" class="btn primary" data-device="${esc(fresh[0].id)}">See what it is</button>` };
  }
  if (fresh.length) {
    return { key: "review", tone: "warn", title: t("{n} new devices joined", { n: fresh.length }), text: "Take a look and say which are yours.", action: `<button type="button" class="btn primary" data-start-review>Review one by one</button>` };
  }
  const urgent = activeAll(report).filter((f) => f.severity === "high");
  if (urgent.length) {
    return { key: "security", tone: "bad", title: t("Fix first: {title}", { title: urgent[0].title }), text: urgent.length > 1 ? t("And {n} more things to fix.", { n: urgent.length - 1 }) : urgent[0].fix, action: `<button type="button" class="btn primary" data-goto-tab="security">See how</button>` };
  }
  if (aloneOn(report) && !staleReport(report)) {
    return { key: "alone", tone: "warn", title: "No other devices answered", text: "Usually a guest network, a VPN or a firewall is in the way.", action: `<button type="button" class="btn primary" data-goto-filter="all">What to try</button>` };
  }
  const unreviewed = report.devices.filter(needsReview).length;
  if (unreviewed) {
    return { key: "review", tone: "warn", title: unreviewed === 1 ? t("1 device to review") : t("{n} devices to review", { n: unreviewed }), text: "Say which are yours, and anything you don't know stands out.", action: `<button type="button" class="btn primary" data-start-review>Review one by one</button>` };
  }
  const unknown = report.devices.filter((x) => x.online && isUnrecognised(x));
  if (unknown.length) {
    return { key: "unknown", tone: "warn", title: unknown.length === 1 ? t("You don't recognise {name}", { name: name(unknown[0]) }) : t("You don't recognise {n} connected devices", { n: unknown.length }), text: "Still connected.", action: `<button type="button" class="btn primary" data-goto-filter="unknown">What to do</button>` };
  }
  if (staleReport(report)) {
    return { key: "stale", tone: "warn", title: t("Results are from {t_ago}", { t_ago: ago(report.finished_at) }), text: scanning ? "Scanning now." : "Scan again to see what's on your network now.", action: scanNow };
  }
  const medium = activeAll(report).filter((f) => f.severity === "medium");
  if (medium.length) {
    return { key: "security", tone: "warn", title: t("{n} things worth fixing", { n: medium.length }), text: "Nothing urgent.", action: `<button type="button" class="btn" data-goto-tab="security">See them</button>` };
  }
  if (d.next_scan_at) return { tone: "good", title: "Nothing needs you right now", text: t("Next automatic scan {t_when}.", { t_when: until(d.next_scan_at) }), action: "" };
  return { tone: "good", title: "Nothing needs you right now", text: "NattoWok can keep watching and tell you when that changes.", action: `<button type="button" class="btn changes" data-set-auto="60">Scan every hour</button>` };
}

function activeAll(report) {
  return [...report.findings, ...report.devices.flatMap((x) => x.findings || [])].filter((f) => !f.ignored);
}

// Network: did the router answer the last scan?
function overviewNetwork(report, d) {
  if (!report) return { tone: "", value: "Not scanned yet", sub: "" };
  const router = report.devices.find((x) => x.is_gateway);
  const routerOk = router?.online;
  // An old scan can't say what's working now.
  if (staleReport(report) || d.scan?.error) return { tone: "", value: routerOk ? "Worked at the last scan" : "Router didn't answer", sub: t("Scanned {t_ago}", { t_ago: ago(report.finished_at) }) };
  return {
    tone: routerOk ? "good" : "warn",
    value: routerOk ? "Working" : "Router didn't answer",
    sub: routerOk ? t("Router answered the scan {t_ago}", { t_ago: ago(report.finished_at) }) : t("At the scan {t_ago}", { t_ago: ago(report.finished_at) }),
  };
}

// What's behind the score, in a few words.
function overviewScore(report, warnings, unknown) {
  const parts = [
    warnings === 1 ? t("1 warning") : warnings ? t("{n} warnings", { n: warnings }) : "",
    unknown === 1 ? t("1 device you don't recognise") : unknown ? t("{n} devices you don't recognise", { n: unknown }) : "",
  ].filter(Boolean);
  if ((report.score_gaps || []).length) return t(report.score_gaps[0]);
  if (parts.length) return parts.join(" · ");
  return acceptedPoints(report) ? t("Only risks you accepted") : t("No warnings");
}

// Internet: the outage log is the freshest source, then the doctor.
function overviewInternet(d) {
  const o = d.outages;
  if (o?.enabled && o.live?.down) return { tone: "bad", value: "Down", sub: t("Since {t_ago}", { t_ago: ago(o.live.down.started) }) };
  if (o?.enabled && o.live?.last_check) return { tone: "good", value: "Working", sub: t("Checked {t_ago}", { t_ago: ago(o.live.last_check) }) };
  const diag = d.diagnosis;
  if (diag && Date.now() - new Date(diag.at) > 6 * 3600 * 1000) {
    return { tone: "", value: "Not checked lately", sub: t("Checked {t_ago}", { t_ago: ago(diag.at) }) };
  }
  if (diag) {
    const tone = { pass: "good", skip: "good", warn: "warn", fail: "bad" }[diag.status] || "";
    return { tone, value: diag.status === "pass" || diag.status === "skip" ? "Working" : diag.headline, sub: t("Checked {t_ago}", { t_ago: ago(diag.at) }) };
  }
  return { tone: "", value: "Not checked yet", sub: "Run the Internet check, or turn on the outage log." };
}

function overviewConnected(report) {
  if (!report) return { value: "–", sub: "" };
  const online = report.devices.filter((x) => x.online);
  const groups = GROUPS.filter(([id]) => id !== "network" && id !== "unknown")
    .map(([id, label, kinds]) => [label, online.filter((x) => !x.is_self && !x.is_gateway && kinds.includes(x.kind)).length])
    .filter(([, n]) => n);
  return {
    value: String(online.length),
    sub: groups.map(([label, n]) => `${t(label)}: ${n}`).join(" · "),
  };
}

function overviewChanges(events) {
  const week = 7 * 86400000;
  const recent = (events || []).filter((e) => Date.now() - new Date(e.at) < week && e.kind !== "baseline").slice(0, 4);
  if (!recent.length) return `<p class="hint">No changes in the last week.</p>`;
  return `<ul class="ov-events">${recent.map((e) => {
    const msg = state.data.report?.devices.some((d) => d.id === e.device_id) ? `<button type="button" class="linklike plain" data-device="${esc(e.device_id)}">${esc(e.message)}</button>` : `<span>${esc(e.message)}</span>`;
    return `<li><span class="time">${esc(ago(e.at))}</span>${msg}</li>`;
  }).join("")}</ul>`;
}

// What a first scan has seen so far, in the order devices answered.
function foundList(d) {
  const found = d.scan?.running ? d.scan.found || [] : [];
  if (!found.length) return "";
  const label = (f) => f.this_computer ? `<strong>${esc(t("This computer"))}</strong>`
    : f.name ? `<strong translate="no">${esc(f.name)}</strong>`
    : f.router ? `<strong>${esc(t("Router"))}</strong>`
    : f.vendor ? `<strong translate="no">${esc(f.vendor)}</strong>`
    : `<span class="hint">${esc(t("Finding out what it is…"))}</span>`;
  return `<section class="panel found" data-key="found" aria-labelledby="found-title">
    <h3 id="found-title">${esc(t("Found so far: {n}", { n: found.length }))}</h3>
    <ul class="found-list">${found.map((f) => `<li data-key="found-${esc(f.ip)}">${label(f)}<span class="mono" translate="no">${esc(f.ip)}</span></li>`).join("")}</ul>
  </section>`;
}

// ---------- getting started ----------
// A checklist that reads the real state: each step ticks itself off once it
// is true. It hides when everything is done, or when the person hides it.
function guideHidden() {
  try { return localStorage.getItem("nattowok-guide-hidden") === "1"; } catch (_) { return false; }
}
function setGuideHidden(hidden) {
  try { localStorage.setItem("nattowok-guide-hidden", hidden ? "1" : "0"); } catch (_) { /* storage blocked */ }
}

function guideSteps(d, next = {}) {
  const report = d.report;
  const s = d.settings || {};
  const bg = d.background || {};
  const scanning = d.scan?.running;
  const unreviewed = report ? report.devices.filter(needsReview).length : 0;
  const button = (attr, label, more = "") => `<button type="button" class="btn small ${more}" ${attr}>${esc(t(label))}</button>`;
  const heard = !!(s.notifications || (s.alerts || []).length);
  const background = !!(bg.installed || bg.service_mode);
  return [
    {
      done: !!report,
      title: "Scan your network",
      text: scanning ? "Happening now. Usually less than a minute." : "Usually less than a minute. It only talks to devices on your own network.",
      action: "", // the main message above has the button
    },
    {
      done: !!report && !unreviewed,
      title: "Say which devices are yours",
      text: "Then anything new stands out, and NattoWok can tell you when it joins.",
      action: unreviewed && next.key !== "review" ? button("data-start-review", "Review one by one") : "",
    },
    {
      done: !!s.auto_scan_minutes,
      title: "Keep watching",
      text: "Automatic scans notice new devices and new problems while you're away.",
      action: button('data-set-auto="60"', "Scan every hour"),
    },
    {
      done: heard,
      title: "Choose how to hear about it",
      text: "A desktop notification, or an alert on your phone through ntfy, Telegram, Discord or a webhook.",
      action: button("data-set-notify", "Notify me on this computer") + button('data-open-settings="sh-alerts"', "Alert my phone"),
    },
    {
      done: background,
      optional: true,
      title: "Keep running after restarts",
      text: "Without this, NattoWok only watches while it's open.",
      action: button('data-background="install"', state.bgBusy ? "Setting up…" : "Run in the background"),
    },
    {
      done: false,
      optional: true,
      title: "Open it on your phone",
      text: "Pair your phone with a code to check on things from the sofa. You choose whether it can change things.",
      action: button("data-open-phone", "Pair a phone"),
    },
  ];
}

function renderGuide(d, next) {
  if (ROLE !== "owner" || guideHidden()) return "";
  const steps = guideSteps(d, next);
  const required = steps.filter((x) => !x.optional);
  const doneCount = required.filter((x) => x.done).length;
  if (doneCount === required.length) return "";
  // Finished steps shrink to a line, and only the current one is explained.
  const firstOpen = required.findIndex((x) => !x.done);
  const extra = steps.filter((x) => x.optional && !x.done);
  const body = (x) => `<p class="hint">${esc(t(x.text))}</p>${x.action ? `<div class="actions">${x.action}</div>` : ""}`;
  const step = (x, key, mark, open) => `<li class="${x.done ? "done" : open ? "now" : ""}" data-key="${key}">
      <span class="guide-mark" aria-hidden="true">${mark}</span>
      <div>${x.done || open ? `<strong>${esc(t(x.title))}</strong>${x.done ? ` <span class="sr-only">${esc(t("Done"))}</span>` : ""}
        ${open ? body(x) : ""}` : `<details data-key="${key}-more"><summary>${esc(t(x.title))}</summary>${body(x)}</details>`}</div>
    </li>`;
  return `<section class="panel guide" id="guide" data-key="guide" aria-labelledby="guide-title">
    <div class="guide-head">
      <h3 id="guide-title">Getting started</h3>
      <span class="hint">${esc(t("{done} of {total} done", { done: doneCount, total: required.length }))}</span>
      <button type="button" class="btn small ghost" data-hide-guide>Hide</button>
    </div>
    <ol class="guide-steps">${required.map((x, i) => step(x, `step-${i}`, x.done ? "✓" : i + 1, i === firstOpen)).join("")}</ol>
    ${extra.length ? `<details class="guide-more" data-key="guide-more"><summary>${esc(t("Also useful"))}</summary>
      <ul class="guide-steps">${extra.map((x) => step(x, `extra-${steps.indexOf(x)}`, "+", true)).join("")}</ul></details>` : ""}
  </section>`;
}

// Room check is for travelling, so it has a page of its own instead of a tab.
function roomCard(d) {
  const check = d.room_check;
  const cameras = check ? check.devices.filter((x) => x.verdict === "camera" || x.verdict === "probable").length : 0;
  return `<section class="panel" data-key="room"><h3>Staying somewhere new?</h3>
    <p class="hint">Check a rental or hotel room's Wi-Fi for signs of hidden cameras.</p>
    ${check ? `<p class="hint">${esc(t("Last check {t_ago}", { t_ago: ago(check.checked_at) }))}${cameras ? ` <span class="badge bad">${esc(t("Camera indicators: {n}", { n: cameras }))}</span>` : ""}</p>` : ""}
    <button type="button" class="btn small" data-open-room>Room check</button></section>`;
}

function renderOverview(d) {
  const el = $("#tab-overview-body");
  if (!el) return;
  const next = overviewNext(d);
  const net = overviewNetwork(d.report, d);
  const internet = overviewInternet(d);
  const conn = overviewConnected(d.report);
  const report = d.report;
  const unreviewed = report ? report.devices.filter(needsReview).length : 0;
  const findings = report ? activeAll(report).filter((f) => f.severity !== "info") : [];
  const unknown = report ? report.devices.filter((x) => x.online && isUnrecognised(x)).length : 0;
  // What else is open, besides the main message.
  const item = (attr, text) => `<li><button type="button" class="linklike" ${attr}>${esc(text)}</button></li>`;
  const attention = [
    unreviewed && next.key !== "review" ? item('data-goto-filter="unreviewed"', unreviewed === 1 ? t("1 device to review") : t("{n} devices to review", { n: unreviewed })) : "",
    findings.length > (next.key === "security" ? 1 : 0) ? item('data-goto-tab="security"', findings.length === 1 ? t("1 security warning") : t("{n} security warnings", { n: findings.length })) : "",
    unknown && next.key !== "unknown" ? item('data-goto-filter="unknown"', unknown === 1 ? t("1 device you don't recognise") : t("{n} devices you don't recognise", { n: unknown })) : "",
    report && aloneOn(report) && next.key !== "alone" ? item('data-goto-filter="all"', t("No other devices answered")) : "",
    report && staleReport(report) && next.key !== "stale" ? item("data-scan-now", t("Results are from {t_ago}. Scan again", { t_ago: ago(report.finished_at) })) : "",
  ].join("");
  const tile = (key, label, v, goto) => `<button type="button" class="ov-tile ${v.tone || ""}" data-key="${key}" ${goto}>
      <span class="label"><span>${label}</span><span class="chev" aria-hidden="true">›</span></span><span class="value">${esc(v.value)}</span><span class="sub">${esc(v.sub)}</span></button>`;
  setHTML(el, `
    <div class="ov-next ${next.tone}" role="status">
      <div><h2>${esc(next.title)}</h2><p>${esc(next.text)}</p></div>
      ${next.action ? `<div class="ov-action">${next.action}</div>` : ""}
    </div>
    ${report ? `<div class="ov-tiles">
      ${tile("net", "Network", net, 'data-goto-tab="devices"')}
      ${tile("internet", "Internet", internet, `data-goto-internet="${d.outages?.enabled ? "outages" : "diagnose"}"`)}
      ${tile("connected", staleReport(report) ? "Connected at the last scan" : "Devices connected", { ...conn, tone: "" }, 'data-goto-filter="online"')}
      ${tile("score", "Health score", { tone: report ? scoreTone(report) : "", value: report ? `${report.health_score}/100` : "–", sub: report ? overviewScore(report, findings.length, unknown) : "" }, 'data-goto-tab="security"')}
    </div>` : foundList(d)}
    ${renderGuide(d, next)}
    <div class="ov-cols">
      ${report ? `
      ${attention ? `<section class="panel" data-key="attention"><h3>Still to do</h3><ul class="ov-list">${attention}</ul></section>` : ""}
      <section class="panel" data-key="changes"><h3>What changed this week</h3>${overviewChanges(d.events)}
        <button type="button" class="btn small ghost" data-goto-tab="timeline">See everything</button></section>` : ""}
      ${roomCard(d)}
    </div>`);
}
