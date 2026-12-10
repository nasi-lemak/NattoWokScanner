"use strict";
// The Overview tab: the state of things at a glance, and the one thing to
// do next. Every figure says how old it is.

function overviewNext(d) {
  const report = d.report;
  if (!report) {
    return { tone: "info", title: "Scan your network to see what's on it", text: "It takes about a minute. Nothing leaves this computer.", action: `<button type="button" class="btn primary" data-scan-now>Scan now</button>` };
  }
  const live = d.outages?.live;
  if (d.outages?.enabled && live?.down) {
    return { tone: "bad", title: "Your internet is down", text: t("Since {t_ago}", { t_ago: ago(live.down.started) }), action: `<button type="button" class="btn primary" data-goto-tab="doctor">See what's failing</button>` };
  }
  const newcomer = report.devices.find((x) => x.online && x.is_new && !x.trusted && !x.is_self);
  if (newcomer) {
    return { tone: "warn", title: t("A new device joined: {name}", { name: name(newcomer) }), text: "Check it's one of yours. If it isn't, change your Wi-Fi password.", action: `<button type="button" class="btn primary" data-device="${esc(newcomer.id)}">Check it</button>` };
  }
  const urgent = activeAll(report).filter((f) => f.severity === "high");
  if (urgent.length) {
    return { tone: "bad", title: t("Fix first: {title}", { title: urgent[0].title }), text: urgent.length > 1 ? t("And {n} more things to fix.", { n: urgent.length - 1 }) : "Each warning says what it means and what to do.", action: `<button type="button" class="btn primary" data-goto-tab="security">See how</button>` };
  }
  const unreviewed = report.devices.filter(needsReview).length;
  if (unreviewed) {
    return { tone: "warn", title: t("Review {n} devices", { n: unreviewed }), text: "Say which ones are yours, so NattoWok can tell you when something new joins.", action: `<button type="button" class="btn primary" data-start-review>Review one by one</button>` };
  }
  if (staleReport(report)) {
    return { tone: "warn", title: t("Results are from {t_ago}", { t_ago: ago(report.finished_at) }), text: "Scan again to see what's on your network now.", action: `<button type="button" class="btn primary" data-scan-now>Scan now</button>` };
  }
  const medium = activeAll(report).filter((f) => f.severity === "medium");
  if (medium.length) {
    return { tone: "warn", title: t("{n} things worth fixing", { n: medium.length }), text: "Nothing urgent.", action: `<button type="button" class="btn" data-goto-tab="security">See them</button>` };
  }
  const next = d.next_scan_at ? t("Next automatic scan {t_when}.", { t_when: until(d.next_scan_at) }) : "Turn on automatic scans in the bell menu to keep watching.";
  return { tone: "good", title: "Nothing needs you right now", text: next, action: "" };
}

function activeAll(report) {
  return [...report.findings, ...report.devices.flatMap((x) => x.findings || [])].filter((f) => !f.ignored);
}

// Network: did the router answer the last scan?
function overviewNetwork(report) {
  if (!report) return { tone: "", value: "Not scanned yet", sub: "" };
  const router = report.devices.find((x) => x.is_gateway);
  const routerOk = router?.online;
  return {
    tone: routerOk ? "good" : "warn",
    value: routerOk ? "Working" : "Router didn't answer",
    sub: routerOk ? t("Router answered the scan {t_ago}", { t_ago: ago(report.finished_at) }) : t("At the scan {t_ago}", { t_ago: ago(report.finished_at) }),
  };
}

// Internet: the outage log is the freshest source, then the doctor.
function overviewInternet(d) {
  const o = d.outages;
  if (o?.enabled && o.live?.down) return { tone: "bad", value: "Down", sub: t("Since {t_ago}", { t_ago: ago(o.live.down.started) }) };
  if (o?.enabled && o.live?.last_check) return { tone: "good", value: "Working", sub: t("Checked {t_ago}", { t_ago: ago(o.live.last_check) }) };
  const diag = d.diagnosis;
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
    const msg = e.device_id ? `<button type="button" class="linklike plain" data-device="${esc(e.device_id)}">${esc(e.message)}</button>` : `<span>${esc(e.message)}</span>`;
    return `<li><span class="time">${esc(ago(e.at))}</span>${msg}</li>`;
  }).join("")}</ul>`;
}

function renderOverview(d) {
  const el = $("#tab-overview-body");
  if (!el) return;
  const next = overviewNext(d);
  const net = overviewNetwork(d.report);
  const internet = overviewInternet(d);
  const conn = overviewConnected(d.report);
  const report = d.report;
  const unreviewed = report ? report.devices.filter(needsReview).length : 0;
  const findings = report ? activeAll(report).filter((f) => f.severity !== "info") : [];
  const attention = [
    unreviewed ? `<li><button type="button" class="linklike" data-goto-filter="unreviewed">${esc(t("{n} devices not reviewed", { n: unreviewed }))}</button></li>` : "",
    findings.length ? `<li><button type="button" class="linklike" data-goto-tab="security">${esc(t("{n} security warnings", { n: findings.length }))}</button></li>` : "",
    report && staleReport(report) ? `<li><span>${esc(t("Results are from {t_ago}", { t_ago: ago(report.finished_at) }))}</span></li>` : "",
  ].join("");
  const tile = (key, label, v, goto) => `<button type="button" class="ov-tile ${v.tone || ""}" data-key="${key}" ${goto}>
      <span class="label">${label}</span><span class="value">${esc(v.value)}</span><span class="sub">${esc(v.sub)}</span></button>`;
  setHTML(el, `
    <div class="ov-next ${next.tone}" role="status">
      <div><h2>${esc(next.title)}</h2><p>${esc(next.text)}</p></div>
      ${next.action ? `<div class="ov-action">${next.action}</div>` : ""}
    </div>
    <div class="ov-tiles">
      ${tile("net", "Network", net, 'data-goto-tab="devices"')}
      ${tile("internet", "Internet", internet, 'data-goto-tab="doctor"')}
      ${tile("connected", "Devices online", { ...conn, tone: "" }, 'data-goto-filter="online"')}
      ${tile("score", "Health score", { tone: report ? (report.health_score >= 85 ? "good" : report.health_score >= 60 ? "warn" : "bad") : "", value: report ? `${report.health_score}/100` : "–", sub: report ? t("From the scan {t_ago}", { t_ago: ago(report.finished_at) }) : "" }, 'data-goto-tab="security"')}
    </div>
    <div class="ov-cols">
      <section class="panel" data-key="attention"><h3>Needs attention</h3>${attention ? `<ul class="ov-list">${attention}</ul>` : `<p class="hint">Nothing right now.</p>`}</section>
      <section class="panel" data-key="changes"><h3>What changed this week</h3>${overviewChanges(d.events)}
        <button type="button" class="btn small ghost" data-goto-tab="timeline">See everything</button></section>
    </div>`);
}
