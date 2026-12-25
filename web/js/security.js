"use strict";
// The Security tab and router-specific fix steps.

// Brand-specific steps for a router setting, collapsed until wanted.
function routerHelp(topic) {
  const g = state.data?.report?.router_guide;
  const step = topic && g?.steps?.[topic];
  if (!step) return "";
  const where = g.generic ? "How to find this on your router" : `How to do this on your ${g.brand}`;
  const app = g.app ? ` You can also use the ${esc(g.app)}.` : "";
  return `<details class="router-steps"><summary>${esc(where)}</summary>
    <p>${esc(step)}${app}</p>
    <p class="hint">Menu names vary between firmware versions.</p>
    <a class="btn small" href="${esc(g.admin_url)}" target="_blank" rel="noopener noreferrer">Open router settings</a></details>`;
}

// Looking again at a warning after fixing it. An open port is checked on its
// own in a second or two; everything else takes a new scan.
async function checkFinding(id) {
  const f = findingById(id);
  if (!f || state.checking) return;
  const quick = /^port-\d+:/.test(id) && !state.data.demo;
  state.checking = id;
  render();
  try {
    if (!quick) {
      state.recheck = { id, title: f.title, scan: state.data.report.finished_at };
      await api("/api/scan", { method: "POST" });
      toast(t("Scanning again to check"));
    } else {
      const { result } = await api(`/api/findings/${encodeURIComponent(id)}/check`, { method: "POST" });
      state.checking = null;
      recheckResult(id, f.title, result);
    }
  } catch (e) {
    state.checking = state.recheck = null;
    toastError(e.message);
  }
  await refresh();
}

function findingById(id) {
  const r = state.data?.report;
  return r ? [...r.findings, ...r.devices.flatMap((d) => d.findings || [])].find((f) => f.id === id) : null;
}

function recheckResult(id, title, result) {
  state.checked = { ...state.checked, [id]: { result, at: new Date().toISOString() } };
  toast(result === "fixed" ? t("Fixed: {title}", { title: t(title) })
    : result === "still" ? t("Still there: {title}", { title: t(title) })
    : t("Couldn't check: the device didn't answer. Is it switched on?"));
}

// After a scan started by "Check again": is the warning gone, and was it
// really looked at?
function settleRecheck() {
  const r = state.recheck;
  if (!r || state.data.scan.running) return;
  state.recheck = state.checking = null;
  if (state.data.report?.finished_at === r.scan) return render(); // stopped or failed, which says so itself
  const fixed = (state.data.events || []).some((e) => e.kind === "finding_fixed" && e.at === state.data.report.finished_at && e.message === `Fixed: ${r.title}`);
  recheckResult(r.id, r.title, findingById(r.id) ? "still" : fixed ? "fixed" : "no_answer");
  render();
}

function findingCard(f, devices, owner = null) {
  const dev = f.device_id ? devices.find((d) => d.id === f.device_id) : null;
  const on = dev || owner;
  // The quickest way to its settings, when it has a web page (a router's own
  // steps already link there).
  // Whatever is set on the router needs the router's page, not the device's.
  const guide = !on || on.is_gateway || f.topic !== "firmware" ? routerHelp(f.topic) : "";
  const page = on && !on.is_gateway && !on.is_self && !f.ignored && !guide ? webLinks(on)[0] || "" : "";
  const last = state.checked?.[f.id];
  const checking = state.checking === f.id;
  const counted = f.severity !== "info";
  const where = dev ? `<button type="button" class="where" data-device="${esc(dev.id)}"><span translate="no">${esc(name(dev))} · ${esc(dev.ip)}</span> <span aria-hidden="true">›</span></button>`
    : owner ? "" : `<span class="where">Your network as a whole</span>`;
  return `<div class="finding ${f.severity} ${f.ignored ? "accepted" : ""}" data-key="${esc(f.id)}">
    <div class="finding-head"><span class="badge ${f.ignored ? "" : f.severity}">${esc(SEVERITY_LABELS[f.severity])}</span>${where}</div>
    <h3>${esc(f.title)}</h3>
    <p>${esc(f.explanation)}</p>
    <p class="fix"><strong>What to do:</strong> ${esc(f.fix)}</p>
    ${guide}
    ${last && last.result !== "fixed" && !checking ? `<p class="hint">${esc(last.result === "still" ? t("Still there when checked {t_ago}.", { t_ago: ago(last.at) }) : t("Didn't answer when checked {t_ago}.", { t_ago: ago(last.at) }))}</p>` : ""}
    <div class="actions finding-actions">${page}
      ${counted ? `<button type="button" class="btn small changes" data-check-finding="${esc(f.id)}" ${state.checking || state.data?.scan?.running ? "disabled" : ""}>${checking ? "Checking…" : "Fixed it? Check again"}</button>` : ""}
      ${f.ignored
        ? `<button class="btn small" data-unignore="${esc(f.id)}">Make it active again</button>`
        : `<button class="btn small ghost" data-ignore="${esc(f.id)}">${counted ? "Accept this risk" : "Hide this"}</button>`}
    </div>
  </div>`;
}

// Accepting takes a warning off the list, not off the network: say so, and
// offer it back.
async function setAccepted(id, accept) {
  const counted = findingById(id)?.severity !== "info";
  await api(`/api/findings/${encodeURIComponent(id)}/ignore`, { method: accept ? "POST" : "DELETE" });
  await refresh();
  const message = !accept ? t("Back on your list")
    : counted ? t("Accepted, not fixed. It's off your list, and the score still counts it.") : t("Hidden. It's listed under “Accepted”.");
  toast(message, { label: t("Undo"), run: () => setAccepted(id, !accept).catch((e) => toastError(e.message)) });
}

function exposurePanel(report) {
  const exp = report.exposure;
  if (!exp) {
    return `<div class="panel"><h3>Open to the internet</h3>
      <p>${report.devices.some((d) => d.is_gateway && d.online) ? "Your router didn't share a list of open ports. Usually that means automatic port opening (UPnP) is off, which is good." : "Your router didn't answer, so NattoWok couldn't ask it which ports are open."}</p>
      <p>Ports forwarded by hand in the router's settings can't be seen from inside your network by any scanner; check the router's "Port forwarding" page for those.</p></div>`;
  }
  const mappings = exp.mappings.filter((m) => m.enabled);
  const byIp = (ip) => report.devices.find((d) => d.ip === ip && d.online);
  const address = exp.external_ip
    ? `<p>Your internet address: <span class="mono">${esc(exp.external_ip)}</span>${exp.shared_address ? ' <span class="badge info">shared by your provider</span>' : ""}</p>`
    : "";
  const shared = exp.shared_address
    ? "<p>Your provider shares one public address between many customers, so even forwarded ports usually can't be reached from outside.</p>"
    : "";
  if (!mappings.length) {
    return `<div class="panel good"><h3>Open to the internet: no automatic openings</h3>${address}
      <p>Your router reports no ports opened automatically (UPnP). Ports opened by hand in the router's settings, and IPv6, aren't visible to NattoWok, so check there if you've set any up.</p>${shared}</div>`;
  }
  const rows = mappings.map((m) => {
    const d = m.internal_ip && byIp(m.internal_ip);
    const who = d ? `<button type="button" class="linklike plain" data-device="${esc(d.id)}" translate="no">${esc(name(d))}</button>` : esc(m.internal_ip || "?");
    const ports = m.external_port === m.internal_port ? `${m.external_port}` : `${m.external_port} → ${m.internal_port}`;
    const expires = m.lease_seconds ? `for ${Math.round(m.lease_seconds / 60)} min` : "until removed";
    return `<tr><td>${who}</td><td class="mono">${esc(ports)} ${esc(m.protocol)}</td><td>${esc(m.description || "—")}</td><td>${esc(expires)}</td></tr>`;
  }).join("");
  return `<div class="panel warn"><h3>Open to the internet: ${mappings.length} port${mappings.length > 1 ? "s" : ""}</h3>${address}
    <p>Apps and devices asked your router (via UPnP) to let the internet connect to them directly. Games and video calls often do this; cameras and remote-access tools are riskier.</p>${shared}
    <table class="dns-table"><thead><tr><th>Device</th><th>Port</th><th>Opened by</th><th>Open</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

// Points that come from risks the person accepted.
function acceptedPoints(report) {
  return (report.score_lines || []).filter((l) => l.accepted).reduce((n, l) => n + l.points, 0);
}

// Green only when what the score is about was really checked.
function scoreTone(report) {
  const tone = report.health_score >= 85 ? "good" : report.health_score >= 60 ? "warn" : "bad";
  return tone === "good" && (report.score_gaps || []).length ? "" : tone;
}

const UNCOUNTED = {
  same_problem: "same problem as another warning, counted once",
  device_limit: "unrecognised devices take off 24 at most",
  offline: "offline, so not counted",
};

// The server does the arithmetic; this only shows it.
function scoreExplained(report) {
  const row = (label, points, note = "") => `<li><span>${label}${note ? ` <span class="hint">${esc(note)}</span>` : ""}</span><span class="mono">${points}</span></li>`;
  const lines = (report.score_lines || []).map((l) => {
    const d = l.kind === "unrecognised_device" && report.devices.find((x) => x.id === l.device_id);
    const label = l.kind === "unrecognised_device" ? t("You don't recognise {name}", { name: d ? name(d) : l.title }) : l.title;
    return row(esc(label), l.points ? `−${l.points}` : "0", l.uncounted ? t(UNCOUNTED[l.uncounted]) : l.accepted ? t("accepted, still counts") : "");
  });
  const recent = (state.data.events || []).filter((e) => ["new_finding", "finding_fixed"].includes(e.kind)).slice(0, 4);
  return `<details class="fold score-how" data-key="score-how"><summary>How the score works</summary>
    <p>It starts at 100. Each warning takes points off: 20 for a high risk, 8 for a medium one, 3 for a low one. Accepted risks still count, because they're still there.</p>
    <p>Each connected device you don't recognise takes off 8, up to 24 together. Devices you haven't reviewed don't.</p>
    <ul class="sum">
      ${row(esc(t("Start")), "100")}
      ${lines.join("")}
      ${row(`<strong>${esc(t("Health score"))}</strong>`, `<strong>${report.health_score}</strong>`)}
    </ul>
    <p>100 means none of NattoWok's checks found a problem. It doesn't mean nothing can go wrong: no scanner sees everything.</p>
    ${recent.length ? `<h4>What moved it lately</h4><ul class="ov-events">${recent.map((e) => `<li><span class="time">${esc(ago(e.at))}</span><span>${esc(e.message)}</span></li>`).join("")}</ul>` : ""}
  </details>`;
}

function renderSecurity(report) {
  const el = $("#tab-security-body");
  if (!report) {
    setHTML(el, `<div class="empty"><h3>Run a scan first</h3><p>A scan looks for open doors, known flaws and risky settings on your devices.</p>${state.data?.scan?.running ? "" : `<button type="button" class="btn primary changes" data-scan-now>Scan now</button>`}</div>`);
    return;
  }
  const all = [...report.findings, ...report.devices.flatMap((d) => d.findings || [])];
  const order = { high: 0, medium: 1, low: 2, info: 3 };
  const bySeverity = (a, b) => order[a.severity] - order[b.severity];
  const active = all.filter((f) => !f.ignored).sort(bySeverity);
  const accepted = all.filter((f) => f.ignored).sort(bySeverity);
  const score = report.health_score;
  const tone = scoreTone(report);
  const color = tone ? `var(--${tone})` : "var(--muted)";
  const unknown = report.outstanding?.unrecognised || 0;
  const lasting = acceptedPoints(report);
  const caveats = [
    ...(report.score_gaps || []).map((g) => t(g)),
    ...(lasting ? [t("{n} points are off for risks you accepted.", { n: lasting })] : []),
  ];
  const first = active.filter((f) => f.severity === "high" || f.severity === "medium");
  const low = active.filter((f) => f.severity === "low");
  const later = active.filter((f) => f.severity === "info");
  const month = 30 * 86400000;
  const fixed = (state.data?.events || []).filter((e) => e.kind === "finding_fixed" && Date.now() - new Date(e.at) < month);
  const headline = first.length && low.length
    ? t("{n} warnings, {m} to fix first", { n: first.length + low.length, m: first.length })
    : first.length ? `${first.length} thing${first.length > 1 ? "s" : ""} to fix first`
    : unknown ? (unknown === 1 ? t("1 device you don't recognise") : t("{n} devices you don't recognise", { n: unknown }))
    : low.length ? "Nothing urgent, a few things worth knowing"
    : accepted.some((f) => f.severity !== "info") ? "Nothing left to do"
    : (report.score_gaps || []).length ? "No problems found, but not everything was checked" : "No problems found in the checks NattoWok runs";
  // Port-forwarding details only belong at the top when something is forwarded.
  const exposure = report.exposure?.mappings?.some((m) => m.enabled);
  setHTML(el, `
    ${asOfLine(report)}
    <div class="score-hero">
      <div class="ring" style="--p:${score};--c:${color}" role="img" aria-label="Health score ${score} out of 100"><span aria-hidden="true">${score}<small>/100</small></span></div>
      <div class="score-text">
        <h3>${headline}</h3>
        ${unknown ? `<p><button type="button" class="linklike" data-goto-filter="unknown">${first.length ? esc(unknown === 1 ? t("1 device you don't recognise") : t("{n} devices you don't recognise", { n: unknown })) : esc(t("What to do"))}</button></p>` : ""}
        ${caveats.length ? `<ul class="score-caveats">${caveats.map((c) => `<li>${esc(c)}</li>`).join("")}</ul>` : ""}
        ${scoreExplained(report)}
      </div>
    </div>
    ${first.length ? `<h3 class="sec-head">Fix these first</h3>${first.map((f) => findingCard(f, report.devices)).join("")}` : ""}
    ${low.length ? `<h3 class="sec-head">Lower risk</h3>${low.map((f) => findingCard(f, report.devices)).join("")}` : ""}
    ${exposure ? exposurePanel(report) : ""}
    ${later.length || !exposure ? `<details class="sec-more" data-key="later" ${first.length || low.length ? "" : "open"}>
      <summary><h3 class="sec-head">Also worth knowing <span class="count">${later.length}</span></h3></summary>
      ${exposure ? "" : exposurePanel(report)}
      ${later.map((f) => findingCard(f, report.devices)).join("")}
    </details>` : ""}
    ${accepted.length ? `<details class="sec-more" data-key="accepted"><summary><h3 class="sec-head">Accepted, still there <span class="count">${accepted.length}</span></h3></summary>
      <p class="hint">You decided to live with these. They haven't been fixed, so they still count in the score.</p>
      ${accepted.map((f) => findingCard(f, report.devices)).join("")}</details>` : ""}
    ${fixed.length ? `<details class="sec-more" data-key="fixed"><summary><h3 class="sec-head">Fixed in the last 30 days <span class="count">${fixed.length}</span></h3></summary>
      <p class="hint">NattoWok looked again and the problem was gone.</p>
      <ul class="fixed-list">${fixed.map((e) => `<li><span class="badge good">fixed</span> ${esc(e.message.replace(/^Fixed: /, ""))} <span class="hint">${esc(ago(e.at))}</span></li>`).join("")}</ul></details>` : ""}`);
}
