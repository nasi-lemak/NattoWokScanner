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
  const page = on && !on.is_gateway && !on.is_self && !f.ignored ? webLinks(on)[0] || "" : "";
  const last = state.checked?.[f.id];
  const checking = state.checking === f.id;
  return `<div class="finding ${f.severity} ${f.ignored ? "ignored" : ""}">
    <h3><span class="badge ${f.severity}">${esc(f.severity)}</span>${esc(f.title)}</h3>
    <p>${esc(f.explanation)}</p>
    <p class="fix"><strong>What to do:</strong> ${esc(f.fix)}</p>
    ${!dev || dev.is_gateway ? routerHelp(f.topic) : ""}
    ${last && last.result !== "fixed" && !checking ? `<p class="hint">${esc(last.result === "still" ? t("Still there when checked {t_ago}.", { t_ago: ago(last.at) }) : t("Didn't answer when checked {t_ago}.", { t_ago: ago(last.at) }))}</p>` : ""}
    ${f.ignored || f.severity === "info" ? "" : `<div class="actions finding-actions">${page}<button type="button" class="btn small changes" data-check-finding="${esc(f.id)}" ${state.checking || state.data?.scan?.running ? "disabled" : ""}>${checking ? "Checking…" : "Fixed it? Check again"}</button></div>`}
    <div class="row">
      <span>${dev ? `<button type="button" class="linklike plain" data-device="${esc(dev.id)}" translate="no">${esc(name(dev))} · ${esc(dev.ip)}</button>` : ""}</span>
      ${f.ignored
        ? `<button class="btn small" data-unignore="${esc(f.id)}">Restore warning</button>`
        : `<button class="btn small ghost" data-ignore="${esc(f.id)}" title="Move this to Dismissed. You can bring it back any time.">I know about this, dismiss</button>`}
    </div>
  </div>`;
}

function exposurePanel(report) {
  const exp = report.exposure;
  if (!exp) {
    return `<div class="panel"><h3>Open to the internet</h3>
      <p>Your router didn't share a list of open ports. Usually that means automatic port opening (UPnP) is off, which is good.</p>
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
    <p>Apps and devices asked your router (via UPnP) to let the internet connect to them directly. Games and video calls often do this; cameras and remote-access tools are riskier. Each one is explained below.</p>${shared}
    <table class="dns-table"><thead><tr><th>Device</th><th>Port</th><th>Opened by</th><th>Open</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

// What the score doesn't tell: things that weren't checked, and warnings
// that were dismissed rather than fixed.
function scoreCaveats(report) {
  const out = [...(report.score_gaps || [])].map((g) => t(g));
  if ((report.score_with_dismissed ?? 100) < report.health_score) {
    out.push(t("It would be {n} if dismissed warnings counted.", { n: report.score_with_dismissed }));
  }
  return out;
}

// Green only when what the score is about was really checked.
function scoreTone(report) {
  const tone = report.health_score >= 85 ? "good" : report.health_score >= 60 ? "warn" : "bad";
  return tone === "good" && (report.score_gaps || []).length ? "" : tone;
}

function renderSecurity(report) {
  const el = $("#tab-security-body");
  if (!report) {
    setHTML(el, `<div class="empty"><h3>Run a scan first</h3><p>A scan looks for open doors, known flaws and risky settings on your devices.</p>${state.data?.scan?.running ? "" : `<button type="button" class="btn primary changes" data-scan-now>Scan now</button>`}</div>`);
    return;
  }
  const all = [...report.findings, ...report.devices.flatMap((d) => d.findings || [])];
  const order = { high: 0, medium: 1, low: 2, info: 3 };
  const active = all.filter((f) => !f.ignored).sort((a, b) => order[a.severity] - order[b.severity]);
  const ignored = all.filter((f) => f.ignored);
  const score = report.health_score;
  const tone = scoreTone(report);
  const color = tone ? `var(--${tone})` : "var(--muted)";
  const caveats = scoreCaveats(report);
  const first = active.filter((f) => f.severity === "high" || f.severity === "medium");
  const later = active.filter((f) => f.severity === "low" || f.severity === "info");
  const month = 30 * 86400000;
  const fixed = (state.data?.events || []).filter((e) => e.kind === "finding_fixed" && Date.now() - new Date(e.at) < month);
  const done = fixed.length + ignored.length;
  const total = done + first.length + later.filter((f) => f.severity !== "info").length;
  const headline = first.length
    ? `${first.length} thing${first.length > 1 ? "s" : ""} to fix first`
    : later.some((f) => f.severity !== "info") ? "Nothing urgent, a few things worth knowing"
    : ignored.some((f) => f.severity !== "info") ? "Nothing left except what you dismissed"
    : (report.score_gaps || []).length ? "No problems found, but not everything was checked" : "No problems found in the checks NattoWok runs";
  const progress = total && done
    ? `<div class="sec-progress"><div class="meter" role="img" aria-label="${done} of ${total} handled"><div style="width:${Math.round((100 * done) / total)}%"></div></div><span>${done} of ${total} handled in the last 30 days</span></div>`
    : "";
  // Port-forwarding details only belong at the top when something is forwarded.
  const exposure = report.exposure?.mappings?.some((m) => m.enabled);
  setHTML(el, `
    <div class="score-hero">
      <div class="ring" style="--p:${score};--c:${color}" role="img" aria-label="Health score ${score} out of 100"><span aria-hidden="true">${score}</span></div>
      <div>
        <h2 style="margin:0">${headline}</h2>
        <p style="margin:4px 0 0;color:var(--muted)">Each warning says what it means and what to do. If something is on purpose, dismiss it: it's then listed as dismissed, not as fixed.</p>
        ${caveats.length ? `<p class="hint score-caveats">${caveats.map(esc).join(" ")}</p>` : ""}
        ${asOfLine(report)}
        ${progress}
      </div>
    </div>
    ${first.length ? `<h3 class="sec-head">Fix these first</h3>${first.map((f) => findingCard(f, report.devices)).join("")}` : ""}
    ${exposure ? exposurePanel(report) : ""}
    ${later.length || !exposure ? `<details class="sec-more" ${first.length ? "" : "open"}>
      <summary><h3 class="sec-head">Also worth knowing <span class="count">${later.length}</span></h3></summary>
      ${exposure ? "" : exposurePanel(report)}
      ${later.map((f) => findingCard(f, report.devices)).join("")}
    </details>` : ""}
    ${fixed.length ? `<details class="sec-more"><summary><h3 class="sec-head">Fixed recently <span class="count">${fixed.length}</span></h3></summary>
      <ul class="fixed-list">${fixed.map((e) => `<li><span class="badge good">fixed</span> ${esc(e.message.replace(/^Fixed: /, ""))} <span class="hint">${esc(ago(e.at))}</span></li>`).join("")}</ul></details>` : ""}
    ${ignored.length ? `<details class="sec-more"><summary><h3 class="sec-head">Dismissed <span class="count">${ignored.length}</span></h3></summary>${ignored.map((f) => findingCard(f, report.devices)).join("")}</details>` : ""}`);
}
