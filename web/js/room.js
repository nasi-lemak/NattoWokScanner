"use strict";
// The Room check tab.

// ---------- room check ----------

function roomDevice(x, cls, label) {
  const meta = [x.ip, x.vendor].filter(Boolean).join(" · ");
  return `<div class="finding ${cls} room-device">
      <h3><span class="kind-icon small">${icon(x.kind)}</span><span translate="no">${esc(x.name)}</span> <span class="badge ${cls === "high" ? "bad" : "warn"}">${label}</span></h3>
      <p class="mono hint">${esc(meta)}</p>
      <ul class="reasons">${x.reasons.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
    </div>`;
}

function renderRoom(d) {
  const el = $("#tab-room-body");
  const job = d.room || {};
  const check = d.room_check;
  const guide = d.room_guide || { cant_see: [], checklist: [] };
  const likely = check ? check.devices.filter((x) => x.verdict === "likely") : [];
  const unsure = check ? check.devices.filter((x) => x.verdict === "unsure") : [];
  const fine = check ? check.devices.filter((x) => x.verdict === "fine") : [];
  const count = $("#tab-room-count");
  count.textContent = likely.length || "";
  count.classList.toggle("alert", likely.length > 0);
  const intro = `<div class="banner" style="background:var(--surface-2)">
      <span><strong>Staying somewhere new?</strong> Join the place's Wi-Fi and check it for hidden cameras. NattoWok only finds devices: it never logs in to them or opens their video, and a room check isn't added to your device list.</span>
      <button class="btn primary" id="room-btn" ${job.running ? "disabled" : ""}>${job.running ? "Checking…" : check ? "Check again" : "Check this room"}</button>
    </div>`;
  const error = job.error ? `<p class="badge bad">${esc(job.error)}</p>` : "";
  const manual = `<div class="room-guide">
      <div class="check"><h3>What this can't see</h3><ul>${guide.cant_see.map((x) => `<li>${esc(x)}</li>`).join("")}</ul></div>
      <div class="check"><h3>Also check by hand</h3><ol>${guide.checklist.map((x) => `<li><strong>${esc(x.title)}.</strong> ${esc(x.text)}</li>`).join("")}</ol></div>
    </div>`;
  if (!check) {
    el.innerHTML = intro + error + manual;
    return;
  }
  const tone = likely.length ? "fail" : unsure.length || check.hotspots.length || check.isolated ? "warn" : "pass";
  const seen = check.devices.length;
  const sub = `<span>Network:</span> <span translate="no">${esc(check.network)}</span> · <span>checked ${esc(ago(check.checked_at))}</span> · <span>${seen === 1 ? "1 other device seen" : `${seen} other devices seen`}</span>`;
  const isolated = check.isolated ? `<div class="check"><p><strong>Nothing found except the router.</strong> Either nothing else is switched on, or this network hides devices from each other (common on hotel and guest Wi-Fi), and then a camera on it wouldn't show up either. Do the checks by hand below.</p></div>` : "";
  const gone = check.gone.length ? `<div class="check gone"><p><strong>Gone since the last check:</strong> <span translate="no">${check.gone.map((x) => esc(x.name)).join(", ")}</span>. If you just unplugged something, that's what it was.</p></div>` : "";
  const hotspots = check.hotspots.length ? `<div class="finding medium">
      <h3>Wi-Fi networks named like a camera's own hotspot <span class="badge warn">have a look</span></h3>
      <ul class="reasons">${check.hotspots.map((h) => `<li><strong>${esc(h.ssid)}</strong>${h.signal_percent != null ? ` <span class="hint">signal ${h.signal_percent}%</span>` : ""}</li>`).join("")}</ul>
      <p class="hint">Cameras broadcast one while being set up, or to stream without the host's Wi-Fi. A stronger signal means it's closer: walk around and check again.</p>
    </div>` : "";
  const fineList = fine.length ? `<details class="room-fine"><summary>Fine (${fine.length})</summary><ul>${fine.map((x) => `<li><strong translate="no">${esc(x.name)}</strong> <span class="hint">${x.reasons.map((r) => `<span>${esc(r)}</span>`).join(" · ")}</span></li>`).join("")}</ul></details>` : "";
  el.innerHTML = `${intro}${error}
    <div class="verdict ${tone}"><h2>${esc(check.headline)}</h2><p>${sub}</p></div>
    ${isolated}${gone}
    ${likely.length ? `<h3 class="day">Likely cameras</h3>${likely.map((x) => roomDevice(x, "high", "likely camera")).join("")}` : ""}
    ${unsure.length || check.hotspots.length ? `<h3 class="day">Find these and have a look</h3>${unsure.map((x) => roomDevice(x, "medium", "have a look")).join("")}${hotspots}` : ""}
    ${fineList}
    ${(check.notes || []).map((n) => `<div class="note">ⓘ ${esc(n)}</div>`).join("")}
    ${manual}`;
}
