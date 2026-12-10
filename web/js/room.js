"use strict";
// The Room check tab.

// ---------- room check ----------

const ROOM_ID_LABEL = { confident: "Identified", partial: "Best guess", unknown: "Not identified" };
const ROOM_TONE = { camera: "high", probable: "high", possible: "medium", unidentified: "medium", no_indicators: "" };

function roomDevice(x) {
  const meta = [x.ip, x.vendor].filter(Boolean).join(" · ");
  const tone = ROOM_TONE[x.verdict] || "";
  const id = x.identification || "unknown";
  return `<div class="finding ${tone} room-device">
      <h3><span class="kind-icon small">${icon(x.kind)}</span><span translate="no">${esc(x.name)}</span>
        <span class="badge ${id === "confident" ? "good" : ""}" title="${esc(t("How well NattoWok could tell what this is"))}">${esc(t(ROOM_ID_LABEL[id]))}</span></h3>
      <p class="mono hint">${esc(meta)}</p>
      <ul class="reasons">${x.reasons.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
    </div>`;
}

function roomKeepOptions(hours) {
  const opts = [[0, "Don't keep them"], [24, "1 day"], [72, "3 days"], [168, "7 days"], [720, "30 days"]];
  if (!opts.some(([h]) => h === hours)) opts.push([hours, `${hours} h`]);
  return opts.map(([h, label]) => `<option value="${h}" ${h === hours ? "selected" : ""}>${esc(t(label))}</option>`).join("");
}

function renderRoom(d) {
  const el = $("#tab-room-body");
  const job = d.room || {};
  const check = d.room_check;
  const guide = d.room_guide || { cant_see: [], checklist: [], verdicts: [], caveat: "" };
  const devices = check ? check.devices : [];
  const by = (v) => devices.filter((x) => x.verdict === v);
  const alarming = by("camera").length + by("probable").length;
  const count = $("#tab-room-count");
  count.textContent = alarming || "";
  count.classList.toggle("alert", alarming > 0);
  const intro = `<div class="banner" style="background:var(--surface-2)">
      <span><strong>Staying somewhere new?</strong> Join the place's Wi-Fi and check it for signs of hidden cameras. NattoWok only finds devices: it never logs in to them or opens their video, and a room check isn't added to your device list.</span>
      <button class="btn primary" id="room-btn" ${job.running ? "disabled" : ""}>${job.running ? "Checking…" : check ? "Check again" : "Check this room"}</button>
    </div>`;
  const error = job.error ? `<p class="badge bad">${esc(job.error)}</p>` : "";
  const keep = d.settings?.room_keep_hours ?? 72;
  const privacy = `<div class="check room-privacy">
      <h3>Room check history</h3>
      <p class="hint">The latest check for each place is kept so you can compare after unplugging things. It names where you stayed, so it's deleted automatically.</p>
      <div class="row">
        <label for="room-keep">Keep room checks for</label>
        <select id="room-keep">${roomKeepOptions(keep)}</select>
        <button class="btn" id="room-forget" ${check ? "" : "disabled"}>Delete room checks now</button>
      </div>
    </div>`;
  const manual = `<div class="room-guide">
      <div class="check"><h3>What this can't see</h3><ul>${guide.cant_see.map((x) => `<li>${esc(x)}</li>`).join("")}</ul></div>
      <div class="check"><h3>Also check by hand</h3><ol>${guide.checklist.map((x) => `<li><strong>${esc(x.title)}.</strong> ${esc(x.text)}</li>`).join("")}</ol></div>
    </div>`;
  if (!check) {
    el.innerHTML = intro + error + manual + privacy;
    return;
  }
  const look = devices.filter((x) => x.verdict !== "no_indicators").length + check.hotspots.length;
  const tone = alarming ? "fail" : look || check.assessment !== "assessed" ? "warn" : "skip";
  const seen = devices.length;
  const sub = `<span>Network:</span> <span translate="no">${esc(check.network)}</span> · <span>checked ${esc(ago(check.checked_at))}</span> · <span>${seen === 1 ? "1 other device seen" : `${seen} other devices seen`}</span>`;
  const caveat = guide.caveat ? `<p class="room-caveat">${esc(guide.caveat)}</p>` : "";
  const limits = (check.limits || []).length ? `<div class="check"><h3>What limited this check</h3><ul>${check.limits.map((x) => `<li>${esc(x)}</li>`).join("")}</ul></div>` : "";
  const gone = check.gone.length ? `<div class="check gone"><p><strong>Gone since the last check:</strong> <span translate="no">${check.gone.map((x) => esc(x.name)).join(", ")}</span>. If you just unplugged something, that's what it was.</p></div>` : "";
  const hotspots = check.hotspots.length ? `<div class="finding medium">
      <h3>Wi-Fi networks named like a camera's own hotspot</h3>
      <ul class="reasons">${check.hotspots.map((h) => `<li><strong translate="no">${esc(h.ssid)}</strong>${h.signal_percent != null ? ` <span class="hint">signal ${h.signal_percent}%</span>` : ""}</li>`).join("")}</ul>
      <p class="hint">Cameras broadcast one while being set up, or to stream without the host's Wi-Fi. A stronger signal usually means it's closer, but walls change it a lot: walk around and check again.</p>
    </div>` : "";
  const groups = (guide.verdicts || []).filter((v) => v.id !== "no_indicators").map((v) => {
    const list = by(v.id);
    if (!list.length) return "";
    return `<h3 class="day">${esc(v.label)} <span class="count">${list.length}</span></h3><p class="hint room-advice">${esc(v.advice)}</p>${list.map(roomDevice).join("")}`;
  }).join("");
  const quietInfo = (guide.verdicts || []).find((v) => v.id === "no_indicators");
  const quiet = by("no_indicators");
  const quietList = quiet.length ? `<details class="room-fine"><summary>${esc(quietInfo?.label || "No camera indicators detected")} (${quiet.length})</summary>${quietInfo ? `<p class="hint">${esc(quietInfo.advice)}</p>` : ""}<ul>${quiet.map((x) => `<li><strong translate="no">${esc(x.name)}</strong> <span class="hint">${x.reasons.map((r) => `<span>${esc(r)}</span>`).join(" · ")}</span></li>`).join("")}</ul></details>` : "";
  el.innerHTML = `${intro}${error}
    <div class="verdict ${tone}"><h2>${esc(check.headline)}</h2><p>${sub}</p>${caveat}</div>
    ${limits}${gone}
    ${groups}
    ${check.hotspots.length ? `<h3 class="day">Nearby hotspots</h3>${hotspots}` : ""}
    ${quietList}
    ${(check.notes || []).map((n) => `<div class="note">ⓘ ${esc(n)}</div>`).join("")}
    ${manual}${privacy}`;
}
