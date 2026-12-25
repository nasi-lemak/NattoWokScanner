"use strict";
// Presence charts, who's home, and the What changed tab.

// ---------- presence ----------

const HOUR = 3600000;
const DAY = 24 * HOUR;

function fmtTime(ms) {
  return new Date(ms).toLocaleTimeString(LOCALE(), { hour: "2-digit", minute: "2-digit" });
}

// "6:00 PM" today, "Fri 6:00 PM" this week, a date otherwise.
function fmtWhen(ms) {
  const d = new Date(ms);
  const today = new Date();
  if (d.toDateString() === today.toDateString()) return fmtTime(ms);
  if (today - d < 6 * DAY) return `${d.toLocaleDateString(LOCALE(), { weekday: "short" })} ${fmtTime(ms)}`;
  return d.toLocaleString(LOCALE(), { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

function fmtSpan(ms) {
  const m = Math.round(ms / 60000);
  return m < 60 ? `${m} min` : `${Math.floor(m / 60)} h ${m % 60 ? `${m % 60} min` : ""}`.trim();
}

// Periods NattoWok was scanning: consecutive scans no further apart than the watch gap.
function watchedWindows() {
  const gap = (state.data?.watch_gap_hours || 6) * HOUR;
  const log = (state.data?.scan_log || []).map((t) => new Date(t).getTime()).sort((a, b) => a - b);
  const out = [];
  for (let i = 0; i < log.length; i++) {
    const end = i + 1 < log.length && log[i + 1] - log[i] <= gap ? log[i + 1] : log[i];
    const last = out[out.length - 1];
    if (last && log[i] <= last[1]) last[1] = Math.max(last[1], end);
    else out.push([log[i], end]);
  }
  return out;
}

function sessionsOf(d) {
  return (d.presence || []).map((p) => [new Date(p.from).getTime(), new Date(p.to).getTime()]);
}

// Plain-language summary of when a device is usually around.
function presenceSummary(d) {
  const sessions = sessionsOf(d);
  const watched = watchedWindows();
  if (!watched.length) return "Not enough scans yet to show a pattern.";
  const days = new Set();
  const hourDays = Array.from({ length: 24 }, () => new Set());
  for (const [a, b] of sessions) {
    for (let t = a; t <= b; t += 15 * 60000) {
      const dt = new Date(t);
      hourDays[dt.getHours()].add(dt.toDateString());
    }
  }
  for (const [a, b] of watched) {
    for (let t = a; t <= b; t += HOUR) days.add(new Date(t).toDateString());
  }
  const n = Math.max(1, days.size);
  const usual = hourDays.map((s) => s.size / n >= 0.5);
  // Longest run of usual hours, wrapping past midnight (e.g. 18:00 to 08:00).
  let best = { start: 0, len: 0 };
  for (let start = 0; start < 24; start++) {
    if (!usual[start] || usual[(start + 23) % 24]) continue;
    let len = 0;
    while (len < 24 && usual[(start + len) % 24]) len++;
    if (len > best.len) best = { start, len };
  }
  const hh = (h) => fmtTime(new Date(2026, 0, 1, h % 24).getTime());
  let pattern;
  // One or two days say nothing about habits.
  if (days.size < 3 && sessions.length) pattern = "Not enough days yet to show a pattern.";
  else if (!sessions.length) pattern = "Not seen online in the last week.";
  else if (usual.every(Boolean)) pattern = "Online around the clock.";
  else if (!best.len) pattern = "Online now and then, with no regular pattern.";
  else pattern = `Usually online between ${hh(best.start)} and ${hh(best.start + best.len)}.`;
  const last = sessions[sessions.length - 1];
  const now = d.online && last ? ` Online since ${fmtWhen(last[0])}.` : "";
  return pattern + now;
}

// A week of rows, one per day, 24 hours wide: online, offline (watched) and not-watching.
function presenceChart(d) {
  const sessions = sessionsOf(d);
  const watched = watchedWindows();
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  const minWidth = 0.6; // percent: a single sighting still shows up
  const rows = [];
  for (let i = 6; i >= 0; i--) {
    const start = today.getTime() - i * DAY;
    const end = start + DAY;
    const seg = (a, b, cls, tip) => {
      const from = Math.max(a, start);
      const to = Math.min(b, end);
      if (to < from || from >= end) return "";
      const left = ((from - start) / DAY) * 100;
      const width = Math.max(minWidth, ((to - from) / DAY) * 100);
      return `<span class="seg ${cls}" style="left:${left.toFixed(2)}%;width:${Math.min(width, 100 - left).toFixed(2)}%" data-tip="${esc(tip)}"></span>`;
    };
    const watchedSegs = watched.map(([a, b]) => seg(a, b, "watched", `Watching ${fmtTime(Math.max(a, start))}–${fmtTime(Math.min(b, end))}: not online`)).join("");
    const onlineSegs = sessions.map(([a, b]) => seg(a, b, "online", `Online ${fmtWhen(a)} – ${fmtWhen(b)}${b > a ? ` (${fmtSpan(b - a)})` : ""}`)).join("");
    // The rest of today hasn't happened yet.
    const future = end > Date.now() ? seg(Date.now(), end, "future", "Later today") : "";
    const label = i === 0 ? "Today" : new Date(start).toLocaleDateString(LOCALE(), { weekday: "short" });
    rows.push(`<div class="pres-row"><span class="pres-day">${esc(label)}</span><div class="pres-track" data-tip="NattoWok wasn't scanning">${watchedSegs}${onlineSegs}${future}</div></div>`);
  }
  const axis = `<div class="pres-row axis"><span class="pres-day"></span><div class="pres-axis"><span>00</span><span>06</span><span>12</span><span>18</span><span>24</span></div></div>`;
  const key = `<div class="pres-key"><span><i class="sw online"></i>Online</span><span><i class="sw watched"></i>Offline</span><span><i class="sw"></i>Not scanning</span></div>`;
  return `<div class="presence" role="img" aria-label="${esc(presenceSummary(d))}">${rows.join("")}${axis}</div>${key}${presenceList(sessions, watched, today.getTime())}`;
}

// The same week in words, for keyboards, screen readers and small screens.
function presenceList(sessions, watched, today) {
  const rows = [];
  for (let i = 0; i < 7; i++) {
    const start = today - i * DAY;
    const end = start + DAY;
    const during = (list) => list.filter(([a, b]) => b >= start && a < end);
    const times = during(sessions).map(([a, b]) => {
      const [from, to] = [fmtTime(Math.max(a, start)), b >= end ? "24:00" : fmtTime(b)];
      return from === to ? from : `${from}–${to}`;
    });
    const day = i === 0 ? "Today" : new Date(start).toLocaleDateString(LOCALE(), { weekday: "long" });
    const what = times.length ? times.join(", ") : during(watched).length ? "Not seen" : "NattoWok wasn't scanning";
    rows.push(`<div><dt>${esc(day)}</dt><dd>${esc(what)}</dd></div>`);
  }
  return `<details class="times"><summary>Times as a list</summary><dl>${rows.join("")}</dl></details>`;
}

const PERSON_KINDS = ["phone", "tablet", "wearable"];

function whosHome(report) {
  if (!report) return "";
  const people = report.devices.filter((d) => PERSON_KINDS.includes(d.kind) && (d.trusted || d.custom_name));
  if (!people.length) {
    return `<div class="panel"><h3>Who's home</h3><p>Phones are a good stand-in for people. Name your household's phones (or mark them as yours) and this shows who's home and since when.</p></div>`;
  }
  people.sort((a, b) => b.online - a.online || name(a).localeCompare(name(b)));
  const chips = people.map((d) => {
    const s = sessionsOf(d);
    const last = s[s.length - 1];
    const old = staleReport(state.data?.report);
    const since = d.online && last
      ? (old ? `home at the last scan, ${ago(state.data.report.finished_at)}` : `home since ${fmtWhen(last[0])}`)
      : `away · last seen ${ago(d.last_seen)}`;
    return `<button type="button" class="person ${d.online ? "home" : "away"}" data-device="${esc(d.id)}"><span class="pdot"></span><strong translate="no">${esc(name(d))}</strong><span>${esc(since)}</span></button>`;
  }).join("");
  return `<div class="panel"><h3>Who's home</h3><div class="people">${chips}</div><p class="hint">Based on when their phones are on the Wi-Fi. Phones that sleep deeply can briefly look away.</p></div>`;
}

// ---------- what changed: search and filters ----------
const EVENT_GROUPS = {
  devices: ["new_device", "returned", "went_offline", "ip_changed", "recognized", "check_returning"],
  security: ["new_finding", "finding_fixed", "new_open_port"],
};
const EVENTS_PAGE = 100;
const changes = { group: "all", query: "", shown: EVENTS_PAGE, all: null, newest: null };

// The regular refresh carries only the latest events. The rest is fetched
// once someone searches, filters or asks for more.
async function loadAllEvents() {
  const newest = state.data?.events?.[0]?.at || null;
  if (changes.all && changes.newest === newest) return;
  try {
    changes.all = await api("/api/events");
    changes.newest = newest;
  } catch (e) { toastError(e.message); }
  renderTimeline(state.data?.events || []);
}

function eventMatches(e) {
  if (changes.group !== "all" && !EVENT_GROUPS[changes.group].includes(e.kind)) return false;
  if (!changes.query) return true;
  const d = e.device_id && state.data?.report?.devices.find((x) => x.id === e.device_id);
  // What's on screen, the original English, and what the device is called now.
  return [t(e.message), e.message, d ? name(d) : "", d ? d.ip : ""].join(" ").toLowerCase().includes(changes.query);
}

function renderTimeline(events) {
  setHTML($("#timeline-home"), whosHome(state.data?.report));
  $("#timeline-toolbar").hidden = !events.length;
  const list = $("#timeline-list");
  if (!events.length) {
    setHTML(list, `<div class="empty"><h3>Nothing yet</h3><p>After your second scan, this shows devices that joined, left, changed address or opened new ports.</p></div>`);
    return;
  }
  const filtering = changes.group !== "all" || !!changes.query;
  const source = changes.all && changes.newest === events[0].at ? changes.all : events;
  const matching = source.filter(eventMatches);
  const shown = matching.slice(0, changes.shown);
  $("#timeline-status").hidden = !filtering;
  setText($("#timeline-count"), !filtering ? "" : matching.length === 1 ? t("1 change matches") : t("{n} changes match", { n: matching.length }));
  const known = new Set((state.data?.report?.devices || []).map((d) => d.id));
  let lastDay = "";
  const html = shown.map((e) => {
    const day = new Date(e.at).toLocaleDateString(LOCALE(), { weekday: "long", month: "short", day: "numeric" });
    const head = day !== lastDay ? `<h3 class="day">${esc(day)}</h3>` : "";
    lastDay = day;
    const time = new Date(e.at).toLocaleTimeString(LOCALE(), { hour: "2-digit", minute: "2-digit" });
    // A forgotten device has nothing to open.
    const msg = known.has(e.device_id) ? `<button type="button" class="linklike plain" data-device="${esc(e.device_id)}">${esc(e.message)}</button>`
      : e.kind === "new_finding" ? `<button type="button" class="linklike plain" data-goto-tab="security">${esc(e.message)}</button>` : esc(e.message);
    return `${head}<div class="event ${esc(e.kind)}"><span class="time">${esc(time)}</span><span class="ev-dot"></span><span>${msg}</span></div>`;
  }).join("");
  // The server keeps more than the regular refresh carries.
  const more = matching.length > shown.length || (source === events && events.length >= 300);
  setHTML(list, !shown.length
    ? `<div class="empty"><h3>No changes match</h3><p>Try another word or filter.</p></div>`
    : `${html}${more ? `<p class="more"><button type="button" class="btn small" id="events-more">Show older changes</button></p>` : ""}`);
  const recent = events.filter((e) => ["new_device", "new_finding", "new_open_port", "check_returning"].includes(e.kind) && Date.now() - new Date(e.at) < 86400000).length;
  setText($("#tab-timeline-count"), recent || "");
}

function filterChanges(group, query) {
  changes.group = group;
  changes.query = query.trim().toLowerCase();
  changes.shown = EVENTS_PAGE;
  $("#event-search").value = query;
  $$("#event-filters .chip").forEach((c) => { const on = c.dataset.eventFilter === group; c.classList.toggle("active", on); c.setAttribute("aria-pressed", String(on)); });
  renderTimeline(state.data?.events || []);
  loadAllEvents();
}
const showChangesOf = (what) => filterChanges("all", what);
$("#event-filters").addEventListener("click", (e) => {
  const b = e.target.closest("[data-event-filter]");
  if (b) filterChanges(b.dataset.eventFilter, $("#event-search").value);
});
$("#events-clear").addEventListener("click", () => filterChanges("all", ""));
$("#event-search").addEventListener("input", (e) => {
  changes.query = e.target.value.trim().toLowerCase();
  changes.shown = EVENTS_PAGE;
  renderTimeline(state.data?.events || []);
  if (changes.query) loadAllEvents();
});
$("#timeline-list").addEventListener("click", (e) => {
  if (e.target.id !== "events-more") return;
  changes.shown += EVENTS_PAGE;
  renderTimeline(state.data?.events || []);
  loadAllEvents();
});
