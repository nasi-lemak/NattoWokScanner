"use strict";
// Saying whose a device is: the one-by-one review, choosing several at once,
// and the answer itself.

// Saves an answer ("yours", "unrecognised", or "" to take it back).
async function saveAnswer(d, answer, more = {}) {
  const patch = answer === "yours" ? { trusted: true }
    : answer === "unrecognised" ? { tags: [...ownTags(d), UNRECOGNISED] }
    : { trusted: false, tags: ownTags(d) };
  await api(`/api/devices/${encodeURIComponent(d.id)}`, { method: "PATCH", body: JSON.stringify({ ...patch, ...more }) });
}

// From the details panel: answers, says what that means, and offers Undo.
async function answerFor(d, answer) {
  const before = ["yours", "unrecognised"].includes(d.review) ? d.review : "";
  try {
    await saveAnswer(d, answer);
    await refresh();
    const said = answer === "yours" ? t("Marked {name} as yours", { name: name(d) })
      : answer ? t("Noted: you don't recognise {name}", { name: name(d) })
      : t("Answer taken back: {name}", { name: name(d) });
    toast(said, {
      label: t("Undo"),
      run: async () => {
        try { await saveAnswer(d, before); toast(t("Undone")); } catch (e) { toastError(e.message); }
        refresh();
      },
    });
  } catch (e) { toastError(e.message); }
}

// What to do about something nobody knows. Calm first, drastic last.
function unknownAdvice() {
  return `<ol class="advice-steps">
      <li>Ask the others at home: a new TV, a guest's phone or a smart plug is the usual answer.</li>
      <li>Use Live view and unplug things one at a time to see which box it is.</li>
      <li>If nobody owns it, change your Wi-Fi password. Your own devices will ask for the new one, and strangers are locked out.</li>
    </ol>
    ${routerHelp("wifi_security")}`;
}

function kindOptions(d) {
  const detected = d.detected_kind || d.kind;
  const auto = `<option value="auto" ${d.detected_kind ? "" : "selected"}>${esc(KIND_LABELS[detected])} (detected)</option>`;
  const choices = Object.entries(KIND_LABELS)
    .map(([k, label]) => `<option value="${k}" ${d.detected_kind && d.kind === k ? "selected" : ""}>${esc(label)}</option>`)
    .join("");
  return `${auto}<optgroup label="It's actually a…">${choices}</optgroup>`;
}

// ---------- one by one ----------
// Each answer is saved as it's given. `answers` remembers what was said in
// this round, so it can be gone back to and changed.
const review = { queue: [], i: 0, answers: {}, lookingFor: null, paused: false };

const reviewDevice = (id) => state.data.report?.devices.find((x) => x.id === id);

function startReview() {
  const queue = (state.data?.report?.devices || []).filter(needsReview).map((x) => x.id);
  if (!queue.length) return toast("Nothing left to review");
  Object.assign(review, { queue, i: 0, answers: {}, lookingFor: null });
  renderReview();
  if (!$("#review").open) $("#review").showModal();
  $("#rv-title")?.focus();
}

function goReview(i) {
  review.i = i;
  renderReview();
  $("#rv-title")?.focus();
}

function closeReview() {
  $("#review").close();
  const left = (state.data.report?.devices || []).filter(needsReview).length;
  if (left && Object.keys(review.answers).length) toast(t("Your answers are saved. {n} left to review.", { n: left }));
}

function renderReview() {
  const dlg = $("#review");
  while (review.i < review.queue.length && !reviewDevice(review.queue[review.i])) review.i += 1;
  if (review.i >= review.queue.length) return renderReviewDone();
  const d = reviewDevice(review.queue[review.i]);
  const n = review.queue.length;
  const said = review.answers[d.id];
  const clues = (d.evidence || []).slice(0, 2).map((e) => `<li>${esc(e.detail)}</li>`).join("");
  const kind = d.kind === "unknown" ? "" : `<span>${esc(t(sureness(d)))}: ${esc(t(KIND_LABELS[d.kind]))}</span>`;
  dlg.innerHTML = `
    <div class="review-head"><h2 id="rv-title" tabindex="-1">Is this yours?</h2>
      <button class="btn ghost icon-only" id="rv-close" aria-label="Close review">✕</button></div>
    <div class="review-progress"><div class="meter" aria-hidden="true"><div style="width:${Math.round((review.i / n) * 100)}%"></div></div>
      <span class="hint">Device ${review.i + 1} of ${n}</span></div>
    <div class="review-card">
      <div class="kind-icon">${icon(d.kind)}</div>
      <div>
        <strong class="rv-name" translate="no">${esc(name(d))}</strong> ${warningBadge(d)}
        <p class="rv-meta">${kind}${kind ? " · " : ""}<span translate="no">${esc([d.model, d.vendor || (d.private_mac ? t("private Wi-Fi address") : null), d.ip].filter(Boolean).join(" · "))}</span></p>
        ${clues ? `<ul class="clues">${clues}</ul>` : `<p class="hint">It didn't reveal much about itself.</p>`}
        <details class="rv-edit" ${review.editing ? "open" : ""}><summary>Change its name or type</summary>
          <label for="rv-name">Name</label>
          <input id="rv-name" value="${esc(name(d))}" autocomplete="off">
          <label for="rv-kind">Type</label>
          <select id="rv-kind">${kindOptions(d)}</select>
        </details>
      </div>
    </div>
    ${said ? `<p class="said"><span>${esc(t({ yours: "You said it's yours.", unrecognised: "You said you don't recognise it.", later: "You left this for later." }[said]))}</span></p>` : ""}
    <div class="dialog-actions">
      <button class="btn ${said === "unrecognised" ? "" : "primary"}" id="rv-yes">Yes, it's mine</button>
      <button class="btn" id="rv-no">I don't recognise it</button>
      <button class="btn" id="rv-find">Help me find it</button>
    </div>
    <p class="hint">Marking it as yours stops NattoWok pointing it out. It doesn't mean it's safe: security checks carry on.</p>
    <p class="hint">One you don't recognise takes up to 8 points off the health score while it's connected.</p>
    <div class="review-nav">
      <button class="btn ghost" id="rv-back" ${review.i ? "" : "disabled"}>‹ Back</button>
      <button class="btn ghost" id="rv-skip">${said && said !== "later" ? "Next ›" : "Decide later ›"}</button>
    </div>`;
  $(".rv-edit", dlg).ontoggle = (e) => { review.editing = e.target.open; };
  // Enter only finishes typing; it doesn't answer the question.
  $("#rv-name").onkeydown = (e) => { if (e.key === "Enter") { e.preventDefault(); $("#rv-yes").focus(); } };
  $("#rv-close").onclick = closeReview;
  $("#rv-back").onclick = () => goReview(review.i - 1);
  $("#rv-skip").onclick = () => { review.answers[d.id] ||= "later"; goReview(review.i + 1); };
  const answer = async (what) => {
    const more = {};
    const typed = $("#rv-name").value.trim();
    if (typed && typed !== name(d)) more.custom_name = typed;
    const picked = $("#rv-kind").value;
    if (picked !== (d.detected_kind ? d.kind : "auto")) more.kind = picked;
    try {
      await saveAnswer(d, what, more);
    } catch (e) { return toastError(`Couldn't save: ${e.message}`); }
    review.answers[d.id] = what;
    review.editing = false;
    await refresh();
    goReview(review.i + 1);
  };
  $("#rv-yes").onclick = () => answer("yours");
  $("#rv-no").onclick = () => answer("unrecognised");
  $("#rv-find").onclick = () => findByUnplugging(d);
}

// Live view, with a way back to the review for as long as it's needed.
function findByUnplugging(d) {
  review.lookingFor = d.id;
  review.paused = $("#review").open;
  $("#review").close();
  if (state.openDevice) leaveDrawer("devices");
  gotoFilter("all");
  setLive(true);
  const row = $$("#device-list .device").find((el) => el.dataset.device === d.id);
  row?.scrollIntoView({ block: "center" });
}

function backToReview() {
  setLive(false);
  renderReview();
  $("#review").showModal();
  $("#rv-title")?.focus();
}

function renderReviewDone() {
  const dlg = $("#review");
  const by = (what) => review.queue.map((id, i) => [reviewDevice(id), i]).filter(([d]) => d && review.answers[d.id] === what);
  const list = (title, items) => items.length ? `<h3>${esc(title)} <span class="count">${items.length}</span></h3>
    <ul class="answers">${items.map(([d, i]) => `<li><span translate="no">${esc(name(d))}</span>
      <button type="button" class="btn small ghost" data-change="${i}" aria-label="${esc(t("Change the answer for {name}", { name: name(d) }))}">Change</button></li>`).join("")}</ul>` : "";
  const unknown = by("unrecognised");
  // Everything still open: what was left for later, and anything that joined meanwhile.
  const left = state.data.report.devices.filter(needsReview).length;
  dlg.innerHTML = `
    <div class="review-head"><h2 id="rv-title" tabindex="-1">${left ? esc(t("{n} left for later", { n: left })) : "All reviewed"}</h2>
      <button class="btn ghost icon-only" id="rv-close" aria-label="Close review">✕</button></div>
    <p>${left ? "What you left stays under “To review” on the Devices tab until you decide." : "From now on, anything new that joins will stand out."}</p>
    ${list("Yours", by("yours"))}
    ${list("Not recognised", unknown)}
    ${unknown.length ? unknownAdvice() : ""}
    ${list("For later", by("later"))}
    <div class="dialog-actions">
      <button class="btn primary" id="rv-done">Done</button>
      ${left ? `<button class="btn" id="rv-again">Go through those now</button>` : ""}
    </div>`;
  dlg.querySelectorAll("[data-change]").forEach((b) => { b.onclick = () => goReview(Number(b.dataset.change)); });
  $("#rv-close").onclick = $("#rv-done").onclick = () => dlg.close();
  if (left) $("#rv-again").onclick = startReview;
}

// ---------- several at once ----------
// Lists every device it would mark. Ones NattoWok couldn't identify start
// unticked; ones marked as not recognised, and any that join while this is
// open, aren't in the list and aren't touched.
function chooseSeveral() {
  const shown = (state.data.report?.devices || []).filter(needsReview);
  if (!shown.length) return toast("Nothing left to review");
  const dlg = $("#review");
  dlg.innerHTML = `
    <div class="review-head"><h2 id="rv-title" tabindex="-1">Which of these are yours?</h2>
      <button class="btn ghost icon-only" id="rv-close" aria-label="Close">✕</button></div>
    <p class="hint">Tick the ones you recognise. The rest stay to review.</p>
    <label class="pick-all"><input type="checkbox" id="pick-all"> <span>${esc(t("Tick all {n}", { n: shown.length }))}</span></label>
    <ul class="pick">${shown.map((d, i) => `<li><label>
        <input type="checkbox" value="${i}">
        <span class="kind-icon small">${icon(d.kind)}</span>
        <span class="pick-main"><strong translate="no">${esc(name(d))}</strong> ${warningBadge(d)}
          <span class="hint"><span>${esc(t(KIND_LABELS[d.kind]))}${d.kind !== "unknown" && sureness(d) === "Best guess" ? ` (${esc(t("best guess"))})` : ""}</span> · <span translate="no">${esc([d.vendor, d.ip].filter(Boolean).join(" · "))}</span></span></span>
      </label></li>`).join("")}</ul>
    <div class="dialog-actions"><button class="btn primary" id="pick-ok"></button><button class="btn" id="pick-cancel">Cancel</button></div>
    <p class="hint">Marking them as yours stops NattoWok pointing them out. It doesn't mean they're safe: security checks carry on.</p>`;
  const picked = () => $$(".pick input:checked", dlg).map((x) => shown[Number(x.value)]);
  const label = () => {
    const n = picked().length;
    const b = $("#pick-ok");
    b.disabled = !n;
    b.textContent = n === 1 ? t("Mark 1 as mine") : n ? t("Mark {n} as mine", { n }) : t("Mark as mine");
    $("#pick-all").checked = n === shown.length;
    $("#pick-all").indeterminate = n > 0 && n < shown.length;
  };
  label();
  $(".pick", dlg).onchange = label;
  $("#pick-all").onchange = (e) => {
    for (const x of $$(".pick input", dlg)) x.checked = e.target.checked;
    label();
  };
  $("#rv-close").onclick = $("#pick-cancel").onclick = () => dlg.close();
  $("#pick-ok").onclick = async () => {
    const ids = picked().map((d) => d.id);
    dlg.close();
    try {
      const r = await api("/api/trust-all", { method: "POST", body: JSON.stringify({ ids }) });
      await refresh();
      toast(r.trusted === 1 ? t("Marked 1 device as yours") : t("Marked {n} devices as yours", { n: r.trusted }), {
        label: t("Undo"),
        run: async () => {
          try {
            for (const id of r.ids) await api(`/api/devices/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify({ trusted: false }) });
            toast(t("Undone"));
          } catch (e) { toastError(e.message); }
          refresh();
        },
      });
    } catch (e) { toastError(e.message); }
  };
  dlg.showModal();
  $("#rv-title").focus();
}
