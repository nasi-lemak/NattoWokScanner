"use strict";
// The guided one-by-one device review.

// ---------- guided review ----------

// Online, not yours yet, and not already marked as unrecognised.
function needsReview(x) {
  return x.online && !x.trusted && !x.is_self && !x.is_gateway && !(x.tags || []).includes("unrecognised");
}

const review = { queue: [], i: 0, mine: 0, skipped: 0, unknown: [] };

// "They're all mine": names every device first, trusts only those (not one
// that joined since), and can be undone.
async function trustAllShown() {
  const shown = (state.data.report?.devices || []).filter(needsReview);
  if (!shown.length) return;
  const names = shown.map((d) => name(d)).join(", ");
  if (!confirm(t("Mark these {n} devices as yours: {names}? Only do this if you recognise every one; NattoWok won't point them out again.", { n: shown.length, names }))) return;
  try {
    const r = await api("/api/trust-all", { method: "POST", body: JSON.stringify({ ids: shown.map((d) => d.id) }) });
    await refresh();
    toast(t("Marked {n} devices as yours", { n: r.trusted }), {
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
}

function kindOptions(d) {
  const detected = d.detected_kind || d.kind;
  const auto = `<option value="auto" ${d.detected_kind ? "" : "selected"}>${esc(KIND_LABELS[detected])} (detected)</option>`;
  const choices = Object.entries(KIND_LABELS)
    .map(([k, label]) => `<option value="${k}" ${d.detected_kind && d.kind === k ? "selected" : ""}>${esc(label)}</option>`)
    .join("");
  return `${auto}<optgroup label="It's actually a…">${choices}</optgroup>`;
}

function startReview() {
  const report = state.data?.report;
  if (!report) return;
  review.queue = report.devices.filter(needsReview).map((x) => x.id);
  Object.assign(review, { i: 0, mine: 0, skipped: 0, unknown: [] });
  if (!review.queue.length) return toast("Nothing left to review");
  $("#review").showModal();
  renderReview();
}

function nextReview() {
  review.i += 1;
  renderReview();
}

function renderReview() {
  const dlg = $("#review");
  if (review.i >= review.queue.length) return renderReviewDone();
  const d = state.data.report.devices.find((x) => x.id === review.queue[review.i]);
  if (!d) return nextReview();
  const n = review.queue.length;
  const clues = (d.evidence || []).slice(0, 2).map((e) => `<span>${esc(e.detail)}</span>`).join(" · ");
  dlg.innerHTML = `
    <div class="review-head"><span class="hint">Device ${review.i + 1} of ${n}</span>
      <button class="btn ghost icon-only" id="rv-close" aria-label="Close review">✕</button></div>
    <div class="meter"><div style="width:${Math.round((review.i / n) * 100)}%"></div></div>
    <div class="review-card">
      <div class="kind-icon">${icon(d.kind)}</div>
      <div style="min-width:0;flex:1">
        <label class="hint" for="rv-name">Name it something you'll recognise</label>
        <input class="name-input" id="rv-name" value="${esc(name(d))}">
        <p class="rv-meta">${esc([d.model, d.vendor || (d.private_mac ? t("private Wi-Fi address") : null), d.ip].filter(Boolean).join(" · "))}</p>
        ${clues ? `<p class="hint"><span>Why we think so:</span> ${clues}</p>` : `<p class="hint">It didn't reveal much about itself.</p>`}
        <label class="rv-kind">Type <select id="rv-kind">${kindOptions(d)}</select></label>
      </div>
    </div>
    <div class="review-actions">
      <button class="btn primary" id="rv-yes">Yes, it's mine</button>
      <button class="btn" id="rv-find">Not sure, help me find it</button>
      <button class="btn" id="rv-no">I don't recognise it</button>
      <button class="btn ghost" id="rv-skip">Skip</button>
    </div>`;
  const nameInput = $("#rv-name");
  nameInput.onkeydown = (e) => { if (e.key === "Enter") $("#rv-yes").click(); };
  $("#rv-close").onclick = () => { dlg.close(); refresh(); };
  $("#rv-skip").onclick = () => { review.skipped += 1; nextReview(); };
  $("#rv-yes").onclick = async () => {
    const patch = { trusted: true };
    const typed = nameInput.value.trim();
    if (typed && typed !== name(d)) patch.custom_name = typed;
    const kind = $("#rv-kind").value;
    if (kind !== (d.detected_kind ? d.kind : "auto")) patch.kind = kind;
    try {
      await api(`/api/devices/${encodeURIComponent(d.id)}`, { method: "PATCH", body: JSON.stringify(patch) });
      review.mine += 1;
      nextReview();
    } catch (e) { toastError(`Couldn't save: ${e.message}`); }
  };
  $("#rv-no").onclick = async () => {
    try {
      await api(`/api/devices/${encodeURIComponent(d.id)}`, { method: "PATCH", body: JSON.stringify({ tags: [...(d.tags || []), "unrecognised"] }) });
      review.unknown.push(name(d));
      nextReview();
    } catch (e) { toastError(`Couldn't save: ${e.message}`); }
  };
  $("#rv-find").onclick = () => {
    dlg.close();
    selectTab("devices");
    setFilter("all");
    setLive(true);
    const row = document.querySelector(`.device[data-device="${CSS.escape(d.id)}"]`);
    row?.scrollIntoView({ block: "center" });
    row?.classList.add("flash-up");
    toast(`Unplug or switch off things one at a time. When "${name(d)}" stops answering, you've found it.`, {
      label: "Back to review",
      run: () => { setLive(false); dlg.showModal(); renderReview(); },
    });
  };
  nameInput.focus();
  nameInput.select();
}

function renderReviewDone() {
  const dlg = $("#review");
  const unknown = review.unknown.length
    ? `<div class="panel warn"><h3>About the ${review.unknown.length} you don't recognise</h3>
        <p translate="no">${esc(review.unknown.join(", "))}</p>
        <ol>
          <li>Ask the others at home: a new TV, a guest's phone or a smart plug is the usual answer.</li>
          <li>Try “Live” mode and unplug things one at a time to see which box it is.</li>
          <li>If nobody owns it, change your Wi-Fi password. Your own devices will ask for the new one, and strangers are locked out.</li>
          <li>Turn on alerts in Settings (the gear, top right) so you hear about newcomers.</li>
        </ol>
        ${routerHelp("wifi_security")}</div>`
    : "";
  dlg.innerHTML = `
    <div class="review-head"><strong>All done</strong><button class="btn ghost icon-only" id="rv-close" aria-label="Close review">✕</button></div>
    <p><span>Marked as yours: ${review.mine}.</span>${review.skipped ? ` <span>Skipped: ${review.skipped}.</span>` : ""}${review.unknown.length ? ` <span>Not recognised: ${review.unknown.length}.</span>` : ""}</p>
    <p>From now on, anything new that joins will stand out.</p>
    ${unknown}
    <div class="review-actions"><button class="btn primary" id="rv-done">Done</button></div>`;
  const close = () => { dlg.close(); refresh(); };
  $("#rv-close").onclick = close;
  $("#rv-done").onclick = close;
}
