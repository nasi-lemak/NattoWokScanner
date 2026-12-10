"use strict";
// The pairing page: trades a one-time code for this device's own session.

(function () {
  try {
    const theme = localStorage.getItem("nattowok-theme");
    if (theme) document.documentElement.dataset.theme = theme;
  } catch (_) { /* storage blocked */ }
  startTranslating();

  const form = document.getElementById("pair-form");
  const codeInput = document.getElementById("pair-code");
  const nameInput = document.getElementById("pair-name");
  const error = document.getElementById("pair-error");
  const button = document.getElementById("pair-submit");

  // A scanned QR code carries the code after "#", which never leaves this
  // phone except in the request below. Clear it from the address bar.
  const fromLink = new URLSearchParams(location.hash.slice(1)).get("code");
  if (fromLink) {
    codeInput.value = fromLink;
    history.replaceState(null, "", location.pathname);
  }
  if (!nameInput.value) {
    const ua = navigator.userAgent;
    nameInput.value = /iPhone/.test(ua) ? "iPhone" : /iPad/.test(ua) ? "iPad" : /Android/.test(ua) ? t("Android phone") : t("Browser");
  }
  (fromLink ? nameInput : codeInput).focus();

  codeInput.addEventListener("input", () => { error.hidden = true; });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    error.hidden = true;
    if (!codeInput.value.trim()) {
      error.textContent = t("Enter the code shown on the computer.");
      error.hidden = false;
      codeInput.focus();
      return;
    }
    button.disabled = true;
    try {
      const resp = await fetch("/api/pair", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ code: codeInput.value, name: nameInput.value }),
      });
      if (resp.ok) {
        location.replace("/");
        return;
      }
      let msg = resp.statusText;
      try { msg = (await resp.json()).error || msg; } catch (_) { /* not JSON */ }
      error.textContent = t(msg);
      error.hidden = false;
      codeInput.select();
    } catch (_) {
      error.textContent = t("Couldn't reach NattoWok. Check that this device is on the same network.");
      error.hidden = false;
    } finally {
      button.disabled = false;
    }
  });
})();
