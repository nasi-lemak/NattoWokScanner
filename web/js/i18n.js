"use strict";
// Translating the dashboard. Loaded first; it then loads the one language
// the page needs.
//
// Pages are written in English. Each language registers a dictionary from
// English text to its own; text on the page is swapped as it's rendered
// (a MutationObserver sees every change), so render code doesn't need to
// change. Keys may hold placeholders: "{n} min ago" matches "5 min ago" and
// the translation gets the same value. Anything inside translate="no"
// (device names, addresses, people's notes) is left as it is.

const I18N = {
  lang: "en",
  // Each in its own name, so anyone can find theirs.
  languages: { en: "English", ms: "Bahasa Melayu", "zh-CN": "简体中文", id: "Bahasa Indonesia", ta: "தமிழ்" },
  dicts: {},
  exact: new Map(),
  patterns: [],
};

function registerLanguage(code, dict) {
  I18N.dicts[code] = dict;
}

// Stored choice first, then the browser's preferred languages.
function pickLanguage() {
  let stored = null;
  try { stored = localStorage.getItem("nattowok-lang"); } catch (_) { /* storage blocked */ }
  if (stored && I18N.languages[stored]) return stored;
  for (const pref of navigator.languages || [navigator.language || "en"]) {
    const p = pref.toLowerCase();
    if (p.startsWith("zh")) return I18N.languages["zh-CN"] ? "zh-CN" : "en";
    // "in" is the old code for Indonesian.
    const base = p.split("-")[0] === "in" ? "id" : p.split("-")[0];
    if (I18N.languages[base]) return base;
  }
  return "en";
}

// Dates and times in the chosen language (the browser's own for English).
function LOCALE() {
  return I18N.lang === "en" ? undefined : I18N.lang;
}

function setLanguage(code) {
  try { localStorage.setItem("nattowok-lang", code); } catch (_) { /* storage blocked */ }
  location.reload();
}

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

function compileDictionary(dict) {
  I18N.exact = new Map();
  I18N.patterns = [];
  for (const [en, tr] of Object.entries(dict)) {
    if (!/\{[a-z0-9_]+\}/i.test(en)) {
      I18N.exact.set(en, tr);
      continue;
    }
    const names = [];
    const re = escapeRe(en).replace(/\\\{([a-z0-9_]+)\\\}/gi, (_, n) => { names.push(n); return "(.+?)"; });
    I18N.patterns.push({ re: new RegExp(`^${re}$`, "s"), names, tr, len: en.length });
  }
  // More specific (longer) patterns win.
  I18N.patterns.sort((a, b) => b.len - a.len);
}

// The translation of one piece of text, or null when there's none.
function lookup(text) {
  const exact = I18N.exact.get(text);
  if (exact !== undefined) return exact;
  for (const p of I18N.patterns) {
    const m = p.re.exec(text);
    if (!m) continue;
    const values = Object.fromEntries(p.names.map((n, i) => [n, m[i + 1]]));
    // Placeholders named t_… hold interface words ("a printer") and are
    // translated too; others (names, numbers) are kept exactly.
    return p.tr.replace(/\{([a-z0-9_]+)\}/gi, (_, n) => {
      if (!(n in values)) return `{${n}}`;
      return n.startsWith("t_") ? (lookup(values[n]) ?? values[n]) : values[n];
    });
  }
  return null;
}

// Translates a string from code (toasts, confirm dialogs) the same way.
function t(text, values) {
  let s = text;
  if (values) s = s.replace(/\{([a-z0-9_]+)\}/gi, (_, n) => (n in values ? values[n] : `{${n}}`));
  if (I18N.lang === "en") return s;
  return translateText(s);
}

function translateText(s) {
  const m = /^(\s*)([\s\S]*?)(\s*)$/.exec(s);
  if (!m[2]) return s;
  const tr = lookup(m[2]);
  return tr === null ? s : m[1] + tr + m[3];
}

const SKIP = "[translate='no'], script, style, textarea, code, pre, .mono";
const ATTRS = ["placeholder", "title", "aria-label", "alt"];

function translateTree(root) {
  if (I18N.lang === "en" || !root) return;
  if (root.nodeType === Node.TEXT_NODE) {
    const parent = root.parentElement;
    if (parent && !parent.closest(SKIP)) {
      const tr = translateText(root.nodeValue);
      if (tr !== root.nodeValue) root.nodeValue = tr;
    }
    return;
  }
  if (root.nodeType !== Node.ELEMENT_NODE || root.closest(SKIP)) return;
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT, {
    acceptNode: (n) => (n.nodeType === Node.ELEMENT_NODE && n.matches(SKIP) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT),
  });
  for (let n = walker.currentNode; n; n = walker.nextNode()) {
    if (n.nodeType === Node.TEXT_NODE) {
      const tr = translateText(n.nodeValue);
      if (tr !== n.nodeValue) n.nodeValue = tr;
    } else {
      for (const a of ATTRS) {
        const v = n.getAttribute(a);
        if (v) {
          const tr = translateText(v);
          if (tr !== v) n.setAttribute(a, tr);
        }
      }
    }
  }
}

function startTranslating() {
  // Its file didn't arrive: English is better than nothing.
  if (!I18N.dicts[I18N.lang]) I18N.lang = "en";
  document.documentElement.lang = I18N.lang;
  if (I18N.lang === "en") return;
  compileDictionary(I18N.dicts[I18N.lang]);
  translateTree(document.body);
  document.title = translateText(document.title);
  new MutationObserver((records) => {
    for (const r of records) {
      if (r.type === "characterData") translateTree(r.target);
      else if (r.type === "attributes") translateTree(r.target);
      else r.addedNodes.forEach((n) => translateTree(n));
    }
  }).observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ATTRS });
}

// The scripts after this one translate as they start, so the language has to
// be there first: written into the page, it loads before they run.
I18N.lang = pickLanguage();
if (I18N.lang !== "en" && typeof document !== "undefined") {
  document.write(`<script src="/js/lang-${I18N.lang}.js"></${"script"}>`);
}
