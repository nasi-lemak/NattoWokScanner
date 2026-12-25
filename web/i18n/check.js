// Checks the generated dictionaries with the real engine: every key, with its
// placeholders filled in, translates to its own row (no other pattern
// shadows it). Part of scripts/check.sh. Usage: node web/i18n/check.js
const fs = require('fs'), vm = require('vm');
const repo = require("path").join(__dirname, "..", "..");
const ctx = { localStorage: { getItem: () => null }, navigator: { languages: ['en'] }, console };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(`${repo}/web/js/i18n.js`, 'utf8') + '\n;this.I18N=I18N;this.lookup=lookup;this.compileDictionary=compileDictionary;', ctx);
let bad = 0;
const listed = Object.keys(ctx.I18N.languages).join();
if (listed !== 'en,ms,zh-CN,id,ta') { console.log(`i18n.js lists ${listed}`); bad++; }
for (const lang of ['ms', 'zh-CN', 'id', 'ta']) {
  vm.runInContext(fs.readFileSync(`${repo}/web/js/lang-${lang}.js`, 'utf8'), ctx);
  const dict = ctx.I18N.dicts[lang];
  ctx.compileDictionary(dict);
  let n = 0, miss = [];
  for (const [en, tr] of Object.entries(dict)) {
    // Sample values that aren't dictionary words, so t_ lookups fall back to them.
    let i = 0;
    const filled = en.replace(/\{([a-z0-9_]+)\}/gi, () => `Zq${++i}x`);
    const want = tr.replace(/\{([a-z0-9_]+)\}/gi, () => 'Zq?x');
    const got = ctx.lookup(filled);
    n++;
    const norm = (s) => (s || '').replace(/Zq\d+x/g, 'Zq?x');
    // Placeholder order may differ between languages; compare with numbers blanked.
    if (got === null || norm(got).split('').sort().join('') !== want.split('').sort().join('')) miss.push(`${en} => ${got}`);
  }
  if (miss.length) console.log(`${lang}: ${miss.length} of ${n} keys don't translate to their own row`);
  miss.slice(0, 8).forEach((m) => console.log('   ', m.slice(0, 200)));
  bad += miss.length;
}
process.exit(bad ? 1 : 0);
