// The health score's rules (docs/scoring.md) and network names, the way a
// person meets them. Run by scripts/check-ui.sh.
const { chromium, devices } = require("playwright");
const U = `http://127.0.0.1:${process.argv[2]}/`;
let bad = 0;
const errs = [];
const ok = (n, v, x = "") => {
  if (!v) bad++;
  console.log(v ? "ok  " : "FAIL", n, x === "" ? "" : `[${String(x).replace(/\s+/g, " ").slice(0, 200)}]`);
};
(async () => {
  const b = await chromium.launch();
  const p = await (await b.newContext({ viewport: { width: 1280, height: 800 } })).newPage();
  p.setDefaultTimeout(4000);
  p.on("pageerror", (e) => errs.push(e.message));
  await p.goto(U);
  await p.waitForTimeout(500);
  const score = () => p.evaluate(() => state.data.report.health_score);
  const w = (ms = 350) => p.waitForTimeout(ms);
  const mark = (id, tags) =>
    p.evaluate(
      async ([id, tags]) => {
        await api(`/api/devices/${id}`, { method: "PATCH", body: JSON.stringify({ trusted: false, tags }) });
        await refresh();
      },
      [id, tags],
    );

  // Unreviewed devices are no reason for a lower score.
  const start = await score();
  const waiting = await p.evaluate(() => state.data.report.devices.filter((d) => d.online && d.review === "to_review").map((d) => d.id));
  ok("some devices are waiting for review", waiting.length > 1, waiting.length);
  ok(
    "none of them is in the score",
    await p.evaluate(() => !state.data.report.score_lines.some((l) => l.kind === "unrecognised_device")),
  );

  // One more than the most that count.
  const others = await p.evaluate(() => state.data.report.devices.filter((d) => d.online && d.review === "yours" && !d.is_self && !d.is_gateway).map((d) => d.id));
  waiting.push(...others.slice(0, 4 - waiting.length));
  // Saying "I don't recognise it" takes 8 off each, 24 for all.
  await p.evaluate((id) => openDrawer(id), waiting[0]);
  await w();
  const seen = [];
  for (const id of waiting.slice(0, 4)) {
    await mark(id, ["unrecognised"]);
    seen.push(start - (await score()));
  }
  ok("8 each, 24 at most", seen.join() === "8,16,24,24", seen.join());
  await p.keyboard.press("Escape");
  await p.click("[data-tab=security]");
  await w();
  ok("Security says how many", /4 devices you don't recognise/.test(await p.textContent(".score-hero")));
  await p.click(".score-how summary");
  const how = await p.textContent(".sum");
  ok("each is listed, the fourth as not counted", (how.match(/You don't recognise/g) || []).length === 4 && /24 at most/.test(how), how);
  const rows = await p.locator(".sum li .mono").allTextContents();
  const off = rows.slice(1, -1).reduce((n, x) => n + Number(x.replace("−", "")), 0);
  ok("the list adds up to the score", 100 - off === (await score()), `${off}`);
  await p.click(".score-hero [data-goto-filter=unknown]");
  await w();
  ok("leads to those devices", (await p.locator("#device-list .device").count()) === 4);

  // The same number wherever it's shown.
  const now = await score();
  const md = await p.evaluate(async () => (await fetch("/api/export/md", { headers: { "x-nattowok-token": TOKEN } })).text()).catch(() => "");
  const json = await p.evaluate(async () => (await fetch("/api/export/json", { headers: { "x-nattowok-token": TOKEN } })).json()).catch(() => ({}));
  ok("same in the Markdown report", md.includes(`**Health score:** ${now}/100`), md.slice(0, 200));
  ok("same in the JSON export", json.health_score === now && json.outstanding?.unrecognised === 4);
  await p.click("[data-tab=overview]");
  await w();
  ok("same on the Overview", (await p.textContent(".overview, #tab-overview")).includes(String(now)));
  for (const id of waiting.slice(0, 4)) await mark(id, []);
  ok("taking it back restores the score", (await score()) === start);

  // Accept everything: nothing left to do, and the network is no healthier.
  await p.click("[data-tab=security]");
  await w();
  const toFix = await p.evaluate(() =>
    [...state.data.report.findings, ...state.data.report.devices.flatMap((d) => d.findings)].filter((f) => !f.ignored).map((f) => f.id),
  );
  await p.evaluate(async (ids) => {
    for (const id of ids) await api(`/api/findings/${encodeURIComponent(id)}/ignore`, { method: "POST" });
    await refresh();
  }, toFix);
  await w();
  const hero = await p.textContent(".score-hero");
  ok("nothing left to do, same score", /Nothing left to do/.test(hero) && (await score()) === start, hero);
  ok("says why it isn't 100", new RegExp(`${100 - start} points are off for risks you accepted`).test(hero));
  await p.click("[data-tab=overview]");
  await w();
  await p.screenshot({ path: `${process.env.SHOTS || "/tmp"}/score-accepted.png` }).catch(() => {});
  await p.evaluate(async (ids) => {
    for (const id of ids) await api(`/api/findings/${encodeURIComponent(id)}/ignore`, { method: "DELETE" });
    await refresh();
  }, toFix);

  // Naming the network.
  await p.evaluate(() => (location.hash = "#settings"));
  await p.reload();
  await w(700);
  await p.click("#set-networks details summary");
  await p.fill("#set-networks input[name=name]", "  Mum's <b>house</b> ");
  await p.press("#set-networks input[name=name]", "Enter");
  await w(600);
  ok("named in Settings", (await p.textContent("#set-networks .net-name strong")) === "Mum's <b>house</b>", await p.textContent("#set-networks"));
  ok("and at the top of the page", (await p.textContent("header, .topbar")).includes("Mum's <b>house</b>"));
  await p.reload();
  await w(700);
  ok("still there after a reload", (await p.textContent("header, .topbar")).includes("Mum's <b>house</b>"));
  const anon = await p.evaluate(async () => (await fetch("/api/export/anonymised", { headers: { "x-nattowok-token": TOKEN } })).text()).catch(() => "house");
  ok("not in the anonymised export", !anon.includes("house") && anon.length > 100);
  await p.click("#set-networks details summary");
  await p.click("#set-networks [data-unname]");
  await w(600);
  ok("the name can be removed", !(await p.textContent("#set-networks")).includes("house"));

  const q = await (await b.newContext({ ...devices["iPhone 13"] })).newPage();
  await q.goto(U + "#settings");
  await q.waitForTimeout(700);
  await q.click("#set-networks details summary");
  ok("the form fits a phone", await q.evaluate(() => document.documentElement.scrollWidth <= innerWidth));

  console.log("page errors", errs, "failed", bad);
  await b.close();
  process.exit(bad || errs.length ? 1 : 0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
