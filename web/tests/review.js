// What the second UX review found (docs/ux-review.md, part 2), checked with real
// key presses and clicks. Run by scripts/check-ui.sh.
const { chromium, devices } = require("playwright");
const U = `http://127.0.0.1:${process.argv[2]}/`;
let bad = 0;
const errs = [];
const ok = (n, v, x = "") => {
  if (!v) bad++;
  console.log(v ? "ok  " : "FAIL", n, x === "" ? "" : `[${String(x).replace(/\s+/g, " ").slice(0, 170)}]`);
};
(async () => {
  const b = await chromium.launch();
  const D = { viewport: { width: 1280, height: 800 } },
    P = { ...devices["iPhone 13"] };
  const open = async (o = D, edit) => {
    const c = await b.newContext(o);
    const p = await c.newPage();
    p.setDefaultTimeout(4000);
    p.on("pageerror", (e) => errs.push(e.message));
    if (edit)
      await p.route("**/api/state", async (r) => {
        const j = await (await r.fetch()).json();
        edit(j);
        r.fulfill({ json: j, headers: {} });
      });
    await p.goto(U);
    await p.waitForTimeout(500);
    return p;
  };
  const w = (p, ms = 250) => p.waitForTimeout(ms);
  const seen = (p, s) =>
    p.evaluate((s) => {
      const r = document.querySelector(s).getBoundingClientRect();
      const e = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
      return r.top >= 0 && r.bottom <= innerHeight && !!e?.closest(s);
    }, s);
  const H = (h) => new Date(Date.now() - h * 3600e3).toISOString();
  const lat = { received: 5, min_ms: 1, avg_ms: 2, max_ms: 3, jitter_ms: 1, loss_pct: 0 };
  await Promise.all([
    (async () => {
      // 1 name by keyboard
      const p = await open();
      await p.click("[data-tab=devices]");
      await p.locator(".device").nth(4).click();
      await w(p);
      await p.click("#dev-name");
      await p.keyboard.press("End");
      await p.keyboard.type(" ab");
      await p.keyboard.press("Backspace");
      ok("1 the name can be typed", (await p.inputValue("#dev-name")).endsWith(" a"), await p.inputValue("#dev-name"));
      await p.keyboard.press("Enter");
      await w(p, 400);
      ok(
        "1 Enter saves it",
        (await p.textContent("#toast-text")) === "Name saved" &&
          (await p.evaluate(() =>
            name(state.data.report.devices.find((d) => d.id === state.openDevice)).endsWith(" a"),
          )),
      );
      await p.focus("#dev-name");
      await p.keyboard.press("Tab");
      ok("1 Tab leaves the field", (await p.evaluate(() => document.activeElement.id)) === "dev-kind");
      ok(
        "18 status, address and copy at the top",
        /Online · [\d.]+ Copy IP/.test((await p.textContent(".state-line")).replace(/\s+/g, " ")),
        await p.textContent(".state-line"),
      );
      await p.keyboard.press("Escape");
      const cam = await p.evaluate(() => state.data.report.devices.find((d) => /camera/i.test(d.name)).id);
      await p.evaluate((id) => openDrawer(id), cam);
      await w(p);
      const sev = await p.locator("#drawer .finding .badge").allTextContents();
      ok("10 most serious first", sev.join().startsWith("High risk,Medium risk,Low risk"), sev);
      const exp = p.locator("#drawer .finding", { hasText: "reachable from the internet" });
      ok(
        "11 router steps on the port warning, not the camera page",
        (await exp.locator(".router-steps").count()) === 1 && (await exp.locator("> .actions > a").count()) === 0,
      );
      ok(
        "14 no habit from one day",
        !(await p.textContent("#drawer")).includes("Usually online") &&
          (await p.textContent("#drawer")).includes("Not enough days yet"),
      );
      ok("24 grammar", !(await p.textContent("#drawer")).includes("it's a smart home "));
      await p.keyboard.press("Escape");
      await w(p);
      await p.click("[data-tab=security]");
      ok(
        "13 headline counts all, and what is first",
        /^4 warnings, 2 to fix first$/.test(await p.textContent(".score-hero h3")),
        await p.textContent(".score-hero h3"),
      );
      ok("13 low risk not hidden among tips", await p.locator(".finding.low").first().isVisible());
      // 5, 17
      await p.evaluate(() => {
        selectTab("doctor");
        selectInternetSection("speed");
      });
      ok("17 own address", p.url().endsWith("#doctor/speed"), p.url());
      ok("6 schedule offered without a plan", await p.isVisible("#plan-schedule"));
      await p.click("[data-tab=overview]");
      await p.click(".ov-tile[data-key=internet]");
      ok("5 the Internet card opens the check", await p.isVisible("#doctor-btn"), p.url());
      await p.goto(U + "#doctor/outages");
      await p.reload();
      await w(p, 500);
      ok("17 opens from its address", await p.isVisible("[data-outage-log]"));
      await p.goBack();
      await w(p);
      // 7, 20, 21
      await p.evaluate(() => openSettings());
      await w(p);
      ok(
        "7 says scans are off",
        (await p.textContent("#set-bg")).includes("Automatic scans are off") &&
          (await p.textContent("#set-bg")).includes("every 15 minutes"),
        await p.textContent("#set-bg"),
      );
      ok("20 network by its name", (await p.textContent("#set-networks")).includes("Demo Home"));
      await p.goto(U + "#settings");
      await p.reload();
      await w(p, 600);
      ok("20 also when opened from its address", (await p.textContent("#set-networks")).includes("Demo Home"));
      ok("21 same exports", await p.isVisible("#tab-settings [data-export=anonymised]"));
      // 15, 16
      await p.click("[data-tab=overview]");
      await p.click(".guide-steps details summary");
      ok(
        "16 later steps open",
        await p
          .locator(".guide-steps details [data-set-auto], .guide-steps details [data-set-notify]")
          .first()
          .isVisible(),
      );
      await p.evaluate(() => startReview());
      let found = false;
      for (let i = 0; i < 3 && !found; i++) {
        found = /warning/.test(await p.textContent(".review-card"));
        if (!found) await p.click("#rv-skip");
      }
      ok("15 review shows warnings", found);
    })(),
    ...[
      ["desk", D],
      ["phone", P],
    ].map(async ([n, o]) => {
      // 3, 4
      const p = await open(o);
      await p.evaluate(() => {
        selectTab("devices");
        openDrawer(state.data.report.devices.at(-1).id);
      });
      await w(p);
      await p.click("#dev-find");
      await w(p, 600);
      ok(
        `3 instructions in sight, ${n}`,
        (await seen(p, "#live-banner")) &&
          (await p.evaluate(() => {
            const e = $(".device.looking-for");
            if (!e) return false;
            const r = e.getBoundingClientRect();
            return r.top >= $("#live-banner").getBoundingClientRect().bottom && r.bottom < innerHeight;
          })),
      );
      await w(p, 2300);
      ok(`3 still marked after an update, ${n}`, (await p.locator(".device.looking-for").count()) === 1);
      await p.evaluate(() => {
        clearTimeout(state.live.timer);
        state.live.status[review.lookingFor] = { up: false, everUp: false };
        renderLiveBanner();
      });
      ok(`4 asleep is said, ${n}`, (await p.textContent("#live-banner")).includes("isn't answering right now"));
    }),
    (async () => {
      const p = await open(D, (j) => {
        j.scan = { running: false, error: "x", finished_at: H(0) };
      });
      ok(
        '9 no green "Working" after a failed scan',
        (await p.textContent(".ov-tile[data-key=net]")).includes("Worked at the last scan"),
      );
    })(),
    (async () => {
      const p = await open(D, (j) => {
        j.report.devices = j.report.devices.filter((d) => d.is_self || d.is_gateway);
        j.report.findings = [];
      });
      ok("8 nobody answered is the headline", (await p.textContent(".ov-next h2")) === "No other devices answered");
      await p.click(".ov-next button");
      ok("8 leads to the reasons", await p.isVisible("[data-key=alone]"));
    })(),
    ...[
      ["desk", D],
      ["phone", P],
    ].map(async ([n, o]) => {
      const p = await open(o, (j) => {
        j.diagnosis = {
          status: "fail",
          headline: "Your internet provider has a problem",
          summary: "Your Wi-Fi and router are fine.",
          at: H(0),
          dns: [],
          checks: ["local:pass", "wifi:pass", "router:pass", "internet:fail", "dns:skip"].map((x) => {
            const [id, status] = x.split(":");
            return { id, title: id, status, detail: "Detail", latency: status === "pass" ? lat : null };
          }),
        };
      });
      await p.goto(U + "#doctor/diagnose");
      await p.reload();
      await w(p, 500);
      const heads = (await p.locator("#tab-doctor-body .sec-head").allTextContents()).join("|");
      ok(
        `12 skipped apart from working, ${n}`,
        /Nothing wrong here 3/.test(heads) && /Not checked 1/.test(heads),
        heads,
      );
      ok(`23 fits, ${n}`, await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    }),
  ]);
  console.log("page errors", errs, "failed", bad);
  await b.close();
  process.exit(bad || errs.length ? 1 : 0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
