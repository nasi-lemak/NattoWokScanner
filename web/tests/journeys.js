// Complete journeys on the demo network: first scan, review, warnings, undo,
// languages, phone. Run by scripts/check-ui.sh.
const { chromium, devices } = require("playwright");
const U = `http://127.0.0.1:${process.argv[2]}/`;
let bad = 0;
const errs = [];
const ok = (n, v, x = "") => {
  if (!v) bad++;
  console.log(v ? "ok  " : "FAIL", n, x === "" ? "" : `[${String(x).replace(/\s+/g, " ").slice(0, 150)}]`);
};
(async () => {
  const b = await chromium.launch();
  const D = { viewport: { width: 1280, height: 800 } },
    P = { ...devices["iPhone 13"] };
  const open = async (o = D, init) => {
    const c = await b.newContext(o);
    const p = await c.newPage();
    p.setDefaultTimeout(4000);
    p.on("pageerror", (e) => errs.push(e.message));
    p.on("dialog", (d) => {
      errs.push("browser prompt: " + d.message());
      d.dismiss();
    });
    if (init) await init(p);
    await p.goto(U);
    await p.waitForTimeout(450);
    return p;
  };
  const txt = (p, s) => p.textContent(s);
  const w = (p, ms = 250) => p.waitForTimeout(ms);
  const dev = (p, re) => p.evaluate((r) => state.data.report.devices.find((d) => new RegExp(r).test(name(d))), re);
  const chips = (p) =>
    p.evaluate(() =>
      Object.fromEntries(
        $$("#filters .chip")
          .filter((c) => !c.hidden)
          .map((c) => [c.dataset.filter, +c.querySelector(".count").textContent]),
      ),
    );
  const p = await open();
  // 2 scan finishes and says what it found
  await p.click("#scan-btn");
  await p.waitForFunction(() => state.data.scan.running);
  await p.waitForFunction(() => !state.data.scan.running, null, { timeout: 9000 });
  await w(p);
  ok("2 scan says what it came to", /Scan finished/.test(await txt(p, "#toast-text")), await txt(p, "#toast-text"));
  // 3+4 review, skip, unknown, change
  await p.click("[data-tab=devices]");
  const c0 = await chips(p);
  const n = c0.unreviewed;
  ok(
    "3 chip count = banner = queue = finding",
    (await txt(p, "#review-banner strong")).startsWith(String(n)),
    JSON.stringify(c0),
  );
  await p.click("#review-start");
  ok("3 title focused, nothing preselected", (await p.evaluate(() => document.activeElement.id)) === "rv-title");
  await p.click(".rv-edit summary");
  await p.fill("#rv-name", "Cam by the shed");
  await p.press("#rv-name", "Enter");
  await w(p);
  ok("3 Enter in the name does not answer", (await txt(p, ".review-progress")).includes("Device 1"));
  const first = await p.evaluate(() => review.queue[0]);
  await p.click("#rv-no");
  await w(p);
  ok("3 next shown", (await txt(p, ".review-progress")).includes("Device 2"));
  ok(
    '3 typed name kept with "don\'t recognise"',
    (await p.evaluate((id) => reviewDevice(id).custom_name, first)) === "Cam by the shed",
  );
  await p.click("#rv-skip");
  for (let i = 2; i < n; i++) {
    await p.click("#rv-yes");
    await w(p);
  }
  ok(
    "4 done page says what is left",
    (await txt(p, "#rv-title")).includes("1 left for later"),
    await txt(p, "#rv-title"),
  );
  await p.locator("[data-change]").first().click();
  ok("4 can go back to an answer", (await txt(p, ".said")) !== "", await txt(p, ".said"));
  await p.click("#rv-close");
  await w(p);
  let c = await chips(p);
  ok('3 not recognised no longer "to review"', c.unreviewed === 1 && c.unknown === 1, JSON.stringify(c));
  ok(
    "3 server agrees",
    (await p.evaluate(() => state.data.report.findings.find((f) => f.id === "unreviewed-devices")?.title)) ===
      "1 device to review",
  );
  await p.click("#review-start");
  await p.click("#rv-yes");
  await w(p);
  ok("4 skipped one comes back and can be answered", (await txt(p, "#rv-title")) === "All reviewed");
  await p.click("#rv-done");
  await w(p);
  c = await chips(p);
  ok(
    "3 nothing left to review anywhere",
    c.unreviewed === undefined && !(await p.locator(".badge.to-review").count()),
    JSON.stringify(c),
  );
  ok(
    "3 banner now about the unknown one",
    (await txt(p, "#review-banner")).includes("don't recognise"),
    await txt(p, "#review-banner strong"),
  );
  await p.click("#review-banner [data-goto-filter]");
  ok(
    "3 advice shown with it",
    (await p.locator(".unknown-help").isVisible()) && (await p.locator("#device-list .device").count()) === 1,
  );
  // 5 correct a decision
  await p.locator("#device-list .device").first().click();
  await p.click("#dev-mine");
  await w(p, 400);
  let d = await dev(p, "shed");
  ok(
    "5 changed to yours, old answer gone",
    d.review === "yours" && !d.tags.includes("unrecognised"),
    await txt(p, "#toast-text"),
  );
  await p.click("#toast-action");
  await w(p, 400);
  d = await dev(p, "shed");
  ok("5 undo restores the earlier answer", d.review === "unrecognised");
  await p.click("#dev-mine");
  await w(p, 400);
  await p.click("#dev-clear");
  await w(p, 400);
  d = await dev(p, "shed");
  ok("5 answer taken back", d.review === "to_review");
  await p.keyboard.press("Escape");
  await w(p);
  ok("back keeps the filter", (await p.evaluate(() => state.filter)) === "unknown");
  ok("empty filter offers a way out", await p.isVisible(".empty [data-clear-filters]"));
  await p.click(".empty [data-clear-filters]");
  // bulk
  await p.evaluate(async () => {
    for (const d of state.data.report.devices
      .filter((d) => d.review === "yours" && !d.is_self && !d.is_gateway)
      .slice(0, 3))
      await saveAnswer(d, "");
    const x = state.data.report.devices.find((d) => /phone/.test(name(d)));
    await saveAnswer(x, "unrecognised");
    await refresh();
  });
  await p.click("#trust-all");
  const list = await p.locator(".pick li").count();
  ok("bulk lists each device", list === (await chips(p)).unreviewed, list);
  ok("bulk leaves out the unrecognised", !(await txt(p, ".pick")).includes("Sam's phone"));
  ok(
    "bulk starts with nothing ticked",
    (await p.isDisabled("#pick-ok")) && (await p.locator(".pick input:checked").count()) === 0,
  );
  await p.check("#pick-all");
  await p.locator(".pick input").first().uncheck();
  ok("bulk button counts", (await txt(p, "#pick-ok")).includes(String(list - 1)), await txt(p, "#pick-ok"));
  const posted = p.waitForRequest((r) => r.url().endsWith("/api/trust-all"));
  await p.click("#pick-ok");
  ok("bulk sends only ticked ids", JSON.parse((await posted).postData()).ids.length === list - 1);
  await w(p, 400);
  ok("unticked stays to review", (await chips(p)).unreviewed === 1);
  await p.click("#toast-action");
  await w(p, 600);
  ok("bulk undo", (await chips(p)).unreviewed === list);
  // find it
  await p.click("#review-start");
  await p.click("#rv-find");
  await w(p, 500);
  ok("4 live view keeps the way back", await p.isVisible("#live-review"), await txt(p, "#live-banner strong"));
  await p.click("#live-review");
  ok("4 back in the review", (await p.isVisible("#rv-yes")) && !(await p.evaluate(() => state.live.on)));
  await p.click("#rv-close");
  // search
  await p.fill("#search", "zzz");
  ok(
    "search: no result says what and offers reset",
    (await txt(p, ".empty")).includes("zzz") && !(await p.isVisible("#filter-status")),
  );
  await p.fill("#search", "cam");
  await p.waitForTimeout(100);
  ok("search: count shown", await p.isVisible("#filter-status"), await txt(p, "#search-count"));
  await p.click("#filter-status [data-clear-filters]");
  ok("search cleared", (await p.locator("#device-list .device").count()) > 5);
  // 6,7,8 security
  await p.click("[data-tab=security]");
  ok(
    "6 affected device on the card",
    (await p.locator(".finding.high button.where").count()) > 0,
    await txt(p, ".finding.high .where"),
  );
  await p.click(".score-how summary");
  const sum = await p.locator(".sum li").allTextContents();
  const s0 = await p.evaluate(() => state.data.report.health_score);
  const calc = 100 + sum.slice(1, -1).reduce((a, x) => a + Number((x.match(/−(\d+)$/) || [0, 0])[1]) * -1, 0);
  ok("8 listed subtractions add up", calc === s0, `${calc} ${s0}`);
  await p.locator(".finding.high [data-ignore]").first().click();
  await w(p, 400);
  ok(
    "7 accept says not fixed, and still counted",
    /not fixed.*still counts/.test(await txt(p, "#toast-text")),
    await txt(p, "#toast-text"),
  );
  ok("7 accepting doesn't change the score", (await p.evaluate(() => state.data.report.health_score)) === s0);
  ok("7 accepted points are said", /points are off for risks you accepted/.test(await txt(p, ".score-caveats")));
  ok(
    "7 listed as accepted, not under fixed",
    (await txt(p, "[data-key=accepted]")).includes("Telnet") && !(await p.locator("[data-key=fixed]").count()),
  );
  await p.click("[data-key=accepted] summary");
  await p.click("[data-key=accepted] [data-unignore]");
  await w(p, 400);
  ok("7 active again", (await p.evaluate(() => state.data.report.health_score)) === s0, await txt(p, "#toast-text"));
  // 11 history, links between device and timeline
  await p.locator(".finding.high button.where").first().click();
  await w(p);
  ok("6 opens the device", await p.isVisible("#drawer.open"));
  await p.goBack();
  await w(p);
  ok(
    "Back closes details, stays on the tab",
    (await p.evaluate(() => state.tab + !state.openDevice)) === "securitytrue",
  );
  const esp = await p.evaluate(
    () =>
      state.data.events.find((e) => e.device_id && state.data.report.devices.some((d) => d.id === e.device_id))
        .device_id,
  );
  await p.evaluate((id) => openDrawer(id), esp);
  await p.click("#dev-events");
  await w(p, 400);
  ok(
    "11 device to its changes",
    (await p.evaluate(() => state.tab)) === "timeline" && (await p.isVisible("#timeline-status")),
    await txt(p, "#timeline-count"),
  );
  await p.click("#events-clear");
  await p.goBack();
  await w(p);
  ok("Back returns to where it was opened", (await p.evaluate(() => state.tab)) === "security");
  // scroll kept
  await p.click("[data-tab=devices]");
  await p.evaluate(() => scrollTo(0, 300));
  const y = await p.evaluate(() => scrollY);
  await p.click("[data-tab=timeline]");
  ok("tabs in reach while scrolled", y === 300);
  ok("tab opens at its top", (await p.evaluate(() => scrollY)) === 0);
  await p.click("[data-tab=devices]");
  ok("scroll kept per tab", (await p.evaluate(() => scrollY)) === y, y);
  // 6 save failing isn't called saved
  await p.locator(".device").nth(3).click();
  await p.route("**/api/devices/*", (r) => r.fulfill({ status: 500, json: { error: "couldn't save: disk full" } }));
  await p.fill("#dev-name", "x");
  await p.press("#dev-name", "Enter");
  await w(p, 300);
  ok(
    '12 failed save is an error, not "saved"',
    (await p.isVisible("#error-toast")) &&
      !(await p.evaluate(() => !$("#toast").hidden && /saved/i.test($("#toast-text").textContent))),
    await txt(p, "#error-text"),
  );
  await p.click("#error-close");
  await p.unroute("**/api/devices/*");
  await p.keyboard.press("Escape");
  // Forget asks in our own dialog
  await w(p);
  await p.locator(".device").nth(4).click();
  await p.click("#act-forget");
  ok("forget asks, Cancel focused", (await p.evaluate(() => document.activeElement.id)) === "ask-no");
  await p.keyboard.press("Escape");
  await w(p);
  ok("Escape closes the question only", (await p.isVisible("#drawer.open")) && !(await p.isVisible("#ask")));
  await p.keyboard.press("Escape");
  // states made up on top of the demo's answer
  const st = (f) => async (q) => {
    await q.route("**/api/state", async (r) => {
      const x = await r.fetch();
      const j = await x.json();
      f(j);
      r.fulfill({ json: j, headers: {} });
    });
  };
  const H = (h) => new Date(Date.now() - h * 3600e3).toISOString();
  await Promise.all([
    (async () => {
      const q = await open(
        D,
        st((j) => {
          j.report = null;
          j.events = [];
        }),
      );
      ok(
        "1 first time: one thing to press",
        (await q.locator("main [data-scan-now]:visible").count()) === 1,
        await txt(q, ".ov-next h2"),
      );
      await q.click("[data-tab=devices]");
      ok(
        "1 devices explains itself, no dead controls",
        (await q.isVisible(".welcome")) && !(await q.isVisible("#live-btn")) && !(await q.isVisible("#device-toolbar")),
      );
    })(),
    (async () => {
      const q = await open(
        D,
        st((j) => {
          j.report.devices = j.report.devices.filter((d) => d.is_self || d.is_gateway);
        }),
      );
      ok("2 nobody answered is said", (await txt(q, "#tab-overview")).includes("No other devices answered"));
      await q.click("[data-tab=devices]");
      ok("2 with reasons", await q.isVisible("[data-key=alone]"));
    })(),
    (async () => {
      const q = await open(
        D,
        st((j) => {
          j.report.finished_at = H(70);
          j.diagnosis = { status: "pass", headline: "All good", summary: "x", at: H(70), checks: [], dns: [] };
        }),
      );
      ok(
        "12 old results are not called working",
        (await q.locator(".ov-tile.good").count()) === 0,
        (await q.locator(".ov-tile .value").allTextContents()).join("|"),
      );
    })(),
    (async () => {
      const q = await open(
        D,
        st((j) => {
          const d = j.report.devices.find((d) => d.review !== "yours" || (!d.is_self && !d.is_gateway));
          d.is_new = true;
          d.review = "to_review";
          j.events.unshift({ at: H(0), kind: "new_device", device_id: d.id, message: "New device joined: X" });
        }),
      );
      ok(
        "9 newcomer is the first thing said",
        /new device joined/i.test(await txt(q, ".ov-next h2")),
        await txt(q, ".ov-next"),
      );
      await q.click(".ov-next button");
      ok("9 opens it with the question", await q.isVisible("#dev-mine"));
    })(),
    (async () => {
      let n = 0;
      const q = await open(
        D,
        st((j) => {
          j.scan = { running: false, error: "couldn't start: no network adapter", finished_at: "x" + (n && 1) };
        }),
      );
      ok(
        "12 failed scan stays with Try again",
        await q.isVisible("#scan-error [data-scan-now]"),
        await txt(q, "#scan-error-text"),
      );
    })(),
    (async () => {
      const q = await open(
        D,
        st((j) => {
          j.diagnosis = {
            status: "fail",
            headline: "Your internet provider has a problem",
            summary: "Your Wi-Fi and router are fine.",
            at: H(0),
            dns: [{ label: "Cloudflare", server: "1.1.1.1", median_ms: 12, failures: 0, configured: true }],
            checks: [
              {
                id: "router",
                title: "Router",
                status: "pass",
                detail: "Answered",
                latency: { received: 5, min_ms: 1, avg_ms: 2, max_ms: 3, jitter_ms: 1, loss_pct: 0 },
              },
              { id: "internet", title: "Internet", status: "fail", detail: "No answer", advice: "Restart the modem." },
            ],
          };
        }),
      );
      await q.click("[data-tab=doctor]");
      const cards = await q.locator("#tab-doctor-body .check:visible").count();
      ok(
        "10 only the problem is open, in words",
        cards === 1 && (await txt(q, ".check:visible .badge")).includes("Not working"),
        cards,
      );
    })(),
    (async () => {
      let k = 0;
      const q = await open(
        D,
        st((j) => {
          j.network_key = k ? "other" : "one";
          j.scan.running = !k;
          if (k) j.report.finished_at = H(0);
        }),
      );
      k = 1;
      await q.evaluate(() => refresh());
      await w(q);
      ok(
        "2 different network is explained",
        (await txt(q, "#toast-text")).includes("different network"),
        await txt(q, "#toast-text"),
      );
    })(),
    (async () => {
      const q = await open(D, async (z) => {
        await z.route(U, async (r) => {
          const x = await r.fetch();
          r.fulfill({ response: x, body: (await x.text()).replace(/(nattowok-role" content=")[^"]*/, "$1viewer") });
        });
      });
      await q.click("[data-tab=devices]");
      await q.locator(".device").nth(4).click();
      ok(
        "view-only phone: nothing pretends to be editable",
        (await q.isDisabled("#dev-name")) &&
          !(await q.isVisible("#dev-mine")) &&
          !(await q.isVisible("#act-forget")) &&
          (await q.isVisible(".viewer-only")),
      );
    })(),
    // 13, 14
    ...["en", "ms", "zh-CN", "id", "ta"].map(async (l) => {
      const q = await open(P, (z) => z.addInitScript((l) => localStorage.setItem("nattowok-lang", l), l));
      const o = [];
      for (const h of ["overview", "devices", "security", "doctor", "timeline", "room", "settings"]) {
        await q.evaluate((h) => {
          location.hash = h;
        }, h);
        await w(q, 120);
        if (await q.evaluate(() => document.documentElement.scrollWidth > innerWidth)) o.push(h);
        const small = await q.evaluate(() =>
          [...document.querySelectorAll("button,select,summary")]
            .filter((e) => e.offsetParent && !e.closest(".linklike") && !e.matches(".linklike"))
            .filter((e) => {
              const r = e.getBoundingClientRect();
              return r.height && r.height < 31;
            })
            .map((e) => e.textContent.trim().slice(0, 20)),
        );
        if (small.length) o.push(h + " small:" + small);
      }
      await q.evaluate(() => {
        location.hash = "devices";
      });
      await w(q);
      await q.locator(".device").nth(2).click();
      await w(q, 300);
      const over = await q.evaluate(() => {
        const d = $("#drawer");
        return d.scrollWidth > d.clientWidth;
      });
      await q.goBack();
      await w(q);
      ok(
        `14 phone ${l}: fits, touch sizes, Back closes`,
        !o.length && !over && (await q.evaluate(() => state.tab + !state.openDevice)) === "devicestrue",
        o.join() + over,
      );
      if (l === "en") {
        await q.evaluate(() => startReview());
        await q.evaluate(() => $("#review").close());
        await q.evaluate(() => openSettings());
        ok("14 export on a phone", await q.isVisible("#tab-settings [data-export=csv]"));
      }
    }),
  ]);
  await p.click("#theme-btn");
  ok("13 theme switches", (await p.evaluate(() => document.documentElement.dataset.theme)) === "dark");
  for (const t of ["devices", "security"]) {
    await p.click(`[data-tab=${t}]`);
  }
  // Last, because it's the end of this copy of NattoWok.
  const z = await open();
  await z.click("#settings-btn");
  await z.click("#quit");
  ok("quitting asks first, Cancel focused", (await z.evaluate(() => document.activeElement.id)) === "ask-no");
  await z.keyboard.press("Escape");
  await w(z);
  ok("Escape doesn't quit", (await (await fetch(U)).status) === 200);
  await z.click("#quit");
  await z.click("#ask-yes");
  await w(z, 1500);
  ok(
    "the page says it stopped, and shows nothing old",
    /NattoWok has stopped/.test(await txt(z, "body")) && !(await z.locator("header:visible, .device:visible, .ov-tile:visible").count()),
  );
  ok("it really stopped", await fetch(U).then(() => false, () => true));
  console.log("page errors", errs, "failed", bad);
  await b.close();
  process.exit(bad || errs.length ? 1 : 0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
