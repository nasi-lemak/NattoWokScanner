# Implementation progress

A dated log of what changed, how it was checked, and what's left. Newest
first. Item numbers refer to [improvement-backlog.md](improvement-backlog.md);
finding numbers to [audit.md](audit.md).

## Health score rules and network names

**Backlog:** B-044 · **Findings:** COR-12, V-23

Changed:
- `security::rate` works out the score once, itemised (`score_lines`), and separately what's left to do (`outstanding`). The page no longer has arithmetic of its own. Rules: [scoring.md](scoring.md).
- Connected devices marked as not recognised take off 8 each, 24 at most. Unreviewed ones take off nothing; offline ones are listed with 0.
- Accepted warnings keep counting. `score_with_dismissed` is gone.
- One problem is subtracted once. Two severities that depended on other warnings or on the review answer don't any more: gadgets sharing the network is always low, and an unknown service opened to the internet is low for every known device.
- A scan and the stored view now say the same about offline devices with warnings; before, only the page did.
- A network keeps the Wi-Fi name it was last scanned over, and can be given a name (Settings, `nattowok networks --name`). The name isn't carried over when the router is replaced, because something impersonating the router would get it too. It's never in the anonymised export.

Checked: a unit test for each rule; `web/tests/score.js` in a browser; on a simulated network, `scan`, `scan --json`, the dashboard, the JSON export and the Markdown report gave the same score, lines and to-dos; data written by the version before opened in this one, and the other way round.

## UX review of every screen, and a second review of the result

**Backlog:** B-039, B-034 · **Findings:** [ux-review.md](ux-review.md) R-01 to R-38, V-01 to V-25

Changed:
- `Device::review` (yours, unrecognised, to review, later) is worked out once on the server. Counts, filters, badges, the review queue, exports and the command line all read it. An answer replaces the previous one and can be taken back.
- Review: back, skip, change an answer, a summary at the end. Several at once starts with nothing ticked.
- Security: accepted, active and fixed are told apart; the score lists each subtraction, what was accepted and what wasn't checked. The arithmetic was unchanged at that point.
- Devices: filters with counts instead of four cards; Live view separate from filters; Back closes the details; scroll position kept per tab; Internet sections have addresses.
- First run: no network, nothing answered, failed, stopped and finished scans each say what happened and what to do.
- `scan.rs`: the router is only listed when it was heard from.
- The details panel's name field accepts typing again.
- `scripts/check-ui.sh` runs the journeys and the second review's findings in a browser (optional; needs Playwright).

Checked: 189 tests (179 without default features); clippy with and without default features; 1582 translation strings; in a browser, 14 journeys, the second review's findings with real key presses, 300 devices at four sizes, and an axe pass on every tab (0 violations); a real scan with no network, with an empty network, and with a router that answers normally or only to ARP.

Not checked: real screen readers and phones, Firefox and Safari, Windows and macOS, translations by native speakers.

## Lighter pages, lasting errors, long lists, script-friendly commands

**Backlog:** B-033, B-038, B-043 (partly) · **Findings:** COR-20 (partly), COR-22, UX-08, UX-12, UX-13, UX-16, UX-20, UX-23

Changed:
- A page loads only the language it shows (`i18n.js` adds that one script). The built-in files are sent compressed, with an ETag, so they're only sent again when they changed: about 60 to 70 KB of scripts instead of about 920 KB. If a language file doesn't arrive, the page is in English.
- A failed scan stays on screen with "Try again" until a scan works or it's hidden. Other errors stay until closed. When the server can't be reached the message says so, instead of the browser's "Failed to fetch".
- More than 10 offline devices are folded into one line; long lists show 150 rows at a time. Devices gone for 3 months that have no name, note, tag or chosen type can be forgotten together, with undo (`POST /api/forget-long-gone`, `nattowok forget --unseen-for DAYS`). A setting does it after each scan (`forget_after_days`, off by default).
- A device's week can be opened as a list of times. A tap shows a chart value on touch screens.
- With `--json`, stdout is only JSON: `[]` for no devices, `{"error": …}` for a failure, notes on stderr. Exit code 3 means the command worked and found a problem.
- The dashboard's port is remembered in `dashboard.json`. `phone`, `pair` and `service status` use it, and "Run in the background" passes the address on to the service.
- The demo deletes its data when the system stops it too, not only on Ctrl+C.
- CHANGELOG.md.

Checked: 185 tests (175 without default features); clippy with and without default features; 1443 translation strings; every `--json` command on an empty data folder; `scan --fail-on high` and `doctor` in an isolated network namespace with a Telnet listener and no internet (both exit 3); a dashboard on port 7999 found by `service status` and `pair`; a browser run with 320 made-up old devices (fold, paging, search, forget, undo), failed scans, lost connections and all five languages at phone size; axe on every tab, desktop, dark and phone: no violations.

Not checked: installing the background service on another port on a real desktop (only the command it writes is tested).

## Accuracy: no claims beyond what was checked

**Backlog:** B-036 · **Findings:** COR-08, COR-12, COR-13, COR-15 to COR-18, COR-24, COR-25, COR-27, COR-31, UX-27

Changed:
- Devices known only from the neighbour table are confirmed before they're listed (`neighbors::still_there`, Linux). It runs during the rest of the scan; a scan can take up to about 9 seconds when silent devices are left over.
- The health score carries `score_gaps` (ports not checked, nobody answered, Wi-Fi unreadable) and `score_with_dismissed`. Both show in the dashboard, the command line and the Markdown report. The score isn't green when there are gaps.
- Flaw warnings are named after the set of flaws, so dismissing one doesn't hide a later one. Earlier dismissals carry over to the flaws listed today. "Keep it updated" advice for a whole brand no longer lowers the score. Model names must match whole, and hostnames aren't used.
- A port that misses a scan isn't announced as newly opened when it's back within 7 days, unless "Check again" confirmed it was closed.
- An outage still open when monitoring stops ends at the last check, in the log and in the report for the provider.
- Internet doctor: DNS is judged by the server in use, with failing servers named separately; when the router didn't answer either, it no longer says the router is reachable.
- Speed test: attempts with no answer under load count as 2 seconds instead of being left out, which used to give grade A to the worst lines.
- Another service on the Telnet or FTP port isn't called Telnet or FTP when it says what it is. The file-sharing warning needs a reasonably certain device type.
- `ping` counts as available only if it works.

Checked: 183 tests; clippy with and without default features; 1417 translation strings; two linked network namespaces with a device that answers only ARP: 50 seconds after it left, the system table still listed it and the scan didn't, while a silent device still there was kept (with and without the `ip` command); browser runs on desktop, phone and in all five languages; axe.

Not done: macOS and Windows still list silent devices for a while after they leave. The speed test change was tested on its calculation, not on a real congested line.

## Shorter setup, checking fixes, live first scan

**Backlog:** B-031, B-035, B-037 · **Findings:** UX-29 to UX-32

Changed:
- **Fixed it? Check again** on every warning. For an open port, `POST /api/findings/{id}/check` looks at that port only (`probe::recheck_port`): still open, closed, or no answer. No answer is never reported as fixed: the device must reply, and its hardware address must still match when known. Other warnings, and the demo, run a new scan and report on that warning afterwards. A closed port leaves the device's record and "Fixed: …" goes into What changed. Cards also link to the device's own web page when it has one.
- Getting started lists its four required steps, so "1 of 4 done" matches. Finished steps are one line and only the current one is explained. Hourly scans and desktop notifications turn on in the list; phone alerts open that part of Settings. Optional steps are under "Also useful".
- Overview shows the network's status before the checklist. While the first scan runs it no longer offers "Scan now".
- A running scan reports devices as they answer (`scan::run_showing`): address, then maker, then name. The first scan lists them; later ones show the count.
- What changed has a search box and filters (All, Devices, Security). `GET /api/events` returns the whole kept history once someone searches, filters or asks for older changes.
- Room check is a page opened from Overview instead of a tab. `#room` still works.
- Phones show the network name and the age of the last scan under the header; the theme button there moved to Settings only.
- The scan time reads the same everywhere ("usually less than a minute"). The Type menu in the device review fits on phones. Warning titles in the device panel are no longer in capitals.

Checked: 173 tests; clippy with and without default features; 1404 translation strings; a real instance with a Telnet listener on this machine, checked while open ("Still there") and after it was stopped ("Fixed"); a browser run of each change on desktop, at phone width in all five languages, and on a first scan with simulated devices; axe on the changed pages in light, dark and phone size.

Not done: the Internet picture in the README still shows the old tabs, because the demo can't run that check. Translations haven't been read by native speakers.

## Undo, lighter polling, backup and deleting everything

**Backlog:** B-034, B-032, B-016 · **Findings:** UX-07, UX-09, UX-24, COR-20 (partly)

Changed:
- Undo (`src/web/undo.rs`): forgetting a device and removing an alert or a coverage room return an undo id. What was removed stays in the server's memory for 10 minutes (last 20 things) and is never sent to the page, because alert targets hold tokens. If a scan found a forgotten device again, its name, notes and history are joined to what the scan saw.
- Unpairing one phone and stopping the background service ask first. Turning phone access off doesn't: paired phones are kept and it can be turned straight back on.
- `/api/state` has an ETag; an unchanged poll gets 304. The outage window now moves a minute at a time: its exact ends changed on every poll, which made every answer different.
- `/api/jobs` holds only what's running. The 800 ms poll during a job uses it instead of fetching everything. A hidden tab stops polling and refreshes when shown.
- The outage log is read once per poll instead of twice. Coverage changes take the data-folder lock, in the dashboard and the command line.
- Speed results and the diagnosis are shown only on the network they came from.
- `nattowok backup`, `restore` and `delete-data`, and **Delete everything** in Settings (`src/backup.rs`). Restore checks every file in the archive before changing anything and saves what was there. Deleting touches only files NattoWok writes, in case `--data-dir` holds other things, and leaves the empty lock file.
- A running dashboard notices when its files are deleted; before, it kept using the old settings (alert tokens included) and the old device list.

Checked: 171 tests; clippy with and without default features; the commands on a copy of the demo data; a browser run against a real instance covering each undo, polling (304s, a simulated job, a hidden tab), Settings in the four translations at phone width, and Delete everything.

Not done: the server still builds the whole answer to work out that nothing changed; no limit on how long history is kept; an open dashboard keeps showing the last room check after `nattowok delete-data` until it's restarted (the Settings button clears it).

## Accessibility pass with axe, and a demo fix

**Backlog:** B-033 · **Findings:** UX-10, UX-11, UX-12, UX-28

Changed:
- Export menu: `role="menu"` with menu items; opening focuses the first item; arrow keys, Home and End move; Escape closes and returns focus to Export; Tab closes. Arrow keys on the Export button open it.
- Phone panel: a disclosure (`aria-expanded`, `aria-controls`, no menu role); Escape closes it and returns focus. Its heading is now in order.
- Names: labels for the tags and notes fields; the coverage ✕ says "Remove {room}" in every language; the theme button says "Switch to dark/light theme"; the progress bar is a `progressbar` with its value.
- Status not by colour alone: each Internet check hop says Working, Worth a look, Not working or Not checked. The plan and coverage rows were `role="table"` without rows or cells; they're lists now, with the bars hidden from screen readers (the numbers are already in the text).
- Device rows: spans instead of divs inside the button (valid HTML); named by the device name, with badges, details and address as the description, instead of one long run-on name.
- Search announces "{n} devices match".
- The tab is in the address (`#security`, `#settings`): Back and Forward move between tabs, and a tab can be bookmarked. Back and Forward don't add history entries; an unknown address shows Overview.
- Landmarks: the demo notice is a labelled `aside`; the drawer is a `div` with `role="dialog"`. Panel selects follow the dark theme (the room-check select failed contrast in dark mode). `.live.on` uses the darker text green. Reduced motion now stops the live pulse and flashes as well as transitions.
- Demo fix: every 20 seconds the server switched the dashboard to the network the computer is really on, so a demo left open for a minute showed the real network (with no data). The demo now never follows the real network.

Checked:
- axe-core 4.10.2 on Overview, Devices, Security, Internet, What changed, Room check, Settings, the device drawer, the Export menu and the phone panel, in light and dark at desktop size and at iPhone 13 size. Before: colour contrast (room-check select, dark), heading order (phone panel), landmarks (demo notice) and the drawer role. After: one remaining finding: on phones, the open phone panel covers two filter buttons, which is expected while a panel the person opened is showing.
- Playwright keyboard test: the Export menu keys, Escape on both panels with focus returning, the theme button's name changing, row names and descriptions, the search count, drawer field labels, Back/Forward/links; no page errors. `scripts/check.sh` passes.
- This is an automated scan plus keyboard checks, not a test with screen-reader users.

## Settings page, getting started, honest privacy wording

**Backlog:** B-035, B-036 (partly), B-032 (partly) · **Findings:** UX-17, UX-21, COR-20 (partly)

Changed:
- Settings moved out of the bell popover into a page of its own, opened by a gear button. It has six sections: language and look (now with a light/dark/system theme choice), keep watching, notifications and alerts, networks, about, and privacy. Done or Escape returns to the tab you came from and puts focus back on the gear; opening it moves focus to its heading. The tab list stays reachable by keyboard while it is open.
- Networks: lists every network NattoWok has scanned (range, devices, last scan, which is current) and says it picks one by its router. The list comes from a new `GET /api/networks`; `/api/state` no longer reads every saved network on each poll.
- Overview gets a getting-started checklist that reads the real state: scan, say which devices are yours, keep watching, choose how to hear about it, and optionally keep running after restarts and pair a phone. Steps tick themselves off; the list hides once the four main steps are done, or when hidden (Settings → Privacy brings it back). Owner only.
- Privacy wording now matches the app. The footer, the first-run text and the README say network data stays on this computer *unless you set up alerts*. The alert hint says names and addresses are sent, and that webhooks also get hardware addresses. Settings → Privacy lists each outside service (DNS services, well-known websites, Cloudflare's speed test, alert services, IEEE and CISA, GitHub) and when it is used.
- "The bell" in help text now says "Settings".

Checked:
- New test `networks_endpoint_lists_known_networks` (200 with the token, 401 without).
- Playwright on the demo, desktop English, iPhone 13 Malay and Tamil, iPhone SE Chinese and Indonesian: the guide shows 1 of 4 done with the right step marked; the gear opens Settings with focus on its heading; Done and Escape go back with focus on the gear; the theme choice applies and resets to the system theme; the guide's buttons open Settings and the phone pairing menu; hiding and showing the guide works; the networks list shows the demo network; no tab label is cut off at iPhone 13 width in Malay and Tamil or at iPhone SE width in Indonesian; no horizontal scroll; no page errors. `scripts/check.sh` passes.

## Overview tab

**Backlog:** B-031

Changed:
- A new first tab, Overview (`web/js/overview.js`). It opens with the one thing to do next, in this order: scan if there's no result; the internet is down (outage log); a new untrusted device joined; the first high-severity warning; devices to review; results older than 6 hours; medium warnings; otherwise "Nothing needs you right now" with the next automatic scan.
- Four tiles: network (did the router answer the last scan), internet (outage log first, then the last Internet check, else "Not checked yet"), devices online by group, health score. Each says how old it is and opens the tab it summarises.
- "Needs attention" and "What changed this week" (last 7 days, 4 newest, each opening its device).
- On phones the tiles sit two per row and the bottom bar has six tabs ("Home" for Overview); on the narrowest screens labels shrink and long ones end in "…" (the full name is still the button's accessible name).

Checked:
- Playwright on the demo: Overview is the default tab; desktop shows "Fix first: Garden camera has Telnet open (port 23)"; each tile and the next-step button open the right tab or filter; the review button starts the review. iPhone 13 in English, Malay and Tamil, and iPhone SE in Tamil, Indonesian and Chinese: no horizontal scroll, no page errors. `scripts/check.sh` passes.

## Every result says how old it is

**Backlog:** B-032 (partly) · **Findings:** UX-02

Changed:
- An "as of" line on the device list and the Security tab ("From the scan 59 min ago"); after 6 hours it becomes a warning with a Scan now button (hidden for view-only phones). It shows on phones, where the header hides the scan time.
- The drawer says "Last seen: Now" only within 30 minutes of a scan, otherwise the time; Who's home says "home at the last scan, …" when the scan is old.

Checked:
- Playwright on the demo at iPhone size, English and Malay: fresh and two-day-old reports show the right line and translation; the drawer gives a time for an hour-old scan; no page errors. `scripts/check.sh` passes.

## Polls no longer disturb the page

**Backlog:** B-032 (partly) · **Findings:** UX-06

Changed:
- `web/js/core.js`: `setHTML(el, html)` updates a panel in place: unchanged HTML is skipped; otherwise nodes are matched (by id, `data-device` or `data-key`, else by position) and only differing text and attributes change. Text is compared with its translation, so translated pages don't churn. `<details>` keep the reader's open state; inputs being typed in keep their value. `setText` does the same for single labels.
- Every panel rendered on a poll uses it (device list, stats, notes, settings, security, internet, what changed, room check, drawer).
- The drawer's port check keeps "Checking…" across refreshes.

Checked:
- Playwright on the demo, in English and Malay: focus on a device row survives a running scan (polls every 800 ms); an open section on the Security tab stays open through a changed render; focus inside the drawer survives a changed render; idle polls change no text; earlier dashboard checks (drawer modal, Stop, restart recovery, trust-all) still pass.

## Demo mode

**Backlog:** B-030

Changed:
- `src/demo.rs`: a scripted, made-up home network on documentation addresses (192.0.2.0/24, 203.0.113.0/24). The raw answers are fixed; identification, presence, identity and security rules are the real ones. Scan 1: the household (an old camera with Telnet and a forwarded port, a NAS, a printer, phones, a TV, a console); scan 2: Kim's phone misses a scan and an unknown smart plug joins; scan 3: Kim's phone is back.
- `ScanOptions::demo` is the seam: `scan::run` returns the next scripted report, with a visible progress run.
- `nattowok demo`: a fresh temporary data folder seeded with three scans an hour apart and the household's devices marked as theirs; deleted on exit; localhost only.
- While serving demo data the server refuses anything that would use the real network or send something (doctor, speed test, room check, coverage, alerts, notifications, phone access, background service, list and update downloads, wake, port check, "why"), with "Not available with demo data". The page shows a "Demo data" bar.

Checked:
- Test `the_script_is_the_same_every_time_and_tells_its_story`.
- Playwright: demo bar shown; 10 devices, 3 to review; the camera's Telnet is the top finding; the new plug is in What changed; Sam's phone in Who's home; blocked actions answer 403 with the reason; a demo scan shows progress and records; desktop and phone screenshots; no page errors; the temporary folder is gone after Ctrl+C.

## Dashboard: reconnects, keyboard, modal drawer, careful wording

**Backlog:** B-032, B-033, B-034, B-036 (each partly) · **Findings:** UX-01, UX-03, UX-04, UX-05, UX-09 (partly)

Changed:
- `web/js/core.js`: polling survives failures (back-off to 30 s) with a status bar and Try now; a 401 after a restart reloads the page once (guarded against loops).
- Controls that were `<a>` without `href` are buttons, so they can be reached and used with a keyboard.
- Drawer: `role="dialog"`, `aria-modal`, everything behind it `inert` while open; closed it's inert and emptied.
- "They're all mine": a confirmation naming each device; the server trusts only the ids shown and skips devices marked unrecognised; Undo on the toast.
- Wording: exposure, health tile, security headline, doctor headline and CLI no longer promise more than the checks show.

Checked:
- New store test `trusting_all_takes_only_what_was_shown_and_skips_unrecognised`.
- Playwright on demo data: export items are buttons; with the drawer open, 40 Tab presses never leave it; closing restores focus and empties it; Stop ends a scan with "Stopped. Nothing from this run was saved."; killing the server shows the status bar, and restarting it makes the page reload itself with the new token; trust-all confirm, cancel, accept and Undo behave; no page errors.
- `scripts/check.sh`: all pass, 163 tests, 1259 strings.

## Jobs that can't get stuck; long-running commands keep going

**Backlog:** B-018 (partly) · **Findings:** COR-10, COR-11, COR-23

Changed:
- `src/web.rs`: `start_job` and `JobRun`: every scan, room check, speed test and doctor run ends through a guard, so a panic ends it as failed and a stopped one says "Stopped. Nothing from this run was saved."; run numbers keep a finished run from touching the next. Locks recover from poisoning instead of failing every later request. `POST /api/jobs/{scan|room|speed|doctor}/stop`.
- Dashboard: a Stop button on the progress bar (hidden for view-only phones).
- `nattowok watch` reports a save error and carries on; `watch` and `live` stop on Ctrl+C even mid-scan.

Checked:
- New test: a job that panics and a job that is stopped both end, with the right message, and only one runs at a time.
- `scripts/check.sh`: all pass, 157 tests, 1247 strings.

## Hostile device data, notifications, webhooks, one job at a time

**Backlog:** B-017 (partly), B-018 (partly) · **Findings:** SEC-02, SEC-06, SEC-07, SEC-12 (partly)

Changed:
- `src/untrusted.rs` (new): one cleaner for text that came off the network: whitespace collapsed, control characters and invisible formatting characters (zero-width, bidi overrides) removed, length capped.
- `Device::sanitize` runs on every device at the end of a scan (names, model, vendor, evidence, ports and banners, advertised services, UPnP fields); Wi-Fi network names and room-check hotspot names are cleaned too.
- `src/notify.rs`: `notify-send -- title body` with `&`, `<`, `>` escaped, killed after 15 seconds.
- `src/alerts.rs`: webhook and ntfy addresses can't contain spaces, control characters, a user name or password, or a fragment, and need a host; a failed test shows the HTTP status only.
- `src/http.rs`: requests with control characters in the method, host, path or headers are refused before connecting.
- `src/web.rs`: deep port checks and list downloads run one at a time; a second request gets 409.

Checked:
- New tests: escape codes and disguises removed, length caps, request smuggling refused, webhook address rules, one-at-a-time guard clears after a panic.
- `scripts/check.sh`: all pass, 156 tests.

## Identity vs. trust; partial scans; translations

**Backlog:** B-012, B-019, B-043 (partly) · **Findings:** COR-01, COR-02, COR-03, COR-04, COR-05, COR-14 (partly)

Changed:
- `src/matching.rs`: `Similarity` with `by_name` (a name someone chose) and `corroborated` (same model, same ports, or two names). Address-made names don't count; factory names with model numbers count little.
- `src/store.rs`: automatic recognition needs a name *and* corroboration, and no online device with the same name; it never carries trust; a trusted device's return raises `CheckReturning` (notifies). `MergeRecord` history (50) with `confirm_merge`, `undo_merge` (split + remember as different) and `merge_preview`.
- `ScanScope` on every report; scope-aware offline, ports, identity and "fixed"; `known_findings` so flickering issues aren't new again; scans of other networks aren't saved.
- `src/probe.rs`: ADB (5555) and TR-069 (7547) in the quick scan.
- Dashboard: "Is this really X?" badge and drawer card (confirm / different device), "Merged with X. Undo" for a week, Undo on the toast after a merge. API `merge-preview`, `confirm-match`, `undo-merge`. CLI `merge X --undo / --confirm`.
- Translations for everything new since the room-check rewrite (room check, presence, pairing, identity) in all four languages, written by an AI and not reviewed by native speakers; obsolete rows removed.

Checked:
- `scripts/check.sh`: formatting, translation build and engine check (1236 strings), clippy both feature sets, 151 tests: all pass.
- Playwright on demo data with an unconfirmed recognition: list badge shown; drawer card; "No" splits the entries (the earlier one back with its name and recognised mark, the newcomer a stranger); undoing again is refused; manual merge shows the undo note and undoes. No page errors.

## Phone pairing, safe data files, audit docs

**Backlog:** B-013, B-015, B-001 · **Findings:** SEC-01, SEC-03, SEC-04, SEC-05, SEC-08, SEC-09, SEC-10, COR-06, COR-09, COR-10 (partly), UX-14, UX-18, UX-22 (partly)

Changed:
- `src/pairing.rs` (new): one-time pairing codes, per-device sessions with roles, expiry and revocation, stored as hashes.
- `src/web.rs`: a new access guard (local owner vs. paired device; view-only and owner-only paths; CSRF token per session), security headers on every response, `/pair` page and pairing API, no keys in the manifest or URLs.
- `src/web/phone.rs`, `web/js/events.js`, `web/pair.html`, `web/js/pair.js`: phone menu with roles, code, QR, list of paired phones; the pairing page; a paired phone can unpair itself; view-only phones don't see change controls.
- CLI: `nattowok phone [--admin] [--off] [--unpair-all]`, `nattowok pair [--admin]`, `nattowok paired [--remove ID] [--all] [--json]`.
- `src/files.rs`: atomic private writes, cross-process lock, quarantine of corrupt files, folder permissions; every data file now goes through it; `Workspace::update` and `Settings::update` do locked read-modify-write.
- Alerts are removed by a stable id instead of a list index; their descriptions strip credentials from URLs.
- `docs/`: audit reports, status table, backlog, architecture, security model, platform capabilities, this log. README updated for pairing, room check and storage.

Checked:
- `cargo test`: 139 passed. Clippy clean with and without default features. `cargo fmt --check` clean.
- Playwright, against two dashboards on demo data (one local, one `--listen 0.0.0.0`): owner makes a view-only code; the phone is redirected to `/pair`; a wrong code shows an error; the right code (typed in lower case) pairs it; the cookie is `HttpOnly` and `SameSite=Strict`; the phone sees no Scan button and no phone menu; a forced `POST /api/scan` gets 403; reusing the code gets 400; the owner sees the phone in the list and removes it; the phone's next API call gets 401 and a reload lands on `/pair`. No page errors.

Compatibility: phone links with `?key=` from earlier versions stop working; the phone has to pair once. The old `phone_key` setting is ignored.

Left: HTTPS for the phone listener (B-014); OS credential store for alert tokens; `watch` still exits on a save error (COR-10).

## Presence states

**Backlog:** B-011 · **Findings:** COR-07, COR-01 (partly), UX-02 (partly)

A device is offline only after missing N scans in a row (default 2, two more
for phones, tablets, watches and private-address devices). A scan that
reaches under 30% of the devices online before marks nobody offline and logs
a "few answered" event. Devices whose address is outside the scanned range
aren't judged. Each device has a status (online, not responding, probably
asleep, probably offline, outside the scanned range, not checked recently)
shown as text with an explanation.

Checked: new unit tests for each rule; all tests pass; dashboard checked in a
browser.

## Room check

**Backlog:** B-010 · **Findings:** UX-03 (partly), UX-25

Evidence categories that never call a room safe; private-address devices are
"unidentified", not "fine"; RTSP alone is never a confirmed camera;
recorders and smart displays explained; limits of each check listed;
comparison only within the same network and visit; history per network kept
3 days by default with a delete button and `room-check --forget`.

Checked: 9 unit tests; `scripts/check.sh`.
