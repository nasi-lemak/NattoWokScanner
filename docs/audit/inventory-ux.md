# NattoWok Scanner: capability inventory and UX / a11y / i18n / docs / packaging audit

**Baseline: commit `f57b718` (HEAD, "Translate the explanations NattoWok writes"). Every line number below is for that commit.**
While I was auditing, another session had uncommitted edits in `src/room.rs`, `src/settings.rs`, `src/web.rs`, `src/web/jobs.rs`, `src/web/settings_api.rs`, `src/cli/args.rs`, `src/main.rs`, `src/lib.rs`, `web/js/events.js` and a new `src/files.rs`. Those edits appear to rework the room-check verdicts and add a retention setting for room checks. I didn't audit them. I read the files under `src/` through `git show HEAD:`. I read most of the `web/` files before `web/js/events.js` changed on disk, so the `events.js` line numbers here may not match the working tree. I modified no repository files. The only thing I ran was the existing debug binary, against a copy of sample data in the scratchpad, to measure `/api/state`.

---

## Part 1: Capability inventory

### 1.1 Global CLI options (`src/cli/args.rs:9-18`)

| Option | What it does |
|---|---|
| `--data-dir DIR` (global) | Where everything is stored. Default is the OS data folder (`~/.local/share/nattowok`, `~/Library/Application Support/nattowok`, `%APPDATA%\nattowok`), or `$NATTOWOK_DATA` (`src/store.rs:147-152`). |
| `-i, --interface NAME` (global) | Network interface to scan and diagnose on. |
| `--version`, `--help` | clap built-ins. |
| *(no subcommand)* | Same as `ui` with defaults (`src/main.rs:67-72`). |

### 1.2 CLI commands: 28 top-level, 18 sub-actions (`src/cli/args.rs`, `src/main.rs`)

| Command and flags | What it does |
|---|---|
| `ui [--listen ADDR=127.0.0.1:7878] [--no-open] [--scan] [--service(hidden)]` | Serves the dashboard and opens the browser. Runs a first scan if there's no report yet, or if `--scan` is given. If the port is already held by NattoWok it just opens that one. A non-loopback `--listen` requires a key in the URL. `--service` marks the copy the background service started. |
| `scan [-t/--target CIDR] [--no-ports] [--timeout-ms N=900] [--json] [--no-save]` | Discovers devices, identifies them, runs the security rules and records the result. `--no-save` still compares with the inventory but writes nothing. |
| `devices [--json]` | Every known device on the current network, online or offline, with findings. |
| `doctor [--json]` | Internet doctor: tests each hop (local, Wi-Fi, router, internet, DNS) and benchmarks DNS servers. |
| `outages [--days 1..90=7] [--json]` | Shows the outage log summary for the current network. |
| `outages on` / `off` | Turns the once-a-minute outage logging setting on or off. Recorded data is kept. |
| `outages report [--days 1..90=30] [-o FILE]` | Markdown report to send to the ISP. |
| `outages watch` | Logs in the foreground until Ctrl+C. Refused if the setting is already on. |
| `coverage [--json]` | Shows the Wi-Fi coverage walk (readings per room). |
| `coverage here ROOM…` / `remove ROOM…` / `clear` | Measures Wi-Fi at the current spot under a room name, removes a room, or starts a new walk. |
| `room-check` (alias `sweep`) `[--json]` | Hidden-camera check on the current Wi-Fi. Not added to the inventory; the latest result is kept in `room-check.json`. |
| `speed [--json] [--history]` | Cloudflare speed test plus bufferbloat grade (needs the `tls` feature). `--history` lists past results. |
| `plan [SPEED|off] [--schedule 0|1|2|4] [--days 1..90=30] [--json]` | Sets or clears the plan speed, schedules automatic tests on this network, and compares results with the plan by time of day. |
| `ports DEVICE [--json]` | Deep scan of about 1,100 ports on one device, with service names and banners. Results are not saved (the dashboard's deep scan does save them). |
| `why DEVICE [--json]` | "Why can't I print or cast to it?" reachability diagnosis plus tips. |
| `wake DEVICE` | Sends a Wake-on-LAN packet (accepts a MAC directly). |
| `label DEVICE [--name] [--trust|--untrust] [--tag T]… [--note] [--kind TYPE|auto]` | Names, trusts, tags, annotates or overrides the type of a device. |
| `forget DEVICE` | Removes a device and its history. |
| `merge DEVICE EARLIER` | Folds an older entry, with its name, notes and history, into the current one. The CLI can merge any two entries; the dashboard only offers this for a suggested match. |
| `live [--interval SECS=2]` | Real-time "who answers" monitor for the unplug-to-identify trick. |
| `watch [scan args] [--interval >=30=300] [--on-new-device CMD] [--on-event CMD] [--notify]` | Scans in a loop, prints changes, runs hooks (`NATTOWOK_*` environment variables), sends desktop notifications and alerts. |
| `phone [--off | --new-link]` | Turns phone access on and prints a terminal QR code and link. Can also rotate the key or turn access off. |
| `alerts list` / `ntfy [TOPIC]` / `telegram --token --chat` / `discord URL` / `webhook URL` / `remove N` / `test` | Manages phone-alert targets, which are stored in `settings.json`. |
| `service install [--every 5..1440=15] [--no-notifications]` / `uninstall` / `status` / `test-notification` | Per-user background service: a systemd user unit, a LaunchAgent or a Windows log-on task. |
| `export csv|md|json|anonymised [-o FILE]` | Exports the latest view. `anonymised` scrubs names, IPs and the unique half of MACs. |
| `router` | Where this router brand keeps the UPnP, guest, SQM, Wi-Fi security, channel and firmware settings. |
| `home` | "Who's home", based on named or trusted phones, tablets and wearables. |
| `networks` | Lists the networks NattoWok remembers, each with its own inventory. |
| `update-vendors` | Downloads the IEEE OUI registry to `oui.tsv.gz`. |
| `update-flaws` | Downloads the CISA KEV catalogue, filtered, to `flaws.json`. |
| `check-update [--daily on|off]` | Asks GitHub for the latest release and can toggle the daily check. |
| `info [--json]` | This computer's interface, IP, range, MAC, router, DNS, link speed, MTU, data folder, vendor list and network id. |

### 1.3 HTTP routes: 7 static, 31 API (`src/web.rs:451-490` plus handlers in `src/web/*.rs`)

Every route sits behind `guard` (`web.rs:311-343`), which checks the Host header (or the exact phone host). Every `/api/*` route also needs the `x-nattowok-token` header: the per-run token for localhost, or the persistent phone key for the phone listener.

| Method | Path | What it does | Mutates? |
|---|---|---|---|
| GET | `/` | Dashboard HTML with the token, manifest key and version filled in. Returns 401 when a key is required and missing. | no |
| GET | `/js/{name}` | One of the 14 embedded scripts. | no |
| GET | `/style.css`, `/icon.svg` | Embedded assets. | no |
| GET | `/icons/{name}`, `/apple-touch-icon.png` | PWA icons. | no |
| GET | `/manifest.webmanifest` | PWA manifest. `start_url` carries the key when one is required. | no |
| GET | `/api/state` | Everything the page renders: settings view, scan_log, next_scan_at, report (`current_view`: online plus all offline devices), last 300 events, the 4 job states, speed history (last 10), diagnosis, room check plus guide, outages (7 days), background service state, lists, update status, coverage, plan. Also `network_key` and a `networks` count, which the UI doesn't use. | no (re-reads files whose mtime changed) |
| POST | `/api/scan` | Starts a manual scan (409 if one is running). | yes (inventory) |
| POST | `/api/doctor` | Starts the doctor. The result is held in memory only. | memory |
| POST | `/api/speedtest` | Starts a speed test (501 without `tls`). | yes (`speedtests.json`) |
| POST | `/api/room-check` | Starts a room check. | yes (`room-check.json`) |
| POST | `/api/service` `{action: install|uninstall}` | Installs or removes the background service. Install from a hand-started copy hands over (shuts down, then starts the service). Uninstall in service mode stops the process. Turns on auto-scan every 15 minutes if it was off. | yes (OS service, settings) |
| POST | `/api/update-lists` | Downloads the IEEE and CISA lists. | yes (`oui.tsv.gz`, `flaws.json`) |
| POST | `/api/update-check` | Checks GitHub for a new version now, and notifies once per version. | yes (`update-check.json`) |
| GET | `/api/outages?days=N` | Outage view for N days (1-90). The dashboard doesn't call it; it reads `/api/state`. | no |
| GET | `/api/outages/report?days=N=30` | Downloads the Markdown ISP report. | no |
| POST | `/api/coverage` `{room}` | Measures Wi-Fi here and records it under the room. | yes (`coverage.json`) |
| DELETE | `/api/coverage/{room}` | Removes a room's reading. | yes |
| POST | `/api/trust-all` | Marks every online device as trusted and returns the count. | yes |
| PATCH | `/api/devices/{id}` | Updates `custom_name`, `notes`, `tags`, `trusted` and `kind`. | yes |
| DELETE | `/api/devices/{id}` | Forgets the device. | yes |
| POST | `/api/devices/{id}/wake` | Wake-on-LAN. | network side effect |
| POST | `/api/devices/{id}/deep-scan` | About 1,100 ports. Saves the ports and findings into the inventory. | yes |
| POST | `/api/devices/{id}/why` | Reachability diagnosis. | no |
| POST | `/api/devices/{id}/merge` `{other}` | Merges the other entry into `id`. | yes |
| POST | `/api/devices/{id}/not-same` `{other}` | Records that two entries are not one device. | yes |
| GET | `/api/presence` | Live mode: probes every known device and returns the RTT or null. | no (but sends network traffic) |
| POST / DELETE | `/api/findings/{id}/ignore` | Dismisses or restores a finding. | yes |
| GET | `/api/export/{csv|md|json|anonymised}` | Downloads an export. | no |
| PATCH | `/api/settings` | `auto_scan_minutes`, `notifications`, `outage_log`, `plan_down/up_mbps` (0 clears), `speed_tests_per_day` (binds to the current network), `update_check`. Settings are never echoed back. | yes |
| POST | `/api/notify-test` | Sends a desktop test notification. | side effect |
| POST | `/api/alerts` | Adds an alert target (validated). | yes |
| POST | `/api/alerts/test` | Sends a test to every target and returns per-target errors. | external sends |
| DELETE | `/api/alerts/{index}` | Removes a target by index. | yes |
| GET | `/api/phone` | Phone access status, URL and QR SVG. | no |
| POST | `/api/phone` `{enabled?, new_key?}` | Turns phone access on or off and rotates the key. Starts or stops the LAN listener. | yes |

### 1.4 Dashboard screens and workflows (`web/index.html`, `web/js/*.js`)

**Header and global**
- Brand, plus a network label: SSID or "Wi-Fi/Wired network", "scanned X ago", "next scan in Y". Its tooltip shows the range, interface and IP (`devices.js:156-167`). On screens up to 430 px wide the label is hidden (`style.css:110`).
- **Export** menu: Markdown report, CSV, JSON, anonymised (`index.html:28-36`, `events.js:60-72`).
- **Phone** menu, shown only when the page is opened on localhost: turn on, QR code, URL, copy link, make a new link, turn off. Shows an "always on" variant under a remote `--listen` (`events.js:143-188`).
- **Bell (settings)** panel (`index.html:44-90`, `devices.js:24-58`, `events.js:197-258`):
  - language select (reloads the page);
  - "Scan automatically" (Off, 5, 15, 30 or 60 minutes, 6 hours, or a custom value), with a dot on the bell when it's on;
  - desktop notifications toggle and a "Send a test notification" button;
  - background service: Run in the background (with handover and reconnect) or Stop;
  - "Also running": outage log and scheduled speed tests, each with a "Change" link that jumps to the Internet section;
  - phone alerts: list, remove, test, and add (ntfy with a generated topic, Telegram token and chat, Discord webhook, generic webhook);
  - "Lists NattoWok uses": vendor and flaw sources plus "Check for updated lists";
  - version: current version, latest, last checked, daily-check toggle, "Check now";
  - "Use it like an app": install prompt, or iOS and Android instructions.
- Theme toggle, stored in localStorage.
- **Scan network** button. A shared progress bar shows whichever job is running: scan, doctor, speed test or room check.
- **Update banner**: "See what's new and download" or "Not now"; the dismissed version is stored in localStorage (`devices.js:118-126`).
- Toast with an optional action button. Chart tooltip that follows the mouse.
- Keyboard: arrow keys, Home and End in the tab list; `/` focuses search; Esc closes the drawer; Enter saves a name.
- PWA manifest and icons. `translate="no"` marks user and device data.
- localStorage keys: `nattowok-lang`, `nattowok-theme`, `nattowok-update-later`, `nattowok-internet-section`.

**Devices tab** (`devices.js`, `review.js`)
- Stat tiles that act as filters: Devices online (plus how many are offline), New since last scan, Not reviewed, Health score (opens Security).
- Scan notes, such as a missing `ping`.
- Search, matching name, IP, MAC, vendor, hostname, model, NetBIOS name, type and tags.
- Filter chips: All, Online, New, Not reviewed, Has issues, Offline.
- **Live** toggle with a banner: probes every 2 s, flashes rows and shows "stopped answering" toasts with a "Name it" action.
- Sort: group by type (default), name, address, last seen.
- Review banner: "Review one by one" or "They're all mine" (trust all).
- Device list, grouped as Your network, Phones and computers, TV/audio/games, Smart home and cameras, Printers/storage/servers, Not identified, Offline. Badges: This computer, Router, New, n issues, Not recognised, Not reviewed, "Looks like X?". Rows show meta, IP, "seen X ago" or the live status.
- Empty states: a three-step welcome before the first scan, and "No devices match".

**Guided review dialog** (`review.js`)
- One device at a time with a progress meter, a name field, clues and a type override.
- Actions: Yes it's mine (trust, plus name and type), Not sure/help me find it (switches on Live mode, with a toast to return to the review), I don't recognise it (tags it `unrecognised`), Skip.
- A summary at the end, with advice about unrecognised devices and router Wi-Fi security steps.

**Device drawer** (`drawer.js`)
- Editable name; type select (detected type or an override); offline marker.
- "Is this X?" match card: Yes merges, No records not-same.
- "I recognise this device" toggle.
- "Can't print, cast or connect?" runs the why-diagnosis. It appears first for printers, TVs, speakers, consoles and NAS, and last for other types.
- "Why we think it's a …": confidence meter and evidence, or help text for unknown devices.
- Reachable from the internet (UPnP mappings). Security findings, each with dismiss or restore and router steps.
- "When it's around": a summary plus a 7-day presence chart.
- Details: type, model, IP, MAC, manufacturer (or a private-address explanation), hostname, NetBIOS name, UPnP name, response time, first seen, last seen.
- Open services, with banners and "Open web page" links. "Announces itself as" (mDNS and SSDP).
- Notes: tags and free text.
- Actions: Copy IP, Wake up, Check all ports (deep scan), Forget device (with a confirm).

**Security tab** (`security.js`)
- Score ring, a headline, and a "handled in the last 30 days" meter.
- "Fix these first" (high and medium), each with "What to do", router-specific steps and a link to the device.
- "Open to the internet" panel: external IP, CGNAT notice, mapping table.
- "Also worth knowing", "Fixed recently" and "Dismissed" (with restore).

**Internet tab** (`internet.js`): four sub-sections with status counts, and the chosen one is remembered. A "down right now" banner appears when the internet is down.
- **Diagnose**: run the doctor; verdict; hop chain; per-check details with latency statistics, advice and router steps; DNS comparison table; "Checked X ago".
- **Outages**: start the log; a live "down now" verdict; tiles (outages in 7 days, uptime percent, percent of the week checked); a 7-day chart by cause; a text summary; the last 8 outages; Stop or Start again; a hint to run in the background; "Report for your provider" (30 days, `.md`).
- **Speed**: test, tiles (down, up, idle and busy delay, grade), verdict, advice, SQM router steps for grades C to F, "tested ago" with data used and location, the 5 earlier results. Plan form (down/up), the plan comparison by time-of-day windows with notes, and a schedule select (0/1/2/4 a day) with an other-network caveat.
- **Wi-Fi rooms**: room name with suggestions, "Measure here", per-room signal bars with quality, band, router ms, loss and AP, a tooltip with the previous reading, remove, headline and advice.

**What changed tab** (`timeline.js`)
- Who's home: named or trusted phones, "home since" or "away, last seen".
- Events grouped by day, with time, a kind dot and the message linked to its device.
- Empty state. The tab count shows high-signal events in the last 24 h.

**Room check tab** (`room.js`)
- Intro and Check this room / Check again; errors.
- Verdict headline, network, "checked ago" and the number of devices seen.
- Isolation notice; devices gone since the last check.
- "Likely cameras" and "Find these and have a look", plus camera-named hotspots with signal.
- A collapsed "Fine (n)" list; notes.
- "What this can't see" and "Also check by hand" checklists.

### 1.5 Background behaviours

| Behaviour | Where | What it does |
|---|---|---|
| Scan on start | `web.rs:569-571` | Runs only with `--scan` or when there's no report yet. |
| `auto_scan_loop` (20 s tick) | `jobs.rs:67-101` | Follows the network the laptop moved to; reloads the OUI and KEV lists; refreshes the "background service installed" flag; syncs the phone listener; runs the daily update check if enabled (retry at most hourly); starts an automatic scan when due. Automatic scans send desktop notifications (if on) and alerts for new devices, new open ports and new findings (`jobs.rs:24-30`). |
| Outage monitor | `jobs.rs:126-155`, `outages.rs` | Checks once a minute while `outage_log` is on (TCP 443 to 1.1.1.1, 8.8.8.8 and 9.9.9.9 plus a DNS lookup). Updates the live state. When an outage of 60 s or more ends, sends a desktop notification and alerts. |
| Scheduled speed tests (`tls`) | `jobs.rs:351-377` | Ticks every 60 s. Runs only on the network the schedule was set for, never while the internet is down, and at most once per time window. |
| Update check | `jobs.rs:242-269` | Notifies once per new version. |
| Phone listener | `phone.rs:134-163` | A second axum listener on the LAN IP and the same port, using the phone key. It moves when the IP changes. |
| Background service | `service.rs` | `nattowok --data-dir D [--interface I] ui --no-open --service` as a systemd user unit (`~/.config/systemd/user/nattowok.service`), a LaunchAgent (`com.nattowok.agent`) or a schtasks ONLOGON task (`NattoWok`). Handover from the dashboard: `jobs.rs:186-196`, `web.rs:589-597`. |
| File watching | `web.rs:139-165, 239-254` | Changes the CLI makes to the inventory and settings are picked up by mtime. |
| CLI loops | `main.rs` | `watch` (scan loop plus hooks, notifications and alerts), `live` (probe loop), `outages watch` (foreground monitor). |

### 1.6 Data written (data dir unless noted)

| File | Contents |
|---|---|
| `settings.json` (mode 0600) | auto_scan_minutes, notifications, alerts (with tokens and URLs), outage_log, plan_down/up_mbps, speed_tests_per_day, speed_test_network, phone_access, phone_key, update_check |
| `last-network.json` | key, scan_range and gateway of the last network seen (used to tell networks apart when the router MAC is unknown) |
| `networks/<key>/inventory.json` | devices (custom name, notes, tags, trusted, first/last seen, times seen, ip_history, presence sessions, kind override, snapshot), events (up to 2000), ignored_findings, online set, last_report (full ScanReport), previous_router, not_same pairs, scan_log |
| `networks/<key>/outages.json` | watch windows and outages with cause, kept 90 days |
| `networks/<key>/coverage.json` | readings per room (signal, dBm, band, channel, BSSID, rate, router ms, loss), plus the previous reading |
| `speedtests.json` | up to 400 speed results, each tagged with its network key and a scheduled flag (one file for all networks) |
| `room-check.json` | the latest room check: network name, devices and verdicts, hotspots. At HEAD it's kept indefinitely. |
| `update-check.json` | checked_at, latest, newer, url, notified |
| `oui.tsv.gz`, `flaws.json` | downloaded lists that override the built-in ones |
| `service.log` | macOS LaunchAgent stdout and stderr |
| `*.json.tmp` | short-lived, from atomic writes |
| Outside the data dir | systemd unit, LaunchAgent plist, Windows scheduled task; browser localStorage keys (1.4) |

### 1.7 Parity gaps worth keeping in mind during a redesign
- **CLI only:**
  - `networks` list and switching: the dashboard always shows the current network only, and the unused `networks` count in `/api/state` is all it gets;
  - `merge` of any two entries;
  - `ports` without saving;
  - `watch` hooks;
  - `outages --days` other than 7 and the report window other than 30;
  - `speed --history` beyond 5 results;
  - `info`;
  - `service status`;
  - `label --untrust`. The dashboard does have the "I recognise" toggle.
- **Dashboard only:** the guided review, PWA install, a theme, Live-mode toasts, finding dismiss and restore (the CLI has no dismiss command), and coverage via a typed room name with suggestions.

---

## Part 2: Findings

Priorities: **P1** means users are misled or blocked (or an accessibility blocker). **P2** is a significant quality, accessibility, performance or robustness problem. **P3** is polish, documentation drift or a minor gap.

### Data freshness, wording and trust

**UX-01: P1. The dashboard stops updating for good after a single failed poll, and never recovers from a restart.**
- Files: `web/js/core.js:146-162`; `src/web.rs:334-339`.
- Evidence: `refresh()` returns from the `catch` without calling `schedulePoll()`, so one network blip, a laptop sleep or a server restart stops polling permanently. The page keeps showing old data with no indicator; only a 3.2 s toast appears. After a restart the token changes, so every call returns 401 with "missing or wrong access token; reload the page". The page shows that once as a toast and never reloads itself. (`waitForServer` only handles the handover case.)
- Fix: always reschedule, with back-off. Show a persistent "Disconnected, retrying…" banner. On 401, reload automatically (after checking `/` answers). Show "last updated hh:mm" in the header.

**UX-02: P1. Old scan data is presented as current.**
- Files: `src/web.rs:569-571`; `web/js/devices.js:196-199`; `web/js/drawer.js:40`; `web/js/security.js:90-98`; `web/style.css:110`.
- Evidence:
  - When a report exists and auto-scan is off, opening the dashboard doesn't scan, so tiles say "Devices online 14" for a scan that may be days old.
  - The drawer shows "Last seen: **Now**" for any device that was online at the last scan.
  - The Security tab (score, "No security problems found") carries no as-of time.
  - The only timestamp is the small "scanned X ago" in the header, and that is `display:none` at 430 px or less, so phone users see no age at all.
- Fix: put an "As of {time}" line on the stats, Security and drawer. Say "Online at last scan ({ago})" instead of "Now". Auto-scan on open when the report is older than N minutes, or show a "These results are 3 days old. Scan now" banner. Keep the timestamp visible on mobile.

**UX-03: P1. Over-reassuring safety wording.**
- Files:
  - `src/room.rs:348` ("No cameras found on this network");
  - `web/js/room.js:131,158` and `src/cli/output.rs:263-266` ("Fine (n)", printed in green);
  - `web/js/security.js:37,49-50` and `src/cli/output.rs:107` ("Open to the internet: nothing… nothing on your network can be reached directly from the internet");
  - `web/js/devices.js:199` ("Looking good" at score 85 or more);
  - `web/js/security.js:84` ("No security problems found");
  - `src/doctor.rs:582` ("Everything looks healthy").
- Evidence:
  - The room headline claims "no cameras" although the code (`room.rs:11`) and the README (`README.md:146`) say a clean result is no guarantee.
  - Exposure only reflects UPnP mappings; manual port forwards and IPv6 are invisible. The README admits this (`README.md:38`), but the "nothing" panel doesn't.
  - A score of 85 or more is reachable with one medium and two low findings still active (`security.rs:376-379`, `model.rs:123-130`).
  - "No security problems found" appears even when the scan used `--no-ports` (CLI) or only checked 46 ports.
- Fix: use calibrated language: "No camera signs found on this network (this doesn't rule out cameras on other networks…)", "No signs of recording devices" instead of "Fine", "Your router reports no automatic (UPnP) port openings; ports opened by hand aren't visible", "No problems found in the checks NattoWok runs". Don't say "Looking good" while active findings exist. (The other session's uncommitted `room.rs` edits look like they're renaming the verdicts; check the UI and CLI follow.)

**UX-09: P2. One-click "They're all mine" trusts every online device, and destructive actions have no confirm or undo.**
- Files: `web/js/devices.js:383-385`; `web/js/events.js:77, 167-168, 243-248`; `web/js/internet.js:193`; `web/js/devices.js:52`; `src/store.rs` (`trust_all_online`).
- Evidence: the review banner offers trust-all as a peer of "Review one by one". One click silently baselines an intruder's device, with no confirmation and no undo. Removing an alert target, "Turn off" or "Make a new link" for the phone (which breaks the phone's home-screen icon), removing a coverage room and stopping the background service all act immediately.
- Fix: confirm trust-all, naming the count and listing the devices, or offer an undo toast. Add undo toasts for the other actions.

**UX-24: P3. Speed results and the diagnosis can come from another network.**
- Files: `src/web/jobs.rs:304-306` (`speed_history` isn't filtered by network, unlike `speed_results_here`); `src/web.rs:172` (the diagnosis is in memory and not keyed by network).
- Evidence: after visiting a café, the home Speed panel's "latest" tiles can show the café test. The plan comparison, by contrast, filters by network.
- Fix: filter by network or label "on {network}"; clear or label the diagnosis when the network changes.

**UX-25: P3. The room-check result is kept indefinitely and shown on the next open.**
- Files: `src/room.rs:371-386` (HEAD); `src/web.rs:517`.
- Evidence: the network name and devices from a past stay persist in `room-check.json` and show in the Room tab on the next launch. (The uncommitted edits add a `room_keep_hours` setting.)
- Fix: expire it, offer "Clear", and label it with the place and date.

**UX-27: P3. Minor misleading microcopy.**
- Files: `web/js/security.js:28`; `web/js/devices.js:197`; `web/js/drawer.js:84`.
- Evidence:
  - "This is fine, dismiss" with the tooltip "won't count against your score" encourages dismissing to raise the score.
  - "Nothing new joined" only compares with the previous scan; with auto-scans, a device that joined two scans ago reads as "nothing new".
  - "None of the common ports are open" is shown even when the report came from `scan --no-ports`.
- Fix: "Dismiss: I know about this". "No new devices since {time}". Record whether ports were checked, and say "Ports weren't checked".

### Accessibility

**UX-04: P1. Several controls can't be reached with the keyboard: `<a>` elements without `href`.**
- Files: `web/index.html:31-34` (all Export items); `web/js/devices.js:47` ("Change"); `web/js/internet.js:149-150` (outage "Stop" and "Start again"); `web/js/security.js:25,54` (device links); `web/js/timeline.js:293` (Who's home chips) and `:311` (event links).
- Evidence: an anchor without `href` isn't focusable and has no link role, so a keyboard user can't export at all, can't stop the outage log from the panel, and can't open a device from a finding or event.
- Fix: use `<button type="button">`, or give them `href="#"` with `role="menuitem"` in a real menu.

**UX-05: P1. The device drawer isn't a modal and stays in the tab order when closed.**
- Files: `web/index.html:149-152`; `web/js/drawer.js:205-225`; `web/style.css:226-231`.
- Evidence: the closed drawer is only moved off-screen with `transform`, keeps its last contents and is marked `aria-hidden="true"`. Its inputs and buttons, including "Forget device", stay tabbable while invisible. When open, Tab leaves the drawer into the page behind the scrim; there's no focus trap, `inert` or `aria-modal`. Focus does return to the row on close, which is good.
- Fix: make it a `<dialog>` opened with `showModal()`, or set `inert` on `main` and the header while it's open and `hidden` or `visibility:hidden` on close. Clear its contents on close.

**UX-06: P1. Periodic full re-renders destroy focus, expanded sections, selections and in-progress state.**
- Files:
  - `web/js/devices.js:6-22` (`render()` on every poll);
  - `web/js/devices.js:38-57` (the alert list, background block and lists in the settings panel are rewritten every poll);
  - `web/js/drawer.js:188-197` with `devices.js:16-21`;
  - `web/js/security.js:11,101-108`;
  - `web/js/room.js:158`;
  - `web/js/devices.js:336` (Live mode).
- Evidence: every 20 s (every 800 ms while a job runs, every 2 s in Live mode) whole panels are rebuilt with `innerHTML`.
  - Keyboard or screen-reader focus on a button in the drawer, settings panel or device list falls back to `<body>`.
  - Expanded `<details>` sections ("Dismissed", "Fixed recently", router steps, "Fine (n)") collapse again.
  - Any text selection (copying a MAC) is lost.
  - The drawer's "Checking ~1,100 ports…" button goes back to enabled mid-scan, so a second deep scan can be started; the server doesn't guard against that.
- Fix: diff or patch instead of rebuilding (key rows by id, only update what changed). Skip rendering hidden tabs. Keep `<details>` open state and in-flight action state in `state`. Restore focus by id after a render. Add a server-side guard per device for deep scans.

**UX-10: P2. Menus and popovers lack menu semantics and keyboard handling.**
- Files: `web/index.html:29,38,45`; `web/js/events.js:181-196, 259-265, 283-290`.
- Evidence: the buttons declare `aria-haspopup="true"` (meaning a menu), but the panels have no `role="menu"` or `menuitem`. Esc doesn't close them (Esc only closes the drawer). Focus isn't moved into the panel or returned when it closes. Clicking outside is the only way to dismiss.
- Fix: treat the settings and phone panels as disclosure popovers (`aria-expanded` only, drop `aria-haspopup`; Esc closes and returns focus). Make Export a proper menu with arrow-key navigation.

**UX-11: P2. Some controls lack accessible names or state.**
- Files: `web/js/drawer.js:92-93`; `web/js/devices.js:39`; `web/index.html:92, 96-99`.
- Evidence:
  - The tags input and notes textarea rely on placeholders only.
  - The alert ✕ is labelled "Remove" without naming the target.
  - The theme toggle doesn't expose its state (`aria-pressed` or a name that says the current theme).
  - The progress bar has no `role="progressbar"` or `aria-valuenow`, and its text is a live region updated every 800 ms, which is chatty.
- Fix: add `<label>`s or `aria-label`s. Use `aria-label="Remove {target}"`. Add a pressed state or "Switch to dark theme". Use a real `<progress>`, and announce only phase changes.

**UX-12: P2. Status shown by colour alone or by mouse-only tooltips; contrast and motion issues.**
- Files: `web/js/internet.js:278-284` and `web/style.css:280-282` (hop chain); `web/js/events.js:268-277`, `web/js/timeline.js:266`, `web/js/internet.js:104` (`data-tip`); `web/js/internet.js:71,199` (`role="table"` without row or cell roles); `web/style.css:404, 229, 400`.
- Evidence:
  - The hop chain's pass, warn and fail are only the ring colour.
  - The presence, outage, plan and coverage charts reveal values only on mousemove, which isn't available on touch or keyboard. The `role="img"` summaries help screen-reader users only.
  - `role="table"` with no row or cell roles is invalid ARIA.
  - `.live.on` (#2f8a57 on #fffdf8) is 4.22:1 for 13 px text, below AA.
  - There's no `prefers-reduced-motion` handling for the drawer slide, the infinite live pulse and row flashes.
- Fix: add status text or icons to the hops. Make segments focusable or provide a data table, or show values inline. Use real `<table>` markup. Darken the colour (for example `--good-text`). Add a reduced-motion media query.

**UX-13: P2. Error, loading and empty states are thin or short-lived.**
- Files: `web/js/devices.js:178-181`; `web/js/core.js:44-56`; `web/index.html:140`; `web/js/security.js:66-68`.
- Evidence:
  - A failed scan (for example, no network) appears only as a 3.2 s toast and then vanishes; there's no persistent error card.
  - Error toasts use `role="status"` (polite) and time out, which fails WCAG 2.2.1 for anyone who reads slowly.
  - Before the first `/api/state` returns there's no loading state.
  - Security's empty state ("Run a scan first") has no button.
  - Server error strings (anyhow chains) are shown raw and untranslated.
- Fix: a persistent error banner per job with Retry. `role="alert"` for errors, and no auto-dismiss for them. A skeleton or "Loading…" on first load. Add a scan button to the empty states. Map common server errors to friendly translated messages.

**UX-28: P3. Smaller accessibility and navigation polish.**
- Files: `web/js/events.js:6-15, 280`; `web/js/devices.js:291-298`.
- Evidence:
  - The tab and filter state isn't in the URL, so there's no deep link and Back doesn't work.
  - Search result counts aren't announced.
  - Device rows are `<button>`s containing `<div>`s, which is invalid content, and their accessible name is the whole row concatenated (name, badges, meta, IP, status), which is long.
- Fix: use a hash router, an `aria-live` result count, and `aria-labelledby` pointing at the name with `aria-describedby` for the rest.

### Performance (polling and rendering)

**UX-07: P2. The full `/api/state` is polled every 20 s (every 800 ms while a job runs), with heavy server-side work, no compression and no visibility handling.**
- Files: `web/js/core.js:146-162`; `src/web.rs:372-424`; `src/web/internet.rs:11-45`; `src/web/jobs.rs:304-306,380-385`; `Cargo.toml` (no compression layer); `src/web.rs:368-370`.
- Evidence:
  - **Measured** on sample data (16 devices, 2 events): 20,263 bytes per poll, 5,720 bytes gzipped. The report is 17.6 KB, about 945 bytes per device including offline ones. Events (up to 300, about 150-250 bytes each) and the static `room_guide` (1.4 KB) come on every poll.
  - Extrapolated, 60 devices and 300 events is about 120-130 KB every 20 s, roughly 20+ MB an hour per open tab, uncompressed. At 800 ms during a scan or the 15 s speed test it's around 150 KB per second.
  - Each request:
    - rebuilds `current_view()`, re-running the security rules for every device;
    - reads and parses `outages.json` twice (`outage_summary` and `outage_view`);
    - reads `speedtests.json` twice (history and plan);
    - reads `coverage.json` and `update-check.json`;
    - reads and parses **every network's `inventory.json`** just to produce `networks: N` (`web.rs:399`). The UI never reads that field, or `network_key` (`web.rs:398`).
  - Polling, and Live mode's `/api/presence`, which probes every device every 2 s, carry on while the tab is hidden; there's no `visibilitychange` handler.
- Fix:
  - Split the payload: a small `/api/status` for jobs, next scan and live outage state, polled often; and versioned `/api/report`, `/api/events?before=`, `/api/internet` responses using ETag/`If-None-Match` or a `rev` counter, or server-sent events.
  - Drop `networks` and `network_key`; serve `room_guide` once.
  - Cache the outage, speed and coverage views by file mtime.
  - Add gzip (tower-http `CompressionLayer`).
  - Pause polling and Live mode while `document.hidden`.

**UX-08: P2. No pagination or virtualisation, and the inventory grows without bound.**
- Files: `web/js/devices.js:374-378`; `src/store.rs:588-603` (every offline device ever seen is sent); `src/web.rs:374` (300 of up to 2000 events); `web/js/timeline.js:306`.
- Evidence: devices are never pruned. Private-MAC rotation and visiting guests add an entry each time. All of them are rendered, and in Live mode re-rendered every 2 s. The timeline silently hides events beyond 300 with no "show older". There's no bulk "forget devices offline for more than 90 days".
- Fix: collapse offline devices into an "Offline (n): show" section; virtualise or page the list beyond about 200 rows; page events with `before=`; add bulk forget and an automatic archive policy.

**UX-16: P2. All four language packs, about 616 KB uncompressed, load on every page view.**
- Files: `web/index.html:159-163`; `src/web.rs:48-63, 368-370`.
- Evidence: `lang-ta.js` alone is 236,682 bytes, served as `Cache-Control: no-cache` with no compression, including to phones. English users download all of it too.
- Fix: load only the chosen language (`/js/lang-{code}.js` on demand); serve versioned URLs with long-lived caching; compress.

### Internationalisation

**UX-15: P2. Gaps in i18n design and coverage.**
- Files: `web/js/i18n.js:213-309`; `web/i18n/check.js`; `web/js/devices.js:46`; `web/js/core.js:58-78`; `web/js/internet.js:24-27,66`; `web/js/timeline.js:238`.
- Evidence:
  - Translation happens after rendering: the rendered English text is matched against a dictionary (exact keys, then 277 regex patterns tried in order for every text node), using a MutationObserver over the whole `<body>` on every re-render.
  - There's no string extraction or coverage check: `check.js` only checks the dictionary against itself. Missing keys silently stay in English. For example, "once a day (on another network)" (`devices.js:46`) has no entry.
  - Plurals work by listing English forms ("1 issue" / "{n} issues"). That's fine for ms, zh, id and ta, but it doesn't scale and it has English bugs: `ago()` gives "1 days ago" (`core.js:69`) and `until()` gives "in 1 h".
  - Numbers (Mbps, ms, %) aren't locale-formatted; ms and id use a decimal comma. `hh()` hard-codes "18:00".
  - Device names inside event messages (`timeline.js:311`) aren't marked `translate="no"`, so a device named like a dictionary word gets translated.
- Fix:
  - Move to keyed messages with `Intl.PluralRules`, `Intl.NumberFormat` and `Intl.RelativeTimeFormat`, translating at render time rather than by observing the DOM.
  - Add a lint that extracts literals from `web/js` and the Rust `explanations` and fails on missing keys.
  - Have the server send structured events (kind plus parameters) instead of English sentences.

### Information architecture

**UX-14: P2. A phone link gives full admin control, and the phone UI offers actions that run on the computer.**
- Files: `src/web/phone.rs:155`; `src/web.rs:451-490`; `web/js/events.js:148-150,179`; `web/js/devices.js:50-54`.
- Evidence: the phone listener mounts the same router, so anyone holding the (plain-HTTP, LAN) link can:
  - install or uninstall the background service;
  - change any setting;
  - **add a webhook alert target that receives every future event** (device names, IPs, MACs);
  - rotate the phone key;
  - forget devices.

  On the phone only the phone button is hidden. The bell menu still offers "Run in the background" and "Send a test notification", which act on the computer. The copy says only "can use the dashboard".
- Fix: a read-only (or limited) role for the phone key. Hide or label computer-side actions on remote clients. Spell out the risk in the copy.

**UX-17: P2. Settings are buried under a bell, and there's no network switcher.**
- Files: `web/index.html:44-90`; `src/web.rs:398-399`.
- Evidence: the language selector, version and update controls, data lists, background service, phone alerts and app install all live in a popover labelled "Watching and notifications" behind a bell icon. A non-English speaker who lands in English has to guess the bell to find Language. Several networks are stored, but the UI can neither list nor switch them; only the CLI `networks` command can.
- Fix: a proper Settings page or drawer with sections (Language, Watching, Alerts, Phone, Data and lists, About). Show the language next to the theme toggle. Add a network picker in the header.

### Robustness

**UX-18: P2. Corrupt data blocks startup or silently loses settings.**
- Files: `src/store.rs:304-311`; `src/web.rs:511`; `src/settings.rs:49-51` (HEAD); `packaging/linux/nattowok.desktop:8`.
- Evidence: a corrupt `inventory.json` makes `serve` fail with "… is corrupted", so the dashboard never starts. Launched from the app menu (`Terminal=false`) nothing visible happens. A corrupt `settings.json` silently loads defaults, and the next save from any toggle overwrites it, dropping every alert target and the phone key.
- Fix: keep the last good copy (`.bak`), start with an empty inventory plus an in-UI recovery banner, refuse to overwrite settings that failed to parse, and show startup errors as a desktop notification or a small error page.

**UX-23: P3. Port and listen assumptions.**
- Files: `src/main.rs:685, 785`; `src/service.rs:18-24`; `web/js/devices.js:62-75`; `src/web/jobs.rs:186-196`.
- Evidence: `nattowok phone` prints `http://{ip}:7878/…` whatever port the dashboard uses. `service status` probes 7878 only. The service always runs with the default listen address, so a user on `--listen 127.0.0.1:9000` who clicks "Run in the background" gets "The background copy didn't start", even though it started on 7878. A remote `--listen` is also lost after handover.
- Fix: persist the listen address in settings, or pass it to `service_args`; read the port from settings or the probe; make the reconnect target the service's address.

### Documentation

**UX-20: P2. Project documentation is missing.**
- Files: repo root (none present); `README.md:227-261`.
- Evidence: there's no `SECURITY.md` (the threat model for the localhost token, phone key, `--listen` and plain HTTP on the LAN, and how to report issues), no `CONTRIBUTING.md` (the translation workflow is only in the README), no `CHANGELOG.md`, and no architecture document beyond the layout table. There's no troubleshooting section (port in use, notifications not appearing, macOS location permission for the SSID, Windows English-only parsing) and no "remove everything" instructions (service plus data folder).
- Fix: add those files. Move the long feature table out of the README into `docs/`.

**UX-21: P3. Privacy claims are broader than what the app does.**
- Files: `web/index.html:76,157`; `README.md:23,173`; `src/alerts.rs:116-118`; `dist/RELEASE-NOTES.md` (untracked).
- Evidence: the footer says "Everything stays on this computer. No account, no cloud." and the README table says "Nothing is uploaded anywhere". Meanwhile alerts send device names and IPs to ntfy, Telegram or Discord, and the generic webhook payload includes the full `events` array with `device_id` (MACs), contradicting "Only the alert text is sent". The release notes say "Nothing leaves your network".
- Fix: "Your network data stays on this computer unless you turn on alerts" and similar; say that webhooks receive event details.

**UX-22: P3. The README and release notes have drifted from the code.**
- Files: `README.md:83,199,201`; `dist/RELEASE-NOTES.md`.
- Evidence:
  - `--no-default-features` is sold as "if you want nothing internet-facing at all", but the doctor and the outage log still connect to 1.1.1.1, 8.8.8.8 and 9.9.9.9.
  - "Everything on the dashboard is translated" isn't true for server errors or missing keys (UX-15).
  - "Dates and times follow the chosen language" isn't true for numbers or `hh()`.
  - The release notes say "the explanations the app writes are still in English", which commit f57b718 contradicts.
- Fix: correct the wording, and generate the release notes from a tracked CHANGELOG.

### Packaging

**UX-19: P2. Packaging gaps.**
- Files: `scripts/build-deb.sh` (no `DEBIAN/prerm` or `postrm`); `packaging/linux/nattowok.desktop:7-8`; `README.md:54-64,234`; `scripts/check.sh:2`.
- Evidence:
  - `apt remove nattowok` leaves the per-user systemd unit pointing at the missing `/usr/bin/nattowok`, so it fails at every login. The README says only that "your data folder is left alone".
  - The desktop entry hides startup errors (`Terminal=false`, no error UI).
  - There are no macOS or Windows packages, and the README install path needs a Rust toolchain, which is a high bar for the target audience.
  - There's no CI, although `check.sh` claims to run "the same checks CI would".
- Fix: a prerm that runs `systemctl --user disable` for logged-in users, or a documented `nattowok service uninstall` step, plus an "if the binary is missing" self-check. A startup error dialog or notification. Release builds for macOS (a signed `.pkg` or Homebrew) and Windows (`.zip` or MSI, winget). A GitHub Actions workflow that runs `scripts/check.sh`.

**UX-26: P3. Smaller packaging gaps.**
- Files: `scripts/build-release.sh:49-53`; `scripts/build-deb.sh:39-46`; `.gitignore:2`.
- Evidence:
  - `build-release.sh` rewrites `SHA256SUMS` with only the archives (the `.deb` files are dropped), and `build-deb.sh` never adds itself to it.
  - The deb `copyright` file declares `Files: *` MIT, including the bundled IEEE OUI data and the data derived from CISA KEV, with no data attribution or NOTICE.
  - There's no man page or shell completions (clap_mangen and clap_complete aren't used).
  - `dist/`, including the release notes, is gitignored, so they aren't versioned.
- Fix: one checksum step over every artefact; data-source attribution in a NOTICE and the copyright file; generate a man page and completions and install them in the deb; keep release notes in-tree.

---

### Summary counts
- Inventory:
  - 28 top-level CLI commands with 18 sub-actions; 2 global options;
  - 38 HTTP routes (7 static, 31 API method+path pairs; 24 of the API pairs mutate state or have side effects);
  - 5 tabs, 4 Internet sub-sections, 1 drawer, 1 review dialog, 3 header popovers, plus the update banner, toasts and Live mode;
  - 8 background behaviours;
  - 11 kinds of data files plus 3 OS service artefacts and 4 localStorage keys.
- Findings: 28 (P1: 6, P2: 14, P3: 8).
