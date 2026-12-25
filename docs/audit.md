# Audit

A full read of the repository at commit `f57b718` (Rust engine, web server and
API, dashboard, translations, packaging and docs), done before the overhaul
started. Three detailed reports, kept as written (line numbers refer to
`f57b718`):

- [Security](audit/security.md): SEC-01 to SEC-14, plus what is already done well.
- [Engine: correctness, reliability, performance](audit/engine.md): COR-01 to
  COR-32, a platform capability table and a test-coverage review.
- [Capability inventory and UX, accessibility, i18n, docs, packaging](audit/inventory-ux.md):
  every CLI command, route, screen, background behaviour and data file
  (so nothing is lost in a redesign), then UX-01 to UX-28.

This page tracks the status of each finding. The work itself is planned in
[improvement-backlog.md](improvement-backlog.md) and logged in
[implementation-progress.md](implementation-progress.md).

Priorities: **P1** high, **P2** medium, **P3** low (no P0 was found).
Status: **fixed** (changed and covered by a test or a browser check),
**partly** (what remains is stated), **open**.

## Security

| ID | P | Finding | Status |
|---|---|---|---|
| SEC-01 | P1 | Phone key and `--listen` token give full admin access over plain HTTP | **fixed**: one-time pairing codes, per-device sessions, view-only role, owner-only paths (`src/pairing.rs`, guard in `src/web.rs`; test `phones_must_pair_and_get_only_what_their_role_allows`). Still plain HTTP on the LAN: warned in the UI and README |
| SEC-02 | P2 | Webhook URL is an SSRF primitive; CRLF injection in the plain-HTTP client | fixed: alert settings are owner-only; addresses with spaces, control characters, user info or fragments are refused; the test reports only the HTTP status, never the reply; the plain-HTTP client refuses control characters in method, host, path and headers. LAN and loopback targets stay allowed on purpose (Home Assistant on the same machine), see security-model.md |
| SEC-03 | P2 | No browser security headers | **fixed**: CSP, `frame-ancestors 'none'`, XFO, nosniff, no-referrer, COOP/CORP, Permissions-Policy, `no-store` on `/api` (test `security_headers_are_set`) |
| SEC-04 | P2 | Data files and folder world-readable | **fixed** on Unix: new files `0600`, folders `0700`, existing ones tightened at start (`files::tighten`). Windows relies on the per-user profile ACL |
| SEC-05 | P2 | Concurrent read-modify-write loses updates; corrupt files reset silently | **fixed**: unique temp files, cross-process lock around every read-modify-write, corrupt files quarantined (tests `lock_serializes_writers`, `corrupt_files_are_set_aside_not_overwritten`) |
| SEC-06 | P2 | Device strings reach the terminal and `notify-send` unsanitised | fixed: `src/untrusted.rs` strips control and invisible formatting characters from every device string at intake (`Device::sanitize`, Wi-Fi names, room hotspots, banners); `notify-send` gets `--`, escaped markup and a 15 s timeout |
| SEC-07 | P3 | No length caps on device-advertised strings | fixed: names capped at 128 characters, descriptions and banners at 200, at most 64 advertised services per device |
| SEC-08 | P3 | Token comparisons not constant-time | **fixed** for the page token, session secrets, CSRF tokens and pairing codes |
| SEC-09 | P3 | Keys printed to logs and kept in URLs | **fixed**: no long-lived key exists any more; only one-time, 10-minute pairing codes are printed; sessions live in an `HttpOnly` cookie |
| SEC-10 | P3 | Alert descriptions leak URL userinfo | **fixed** (`alerts::strip_userinfo`) |
| SEC-11 | P3 | CSV formula guard incomplete; Markdown export passes HTML through | **fixed**: leading tab/CR and space-then-formula are neutralised and CR forces quoting; the Markdown report escapes links, images, HTML and formatting in every device-supplied value (tests `escapes_csv`, `escapes_markdown`) |
| SEC-12 | P3 | No single-flight on expensive actions; list refresh leaks memory | **fixed**: list reloads no longer leak memory (vendor and flaw tables are held in an `Arc` and freed when replaced, `src/oui.rs`, `src/flaws.rs`); deep port checks and list downloads run one at a time (409 otherwise; the flag clears even on panic); scans, room checks, speed tests and the doctor were already one at a time |
| SEC-13 | P3 | List downloads: redirects, no rollback protection, string version compare | **fixed**: redirects are followed only to https on the same site; a flaw catalog older than the one in use is refused, versions compared as numbers; a newer built-in vendor table wins over an older download (tests `redirects_stay_on_the_same_site`, `parses_catalog_versions`, `older_downloads_are_refused`, `newer_built_in_table_wins_over_an_old_download`) |
| SEC-14 | P3 | Auth keyed on `/api/` prefix (default allow); lenient Host parse | **partly**: paired devices now pass a default-deny guard (only a short public list is open); local access still keyed on the token for `/api/` |

## Engine

| ID | P | Finding | Status |
|---|---|---|---|
| COR-01 | P1 | Partial scans recorded as full scans | **fixed**: each report carries its scope; devices outside the range aren't judged offline; a scan without ports keeps the known ports and claims no fixes; a `--target` outside this computer's subnet isn't saved (tests `a_scan_without_ports_keeps_them`, `scans_of_another_network_arent_saved`, `devices_outside_the_scanned_range_are_not_offline`) |
| COR-02 | P1 | Failed ARP read changes every device's identity | **fixed**: without hardware addresses, devices are matched to known ones by their last IP, nobody is added or marked offline, and the report says so (test `without_hardware_addresses_nobody_is_new_or_offline`). No test seam for `scan::run` itself yet |
| COR-03 | P1 | Auto-recognition transfers trust on a hostname match and hides "New device" | **fixed**: trust is never carried over automatically; a trusted device's return raises a notifying "check a returning device" event; automatic matches need a name *and* a corroborating sign, and no online device with the same name; confirm or undo from the drawer or `merge --confirm/--undo` (tests in `store.rs`, `matching.rs`) |
| COR-04 | P1 | "New security issue" re-alerts after a one-scan absence | **fixed**: issues are remembered for 30 days (`known_findings`, seeded from the last scan on upgrade); "fixed" only when what the issue is about was checked: the device answered, ports were scanned, UPnP or Wi-Fi was read (tests `a_flickering_issue_is_announced_once`, `a_wifi_reading_that_failed_doesnt_fix_or_renew_issues`) |
| COR-05 | P1 | ADB/TR-069 rules can't fire; deep-scan results cause false "Fixed" | **fixed**: 5555 and 7547 are in the quick scan, a test checks every rule's port is; ports only a deep scan checks stay until the next deep scan (tests `every_port_a_rule_checks_is_in_the_quick_scan`, `deep_scan_ports_stay_until_the_next_deep_scan`) |
| COR-06 | P1 | Silent reset to defaults then overwrite; non-atomic writes | **fixed**: all data files go through `src/files.rs` (atomic, private, quarantine on corruption, errors surfaced) |
| COR-07 | P2 | One missed scan means offline | **fixed**: offline after N missed scans (default 2, +2 for phones and private-address devices), degraded scans mark nobody offline, presence states (tests `one_missed_scan_is_not_offline`, `a_scan_that_misses_most_devices_marks_nobody_offline`, `devices_outside_the_scanned_range_are_not_offline`) |
| COR-08 | P2 | Stale ARP entries count as online | **partly**: on Linux a device known only from the table must be confirmed by the kernel during the scan; macOS and Windows don't say which entries are confirmed |
| COR-09 | P2 | Lost updates between CLI, dashboard and scanner | **fixed** (see SEC-05) |
| COR-10 | P2 | Corrupt inventory stops the dashboard; `watch` dies on save error | fixed: corrupt files are set aside and the dashboard starts with a notice; `watch` reports a save error and carries on |
| COR-11 | P2 | Job panics leave "running"; no cancellation | fixed: every job ends through a guard, so a panic ends it as failed; a panic under a lock no longer poisons the dashboard (locks recover); scans, room checks, speed tests and the doctor can be stopped (`POST /api/jobs/{name}/stop`, Stop button); a stopped scan saves nothing |
| COR-12 | P2 | Health score ignores coverage; dismissing raises it | **fixed**: the score lists what wasn't checked (and isn't green then), and accepted warnings keep counting ([scoring.md](scoring.md)) |
| COR-13 | P2 | KEV matching without version evidence | **partly**: dismissing covers the flaws listed today, not later ones; brand-wide matches are advice without a penalty; firmware versions still can't be read (B-063) |
| COR-14 | P2 | False merges and identity swaps | **partly**: names built from the address (`PC-192-168-1-23`) don't count, factory names with a model number (`Galaxy-A54-5G`) count little, and any merge can be undone; MAC-NAT repeaters still open |
| COR-15 | P2 | "Opened port" flapping | **fixed**: a port seen open in the last 7 days isn't announced again |
| COR-16 | P2 | Outage left open when monitoring stops | **fixed**: turning the log off closes an open outage; otherwise it counts up to the last check |
| COR-17 | P2 | "DNS slow" when only a secondary server fails | **fixed**: judged by the first configured server that works; failing servers are reported separately |
| COR-18 | P2 | Bufferbloat grade defaults to A without samples | **fixed**: no answer under load counts as the full 2-second wait |
| COR-19 | P2 | Localized Windows breaks ping and Wi-Fi parsing | open (needs localized Windows fixtures) |
| COR-20 | P2 | Heavy `/api/state` poll; no retention | **partly**: an unchanged poll is answered 304 with no body, and only `/api/jobs` is polled while something runs. Devices gone for months can be forgotten together, or on their own after a time set in Settings (off by default). The server still builds the whole answer for each full poll |
| COR-21 | P2 | mDNS reflectors absorb other devices' names | open (suspected) |
| COR-22 | P3 | CLI JSON purity and exit codes | **fixed**: with `--json`, stdout holds only JSON, errors included; exit codes 0 to 3 are documented in `nattowok --help`; `scan --fail-on` sets when warnings count |
| COR-23 | P3 | Ctrl+C ignored during scans in `watch`/`live` | fixed: both loops listen for Ctrl+C while scanning too; a stopped scan isn't saved |
| COR-24 | P3 | Port-only findings severity | **partly**: a service that names itself (SSH, HTTP, VNC) on the Telnet or FTP port isn't reported as Telnet or FTP; the file-sharing rule needs a device type at least 60% certain; no protocol handshakes yet |
| COR-25 | P3 | Flaw model matching boundaries | **fixed**: whole names within one text; hostnames aren't used |
| COR-26 | P3 | Outage/Doctor depend on three public resolvers; IPv6 DNS invisible | open |
| COR-27 | P3 | Doctor wording when the router didn't answer | **partly**: the advice says when the router didn't answer either; router delay is still measured with TCP first |
| COR-28 | P3 | Upload overestimate | open (suspected) |
| COR-29 | P3 | Cost of large ranges (one `ping` process per address) | open |
| COR-30 | P3 | IPv4-only; interface choice | open |
| COR-31 | P3 | `ping_available` false positive | **fixed**: a test ping to this computer decides |
| COR-32 | P3 | Uncalibrated confidence percentages | open |

## UX, accessibility, i18n, docs, packaging

| ID | P | Finding | Status |
|---|---|---|---|
| UX-01 | P1 | Dashboard stops updating after one failed poll | fixed: polling keeps going after a failure, backing off to 30 s, with a "Can't reach NattoWok. Showing what it knew at …" bar and a Try now button; after a restart (new token) the page reloads itself once |
| UX-02 | P1 | Old scan data presented as current | fixed: the device list and Security tab say which scan they're from (visible on phones too); after 6 hours that line turns into a warning with Scan now; the drawer says "Now" only within 30 minutes of a scan; Who's home says "home at the last scan" for old data; Internet and Room already showed their age |
| UX-03 | P1 | Over-reassuring safety wording | fixed: the room check never calls a room safe; the exposure panel says "no automatic openings" and names what it can't see (manual forwards, IPv6); the health tile only says "No problems in the checks run" when no finding is active; "No problems found in the checks NattoWok runs"; the doctor says "No connection problems found" |
| UX-04 | P1 | `<a>` controls without `href` | fixed: export items, "Change", outage Stop/Start again, device links in findings and events, and Who's home chips are buttons |
| UX-05 | P1 | Drawer not modal, stays in tab order | fixed: the drawer is a modal dialog: the page behind it is inert while open, the closed drawer is inert and emptied, focus returns to the row |
| UX-06 | P1 | Full re-renders destroy focus and state | fixed: panels update in place (`setHTML` in core.js changes only what differs, comparing against the translated text), so focus, open sections, selections and typing survive polls; an idle poll changes no text; the port-check button's state is kept in app state |
| UX-07 | P2 | Heavy polling | **fixed**: unchanged polls carry no data, running jobs poll only their progress, and a hidden tab doesn't poll |
| UX-08 | P2 | No pagination; inventory grows without bound | **fixed**: more than 10 offline devices are folded into one line, long lists show 150 rows at a time, and "Forget them" (with undo) or a setting clears devices gone for 3 months that nobody named |
| UX-09 | P2 | "They're all mine" without confirm or undo | **fixed**: "They're all mine" lists the devices and asks first. Forgetting a device and removing an alert or a coverage room can be undone for 10 minutes; unpairing one phone and stopping the background service ask first |
| UX-10 | P2 | Menus lack semantics and keyboard handling | **fixed**: Export is a menu (arrow keys, Home/End, Escape and Tab close, focus returns); the phone panel is a disclosure (Escape closes and returns focus); Settings is now a page |
| UX-11 | P2 | Controls without accessible names | **fixed**: labels for tags and notes, "Remove {room}" names translated, the theme button says what it will do, the progress bar is a `progressbar` with its value (its text was already announced only on phase changes) |
| UX-12 | P2 | Status by colour or tooltip only | **fixed**: Internet check hops say their state in words; the invalid `role="table"` lists are real lists with the bars hidden from screen readers (the values are in the text); live-status colour darkened; reduced motion stops animations too. A device's week can be read as a list of times, the outage panel lists its outages, and a tap shows a chart value on touch screens |
| UX-13 | P2 | Thin error, loading and empty states | **fixed**: a failed scan stays on screen with "Try again" until the next one works; other errors stay until closed and are announced as alerts; the page says "Loading…" before its first data; Security offers a scan when there is none. A few low-level causes (for example from the operating system) still show in English |
| UX-14 | P2 | Phone link gives full admin control | **fixed** (see SEC-01); the phone UI hides what its role can't do |
| UX-15 | P2 | i18n design gaps (English sentence keys) | open |
| UX-16 | P2 | All language packs load on every page | **fixed**: a page loads only the language it shows, compressed, and only again when it changed: about 60 to 70 KB of scripts instead of about 920 KB |
| UX-17 | P2 | Settings buried under the bell; no network switcher | **fixed**: a Settings page (gear button) with grouped sections; it lists every network NattoWok knows and explains that it picks one by its router |
| UX-18 | P2 | Corrupt data blocks startup or loses settings | **fixed** (see COR-06) |
| UX-19 | P2 | Packaging gaps | open |
| UX-20 | P2 | Project docs missing | **fixed**: this audit, the backlog, architecture, security model and platform pages, SECURITY.md, CONTRIBUTING.md and CHANGELOG.md |
| UX-21 | P3 | Privacy claims broader than the app | **fixed** in the dashboard and README: "stays on this computer unless you set up alerts"; Settings → Privacy lists each outside service and when it is contacted; the alert hint says names, addresses and (for webhooks) hardware addresses are sent. The release notes file is untracked and not changed |
| UX-22 | P3 | README drifted from code | **partly**: phone access, room check and storage sections rewritten |
| UX-23 | P3 | Port and listen assumptions | **fixed**: the background service keeps the address the dashboard was opened on, and `phone`, `pair` and `service status` use the port that is really running |
| UX-24 | P3 | Speed results from another network | **fixed**: speed results and the last diagnosis are shown only on the network they came from (results from before networks were recorded show everywhere) |
| UX-25 | P3 | Room-check result kept indefinitely | **fixed**: one check per network, kept 3 days by default (none to 30 days), delete button and `--forget` |
| UX-26 | P3 | Smaller packaging gaps | open |
| UX-27 | P3 | Misleading microcopy | **fixed**: dismissing isn't described as improving the score; "Open ports weren't checked" when they weren't; "in the last scan" on new devices |
| UX-28 | P3 | Accessibility polish | **fixed**: the tab is in the address (`#devices`), so Back, Forward and bookmarks work; search announces how many devices match; device rows hold only phrasing content and are named by the device name, with the rest as their description |
| UX-29 | P2 | No way to confirm a fix without a whole scan | **fixed**: "Check again" on each warning; an open port is checked on its own |
| UX-30 | P2 | Getting started: wrong step count, long text, steps that only open Settings; pushes network status off the first screen | **fixed**: four counted steps, done in place, shown after the status |
| UX-31 | P2 | First scan shows only a progress bar, offers "Scan now" while scanning and gives two different durations | **fixed**: devices are listed as they answer; one wording |
| UX-32 | P3 | Phone layout: Type menu overflows in the device review; header hides the network and scan age | **fixed** |
