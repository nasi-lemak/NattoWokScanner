# Improvement backlog

The plan for the overhaul, built from the [audit](audit.md) and the product
brief. Each item says what is wrong, how we'll know it's done, and where it
stands. Statuses are kept in step with the code; nothing is marked done
until it has been changed *and* checked.

- **Priority:** P1 (correctness, safety, data) · P2 (core experience) · P3 (advanced) · P4 (ecosystem).
- **Status:** done · partly · in progress · planned · not started · won't do (with the reason).
- **Verified:** how it was checked: unit test, browser check (Playwright), manual run, or "not yet".

The order follows the brief's phases, adjusted for dependencies: data safety
first (everything else writes data), then access control (before anything
else is exposed to phones), then correctness of what the dashboard says.

---

## Phase 0: audit and baseline

### B-001 Repository audit and capability inventory
- **Priority:** P1 · **Status:** done · **Verified:** reviewed by hand
- **Evidence:** [audit/](audit/) reports at `f57b718`.
- **Components:** whole repository.
- **Acceptance:** every module, route, CLI command, screen, background behaviour and data file listed; findings with priority, files, evidence and fix.
- **Limitations:** read-only review; no fuzzing or live-network testing was part of it.

### B-002 Baseline measurements
- **Priority:** P2 · **Status:** partly · **Verified:** manual run
- **Evidence:** the UX audit measured `/api/state` on sample data (see [audit/inventory-ux.md](audit/inventory-ux.md), UX-07).
- **Acceptance:** recorded scan time, CPU, memory, sockets and `/api/state` cost on 10/50/250 simulated devices, before and after the polling and scan changes.
- **Remaining:** no repeatable benchmark harness yet (needs a scan seam, see B-030).

---

## Phase 1: correctness, security, reliability

### B-010 Room check: evidence categories, never "safe"
- **Priority:** P1 · **Status:** done · **Verified:** 9 unit tests in `src/room.rs` (private address is not "fine", RTSP on a media server is "possible", recorder words, headline never reassures, comparison per network), browser check of the tab
- **Evidence:** UX-03, UX-25; the old "Fine" category included private-address devices.
- **Components:** `src/room.rs`, `src/cli/output.rs`, `web/js/room.js`, settings.
- **Acceptance:** categories Camera identified / Probable / Possible / Unidentified / No camera indicators detected / Unable to check; identification strength shown separately; private-address devices are *unidentified*; RTSP alone is never a confirmed camera; recorders and smart displays explained; limits listed (isolation, partial range, no Wi-Fi listing); checklist and "what a scan can't see" include cellular, memory-card, Bluetooth, asleep devices and signal limits; comparison only with the same network within 12 hours; history per network with retention (none to 30 days) and delete.
- **Limitations:** a network scan still can't see cameras on other networks; the result says so.

### B-011 Presence: hysteresis and coverage-aware offline
- **Priority:** P1 · **Status:** done · **Verified:** unit tests in `src/store.rs`
- **Evidence:** COR-07, COR-01.
- **Components:** `src/store.rs`, `src/model.rs`, `src/settings.rs`, dashboard device list and drawer.
- **Acceptance:** offline only after N missed scans (setting, default 2; +2 for phones, tablets, watches and private-address devices); a scan that reaches under 30% of usual devices marks nobody offline and records a "few answered" event; devices outside the scanned range aren't judged; states online / not responding / probably asleep / probably offline / outside the scanned range / not checked recently, shown as text with an explanation.
- **Limitations:** "confirmed offline" needs evidence a LAN scan can't give (router client list, B-062); "network changed" is handled by per-network inventories rather than a state.

### B-012 Identity and trust separation
- **Priority:** P1 · **Status:** done (identity history beyond the last 50 merges, and MAC-NAT repeaters, remain) · **Verified:** unit tests (`recognises_rotated_private_addresses_without_carrying_trust`, `a_name_alone_only_suggests`, `a_name_used_by_a_device_online_now_is_not_enough`, `undoing_a_recognition_splits_them_for_good`, merge preview and undo in `suggests_then_merges_or_dismisses`, name-strength tests in `matching.rs`), Playwright (list badge, drawer card, split, undo after a manual merge)
- **Evidence:** COR-03, COR-14.
- **Components:** `src/store.rs`, `src/matching.rs`, `src/web/devices.rs`, drawer and review UI.
- **Acceptance:** automatic recognition never copies `trusted`; a recognised newcomer still raises a notifying event ("Sam's phone came back with a new address; check it's really it"); hostname alone is not enough to auto-match; merge shows a preview of what moves; merge can be undone; a wrongly merged entry can be split; "not the same device" is remembered permanently; identity history is kept.
- **Done:** `MergeRecord` keeps the earlier entry, the merged one as it was, and what moved, for the last 50 merges; `undo_merge` restores both and marks them as different; `confirm_merge` restores trust; `merge_preview` (API `GET /api/devices/{id}/merge-preview?other=`); the toast after a merge has Undo; `nattowok merge X --undo/--confirm`.
- **Limitations:** MAC, IP and hostname are never authentication; the UI says "probably". Undo keeps label edits made after the merge only on the remaining entry. Merges older than a week aren't shown in the drawer (the CLI can still undo the last 50).

### B-013 Secure phone and remote access
- **Priority:** P1 · **Status:** done (awaiting commit) · **Verified:** unit tests (`pairing.rs`, `web.rs`), Playwright run of the whole flow (owner makes a view-only code, phone is redirected to /pair, wrong code refused, pairs, sees a read-only dashboard, POST refused with 403, code can't be reused, owner removes it, phone is sent back to /pair)
- **Evidence:** SEC-01, SEC-08, SEC-09, UX-14.
- **Components:** `src/pairing.rs`, `src/web.rs` guard, `src/web/phone.rs`, `web/pair.html`, `web/js/pair.js`, `web/js/events.js`, CLI `phone`/`pair`/`paired`.
- **Acceptance:** 8-character codes from an unambiguous alphabet, one use, 10 minutes, 5 attempts per code and 10 failures per 10 minutes overall; QR carries the code in the URL fragment (never sent to the server or logged); sessions in `HttpOnly; SameSite=Strict` cookies with a per-session CSRF token; 30 days idle, 180 days at most; list, rename-on-pair, revoke one or all; view-only and can-change roles; phone access, alerts and the background service stay owner-only; stored as SHA-256 hashes; phone access pauses on other networks; plain-HTTP warning on the pairing page and in the phone menu.
- **Limitations:** no HTTPS for the LAN listener yet (B-014); the `--listen` remote mode uses the same pairing.

### B-014 Optional HTTPS and reverse-proxy support
- **Priority:** P2 · **Status:** not started
- **Acceptance:** self-signed certificate with a fingerprint shown at pairing time, or a user-supplied certificate; documented reverse-proxy setup with `X-Forwarded-*` handled only when explicitly configured.
- **Limitations:** browsers will warn on a self-signed certificate; that trade-off needs to be explained.

### B-015 Persistence safety and concurrency
- **Priority:** P1 · **Status:** done · **Verified:** unit tests (`files.rs`: 8 threads × 25 locked increments = 200; corrupt file quarantined), `store`/`settings` tests
- **Evidence:** COR-06, COR-09, COR-10, SEC-04, SEC-05, UX-18.
- **Components:** `src/files.rs`, every module that writes data.
- **Decision:** keep JSON for now. See [architecture.md](architecture.md#persistence). SQLite would add a C dependency to a single-binary tool for data that is small (one inventory per network) and is read whole on every view; the real problems were atomicity, locking and recovery, which are fixed. Revisit when history (B-040) needs range queries.
- **Acceptance:** atomic private writes; cross-process lock around every read-modify-write (inventory, settings, pairing, speed history); corrupt files renamed to `*.corrupt-DATE` and reported in the dashboard; load errors other than corruption are surfaced, never replaced by defaults and overwritten.

### B-016 Backup, restore, export and full deletion
- **Priority:** P2 · **Status:** done (`src/backup.rs`; backup and restore are command line only) · **Verified:** round trip, hostile and damaged archives, deletion leaves unknown files alone
- **Acceptance:** `nattowok backup`/`restore` (one archive), "delete everything" in settings and CLI, room checks already have their own delete.

### B-017 Untrusted network input hardening
- **Priority:** P1 · **Status:** done (signed list snapshots not done; see SEC-13)
- **Evidence:** SEC-06, SEC-07, SEC-02, SEC-11, SEC-13.
- **Acceptance:** control characters stripped from device strings before storage and terminal output; length caps on every advertised string; `notify-send` called with `--` and escaped markup, and a timeout; webhook URLs limited to http(s), no CR/LF, response body not echoed (LAN/loopback targets stay allowed: alert settings are owner-only and a local Home Assistant is the main use); CSV and Markdown exports escaped; list downloads refuse cross-host redirects and downgrades.
- **Verification:** regression tests with hostile fixtures.

### B-018 Job management
- **Priority:** P1 · **Status:** planned
- **Evidence:** COR-11, SEC-12.
- **Acceptance:** each job has an id, state (queued/running/done/failed/cancelled), progress and error; a panic marks the job failed instead of "running" forever; scans can be cancelled without recording anything; conflicting jobs (scan vs. speed test) don't run together.

### B-019 Scan correctness
- **Priority:** P1 · **Status:** done · **Verified:** unit tests listed in [audit.md](audit.md) for COR-01, COR-02, COR-04, COR-05
- **Evidence:** COR-01, COR-02, COR-04, COR-05.
- **Acceptance:** a scan of another subnet or without ports isn't recorded as a full scan of the home network; a failed ARP read doesn't change identities; "new security issue" only for issues never seen on that device; ADB and TR-069 ports are in the quick port list; deep-scan ports don't produce false "fixed" events.
- **Done:** `ScanScope` (ports checked, hardware addresses read, own network) on every report; `known_findings` memory; `finding_checked` decides when an absence means fixed; quick ports cover every rule.
- **Limitations:** `scan::run` still has no seam for injecting probe results, so the scope detection itself (ARP empty, own subnet) is covered by reading, not by a test. A deep-scan port that really closed shows until the next deep scan.

### B-020 Security regression tests
- **Priority:** P1 · **Status:** partly · **Verified:** tests listed per item
- **Done:** private address not "fine"; RTSP not a confirmed camera; unpaired API refused; viewer can't change; revoked session refused; Host header checks; security headers; secrets never echoed; corrupt files quarantined; concurrent writers.
- **Also done:** trust not transferred by automatic matches (B-012); partial scans don't fix or renew issues (B-019).
- **Remaining:** hostile HTML in device names rendered safely (browser test), unsafe webhook URLs and oversized responses (B-017).

### B-021 CI/CD
- **Priority:** P1 · **Status:** won't do automatically, by the owner's decision
- **Reason:** the repository owner asked not to use GitHub Actions (no credits). `scripts/check.sh` runs the same checks locally: formatting, translation build and check, clippy for both feature sets, tests.
- **Remaining, without Actions:** add `cargo audit`/`cargo deny` and a secret scan to `scripts/check.sh` when installed; document a release checklist (checksums, SBOM with `cargo cyclonedx`). A manual-only workflow can be added later if the owner wants it.

---

## Phase 2: core experience

### B-030 Scan seam for tests and demo mode
- **Priority:** P2 · **Status:** done (`ScanOptions::demo`, `src/demo.rs`, `nattowok demo`); a timing benchmark on it is still to do (B-002)
- **Acceptance:** scan results can come from a fixture (`--demo`), clearly labelled "Demo data" everywhere, so the whole app can be explored and browser-tested without a real network.

### B-031 Overview page
- **Priority:** P2 · **Status:** done (`web/js/overview.js`, the first tab)
- **Acceptance:** answers: is the network working, is the internet working, what's connected, what changed, what needs attention, what to do next; every figure shows its age.

### B-032 Dashboard reliability: polling, focus, freshness
- **Priority:** P1 · **Status:** done (building the answer is still whole-state work on the server, see COR-20)
- **Evidence:** UX-01, UX-02, UX-06, UX-07.
- **Acceptance:** polling recovers after errors and restarts, with a visible "reconnecting" state; renders keep focus and open sections; stale data labelled on every tab; lighter state endpoint.

### B-033 Accessibility to WCAG 2.2 AA
- **Priority:** P2 · **Status:** done (menus, names, landmarks, chart values without a mouse, and an axe pass on every tab, both themes and phone size); not tried with real screen reader users
- **Evidence:** UX-04, UX-05, UX-10, UX-11, UX-12, UX-28.
- **Acceptance:** all controls keyboard-reachable; drawer is a modal dialog with focus trap and return; menus follow the menu-button pattern; no status by colour alone; axe reports no serious violations on every tab.

### B-034 Safer bulk actions
- **Priority:** P2 · **Status:** done · **Evidence:** UX-09
- **Acceptance:** marking several devices as yours starts from an empty list, changes only the ticked ones and can be undone; forget and merge confirm and offer undo.

### B-035 Settings page and onboarding
- **Priority:** P2 · **Status:** done (Settings page; getting-started checklist on Overview) · **Evidence:** UX-17
- **Acceptance:** a settings view (not hidden under the bell) and a first-run guide covering network, permissions, first scan, recognising devices, monitoring, notifications, privacy and phone pairing.

### B-036 Honest wording everywhere
- **Priority:** P1 · **Status:** done · **Evidence:** UX-03, UX-27, UX-21
- **Acceptance:** no "Looking good"/"nothing open" without the coverage behind it; privacy claims match what the app does.

### B-037 Shorter paths: fix, confirm, find
- **Priority:** P2 · **Status:** done · **Evidence:** UX-29 to UX-32
- **Acceptance:** a fix can be confirmed from its warning; setup steps are done where they're listed; the first scan shows devices as they answer; the change history can be searched.

### B-038 Lasting errors, long lists, scripts
- **Priority:** P2 · **Status:** done · **Evidence:** UX-08, UX-13, UX-23, COR-22
- **Acceptance:** an error can be read at any speed and says what to do; hundreds of old devices don't bury the current ones; `--json` output always parses and exit codes are documented.

### B-039 UX review of every screen
- **Priority:** P1 · **Status:** done · **Evidence:** [ux-review.md](ux-review.md), R-01 to R-38 and V-01 to V-25
- **Acceptance:** one definition per device state, used everywhere; accepted is never shown as fixed; the main journeys work on a phone and by keyboard. The two open proposals about the score were decided; see B-044.

### B-040 History and incidents
- **Priority:** P2 · **Status:** not started
- **Acceptance:** latency, loss, DNS and speed history with 1h/24h/7d/30d views; monitoring gaps distinguished from outages; correlated incidents (many devices at once, DNS-only failures, evening congestion) with acknowledge and resolve.

### B-041 Topology
- **Priority:** P2 · **Status:** not started
- **Acceptance:** a simplified map that shows only known relationships (gateway, router, this computer, devices) and marks attachment points as unknown unless a router integration or LLDP says otherwise.

### B-042 Packaging
- **Priority:** P2 · **Status:** not started · **Evidence:** UX-19, UX-26
- **Acceptance:** documented install per OS; checksums for release files; Docker image with host networking documented. Signing, notarisation and store publishing need the owner's certificates and accounts and will not be claimed.

### B-043 Localisation structure
- **Priority:** P2 · **Status:** partly · **Evidence:** UX-15, UX-16
- **Done:** all new text translated into the four languages (AI-written, not reviewed by native speakers); a page loads only its language.
- **Acceptance:** plural forms; locale formatting of numbers and dates everywhere; a checker that fails on dashboard text without a row.

---

## Phase 3 and 4: advanced and ecosystem

Not started. Listed so they aren't forgotten; each needs its own design before code.

| ID | Item | Notes |
|---|---|---|
| B-060 | IPv6 discovery (neighbour table, NDP, mDNS AAAA) | No address-space brute force |
| B-061 | Fingerprint database with provenance and fixtures | Replace inline rules gradually; local overrides |
| B-062 | Router integrations (OpenWrt, OPNsense, UniFi, Pi-hole) | Read-only; capability matrix |
| B-063 | Version-aware vulnerability checks | Only claim a CVE with model *and* version evidence (COR-13) |
| B-064 | Wi-Fi floor-plan survey | Measured vs. interpolated clearly marked |
| B-065 | Bandwidth via router/SNMP counters | Never claims to see switched traffic |
| B-066 | Agents and multi-site | After the core is reliable |
| B-067 | Home Assistant / MQTT | Opt-in, redacted |
| B-068 | Versioned API with OpenAPI | After the API settles |

### B-044 Health score rules and network names
- **Priority:** P1 · **Status:** done · **Evidence:** [scoring.md](scoring.md), V-23, COR-12
- **Acceptance:** the owner's eight scoring decisions each have a test; the score, its lines and what's left to do are the same in the dashboard, command line, JSON and Markdown; a network keeps its name.

### B-045 Findings from the release assessment
- **Priority:** P1 · **Status:** open · **Evidence:** [release-readiness.md](release-readiness.md), RR-01 to RR-18
- **Acceptance:** no P1 left on a platform before it's released there. Done: RR-04 (licenses), RR-06 (Quit), RR-17. RR-01 (Windows background service) is changed but not tried on real Windows.
