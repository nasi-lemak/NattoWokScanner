# NattoWok Scanner: engine audit (correctness, reliability, performance)

Scope: the discovery engine, persistence, identity matching, diagnostics, security scoring, web job handling and the CLI. This was a read-only audit. Nothing in the repository was modified. The tests were built with `CARGO_TARGET_DIR` pointing at the scratchpad, so `target/` was not touched either.

**Baseline.** Line numbers refer to commit `f57b718` (HEAD). While the audit ran, something else was editing the working tree (`room.rs`, `settings.rs`, `main.rs`, `web.rs`, `web/jobs.rs`, `cli/*`, plus a new untracked `src/files.rs`). None of the files cited below changed in a way that affects these findings. The working-tree `cargo test` gave **128 passed and 1 failed**. The failure is `room::tests::headlines_never_call_a_room_safe` at `src/room.rs:906`, which is inside the in-progress, uncommitted room.rs rewrite and outside this scope.

**Priority key.** P0 critical · P1 high · P2 medium · P3 low. "Suspected" means the code path is confirmed but the real-world effect depends on OS or device behaviour that I could not observe here.

---

## Summary

| ID | P | Title |
|---|---|---|
| COR-01 | P1 | Partial scans (`--target`, `--no-ports`) are recorded as full scans: mass "went offline" events, false "Fixed" events, and `--target` of another subnet is filed into the home inventory |
| COR-02 | P1 | A failed ARP-table read still records the scan: every device changes identity (`mac:` → `ip:`), so "New device" storms and inventory pollution follow |
| COR-03 | P1 | Auto-recognition on a hostname match silently transfers `trusted`, the name and history to a new MAC, and suppresses the "New device" alert (spoofable) |
| COR-04 | P1 | "New security issue" re-fires whenever a finding was absent for one scan (device offline, port timeout, UPnP/Wi-Fi read failure), causing repeat alerts every auto-scan |
| COR-05 | P1 | ADB (5555) and TR-069 (7547) rules can never fire in a normal scan, and deep-scan results are overwritten by the next scan, causing false "Fixed" events |
| COR-06 | P1 | Silent reset to defaults on any load error, followed by an overwrite; speed-test history and coverage files are written non-atomically (data loss) |
| COR-07 | P2 | A single missed scan marks a device offline and splits its presence session (no hysteresis) |
| COR-08 | P2 | Stale ARP/neighbour entries count as "online" (suspected effect: departed devices shown home for minutes) |
| COR-09 | P2 | Lost updates: `record_scan` runs outside the dashboard lock; fixed temporary-file names are shared between processes; mtime-based refresh |
| COR-10 | P2 | A corrupted inventory stops the dashboard from starting; `watch` exits on the first save error |
| COR-11 | P2 | A panic in a background job leaves it "running" forever; one panic under a lock poisons the whole dashboard; jobs cannot be cancelled |
| COR-12 | P2 | The health score is blind to coverage (no ports scanned or UPnP unreadable gives 100) and dismissing raises the score to 100 |
| COR-13 | P2 | KEV/CVE findings match on model name with no version evidence, so the penalty is permanent and updating firmware cannot clear it |
| COR-14 | P2 | False merges: IP-derived or default model hostnames are not treated as generic, and MAC-NAT repeaters make identities swap between devices |
| COR-15 | P2 | "Opened port" events flap for devices whose ports sometimes time out (comparison is only against the previous snapshot) |
| COR-16 | P2 | An outage stays open, and keeps growing in reports, when monitoring is turned off or the app quits during it |
| COR-17 | P2 | Doctor reports "DNS is slow" when DNS is fast but a secondary server (often IPv6) fails |
| COR-18 | P2 | Speed test: if no latency sample under load succeeds, grade is A; dropped samples bias the grade toward A |
| COR-19 | P2 | Windows: `ping`, `netsh` and Wi-Fi parsing assume English output, so ping and Wi-Fi are lost on localized Windows |
| COR-20 | P2 | The `/api/state` poll (every 800 ms while busy) re-reads every network's inventory and rebuilds the view under the global mutex; no device retention |
| COR-21 | P2 | An mDNS reflector or sleep proxy makes one IP absorb other devices' names and services (suspected) |
| COR-22 | P3 | CLI `--json` output is not always JSON; `doctor` and `scan` exit 0 whatever the verdict |
| COR-23 | P3 | Ctrl+C is swallowed while a scan runs in `watch` or `live` (after the first iteration) |
| COR-24 | P3 | Port-only findings: severity comes from the port number (banner ignored) and from a kind guess that may have low confidence |
| COR-25 | P3 | Flaw model matching has no left word boundary and includes hostnames and banners in the text it searches |
| COR-26 | P3 | Outage and Doctor depend on reaching 1.1.1.1, 8.8.8.8 and 9.9.9.9; IPv6-only DNS is invisible; wake-from-sleep blips (suspected) |
| COR-27 | P3 | Doctor advice says "your router is reachable" when the router did not answer; router TCP-connect latency is blamed on Wi-Fi (suspected) |
| COR-28 | P3 | Upload Mbps counts bytes written to the socket, not bytes delivered (suspected overestimate on slow uplinks) |
| COR-29 | P3 | Scan cost on large ranges: one `ping` process per address, a 48-process cap, and roughly 21 s (/22) to 85 s (/20) of ping time for silent addresses |
| COR-30 | P3 | IPv4-only engine; `why` says "not on this network" for devices outside the narrowed /24; interface selection can pick a VPN (suspected) |
| COR-31 | P3 | `ping_available()` only checks that `ping` can be started, not that it works (for example, unprivileged containers) |
| COR-32 | P3 | Identification confidence percentages are not calibrated (a private MAC alone gives "Phone, 48%") |

---

## Findings

### COR-01 (P1): partial scans are recorded as full scans

**Files:**
- `src/main.rs:85-93` (HEAD): `scan --target/--no-ports` always calls `record_scan`.
- `src/main.rs:613-619`: `watch` does the same.
- `src/store.rs:237-251, 369-540`.
- `src/scan.rs:153-155`.

**Evidence:**
```rust
// store.rs:473
let offline: Vec<String> = self.online.difference(&now_online).cloned().collect();
for id in offline { ... EventKind::WentOffline ... }
// store.rs:500-508  "fixed" = any finding in the last report that is missing now, device still here
.filter(|f| !f.ignored && f.severity >= Low && !now_seen.contains(&f.id) && f.device_id.as_deref().is_none_or(|id| here.contains(id)))
```
`ScanReport` does not record what was scanned (range or ports on/off), and `apply_scan` treats every report as a complete census:

- `nattowok scan -t 192.168.1.5` marks every other device as "went offline". It ends their sessions, and the next full scan produces a wave of "is back online" events.
- `nattowok scan --no-ports` gives every device empty `open_ports`. Every port finding (Telnet, RDP, …) then appears as a `FindingFixed` event "Fixed: …", and the next full scan re-raises them as "New security issue" (see COR-04). It also overwrites `snapshot.open_ports` with `[]`, so the next scan skips its `NewOpenPort` comparison (`store.rs:439`).
- `--target 10.0.0.0/24` (another VLAN): the gateway is not in range, so `router_mac` is `None` (`store.rs:238`). `key_for` then returns the home router key from `info.gateway_mac`. The VLAN's devices are filed into the home inventory as new `ip:` devices, and every home device goes offline.

**Fix:**
- Add `ScanScope { range, ports: bool, arp_ok: bool, wifi_read: bool, upnp_read: bool }` to `ScanReport`.
- In `apply_scan`:
  - Mark offline only devices whose last IP is inside `scope.range`.
  - Skip `FindingFixed`/`NewOpenPort` for port findings when `!scope.ports`.
  - Keep the previous `open_ports` when ports were not scanned.
- Refuse to record (or store separately) a `--target` that does not contain this computer's own subnet, or key it by range.

**Verify:** Unit tests in `store.rs`:
- Apply a full scan, then a `--target` single-IP report: expect no `WentOffline` for out-of-range devices.
- Apply a `ports:false` report: expect no `FindingFixed`.
- Integration: `nattowok scan -t <other-subnet>`, then `nattowok networks` must not change the home inventory.

### COR-02 (P1): a failed ARP-table read still records the scan, and every device changes identity

**Files:**
- `src/scan.rs:140-146` (a note is all that happens).
- `src/scan.rs:248-250`.
- `src/model.rs:271-272`.

**Evidence:**
```rust
let arp = neighbors::read_table().await;
if arp.is_empty() { notes.push("Couldn't read the system's neighbor (ARP) table, ...".into()); }
...
let mut d = Device::new(ip, mac.clone());   // id = mac or "ip:<addr>"
```
If `/proc/net/arp` is unreadable, the `arp` binary is missing (minimal Linux images; `neighbors.rs:19-25` returns an empty map), the call times out, or the scan ran across a router, every non-gateway device gets `id = "ip:<addr>"`. `apply_scan` then:
- treats every MAC-keyed device as offline,
- creates new `ip:` entries, which produce `NewDevice` events and a notification,
- keeps those `ip:` entries forever (there is no pruning).

Later `ip:` entries may even auto-match (COR-03).

**Fix:** When `arp.is_empty()` but other devices answered, do not run identity-changing logic. Either refuse `record_scan` with a clear error, or record presence only for devices that can be matched to known MACs by IP and mark the report `arp_ok=false`. Also reuse the last known MAC for an IP when the ARP entry is missing in a single scan.

**Verify:** Mock `neighbors::read_table` to return empty (behind a test seam), then run `apply_scan`: expect no `NewDevice` and no `WentOffline` events.

### COR-03 (P1): auto-recognition transfers trust on a hostname match and suppresses the "New device" alert

**Files:**
- `src/store.rs:378-394` and `676-715` (`best_match`, `rekey`).
- `src/matching.rs:73-122`.
- The test `store.rs:972-995` asserts `d.trusted` after recognition.

**Evidence:**
```rust
let auto = score >= matching::AUTO && by_name && d.private_mac && k.snapshot.private_mac && runner_up < matching::SUGGEST;
...
if auto { self.rekey(&m.id, &d.id); recognised = Some(m); }   // moves the whole KnownDevice incl. `trusted`
```
The scores add up as follows:
- hostname match: 50
- same IP: 15
- same kind: 10
- both private MACs: 5

That totals 80, which is ≥ `AUTO` (75). The hostname is self-reported (DHCP option 12 / mDNS), so any device can claim it. A visitor's phone that uses a family member's naming pattern, or a deliberate impostor copying a trusted device's hostname with a random MAC, does three things:
- inherits `trusted` and the custom name,
- produces a "Recognized" event instead of `NewDevice`, so no notification (`notify.rs:13-14` only alerts on New*),
- removes the "unreviewed device" nudge.

`runner_up` only counts *offline* candidates, so a same-name device that is currently online does not block the merge.

**Fix:** On auto-recognition, carry over the name and history but **not** `trusted`. Require explicit re-confirmation, or keep trust but still emit a notifying event ("Kim's phone came back with a new address"). Also require at least one non-self-reported corroborator (same Bonjour model identifier plus same open-port set) before auto-applying.

**Verify:** Adjust `recognises_rotated_private_addresses` so it expects `!d.trusted`, or so it expects a notifying event kind. Add a test where an online device with the same hostname exists, expecting `auto == false`.

### COR-04 (P1): "New security issue" re-alerts after any one-scan absence

**Files:**
- `src/store.rs:496-531`.
- Notification path: `src/web/jobs.rs:24-30`, `src/notify.rs:13-31`, `src/alerts.rs:164-172`.

**Evidence:**
```rust
let previously_seen: BTreeSet<String> = self.last_report.as_ref().map(|r| r.all_findings()...).unwrap_or_default();
let new_serious = report.all_findings().filter(|f| !f.ignored && f.severity >= Medium && !previously_seen.contains(&f.id))
```
"Previously seen" covers only the immediately preceding report. Any of the following makes a finding vanish for one scan:
- a device with Telnet or RDP is off for one scan (COR-07),
- a port times out once,
- `upnp::exposure` returns `None` for one scan (router busy), so every `exposed-*` finding disappears,
- `wifi::read()` fails once (nmcli timeout), so `wifi-open`/`wifi-outdated` disappears.

The finding then comes back as "New security issue" and is pushed to the desktop and ntfy/Telegram/Discord on every automatic scan cycle where it flaps. Network-wide findings (`device_id: None`) also generate false "Fixed:" events (`is_none_or(...)` at `store.rs:508`).

**Fix:** Keep a persistent `known_findings: BTreeMap<id, first_seen/last_seen>` in `Inventory`. Alert only for ids never seen, or seen more than N days ago. Mark "fixed" only when the finding's evidence source was actually measured in this scan (ports scanned for that device, `exposure.is_some()`, `wifi.is_some()`).

**Verify:** In a store test, scan with a telnet device, then without the device, then with it again: expect exactly one `NewFinding` overall. Scan with `exposure: Some`, then `None`, then `Some`: expect zero `FindingFixed` and zero `NewFinding` on the third.

### COR-05 (P1): the ADB and TR-069 rules are dead in normal scans, and deep-scan results produce false "Fixed" events

**Files:**
- `src/probe.rs:142-146` (`QUICK_PORTS`).
- `src/security.rs:107-120`.
- `src/web/devices.rs:46-67`.

**Evidence:** `QUICK_PORTS` contains neither 5555 nor 7547, but `device_findings` raises High for 5555 (ADB) and Medium for 7547 (TR-069). Those rules can only trigger after a manual deep scan. The deep scan writes its 1,100-port result into `snapshot.open_ports` and `last_report`. The next regular scan replaces it with the 46-port result, so `apply_scan` emits "Fixed: … Android debugging (ADB) open" (`store.rs:500-511`) even though nothing changed.

**Fix:** Add 5555 and 7547 (and 2323, 11211) to `QUICK_PORTS`, or derive `QUICK_PORTS` from the set of ports any rule checks, enforced by a unit test. Store deep-scan results separately, with a timestamp, and union them into findings until a later deep scan contradicts them.

**Verify:** A test asserting that every port referenced by `device_findings` is in `QUICK_PORTS`. A store test: deep-scan ports, then a quick scan, expecting no `FindingFixed`.

### COR-06 (P1): data loss from silent defaults followed by overwrite, and non-atomic writes

**Files:**
- `src/outages.rs:131-133`: `Log::load` uses `.ok()...unwrap_or_default()`.
- `src/settings.rs:49-51` (HEAD): same pattern.
- `src/speedtest.rs:386-402`: `load_history` defaults to empty, and `save_result` uses plain `fs::write`.
- `src/coverage.rs:74-82`: same pattern as speedtest.
- `src/web/jobs.rs:61`: `Inventory::load(..).unwrap_or_default()` in `follow_network`, followed by `src/web/devices.rs:134-146`, where `trust_all`/`ignore_finding` save unconditionally.

**Evidence:**
```rust
// speedtest.rs:400
std::fs::write(root.join("speedtests.json"), serde_json::to_vec_pretty(&history)?)?;   // truncate+write, no tmp/rename
// jobs.rs:61
let inv = Inventory::load(&state.workspace.dir(&key)).unwrap_or_default();
```
- A crash or power cut during `speedtests.json` or `coverage.json` writes leaves truncated JSON. The next load silently returns `[]`, and the next save overwrites months of history.
- A settings parse failure (for example, a file written by a newer version with a new enum value) resets to defaults. Any later `settings.save` then deletes the alert targets and tokens.
- If the dashboard switches network while that network's `inventory.json` is unreadable (corrupt, or locked by antivirus on Windows), it installs an *empty* inventory. Pressing "Trust all" or dismissing a finding then saves the empty inventory over the real one.
- None of the writes call `fsync` (`store.rs:314-321`).

**Fix:**
- Route every data file through one helper that uses a unique temporary file, `sync_all`, then rename. The uncommitted `src/files.rs::write_private` in the working tree already does this; adopt it for inventory, settings, outages, speedtests and coverage.
- On a parse error, rename the bad file to `*.corrupt-<ts>` and surface an error. Never default-and-overwrite.
- In `follow_network`, propagate the error instead of `unwrap_or_default`.

**Verify:** Write a truncated `speedtests.json` and run `nattowok speed --history`. Expect an error and a preserved `.corrupt` file, not an empty history followed by an overwrite.

### COR-07 (P2): one missed scan means offline (no hysteresis)

**Files:** `src/store.rs:27-35, 424-426, 450, 473-480`.

**Evidence:** A device absent from a single report is removed from `online`. It gets `WentOffline`, its session is closed (`record_presence(..., continuous=false)` on return), and the next sighting adds "is back online". Phones in Wi-Fi power save and sleeping TVs or printers often miss one 15-minute scan. The result is a fragmented presence timeline, a wrong `home` view (`main.rs:834-864`), and false "fixed" logic for their findings. These events are not pushed as notifications (`notify::is_important`), but they fill the 2,000-event ring (`MAX_EVENTS`) and evict real history.

**Fix:** Track `missed_scans: u8` per `KnownDevice`. Emit `WentOffline` and close the session only after N consecutive misses (for example 2), or after T minutes, and back-date the session end to the last sighting.

**Verify:** In a store test, a device absent from one of three consecutive scans yields one session and no `WentOffline`.

### COR-08 (P2, suspected effect): stale neighbour entries count as online

**Files:** `src/neighbors.rs:34-45` (only flag `0x0` is excluded), `:48-59`, `:62-72`, and `src/scan.rs:149`.

**Evidence:** `ips.extend(arp.keys().filter(|ip| in_range.contains(ip)));` turns any ARP entry into a live device. On Linux, entries in the STALE, DELAY and PROBE states keep flag `0x2`. The table is read only about 3 s after the knock, while the kernel's unicast-probe cycle (about 5 s DELAY plus 3×1 s PROBE) is still running. macOS `arp -an` keeps entries for about 20 minutes, and Windows `arp -a` lists stale "dynamic" entries. A device that left a few minutes ago is therefore reported online with no latency.

**Fix:** Count a host as present only if it answered a probe, or if its ARP entry was confirmed after the probe. On Linux, read `ip -j neigh` (or netlink) and accept only REACHABLE, or re-read after the probe timeout. On macOS and Windows, require a response or a delete-and-re-probe. At minimum, mark ARP-only devices as `seen_via: Arp` and do not let them extend sessions.

**Verify:** On Linux, connect a phone, run a scan, turn its Wi-Fi off, and scan again within 60 s. The phone currently stays online, and must not.

### COR-09 (P2): lost updates between the CLI, the dashboard and the scanner

**Files:**
- `src/web/jobs.rs:13-15`: `record_scan` runs without holding `state.current`.
- `src/store.rs:237-251` and `314-321`: fixed temporary file `inventory.json.tmp`.
- `src/web.rs:143-158`: refresh is based on mtime.
- `src/settings.rs:53-65` (HEAD): fixed `settings.json.tmp`.
- `src/flaws.rs:219`.

**Evidence:**
- `record_scan` does Load, `apply_scan`, Save. A dashboard edit (rename, trust, dismiss) saved inside that window is overwritten. Several hundred milliseconds is plausible for large inventories.
- A CLI `label` or `watch` running at the same time as the service has the same race.
- Two processes saving at once both write the *same* `inventory.json.tmp` (truncate plus write). Interleaved content, or a rename of the other process's half-written file, can corrupt the file (which then triggers COR-10).
- `Current::refresh` compares mtimes. On 1–2 s granularity filesystems (HFS+, FAT/exFAT, some network shares), a CLI write in the same tick is missed, and the next dashboard save overwrites it.

**Fix:** Advisory file lock (`fs2`/`fd-lock`) around load-modify-save, unique temp names (see `files.rs`), and run `record_scan` while holding `state.current` (or re-apply user edits through a merge). Compare a content hash or size+mtime, or a monotonically increasing `revision` field in the file.

**Verify:** A stress test with two threads: one loops `Inventory::update` and save, the other loops `record_scan`. Assert that no labels are lost and the file always parses.

### COR-10 (P2): a corrupt inventory stops the dashboard; `watch` dies on a save error

**Files:**
- `src/web.rs:511`: `workspace.load_current(...)?` makes `serve` return an error.
- `src/store.rs:304-311`.
- `src/main.rs:619` (HEAD): `workspace.record_scan(&mut report)?` inside the `watch` loop.

**Evidence:** `serde_json::from_str(&text).with_context(|| "... is corrupted")` propagates up, so the app and the service refuse to start with no recovery path. Inside `watch`, scan errors are logged and the loop continues, but a single save error (disk full, antivirus lock) ends the long-running watcher with exit code 1.

**Fix:** Quarantine the corrupt file and start empty with a visible banner, or load a `.bak` copy kept on each successful save. In `watch`, log save errors and continue.

**Verify:** Put `{` in `inventory.json` and run `nattowok`. The dashboard must start and show the warning.

### COR-11 (P2): job lifecycle (panics, poisoning, no cancellation, no mutual exclusion)

**Files:**
- `src/web/jobs.rs:7-33, 108-122, 286-301, 314-331`.
- `src/web.rs:426-449`.
- `src/web/devices.rs:46-67`.

**Evidence:**
- `begin()` sets `running=true`, and `finish()` is the only place that clears it, so it only happens if the spawned future returns. A panic anywhere in `scan::run`, `record_scan` or `apply_scan` aborts the task. The job then stays "running" forever, `begin` returns 409 for every later scan, and `auto_scan_loop` silently stops scanning (`let _ = spawn_scan(...)`, `jobs.rs:98`).
- All state uses `std::sync::Mutex` with `.lock().unwrap()`. A panic while `current` is held poisons it, and every later request panics.
- There is no cancel endpoint, and a running scan or speed test cannot be stopped.
- `deep_scan` (1,100 ports, semaphore 256) and `why` are not guarded by any job and can overlap with a full scan, which has already sized its socket budget from the fd limit (`scan.rs:84-86`).

**Fix:** Run the job body in `tokio::spawn`, `.await` the `JoinHandle` in a supervisor, and call `finish` with an error on `JoinError` (panic). Alternatively use a drop-guard that calls `finish`. Use `parking_lot::Mutex` (no poisoning) or `lock().unwrap_or_else(PoisonError::into_inner)`. Add a `CancellationToken` per job and `DELETE /api/scan`. Route deep scans through a job slot or a shared global socket semaphore.

**Verify:** Inject a panic through a test hook in `scan::run`. `/api/state` must show `running:false` with an error, and the next `/api/scan` must return 202.

### COR-12 (P2): health score ignores coverage, and dismissing raises it

**Files:**
- `src/security.rs:376-379`, and its test `score_ignores_dismissed` at `:517-523`.
- `src/store.rs:542-547`.

**Evidence:**
```rust
let penalty: u32 = findings.filter(|f| !f.ignored).map(|f| f.severity.penalty()).sum();
100u32.saturating_sub(penalty) as u8
```
- `--no-ports`, UPnP not answering (`exposure: None`), Wi-Fi unreadable, or zero devices found all give no findings, so the score is 100.
- Dismissing every finding gives 100, which the test enforces.
- Info-level findings such as "N devices you haven't reviewed" carry a penalty of 0.

**Fix:** Report `score` plus `coverage` (ports scanned, UPnP read, Wi-Fi read, % hosts probed), and cap the score (or show "incomplete") when coverage is partial. Show "accepted risk" separately from "fixed", for example `score_raw` versus `score_after_accepted`.

**Verify:** A unit test asserting that a `ports:false` report does not yield `health_score == 100` without an "incomplete" flag.

### COR-13 (P2): KEV matching without version evidence gives a permanent penalty

**Files:** `src/flaws.rs:238-271, 286-346`.

**Evidence:** A model-name match produces a Medium finding, or High when the model is end-of-life, with id `flaw:<device>`. Firmware is never checked, so updating the device cannot clear it. It stays −8 or −20 forever unless dismissed, and dismissing hides future, different CVEs too because the id is per device, not per CVE. Brand-wide matches add Low for every Hikvision or Dahua camera (`BRANDS` `"*"`).

**Fix:** Use the id `flaw:<device>:<cve-set-hash>` so new CVEs re-surface after a dismissal. Present version-less matches as advisories with a smaller penalty (or none), and use firmware strings when UPnP or banners expose them (`UpnpInfo` has no firmware field yet).

**Verify:** A unit test: dismiss a flaw, add a new CVE to the catalog, and the finding must re-appear.

### COR-14 (P2): false merges and identity swaps

**Files:**
- `src/matching.rs:16-54` (the `GENERIC` list), `:76-79`.
- `src/scan.rs:243-254`.

**Evidence:**
- `distinctive()` rejects only exact generic names. Router-generated rDNS names such as `PC-192-168-1-23` (normalized to `pc192168123`) and default model names such as `Galaxy-A54-5G` or `iPhone-15` pass. Two different devices that hold the same lease in turn get "same network name" (+50) plus "same IP" (+15), which can auto-merge with COR-03 or be suggested as a merge.
- `used_ids`: when several IPs share one MAC (MAC-NAT Wi-Fi repeaters, proxy-ARP), the lowest IP takes `id = MAC` and the rest become `ip:<addr>`. After any DHCP reshuffle the MAC id moves to a different physical device, and the name, trust and history follow it.

**Fix:** Treat names that embed the device's IP or MAC digits as non-distinctive. Down-weight names that match `^(iphone|galaxy|pixel|macbook)[-\w]*$`. When a MAC appears at more than one IP in a scan, use `mac+hostname` (or `ip:`) for *all* of them and flag "behind a repeater".

**Verify:** Unit tests: `similarity` for two devices named `PC-192-168-1-23` must not set `by_name`. A scan with duplicate MACs must give stable ids across an IP swap.

### COR-15 (P2): "opened port" flapping

**Files:** `src/store.rs:437-447`.

**Evidence:** `before` is the previous snapshot only. Ports that time out intermittently (8008/8009 on sleeping Chromecasts, 5000 on busy NAS units) disappear for one scan and come back, producing `NewOpenPort`, which is an "important" notification (`notify.rs:13-14`).

**Fix:** Compare against the union of ports seen in the last N scans, or in the last 7 days. Keep `port_history` on `KnownDevice`.

**Verify:** A store test with port sets {80,8009} → {80} → {80,8009}: expect no `NewOpenPort` on the third scan.

### COR-16 (P2): open outage left open

**Files:** `src/outages.rs:109-111, 233-261, 438-443`.

**Evidence:** When `enabled()` turns false (the user switches the log off) or the process exits during an outage, nothing closes the open `Outage`. `summarize` uses `o.ended.unwrap_or(now)`, so `nattowok outages` and the provider report show "still down" and a growing duration. `down_secs` can exceed `watched_secs`, so uptime is clamped to 0%. It is closed only once monitoring resumes more than 3 minutes later (`checked()` gap logic).

**Fix:** When `enabled()` flips to false, call `log.offline()` and save. In `summarize`, cap an open outage's end at the last watched window's `to` when that is older than `MAX_GAP`.

**Verify:** A unit test: open an outage, then summarize 1 h later with no further checks. The duration must be ≤ last check − start.

### COR-17 (P2): Doctor's "DNS slow" verdict ignores which server failed

**Files:** `src/doctor.rs:443-447`.

**Evidence:**
```rust
let failures: u32 = configured.iter().map(|d| d.failures).sum();
dc.detail = format!("{} answers in about {ms} ms.", cur.label);
if ms > 150.0 || failures > 1 { dc.status = Status::Warn; dc.detail.push_str(" That's slow, ...") }
```
With a fast primary and a failing secondary (commonly an IPv6 resolver with no IPv6 route, since `dns_servers` includes v6 at `doctor.rs:282-293`), the verdict reads "answers in about 8 ms. That's slow".

**Fix:** Judge the server that is actually used (`cur`). Report failing secondaries as their own message ("2nd DNS server X doesn't answer").

**Verify:** A unit test of the verdict builder: configured `[fast ok, v6 5 failures]` must give Pass or a distinct warning, not "slow".

### COR-18 (P2): speed-test bufferbloat grade defaults to A

**Files:** `src/speedtest.rs:224-235, 282-286, 323-324, 364`.

**Evidence:** `median(vec![])` returns `0.0`. If every loaded RTT probe times out (exactly what severe bufferbloat causes: 2 s SYN timeouts are dropped, `(state != Silent).then_some(..)`), `loaded_ms = 0`, so the increase is 0 and the grade is **A**. Partial loss has the same bias: the worst samples are discarded rather than counted.

**Fix:** Count timeouts as samples of `timeout` ms (or report loss under load). If fewer than k samples succeed, the grade is F or "unknown", never A.

**Verify:** A unit test with `judge` taking loaded samples `[]` must not return A. Simulate with `tc qdisc netem delay 2500ms` during the load phase.

### COR-19 (P2): Windows localization breaks ping and Wi-Fi parsing

**Files:**
- `src/probe.rs:135-139` (matches `time=`/`time<` only).
- `src/wifi.rs:336-383` (`"State"`, `"Signal"`, `"Channel"`, `"connected"`, `"Authentication"`).
- `src/netinfo.rs:86` (`"Wi-Fi"` friendly name).

**Evidence:** German Windows prints `Zeit=3ms` and `Status : Verbunden`. On non-English Windows, `system_ping` returns `None` for every reply, so devices that only answer ping are missed (no warning, because `ping_available()` is still true). `parse_netsh_interfaces` never sees "connected", so there is no Wi-Fi info, no Wi-Fi findings, and coverage fails with "couldn't read the Wi-Fi signal".

**Fix:** For ping, use the RTT from `IcmpSendEcho2` (iphlpapi) on Windows, or parse a number followed by `ms` and rely on the exit code. For Wi-Fi, use the `WlanQueryInterface` API (`windows` crate). If shelling out is kept, run `chcp 437` or parse positionally.

**Verify:** Add fixture tests with German and French `ping` and `netsh` output.

### COR-20 (P2): dashboard poll cost and unbounded retention

**Files:**
- `src/web.rs:372-424`: `/api/state` holds the `current` mutex.
- `src/store.rs:274-296`: `networks()` loads **every** `networks/*/inventory.json`.
- `web/js/core.js:161`: polls every 800 ms while busy, 20 s otherwise.
- `src/store.rs:16-19`: there is no device cap.

**Evidence:** Each poll does all of the following while every other handler waits:
- parses every network's inventory to count them,
- clones and recomputes `current_view()`, including KEV matching per device,
- loads speed history, coverage, outages and update status from disk.

Devices are never pruned: privacy-MAC rotation (Android per-connection, iOS rotating mode) and guests add `KnownDevice` entries forever, each with up to 1,500 sessions. Every scan rewrites the whole pretty-printed JSON.

**Fix:**
- Cache the network list (or store counts in a small index file).
- Compute `current_view` once per inventory revision.
- Release the lock before disk I/O.
- Add retention: drop never-labelled, untrusted devices not seen for 90 days, and compact their sessions.

**Verify:** A benchmark of `/api/state` with 2,000 devices and 10 networks; expect it under 20 ms and with no I/O when unchanged.

### COR-21 (P2, suspected): mDNS reflectors and sleep proxies

**Files:** `src/mdns.rs:161`.

**Evidence:** `let host = hosts.entry(*from.ip()).or_default();` attributes every record in a response to the packet's source IP. With an Avahi reflector, UniFi "mDNS", a mesh mDNS repeater, or an Apple Bonjour Sleep Proxy answering for a sleeping Mac, one IP (the router or Apple TV) collects other devices' hostnames, services and TXT. The result is wrong `kind` and `name`, and wrong matching inputs.

**Fix:** Attribute records using the A records in the same response (map hostname to IPv4), and fall back to the source IP only when no A record is present.

**Verify:** A fixture with an mDNS response from 192.168.1.1 carrying `A kims-mbp.local → 192.168.1.40`: the services must land on .40.

### COR-22 (P3): CLI JSON purity and exit codes

**Files:** `src/main.rs` (HEAD):
- `:101-106`: `devices --json` prints "No devices yet…" to stdout and exits 0.
- `:174-191`: `plan --schedule N --json` prints prose before the JSON.
- `:197-201`: `plan --json` with no plan set prints prose.
- `:320-392`: the `outages on|off|watch` actions ignore `--json`.
- `:30-33`: every failure exits 1.
- `:114-151`: `doctor` exits 0 even when the status is Fail.

**Fix:** In `--json` mode always emit JSON, including `{"error": …}`, and send prose to stderr. Exit codes: 0 ok, 1 error, 2 for a doctor or why Warn/Fail and for a scan with high findings (document it).

**Verify:** `nattowok devices --json | jq .` on an empty data directory must succeed.

### COR-23 (P3): Ctrl+C is ignored during scans in `watch` and `live`

**Files:** `src/main.rs:599-602, 647-650` (HEAD).

**Evidence:** `tokio::signal::ctrl_c()` is only polled during the sleep. After the first call, tokio has replaced the default SIGINT handler for the rest of the process, and a new listener does not see signals delivered before it subscribed. A Ctrl+C pressed while `scan::run` is running is therefore swallowed, and the user must press again during the sleep.

**Fix:** Create one `ctrl_c` future (or a `tokio::sync::watch` fed by a signal task) at the start of the loop and `select!` on it around both the scan and the sleep.

**Verify:** Manual: start `nattowok watch --interval 30`, press Ctrl+C mid-scan on the second cycle; it should exit promptly.

### COR-24 (P3): port-only findings

**Files:** `src/security.rs:31-120, 127-146`.

**Evidence:**
- A TCP connect to 23 is reported as "has Telnet open" (High) without using the banner that `describe_ports` already fetched (`probe.rs:261-271`).
- Port 445 findings depend on `d.kind`, which may come from a 48%-confidence guess (COR-32), so a misclassified PC gets "shares files over SMB" and a misclassified TV does not.
- RDP and VNC on a computer are always Medium, even for intended use.

**Fix:** Require protocol confirmation (a Telnet IAC negotiation byte, an RDP X.224 reply), and lower severity when only the port is known. Use `kind_override` or confidence ≥ 60 for kind-gated rules.

**Verify:** Fixture tests with a non-telnet service on 23 (for example, an HTTP banner) must give no High finding.

### COR-25 (P3): flaw model matching boundaries

**Files:** `src/flaws.rs:232-234, 250-258`.

**Evidence:** `has_model` checks only the right boundary. The haystack is `norm(texts.join(" "))`, which strips spaces, so tokens can match across the hostname, model and banner (for example `...MAC9...` contains `AC9`). User-editable hostnames are included in the search.

**Fix:** Match on token boundaries per text (no concatenation), require a non-alphanumeric character or the start of the text on the left, and exclude hostnames.

**Verify:** A unit test: hostname `tenda-mac9f3` with model `AC1206` must give no `AC9` flaw.

### COR-26 (P3): outage and doctor reachability assumptions

**Files:**
- `src/outages.rs:34-35, 365-391`.
- `src/doctor.rs:115-119, 366-376`.

**Evidence:**
- "Internet up" means a TCP connect to 1.1.1.1, 8.8.8.8 or 9.9.9.9 on 443. On networks that block these resolvers (some corporate, school and national networks), every check is a "Provider" outage, and Doctor says "Your internet connection is down".
- `dns_ok` uses only IPv4 resolvers (`filter(IpAddr::is_ipv4)`), so a host with only IPv6 DNS can never detect DNS outages (`servers.is_empty()` returns true).
- Suspected: after waking from sleep, the interface can briefly keep its old IP and gateway before Wi-Fi re-associates. The two confirmations 5 s apart may not span this, giving a short false "Router" outage.

**Fix:**
- Add a fallback HTTPS GET to a captive-portal check (already implemented in `doctor::captive_portal`) and make the targets configurable.
- Include IPv6 resolvers when IPv6 is routable.
- After a detected gap, wait for the gateway's ARP entry to resolve or extend confirmation to about 30 s.

**Verify:** Block 1.1.1.1, 8.8.8.8 and 9.9.9.9 with nftables while the web works; expect a "targets blocked" message, not an outage.

### COR-27 (P3): Doctor wording and attribution

**Files:** `src/doctor.rs:322-344, 370-375`.

**Evidence:**
- The internet-failure advice always says "Your router is reachable but the internet isn't", even when the router check was `Skip` (no answer).
- Suspected: router latency is TCP connect time to the router's web UI, sampled 20 times at 100 ms. Consumer routers' slow userland or SYN rate limiting produces "loss" or more than 30 ms, which is then blamed on Wi-Fi (`wifi_advice`).

**Fix:** Branch the advice on `router.is_some()`. Prefer ICMP when available and fall back to TCP, and treat refused/reset as the RTT signal, not a full accept.

**Verify:** A unit test of the conclusion with router Skip and internet Fail: the advice must not claim the router is reachable.

### COR-28 (P3, suspected): upload overestimate

**Files:** `src/speedtest.rs:206-215`.

**Evidence:** `bytes.fetch_add(n)` runs after `write_all` into the TLS and TCP send buffer. Data still queued in the kernel send buffers when `stop` is set (up to several MB per stream × 4 streams) is counted as uploaded. Over a 5 s measured window on a slow uplink this can be material.

**Fix:** Measure using the server's acknowledgement (Cloudflare `__up` returns a body after receipt), or subtract `SO_SNDBUF` occupancy (`TIOCOUTQ`/`SIOCOUTQ`), or measure the per-request completion time of fixed-size bodies.

**Verify:** Shape the uplink to 5 Mbps with `tc` and compare the reported upload with the shaper rate.

### COR-29 (P3): cost of large ranges

**Files:** `src/scan.rs:93-125`, `src/probe.rs:114-132`, `src/netinfo.rs:14-16, 59-70, 92-98`.

**Evidence:** On a /16 the default range is narrowed to the /24 around this computer, with a note (`scan.rs:77-82`). `--target` allows up to /20 and rejects anything larger (`bail!` at `netinfo.rs:65-67`), which is good. Each address starts its own `ping` process with a 1 s minimum timeout, capped at 48 concurrent. Silent addresses cost about 1022/48 × 1 s ≈ 21 s on a /22 and about 85 s on a /20, plus 4,094 process spawns. The knock adds 10 TCP SYNs per address.

**Fix:** Use an unprivileged ICMP datagram socket (`socket2` `Type::DGRAM` + `Protocol::ICMPV4`, permitted on macOS and on Linux when `ping_group_range` allows it). Fall back to the process only if that fails. Probe ARP-first on the local L2 segment.

**Verify:** Time a /22 scan before and after the change.

### COR-30 (P3): IPv4-only engine; range narrowing; interface choice

**Files:**
- `src/scan.rs:169-172`.
- `src/mdns.rs` (IPv4 multicast only).
- `src/reach.rs:262-263, 108-116`.
- `src/netinfo.rs:18-35`.

**Evidence:**
- There is no NDP or IPv6 discovery, so IPv6-only devices are invisible and IPv6 DNS is ignored for rDNS.
- `reach::observe` uses `scan_range` (the narrowed /24) for `in_range`, so on a /16 network a device at another /24 gets "isn't on the network this computer is on now", which is wrong.
- Suspected: `pick_interface(None)` trusts `netdev::get_default_interface()`. With a full-tunnel VPN (utun/tun with a /32), it scans only itself. With an explicit `--interface` that is not the default, `gateway` may be `None`, so outages report `Local` forever and there is no router device.

**Fix:**
- Use `info.prefix` (the real subnet) for `in_range` and say "outside the scanned part".
- Skip point-to-point or /32 interfaces in auto-selection.
- Resolve the gateway for an explicit interface from the routing table.

**Verify:** A unit test of `observe` with `prefix=16` and a device in another /24: no "not on network" failure.

### COR-31 (P3): `ping_available` false positive

**Files:** `src/probe.rs:101-111`.

**Evidence:** `.status().is_ok()` is true whenever the binary can be started, including when every `ping` fails with "Operation not permitted" (containers, hardened distros). The "ping isn't available" note is then never shown and ping-only devices are silently missed.

**Fix:** Ping 127.0.0.1 once (or check the exit code and stderr) to decide availability.

**Verify:** In a container without `CAP_NET_RAW` and with `ping_group_range` `1 0`, the note must appear.

### COR-32 (P3): uncalibrated confidence

**Files:** `src/identify.rs:752-765`.

**Evidence:** `confidence = 100 - 1500/(top+15) - 35*second/top`. A private MAC alone (Phone 25, Tablet 10, Computer 10) gives "Phone, 48%" for any laptop with private Wi-Fi addressing (macOS 15 and Windows 11 default per-network randomization). The numbers are presented as percentages but are not probabilities.

**Fix:** Label confidence as Low, Medium or High, or calibrate against the anonymised export dataset. Do not let a single weak signal exceed "Low".

**Verify:** A unit test: private MAC only must give confidence below 40 or the "Low" bucket.

---

## Concurrency, timeouts and cancellation (overview)

- **Scan phases** (`scan.rs`):
  - knock and ping run concurrently per host, limited by `host_parallelism = clamp(sockets/10, 4, 96)` and a 48-process ping cap;
  - mDNS, SSDP and ONVIF listen for 3 s at the same time;
  - rDNS (32 concurrent, 700 ms per server), NetBIOS and mDNS names (1.5 s);
  - ports (semaphore `min(sockets, 512)`), with banners fetched without a cap per host (`describe_ports` uses `futures_join_all`).
  - `--timeout-ms` is clamped to 100–10,000 ms.
- **No cancellation anywhere.** CLI Ctrl+C kills the process (saves are rename-atomic, so the inventory is safe, but see COR-23). Web jobs cannot be cancelled (COR-11).
- **Process spawning:** `ping` (`kill_on_drop(true)`), `arp`, `nmcli`/`system_profiler`/`netsh` (10 s timeout, `wifi.rs:157-161`), `notify-send`/`osascript`/`powershell`, and `schtasks /Query` every 20 s on Windows (`jobs.rs:74`, `service.rs:217-219`). There is no `CREATE_NO_WINDOW` flag, so a console window may flash on Windows (suspected). `arp` (`neighbors.rs:19`) and `hostname` (`scan.rs:318`) have no timeout.

## Store semantics (direct answers)

- **Does one missed scan mark a device offline?** Yes (COR-07).
- **Do failed scans affect presence?** A failed scan (`Err`) does not: nothing is recorded (`jobs.rs:21`, `main.rs:645`). Partial or degraded scans do: `--target`, `--no-ports`, a failed ARP read, or a failed Wi-Fi or UPnP read are all recorded as complete (COR-01, COR-02, COR-04).
- **Notification storms:** desktop notifications are batched (at most 3 per scan, or 1 summary; `notify.rs:19-31`), and alerts go out once per summary. The storms are *repeats across scans*: COR-04, COR-15, and `NewDevice` for rotated or `ip:` identities (COR-02). `WentOffline` and `Returned` are not notified.
- **Atomic writes:** the inventory, settings, outages and flaws catalog use a fixed temporary file plus rename, with no fsync. Speed tests and coverage are not atomic (COR-06).
- **History retention:**

  | Item | Limit |
  |---|---|
  | events | 2,000 |
  | ip_history | 20 per device |
  | sessions | 1,500 per device |
  | scan_log | 5,000 |
  | outages | 90 days |
  | speed tests | 400 |
  | devices | unbounded (COR-20) |

## Trust transfer (direct answer)

`trusted` transfers automatically when auto-recognition rekeys a device (COR-03). It is also OR-ed on a manual merge (`store.rs:756`), which is expected because a person confirmed the merge. Possible-match suggestions do not transfer trust.

---

## Platform capability table

| Feature | Linux | macOS | Windows | Evidence |
|---|---|---|---|---|
| TCP knock / port scan | supported | supported | supported | `probe.rs:26-43` (tokio) |
| fd-limit raise | supported (to ≤8192) | supported (needed: the default is 256) | n/a (assumes 2048) | `scan.rs:42-62` |
| ICMP ping | supported (`ping -c1 -W <s>`); **degraded** without raw or ping-group permission (COR-31) | supported (`-W <ms>`) | **degraded** on non-English Windows (`time=` parse, COR-19) | `probe.rs:114-139` |
| Neighbour/ARP table | supported (`/proc/net/arp`, falls back to `arp -an`); stale entries count (COR-08) | supported (`arp -an`); about 20 min stale window | supported (`arp -a`); stale "dynamic" entries | `neighbors.rs:12-72` |
| mDNS / SSDP / ONVIF / NetBIOS | supported | supported | supported (suspected: firewall prompt or blocked unsolicited UDP replies) | `mdns.rs:98-106`, `ssdp.rs:34-37`, `onvif.rs:110-113` |
| IPv6 discovery | unavailable | unavailable | unavailable | IPv4-only throughout (COR-30) |
| Wi-Fi details (SSID, signal, channel, security, neighbours) | **degraded**: needs NetworkManager `nmcli`; signal from `/proc/net/wireless` (first interface only); unavailable with iwd or networkd alone | supported via `system_profiler`; SSID redacted without Location permission; **no BSSID** | **degraded**: `netsh` English-only parsing (COR-19) | `wifi.rs:164-184, 281-329, 336-383` |
| Wireless detection | name `wl*` or netdev type | netdev type only (suspected) | netdev type or friendly name "Wi-Fi" | `netinfo.rs:84-86` |
| Coverage walk | as Wi-Fi above | supported, but the mesh "sticky AP" advice is **unavailable** (no BSSID) | as Wi-Fi above | `coverage.rs:267-287`, `wifi.rs:322` |
| DNS server discovery | netdev, falls back to `/etc/resolv.conf` (often 127.0.0.53) | netdev, falls back to `/etc/resolv.conf` | netdev only | `netinfo.rs:37-58` |
| Own hostname | `/etc/hostname` | `hostname` command | `%COMPUTERNAME%` | `scan.rs:313-325` |
| Desktop notifications | `notify-send` (libnotify required) | `osascript` | PowerShell toast | `notify.rs:45-73` |
| Background service | systemd `--user` unit only (**unavailable** on non-systemd distros) | LaunchAgent (`launchctl`) | Scheduled Task (`schtasks`), queried every 20 s | `service.rs:132-221` |
| Speed test / outage log / Doctor | supported | supported | supported (Doctor router ping is degraded as ping above) | `speedtest.rs`, `outages.rs`, `doctor.rs` |
| Wake-on-LAN | supported | supported | supported | `wol.rs` |
| SIGPIPE handling | default restored | default restored | n/a | `main.rs:25-29` |

---

## Test coverage

What is covered (129 tests, including parsers and pure logic):
- parsers: ARP for all three OSes, ping, nmcli, system_profiler, netsh, `/proc/net/wireless`, DNS;
- `store` event generation for simple cases, rotation recognition, merge and not-same, presence sessions, kind override, the workspace router-swap case;
- security rules and score, KEV filtering and matching, outage log state machine and summary, Doctor conclusion and Wi-Fi verdict, `reach` conclusions, coverage advice, `matching` similarity.

Notable gaps:
- **No test of `scan::run` or of any network-facing flow**: no seam to inject probe, ARP, mDNS or ping results, so COR-01, COR-02 and COR-08 are untestable today.
- **No tests in `web/jobs.rs`, `web/devices.rs` or `main.rs`/`cli`**: job lifecycle, panic recovery, concurrent saves, JSON output purity and exit codes are untested.
- **No negative tests for `apply_scan` with partial scans**, flapping findings or ports, or one-scan absence (COR-04, COR-07, COR-15).
- **No tests for persistence failures**: corrupt or truncated files, concurrent writers, and the default-and-overwrite paths (COR-06, COR-09, COR-10).
- **`speedtest` has only grade and judge tests**: no test for empty or loss samples (COR-18) or byte accounting.
- **`outages::monitor`/`check` are untested**, including the enable/disable transition (COR-16). Only `classify` and the log logic are covered.
- **`doctor::run` verdict assembly is untested** (COR-17, COR-27), and **`mdns::discover` attribution is untested** (COR-21).
- **Localized-output fixtures are missing** for ping and netsh (COR-19).
- **No invariant test** that every port referenced by a rule is in `QUICK_PORTS` (COR-05).
- `store.rs` workspace tests write to a shared `temp_dir()` path keyed by PID. This is fine, but parallel test binaries could collide (minor).
