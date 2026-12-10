# NattoWokScanner security audit

- **Scope:** web dashboard (`src/web.rs`, `src/web/*.rs`), settings, alerts, notifications and persistence (`settings.rs`, `alerts.rs`, `notify.rs`, `routers.rs`, `store.rs` and the other data files), the network parsers (`http.rs`, `fetch.rs`, `upnp.rs`, `ssdp.rs`, `onvif.rs`, `mdns.rs`, `dns.rs`, `netbios.rs`, `probe.rs`, `wifi.rs`, `neighbors.rs`, `netinfo.rs`, `wol.rs`, `speedtest.rs`, `updates.rs`, `oui.rs`, `flaws.rs`), the frontend sinks (`web/js/*.js`), and every `unsafe` block and process spawn.
- **Baseline:** commit `f57b718`. All line numbers refer to HEAD. During the audit, someone else was changing the working tree without committing: `src/files.rs` is new, and `settings.rs`, `web.rs`, `web/jobs.rs`, `room.rs`, `main.rs`, `cli/*` and others are modified. The new `src/files.rs` (`write_private`: creates a uniquely named temp file with `create_new` and mode 0600, fsyncs, then renames) would partly fix SEC-04 and SEC-05. At audit time, `store.rs`, `coverage.rs`, `outages.rs`, `speedtest.rs`, `updates.rs` and HEAD `room.rs` still used plain `std::fs::write`.
- **Method:** I read the code by hand and grepped the frontend for every `innerHTML` template interpolation. I wrote no exploit code and modified no repository files.

## Summary

| ID | Pri | Title |
|----|-----|-------|
| SEC-01 | P1 | The phone key (and the `--listen` token) gives full admin API access over cleartext HTTP |
| SEC-02 | P2 | A webhook alert URL is an SSRF primitive (loopback/LAN, response echoed) with CRLF request injection in the plain-HTTP client |
| SEC-03 | P2 | No browser security headers: the dashboard can be framed (clickjacking), no CSP, nosniff or Referrer-Policy, and `/api` lacks `no-store` |
| SEC-04 | P2 | Data files and the data folder are world-readable (inventory, presence history, room checks, logs) |
| SEC-05 | P2 | Concurrent read-modify-write with shared temp names loses updates or corrupts files; a corrupt file is silently reset to empty or default |
| SEC-06 | P2 | Untrusted device and Wi-Fi strings reach the terminal (ANSI/OSC injection) and `notify-send` (option and markup injection) unsanitised |
| SEC-07 | P3 | Device-advertised strings have no length caps and are persisted forever |
| SEC-08 | P3 | Token and key comparisons are not constant-time |
| SEC-09 | P3 | Phone key and remote token go to stdout and service logs, and live in URLs |
| SEC-10 | P3 | Alert `describe()` leaks credentials embedded in a URL's userinfo to the dashboard |
| SEC-11 | P3 | CSV formula-injection guard is incomplete; Markdown export passes HTML and links through |
| SEC-12 | P3 | Expensive actions have no single-flight or cooldown; list updates leak memory on each refresh |
| SEC-13 | P3 | Downloaded lists: any https redirect is followed, there is no rollback protection, and versions are compared as strings |
| SEC-14 | P3 (hardening, suspected-safe) | Auth is keyed on the raw `/api/` path prefix (default-allow), and the Host parse is lenient |

---

## Findings

### SEC-01 · P1 · The phone key (and the `--listen` token) gives full admin API access over cleartext HTTP

**Files**
- `src/web.rs:311-343` (`guard`)
- `src/web.rs:451-490` (`router`: one route table for every listener)
- `src/web/phone.rs:17-27, 31-60, 91-107`
- `src/web/settings_api.rs:51-81` (`add_alert`, `remove_alert`, `test_alerts`)
- `src/web/jobs.rs:164-218` (`background_service`)
- `src/web.rs:514, 559` (remote mode)

**Evidence**
- `router(state, Access::Phone{..})` mounts exactly the same routes as the local listener. The guard only swaps which token is expected:
  ```rust
  Some(key) => PageAccess { token: key, require_key: true },
  ...
  if req.uri().path().starts_with("/api/") { ... token != Some(page.token.as_str()) ... }
  ```
- Anyone holding the phone key can therefore:
  - `POST /api/alerts`: add a webhook that sends every future "new device / new port / security issue" event to an internet host they control. This is persistent exfiltration.
  - `POST /api/alerts/test`: SSRF (see SEC-02).
  - `POST /api/phone {new_key:true}` or `{enabled:false}`: lock the owner and other phones out.
  - `POST /api/service {"action":"install"|"uninstall"}`: install or remove a login service on the PC.
  - `PATCH /api/settings`, `POST /api/update-lists` and `POST /api/speedtest`, which costs about 450 MB per test.
- The key travels in plain HTTP (`format!("http://{ip}:{port}/?key={key}")`, `phone.rs:26`) as a query string, then as the `x-nattowok-token` header on every request. Anyone who can see Wi-Fi traffic can read it: an open or guest network, an attacker who has the WPA2-PSK and captures the 4-way handshake, or a compromised AP.
- `--listen 0.0.0.0` (remote mode) sends the owner's main token the same way (`web.rs:559`).
- The UI hides the phone button on non-localhost hosts (`web/js/events.js:179`), but the API does not enforce that.
- Phone access is opt-in, and the UI warns "Anyone on your Wi-Fi with that link can use the dashboard". It does not say that this includes reconfiguring alerts, rotating the key, or installing services.

**Proposed fix**
1. Add a role to `PageAccess`, for example `enum Role { Owner, Phone }`. Reject owner-only routes for `Phone` with 403 in the guard, or in a separate `Router` merged only for `Access::Local`.
   - **Owner-only:** `/api/alerts*`, `/api/phone` (POST, and GET too, since it returns the key and QR), `/api/service`, `/api/settings`, `/api/update-lists`, `/api/update-check`, `/api/notify-test`, `/api/devices/{id}/merge`, `/api/trust-all`.
   - **Phone keeps:** `/api/state`, `/api/presence`, `/api/scan`, wake, rename/trust/notes and why. Decide whether deep-scan and speed tests stay; see SEC-12.
   - In remote mode, decide explicitly whether the single token is Owner. Preferably print a separate phone-role link as well.
2. Stop sending the key on every request:
   - Exchange `?key=` once for an `HttpOnly; SameSite=Strict; Path=/` session cookie, plus a per-session CSRF header value.
   - Redirect to `/` so the key leaves the address bar and history.
   - Expire sessions, for example after 30 days, and let the owner revoke them.
3. Document the cleartext exposure in the phone dialog. Optionally offer a self-signed TLS listener with the certificate fingerprint in the QR.

**How to verify**
- Add router tests modelled on `phone_access_needs_its_own_key_and_address`. With `Access::Phone` and the correct key:
  - `POST /api/alerts`, `POST /api/phone`, `POST /api/service` and `PATCH /api/settings` → 403.
  - `GET /api/state` and `POST /api/scan` → 200/202.
- Manual check: enable phone access, run `curl -H 'x-nattowok-token: <phonekey>' -H 'host: <lanip>:7878' -X POST http://<lanip>:7878/api/alerts -d '{"kind":"webhook","url":"http://x"}' -H 'content-type: application/json'`. It must be refused.

### SEC-02 · P2 · A webhook alert URL is an SSRF primitive with CRLF request injection

**Files**
- `src/alerts.rs:57-89` (`validate`)
- `src/alerts.rs:123-156` (`post`)
- `src/http.rs:47-68` (`request`)
- `src/web/settings_api.rs:73-81` (`test_alerts`)

**Evidence**
- The only check on a webhook URL is `u.starts_with("https://") || u.starts_with("http://")` (`alerts.rs:58`). Any host is accepted, including `127.0.0.1:<any port>`, `[::1]`, the router, other LAN hosts, and cloud-metadata-style addresses.
- `post()` splits authority and path by hand. The path is then interpolated unchanged into the request line:
  ```rust
  "{method} {path} HTTP/1.1\r\nHost: {host}\r\n..."   // http.rs:56-57
  request.push_str(&format!("{k}: {v}\r\n"));          // http.rs:61
  ```
  Nothing rejects `\r`, `\n` or spaces. The URL is a JSON string, so a path such as `/x HTTP/1.1\r\nHost: a\r\nContent-Length: N\r\n\r\n<arbitrary body>` is accepted. That smuggles a fully attacker-chosen first request, method aside, to a loopback or LAN service, for example a local Docker or Redis-over-HTTP-style API.
- `/api/alerts/test` returns `"the service answered {status}: <first 200 chars of body>"` (`alerts.rs:153`). That gives a status code plus a partial read for non-2xx responses: port and service discovery on localhost and the LAN from the scanning PC.
- The same lack of CR/LF checks applies to `fetch.rs:278-284`, though its inputs are constants or validated URLs.
- **Exploitability:** this requires API access. That is trivially available to a phone-key or remote-token holder (SEC-01). The local owner could do this anyway, so the impact comes from the SEC-01 privilege boundary.

**Proposed fix**
1. Parse alert URLs with a real URL parser (for example the `url` crate). Reject userinfo, whitespace, control characters and fragments. Require a host. Keep the path and query percent-encoded.
2. In `http::request` (and `fetch::request`), `bail!` if `method`, `path`, `host` or any header name or value contains `\r`, `\n`, or (for the path) a space or control character. This is defence in depth for UPnP control URLs too.
3. Optionally refuse loopback and link-local destinations for webhooks unless the target was added via the CLI or flagged as "local". Keep LAN destinations, since Home Assistant is a stated use case.
4. Do not echo remote response bodies in `test_alerts`, or only for the Owner role. Return status only.

**How to verify**
- Unit test: `http::request(.., path="/a\r\nX: y", ..)` returns Err.
- Unit test: `AlertTarget::Webhook{url:"http://h/a b"}.validate()` is Err.
- Integration test: a local listener that records raw bytes receives exactly one request line, with no injected headers.

### SEC-03 · P2 · No browser security headers (clickjacking, no CSP, nosniff or Referrer-Policy; `/api` cacheable)

**Files**
- `src/web.rs:350-370` (`index`, `asset`)
- `src/web.rs:451-490` (no header layer)
- `web/index.html`
- `web/js/events.js:148-151` (phone "Turn on")
- `web/js/devices.js:50-54` (background service)

**Evidence**
- `git grep -i "x-frame\|content-security\|frame-ancestors\|referrer-policy\|nosniff"` finds nothing.
- Any website can frame `http://localhost:7878/`. The Host header is `localhost`, so the guard passes, and the page carries the token. That makes one- and two-click actions clickjackable:
  - "Turn on" phone access, which opens a LAN listener.
  - "Run in the background", which installs a login service.
  - "Mark all as trusted" and "Forget device".
- Whether a public site may frame localhost depends on the browser: Chrome's Private Network Access may block some variants.
- `/api/*` JSON responses (device list, presence history) carry no `Cache-Control: no-store`.
- `index.html` has no inline `<script>`: I checked all 14 `<script src>` tags. A strict `script-src 'self'` is therefore drop-in. Inline `style="..."` attributes are used throughout the JS templates, so styles need `'unsafe-inline'` (or `style-src-attr 'unsafe-inline'`).

**Proposed fix:** add one `middleware::map_response` (or `tower-http` `SetResponseHeaderLayer`) inside `router()` that sets:
```
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Cache-Control: no-store            (for /api/* and /)
```
The QR code SVG is injected inline via `innerHTML` and is unaffected by `img-src`. The export downloads use `blob:` URLs, which `img-src`/`connect-src` do not govern; the `a.href = blob:` navigation for download is allowed.

**How to verify**
- `curl -sI -H 'host: localhost' http://127.0.0.1:7878/` shows the headers.
- Add a router test asserting `frame-ancestors 'none'` is present on `/` and `no-store` on `/api/state`.
- Load the dashboard with DevTools open and confirm there are no CSP violations.

### SEC-04 · P2 · Data files and the data folder are world-readable

**Files**
- `src/store.rs:197-201` (`last-network.json`)
- `src/store.rs:314-321` (`inventory.json`)
- `src/coverage.rs:78-81`
- `src/outages.rs:135-141`
- `src/room.rs:379-385` (last room check)
- `src/speedtest.rs:393-401`
- `src/updates.rs:44-47`
- `src/oui.rs:104-108` and `src/flaws.rs:217-221`
- `src/service.rs:137-138` (macOS `service.log` in the data dir)
- Contrast: `src/settings.rs:53-65`, the only file created 0600.

**Evidence**
- All of these use `std::fs::write` / `create_dir_all`, so they get the default umask: typically 0644 files and a 0755 directory under `~/.local/share/nattowok` or `NATTOWOK_DATA`.
- The inventory holds:
  - MAC addresses, hostnames, user notes and tags.
  - **Presence sessions**: when each phone, and so each person, is home.
- Room checks name the places the user stayed. The settings code comment itself says these files hold "network names, device histories and sometimes tokens".
- On multi-user machines, or where home directories are 0755 (older Debian/Ubuntu, many servers), other local users can read them.

**Proposed fix**
1. Route every write through one helper: `write_private` (0600, `create_new` unique temp file, fsync, rename). The uncommitted `src/files.rs` already implements it; adopt it at every call site listed above.
2. Create the data directory with `DirBuilderExt::mode(0o700)`.
3. On start-up, `chmod` an existing root to 0700 and the existing files to 0600 once.
4. Open the macOS `service.log` with 0600, or put it under `~/Library/Logs`.

**How to verify**
- Run a scan, the doctor, a room check and a speed test, then:
  `find "$NATTOWOK_DATA" -perm /077 -print` returns nothing, and `stat -c %a` on the root prints `700`.
- Add a unit test per writer, in the style of `settings.rs::roundtrips_and_defaults`.

### SEC-05 · P2 · Concurrent read-modify-write loses updates or corrupts files; corrupt files silently become empty or default

**Files**
- `src/store.rs:237-254` (`record_scan`: load, then apply, then save, no lock)
- `src/store.rs:314-321` (fixed `inventory.json.tmp`)
- `src/settings.rs:49-51` (`load(...).unwrap_or_default()`) and `:56` (fixed `settings.json.tmp`)
- `src/outages.rs:138` (fixed `.json.tmp`)
- `src/web/jobs.rs:7-22` (`record_scan` runs outside the `current` mutex)
- `src/web/jobs.rs:57-64` (`follow_network`: `Inventory::load(..).unwrap_or_default()`)
- `src/web.rs:149-158, 239-247` (mtime-based reload)
- `src/web/settings_api.rs:62-71` (alert removed by index)

**Evidence**
- **Shared temp names:** two processes (dashboard or service plus `nattowok watch`/`label`/`alerts`) both `fs::write` the same `*.json.tmp` (truncate, no `O_EXCL`), then `rename`. One process can publish the other's half-written temp file, leaving `inventory.json` invalid. After that:
  - `Inventory::load` errors (`"… is corrupted"`), so CLI commands fail.
  - `follow_network` replaces the in-memory inventory with `Default`. The next mutating handler (`trust_all`, `ignore_finding`, `remove_coverage`…) saves that empty inventory over the file, and all history is lost.
- **Settings corruption:** a corrupt or partially written `settings.json` loads as `Settings::default()`. The next dashboard or CLI save then wipes every alert target and the phone key. No error is shown.
- **In-process lost update:**
  - The scan task's `record_scan` loads from disk and saves without holding `state.current`.
  - A concurrent `PATCH /api/devices/{id}` (which holds `current`) can be overwritten. The window is milliseconds.
  - Cross-process: `refresh()` reloads only when `mtime` changes, so two writes within the filesystem's timestamp granularity (1-2 s on some filesystems) leave the dashboard on a stale copy, which it then saves.
- **Alert removal by index** (`DELETE /api/alerts/{index}`): if the CLI changed the list in between, the wrong target is deleted.
- These are integrity and availability problems. A lost `trusted=false`, or a reset of alert targets, also silences security alerting.

**Proposed fix**
1. Use unique temp names with `create_new` (as `files::write_private` does) everywhere.
2. Hold an advisory lock across load-modify-save for `inventory.json` and `settings.json`, for example a sibling `.lock` file via the `fs4` or `fd-lock` crate. `std::fs::File::lock` needs Rust 1.89; MSRV is currently 1.88.
3. In-process, run `record_scan` while holding `state.current`, or re-read and merge under the lock.
4. Make `Settings::load` return `Result`. Never save over a file that failed to parse: move it to `settings.json.corrupt-<ts>` and surface an error in the UI.
5. Drop `unwrap_or_default()` in `follow_network`.
6. Address alert targets by a stable id or hash instead of a vector index.
7. Compare the file's length and inode alongside mtime, or a content hash, when deciding whether to reload.

**How to verify**
- Stress test: two processes each run `Inventory::save` 1,000 times in a loop. A concurrent reader must never see invalid JSON.
- Unit test: a garbage `settings.json` followed by a dashboard `PATCH /api/settings` returns an error and leaves the original bytes in place.

### SEC-06 · P2 · Untrusted strings reach the terminal and `notify-send` unsanitised

**Files**
- Strings are captured without filtering at:
  - `src/dns.rs:120-124` (labels via `from_utf8_lossy`)
  - `src/netbios.rs:50`
  - `src/http.rs:119-140` (`xml_text`: UPnP friendlyName, modelName…)
  - `src/onvif.rs:70-89`
  - `src/mdns.rs:205-250` (instances, TXT)
  - `src/wifi.rs` (neighbour SSIDs, from anyone within radio range)
- They are printed raw at:
  - `src/cli/output.rs:86, 120, 181` (device names)
  - `src/cli/output.rs:251` (`println!("  {} {}{}", paint.yellow("!"), h.ssid, ...)`)
  - `src/main.rs:629` (`watch` prints `e.message`)
- They reach notifications through:
  - `src/notify.rs:58-59` (`notify-send ... title, body`)
  - `src/store.rs:417, 444` (event messages embed `d.name` / `{label}`)
- The only control-character filtering in the codebase is the TCP banner (`src/probe.rs:268`).

**Evidence**
- An mDNS hostname, NetBIOS name or UPnP friendlyName containing `ESC` (0x1b) sequences survives into `Device.name`, `hostname` and similar fields.
- A nearby attacker's SSID survives into `check.hotspots[].ssid`.
- Printing these in a terminal lets a device on the LAN, or a passer-by for SSIDs, rewrite or hide output (spoofing the CLI's security summary), set the window title, or emit OSC 8 hyperlinks. Some terminals have had escape-sequence vulnerabilities with worse impact.
- `notify-send` gets the body as a positional argument with no `--` separator. For `NewOpenPort` the body starts with the device label (`"{label} opened port …"`), so a label beginning with `-` is parsed as an option (for example `--wait` makes the un-timed `cmd.output().await` hang, or `-u critical`). Notification daemons also render body markup (`<b>`, `<a href>`, `<img>`), so a device name can inject markup.
- **Not affected:** the web UI escapes these strings correctly (see "Done well").

**Proposed fix**
1. Add `fn untrusted(s: &str, max: usize) -> String` and apply it once, at ingestion in `scan.rs`/`identify.rs` where fields are assigned. It should:
   - strip C0/C1 controls, including ESC, and DEL;
   - strip bidi overrides (U+202A–U+202E, U+2066–U+2069) and zero-width characters;
   - collapse whitespace;
   - cap the length (see SEC-07).
2. For `notify-send`, insert `"--"` before title and body, escape `&`, `<` and `>` in the body, and wrap `cmd.output()` in a timeout.
3. For the terminal, sanitise again at print time (cheap defence in depth).

**How to verify**
- Unit test: `untrusted("a\x1b[2Jb\u{202e}c", 64) == "abc"` (or similar).
- Feed `dns::parse` an mDNS response whose SRV target label contains `\x1b]0;pwned\x07` and assert the resulting `Device.hostname` contains no control characters.
- Check `notify::send` argv in a test with a body starting with `--wait`.

### SEC-07 · P3 · Device-advertised strings have no length caps and are persisted forever

**Files**
- `src/ssdp.rs:105-116` (friendly_name, manufacturer, model, device_type: up to 64 KiB each)
- `src/probe.rs:252-258` (HTTP `Server:` header uncapped; title capped at 100 in `http.rs:28`)
- `src/upnp.rs:83-94` (mapping description)
- `src/mdns.rs:235-250` (TXT values)
- `src/netinfo.rs` / `src/wifi.rs` (SSIDs are capped at 32 bytes by 802.11; fine)

**Evidence:** these fields go straight into `Device` and `Inventory.devices[].snapshot`. They are re-serialised into `/api/state` every 0.8-20 s and into every inventory save. A hostile device can bloat the inventory by about 64 KiB × fields × scans, and slow every poll.

**Proposed fix:** cap at ingestion, for example 128 characters for names and models and 200 for banners, together with the SEC-06 sanitiser. Also cap the number of `services` and `txt` entries per host in `mdns::absorb`, and the number of `search_targets` in `ssdp::discover`.

**How to verify:** a unit test feeds `ssdp::describe` a 60 KB `<friendlyName>` and asserts the stored length is at most 128.

### SEC-08 · P3 · Token and key comparisons are not constant-time

**Files:** `src/web.rs:94` (manifest), `:336` (guard), `:351` (index)

**Evidence:** `token != Some(page.token.as_str())` and `q.key.as_deref() != Some(page.token.as_str())` are ordinary short-circuit comparisons. The secret is 128-bit random, so remote timing recovery over a LAN is impractical. The fix is still trivial, and the phone and remote listeners face the network.

**Proposed fix:** compare with a constant-time helper (`subtle::ConstantTimeEq`, or fold XOR over equal-length byte slices, rejecting on length mismatch first).

**How to verify:** a unit test of the helper. The existing auth tests still pass.

### SEC-09 · P3 · Phone key and remote token go to stdout and service logs, and live in URLs

**Files**
- `src/web.rs:559-560` (remote URL with token printed)
- `src/web.rs:573-575` (`println!("Phones on your network can open: {link}")`, which includes `?key=`)
- `src/service.rs:137-138` (launchd `StandardOutPath` → `<data>/service.log`, default permissions)
- `src/web.rs:97` (manifest `start_url` carries the key)

**Evidence**
- In background-service mode, stdout goes to `service.log` (macOS) or the journal (systemd user unit). Any process or user able to read those logs gets the phone key, and with it SEC-01's capabilities.
- The key also sits in browser history and in the installed-PWA manifest. That part is by design.

**Proposed fix:** in `service_mode`, print "Phone access is on (open the dashboard to see the link)" without the key. Keep the full link only for interactive TTY runs. Together with SEC-01's cookie exchange, the key would leave the URL after the first load.

**How to verify:** start with `--service` and phone access on, then run `grep -c key= service.log`; it should print 0.

### SEC-10 · P3 · Alert `describe()` leaks URL-embedded credentials

**Files:** `src/alerts.rs:41-54`; shown via `src/web.rs:389` (`"alerts": settings.alerts.iter().map(|a| a.describe())`), which phone users can see.

**Evidence**
- Webhook: `url.split("://").nth(1).and_then(|r| r.split('/').next())` keeps `user:pass@host`.
- ntfy: `url.rsplit_once('/')` keeps the full server part, including userinfo. Authenticated ntfy servers commonly use `https://user:pass@ntfy.example/topic`.

**Proposed fix:** after parsing with a URL parser (see SEC-02), describe as `scheme://host[:port]` only, and drop userinfo and query.

**How to verify:** a unit test where `Webhook{url:"https://u:p@h/x"}.describe() == "Webhook to h"`.

### SEC-11 · P3 · CSV formula guard incomplete; Markdown export passes HTML and links through

**Files:** `src/report.rs:13-17` (`csv_field`), `src/report.rs:46-48` (`md`)

**Evidence**
- `csv_field` neutralises only a leading `= + - @`. It misses:
  - a leading TAB (`\t`) or CR (`\r`), both in the OWASP list;
  - leading whitespace followed by `=` (several spreadsheets trim it).
- `\r` does not trigger quoting, so a hostname containing `\r` splits a row.
- `md()` escapes only `|` and `\n`. Device-chosen names such as `[click](http://evil)` or `<img src=…>` land verbatim in the "Report for tech support". The hazard depends on the viewer (some Markdown viewers and e-mail clients render raw HTML).

**Proposed fix**
- CSV: prefix `'` when the trimmed value starts with `= + - @`, or the raw value starts with `\t` or `\r`. Quote when the value contains `\r`.
- Markdown: escape `\ ` `` ` `` `* _ [ ] < > ( ) # !`, or wrap device-supplied values in inline code spans with backticks escaped.

**How to verify:** extend `report.rs::tests::escapes_csv` with `"\t=1+1"`, `" =1"` and `"a\rb"`, and add an md test with `<b>x</b>`.

### SEC-12 · P3 · Expensive actions have no single-flight or cooldown; list refresh leaks memory

**Files**
- `src/web/devices.rs:46-67` (`deep_scan`: about 1,120 ports per call, 256 concurrent, no "already running" guard)
- `src/web/devices.rs:114-132` (`presence`: probes every device on each call)
- `src/web/jobs.rs:221-237` (`update_lists`: up to 20 MB + 30 MB per call, no guard)
- `src/oui.rs:66-73`, `src/flaws.rs:181-188` (`Box::leak` of a fresh table on every file change)
- `src/web/jobs.rs:334-337` (`speedtest`: `begin()` prevents overlap, but not back-to-back runs of about 450 MB each)

**Evidence:** an API holder (especially a phone or remote-mode user, see SEC-01) can loop these to:
- flood the LAN with connection attempts;
- burn a metered connection;
- grow process memory by one leaked vendor table (several MB) per `update-lists`.

**Proposed fix**
- Wrap deep-scan and update-lists in a `Job` with `begin()` / `finish()`, or a per-endpoint `AtomicBool`, plus a minimum interval.
- Replace `Box::leak` + `&'static` with `RwLock<Arc<Table>>` or `arc-swap`, so old tables are freed.
- Consider restricting speedtest, update-lists and deep-scan to the Owner role.

**How to verify**
- Two concurrent `POST /api/devices/X/deep-scan` calls: the second returns 409.
- RSS stays flat across 10 `update-lists` calls (use a test double for `fetch::get`).

### SEC-13 · P3 · Downloaded lists: any https redirect is followed, no rollback protection, string version compare

**Files**
- `src/fetch.rs:313-333` (`get`: follows up to 3 redirects to any `https://` host)
- `src/flaws.rs:190-201` (`d.version >= built_in.version`, a string compare) and `:206-229` (`download` never compares against the currently loaded download)
- `src/oui.rs:75-91` (a downloaded table always overrides the built-in one, however old) and `:94-111`

**Evidence**
- Integrity rests only on WebPKI via the OS trust store. That deliberately includes enterprise MITM CAs.
- A redirect from `standards-oui.ieee.org` or `cisa.gov` to any HTTPS host is accepted.
- A server or MITM can serve an older KEV catalog, and it is accepted as long as it is at least as new as the built-in one. Older-but-valid data can hide newly catalogued flaws.
- A stale `oui.gz` downloaded long ago keeps overriding a newer built-in list after an upgrade.
- The impact is limited to wrong vendor or flaw labels. All of it is rendered escaped.

**Proposed fix**
- Restrict redirects to an allowlist of hosts per source, or the same registrable domain.
- Refuse a download whose `catalog.version` (parsed as a date or semver, not as a string) is older than the currently loaded one.
- Store the download date and source version for OUI, and prefer the built-in table when it is newer.
- Optionally publish signed snapshots (minisign) from the project's release pipeline.

**How to verify:** unit tests for the version comparison and for the "older download is ignored" behaviour, and a fetch test with a redirect to a non-allowlisted host returning Err.

### SEC-14 · P3 (hardening, suspected-safe) · Auth is keyed on the raw `/api/` prefix (default-allow); Host parse is lenient

**Files:** `src/web.rs:334-340`, `src/web.rs:282-292`

**Evidence**
- The token is required only when `req.uri().path().starts_with("/api/")`. Every handler that touches data is under `/api/` today. axum/matchit route on the undecoded path, so `/%61pi/state`, `//api/state` and `/API/state` should fall through to 404. I did not verify this by running it, hence "suspected-safe". Any future route, `nest` or `fallback` outside `/api/` would silently be unauthenticated.
- `host_is_local` turns `"[::1]anything"` into `"[::1]"` (`split(']')` then re-append) and accepts any port. Browsers cannot be made to send such a Host for an attacker-controlled name, so this is not exploitable for DNS rebinding. It is still looser than intended.

**Proposed fix**
- Default-deny: require the token for every path except an explicit allowlist (`/`, `/js/{name}`, `/style.css`, `/icon.svg`, `/icons/{name}`, `/apple-touch-icon.png`, `/manifest.webmanifest`).
- Parse Host strictly: `localhost` | `127.0.0.1` | `[::1]`, optionally followed by `:<port>` equal to the bound port.

**How to verify:** router tests showing that `GET /%61pi/state`, `//api/state` and `/API/state` without a token are not 200, and that a `[::1]x` Host gets 403.

---

## Already done well (keep these, and add regression tests where missing)

- **CSRF and cross-site requests (`web.rs:276-280, 334-340`):**
  - The per-run token is 128-bit, from the OS CSPRNG (`getrandom`).
  - It is required in a custom header (`x-nattowok-token`) on every `/api/*` request. That forces a CORS preflight, and there is no CORS layer, so cross-site pages cannot call the API.
  - There are no state-changing GET endpoints; mutations are POST/PATCH/DELETE only.
- **DNS rebinding:**
  - The localhost listener allowlists the Host header (`web.rs:282-292, 314-317`).
  - The phone listener requires an exact `ip:port` Host match (`web.rs:320-325`).
  - Tests: `blocks_dns_rebinding`, `phone_access_needs_its_own_key_and_address`.
- **Binding and access defaults:**
  - The default listen address is `127.0.0.1:7878` (`cli/args.rs:25`).
  - Remote mode requires `?key=` for both the page and the manifest (`web.rs:93-96, 350-359`).
  - The phone listener has its own key, separate from the main token, which never reaches phones. The key is read live, so "Turn off" or "new link" applies immediately (`web.rs:326-331`).
- **Secrets are not echoed:**
  - Settings are never returned by the API; alert targets are only described (`web.rs:379-390`, `settings_api.rs:47`, test `settings_are_never_echoed`).
  - `settings.json` is created 0600 from the start and replaced atomically (`settings.rs:53-65`).
  - The index (which carries the token) and the manifest are served `Cache-Control: no-store` (`web.rs:114, 365`).
  - Router "credentials" are not stored at all: `routers.rs` holds only static guide text and admin URLs.
- **Static assets** are embedded with `include_str!`/`include_bytes!` and served by exact-name lookup. There is no filesystem access and so no path traversal (`web.rs:46-88`).
- **UPnP/SSDP SSRF controls:**
  - `LOCATION` must be `http://<the announcing device's own IPv4>` (`ssdp.rs:317-332`).
  - The IGD `controlURL` and `URLBase` must point back at the gateway (`upnp.rs:42-57`, test `finds_the_wan_control_url`).
  - The tiny HTTP client never follows redirects and caps bodies at 64 KiB (`http.rs:11, 69-77`).
  - Every fetch has a timeout.
  - UPnP mapping enumeration is bounded (256 entries, 10 s deadline; `upnp.rs:16, 117-121`).
- **Parsers are defensive:**
  - The DNS reader checks bounds on every read, caps compression jumps at 32 and labels at 128, uses `checked_add` (`dns.rs:66-130`), and bounds-checks TXT parsing.
  - NetBIOS uses `get()` throughout.
  - ONVIF percent-decoding uses `str::get` (no char-boundary panics).
  - Banners are control-stripped and capped at 120 characters (`probe.rs:268-270`).
  - Chunked decoding tolerates truncation.
- **HTTPS client (`fetch.rs`):**
  - https-only, so redirects cannot downgrade to http.
  - rustls with the `ring` provider and safe default protocol versions.
  - Size cap of `max_bytes` + 64 KiB, a 10 s connect timeout and a 120 s read timeout.
  - List downloads are sanity-checked (row and entry counts) and written atomically before they are used; a KEV catalog older than the built-in one is ignored.
- **The update check** builds the download URL from the constant `RELEASES` and validates the tag with `parse_version` (`updates.rs:71-86`).
- **Process spawning never goes through a shell with untrusted data:**
  - `ping` gets an `Ipv4Addr`.
  - `arp`, `nmcli`, `netsh`, `system_profiler`, `systemctl`, `launchctl` and `schtasks` get static or argv-separated arguments.
  - `osascript` passes text via `argv`; PowerShell passes it via environment variables, so the script is constant (`notify.rs`).
  - `--on-event`/`--on-new-device` hooks run the user's own command, but device data reaches them only through environment variables (`main.rs:975-1000`).
  - Service files quote arguments for systemd, XML-escape them for launchd, and quote them for Windows (`service.rs:40-109`).
- **`unsafe`** is limited to three small, sound FFI calls: `libc::signal(SIGPIPE, SIG_DFL)` (`main.rs:27`), `getrlimit`/`setrlimit` (`scan.rs:44`) and `getuid` (`service.rs:126`).
- **Frontend XSS hygiene is consistent:**
  - A single `esc()` helper (`web/js/core.js:25-27`) escapes `& < > " '`. It is applied to every network-derived string in every `innerHTML` template I reviewed in `devices.js`, `drawer.js`, `review.js`, `security.js`, `internet.js`, `room.js`, `timeline.js` and `events.js`. That covers names, hostnames, NetBIOS names, UPnP names, mDNS instances, banners, vendors and models, SSIDs, port-mapping descriptions, finding text, alert descriptions and room names.
  - Unescaped interpolations are numbers, enums or static strings only.
  - Tooltips and toasts use `textContent` (`events.js:270-276`, `core.js:44-56`); i18n writes via `nodeValue`/`setAttribute` (`i18n.js:101-130`).
  - Device web links are built only from the IP plus a whitelisted numeric port, with `rel="noopener noreferrer"` (`drawer.js:6-13`).
  - API path segments use `encodeURIComponent`, and selectors use `CSS.escape`.
  - There are no inline scripts and no `eval` or `new Function`.
- **Alert payloads:**
  - Discord disables mentions (`allowed_mentions.parse = []`).
  - Telegram disables link previews.
  - ntfy uses JSON publishing, which avoids header injection via titles.
- **Exports:**
  - The CSV export has formula-prefix neutralisation (partial; see SEC-11).
  - The anonymised export scrubs personal words and addresses from banners and names.
