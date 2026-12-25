# Architecture

NattoWok is one Rust binary (`nattowok`) that is both a command-line tool and
a local web server for the dashboard. The dashboard's HTML, CSS, JavaScript
and translations are compiled into the binary; there is no Node runtime, no
database server and no cloud service.

```
             ┌───────────── nattowok (one process per command) ─────────────┐
 terminal ── │ CLI (src/cli, src/main.rs)                                  │
             │      │                                                      │
 browser ─── │ web server (src/web.rs, src/web/*) ── background jobs ──┐   │
 (localhost  │      │  access guard, routes            (scan, doctor,  │   │
  or paired  │      │                                   speed, outages) │   │
  phone)     │      ▼                                                   ▼   │
             │ engine: scan · identify · security · room · doctor · reach │
             │      │                                                      │
             │ store (inventory per network) · settings · pairing · files │
             └──────┼──────────────────────────────────────────────────────┘
                    ▼
           data folder (JSON files, private, locked while changed)
```

## Modules

| Area | Modules | Notes |
|---|---|---|
| Discovery | `scan`, `probe`, `neighbors`, `mdns`, `ssdp`, `upnp`, `onvif`, `netbios`, `dns`, `netinfo`, `wifi` | IPv4. TCP connect knocks (no raw sockets needed), the system `ping` if it works, ARP/neighbour table, mDNS, SSDP + UPnP description, ONVIF WS-Discovery, NetBIOS, reverse DNS. See [platform-capabilities.md](platform-capabilities.md). |
| Identification | `identify`, `oui`, `matching` | Weighted clues with reasons; manufacturer list (built in, updatable); matching of returning devices with changed private addresses. |
| Assessment | `security`, `flaws`, `room`, `routers`, `reach` | Findings with severity and advice; CISA KEV list; hidden-camera room check; router settings help; "why can't I print". |
| Internet | `doctor`, `outages`, `speedtest`, `plan`, `coverage` | Diagnosis, outage log, speed tests (feature `tls`), plan comparison, Wi-Fi coverage walk. |
| State | `model`, `store`, `settings`, `pairing`, `files` | See below. |
| Outputs | `report`, `notify`, `alerts`, `cli/output` | Markdown/CSV/JSON exports, desktop notifications, phone alerts. |
| Server | `web`, `web/{devices,jobs,phone,settings_api,internet}` | axum; one listener on localhost, an optional second one on the LAN address for paired phones. |
| Platform | `service`, `wol`, `updates` | Background service (systemd user unit, LaunchAgent, scheduled task), Wake-on-LAN, update check. |

The `tls` cargo feature (on by default) adds rustls for the speed test, list
downloads and the update check. `--no-default-features` builds a binary with
no outgoing HTTPS at all.

## Persistence

Everything lives in one data folder (the OS data folder, `$NATTOWOK_DATA` or
`--data-dir`):

| File | Contents |
|---|---|
| `settings.json` | settings, alert destinations (with tokens), phone access |
| `pairing.json` | hashes of pending pairing codes and paired-device sessions |
| `last-network.json` | the last network seen |
| `networks/<key>/inventory.json` | the network's name, devices, events, presence, accepted findings, last scan |
| `networks/<key>/outages.json`, `coverage.json` | outage log and coverage readings per network |
| `speedtests.json`, `room-checks.json`, `update-check.json` | speed history, recent room checks (one per network, kept 3 days by default), update check |
| `dashboard.json` | the port the dashboard last opened on, when it isn't 7878 |
| `oui.tsv.gz`, `flaws.json` | downloaded lists |
| `.lock` | the cross-process lock file |

**Decision: JSON files, not SQLite (for now).** The data is small (an
inventory per network, read whole for every view) and portable JSON is easy
to inspect, back up and export. The audit's problems were not the format but
how it was written: non-atomic writes, no locking between the CLI and the
dashboard, and silent resets on errors. `src/files.rs` fixes those for every
file:

- **Atomic and private:** write to a uniquely named temporary file (created
  exclusively, mode `0600`), `fsync`, rename over the old file. Folders are
  `0700`; existing installations are tightened at start-up.
- **Locked:** every read-modify-write takes an exclusive OS file lock on
  `<data>/.lock` (`Workspace::update`, `Settings::update`, `Pairing::update`,
  speed history), so the dashboard, a CLI command and the background service
  can run at once without losing changes. The lock is held only for the
  load-change-save, never during a scan.
- **Portable and erasable:** `src/backup.rs` packs everything except phone
  pairings and room checks into one gzip-compressed JSON file, and lists
  every file NattoWok writes so that deleting touches nothing else. **A new
  data file must be added to its lists.**
- **Recoverable:** a file that can't be parsed is renamed to
  `<name>.corrupt-YYYYmmdd-HHMMSS` and the dashboard says so; it is never
  overwritten. Other read errors (permissions, I/O) are reported, not
  replaced with defaults.

SQLite (with WAL) becomes worth its weight when long-term history needs range
queries and aggregation (backlog B-040). Then the plan is: history in SQLite,
inventory and settings kept as JSON or migrated with a tested, reversible
import that leaves the JSON files in place.

## Web server and access

- **Local listener** (`127.0.0.1:7878` by default): requests must be addressed
  to `localhost`/`127.0.0.1`/`[::1]` (blocks DNS rebinding), and every
  `/api/` call carries a random per-run token that is only embedded in the
  page (other websites can't read it).
- **Phone listener** (only while phone access is on, on the network it was
  turned on for): requests must be addressed to this computer's LAN address.
  Anything but the pairing page needs a paired session. See
  [security-model.md](security-model.md).
- **Remote mode** (`--listen 0.0.0.0:PORT`): the same pairing rules for every
  client.
- Every response carries a strict Content-Security-Policy and related headers.

Background jobs (scan, deep scan, doctor, speed test, room check, coverage,
list updates) run as tokio tasks; their progress is part of `/api/state`,
which the dashboard polls (every 20 s, faster while a job runs).

## Frontend

Plain HTML, CSS and classic JavaScript files in `web/`, served from the
binary. No framework or build step. `web/js/core.js` holds the API helper and
shared state; each tab has its own file; `events.js` wires events and loads
last. The files are compressed in memory the first time they're asked for and
sent again only when they changed (ETag). `i18n.js` loads first and adds the
one language file the page needs.

Translations: `web/i18n/strings.py` (dashboard text) and
`web/i18n/explanations.py` (text the Rust code writes) hold one row per
English sentence with Malay, Simplified Chinese, Indonesian and Tamil;
`build.py` generates `web/js/lang-*.js`; `check.js` checks each row resolves
to itself in the real engine. Text nodes are translated as they appear (a
MutationObserver), so English stays the key. Moving to stable message IDs is
backlog item B-043.

## Checks

`scripts/check.sh` runs formatting, the translation build and check, clippy
with and without default features, and the tests. Run it before pushing; the
repository doesn't use hosted CI.
