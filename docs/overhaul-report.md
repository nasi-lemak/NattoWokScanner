# Overhaul report

Status of the "Comprehensive Product, Architecture, Security and UX
Overhaul" on branch `claude/exciting-hopper-5yykv7` (pull request #2, not
merged). Written 2026-12-10. Details per change are in
[implementation-progress.md](implementation-progress.md); findings in
[audit.md](audit.md); open work in
[improvement-backlog.md](improvement-backlog.md).

## Summary

Phase 1 (correctness, security, persistence, jobs) is largely done: 31 of
74 audit findings are fixed, 7 partly, and every P1 security and
correctness finding is fixed. Phase 2 has started (dashboard reliability,
keyboard access, honest wording, demo mode, project docs), but the
redesigned Overview page, settings page, onboarding, history, topology and
packaging are not done. Phases 3 and 4 (IPv6, fingerprint database,
integrations, agents) are not started.

## What was implemented

| Area | Change | Commit |
|---|---|---|
| Room check | Evidence categories ("camera indicators", "unable to check"); never calls a room safe; kept 3 days by default with delete | 031ccc7 |
| Presence | Offline only after N missed scans (default 2, +2 for phones and private addresses); degraded scans mark nobody offline; devices outside the scanned range aren't judged | 72cd880 |
| Phone access | One-time 8-character pairing codes (10 minutes, attempt limits), per-device sessions in `HttpOnly; SameSite=Strict` cookies, viewer/admin roles, CSRF token, revocation; the permanent key is gone | 7535507 |
| Data safety | Atomic private writes, cross-process lock, unreadable files set aside instead of overwritten, permissions tightened | 7535507 |
| Browser hardening | CSP, `frame-ancestors 'none'`, nosniff, no-referrer, COOP/CORP, Permissions-Policy on every response | 7535507 |
| Identity and trust | Auto-recognition needs a name plus corroboration, never carries trust; "Is this really X?" confirm/undo; merge preview and history | 64e3f76 |
| Scan scope | Each report records what was checked (ports, hardware addresses, own network); missing data never reads as "fixed" or "offline"; issues remembered 30 days | 64e3f76 |
| Hostile input | Device text cleaned at intake (control and invisible characters, length caps); CSV and Markdown exports escaped; notifications escaped with `--` and a timeout | ed4cec2, 844840c |
| Webhooks and downloads | Strict alert addresses, no reply echo, HTTP client refuses CR/LF; list downloads stay on the same site, refuse older catalogs; old lists freed | ed4cec2, 844840c |
| Jobs | Every job ends through a guard (panic → failed, stop → stopped, nothing half-saved); Stop button and `POST /api/jobs/{name}/stop`; one deep port check and one list download at a time; locks survive panics | b5b60b5, ed4cec2 |
| CLI | `watch` survives save errors; `watch` and `live` stop on Ctrl+C mid-scan | b5b60b5 |
| Dashboard | Reconnects after errors and restarts; keyboard-reachable controls; modal drawer; "They're all mine" confirms, trusts only what was shown, and can be undone; calibrated wording | f0eece3 |
| Demo mode | `nattowok demo`: a scripted made-up network on documentation addresses through the real rules; temporary data; localhost only; real-network actions refused | 30cd3bb, 9fe097e |
| Docs | audit, backlog, architecture, security model, platform capabilities, progress log, SECURITY.md, CONTRIBUTING.md | several |
| Languages | All new text in Malay, Simplified Chinese, Indonesian and Tamil (1263 strings). Written by an AI; **not reviewed by native speakers** | several |

## Security risks addressed

- Anyone on the Wi-Fi with the phone link had full admin access (SEC-01):
  replaced by pairing, roles and revocable sessions.
- Lost updates and corrupted files from concurrent writes (SEC-05, COR-06,
  COR-09); world-readable data (SEC-04).
- Missing browser security headers (SEC-03); non-constant-time token
  checks (SEC-08); keys in logs and URLs (SEC-09, SEC-10).
- Webhook SSRF reading and CRLF injection (SEC-02); device text reaching
  terminals and notification markup (SEC-06, SEC-07).
- CSV formula and Markdown/HTML injection in exports (SEC-11); runaway
  concurrent jobs and leaked list memory (SEC-12); redirect and rollback
  attacks on list downloads (SEC-13).
- Trust silently transferred to a device that only shared a name (COR-03).

Still open: SEC-14 (the local guard still keys on the `/api/` prefix plus
token; paired access is default-deny). LAN and loopback webhook targets
remain allowed on purpose (a local Home Assistant is the main use), and
the phone connection is still plain HTTP inside the network (B-014).

## Test results

- `scripts/check.sh` (formatting, translation build and engine check,
  clippy with and without default features, all tests): passes; 164 Rust
  tests, 1263 translation strings.
- New tests cover: pairing and sessions, atomic files and locks, identity
  and merge undo, scan scope, finding memory, input cleaning, request
  smuggling, webhook address rules, job panic/stop, one-at-a-time guards,
  trust-all scoping, export escaping, download redirects and catalog
  versions, and the demo script.
- Browser checks with Playwright (headless Chromium) on fixture and demo
  data: pairing flow and roles; identity confirm/undo; drawer focus
  containment (40 Tab presses stay inside); keyboard-reachable export menu;
  Stop button; recovery and self-reload after a server restart; trust-all
  confirm, cancel and undo; demo pages on desktop and phone; no page errors.
- Not run: real-device scans on varied networks, Windows and macOS runs,
  screen-reader testing, an automated accessibility audit of every tab.

## Performance measurements

Measured in this container (Linux, release build) on the demo network
(10 devices); real networks will differ:

| Measure | Result |
|---|---|
| Release binary | 9.8 MB (8.1 MB without HTTPS features) |
| Start to first page, including seeding three demo scans | 13 ms |
| `/api/state` size | 23.6 KB |
| `/api/state` latency, 200 requests | median 1.7 ms, p95 2.2 ms |
| Resident memory after start | 13.8 MB |
| Release build time | about 3.5 minutes |

No measurement of real scan duration or of large inventories was taken:
that needs a benchmark harness on the demo seam (B-002).

## Limitations

- IPv4 only; Windows parsing assumes English output (COR-19).
- Presence relies on ARP and answers; stale ARP entries can still count as
  online (COR-08).
- The health score ignores scan coverage (COR-12); flaw matching has no
  version evidence (COR-13).
- `/api/state` returns everything on every poll and data has no retention
  limit (COR-20, UX-07, UX-08).
- Full re-renders still reset focus and open sections every poll (UX-06).
- Menus lack full keyboard semantics (UX-10); some controls lack
  accessible names (UX-11).
- JSON files, not SQLite; fine at household scale, documented in
  architecture.md.

## Needs external validation

- **Native-speaker review** of all four translations.
- **Security review** of pairing, sessions and the guard by someone other
  than the author, ideally with a test on a shared network.
- **Accessibility testing** with screen readers (NVDA, VoiceOver,
  TalkBack) and an axe pass on every tab.
- **Real networks**: mesh Wi-Fi, guest networks with isolation, large
  ranges, localized Windows, macOS.
- **Releases**: nothing was signed or published. Tags and releases must be
  made by the maintainer (the session had no permission to create them).

## Continuous integration

The overhaul brief asks for CI/CD, but the maintainer said not to use
GitHub Actions because of the credit cost. No workflow was added.
`scripts/check.sh` is the check and is documented in CONTRIBUTING.md
(backlog B-021: won't do automatically).

## Unfinished backlog

Phase 2: Overview page (B-031), focus-keeping renders and a lighter state
endpoint (B-032), menus and an axe pass (B-033), undo for remaining
destructive actions (B-034), settings page and onboarding (B-035),
wording and privacy-claim review (B-036), history and incidents (B-040),
topology (B-041), packaging (B-042), localisation structure (B-043),
backup/restore/delete-all (B-016), optional HTTPS (B-014), baseline
benchmarks (B-002).

Phases 3 and 4: IPv6, a fingerprint database, integrations and agents:
not started.

Engine findings still open: COR-08, COR-12, COR-13, COR-15 to COR-22,
COR-24 to COR-32 (see audit.md for each).
