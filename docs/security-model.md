# Security model

What NattoWok protects, from whom, and how. Kept in step with the code; see
[audit.md](audit.md) for the findings that led here and what is still open.

## What is worth protecting

- **The inventory:** which devices are on a network, their names, presence
  history ("when is Sam's phone home"), open ports and security findings.
- **Room checks:** where someone stayed and what was found there.
- **Secrets:** alert tokens (Telegram, ntfy, webhook URLs), pairing sessions.
- **The ability to act:** start scans, mark devices as yours, change alert
  destinations, install the background service.

## Who might attack

| Attacker | Can do | Defence |
|---|---|---|
| A website open in the user's browser | Send requests to `localhost:7878`; try DNS rebinding | Host check on every request; API calls need a token only the dashboard page has; CSP and `frame-ancestors 'none'` stop framing; `SameSite=Strict` session cookies |
| Another device on the same Wi-Fi | Connect to the phone listener; sniff plain HTTP | Phone access is off by default and tied to the network it was turned on for; nothing but the pairing page answers without a session; one-time 10-minute codes with attempt limits; the UI and README warn that the connection isn't encrypted |
| A paired phone that shouldn't change things | Call write endpoints | View-only role (all non-GET calls refused); phone access, alerts and the background service are owner-only for every paired device |
| A lost or old phone | Keep using its session | Sessions end after 30 days unused (180 days at most); revoke one or all from the phone menu or `nattowok paired --remove` / `--all` |
| A hostile device on the network | Advertise crafted names, banners, UPnP/ONVIF/mDNS data, huge responses; names with terminal escape codes, bidi overrides or notification markup | Every string from a device is cleaned once at intake (`src/untrusted.rs`: control and invisible formatting characters removed, names ≤128 and descriptions ≤200 characters, ≤64 services); everything rendered in the dashboard is escaped; desktop notifications get `--` and escaped markup; parsers have size limits and timeouts |
| Another local user account | Read files in the data folder | Folder `0700`, files `0600` (Unix), existing installs tightened at start |
| Someone who can change alert settings | Point a webhook at a machine on the LAN and read its replies | Alert settings are owner-only (never a paired phone); addresses with spaces, control characters, user info or fragments are refused; the test shows only the HTTP status, never the reply body. LAN and loopback targets are allowed on purpose, because a local Home Assistant is the main use; the owner can already reach those machines directly |
| A compromised or hijacked list download | Serve a bad manufacturer or flaw list | HTTPS only; files are parsed and validated before replacing the old ones. Open: redirect and downgrade checks (SEC-13) |

Out of scope: an attacker with the user's own account or administrator
rights, and a compromised operating system.

## Access to the dashboard

**On the computer itself.** The server listens on `127.0.0.1` only. Requests
must name `localhost`, `127.0.0.1` or `[::1]` as their host, and API calls
must carry the random per-run token embedded in the page. The token is
compared in constant time.

**Phones and other devices (pairing).**

1. The owner turns phone access on (phone menu or `nattowok phone`). It is
   remembered for the current network only; on any other network it pauses
   until the owner allows it there.
2. The owner chooses *View only* or *Can make changes* and presses *Pair a
   phone*. NattoWok makes an 8-character code (no look-alike characters),
   valid for one use and 10 minutes, and shows it with a QR code. The QR code
   carries it after `#`, a fragment the browser never sends to the server, so
   it can't end up in server logs or a `Referer`.
3. The phone opens `/pair`, enters or receives the code and a device name.
   After 5 wrong tries a code is dead; after 10 wrong codes in 10 minutes
   pairing is blocked for a while.
4. On success the phone gets a session secret in a cookie:
   `HttpOnly; SameSite=Strict; Path=/; Max-Age=180 days`, plus a per-session
   CSRF token embedded in the page and required on every API call.
5. Only SHA-256 hashes of codes and session secrets are stored
   (`pairing.json`, mode `0600`).

Sessions show their name, role, when they were last used and from which
address; the owner can remove one or all. A phone can unpair itself.

**Remote mode** (`--listen 0.0.0.0:PORT`, for a computer without a screen)
uses the same pairing for every client; the first code (able to make
changes) is printed in the terminal, and `nattowok pair` makes more.

**Not yet:** HTTPS for the phone listener (backlog B-014). Until then the
connection is plain HTTP on the local network, which the pairing page and the
phone menu say plainly.

## Browser hardening

Every response:
`Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'`,
`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
`Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`,
`Cross-Origin-Resource-Policy: same-origin`, a restrictive
`Permissions-Policy`, and `Cache-Control: no-store` for `/api/`.

`'unsafe-inline'` for styles remains because the dashboard sets inline
`style` attributes (bars and charts); scripts are never inline.

## Secrets

- Alert tokens are stored in `settings.json` (`0600`) and never sent to the
  dashboard: it gets a description with credentials removed.
- OS credential stores (Keychain, Credential Manager, Secret Service) are not
  used yet; doing so would add per-platform code and a fallback for headless
  Linux. Tracked in the backlog.
- Exports: the anonymised export removes names, notes, IPs and the unique
  half of MAC addresses; reports for tech support include device names by
  design (the user chooses to share them).

## Network behaviour

- Scans are non-intrusive: TCP connects, standard discovery queries (mDNS,
  SSDP, ONVIF, NetBIOS), a UPnP description fetch from the advertising device
  on the local network, and the system `ping`. No logins, no exploits, no
  camera streams.
- Talking to the internet happens only for features the user runs or turns
  on (Doctor, outage log, speed test, list updates, update check, alerts).
- Only scan networks you're allowed to assess.

## Reporting a vulnerability

Please report security problems privately through GitHub's *Report a
vulnerability* (Security tab of the repository) rather than in a public
issue.
