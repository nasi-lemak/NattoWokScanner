# Release readiness, 0.1.0

Assessed on 25 December 2026, on Linux (x86-64), including the changes from
B-044. Nothing has been released.

**Recommendation: don't release for all platforms yet.** Linux is ready for
a first release, best after a few days on a real home network (RR-10). Windows
and macOS aren't: neither has ever run NattoWok for real (RR-02).

## What was checked

| Area | Result | How |
|---|---|---|
| Linux | works | all tests; static build; real scans on simulated networks |
| Windows | builds; all 195 tests pass and the demo runs **in Wine** | Wine shows programs no network, so scanning, Wi-Fi, notifications and the background task weren't exercised |
| macOS | type-checks only (Apple silicon, without the HTTPS features) | never run |
| Oldest Rust promised (1.89) | compiles | the README said 1.88; corrected |
| Install, .deb | installs, runs, has an app-menu entry, removes cleanly | on Ubuntu 24.04, amd64. ARM not built |
| First run | dashboard answers within 0.1 s, scan starts by itself; no network, an empty network and a silent router each get their own explanation | simulated networks |
| Upgrade | data from the version before opens with names, answers and history kept, and the other way round | same data folder, both versions |
| Uninstall | service, data and program can each be removed; nothing left but an empty lock file | Linux, with a stand-in for `systemctl` |
| Privacy | first run and scan contact only the local network and the computer's own DNS server | every connection recorded with `strace` |
| Privacy, files | data files are readable by their owner only | Linux |
| Accessibility | no violations found by axe: light, dark, phone; the main journeys work by keyboard | Chromium. No screen reader, Firefox or Safari |
| Error recovery | damaged files are set aside and named; killing it while saving leaves the file whole; port taken, no network, full disk and an unusable data folder say what happened | caused on purpose |
| Dependencies | no known vulnerabilities (after the updates below) | `cargo audit` |

Performance, release build:

| | Measured |
|---|---|
| Program size | 10.7 MB, .deb 3.9 MB |
| Scan of 254 addresses, nothing answering | 4.6 s |
| Memory, small network | 19 MB |
| Memory, 1,000 devices (250 connected) and 2,000 events | 50 MB |
| Dashboard data, 1,000 devices | 20 ms and 935 kB when something changed; nothing is sent when it hasn't |
| Page render, 300 devices | 10 to 23 ms |
| Processor while idle | about none |

## Fixed during this assessment

- After an update, `nattowok service install` left the old version running on
  Linux until the next log-in. It restarts now. (Windows gets the same
  treatment, untested.)
- A scan that couldn't be saved, for example on a full disk, showed only an
  error in the terminal. It shows what it found, then the error, naming the file.
- Eight published vulnerabilities in `rustls`, `rustls-webpki` and
  `serde_json`: updated. None was found to be exploitable here, but a release
  shouldn't ship them.
- A `%` or `$` in the program's or data folder's path broke the Linux service.
- The README had no steps for updating or removing, and named the wrong Rust
  version. "Found 1 devices".

Fixed right after it:

- RR-04: the licenses of the 123 libraries built in are in the packages and
  in the program (`nattowok licenses`, or Settings). `scripts/licenses.py`
  collects them, and `scripts/check.sh` fails when the list is out of date.
  This is a careful collection, not legal advice.
- RR-06: Settings has **Quit NattoWok**, for a copy opened from the app menu.
- RR-17: the build scripts follow a custom Cargo target folder.
- RR-01, **not yet tried on real Windows**: the background service was a
  scheduled task with Windows' default settings, which
  [doesn't start on battery power](https://learn.microsoft.com/en-us/windows/win32/taskschd/taskschedulerschema-disallowstartifonbatteries-settingstype-element)
  and [is stopped after 72 hours](https://learn.microsoft.com/windows/win32/taskschd/tasksettings).
  NattoWok now sets both itself. The task also starts only for the person who
  turned it on, which is what Windows
  [accepts without administrator rights](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsch/d90eccec-83e9-450c-b144-17633c47be9a).
  Checked: the task file fits Microsoft's published format, and install,
  lookup and removal work with Wine's `schtasks`. Wine doesn't store the
  command or the log-on trigger, so whether the task starts is unproven.

## Remaining findings

### P0: loses data, exposes people or doesn't work at all

None found.

### P1: fix before releasing on that platform

| ID | Platform | Finding |
|---|---|---|
| RR-02 | Windows, macOS | **Never run on a real computer.** Finding devices, Wi-Fi details, notifications, the background service, the firewall prompts and phone access are unproven there. |

### P2: should be fixed or said in the release notes

| ID | Platform | Finding |
|---|---|---|
| RR-03 | Windows | Ping and Wi-Fi reading assume English Windows (COR-19). |
| RR-05 | all | No ready-made downloads yet: installing means having Rust. Packages wouldn't be signed, so Windows and macOS will warn about them. |
| RR-07 | macOS | Recent versions ask before a program may reach the local network. Whether the background service gets asked, or silently finds nothing, isn't known. |
| RR-08 | all | Phones connect over plain HTTP. On a shared network, someone there could read what the phone sees and take over its session (B-014). It's explained in [security-model.md](security-model.md). |
| RR-09 | all | Translations were written by an AI and not reviewed by native speakers. |
| RR-10 | all | Not tried on a real home network, on a real phone, with a screen reader, or in Firefox or Safari. |
| RR-11 | Linux | Removing the package or program doesn't stop the background service or delete the data. The README now gives the order; the package itself doesn't warn. |
| RR-12 | macOS, Windows | A device can stay listed for a while after leaving, because these systems don't say which address-table entries are current (COR-08). |
| RR-13 | all | Flaw warnings go by brand and model, not firmware version (COR-13). Two devices behind some repeaters can be taken for one (COR-14, COR-21). |

### P3: can wait

| ID | Finding |
|---|---|
| RR-14 | `chrono`, the date library, is no longer maintained. No known vulnerability. |
| RR-15 | The dashboard's data isn't compressed. Only noticeable with hundreds of devices on a slow phone connection. |
| RR-16 | The newest `rustls` marks the encryption library used here as outdated (no post-quantum support), so its update was held at 0.23.47. |
| RR-18 | Unrecognised phones that sleep through a scan stop counting in the score until the next one, so it can move by 8 points without anything being done. The score says why. |
| | Still open from the audit: COR-24, COR-26 to COR-30, COR-32, SEC-14, UX-15, UX-19, UX-22, UX-26 ([audit.md](audit.md)). |

## Before a release

1. A few days of use on a real home network, with a phone paired.
2. Then either release for **Linux only**, calling Windows and macOS untested,
   or go through install, scan, background service, phone and uninstall once
   on a real Windows computer (steps below) and a real Mac.
3. Build the packages, check them against `SHA256SUMS`, install each one.
4. Put the "Good to know before updating" part of the changelog in the release
   notes.

## Trying the background service on Windows

In PowerShell, not as administrator, in the folder with `nattowok.exe`:

1. `.\nattowok.exe service install`. It should not ask for a password or
   administrator rights, and <http://localhost:7878/> should open.
2. `.\nattowok.exe service status` should say it's installed and running.
3. Sign out and in again. No black window should appear, and the page should
   open again after a moment.
4. On a laptop: unplug the charger, then sign out and in again. Still there?
5. Leave it for more than 3 days without signing out. *What changed* and the
   last scan time should carry on.
6. Run `.\nattowok.exe service install` once more. It should still be one
   copy: `Get-Process nattowok` lists one.
7. `.\nattowok.exe service uninstall`. `Get-Process nattowok` should find
   nothing, and nothing should start at the next sign-in.
