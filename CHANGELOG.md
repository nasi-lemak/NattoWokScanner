# Changelog

What changed for people who use NattoWok. The detailed log, with how each
change was checked, is in
[docs/implementation-progress.md](docs/implementation-progress.md).

## Unreleased (will be 0.1.0)

### Good to know before updating
- **Phones need to pair again.** The permanent access key is gone. Each phone pairs with a code that works once.
- **Devices are called offline later.** They must miss two scans in a row by default; phones, tablets and watches more.
- **Room checks are deleted after 3 days** unless you change that.
- **`nattowok doctor` and `nattowok why` exit with code 3** when something is broken, so scripts can tell.

- **The health score counts differently, so yours may drop.** Risks you accepted now count, because they're still there, and each connected device you marked "I don't recognise it" takes off 8 points (24 at most). A device you haven't reviewed takes off nothing. [How it works](docs/scoring.md).
- **For scripts:** in JSON, `score_with_dismissed` is gone; `health_score` is that number now. `score_lines` and `outstanding` are new.

### Added
- Quit NattoWok, in Settings: closing the page never stopped it, and opened from the app menu there was no other way.
- `nattowok licenses`, also in Settings: the licenses of the libraries built in.
- Names for your networks: in Settings, or `nattowok networks --name Home`. Without one, the Wi-Fi name is shown, also when you're on a cable.
- An Overview tab, a Settings page and a short getting-started list.
- "Check again" on each warning, to confirm a fix.
- Search and filters for what changed.
- `nattowok demo`: a made-up network to try everything on.
- `nattowok backup`, `restore` and `delete-data`.
- Undo for removed devices, alerts and rooms.
- Devices nobody named that have been gone for 3 months can be forgotten together: in the device list, with `nattowok forget --unseen-for 90`, or automatically (Settings, off by default).
- `nattowok scan --fail-on high` for scripts, and `nattowok service install --listen` for another address.
- The dashboard in Malay, Simplified Chinese, Indonesian and Tamil. The translations were written by an AI and haven't been reviewed by native speakers.

### Changed
- Phones pair as "can only look" or "can make changes", and can be removed one by one.
- The health score lists every point it took off and says what wasn't checked. What's left to do is shown separately, so "nothing left to do" can sit next to a score below 100.
- One problem is subtracted once: a service that's open on a device and also to the internet counts at its most serious, not twice.
- "Dismissed" warnings are now "accepted": still there, your decision, never listed together with fixed ones.
- Each device is yours, not recognised, or to review, and every count, filter, badge, report and command agrees. Answers can be changed or undone at any time.
- "They're all mine" is now a list that starts empty: you tick which ones, and only those change.
- The device list starts right below the search box; its four cards became filters with counts. "Live" is now "Live view", at the top of the tab.
- Internet check results show the problem first and use words instead of "pass" and "fail".
- The phone's Back button closes a device's details instead of leaving the page.
- The dashboard loads only the language it shows, which makes it much lighter on phones.
- Many offline devices are folded into one line in the device list.
- Errors stay on screen until they're closed; a failed scan offers "Try again".
- With `--json`, commands print nothing but JSON, errors included.

### Fixed
- On Windows the background service no longer stops after 3 days or stays off on battery power. Not yet tried on a real Windows computer.
- After an update, `nattowok service install` now starts the new version. On Linux the old one carried on until the next log-in.
- `nattowok scan` shows what it found even when it can't be saved, for example on a full disk.
- Libraries with known vulnerabilities were updated.
- The name field in a device's details can be typed in. It ignored every key, and Tab couldn't leave it.
- A router that didn't answer the scan is no longer shown as working, and a scan where nothing else answered says so instead of "Nothing needs you right now".
- "Not on a network" says so, with what to do.
- Devices marked "I don't recognise it" no longer come back as "not reviewed" after a finished review.
- "Working" is only shown for something checked recently.
- "Saved" is only said when it was saved.
- The score says when devices that had warnings are offline, instead of quietly going up.
- Trust is never carried over to a device that only looks the same.
- Partial scans no longer mark devices offline or problems fixed.
- Devices that have left aren't listed as present for minutes afterwards (Linux).
- Running in the background keeps the dashboard on the address it was opened on.
- Data files can't be damaged by a crash or by two copies writing at once.
