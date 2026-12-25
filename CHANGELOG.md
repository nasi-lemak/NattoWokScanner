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

### Added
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
- The health score says what wasn't checked, and what it would be if the warnings you accepted counted. It lists every point it took off.
- "Dismissed" warnings are now "accepted": still there, your decision, never listed together with fixed ones. The way the score is calculated hasn't changed.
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
