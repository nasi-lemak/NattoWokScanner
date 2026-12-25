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
- The health score says what wasn't checked, and what it would be if dismissed warnings counted.
- The dashboard loads only the language it shows, which makes it much lighter on phones.
- Many offline devices are folded into one line in the device list.
- Errors stay on screen until they're closed; a failed scan offers "Try again".
- With `--json`, commands print nothing but JSON, errors included.

### Fixed
- Trust is never carried over to a device that only looks the same.
- Partial scans no longer mark devices offline or problems fixed.
- Devices that have left aren't listed as present for minutes afterwards (Linux).
- Running in the background keeps the dashboard on the address it was opened on.
- Data files can't be damaged by a crash or by two copies writing at once.
