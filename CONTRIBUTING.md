# Contributing

Thanks for helping. NattoWok is a single Rust binary with a dashboard
written in plain HTML, CSS and JavaScript (no build step). This page
covers how to build it, check a change, and what a change should come
with.

## Build and run

You need Rust (the version in `rust-version` in `Cargo.toml` or newer).
Python 3 is needed to rebuild translations; Node is optional and adds one
more translation check.

```sh
cargo run                      # the dashboard, scanning your network
cargo run -- demo --no-open    # the dashboard on fixed demo data
cargo run -- scan              # a scan in the terminal
```

`nattowok demo` serves a made-up network and refuses anything that would
touch the real network, so it's the easiest way to work on the dashboard
or take screenshots.

Building without HTTPS support (no speed test, list downloads or update
check) must keep working:

```sh
cargo build --no-default-features
```

## Check a change

```sh
scripts/check.sh
```

This runs formatting, the translation build and checks, clippy for both
feature sets (warnings are errors) and all tests. There is no hosted CI
that runs automatically; this script is the check, so run it before you
push or open a pull request.

After changing the dashboard, also run `scripts/check-ui.sh`. It goes through
the main journeys in a real browser, on the demo network. It needs Node and
Playwright, which is why it's separate.

For dashboard changes, also try the change in a browser, at phone width
too, with a keyboard, and in dark mode.

After changing dependencies, run `python3 scripts/licenses.py`. It collects
the licenses of everything built in; the checks fail if you forget.

## What a change should include

- **Tests** for new behaviour and for fixed bugs. Rules about presence,
  identity, findings and data files live in `src/store.rs`,
  `src/matching.rs` and `src/security.rs`, each with tests next to it.
- **Translations** for new user-visible text: add a row to
  `web/i18n/strings.py` (dashboard text) or `web/i18n/explanations.py`
  (text the Rust code writes), then run `python3 web/i18n/build.py`. If you
  can't translate a row, add it with the English text in every column and
  say so in the pull request. If you reword an English sentence in Rust
  code, update its row too. Don't describe translations as reviewed by
  native speakers unless they were.
- **Docs**: the README when behaviour changes; `docs/audit.md` and
  `docs/improvement-backlog.md` when a finding or item changes status;
  a dated entry in `docs/implementation-progress.md` for larger changes.

## Writing for users

Text in the app is read by people who aren't network experts:

- Say what was found and what to do, in plain words.
- Don't promise more than the checks show. "No camera indicators detected"
  rather than "no cameras"; "no problems found in the checks NattoWok
  runs" rather than "secure".
- Prefer an action with an undo over a confirmation dialog, and a
  confirmation over an action that can't be undone.

## Safety rules for code

- Treat everything a device sends (names, banners, service records, UPnP
  data) as hostile: it's cleaned at intake (`src/untrusted.rs`) and must
  be escaped wherever it's shown.
- Write data files only through `src/files.rs` (atomic, private, locked).
- Never add a network call that runs without the user turning a feature
  on, and list any new one in the README's privacy section.
- Scanning only connects: never log in, try passwords or open video.

## Where things are

See the layout table in the README's Development section and
[docs/architecture.md](docs/architecture.md).

## Security issues

Please don't open public issues for vulnerabilities; see
[SECURITY.md](SECURITY.md).
