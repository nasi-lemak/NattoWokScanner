#!/bin/sh
# Runs the same checks CI would: formatting, lints, tests. Run before pushing.
set -e
cd "$(dirname "$0")/.."
cargo fmt --check
# Dashboard translations: placeholders match, no conflicting duplicates.
python3 web/i18n/build.py
# Every translation entry resolves to itself in the real engine (needs Node).
if command -v node >/dev/null 2>&1; then node web/i18n/check.js; fi
# Every library that's built in has its license in the packages.
python3 scripts/licenses.py --check
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --no-default-features -- -D warnings
cargo test
