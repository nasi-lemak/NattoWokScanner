#!/bin/sh
# Runs the same checks CI would: formatting, lints, tests. Run before pushing.
set -e
cd "$(dirname "$0")/.."
cargo fmt --check
# Dashboard translations: placeholders match, no conflicting duplicates.
python3 web/i18n/build.py
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --no-default-features -- -D warnings
cargo test
