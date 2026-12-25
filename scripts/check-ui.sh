#!/bin/sh
# Uses the dashboard like a person would, on the demo network. Optional: needs
# Node and Playwright with Chromium (npm install -g playwright, then
# playwright install chromium). Run it after changing anything in web/.
set -e
cd "$(dirname "$0")/.."
cargo build -q
pids=""
trap 'kill $pids 2>/dev/null || true' EXIT INT TERM
port=${PORT:-7981}
# The checks change things, so each has a demo of its own.
for x in 0 1 2; do
    target/debug/nattowok demo --no-open --listen 127.0.0.1:$((port + x)) >/dev/null &
    pids="$pids $!"
done
sleep 2
node web/tests/journeys.js "$port" & a=$!
node web/tests/review.js "$((port + 1))" & b=$!
node web/tests/score.js "$((port + 2))" & c=$!
failed=0
for t in $a $b $c; do wait "$t" || failed=1; done
exit $failed
