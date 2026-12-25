# The health score

One number for how healthy the network is, from 0 to 100. It's worked out in
one place (`security::rate`), stored with the scan report, and read from there
by the dashboard, the command line, `--json`, the JSON export and the Markdown
report. Nothing else does the arithmetic.

## The rules

Start at 100 and subtract:

| What | Points |
|---|---|
| High-risk warning | 20 |
| Medium-risk warning | 8 |
| Low-risk warning | 3 |
| Information | 0 |
| Connected device you said you don't recognise | 8 each, 24 at most for all of them together |

The result is never below 0. Nothing else limits it: there is no ceiling that
depends on what was accepted.

1. **Only an answer counts against a device.** One you haven't reviewed yet,
   new or not, takes nothing off for that. Warnings about it count as they
   would for any other device.
2. **Offline devices take nothing off.** One you don't recognise stays in the
   list, marked, with its history, and is listed under the score with 0
   points. It counts again when it's back. "Forget devices gone for months"
   leaves it alone.
3. **Accepting a risk doesn't change the score.** The risk is still there. It
   leaves the list of things to do, nothing else.
4. **One problem is subtracted once**, at its most serious:
   - A service open on a device and the same service opened to the internet.
   - Several internet openings that lead to the same service.
   - Several addresses using the router's hardware address.
   - "Smart-home gadgets share your network" is always low risk. It used to
     become medium when a gadget had a warning, which counted that warning
     twice.
   - An unknown service opened to the internet is low risk, whoever's device
     it is. It used to be medium for any device not marked as yours, which
     counted against devices nobody had reviewed, and would now count twice
     for ones you don't recognise. It stays medium when NattoWok can't tell
     which device it leads to.

## Health and things to do

They answer different questions, so they're separate values:

- **Health** (`health_score`, itemised in `score_lines`): how is the network?
- **Still to do** (`outstanding`): what's waiting for you? Warnings you
  haven't accepted, connected devices you don't recognise, and devices to
  review.

So "nothing left to do" next to 72/100 is a normal result: you accepted risks
that are still there.

## In `--json` and the JSON export

```json
"health_score": 72,
"score_lines": [
  { "kind": "warning", "title": "Garden camera has Telnet open (port 23)",
    "points": 20, "accepted": true, "finding_id": "port-23:…", "device_id": "…" },
  { "kind": "unrecognised_device", "title": "Tablet", "points": 8, "device_id": "…" },
  { "kind": "warning", "title": "…", "points": 0, "uncounted": "same_problem" }
],
"outstanding": { "high": 0, "medium": 0, "low": 0, "unrecognised": 1, "to_review": 0 }
```

`uncounted` says why a line takes off 0: `same_problem`, `device_limit` or
`offline`. The points of all lines add up to what was subtracted (before
stopping at 0).

`score_with_dismissed` is gone: it is what `health_score` means now.

The CSV export lists devices only and has no score. The anonymised export has
neither.

## What it doesn't tell

`score_gaps` lists what the scan couldn't check. 100 means none of NattoWok's
checks found a problem, not that there is none.
