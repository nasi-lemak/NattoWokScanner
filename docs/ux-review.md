# UX review

What was found on every screen, what was decided, and what was left. Part 1
(findings and decisions) was written before the changes; part 2 is a second
review of the result.

P0: misleading, unsafe or unusable. P1: real friction in common tasks.
P2: discoverability, consistency, accessibility. P3: polish.

## What the words mean

One definition each, used by every counter, filter, badge, queue, export and
the command line.

| Word | Meaning | Where it comes from |
|---|---|---|
| **New** | Seen for the first time in the latest scan, and connected now. Says nothing about whose it is. | `is_new` and `online` |
| **Yours** (recognised) | You said it's yours. "Trusted" is the stored field's name; people only see "yours". | `review: "yours"` |
| **Not recognised** | You said you don't know it. This is an answer, so it no longer counts as "to review", and nothing marks it as yours in bulk. | `review: "unrecognised"` |
| **To review** | Connected, and you haven't said either. | `review: "to_review"` |
| (no label) | Not connected and never answered for. It's asked about when it comes back. | `review: "later"` |
| **Offline** | Didn't answer enough scans in a row, or asleep, or outside the scanned range. Independent of whose it is. | `online`, `status` |

- The router and this computer are never "to review".
- The server works the state out once (`Device::review`), and the page reads it.
- An answer replaces the previous one: "yours" clears "not recognised" and the
  other way round. Taking an answer back returns the device to "to review".
- Yours doesn't mean safe. Every security check runs the same for it. It means
  NattoWok stops pointing the device out as unknown, shows phones under "Who's
  home", keeps its entry when tidying up devices gone for months, and rates a
  port it opened to the internet that NattoWok can't name one step lower
  (medium to low), as before.

## The health score

**The arithmetic isn't changed.** 100, minus 20 for each high-risk warning, 8
for medium, 3 for low, 0 for information, never below 0. Warnings you accepted
aren't subtracted.

What changes is what's said about it:

- "Dismissed" becomes "accepted": still there, your decision, not a fix.
  Fixed is only said when a scan or a check looked and the problem was gone.
- The "3 of 4 handled" bar goes away. It added dismissed to fixed.
- The score lists every subtraction, what was accepted, and what wasn't
  checked.

Proposals that would change its meaning, **not implemented**; they need a
decision:

1. Count a connected device you don't recognise (for example −8).
2. Cap the score (for example at 85) while a high-risk warning is accepted.

## Findings

| ID | | Screen | Finding | Result |
|---|---|---|---|---|
| R-01 | P0 | Devices | After a finished review "Not reviewed" stayed above zero: the counter and filter included devices marked not recognised, the queue didn't. The command line and the "haven't reviewed" note counted a third way. | fixed |
| R-02 | P0 | Details | Ticking "I recognise this device" kept its "Not recognised" badge. | fixed |
| R-03 | P0 | Review | Enter in the name box marked the device as yours. | fixed |
| R-04 | P0 | Security | The progress bar called dismissed warnings "handled", together with fixed ones. | fixed |
| R-05 | P0 | Overview | "Network: Working" and "Internet: Working" were green from results days old. | fixed |
| R-06 | P0 | Details | "Name saved" appeared even when saving had failed. | fixed |
| R-07 | P1 | Details, phone | Back left the page instead of closing the details. | fixed |
| R-08 | P1 | Devices | Four equal cards repeated the Overview tiles and the filters, and pushed the list below the fold on phones. | fixed |
| R-09 | P1 | Devices | Filters had no counts, and "no devices match" offered no way to clear them. | fixed |
| R-10 | P1 | Devices | Live looked like a sixth filter. | fixed |
| R-11 | P1 | Review | No way back to the previous device, no way to change an answer, skipped devices were only a number. | fixed |
| R-12 | P1 | Review | "Help me find it" could only be left through a message that disappeared after 9 seconds. | fixed |
| R-13 | P1 | Review | "They're all mine" listed the devices as one long sentence in a browser prompt, all or nothing. | fixed |
| R-14 | P1 | Review | A device you don't recognise got advice once, in the last step, and was then never mentioned again while still connected. | fixed |
| R-15 | P1 | Security | The affected device was small print at the bottom of the card. | fixed |
| R-16 | P1 | Security | The score gave no account of itself. | fixed |
| R-17 | P1 | Scan | A finished scan said nothing: whether it worked, or what it found. | fixed |
| R-18 | P1 | Scan | When nobody but this computer answered, an almost empty list was shown as a normal result. | fixed |
| R-19 | P1 | Export | No way to export on a phone. | fixed |
| R-20 | P1 | Details, view-only phone | Name, notes and buttons looked usable and then failed. | fixed |
| R-21 | P2 | All | The age of the scan was shown up to three times on one screen. | fixed |
| R-22 | P2 | Internet | Results were labelled "pass", "warn", "fail", "skip"; working steps took as much room as the broken one. | fixed |
| R-23 | P2 | Details | Twelve technical rows with equal weight; "87% sure" without saying what that means. | fixed |
| R-24 | P2 | Details | No link to what happened to a device. Entries about forgotten devices did nothing when pressed. | fixed |
| R-25 | P2 | All | Browser prompts with untranslated buttons for destructive questions. | fixed |
| R-26 | P2 | All | Buttons and filters about 29 px high on touch screens. | fixed |
| R-27 | P2 | Header | Three icon-only buttons explained only by hovering. | fixed |
| R-28 | P2 | Details | The name can be edited, but only looked like it when hovered. | fixed |
| R-29 | P2 | Security | Accepted warnings were faded to 55%, below readable contrast. | fixed |
| R-30 | P2 | All | One thing, several words: issues/warnings/findings, trusted/yours/recognised, not reviewed/to review. | fixed |
| R-31 | P2 | Overview | "Needs attention" repeated the main message right above it. | fixed |
| R-32 | P2 | Tabs | Every tab opened at the scroll position of the last one. | fixed |
| R-33 | P3 | All | A coloured stripe on every box and a shadow on every row: loud, and no longer meaningful. | fixed |
| R-34 | P3 | Wide screens | Header and tabs ran to the edges while the content stayed centred. | fixed |
| R-35 | P3 | Security, phone | The score panel overflowed. | fixed |
| R-36 | P3 | Demo, phone | The demo note took four lines on every screen. | fixed |
