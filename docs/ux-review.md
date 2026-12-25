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
  (medium to low), as before. (Changed since: whose device it is no longer
  matters; see [scoring.md](scoring.md).)

## The health score

The review itself didn't change the arithmetic, only what is said about it:

- "Dismissed" becomes "accepted": still there, your decision, not a fix.
  Fixed is only said when a scan or a check looked and the problem was gone.
- The "3 of 4 handled" bar goes away. It added dismissed to fixed.
- The score lists every subtraction, what was accepted, and what wasn't
  checked.

It left two proposals for the owner. **Decided and done since**; the rules
are in [scoring.md](scoring.md):

1. A connected device you don't recognise takes off 8, up to 24 for all of
   them. One you haven't reviewed takes off nothing.
2. No cap on the score. Instead, accepted risks keep counting, and what's
   left to do is shown separately.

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
| R-37 | P1 | Security | When a device with warnings went offline, its warnings left the score, which went up without a word. The arithmetic is the same; the score now says that devices with warnings weren't checked. | fixed |
| R-38 | P3 | Header | A green dot on the settings button that nothing explained. | removed |

## Part 2: second review

Done after the changes above were finished, by two reviewers: the author, and
a separate AI agent that was given the running app, not the author's list or
reasoning. Neither is a study with real people. Both used five points of
view (first-time, returning, frustrated, technical, small screen or keyboard
only) and the same fifteen questions per screen.

The most serious finding, V-01, had been there since the first version. The
browser tests missed it because they set the text directly instead of
pressing keys.

| ID | | Screen | Finding | Result |
|---|---|---|---|---|
| V-01 | P0 | Details | Typing in the name field did nothing, and Tab couldn't leave it: the key handler cancelled every key but Enter. | fixed |
| V-02 | P0 | Overview, Security | A router that never answered was listed as online because the system knows its address: "Working", 100/100 and "UPnP is off, which is good" on a network where nothing answered. | fixed; a router that answers normally, or only at the ARP level, is still listed |
| V-03 | P1 | Overview | When nothing else answered, the headline was "Nothing needs you right now". | fixed |
| V-04 | P1 | Review | "Choose several" started with everything ticked: 75 of 76 devices were one click from being marked as yours. | fixed: starts empty, "Tick all" is a choice |
| V-05 | P1 | Live view | "Help me find it" scrolled its own instructions out of sight, and its highlight disappeared with the first update. | fixed |
| V-06 | P1 | Live view | It told you to unplug things until the device stops answering, even when it wasn't answering to begin with. | fixed |
| V-07 | P1 | Overview | The Internet card and "See what's failing" opened whichever Internet section was used last. | fixed |
| V-08 | P1 | Settings | "Scheduled speed tests: Change" led to a page without a schedule until a plan had been saved. | fixed |
| V-09 | P1 | Settings | Said NattoWok "keeps watching" with automatic scans off. Didn't say that running in the background also turns on scans every 15 minutes. | fixed |
| V-10 | P1 | Scan | "Couldn't find a connected network interface with an IPv4 address": jargon, and no way forward. | fixed |
| V-11 | P2 | Overview | A green "Working" right below "The last scan didn't work". | fixed |
| V-12 | P2 | Details | Warnings weren't in order of severity. | fixed |
| V-13 | P2 | Security | A port opened on the router offered the camera's page, not the router's steps. | fixed |
| V-14 | P2 | Internet | "Nothing wrong here" included steps that weren't checked. | fixed |
| V-15 | P2 | Security | The tab said 4, the headline 3, and the fourth was hidden among tips. | fixed |
| V-16 | P2 | Details | "Usually online between 02:00 and 05:00" after one day. | fixed: needs three days |
| V-17 | P2 | Review | Didn't mention that a device has warnings. | fixed |
| V-18 | P2 | Overview | Later getting-started steps were titles only. | fixed |
| V-19 | P2 | Internet | Its sections had no address, so a reload or a bookmark couldn't return to them. | fixed |
| V-20 | P2 | Devices | With many filters, sorting moved to a row of its own at 1280 px. | fixed |
| V-21 | P3 | Details | Status and address were far down the panel. | fixed |
| V-22 | P3 | Overview | "Also open" could mean open ports. | fixed: "Still to do" |
| V-23 | P3 | Settings | Networks were listed by address range only; "Save a copy" had fewer choices than Export. | fixed. Networks keep their Wi-Fi name, and can be given one |
| V-24 | P3 | Internet | The steps wrapped with broken lines on phones; "Speed D" explained nothing; the advice appeared twice. | fixed |
| V-25 | P3 | Several | "It's a smart home", a progress bar that started half full, a 0/100 ring that looked neutral, "Show all devices" twice. | fixed |

Left as it is:

- About 9 seconds pass before "Can't reach NattoWok" appears. Shorter would
  show it during ordinary Wi-Fi hiccups.
- After a failed first scan, three buttons start a scan. They do the same thing.

Not reviewed: use with a real screen reader, real phones and their keyboards,
Firefox and Safari, and results from real slow or broken connections (the
Internet pages were checked with made-up results).
