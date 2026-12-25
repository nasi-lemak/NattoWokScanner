# NattoWok Scanner

**See who's on your network, what each device actually is, and whether anything needs fixing, explained in plain language.**

NattoWok is a network scanner in the spirit of Fing. It's built around a different question, though: not just *"what's connected?"* but *"what does this mean for me, and what should I do?"* It's a single Rust binary with a local web dashboard and a scriptable CLI. No account, no cloud, no telemetry.

![Overview](docs/screenshots/dashboard.png)
<sub>Screenshots use sample data.</sub>

## What it does differently

| Everyday frustration | What NattoWok does |
|---|---|
| "Unknown device" with no explanation | Every guess comes with its **reasons** ("Reports Apple model iPhone15,2", "Port 9100 is open (printing)") and a **confidence score**, so you can judge it yourself. |
| Phones showing as "unknown vendor" and looking scary | Recognises **private (randomized) Wi-Fi addresses** and explains that this is a normal privacy feature of phones and laptops. |
| Security warnings full of jargon | Each finding says **what it means and what to do**, in plain language. If something is intentional, **accept the risk**: it leaves your to-do list, but it's never called fixed and still counts in the health score. The score lists every point it took off ([how it works](docs/scoring.md)), and says when something wasn't checked. |
| "The internet is slow" with no idea why | The **Internet doctor** tests each hop (this computer → Wi-Fi → router → internet provider → DNS), tells you **which one is the problem**, and benchmarks DNS servers to suggest a faster one. On Wi-Fi it reads signal strength and counts neighbouring networks on your channel, so it can say *"weak signal, move closer"* or *"crowded channel, switch to 11"* instead of just "Wi-Fi is bad". It also spots Wi-Fi sign-in pages, and scans flag Wi-Fi with no password or outdated (WEP/WPA1) security. |
| Having to remember what changed | A **timeline** of devices joining, leaving, changing address, or opening new ports. Say which devices are yours, and anything new stands out. |
| "Which box is this mystery device?" | Turn on **Live view** and unplug things one at a time. The moment a device stops answering, its row turns red and NattoWok asks *"Is that what you unplugged? Name it."* The name sticks when you plug it back in. |
| "Why can't I print / cast to the TV?" | Open the device and press **Find out why** (or `nattowok why printer`). NattoWok checks whether it's on, whether it **moved to a new address** (and where), whether its printing or casting service still answers, whether it still announces itself so phones can find it, and whether the network blocks discovery or hides devices from each other. Each problem comes with what to do. |
| Phones coming back as "new" after changing their private address | When a newcomer matches a recently offline device, NattoWok **carries the name over** if the device's own name matches *and* something else does too (model, open ports), or asks *"Is this Sam's phone?"* with the reasons. A name is only what a device says about itself, so the "recognised" mark is never carried over on its own: you're asked (and notified) to confirm. Any merge can be **undone**, which splits the two entries and remembers they're different devices. |
| Laptops mixing up home, office and café devices | Each network gets **its own inventory**, told apart by the router's hardware address. If your usual devices show up behind an unfamiliar router, you get a warning about possible impersonation. |
| Needing an account or a phone app | Runs entirely on your computer, with no account. Your network data is only sent anywhere if you set up alerts. |
| Needing root/admin | Discovery works **without root**: TCP probing (a refused connection proves a host is alive), the OS neighbor table, mDNS/Bonjour, UPnP/SSDP and NetBIOS. |
| Explaining your network to whoever helps you with tech | **Export a report** (Markdown) to send them, a CSV for spreadsheets, or JSON for scripts. |
| Not knowing what's reachable from the internet | NattoWok asks your router which ports apps and devices **opened to the internet** (UPnP), and rates each one: remote desktop and databases are serious, game and voice-chat ports are normal. It also spots when your provider shares your public address, so forwards can't actually be reached. |
| Only finding out about a new device when you happen to look | `nattowok service install` keeps NattoWok running in the background (starting at log-in), **scanning on a schedule and sending desktop notifications** for new devices and security issues. No admin rights needed. |
| "Is that device usually here?" | Every device gets a **week view of when it was online**, with a plain summary ("usually online between 18:00 and 08:00"). Times NattoWok wasn't scanning are shown as such, never as "offline". A **Who's home** panel (and `nattowok home`) uses household phones as a stand-in for people. |
| "The internet keeps dropping" and the provider says it's fine | Turn on the **outage log** (`nattowok outages on`, or Internet → Outages in the dashboard). While NattoWok runs it checks once a minute and records every outage: when, how long, and **where the fault was**: this computer, your Wi-Fi or router, or the provider (the router answered, the internet didn't). A week chart shows them, you're notified when the internet comes back after one, and **Report for your provider** gives a dated table of their outages, with the home-side ones listed separately so it's fair. |
| "Wi-Fi is bad upstairs", but where exactly, and what would fix it? | A **Wi-Fi coverage walk**: carry your laptop from room to room and press **Measure here** under Internet → Wi-Fi rooms (or `nattowok coverage here Kitchen`). You get every room's signal side by side, plus advice: where a mesh point would actually help (halfway, where the signal is still decent, not in the dead room), when a room's problem is interference rather than distance, when 5 GHz is the reason, and when your laptop is clinging to a far mesh unit. Measure again after moving things to see the difference. |
| "Am I getting the speed I pay for?" | Enter your plan's speed (`nattowok plan 500/50`, or under Internet → Speed) and every test is compared with it **by time of day**: *"Evenings average 34% of your plan's download speed (21 tests); nights 95%"*. Optionally let NattoWok test once, twice or four times a day at varying times, only on the network you turned it on for, so a phone hotspot is never used up. It points out when Wi-Fi rather than the provider may be the limit. |
| Speed tests that ignore the thing you actually feel | The **speed test** (`nattowok speed`, or Internet → Speed) measures download and upload *and how much delay grows while the line is busy*: the "bufferbloat" behind laggy calls when someone streams. It grades it A–F and names the router setting that fixes it (Smart Queue / SQM), with speeds to set. Results are kept, so you can see whether your provider delivers. |
| "Turn off UPnP in your router"… but where? | NattoWok recognises your router (ASUS, TP-Link, Deco, Netgear, Orbi, eero, Google/Nest, FRITZ!Box, Linksys, UniFi, MikroTik, OpenWrt, D-Link) and every fix comes with **where that setting lives on your model**, plus an "Open router settings" button. Provider-supplied routers get clear general steps. `nattowok router` lists them all. |
| Not knowing your router or camera is a model attackers are going after | Devices are checked against the US cybersecurity agency's (CISA) list of **flaws being used in real attacks**, filtered to home router, camera and storage brands. A match needs both the brand and an exact model name (e.g. a TP-Link reporting "Archer AX21"); the warning says what the flaw is, and whether to update the firmware or, for models the maker no longer fixes, plan a replacement. A few brands whose own software is a frequent target (MikroTik RouterOS, Synology DSM, QNAP, Hikvision, Dahua) get a gentler "keep it updated". `nattowok update-flaws` fetches the current list. |
| Cameras and smart plugs on the same network as your laptop | Flags gadgets that rarely get security updates sharing your main network, and walks you through moving them to the router's **guest/IoT network**. |
| Reviewing a long list of devices is a chore | A **guided review** shows one device at a time: *Yes, it's mine* (name it as you go), *I don't recognise it* (with what to do next), *Help me find it* (switches on Live view) or *Decide later*. You can go back and change any answer, or tick several at once from a list. If NattoWok guessed the type wrong, pick the right one; your choice sticks across scans. |
| Alerts that only reach you at your desk | **Phone alerts** through ntfy (free app, no account), Telegram, Discord or any webhook such as Home Assistant: `nattowok alerts ntfy`, or **Settings** in the dashboard. Tokens are kept in a settings file only you can read and are never shown in the dashboard. |
| Checking on things from the sofa | **Open on your phone**: press the phone button, then **Pair a phone**, and scan the QR code (or type the 8-character code) on the phone; the dashboard opens in its browser, no app needed (`nattowok phone` prints the code in the terminal). Each code works once, for 10 minutes. Choose whether the phone can only look or can also make changes; see and remove paired phones any time. Phone access only works on the network you turned it on for. **Add it to the home screen** (Share → Add to Home Screen on iPhone, ⋮ → Add to Home screen on Android; **Settings** explains) and it opens from its own icon like an app. On a computer, Chrome and Edge can **install it as an app** from **Settings**. |
| Worrying about hidden cameras in a rental or hotel room | **Room check** (`nattowok room-check`, or **Room check** on the Overview tab, handy on your phone) joins the dots for you: devices that answer as ONVIF cameras, open video streams, camera-maker control ports, cheap Wi-Fi chips used in hidden cameras, and nearby Wi-Fi networks named like a camera's hotspot. Results are sorted by evidence (*camera identified*, *probable camera or recording device*, *possible recording device*, *unidentified device*, *no camera indicators detected*), each with its reasons and what to do, plus what limited the check, an honest list of what a network check can't see, and the checks to do by hand. It never says a room is safe. Unplug something and check again: whatever vanished is listed. |
| Wanting automation | `nattowok watch --on-new-device "…"` runs your command when something joins (send a notification, log it, turn on a light). |

### Devices explain themselves

![Device details](docs/screenshots/device.png)

### Security advice you can act on

![Security tab in dark mode](docs/screenshots/security-dark.png)

### Internet doctor

![Internet doctor](docs/screenshots/doctor.png)

## Install

You need [Rust](https://rustup.rs) (stable, 1.89 or newer).

```sh
git clone https://github.com/nasi-lemak/NattoWokScanner
cd NattoWokScanner
cargo install --path .
```

This puts a single self-contained `nattowok` binary in `~/.cargo/bin`. The vendor database and the dashboard are compiled in.

To make packages to hand to other people (a `.tar.gz` or `.zip` with the binary, README and licenses, plus `SHA256SUMS`):

```sh
scripts/build-release.sh                                   # for this computer's platform
CC_x86_64_unknown_linux_musl=clang scripts/build-release.sh x86_64-unknown-linux-musl   # static Linux build
```

For Debian, Ubuntu, Linux Mint, Raspberry Pi OS and other Debian-based systems there's a proper package, with an **app-menu entry** ("NattoWok Scanner") that opens the dashboard:

```sh
rustup target add x86_64-unknown-linux-musl
scripts/build-deb.sh                      # dist/nattowok_<version>_amd64.deb (static, any Debian-based distribution)
sudo apt install ./dist/nattowok_*_amd64.deb
```

For 64-bit ARM pass `aarch64-unknown-linux-musl`, which needs a C compiler for that target.

`cargo install --path . --no-default-features` builds without the features that use HTTPS (speed test, and vendor and flaw-list updates), if you want nothing internet-facing at all.

### Updating and removing

To update, install the new version the same way. Your devices, names and
settings are kept. If NattoWok runs in the background, run
`nattowok service install` again afterwards, so the new version takes over.

To remove NattoWok completely, in this order:

```sh
nattowok service uninstall     # if you had it running in the background
nattowok delete-data           # devices, history, settings, paired phones
cargo uninstall nattowok       # or: sudo apt remove nattowok
```

Leave out `delete-data` to keep your data for later. Removing the program
doesn't stop the background service, so do that first.

## Use

```sh
nattowok            # opens the dashboard at http://localhost:7878 and runs a first scan
nattowok demo       # try it on a made-up network: nothing is scanned or kept
```

Closing the page doesn't stop NattoWok. To stop it, press Ctrl+C in the
terminal, or **Quit NattoWok** at the end of *About NattoWok* in Settings.

The demo uses documentation-only addresses (192.0.2.x), says "Demo data" on
every page, and turns off everything that would touch the real network or
send something (the internet doctor, speed tests, room check, alerts, phone
access). Its data lives in a temporary folder that's deleted when you stop it.

Everything is also available from the terminal:

```sh
nattowok scan                       # find devices, identify them, check for problems
nattowok scan --target 10.0.0.0/24  # scan a specific range (up to /20)
nattowok scan --no-ports --json     # quick scan, machine-readable
nattowok devices                    # everything known on this network, online or not
nattowok doctor                     # why is the internet slow?
nattowok speed                      # speed + lag under load; --history for past results
nattowok plan 500/50                # your plan's speed; then `nattowok plan` compares tests with it (--schedule 2)
nattowok coverage here Kitchen      # measure Wi-Fi in this room (then `nattowok coverage` for all rooms)
nattowok outages on                 # log internet outages (then `nattowok outages` to see them)
nattowok outages report -o isp.md   # a report to send your internet provider
nattowok ports "Hallway camera"     # check ~1,100 ports on one device
nattowok label 192.168.1.52 --name "Hallway camera" --trust --tag outdoor
nattowok label 192.168.1.77 --kind smart_home   # correct a wrong guess (--kind auto undoes it)
nattowok live                       # watch devices answer in real time; unplug one to find it
nattowok merge 192.168.1.88 "Sam's phone"   # tell NattoWok two entries are one device (--undo splits them again)
nattowok why printer                # why can't I print / cast / connect to it?
nattowok wake "Office PC"           # Wake-on-LAN
nattowok export md -o report.md     # a report for whoever helps you with tech
nattowok export anonymised -o sample.json   # scrubbed copy to help improve detection (read it, then share if you like)
nattowok home                       # who's home, going by their phones
nattowok router                     # where your router keeps the settings worth changing
nattowok room-check                 # look for hidden cameras on a rental or hotel Wi-Fi
nattowok phone                      # turn on phone access and pair a phone, view only (--admin: can make changes; --off)
nattowok paired                     # paired phones (--remove ID, --all)
nattowok pair                       # one more pairing code, e.g. for a dashboard on a computer without a screen
nattowok forget --unseen-for 90     # clear out devices you never named that have been gone for 90 days
nattowok networks                   # the networks NattoWok remembers
nattowok licenses                   # licenses of the libraries built in
nattowok networks --name Home       # name the one you're on
nattowok info                       # this computer's network settings
nattowok update-vendors             # fetch the latest manufacturer list from the IEEE
nattowok update-flaws               # fetch CISA's latest list of actively exploited flaws
nattowok check-update               # is a newer NattoWok out? (--daily on: the dashboard checks once a day)
```

Devices can be referred to by name, IP or MAC.

### Naming a mystery device

Every device can be named, unknown ones included. Names are tied to the device's hardware address, so they survive unplugging, reboots and IP changes. To work out which physical box an entry is:

1. Turn on **Live view** at the top of the Devices tab (or run `nattowok live`).
2. Unplug or switch off devices one at a time.
3. When a row turns red with *"stopped answering"*, that's the one. Click **Name it**.

Live view can only follow devices that answer quick checks. The rare device that ignores everything shows *"not answering"* from the start; for those, run a scan before and after unplugging and look at what went offline.

### Checking a room for hidden cameras

Join the place's Wi-Fi, press **Room check** on the Overview tab (or run `nattowok room-check`) and press **Check this room**. Opening the dashboard on your phone first lets you walk around with it.

- **Camera identified**: it answered as an ONVIF video device, describes itself as a security camera over UPnP, or was confidently identified as a camera. A camera isn't necessarily hidden: a doorbell the listing mentions can be legitimate; one that sees a bedroom or bathroom is not.
- **Probable camera or recording device**: camera-like signs that other devices sometimes share too: an ONVIF security device (cameras *and* video recorders), a video stream (RTSP) on a device that isn't a known media player, a camera-maker control port (Dahua 37777, Xiongmai 34567), or a page that calls itself a camera or recorder. A recorder (NVR/DVR) stores video from cameras that may be elsewhere.
- **Possible recording device**: smart-home gadgets, smart speakers and displays (microphones, some cameras), devices with Wi-Fi chips common in cheap cameras (Espressif, Tuya, Beken, AltoBeam…), Tuya's control port, and a video stream on a TV, computer or media server.
- **Unidentified device**: anything NattoWok couldn't identify, *including* devices with private (randomized) Wi-Fi addresses: phones do use those, but that doesn't rule out a camera.
- **No camera indicators detected**: phones, laptops, printers and the router that NattoWok identified with confidence. That is not proof; still look around.
- Nearby Wi-Fi networks named like a camera's own hotspot are listed with their signal strength (only a rough hint of distance).

If no other device answers, the result says it was **unable to check** (the network probably hides devices from each other), and if only part of a large network was scanned it says so.

To find which object a device is, unplug things one at a time and check again: the result lists what has gone since the last check (only compared with a check of the same network within 12 hours). A room check isn't added to your device list. The latest check per network is kept for 3 days by default so that comparison works (`room-checks.json` in the data folder); choose *don't keep them*, 1 day up to 30 days in the Room check tab, or delete them with **Delete room checks now** or `nattowok room-check --forget`.

A clean result is not a guarantee. A network check can't see cameras on another network (the host's private Wi-Fi, mobile data, memory-card only), Bluetooth trackers, phone stalkerware or audio bugs, and sees nothing at all on networks that hide devices from each other (common in hotels; NattoWok tells you when that's the case). The result always ends with the physical checks worth doing: where to look, the flashlight lens trick, your phone's tracker scan, and what to do if you find something.

For scripts: most commands take `--json`, which prints nothing but JSON (a failure is `{"error": "…"}`). Exit codes are 0 for fine, 1 for a failed command, 2 for a typing mistake and 3 when the command worked and found a problem: `doctor` or `why` says something is broken, or `scan --fail-on high` found a serious warning.

### Keep watching in the background

In the dashboard, open **Settings** (the gear) and press **Run in the background**: NattoWok sets itself up to start when you log in, hands over to that background copy, and the page reconnects. **Stop running in the background** undoes it. The same page has **Check for updated lists**, which downloads the latest device-maker and security-flaw lists; the running app starts using them straight away. From a terminal:

```sh
nattowok service install            # scan every 15 min, notify about new devices and issues
nattowok service install --every 60 --no-notifications
nattowok service install --listen 127.0.0.1:9000   # if port 7878 is taken
nattowok service status
nattowok service test-notification
nattowok service uninstall
```

This installs a per-user service (a systemd user unit on Linux, a LaunchAgent on macOS, a log-on task on Windows) that runs the dashboard and scans on schedule. On Windows it isn't reliable yet: by default Windows doesn't start such a task on battery power and stops it after 3 days. Opening `nattowok` afterwards just opens the running dashboard. The interval and notifications can also be changed in **Settings**. Notifications use what your OS already has: `notify-send` on Linux, Notification Center on macOS, toast notifications on Windows.

### Alerts on your phone

```sh
nattowok alerts ntfy                 # makes a private ntfy topic; subscribe to it in the ntfy app
nattowok alerts telegram --token 123456:ABC… --chat 987654321
nattowok alerts discord https://discord.com/api/webhooks/…
nattowok alerts webhook http://homeassistant.local:8123/api/webhook/nattowok
nattowok alerts test                 # send a test to each
nattowok alerts list / remove 2
```

Alerts go out for new devices, new open ports and new security issues found by automatic scans (the background service or the dashboard's "Scan automatically") and by `nattowok watch`. Alerts include device names and addresses and go only to the service you choose; a webhook also receives the event details, including hardware addresses.

### Run your own command on changes

```sh
nattowok watch --interval 300 \
  --on-new-device 'notify-send "New device on Wi-Fi" "$NATTOWOK_MESSAGE"'
```

Hooks receive details as environment variables (`NATTOWOK_EVENT`, `NATTOWOK_MESSAGE`, `NATTOWOK_DEVICE_NAME`, `NATTOWOK_DEVICE_IP`, `NATTOWOK_DEVICE_MAC`, `NATTOWOK_DEVICE_VENDOR`, `NATTOWOK_DEVICE_KIND`). They are never spliced into the command text, so a device can't inject shell commands through its name. `--on-event` fires for every change: devices leaving, returning, changing address, opening ports, new security issues.

## How it works

A scan takes about 5–20 seconds on a typical home network:

1. **Find devices.** Every address in your subnet gets a TCP connect on a few common ports. Open *or refused* both prove the host is alive. The system `ping` is used too when available. Meanwhile NattoWok listens for mDNS/Bonjour and UPnP/SSDP announcements and sends an ONVIF (WS-Discovery) probe, which IP cameras answer.
2. **Read the neighbor table.** Those probes force the OS to ARP every address, so the ARP table reveals even devices that drop all traffic, along with their MAC addresses. The table remembers devices for a while after they leave, so on Linux NattoWok waits for the system to confirm the silent ones.
3. **Ask for names.** Reverse DNS against your router (which usually knows DHCP names), unicast mDNS, and NetBIOS.
4. **Check services.** About 45 ports that matter for identification and security, plus banners and web page titles.
5. **Identify.** Clues from the vendor (embedded IEEE registry, ~40k entries), Bonjour services and TXT records (Apple model ids, Google Cast models, printer models), UPnP descriptions, hostnames, ports and banners each add weighted votes, and the winning kind keeps its reasons.
6. **Advise and remember.** Security rules run, the result is compared with the network's inventory, and changes become timeline events.

Data lives in your OS data folder (`~/.local/share/nattowok`, `~/Library/Application Support/nattowok`, `%APPDATA%\nattowok`), or in `$NATTOWOK_DATA` / `--data-dir`. There's one plain JSON inventory per network.

**Backing up, moving and deleting your data**

```sh
nattowok backup                     # everything in one private file: settings, devices, outages, coverage, speed tests
nattowok restore <file>             # bring it back, here or on another computer; what was there is saved first
nattowok delete-data                # delete everything NattoWok remembers (also in Settings)
```

A backup holds the tokens of any phone alerts you set up, so keep it private. Phone pairings and room checks aren't in it: phones pair again, and room checks are meant to be short-lived. Restoring checks the whole file before changing anything.

## Languages

The dashboard is available in English, Bahasa Melayu, 简体中文, Bahasa Indonesia and தமிழ். It follows your browser's language, and you can change it in **Settings**. Dates and times follow the chosen language.

Everything on the dashboard is translated, including the explanations NattoWok writes about your network: security warnings and the steps to fix them, Internet doctor results, room-check and "why can't I print" results, and the reasons behind each device guess. A few things stay in English on purpose: names of devices, makers and models, menu names in router firmware (so they match what the router shows), and the descriptions in CISA's flaw catalog. The terminal commands, desktop notifications and exported reports are in English. The translations were written by an AI and would benefit from a native speaker's review.

To change or add a translation, edit `web/i18n/strings.py` (the dashboard's own text) or `web/i18n/explanations.py` (text NattoWok writes), one row per English text, and run `python3 web/i18n/build.py`, which checks the rows and writes `web/js/lang-*.js`; `node web/i18n/check.js` checks that every row is reachable. The page translates text as it's shown, so render code doesn't change; anything marked `translate="no"` (device names, addresses, notes) is left alone. When you reword an English sentence in the Rust code, update its row in `explanations.py` too, or it shows in English. A new language needs a column in both tables, an entry in `NAMES` in `build.py`, its name in `web/js/i18n.js`, and its file in `SCRIPTS` in `src/web.rs`.

## Privacy and safety

- **Local only.** Phone alerts, if you set them up, send their text to the service you chose. Apart from that, only six features talk to the internet, and only when you run or turn them on: the Internet doctor (a few TCP connects and DNS queries to Cloudflare, Google and Quad9, plus Google's standard connectivity check), the outage log (the same kind of check, once a minute), the speed test (Cloudflare's public speed-test service, also on a schedule if you turn that on) `update-vendors` (downloads the IEEE's public registry) `update-flaws` (downloads CISA's public list) and the new-version check (asks GitHub where the latest release is; off until you turn it on in **Settings** or run `nattowok check-update`). Checking devices against the flaw list happens on your computer. Nothing about your network is sent anywhere, and results stay on your computer.
- **The dashboard listens on localhost by default.** Every API call needs a random per-run token embedded in the page, which other websites can't read. Requests whose `Host` isn't localhost are refused, which blocks DNS-rebinding attacks. `--listen 0.0.0.0:7878` exposes it on purpose; every other device then has to pair with a one-time code printed in the terminal (`nattowok pair` makes more).
- **Phone access is off until you turn it on.** It then listens on this computer's local-network address too, answering only requests addressed to that address, and only on the network it was turned on for (it pauses on any other network until you allow it there). Each phone pairs once with an 8-character code that works one time and expires after 10 minutes; 10 wrong codes in 10 minutes block pairing for a while. A paired phone gets its own session in an `HttpOnly`, `SameSite=Strict` cookie (never in the address, so it can't leak through history, bookmarks or referrers), which expires after 30 days unused and is removed from the list in the phone menu, `nattowok paired --remove`, or by the phone itself. Phones are *view only* unless you choose *can make changes*; even then, only the computer itself can change phone access and alerts. Only hashes of codes and sessions are stored. The connection is plain HTTP inside your network, so someone else on the same Wi-Fi could read what's shown: use it on networks you trust. Links with `?key=` from earlier versions no longer work; pair the phone again.
- **Saved data stays intact.** Files are written to a temporary file and renamed into place, readable only by you (folders `0700`, files `0600`, also applied to existing data). The dashboard and the command line take a lock before changing the device list or settings, so running both at once can't lose a change. A file that can't be read is set aside as `name.corrupt-DATE` (and the dashboard tells you), never silently overwritten.
- **Polite scanning.** NattoWok only connects. It never logs in, never tries passwords, never opens a camera's video, and only follows UPnP description URLs that point back at the device that announced them.
- **The anonymised export is yours to share or not.** It removes names, notes and tags you added, IP addresses, the unique half of every hardware address (all of it for private addresses), your Wi-Fi name and your public address, and turns personal words in device-announced names into `*`. Nothing is uploaded; read the file before sending it anywhere.
- **The outage log is off until you turn it on.** It then connects to Cloudflare (1.1.1.1), Google (8.8.8.8) and Quad9 (9.9.9.9) on port 443 and asks your DNS server about `example.com`, once a minute while NattoWok runs. Only success or failure is recorded, on this computer, for up to 90 days.
- **Router exposure is read-only.** NattoWok asks the router for its port-forwarding list; it never adds or removes mappings.
- Only scan networks you own or are allowed to scan.

## Limitations

- IPv4 only for discovery. On networks bigger than /22, the /24 around you is scanned unless you pass `--target`.
- Identification is a well-reasoned guess. Devices that reveal nothing about themselves stay "Unknown" rather than being labelled wrongly. Give them a name and NattoWok will remember it.
- Flaw warnings only cover devices that report their model name (most routers do over UPnP; many cameras don't), and NattoWok can't see firmware versions, so a warning means "check you're up to date", not "you're definitely vulnerable". No warning doesn't mean a device is safe.
- Wi-Fi access-point isolation (common on guest networks) hides other devices from any scanner.
- Room check finds cameras on the network you're on and camera hotspots in range; see [Checking a room](#checking-a-room-for-hidden-cameras) for what it can't see. Nearby network names come from the system's last Wi-Fi scan, and recent macOS versions hide them unless the app has Location access.
- The speed test stops early once it has moved about 450 MB, enough for an accurate number on most home connections. Multi-gigabit lines still use somewhat more.
- The coverage walk measures the computer NattoWok runs on, so it needs a laptop on Wi-Fi; a phone's browser can't read its own signal.
- Wi-Fi details come from `nmcli` (NetworkManager, plus the kernel's live signal reading) on Linux, `system_profiler` on macOS and `netsh` on Windows. Recent macOS versions hide the network name unless the app has Location access; signal and channel still work. Windows output is parsed in English.

## Development

```sh
scripts/check.sh                    # formatting, lints and tests: run before pushing
cargo run -- scan                   # run from source
cargo run -- demo --no-open         # the dashboard on fixed demo data, for UI work and browser tests
```

There's no hosted CI; `scripts/check.sh` is the check.

Layout:

| Path | What |
|---|---|
| `src/scan.rs` | Orchestrates a scan |
| `src/probe.rs`, `neighbors.rs`, `mdns.rs`, `ssdp.rs`, `onvif.rs`, `netbios.rs`, `dns.rs` | Discovery primitives |
| `src/room.rs` | Room check for hidden cameras |
| `src/identify.rs` | Explainable device identification |
| `src/security.rs` | Plain-language findings and health score |
| `src/routers.rs` | Brand-specific router setting locations |
| `src/store.rs` | Per-network inventory, change tracking, merging |
| `src/matching.rs` | Recognising devices that return under a new hardware address |
| `src/speedtest.rs`, `src/fetch.rs` | Speed and bufferbloat test; small HTTPS client |
| `src/outages.rs` | Outage log and the report for your provider |
| `src/reach.rs` | "Why can't I connect to it?" troubleshooting |
| `src/coverage.rs` | Room-by-room Wi-Fi coverage walk |
| `src/plan.rs` | Speed vs. your plan by time of day; when scheduled tests run |
| `src/flaws.rs` | Matching devices against CISA's Known Exploited Vulnerabilities list |
| `src/doctor.rs`, `src/wifi.rs` | Internet doctor, Wi-Fi signal and channel readings |
| `src/upnp.rs` | Router port-forwarding (exposure) queries |
| `src/alerts.rs` | Phone alerts (ntfy, Telegram, Discord, webhooks) |
| `src/notify.rs`, `src/service.rs`, `src/settings.rs` | Desktop notifications, background service, preferences |
| `src/web.rs`, `src/web/` | Dashboard server: state, access checks and routes in `web.rs`; background jobs, devices, Internet tab data, settings and phone access in `src/web/` |
| `web/` | Dashboard page, styles and scripts (`web/js/`, loaded in order and sharing one scope), embedded at compile time |
| `src/main.rs`, `src/cli/` | CLI: commands in `main.rs`, options in `cli/args.rs`, terminal output in `cli/output.rs` |
| `scripts/`, `packaging/` | Checks, release archives and the Debian package |

The built-in vendor table in `data/oui.tsv.gz` is generated from the IEEE MA-L registry (people can also refresh theirs with `nattowok update-vendors`, which stores the new list in the data folder):

```sh
curl -o oui.csv https://standards-oui.ieee.org/oui/oui.csv
cargo run --example build_oui -- oui.csv data/oui.tsv.gz
```

The built-in flaw list in `data/flaws.json` is filtered from CISA's catalog the same way `nattowok update-flaws` does it:

```sh
curl -o kev.json https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
cargo run --example build_flaws -- kev.json
```

## License

MIT
