# Platform capabilities

What works where. "Degraded" means it works with less information or less
reliably, and says why. Taken from the code (references point to the
[engine audit](audit/engine.md#platform-capability-table)) and kept current
as things change. Nothing here has been tested on real macOS or Windows
machines (see [release-readiness.md](release-readiness.md)); the Linux column is the one exercised by the
test suite and by hand.

| Capability | Linux | macOS | Windows |
|---|---|---|---|
| TCP discovery and port checks | yes | yes | yes |
| ICMP ping (system `ping`) | yes; **degraded** where unprivileged ping is blocked (some containers) | yes | yes; **degraded** on non-English Windows (output parsing, COR-19) |
| ARP / neighbour table (MAC addresses) | yes (`/proc/net/arp`, `arp -an`) | yes (`arp -an`) | yes (`arp -a`) |
| Confirming that a silent device is still here | yes (rechecked by the kernel) | no: it can be listed for up to about 20 minutes after leaving | no: same |
| mDNS, SSDP/UPnP, ONVIF, NetBIOS | yes | yes | yes (a firewall prompt may block replies) |
| IPv6 discovery | no | no | no |
| Wi-Fi name, signal, channel, security | **degraded**: needs NetworkManager (`nmcli`) | yes; the Wi-Fi name needs Location permission; no BSSID | **degraded**: English-only `netsh` parsing |
| Nearby Wi-Fi networks (room check hotspots, channel advice) | with `nmcli` | yes | English `netsh` |
| Coverage walk | as Wi-Fi | yes, but no mesh access-point advice (no BSSID) | as Wi-Fi |
| Desktop notifications | `notify-send` (libnotify) | `osascript` | PowerShell toast |
| Background service | systemd user unit (not on non-systemd distributions) | LaunchAgent (never tried) | **degraded**: scheduled task at log-in, which Windows doesn't start on battery and stops after 72 hours (RR-01) |
| Speed test, outage log, Doctor | yes | yes | yes (router ping as above) |
| Wake-on-LAN | yes | yes | yes |
| Private data files (`0600`/`0700`) | yes | yes | relies on the user-profile ACL |
| Cross-process lock | yes (`flock`) | yes (`flock`) | yes (`LockFileEx`) |
| Phone access listener on the LAN address | yes | yes (the firewall may ask) | yes (the firewall may ask) |

**In a container:** run with host networking, otherwise only the container's
own virtual network is visible. ARP and multicast discovery don't cross
Docker's default bridge.

**Unprivileged by design:** NattoWok never needs root or administrator
rights. Raw-socket techniques (ARP sweeps, SYN scans, passive capture) are
deliberately not used.
