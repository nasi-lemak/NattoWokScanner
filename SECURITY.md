# Security policy

NattoWok scans home networks and keeps a list of the devices on them, so
bugs in it can matter to people's privacy. Thank you for reporting them
carefully.

## Reporting a vulnerability

Please report privately, not in a public issue:

1. On GitHub, open this repository's **Security** tab and choose
   **Report a vulnerability**.
2. If that option isn't there, open an issue that says only that you have
   a security report and would like a private way to send it. Don't
   include details.

Helpful to include: the version (`nattowok --version`), your operating
system, what an attacker needs (same Wi-Fi? a website the user visits? a
paired phone?), steps to reproduce, and what they gain.

This is a small project without a security team or a bug bounty. Reports
are read and answered as soon as possible, and fixes are released and
credited (unless you'd rather not be named).

## Supported versions

Only the latest release gets security fixes.

## What counts

The threat model, with the attackers NattoWok defends against and how, is
in [docs/security-model.md](docs/security-model.md). In short, these are
in scope:

- a website open in the user's browser reaching the local dashboard
  (CSRF, DNS rebinding, framing);
- another device on the same network reaching the dashboard, the phone
  listener or the pairing flow;
- a paired phone doing more than its role allows;
- a device on the network sending crafted names, banners or service data
  that end up executed, rendered as markup, or able to break the app;
- tampered list downloads (manufacturer and flaw lists);
- other local user accounts reading NattoWok's data files.

Out of scope: an attacker who already has the user's account or
administrator rights, or a compromised operating system.

Known open items are listed in [docs/audit.md](docs/audit.md).

## Scanning responsibly

NattoWok only connects to devices; it never logs in, tries passwords or
opens camera video. Only scan networks you own or have permission to
scan.
