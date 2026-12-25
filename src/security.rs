//! Plain-language security advice. Each finding says what it means and what
//! to do, and has a stable id so people can dismiss it.

use std::collections::HashSet;

use crate::model::{
    Device, DeviceKind, Finding, FixTopic, NetworkInfo, Outstanding, PortMapping, Review, RouterExposure, ScanReport,
    ScoreKind, ScoreLine, Severity, Uncounted,
};
use crate::wifi::{SecurityRisk, WifiInfo};

fn finding(
    id: String,
    severity: Severity,
    title: String,
    explanation: &str,
    fix: &str,
    device: Option<&Device>,
) -> Finding {
    Finding {
        id,
        severity,
        title,
        explanation: explanation.to_string(),
        fix: fix.to_string(),
        device_id: device.map(|d| d.id.clone()),
        ignored: false,
        topic: None,
    }
}

/// Findings about one device, based on what it exposes.
/// The port and device a warning about an open port is for.
pub fn port_of(finding_id: &str) -> Option<(u16, &str)> {
    let (port, device) = finding_id.strip_prefix("port-")?.split_once(':')?;
    Some((port.parse().ok()?, device))
}

/// How sure (in percent) NattoWok must be of a device's type before a warning
/// relies on it.
const SURE_OF_KIND: u8 = 60;

pub fn device_findings(d: &Device) -> Vec<Finding> {
    let mut out = Vec::new();
    let name = d.display_name().to_string();
    // Something else can listen where Telnet or FTP usually does. When it said
    // so itself, it isn't what the port number suggests.
    let something_else = |port: u16| {
        d.open_ports.iter().find(|p| p.port == port).and_then(|p| p.banner.as_deref()).is_some_and(|b| {
            matches!(port, 21 | 23) && ["SSH-", "HTTP/", "RFB ", "<!DOCTYPE", "<html"].iter().any(|s| b.starts_with(s))
        })
    };
    let mut add = |port: u16, severity: Severity, what: &str, explanation: &str, fix: &str| {
        if d.has_port(port) && !something_else(port) {
            out.push(finding(
                format!("port-{port}:{}", d.id),
                severity,
                format!("{name} has {what} open (port {port})"),
                explanation,
                fix,
                Some(d),
            ));
        }
    };

    add(
        23,
        Severity::High,
        "Telnet",
        "Telnet sends passwords as plain text and is the #1 way botnets such as Mirai take over cameras and routers, usually with factory-default passwords.",
        "Turn off Telnet in the device's settings and update its firmware. If you can't, change its password and move it to a guest or IoT network.",
    );
    add(
        2375,
        Severity::High,
        "the Docker API without encryption",
        "Anyone on your network can control Docker on this machine, which is the same as having full administrator access to it.",
        "Stop exposing Docker on TCP 2375. Use the local socket, or port 2376 with TLS certificates.",
    );
    add(
        21,
        Severity::Medium,
        "FTP",
        "FTP sends usernames, passwords and files unencrypted, so anyone on the network can read them.",
        "Switch to SFTP or SMB with encryption, or turn FTP off if you don't use it.",
    );
    add(
        3389,
        Severity::Medium,
        "Windows Remote Desktop",
        "Remote Desktop is a frequent target for password guessing and ransomware. On a home network it's fine only if you use it on purpose and have a strong password.",
        "If you don't use Remote Desktop, turn it off in Windows Settings > System > Remote Desktop. If you do, make sure Network Level Authentication is on and never forward this port on your router.",
    );
    add(
        5900,
        Severity::Medium,
        "VNC screen sharing",
        "VNC often has a weak or no password and lets someone see and control the screen.",
        "Turn off screen sharing if you don't use it, or set a strong password and limit it to specific users.",
    );
    add(
        6379,
        Severity::Medium,
        "a Redis database",
        "Redis usually has no password by default; anyone on the network can read or change its data, and sometimes run commands.",
        "Bind Redis to localhost or set `requirepass`, and enable protected mode.",
    );
    add(
        27017,
        Severity::Medium,
        "a MongoDB database",
        "Older or misconfigured MongoDB installs allow anyone to read and delete data without a password.",
        "Enable authentication and bind MongoDB to localhost unless other machines need it.",
    );
    add(
        9200,
        Severity::Medium,
        "Elasticsearch",
        "Elasticsearch without security enabled lets anyone on the network read or delete all of its data.",
        "Enable Elasticsearch security (it's on by default from version 8) or bind it to localhost.",
    );
    add(
        1883,
        Severity::Low,
        "an MQTT broker without TLS",
        "MQTT controls smart-home devices. Without a password, anything on your network can switch your devices or read their sensors.",
        "Require a username and password on the broker, or use port 8883 with TLS.",
    );
    add(
        5555,
        Severity::High,
        "Android debugging (ADB)",
        "ADB over the network gives full control of an Android device or TV to anyone on the network, without a password.",
        "Turn off 'ADB debugging' / 'Network debugging' in the device's Developer options.",
    );
    add(
        7547,
        Severity::Medium,
        "ISP remote management (TR-069)",
        "Your internet provider uses this to manage the router. It has had serious bugs in the past and should not be reachable from inside your home network.",
        "Make sure the router firmware is up to date; ask your provider if you're unsure.",
    );
    if d.is_gateway
        && let Some(f) = out.iter_mut().find(|f| f.id.starts_with("port-7547:"))
    {
        f.topic = Some(FixTopic::Firmware);
    }

    // Only when it's fairly sure what the device is: an unidentified one may
    // well be a computer.
    let sure = d.confidence >= SURE_OF_KIND;
    if d.has_port(445)
        && sure
        && !matches!(d.kind, DeviceKind::Computer | DeviceKind::Nas | DeviceKind::Server | DeviceKind::Unknown)
    {
        out.push(finding(
            format!("port-445:{}", d.id),
            if d.kind == DeviceKind::Router { Severity::Medium } else { Severity::Low },
            format!("{name} shares files over SMB (port 445)"),
            "File sharing on a device that isn't a computer or NAS is easy to forget about, and often uses old, weak versions of SMB.",
            "If you don't use file sharing on this device, turn it off. Otherwise set a password and make sure SMBv1 is disabled.",
            Some(d),
        ));
    }
    if d.has_port(554) && d.kind == DeviceKind::Camera {
        out.push(finding(
            format!("port-554:{}", d.id),
            Severity::Low,
            format!("{name} serves a video stream (RTSP)"),
            "Camera streams are sometimes viewable without a password, or with the factory default one.",
            "Open the camera's settings and make sure the stream requires a password you chose. Update its firmware.",
            Some(d),
        ));
    }
    if d.is_gateway && d.has_port(80) && !d.has_port(443) {
        out.push(finding(
            format!("router-http:{}", d.id),
            Severity::Low,
            "Your router's admin page isn't encrypted".to_string(),
            "When you log in to the router, the password crosses the network as plain text. Anyone else on your Wi-Fi could capture it.",
            "Use the router's HTTPS admin page if it has one, and only log in from a wired connection or a network you trust. A firmware update may add HTTPS.",
            Some(d),
        ).with_topic(FixTopic::Firmware));
    }
    if d.is_gateway
        && d.upnp.as_ref().and_then(|u| u.device_type.as_deref()).is_some_and(|t| t.contains("InternetGatewayDevice"))
    {
        out.push(finding(
            format!("router-upnp:{}", d.id),
            Severity::Info,
            "UPnP port forwarding is turned on".to_string(),
            "UPnP lets games, video calls and smart devices open ports on your router automatically. It's convenient, but malware on any device can use it to expose itself to the internet.",
            "If nothing you use needs it (game consoles often do), turn UPnP off in the router's settings.",
            Some(d),
        ).with_topic(FixTopic::Upnp));
    }
    out.extend(crate::flaws::findings(d));
    out
}

/// Findings about the network as a whole.
pub fn network_findings(
    info: &NetworkInfo,
    devices: &[Device],
    exposure: Option<&RouterExposure>,
    wifi: Option<&WifiInfo>,
    previous_gateway_mac: Option<&str>,
) -> Vec<Finding> {
    let mut out = Vec::new();

    if info.ip.is_link_local() {
        out.push(finding(
            "self-apipa".into(),
            Severity::High,
            "This computer didn't get an address from the router".into(),
            "Your address starts with 169.254, which means the router's DHCP server didn't answer. You're effectively offline.",
            "Unplug the router for 30 seconds and plug it back in. If that doesn't help, reconnect to the Wi-Fi or check the cable.",
            None,
        ));
    }

    // Two IPs claiming the router's hardware address = someone may be
    // intercepting traffic (ARP spoofing).
    if let Some(gw) = devices.iter().find(|d| d.is_gateway)
        && let Some(gw_mac) = &gw.mac
    {
        let impostors: Vec<&Device> = devices
            .iter()
            .filter(|d| !d.is_gateway && !d.is_self && d.mac.as_deref() == Some(gw_mac.as_str()))
            .collect();
        for imp in impostors {
            out.push(finding(
                    format!("arp-spoof:{}", imp.id),
                    Severity::High,
                    format!("{} is using the router's hardware address", imp.ip),
                    "Two addresses share the router's MAC. Some mesh systems and routers with several addresses do this legitimately, but it is also the signature of an 'ARP spoofing' attack, where a device intercepts everyone's traffic.",
                    "If you don't have a mesh or multi-address router, check which device has this address and disconnect it. Restarting the router clears spoofed entries.",
                    Some(imp),
                ));
        }
        if let Some(prev) = previous_gateway_mac
            && prev != gw_mac
        {
            out.push(finding(
                        format!("gateway-changed:{gw_mac}"),
                        Severity::Medium,
                        "Your router was swapped for a different one".into(),
                        "Your usual devices are here, but the router they connect through isn't the one NattoWok saw on this network before. That's expected if you got a new router or your provider replaced it. Otherwise, another device may be impersonating your router to intercept traffic.",
                        "If you didn't change your router, restart it and scan again. If this stays, unplug devices you don't recognise and check the router's admin page. Accept this once you know the new router is yours.",
                        Some(gw),
                    ));
        }
    }

    if let Some(exp) = exposure {
        out.extend(exposure_findings(exp, devices));
    }
    if let Some(f) = wifi.and_then(wifi_finding) {
        out.push(f);
    }

    // Cheap smart gadgets rarely get updates; on a flat network one hacked
    // camera can reach every laptop.
    let gadgets: Vec<&Device> =
        devices.iter().filter(|d| d.online && matches!(d.kind, DeviceKind::Camera | DeviceKind::SmartHome)).collect();
    let computers = devices
        .iter()
        .filter(|d| {
            d.is_self
                || matches!(d.kind, DeviceKind::Computer | DeviceKind::Nas | DeviceKind::Phone | DeviceKind::Tablet)
        })
        .count();
    if !gadgets.is_empty() && computers > 0 {
        let names: Vec<&str> = gadgets.iter().take(3).map(|g| g.display_name()).collect();
        let more = if gadgets.len() > 3 { format!(" and {} more", gadgets.len() - 3) } else { String::new() };
        out.push(
            finding(
                "iot-mixed".into(),
                // A gadget's own warnings count for themselves.
                Severity::Low,
                format!(
                    "{} smart-home gadget{} share{} your network with your computers",
                    gadgets.len(),
                    if gadgets.len() == 1 { "" } else { "s" },
                    if gadgets.len() == 1 { "s" } else { "" }
                ),
                &format!(
                    "Cameras, smart plugs and similar gadgets ({}{more}) rarely get security updates. If one is taken over, it sits on the same network as your laptops and phones and can reach them directly.",
                    names.join(", ")
                ),
                "Most routers offer a guest network (some call it an IoT network). Connect cameras and smart-home gadgets to that instead, by re-pairing them with the guest Wi-Fi name and password, and keep computers and phones on the main network. If there's an option to stop guests seeing each other, turn it on.",
                None,
            )
            .with_topic(FixTopic::GuestNetwork),
        );
    }

    let unreviewed = devices.iter().filter(|d| d.review() == Review::ToReview).count();
    if unreviewed > 0 {
        out.push(finding(
            "unreviewed-devices".into(),
            Severity::Info,
            format!("{unreviewed} device{} to review", if unreviewed == 1 { "" } else { "s" }),
            "Once you've said which devices are yours, anything you don't know stands out.",
            "Go through them one by one on the Devices tab, and give them names while you're at it.",
            None,
        ));
    }
    out
}

/// How worrying it is for `port` on a home device to be reachable from the
/// internet, and what it is.
fn exposure_risk(port: u16) -> (Severity, &'static str) {
    match port {
        23 | 2323 | 3389 | 5900 | 5901 | 445 | 139 | 135 | 21 | 5555 | 2375 | 6379 | 27017 | 9200 | 11211 | 1433
        | 3306 | 5432 => (Severity::High, "a service that attackers scan the whole internet for"),
        22 | 80 | 81 | 443 | 8080 | 8443 | 8000 | 8081 | 9000 | 5000 | 5001 | 8123 | 554 | 8554 | 1883 | 37777
        | 34567 => (Severity::Medium, "a login page, camera stream or remote access service"),
        3074 | 3075 | 3478..=3480 | 3659 | 9308 | 27015..=27036 | 1935 | 25565 => {
            (Severity::Info, "a port games and voice chat use for direct connections")
        }
        6881..=6889 | 51413 => (Severity::Info, "a port file-sharing (BitTorrent) apps use"),
        _ => (Severity::Low, "an unrecognised service"),
    }
}

fn exposed_id(m: &PortMapping) -> String {
    format!("exposed-{}-{}", m.protocol.to_lowercase(), m.external_port)
}

fn mapping_finding(m: &PortMapping, devices: &[Device], shared_address: bool) -> Finding {
    let device = m.internal_ip.and_then(|ip| devices.iter().find(|d| d.ip == ip));
    let who = device.map_or_else(
        || m.internal_ip.map_or_else(|| "A device".to_string(), |ip| format!("The device at {ip}")),
        |d| d.display_name().to_string(),
    );
    let (mut severity, what) = exposure_risk(m.internal_port);
    // Whose device it is doesn't change how risky the opening is. Not being
    // able to tell which device it leads to does.
    if severity == Severity::Low && device.is_none() {
        severity = Severity::Medium;
    }
    let mut explanation = format!(
        "{who} asked your router to let the internet connect to port {} ({}). That's {what}.",
        m.internal_port, m.protocol
    );
    if let Some(desc) = &m.description {
        explanation.push_str(&format!(" The app that asked called it \"{desc}\"."));
    }
    if m.remote_host.is_some() {
        explanation.push_str(" Only one specific internet address is allowed to use it.");
        severity = severity.min(Severity::Low);
    }
    if shared_address {
        explanation.push_str(" Your internet provider shares one public address between many customers, so this probably isn't actually reachable from outside.");
        severity = severity.min(Severity::Low);
    }
    let fix = if severity == Severity::Info {
        "Nothing to do if you use this. If you don't, turn off UPnP in your router's settings and restart the device."
    } else {
        "If you don't know why this is open, turn off UPnP in your router's settings (often under Advanced or NAT) and restart the device. If you need remote access, a VPN (such as your router's built-in one or Tailscale) is much safer than an open port."
    };
    Finding {
        id: exposed_id(m),
        severity,
        title: format!("{who} is reachable from the internet on port {}", m.external_port),
        explanation,
        fix: fix.to_string(),
        device_id: device.map(|d| d.id.clone()),
        ignored: false,
        topic: Some(FixTopic::Upnp),
    }
}

fn wifi_finding(w: &WifiInfo) -> Option<Finding> {
    let name =
        w.ssid.as_deref().map_or_else(|| "This Wi-Fi network".to_string(), |s| format!("The Wi-Fi network \"{s}\""));
    let key = w.ssid.clone().unwrap_or_default();
    Some(match w.security_risk()? {
        SecurityRisk::Open => Finding {
            id: format!("wifi-open:{key}"),
            severity: Severity::High,
            title: format!("{name} has no password"),
            explanation: "Anyone nearby can join it, reach your devices, and read any traffic that isn't separately encrypted.".into(),
            fix: "If it's your network, turn on WPA2 or WPA3 (\"WPA2-Personal\", \"WPA3-Personal\") in the router's Wi-Fi settings and set a long password. If it's a café or hotel, use a VPN and avoid sharing files.".into(),
            device_id: None,
            ignored: false,
            topic: Some(FixTopic::WifiSecurity),
        },
        SecurityRisk::Outdated => Finding {
            id: format!("wifi-outdated:{key}"),
            severity: Severity::High,
            title: format!("{name} uses outdated security"),
            explanation: "WEP and WPA1 (TKIP) can be cracked in minutes with free tools, giving outsiders the same access as your own devices.".into(),
            fix: "In the router's Wi-Fi settings, switch security to WPA2-Personal (AES) or WPA3-Personal. Very old devices that can't connect afterwards are worth replacing.".into(),
            device_id: None,
            ignored: false,
            topic: Some(FixTopic::WifiSecurity),
        },
    })
}

pub fn exposure_findings(exp: &RouterExposure, devices: &[Device]) -> Vec<Finding> {
    exp.mappings.iter().filter(|m| m.enabled).map(|m| mapping_finding(m, devices, exp.shared_address)).collect()
}

/// Points off for each connected device the owner said they don't recognise,
/// and the most they take off together.
const UNRECOGNISED_POINTS: u32 = 8;
const UNRECOGNISED_MOST: u32 = 24;

/// What a warning is about underneath, so one problem that shows up in two
/// warnings is subtracted once: a service open on a device is the same
/// service when the router also opens it to the internet.
fn problem_of(f: &Finding, report: &ScanReport) -> String {
    let service = |target: &str, port: u16| format!("service:{target}:{port}");
    if let Some((port, device)) = port_of(&f.id) {
        return service(device, port);
    }
    if let Some(device) = f.id.strip_prefix("router-http:") {
        return service(device, 80);
    }
    // One router address used by several devices is one impersonation.
    if f.id.starts_with("arp-spoof:") {
        return "arp-spoof".into();
    }
    let mapping = report.exposure.iter().flat_map(|e| &e.mappings).find(|m| m.enabled && exposed_id(m) == f.id);
    if let Some(m) = mapping {
        let target = f.device_id.clone().or_else(|| m.internal_ip.map(|ip| ip.to_string()));
        if let Some(target) = target {
            return service(&target, m.internal_port);
        }
    }
    f.id.clone()
}

/// Everything the score takes into account. Rules: docs/scoring.md.
/// `offline` holds known devices that aren't in this report.
fn score_lines(report: &ScanReport, offline: &[Device]) -> Vec<ScoreLine> {
    let mut lines = Vec::new();
    let mut warnings: Vec<&Finding> = report.all_findings().filter(|f| f.severity.penalty() > 0).collect();
    warnings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    let (mut listed, mut counted) = (HashSet::new(), HashSet::new());
    for f in warnings {
        if !listed.insert(&f.id) {
            continue;
        }
        let first = counted.insert(problem_of(f, report));
        lines.push(ScoreLine {
            kind: ScoreKind::Warning,
            title: f.title.clone(),
            points: if first { f.severity.penalty() } else { 0 },
            accepted: f.ignored,
            uncounted: (!first).then_some(Uncounted::SameProblem),
            finding_id: Some(f.id.clone()),
            device_id: f.device_id.clone(),
        });
    }
    let mut left = UNRECOGNISED_MOST;
    let mut seen = HashSet::new();
    for d in report.devices.iter().chain(offline) {
        if d.review() != Review::Unrecognised || !seen.insert(&d.id) {
            continue;
        }
        let points = if d.online { UNRECOGNISED_POINTS.min(left) } else { 0 };
        left -= points;
        lines.push(ScoreLine {
            kind: ScoreKind::UnrecognisedDevice,
            title: d.display_name().to_string(),
            points,
            accepted: false,
            uncounted: match (d.online, points) {
                (false, _) => Some(Uncounted::Offline),
                (true, 0) => Some(Uncounted::DeviceLimit),
                _ => None,
            },
            finding_id: None,
            device_id: Some(d.id.clone()),
        });
    }
    lines.sort_by_key(|l| std::cmp::Reverse(l.points));
    lines
}

/// Fills in how healthy the network is, what's waiting for the owner, and
/// what this scan didn't check (which looks just like having no problems).
pub fn rate(report: &mut ScanReport, offline: &[Device]) {
    report.score_lines = score_lines(report, offline);
    let off: u32 = report.score_lines.iter().map(|l| l.points).sum();
    report.health_score = 100u32.saturating_sub(off) as u8;
    let open = |s: Severity| report.all_findings().filter(|f| !f.ignored && f.severity == s).count();
    let devices = |r: Review| report.devices.iter().filter(|d| d.online && d.review() == r).count();
    report.outstanding = Outstanding {
        high: open(Severity::High),
        medium: open(Severity::Medium),
        low: open(Severity::Low),
        unrecognised: devices(Review::Unrecognised),
        to_review: devices(Review::ToReview),
    };
    let mut gaps = Vec::new();
    if !report.scope.ports {
        gaps.push("Open ports weren't checked in this scan.");
    }
    if !report.devices.iter().any(|d| d.online && !d.is_self) {
        gaps.push("No other devices answered, so there was little to check.");
    }
    if report.network.wireless && report.wifi.is_none() {
        gaps.push("The Wi-Fi's security couldn't be read.");
    }
    report.score_gaps = gaps.into_iter().map(String::from).collect();
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_port_a_rule_checks_is_in_the_quick_scan() {
        // Otherwise the rule can only fire after a deep scan.
        let mut d = crate::model::Device::new("192.168.1.9".parse().unwrap(), None);
        d.open_ports =
            (1..=u16::MAX).map(|port| crate::model::OpenPort { port, service: String::new(), banner: None }).collect();
        for f in super::device_findings(&d) {
            if let Some(port) = f.id.strip_prefix("port-").and_then(|r| r.split(':').next()) {
                let port: u16 = port.parse().unwrap();
                assert!(crate::probe::QUICK_PORTS.contains(&port), "port {port} ({}) isn't in QUICK_PORTS", f.title);
            }
        }
    }

    use super::*;
    use crate::model::OpenPort;
    use std::net::Ipv4Addr;

    fn dev(ip: u8, mac: &str) -> Device {
        Device::new(Ipv4Addr::new(192, 168, 1, ip), Some(mac.into()))
    }

    fn port(p: u16) -> OpenPort {
        OpenPort { port: p, service: String::new(), banner: None }
    }

    #[test]
    fn the_page_explains_the_same_score() {
        // The dashboard shows the server's lines, and says the rules in words.
        let page = include_str!("../web/js/security.js");
        let p = |s: Severity| s.penalty();
        for want in [
            format!(
                "{} for a high risk, {} for a medium one, {} for a low one",
                p(Severity::High),
                p(Severity::Medium),
                p(Severity::Low)
            ),
            format!("takes off {UNRECOGNISED_POINTS}, up to {UNRECOGNISED_MOST} together"),
            format!("unrecognised devices take off {UNRECOGNISED_MOST} at most"),
        ] {
            assert!(page.contains(&want), "web/js/security.js should have: {want}");
        }
    }

    fn scored(devices: Vec<Device>, exposure: Option<RouterExposure>) -> ScanReport {
        let mut r = crate::demo::report(0);
        r.devices = devices;
        for d in &mut r.devices {
            d.online = true;
            d.findings = device_findings(d);
        }
        r.findings = exposure.iter().flat_map(|e| exposure_findings(e, &r.devices)).collect();
        r.exposure = exposure;
        rate(&mut r, &[]);
        r
    }

    fn unknown(ip: u8) -> Device {
        let mut d = dev(ip, &format!("00:00:00:00:00:{ip}"));
        d.tags = vec![crate::model::UNRECOGNISED.into()];
        d
    }

    #[test]
    fn only_devices_said_to_be_unknown_take_points_off() {
        let ids = |r: &ScanReport| r.score_lines.iter().map(|l| (l.points, l.uncounted)).collect::<Vec<_>>();
        // New, unreviewed: nothing, however many.
        let mut fresh: Vec<Device> = (20..30).map(|n| dev(n, &format!("00:00:00:00:00:{n}"))).collect();
        fresh.iter_mut().for_each(|d| d.is_new = true);
        let r = scored(fresh, None);
        assert_eq!((r.health_score, r.outstanding.to_review), (100, 10));
        assert!(r.score_lines.is_empty());

        let r = scored(vec![unknown(20), unknown(21)], None);
        assert_eq!((r.health_score, r.outstanding.unrecognised), (84, 2));
        // 24 at most for all of them, and every one is still listed.
        let r = scored((20..25).map(unknown).collect(), None);
        assert_eq!((r.health_score, r.outstanding.unrecognised), (76, 5));
        let limit = Some(Uncounted::DeviceLimit);
        assert_eq!(ids(&r), [(8, None), (8, None), (8, None), (0, limit), (0, limit)]);

        // Offline: listed, not subtracted, and nothing to do about it now.
        let mut r = scored(vec![unknown(20)], None);
        let mut gone = unknown(21);
        gone.online = false;
        rate(&mut r, &[gone]);
        assert_eq!((r.health_score, r.outstanding.unrecognised), (92, 1));
        assert_eq!(ids(&r), [(8, None), (0, Some(Uncounted::Offline))]);
        // Marked as yours instead: back to 100.
        let mut mine = unknown(20);
        mine.trusted = true;
        assert_eq!(scored(vec![mine], None).health_score, 100);
    }

    #[test]
    fn warnings_on_an_unknown_device_count_besides_it() {
        let mut d = unknown(20);
        d.open_ports.push(port(23));
        let r = scored(vec![d], None);
        assert_eq!(r.health_score, 100 - 20 - 8, "two facts: Telnet, and nobody knows it");
    }

    #[test]
    fn one_problem_is_subtracted_once() {
        let open = |external: u16, internal: u16, ip: u8, protocol: &str| PortMapping {
            external_port: external,
            protocol: protocol.into(),
            internal_ip: Some(Ipv4Addr::new(192, 168, 1, ip)),
            internal_port: internal,
            description: None,
            remote_host: None,
            enabled: true,
            lease_seconds: None,
        };
        let exposed = |mappings| Some(RouterExposure { external_ip: None, shared_address: false, mappings });
        let mut cam = dev(20, "00:00:00:00:00:20");
        cam.open_ports.push(port(23));
        // Telnet, and Telnet opened to the internet twice: one Telnet.
        let r = scored(vec![cam.clone()], exposed(vec![open(23, 23, 20, "TCP"), open(2323, 23, 20, "TCP")]));
        assert_eq!(r.health_score, 80, "{:#?}", r.score_lines);
        assert_eq!(r.outstanding.high, 3, "each still needs doing");
        assert_eq!(r.score_lines.iter().filter(|l| l.uncounted == Some(Uncounted::SameProblem)).count(), 2);
        // The most serious one counts, whichever that is: FTP is medium
        // inside the network, high from the internet.
        let mut nas = dev(21, "00:00:00:00:00:21");
        nas.open_ports.push(port(21));
        assert_eq!(scored(vec![nas.clone()], None).health_score, 92);
        assert_eq!(scored(vec![nas], exposed(vec![open(21, 21, 21, "TCP")])).health_score, 80);
        // Another service, or the same one elsewhere, is another problem.
        let r = scored(
            vec![cam, dev(22, "00:00:00:00:00:22")],
            exposed(vec![open(80, 80, 20, "TCP"), open(81, 80, 22, "TCP")]),
        );
        assert_eq!(r.health_score, 100 - 20 - 8 - 8);
    }

    #[test]
    fn not_being_reviewed_doesnt_raise_a_risk() {
        let m = PortMapping {
            external_port: 40000,
            protocol: "TCP".into(),
            internal_ip: Some(Ipv4Addr::new(192, 168, 1, 20)),
            internal_port: 40000,
            description: None,
            remote_host: None,
            enabled: true,
            lease_seconds: None,
        };
        let mut mine = dev(20, "00:00:00:00:00:20");
        mine.trusted = true;
        for d in [mine, dev(20, "00:00:00:00:00:20"), unknown(20)] {
            assert_eq!(mapping_finding(&m, &[d], false).severity, Severity::Low);
        }
        assert_eq!(mapping_finding(&m, &[], false).severity, Severity::Medium, "leads to who knows what");
    }

    #[test]
    fn accepting_a_risk_changes_the_list_not_the_health() {
        let mut cam = dev(20, "00:00:00:00:00:20");
        cam.open_ports.push(port(23));
        let mut r = scored(vec![cam], None);
        assert_eq!((r.health_score, r.outstanding.high), (80, 1));
        r.devices[0].findings[0].ignored = true;
        rate(&mut r, &[]);
        assert_eq!((r.health_score, r.outstanding), (80, Outstanding { to_review: 1, ..Default::default() }));
        assert!(r.score_lines[0].accepted);
        // No ceiling and no floor but 0.
        let many: Vec<Device> = (20..30)
            .map(|n| {
                let mut d = dev(n, &format!("00:00:00:00:00:{n}"));
                d.open_ports.push(port(23));
                d
            })
            .collect();
        assert_eq!(scored(many, None).health_score, 0);
    }

    #[test]
    fn telnet_is_high() {
        let mut d = dev(9, "00:11:22:33:44:55");
        d.open_ports.push(port(23));
        let f = device_findings(&d);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].id, "port-23:00:11:22:33:44:55");
    }

    #[test]
    fn smb_on_computer_is_fine() {
        let mut d = dev(9, "00:11:22:33:44:55");
        d.kind = DeviceKind::Computer;
        d.open_ports.push(port(445));
        d.confidence = 90;
        assert!(device_findings(&d).is_empty());
        d.kind = DeviceKind::Tv;
        assert_eq!(device_findings(&d).len(), 1);
        d.confidence = 45;
        assert!(device_findings(&d).is_empty(), "a guess isn't enough");
        d.confidence = 90;
        d.kind = DeviceKind::Unknown;
        assert!(device_findings(&d).is_empty(), "it may be a computer");
    }

    #[test]
    fn detects_arp_spoofing() {
        let info = NetworkInfo {
            interface: "en0".into(),
            interface_label: None,
            ip: Ipv4Addr::new(192, 168, 1, 2),
            prefix: 24,
            scan_range: "192.168.1.0/24".into(),
            mac: None,
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            gateway_mac: None,
            dns_servers: vec![],
            mtu: None,
            link_speed_mbps: None,
            wireless: false,
        };
        let mut gw = dev(1, "00:11:22:33:44:55");
        gw.is_gateway = true;
        gw.trusted = true;
        let mut evil = dev(66, "00:11:22:33:44:55");
        evil.trusted = true;
        let f = network_findings(&info, &[gw.clone(), evil], None, None, None);
        assert!(f.iter().any(|f| f.id.starts_with("arp-spoof") && f.severity == Severity::High));
        let f = network_findings(&info, &[gw], None, None, Some("AA:AA:AA:AA:AA:AA"));
        assert!(f.iter().any(|f| f.id.starts_with("gateway-changed")));
    }

    #[test]
    fn rates_forwarded_ports() {
        let mapping = |port: u16, ip: u8| PortMapping {
            external_port: port,
            protocol: "TCP".into(),
            internal_ip: Some(Ipv4Addr::new(192, 168, 1, ip)),
            internal_port: port,
            description: Some("app".into()),
            enabled: true,
            lease_seconds: None,
            remote_host: None,
        };
        let mut cam = dev(52, "00:11:22:33:44:52");
        cam.name = "Hallway camera".into();
        let mut exp = RouterExposure {
            external_ip: Some("81.2.69.160".into()),
            shared_address: false,
            mappings: vec![mapping(3389, 10), mapping(554, 52), mapping(3074, 31), mapping(40000, 77)],
        };
        exp.mappings.push(PortMapping { enabled: false, ..mapping(23, 9) });
        let f = exposure_findings(&exp, std::slice::from_ref(&cam));
        assert_eq!(f.len(), 4, "disabled mappings are skipped");
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[1].severity, Severity::Medium);
        assert_eq!(f[1].title, "Hallway camera is reachable from the internet on port 554");
        assert_eq!(f[1].device_id.as_deref(), Some("00:11:22:33:44:52"));
        assert_eq!(f[2].severity, Severity::Info);
        assert_eq!(f[3].severity, Severity::Medium, "unknown port on an unknown device");

        exp.shared_address = true;
        let f = exposure_findings(&exp, &[cam]);
        assert!(f.iter().all(|f| f.severity <= Severity::Low));
    }

    #[test]
    fn flags_weak_wifi_security() {
        let w = |sec: &str| WifiInfo { ssid: Some("Home".into()), security: Some(sec.into()), ..Default::default() };
        assert_eq!(wifi_finding(&w("WPA2")), None);
        let f = wifi_finding(&w("WEP")).unwrap();
        assert_eq!(f.id, "wifi-outdated:Home");
        assert_eq!(f.title, "The Wi-Fi network \"Home\" uses outdated security");
        assert_eq!(wifi_finding(&w("--")).unwrap().severity, Severity::High);
    }

    #[test]
    fn flags_gadgets_mixed_with_computers() {
        let info = NetworkInfo {
            interface: "en0".into(),
            interface_label: None,
            ip: Ipv4Addr::new(192, 168, 1, 2),
            prefix: 24,
            scan_range: "192.168.1.0/24".into(),
            mac: None,
            gateway: None,
            gateway_mac: None,
            dns_servers: vec![],
            mtu: None,
            link_speed_mbps: None,
            wireless: false,
        };
        let mut me = dev(2, "00:00:00:00:00:02");
        me.is_self = true;
        let mut cam = dev(52, "00:00:00:00:00:52");
        cam.kind = DeviceKind::Camera;
        let f = network_findings(&info, &[me.clone(), cam.clone()], None, None, None);
        let iot = f.iter().find(|f| f.id == "iot-mixed").unwrap();
        assert_eq!(iot.severity, Severity::Low);
        assert_eq!(iot.topic, Some(FixTopic::GuestNetwork));
        cam.open_ports.push(OpenPort { port: 23, service: String::new(), banner: None });
        cam.findings = device_findings(&cam);
        let f = network_findings(&info, &[me, cam.clone()], None, None, None);
        assert_eq!(f.iter().find(|f| f.id == "iot-mixed").unwrap().severity, Severity::Low, "Telnet counts for itself");
        assert!(!network_findings(&info, &[cam], None, None, None).iter().any(|f| f.id == "iot-mixed"));
    }

    #[test]
    fn the_port_number_alone_isnt_telnet() {
        let mut d = dev(9, "00:11:22:33:44:55");
        d.open_ports.push(OpenPort { banner: Some("SSH-2.0-OpenSSH_9.6".into()), ..port(23) });
        assert!(device_findings(&d).is_empty(), "it says it's SSH");
        d.open_ports[0].banner = Some("BusyBox login:".into());
        assert_eq!(device_findings(&d)[0].severity, Severity::High);
    }
}
