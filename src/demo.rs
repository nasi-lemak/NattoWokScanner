//! Demo data: a made-up home network, so the dashboard can be tried, shown
//! and browser-tested without scanning anything.
//!
//! The network uses the documentation ranges (192.0.2.0/24 inside,
//! 203.0.113.0/24 outside), so it can't be mistaken for a real one, and
//! every report says it's demo data. The devices go through the same
//! identification, presence, identity and security rules as real scans;
//! only the raw answers are made up. Scans follow a fixed script, so each
//! run of `nattowok demo` shows the same story:
//!
//! 1. the household's devices (an old camera with Telnet open and a port
//!    forwarded to it, a NAS sharing files, a printer, phones, a TV…);
//! 2. Kim's phone misses a scan (phones sleep, so it isn't called offline
//!    yet), and an unknown smart plug joins;
//! 3. Kim's phone is back; from then on the network stays as it is.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use chrono::Utc;

use crate::model::{Advertised, Device, NetworkInfo, OpenPort, PortMapping, RouterExposure, ScanReport, UpnpInfo};
use crate::scan::Progress;

/// Shown on every demo report.
pub const NOTE: &str = "Demo data: a made-up network for trying NattoWok. Nothing here was scanned.";

/// The router's hardware address, which names the demo network's folder.
pub const ROUTER_MAC: &str = "02:DE:00:00:00:01";

/// Scans done so far in this run; the next one continues the script.
static STEP: AtomicUsize = AtomicUsize::new(0);

/// Fills a fresh demo folder: three scans an hour apart, with the
/// household's own devices already named and marked as theirs, and
/// automatic scans off. The camera, Kim's phone and the new plug are left
/// to review.
pub fn seed(workspace: &crate::store::Workspace) -> anyhow::Result<()> {
    use crate::store::DeviceUpdate;
    let policy = crate::store::PresencePolicy::default();
    let start = Utc::now() - chrono::Duration::hours(3);
    for step in 0..3 {
        let mut r = report(step);
        r.started_at = start + chrono::Duration::hours(step as i64);
        r.finished_at = r.started_at + chrono::Duration::seconds(40);
        let (key, _, _) = workspace.record_scan_with(&mut r, policy)?;
        if step == 0 {
            workspace.update(&key, |inv| {
                for (id, name) in [
                    (ROUTER_MAC, None),
                    ("02:DE:00:00:00:10", None),
                    ("3A:DE:00:00:00:21", Some("Sam's phone")),
                    ("00:1B:63:00:00:23", None),
                    ("00:11:32:00:00:30", None),
                    ("3C:52:82:00:00:40", None),
                    ("00:D9:D1:00:00:60", None),
                ] {
                    inv.update(
                        id,
                        DeviceUpdate {
                            trusted: Some(true),
                            custom_name: name.map(str::to_string),
                            ..Default::default()
                        },
                    );
                }
            })?;
        }
    }
    STEP.store(3, Ordering::SeqCst);
    crate::settings::Settings::update(workspace.root(), |s| s.auto_scan_minutes = 0)?;
    Ok(())
}

/// The next scan in the script, with a short, visible progress run so the
/// progress bar and Stop button can be seen and tried.
pub async fn scan(progress: Progress, on_found: crate::scan::OnFound) -> ScanReport {
    let started_at = Utc::now();
    let mut report = report(STEP.fetch_add(1, Ordering::SeqCst));
    for (i, phase) in [
        "Reading network settings",
        "Reading the neighbor table",
        "Asking devices for their names",
        "Checking which services each device offers",
        "Identifying devices",
    ]
    .iter()
    .enumerate()
    {
        progress(phase, (i as f32 + 0.5) / 5.0);
        // As in a real scan: addresses first, then makers, then names.
        for d in &report.devices {
            on_found(crate::scan::Found {
                ip: d.ip,
                name: (i >= 2).then(|| d.name.clone()),
                vendor: d.vendor.clone().filter(|_| i >= 1),
                router: d.is_gateway,
                this_computer: d.is_self,
            });
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    progress("Done", 1.0);
    report.started_at = started_at;
    report.finished_at = Utc::now();
    report
}

fn ip(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, last)
}

fn ports(list: &[(u16, Option<&str>)]) -> Vec<OpenPort> {
    list.iter()
        .map(|&(port, banner)| OpenPort {
            port,
            service: crate::probe::service_name(port).to_string(),
            banner: banner.map(str::to_string),
        })
        .collect()
}

fn advertised(list: &[(&str, &str, Option<u16>)]) -> Vec<Advertised> {
    list.iter()
        .map(|&(service, instance, port)| Advertised {
            service: service.to_string(),
            description: crate::mdns::describe_service(service).to_string(),
            instance: Some(instance.to_string()),
            port,
        })
        .collect()
}

struct Spec {
    last: u8,
    mac: &'static str,
    vendor: &'static str,
    hostname: Option<&'static str>,
    ports: Vec<OpenPort>,
    advertised: Vec<Advertised>,
    upnp: Option<UpnpInfo>,
    latency: f64,
}

fn device(s: Spec) -> Device {
    let mut d = Device::new(ip(s.last), Some(s.mac.to_string()));
    d.private_mac = crate::oui::is_locally_administered(s.mac);
    d.vendor = Some(s.vendor.to_string());
    d.hostname = s.hostname.map(str::to_string);
    d.open_ports = s.ports;
    d.advertised = s.advertised;
    d.upnp = s.upnp;
    d.latency_ms = Some(s.latency);
    d
}

fn upnp(name: &str, maker: &str, model: &str, kind: &str) -> Option<UpnpInfo> {
    Some(UpnpInfo {
        friendly_name: Some(name.into()),
        manufacturer: Some(maker.into()),
        model: Some(model.into()),
        device_type: Some(kind.into()),
        ..Default::default()
    })
}

/// Scan number `step` of the script (0-based).
pub fn report(step: usize) -> ScanReport {
    let mut devices = vec![
        {
            let mut d = device(Spec {
                last: 1,
                mac: ROUTER_MAC,
                vendor: "Demo router maker",
                hostname: Some("router"),
                ports: ports(&[(53, None), (80, Some("Server: lighttpd")), (443, None)]),
                advertised: Vec::new(),
                upnp: upnp(
                    "Home router",
                    "Demo router maker",
                    "HR-2000",
                    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
                ),
                latency: 1.8,
            });
            d.is_gateway = true;
            d
        },
        {
            let mut d = device(Spec {
                last: 10,
                mac: "02:DE:00:00:00:10",
                vendor: "Demo laptop maker",
                hostname: Some("this-laptop"),
                ports: Vec::new(),
                advertised: Vec::new(),
                upnp: None,
                latency: 0.1,
            });
            d.is_self = true;
            d
        },
        device(Spec {
            last: 21,
            mac: "3A:DE:00:00:00:21",
            vendor: "Apple",
            hostname: Some("Sams-iPhone"),
            ports: Vec::new(),
            advertised: advertised(&[("_companion-link._tcp", "Sam's iPhone", None)]),
            upnp: None,
            latency: 38.0,
        }),
        device(Spec {
            last: 23,
            mac: "00:1B:63:00:00:23",
            vendor: "Apple",
            hostname: Some("Living-Room-TV"),
            ports: ports(&[(7000, None)]),
            advertised: advertised(&[("_airplay._tcp", "Living Room", Some(7000))]),
            upnp: None,
            latency: 4.2,
        }),
        device(Spec {
            last: 30,
            mac: "00:11:32:00:00:30",
            vendor: "Synology",
            hostname: Some("family-nas"),
            ports: ports(&[(445, None), (5000, Some("Server: nginx"))]),
            advertised: advertised(&[("_smb._tcp", "family-nas", Some(445)), ("_http._tcp", "family-nas", Some(5000))]),
            upnp: upnp("family-nas (DS220+)", "Synology", "DS220+", "urn:schemas-upnp-org:device:Basic:1"),
            latency: 1.1,
        }),
        device(Spec {
            last: 40,
            mac: "3C:52:82:00:00:40",
            vendor: "HP",
            hostname: Some("HP-OfficeJet"),
            ports: ports(&[(80, None), (631, None), (9100, None)]),
            advertised: advertised(&[("_ipp._tcp", "HP OfficeJet 8020", Some(631))]),
            upnp: None,
            latency: 6.5,
        }),
        device(Spec {
            last: 50,
            mac: "C0:56:E3:00:00:50",
            vendor: "Hikvision",
            hostname: None,
            ports: ports(&[(23, Some("login:")), (80, Some("Server: App-webs/")), (554, None)]),
            advertised: Vec::new(),
            upnp: upnp("Garden camera", "Hikvision", "DS-2CD2042WD", "urn:schemas-upnp-org:device:Basic:1"),
            latency: 3.0,
        }),
        device(Spec {
            last: 60,
            mac: "00:D9:D1:00:00:60",
            vendor: "Sony Interactive Entertainment",
            hostname: Some("PS5-Living-Room"),
            ports: Vec::new(),
            advertised: Vec::new(),
            upnp: None,
            latency: 2.4,
        }),
    ];
    // Kim's phone is out during the second scan.
    if step != 1 {
        devices.push(device(Spec {
            last: 22,
            mac: "5E:DE:00:00:00:22",
            vendor: "Google",
            hostname: Some("Kims-Pixel"),
            ports: Vec::new(),
            advertised: advertised(&[("_googlecast._tcp", "Kim's Pixel", None)]),
            upnp: None,
            latency: 52.0,
        }));
    }
    // From the second scan on, a smart plug nobody has named.
    if step >= 1 {
        devices.push(device(Spec {
            last: 77,
            mac: "D8:1F:12:00:00:77",
            vendor: "Tuya Smart",
            hostname: Some("ESP_3A7F21"),
            ports: ports(&[(6668, None)]),
            advertised: Vec::new(),
            upnp: None,
            latency: 12.0,
        }));
    }
    let empty = BTreeMap::new();
    for d in &mut devices {
        crate::identify::identify(d, &empty);
        d.sanitize();
    }
    devices.sort_by_key(|d| d.ip);

    let now = Utc::now();
    ScanReport {
        started_at: now,
        finished_at: now,
        network: NetworkInfo {
            interface: "demo".into(),
            interface_label: Some("Demo network".into()),
            ip: ip(10),
            prefix: 24,
            scan_range: "192.0.2.0/24".into(),
            mac: Some("02:DE:00:00:00:10".into()),
            gateway: Some(ip(1)),
            gateway_mac: Some(ROUTER_MAC.into()),
            dns_servers: vec![ip(1).into()],
            mtu: Some(1500),
            link_speed_mbps: Some(866),
            wireless: true,
        },
        devices,
        findings: Vec::new(),
        health_score: 100,
        score_lines: Vec::new(),
        outstanding: Default::default(),
        network_name: None,
        score_gaps: Vec::new(),
        notes: vec![NOTE.into()],
        exposure: Some(RouterExposure {
            external_ip: Some("203.0.113.45".into()),
            shared_address: false,
            mappings: vec![PortMapping {
                external_port: 8080,
                protocol: "TCP".into(),
                internal_ip: Some(ip(50)),
                internal_port: 80,
                description: Some("Camera remote view".into()),
                enabled: true,
                lease_seconds: None,
                remote_host: None,
            }],
        }),
        wifi: Some(crate::wifi::WifiInfo {
            ssid: Some("Demo Home".into()),
            signal_percent: Some(72),
            rssi_dbm: Some(-58),
            channel: Some(36),
            band: Some("5 GHz".into()),
            rate_mbps: Some(866),
            security: Some("WPA2-Personal".into()),
            ..Default::default()
        }),
        router_guide: None,
        scope: Default::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{EventKind, Inventory};

    #[test]
    fn the_script_is_the_same_every_time_and_tells_its_story() {
        assert_eq!(
            serde_json::to_value(&report(0).devices).unwrap(),
            serde_json::to_value(&report(0).devices).unwrap()
        );
        let mut inv = Inventory::default();
        let mut first = report(0);
        inv.apply_scan(&mut first);
        assert!(first.notes.iter().any(|n| n == NOTE));
        assert!(first.network.scan_range.starts_with("192.0.2."), "documentation range only");
        // The camera's Telnet is found by the same rules as a real scan.
        let all: Vec<_> = first.all_findings().map(|f| f.id.clone()).collect();
        assert!(all.iter().any(|id| id.contains("23")), "{all:?}");
        let ev = inv.apply_scan(&mut report(1));
        assert!(ev.iter().any(|e| e.kind == EventKind::NewDevice), "{ev:?}");
        inv.apply_scan(&mut report(2));
        assert!(inv.online.iter().any(|id| id == "5E:DE:00:00:00:22"), "Kim's phone is back");
    }
}
