//! Data types shared by the scanner, the CLI and the web dashboard.

use std::net::{IpAddr, Ipv4Addr};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// What kind of thing a device is, as best we can tell.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Router,
    Computer,
    Phone,
    Tablet,
    Wearable,
    Tv,
    Speaker,
    Printer,
    Camera,
    SmartHome,
    GameConsole,
    Nas,
    Server,
    VirtualMachine,
    Unknown,
}

impl DeviceKind {
    pub const ALL: [DeviceKind; 15] = [
        DeviceKind::Router,
        DeviceKind::Computer,
        DeviceKind::Phone,
        DeviceKind::Tablet,
        DeviceKind::Wearable,
        DeviceKind::Tv,
        DeviceKind::Speaker,
        DeviceKind::Printer,
        DeviceKind::Camera,
        DeviceKind::SmartHome,
        DeviceKind::GameConsole,
        DeviceKind::Nas,
        DeviceKind::Server,
        DeviceKind::VirtualMachine,
        DeviceKind::Unknown,
    ];

    pub fn label(self) -> &'static str {
        match self {
            DeviceKind::Router => "Router / access point",
            DeviceKind::Computer => "Computer",
            DeviceKind::Phone => "Phone",
            DeviceKind::Tablet => "Tablet",
            DeviceKind::Wearable => "Wearable",
            DeviceKind::Tv => "TV / streaming",
            DeviceKind::Speaker => "Speaker / voice assistant",
            DeviceKind::Printer => "Printer / scanner",
            DeviceKind::Camera => "Camera",
            DeviceKind::SmartHome => "Smart home",
            DeviceKind::GameConsole => "Game console",
            DeviceKind::Nas => "Network storage",
            DeviceKind::Server => "Server / single-board computer",
            DeviceKind::VirtualMachine => "Virtual machine",
            DeviceKind::Unknown => "Unknown",
        }
    }
}

/// One reason we believe something about a device. Shown to people so the
/// identification is never a black box.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Evidence {
    pub source: String,
    pub detail: String,
    #[serde(default)]
    pub weight: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct OpenPort {
    pub port: u16,
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
}

/// A service a device advertises via mDNS / Bonjour.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Advertised {
    pub service: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct UpnpInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub friendly_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    /// Points deducted from the network health score.
    pub fn penalty(self) -> u32 {
        match self {
            Severity::Info => 0,
            Severity::Low => 3,
            Severity::Medium => 8,
            Severity::High => 20,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }
}

/// A router setting a finding or diagnosis can be fixed with; the dashboard
/// shows brand-specific steps for it.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum FixTopic {
    Upnp,
    GuestNetwork,
    Sqm,
    WifiSecurity,
    WifiChannel,
    Firmware,
}

/// The tag that records "I don't recognise this".
pub const UNRECOGNISED: &str = "unrecognised";

/// What the owner said about a device.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Review {
    Yours,
    /// The owner looked and doesn't know it. That's an answer: it isn't
    /// "to review" any more, and is never marked as theirs in bulk.
    Unrecognised,
    /// Connected, and not answered for.
    ToReview,
    /// Not answered for and not connected: asked about once it's back.
    Later,
}

/// A security or hygiene observation, written for non-experts.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Finding {
    /// Stable identifier so people can dismiss a finding and not be nagged again.
    pub id: String,
    pub severity: Severity,
    pub title: String,
    /// What it means, in plain language.
    pub explanation: String,
    /// What to do about it.
    pub fix: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default)]
    pub ignored: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic: Option<FixTopic>,
}

impl Finding {
    pub fn with_topic(mut self, topic: FixTopic) -> Self {
        self.topic = Some(topic);
        self
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Device {
    /// MAC address when known (stable across IP changes), otherwise `ip:<addr>`.
    pub id: String,
    pub ip: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    /// The MAC is randomized (a privacy feature of modern phones and laptops).
    #[serde(default)]
    pub private_mac: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netbios_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Best human-readable name we could find, before any custom name.
    pub name: String,
    pub kind: DeviceKind,
    pub confidence: u8,
    #[serde(default)]
    pub evidence: Vec<Evidence>,
    #[serde(default)]
    pub open_ports: Vec<OpenPort>,
    #[serde(default)]
    pub advertised: Vec<Advertised>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upnp: Option<UpnpInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<f64>,
    #[serde(default)]
    pub is_gateway: bool,
    #[serde(default)]
    pub is_self: bool,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default = "default_true")]
    pub online: bool,
    // Fields below come from the person's inventory, not from the network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub trusted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<DateTime<Utc>>,
    /// Seen for the first time in the most recent scan.
    #[serde(default)]
    pub is_new: bool,
    /// A known, currently offline device this new one looks like (e.g. a
    /// phone that rotated its private Wi-Fi address).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub possible_match: Option<PossibleMatch>,
    /// What NattoWok detected, when the person picked a different type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_kind: Option<DeviceKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_confidence: Option<u8>,
    /// When it was online recently (filled in for display only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub presence: Vec<Session>,
    /// Whether it's online right now, as far as NattoWok can tell (filled in
    /// for display only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Presence>,
    /// Whose it is, as far as the owner said (filled in for display only,
    /// from [`Device::review`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<Review>,
    /// It was joined with an earlier entry (filled in for display only), so
    /// people can confirm or undo that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged: Option<MergeInfo>,
}

/// A device's latest merge with an earlier entry, as the dashboard shows it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct MergeInfo {
    /// The earlier entry's name.
    pub name: String,
    pub at: DateTime<Utc>,
    /// NattoWok did it on its own, recognising a device with a new address.
    pub automatic: bool,
    /// Nobody has said yet whether it's really the same device.
    pub unconfirmed: bool,
    /// The earlier entry was marked as recognised; that wasn't carried over
    /// until someone confirms.
    pub was_trusted: bool,
    pub reasons: Vec<String>,
}

/// How sure NattoWok is that a device is online or offline. A single missed
/// answer isn't proof a device left: phones sleep, Wi-Fi drops packets, and a
/// scan can miss things.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Presence {
    /// Answered the latest scan.
    Online,
    /// Didn't answer the latest scan(s), but not enough of them in a row to
    /// call it offline.
    NotResponding,
    /// A phone, tablet or watch that stopped answering: these sleep to save
    /// battery, so it may still be here.
    Asleep,
    /// Missed several scans in a row.
    Offline,
    /// Its last address is outside the part of the network scanned last.
    OutsideCoverage,
    /// No scan has run for a while, so nobody knows.
    NotWatched,
}

impl Presence {
    pub fn label(self) -> &'static str {
        match self {
            Presence::Online => "Online",
            Presence::NotResponding => "Not responding",
            Presence::Asleep => "Probably asleep",
            Presence::Offline => "Probably offline",
            Presence::OutsideCoverage => "Outside the scanned range",
            Presence::NotWatched => "Not checked recently",
        }
    }
}

/// A stretch of time a device was seen online in consecutive scans.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
pub struct Session {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PossibleMatch {
    pub id: String,
    pub name: String,
    pub score: u32,
    pub reasons: Vec<String>,
}

fn default_true() -> bool {
    true
}

impl Device {
    pub fn new(ip: Ipv4Addr, mac: Option<String>) -> Self {
        let id = mac.clone().unwrap_or_else(|| format!("ip:{ip}"));
        Device {
            id,
            ip,
            mac,
            vendor: None,
            private_mac: false,
            hostname: None,
            netbios_name: None,
            model: None,
            name: ip.to_string(),
            kind: DeviceKind::Unknown,
            confidence: 0,
            evidence: Vec::new(),
            open_ports: Vec::new(),
            advertised: Vec::new(),
            upnp: None,
            latency_ms: None,
            is_gateway: false,
            is_self: false,
            findings: Vec::new(),
            online: true,
            custom_name: None,
            notes: None,
            tags: Vec::new(),
            trusted: false,
            first_seen: None,
            last_seen: None,
            is_new: false,
            possible_match: None,
            detected_kind: None,
            detected_confidence: None,
            presence: Vec::new(),
            status: None,
            review: None,
            merged: None,
        }
    }

    /// Cleans every string the device (or anything pretending to be it)
    /// sent, before it's kept or shown. See [`crate::untrusted`].
    pub fn sanitize(&mut self) {
        use crate::untrusted::{NAME, TEXT, clean_in_place, clean_opt};
        clean_in_place(&mut self.name, NAME);
        clean_opt(&mut self.hostname, NAME);
        clean_opt(&mut self.netbios_name, NAME);
        clean_opt(&mut self.model, NAME);
        clean_opt(&mut self.vendor, NAME);
        for e in &mut self.evidence {
            clean_in_place(&mut e.detail, TEXT);
        }
        for p in &mut self.open_ports {
            clean_in_place(&mut p.service, NAME);
            clean_opt(&mut p.banner, TEXT);
        }
        // A device can announce any number of services; a few dozen is plenty.
        self.advertised.truncate(64);
        for a in &mut self.advertised {
            clean_in_place(&mut a.service, NAME);
            clean_in_place(&mut a.description, TEXT);
            clean_opt(&mut a.instance, NAME);
        }
        if let Some(u) = &mut self.upnp {
            clean_opt(&mut u.friendly_name, NAME);
            clean_opt(&mut u.manufacturer, NAME);
            clean_opt(&mut u.model, NAME);
            clean_opt(&mut u.device_type, NAME);
            clean_opt(&mut u.server, TEXT);
        }
        if self.name.is_empty() {
            self.name = self.ip.to_string();
        }
    }

    /// Whose it is. The one definition behind every counter, filter, badge
    /// and review queue; see docs/ux-review.md.
    pub fn review(&self) -> Review {
        if self.is_self || self.trusted {
            Review::Yours
        } else if self.tags.iter().any(|t| t == UNRECOGNISED) {
            Review::Unrecognised
        } else if self.is_gateway {
            Review::Yours
        } else if self.online {
            Review::ToReview
        } else {
            Review::Later
        }
    }

    /// The name people should see: their own label first.
    pub fn display_name(&self) -> &str {
        self.custom_name.as_deref().unwrap_or(&self.name)
    }

    pub fn has_port(&self, port: u16) -> bool {
        self.open_ports.iter().any(|p| p.port == port)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct NetworkInfo {
    pub interface: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_label: Option<String>,
    pub ip: Ipv4Addr,
    pub prefix: u8,
    /// The range that was (or will be) scanned, e.g. `192.168.1.0/24`.
    pub scan_range: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_mac: Option<String>,
    #[serde(default)]
    pub dns_servers: Vec<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_speed_mbps: Option<u64>,
    #[serde(default)]
    pub wireless: bool,
}

/// A port your router forwards from the internet to a device, as reported
/// by the router itself over UPnP.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PortMapping {
    pub external_port: u16,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_ip: Option<Ipv4Addr>,
    pub internal_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub enabled: bool,
    /// Seconds until the router drops it; `None` or 0 means permanent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_seconds: Option<u32>,
    /// Only this internet address may connect, when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_host: Option<String>,
}

/// What your router exposes to the internet.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct RouterExposure {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ip: Option<String>,
    /// The router's "public" address is itself private: your provider shares
    /// one real public address between many customers (carrier-grade NAT),
    /// so forwarded ports usually aren't reachable from the internet at all.
    #[serde(default)]
    pub shared_address: bool,
    #[serde(default)]
    pub mappings: Vec<PortMapping>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScoreKind {
    Warning,
    UnrecognisedDevice,
}

/// Why something is listed under the score but takes nothing off.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Uncounted {
    /// Another line is about the same problem and already counts.
    SameProblem,
    /// Unrecognised devices have taken off all they can together.
    DeviceLimit,
    Offline,
}

/// One thing the health score takes into account.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ScoreLine {
    pub kind: ScoreKind,
    /// The warning's title, or the device's name.
    pub title: String,
    /// Points it takes off.
    pub points: u32,
    /// The owner accepted this risk. It counts all the same.
    #[serde(default)]
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncounted: Option<Uncounted>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
}

impl ScoreLine {
    /// The line in words, for the command line and the report.
    pub fn describe(&self) -> String {
        let mut out = match self.kind {
            ScoreKind::Warning => self.title.clone(),
            ScoreKind::UnrecognisedDevice => format!("You don't recognise {}", self.title),
        };
        let note = match self.uncounted {
            Some(Uncounted::SameProblem) => Some("same problem as another warning, counted once"),
            Some(Uncounted::DeviceLimit) => Some("unrecognised devices take off 24 at most"),
            Some(Uncounted::Offline) => Some("offline, so not counted"),
            None => self.accepted.then_some("accepted, still counts"),
        };
        if let Some(note) = note {
            out.push_str(&format!(" ({note})"));
        }
        out
    }
}

/// What's waiting for the owner: warnings not accepted, and devices.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Outstanding {
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    /// Connected devices the owner doesn't recognise.
    pub unrecognised: usize,
    /// Connected devices nobody has answered for.
    pub to_review: usize,
}

impl Outstanding {
    pub fn describe(&self) -> String {
        let n = |n: usize, one: &str, many: &str| match n {
            0 => None,
            1 => Some(format!("1 {one}")),
            n => Some(format!("{n} {many}")),
        };
        let parts: Vec<String> = [
            n(self.high + self.medium + self.low, "warning", "warnings"),
            n(self.unrecognised, "device you don't recognise", "devices you don't recognise"),
            n(self.to_review, "device to review", "devices to review"),
        ]
        .into_iter()
        .flatten()
        .collect();
        if parts.is_empty() { "nothing".to_string() } else { parts.join(", ") }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ScanReport {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub network: NetworkInfo,
    /// What the owner calls this network, or else its Wi-Fi name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_name: Option<String>,
    pub devices: Vec<Device>,
    /// Network-wide findings (per-device ones live on each device too).
    pub findings: Vec<Finding>,
    /// How healthy the network is, 0 to 100. See docs/scoring.md.
    pub health_score: u8,
    /// Everything the score takes into account, most points first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub score_lines: Vec<ScoreLine>,
    /// What's waiting for the owner. Separate from how healthy the network is.
    #[serde(default)]
    pub outstanding: Outstanding,
    /// Things the score can't take into account because they weren't checked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub score_gaps: Vec<String>,
    /// Things that limited this scan, e.g. a missing `ping` command.
    #[serde(default)]
    pub notes: Vec<String>,
    /// `None` when the router doesn't answer UPnP queries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exposure: Option<RouterExposure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi: Option<crate::wifi::WifiInfo>,
    /// Where this router keeps its settings (filled in for display).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router_guide: Option<crate::routers::RouterGuide>,
    /// What this scan could and couldn't check.
    #[serde(default)]
    pub scope: ScanScope,
}

/// What a scan covered, so a partial scan isn't mistaken for a full one:
/// devices it didn't look at aren't called offline, and issues it didn't
/// check aren't called fixed.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanScope {
    /// Open ports were checked.
    #[serde(default = "default_true")]
    pub ports: bool,
    /// Hardware (MAC) addresses could be read. Without them devices can't be
    /// told apart reliably, so nobody new is added and nobody goes offline.
    #[serde(default = "default_true")]
    pub hardware_addresses: bool,
    /// The scanned range is part of this computer's own network.
    #[serde(default = "default_true")]
    pub own_network: bool,
}

impl Default for ScanScope {
    fn default() -> Self {
        ScanScope { ports: true, hardware_addresses: true, own_network: true }
    }
}

impl ScanReport {
    /// Every finding, network-wide and per device.
    pub fn all_findings(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().chain(self.devices.iter().flat_map(|d| d.findings.iter()))
    }
}
