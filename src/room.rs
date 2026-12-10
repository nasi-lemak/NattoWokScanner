//! "Check this room": look for signs of hidden cameras on the Wi-Fi of a
//! rental, hotel or anywhere you're staying.
//!
//! Each device gets two separate answers, always with the reasons:
//!
//! * how well NattoWok could tell what it is ([`Identification`]), and
//! * how much it looks like a camera or recording device ([`Verdict`]).
//!
//! The two are kept apart on purpose: a well-identified laptop isn't a
//! camera, and a device we couldn't identify isn't harmless just because we
//! couldn't identify it. A clean result is never called "safe": a network
//! scan can't see cameras on another network, on mobile data, recording to a
//! memory card, or on a network that hides devices from each other.
//!
//! Nothing here logs in to a device or opens its video: it only finds
//! things. Room checks are not added to the device inventory; the latest one
//! per network is kept for a limited time (see `room_keep_hours`) so the
//! "unplug things one at a time" trick works across runs.

use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::identify::{ONVIF, ONVIF_VIDEO};
use crate::model::{Device, DeviceKind, ScanReport};
use crate::scan::{self, Progress, ScanOptions};

/// How much a device looks like a camera or recording device. Ordered from
/// most to least concerning.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// It says it's a camera, in a way that's hard to get by accident
    /// (an ONVIF video answer, a UPnP security-camera description, or a
    /// confident camera identification).
    Camera,
    /// Strong signs of a camera or video recorder, but not proof: a camera
    /// maker's control port, a video stream on an unidentified gadget, a
    /// camera brand on its web page.
    #[serde(alias = "likely")]
    Probable,
    /// Could record video or sound: smart-home gadgets, smart speakers,
    /// gadget Wi-Fi chips, or a video stream on a device that normally has
    /// one for other reasons.
    #[serde(alias = "unsure")]
    Possible,
    /// NattoWok couldn't tell what it is. Not suspicious by itself, but not
    /// cleared either.
    Unidentified,
    /// Identified as something else, with none of the signs above. This
    /// is not proof it has no camera.
    #[serde(alias = "fine")]
    NoIndicators,
}

impl Verdict {
    pub const ALL: [Verdict; 5] =
        [Verdict::Camera, Verdict::Probable, Verdict::Possible, Verdict::Unidentified, Verdict::NoIndicators];

    pub fn label(self) -> &'static str {
        match self {
            Verdict::Camera => "Camera identified",
            Verdict::Probable => "Probable camera or recording device",
            Verdict::Possible => "Possible recording device",
            Verdict::Unidentified => "Unidentified device",
            Verdict::NoIndicators => "No camera indicators detected",
        }
    }

    /// What to do about a device with this verdict.
    pub fn advice(self) -> &'static str {
        match self {
            Verdict::Camera => {
                "Find it and see where it points. Not every camera is hidden: a doorbell or an outdoor camera the listing mentions can be legitimate. A camera that sees a bedroom or bathroom is not."
            }
            Verdict::Probable => {
                "Find it and look at it. These signs usually mean a camera or a video recorder, but other devices can show them too. A recorder stores video from cameras that may be elsewhere."
            }
            Verdict::Possible => {
                "Find it and check that it's what it seems. Look for a lens or a microphone hole, especially if it faces the bed, shower or toilet."
            }
            Verdict::Unidentified => {
                "If it's your own phone, laptop or tablet you can ignore it. Otherwise try to find it: unplug gadgets one at a time and check again to see which one it is."
            }
            Verdict::NoIndicators => {
                "Nothing about these looked like a camera, but a network scan can't prove that. Still look around by hand."
            }
        }
    }

    /// Whether the device is worth finding and looking at.
    pub fn needs_a_look(self) -> bool {
        self <= Verdict::Unidentified
    }
}

/// How well NattoWok could tell what a device is: separate from how
/// suspicious it is.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(rename_all = "snake_case")]
pub enum Identification {
    /// Several clues agree on what it is.
    Confident,
    /// A best guess from limited clues.
    Partial,
    /// No idea what it is.
    #[default]
    Unknown,
}

impl Identification {
    pub fn of(d: &Device) -> Identification {
        match d.kind {
            DeviceKind::Unknown => Identification::Unknown,
            _ if d.confidence >= 70 => Identification::Confident,
            _ => Identification::Partial,
        }
    }
}

/// Whether the check could look at the network at all.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Assessment {
    /// Devices were visible and checked (within the limits listed).
    Assessed,
    /// Devices were checked, but part of the network couldn't be.
    #[default]
    Limited,
    /// Nothing besides the router was visible, so nothing could be judged.
    Unable,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RoomDevice {
    pub id: String,
    pub name: String,
    pub ip: std::net::Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    pub kind: DeviceKind,
    #[serde(default)]
    pub identification: Identification,
    /// The device uses a private (randomised) Wi-Fi address.
    #[serde(default)]
    pub private_mac: bool,
    pub verdict: Verdict,
    pub reasons: Vec<String>,
}

/// A nearby Wi-Fi network named like a camera's own hotspot.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Hotspot {
    pub ssid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_percent: Option<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RoomCheck {
    pub checked_at: DateTime<Utc>,
    /// The Wi-Fi name, or the address range when not on Wi-Fi.
    pub network: String,
    /// Tells networks apart even when they share a name (hotel chains do):
    /// the network name plus the router's hardware address.
    #[serde(default)]
    pub network_key: String,
    /// One line summing up the result.
    #[serde(default)]
    pub headline: String,
    #[serde(default)]
    pub assessment: Assessment,
    pub on_wifi: bool,
    /// Devices are hidden from each other (common on hotel and guest Wi-Fi),
    /// or nothing else is on, so a camera on this network wouldn't show up.
    pub isolated: bool,
    /// Every other device seen, most concerning first.
    pub devices: Vec<RoomDevice>,
    pub hotspots: Vec<Hotspot>,
    /// Devices worth a look in the previous check on this same network,
    /// within the last few hours, that have gone: the "unplug things one at
    /// a time" trick.
    #[serde(default)]
    pub gone: Vec<RoomDevice>,
    /// What limited this particular check, beyond what a scan never sees.
    #[serde(default)]
    pub limits: Vec<String>,
    #[serde(default)]
    pub notes: Vec<String>,
}

/// What a network scan can't see, said plainly so a clean result isn't
/// mistaken for a guarantee.
pub const CANT_SEE: &[&str] = &[
    "Cameras on a different network: the host's private Wi-Fi, a mobile-data (4G/5G) camera, or one that only records to a memory card.",
    "Cameras that are switched off, asleep, or don't answer the kinds of questions NattoWok asks.",
    "Bluetooth devices and trackers such as AirTags. Your phone can warn you about those instead.",
    "Spying apps (stalkerware) on a phone.",
    "Audio-only bugs.",
    "Anything at all when the network hides devices from each other.",
    "Exactly where a device is. Wi-Fi signal strength is only a rough hint of distance: walls and furniture change it a lot.",
];

/// Physical checks that catch what the network can't.
pub const CHECKLIST: &[(&str, &str)] = &[
    (
        "Look where a camera would see you",
        "Check anything facing the bed, shower or toilet: smoke detectors, clocks, USB chargers, power strips, air purifiers, picture frames, tissue boxes, and anything with a small hole in it.",
    ),
    (
        "Look for a lens",
        "Turn the lights off, turn your phone's flashlight on, hold it at eye level and slowly sweep the room. A camera lens reflects a tiny bright dot back at you.",
    ),
    (
        "Look for small lights",
        "In the dark, look for tiny red, green or blue lights on gadgets. Many cameras have a status light, though it can be covered or turned off.",
    ),
    (
        "Find which object a device is",
        "Unplug one gadget at a time and check again. The device that disappears from the list is the one you unplugged.",
    ),
    (
        "Check for trackers",
        "iPhones warn about unknown AirTags on their own. On Android, open Settings and search for \"unknown tracker\" to scan for one nearby.",
    ),
    (
        "If you find a camera",
        "Don't touch or break it. Take photos, leave if you feel unsafe, report it to the booking platform, and to the police if it watches a bedroom or bathroom.",
    ),
];

/// Wi-Fi chip makers whose modules are used in cheap smart gadgets and many
/// hidden cameras (matched against the manufacturer of the network chip).
const GADGET_CHIPS: &[&str] = &[
    "espressif",
    "tuya",
    "beken",
    "altobeam",
    "bilian",
    "fn-link",
    "hisilicon",
    "ingenic",
    "goke",
    "bouffalo",
    "xradio",
    "allwinner",
    "sonix",
    "novatek",
];

/// Generic chips also found in laptops and TVs: only suspicious when we
/// know nothing else about the device.
const GENERIC_CHIPS: &[&str] = &["realtek", "mediatek", "ralink"];

/// Words on a device's web page or banner that point to a camera.
const CAMERA_WORDS: &[&str] = &[
    "camera",
    "ipcam",
    "webcam",
    "netcam",
    "hikvision",
    "dahua",
    "onvif",
    "network video",
    "xmeye",
    "netsurveillance",
];

/// Words that point to a video recorder (it stores video from cameras that
/// may be elsewhere).
const RECORDER_WORDS: &[&str] = &["nvr", "dvr", "video recorder"];

/// Kinds of device that commonly stream video for reasons that have
/// nothing to do with a camera (media servers, TVs, computers).
fn streams_for_other_reasons(kind: DeviceKind) -> bool {
    matches!(
        kind,
        DeviceKind::Computer
            | DeviceKind::Tv
            | DeviceKind::Nas
            | DeviceKind::Server
            | DeviceKind::VirtualMachine
            | DeviceKind::GameConsole
            | DeviceKind::Phone
            | DeviceKind::Tablet
    )
}

fn words(text: &str) -> String {
    format!(
        " {} ",
        text.to_lowercase().chars().map(|c| if c.is_alphanumeric() || c == '-' { c } else { ' ' }).collect::<String>()
    )
}

fn vendor_has(vendor: Option<&str>, list: &[&str]) -> bool {
    let Some(v) = vendor else { return false };
    let w = words(v);
    list.iter().any(|needle| w.contains(&format!(" {needle} ")))
}

fn short_vendor(vendor: &str) -> String {
    vendor.split_whitespace().take(3).collect::<Vec<_>>().join(" ")
}

/// Collects reasons at one level of concern.
#[derive(Default)]
struct Signs {
    camera: Vec<String>,
    probable: Vec<String>,
    possible: Vec<String>,
}

/// Sorts one device and says why. The reasons list the camera signs found
/// (most telling first), then what the device was identified as.
pub fn assess(d: &Device) -> (Verdict, Vec<String>) {
    let mut signs = Signs::default();
    let id = Identification::of(d);

    for a in &d.advertised {
        if a.service == ONVIF_VIDEO {
            signs
                .camera
                .push("Answered as an ONVIF video device, the standard IP cameras use to announce themselves".into());
        } else if a.service == ONVIF {
            signs.probable.push(
                "Answered as an ONVIF security device: cameras and video recorders use this, but it doesn't say which"
                    .into(),
            );
        }
    }
    if d.upnp.as_ref().and_then(|u| u.device_type.as_deref()).is_some_and(|t| t.contains("SecurityCamera")) {
        signs.camera.push("Describes itself as a security camera (UPnP)".into());
    }
    if d.kind == DeviceKind::Camera {
        let why: Vec<&str> = d.evidence.iter().take(2).map(|e| e.detail.as_str()).collect();
        let why = if why.is_empty() { String::new() } else { format!(": {}", why.join("; ")) };
        if id == Identification::Confident {
            signs.camera.push(format!("Identified as a camera{why}"));
        } else {
            signs.probable.push(format!("Probably a camera or video recorder{why}"));
        }
    }
    for p in &d.open_ports {
        match p.port {
            554 | 8554 if streams_for_other_reasons(d.kind) => signs.possible.push(format!(
                "Has a video stream open (RTSP, port {}). Media servers, TVs and computers use this too, so it doesn't mean a camera by itself",
                p.port
            )),
            554 | 8554 => signs.probable.push(format!(
                "Has a video stream open (RTSP, port {}), which cameras use; some media players and recorders do too",
                p.port
            )),
            37777 => signs.probable.push("Has the control port Dahua-made cameras and recorders use (37777)".into()),
            34567 => signs.probable.push(
                "Has the control port of Xiongmai-based cameras and recorders, common in budget cameras (34567)".into(),
            ),
            6668 => signs.possible.push(
                "Has the control port Tuya-based gadgets use: smart plugs and bulbs, but also many cheap cameras".into(),
            ),
            _ => {}
        }
        if let Some(b) = &p.banner {
            let lower = b.to_lowercase();
            let padded = words(b);
            if let Some(w) = CAMERA_WORDS.iter().find(|w| lower.contains(*w)) {
                signs.probable.push(format!("Its page on port {} mentions \"{w}\": \"{b}\"", p.port));
            } else if let Some(w) = RECORDER_WORDS.iter().find(|w| padded.contains(&format!(" {w} "))) {
                signs.probable.push(format!(
                    "Its page on port {} mentions \"{w}\", a video recorder: it stores video from cameras that may be elsewhere (\"{b}\")",
                    p.port
                ));
            }
        }
    }
    let vendor = d.vendor.as_deref();
    if vendor_has(vendor, GADGET_CHIPS)
        && matches!(d.kind, DeviceKind::Unknown | DeviceKind::SmartHome | DeviceKind::Camera)
    {
        signs.possible.push(format!(
            "Its Wi-Fi chip is made by {}, which is used in many cheap smart gadgets and hidden cameras",
            short_vendor(vendor.unwrap_or_default())
        ));
    }
    match d.kind {
        DeviceKind::SmartHome => signs
            .possible
            .push("A smart-home gadget. Most are harmless, but some contain a camera or microphone".into()),
        DeviceKind::Speaker => signs.possible.push(
            "A smart speaker or display: these have microphones and some have a camera. You can mute or unplug it"
                .into(),
        ),
        _ => {}
    }

    let mut reasons = Vec::new();
    let verdict = if !signs.camera.is_empty() {
        Verdict::Camera
    } else if !signs.probable.is_empty() {
        Verdict::Probable
    } else if !signs.possible.is_empty() {
        Verdict::Possible
    } else if d.kind == DeviceKind::Unknown {
        Verdict::Unidentified
    } else {
        Verdict::NoIndicators
    };
    for list in [signs.camera, signs.probable, signs.possible] {
        for r in list {
            if !reasons.contains(&r) {
                reasons.push(r);
            }
        }
    }

    // Then what it was identified as, and how sure that is.
    if d.is_gateway {
        reasons.push("The network's router".into());
    } else if d.kind == DeviceKind::Unknown {
        if vendor_has(vendor, GENERIC_CHIPS) {
            reasons.push(format!(
                "Couldn't tell what this is; its Wi-Fi chip is a common {} one",
                short_vendor(vendor.unwrap_or_default())
            ));
        } else {
            reasons.push("Couldn't tell what this is".into());
        }
    } else if d.kind != DeviceKind::Camera {
        let label = d.kind.label();
        match (id, d.evidence.first()) {
            (Identification::Confident, Some(e)) => reasons.push(format!("Identified as: {label} ({})", e.detail)),
            (Identification::Confident, None) => reasons.push(format!("Identified as: {label}")),
            (_, Some(e)) => reasons.push(format!("Best guess: {label} ({})", e.detail)),
            (_, None) => reasons.push(format!("Best guess: {label}")),
        }
    }
    if d.private_mac {
        reasons.push(
            "Uses a private Wi-Fi address. Phones, tablets and laptops usually do; it doesn't rule out a camera".into(),
        );
    }
    (verdict, reasons)
}

/// A Wi-Fi name that looks like a camera's own setup or streaming hotspot.
pub fn camera_ssid(ssid: &str) -> bool {
    const NEEDLES: &[&str] =
        &["cam", "camera", "ipcam", "ipc", "webcam", "spycam", "hdcam", "wificam", "minicam", "dvr", "nvr", "v380"];
    ssid.to_lowercase().split(|c: char| !c.is_alphanumeric()).filter(|t| !t.is_empty()).any(|t| {
        NEEDLES.iter().any(|n| t == *n || t.strip_prefix(n).is_some_and(|r| r.chars().all(|c| c.is_ascii_digit())))
            || (t.ends_with("cam") && t.len() <= 10 && t != "scam")
    })
}

/// Tells networks apart even when they share a name.
pub fn network_key(report: &ScanReport) -> String {
    let name = report.wifi.as_ref().and_then(|w| w.ssid.clone()).unwrap_or_else(|| report.network.scan_range.clone());
    let router = report
        .network
        .gateway_mac
        .clone()
        .or_else(|| report.network.gateway.map(|g| g.to_string()))
        .unwrap_or_else(|| report.network.scan_range.clone());
    format!("{name}|{}", router.to_ascii_uppercase())
}

pub fn from_report(report: &ScanReport) -> RoomCheck {
    let mut devices: Vec<RoomDevice> = report
        .devices
        .iter()
        .filter(|d| !d.is_self)
        .map(|d| {
            let (verdict, reasons) = assess(d);
            RoomDevice {
                id: d.id.clone(),
                name: d.display_name().to_string(),
                ip: d.ip,
                vendor: d.vendor.clone(),
                kind: d.kind,
                identification: Identification::of(d),
                private_mac: d.private_mac,
                verdict,
                reasons,
            }
        })
        .collect();
    devices.sort_by_key(|d| (d.verdict, d.ip));
    let others = report.devices.iter().filter(|d| !d.is_self && !d.is_gateway).count();
    let wifi = report.wifi.as_ref();
    let mut hotspots: Vec<Hotspot> = wifi
        .map(|w| {
            w.neighbors
                .iter()
                .filter_map(|n| {
                    let ssid = n.ssid.as_deref()?;
                    camera_ssid(ssid).then(|| Hotspot {
                        ssid: crate::untrusted::clean(ssid, crate::untrusted::NAME),
                        signal_percent: n.signal_percent,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    hotspots.sort_by(|a, b| b.signal_percent.cmp(&a.signal_percent).then(a.ssid.cmp(&b.ssid)));
    hotspots.dedup_by(|a, b| a.ssid == b.ssid);

    let mut limits = Vec::new();
    let isolated = others == 0;
    if isolated {
        limits.push(
            "No devices other than the router answered. Either nothing else is switched on, or this network hides devices from each other (common on hotel and guest Wi-Fi), and then a camera on it wouldn't show up either.".to_string(),
        );
    }
    if report.network.prefix < crate::netinfo::DEFAULT_MAX_PREFIX {
        limits.push(format!("This network is large, so only part of it ({}) was checked.", report.network.scan_range));
    }
    if wifi.is_none() {
        limits.push(if report.network.wireless {
            "Couldn't list nearby Wi-Fi networks, so camera hotspots weren't checked.".into()
        } else {
            "You're not on Wi-Fi, so nearby camera hotspots weren't checked.".into()
        });
    }
    let assessment = if isolated {
        Assessment::Unable
    } else if report.network.prefix < crate::netinfo::DEFAULT_MAX_PREFIX {
        Assessment::Limited
    } else {
        Assessment::Assessed
    };
    let mut check = RoomCheck {
        checked_at: report.finished_at,
        network: wifi.and_then(|w| w.ssid.clone()).unwrap_or_else(|| report.network.scan_range.clone()),
        network_key: network_key(report),
        headline: String::new(),
        assessment,
        on_wifi: wifi.is_some(),
        isolated,
        devices,
        hotspots,
        gone: Vec::new(),
        limits,
        notes: report.notes.clone(),
    };
    check.headline = headline(&check);
    check
}

/// The fixed advice shown with every result.
pub fn guide() -> serde_json::Value {
    serde_json::json!({
        "cant_see": CANT_SEE,
        "checklist": CHECKLIST.iter().map(|(title, text)| serde_json::json!({ "title": title, "text": text })).collect::<Vec<_>>(),
        "verdicts": Verdict::ALL.iter().map(|v| serde_json::json!({
            "id": v,
            "label": v.label(),
            "advice": v.advice(),
        })).collect::<Vec<_>>(),
        "caveat": CAVEAT,
    })
}

/// Shown under every result, whatever it found.
pub const CAVEAT: &str = "A network scan can only find cameras that are on this network and answer. Finding nothing doesn't mean there are no cameras, so also check by hand.";

/// How long two checks count as the same stay for the unplug trick.
const SAME_VISIT_HOURS: i64 = 12;

/// Fills `gone` with devices worth a look from `previous` that have
/// vanished: only when it was the same network (name and router) and recent
/// enough to be the same visit.
pub fn compare(previous: &RoomCheck, now: &mut RoomCheck) {
    if previous.network_key.is_empty() || previous.network_key != now.network_key {
        return;
    }
    let age = now.checked_at - previous.checked_at;
    if age < Duration::zero() || age > Duration::hours(SAME_VISIT_HOURS) {
        return;
    }
    now.gone = previous
        .devices
        .iter()
        .filter(|d| d.verdict.needs_a_look() && !now.devices.iter().any(|n| n.id == d.id))
        .cloned()
        .collect();
}

pub fn count(check: &RoomCheck, verdict: Verdict) -> usize {
    check.devices.iter().filter(|d| d.verdict == verdict).count()
}

/// Devices that look like a camera or recorder (camera or probable).
pub fn alarming(check: &RoomCheck) -> usize {
    count(check, Verdict::Camera) + count(check, Verdict::Probable)
}

/// One line for the top of the result. Never says the room is safe.
pub fn headline(check: &RoomCheck) -> String {
    let cameras = count(check, Verdict::Camera);
    let probable = count(check, Verdict::Probable);
    let look = count(check, Verdict::Possible) + count(check, Verdict::Unidentified) + check.hotspots.len();
    let plural = |n: usize, one: &str, many: &str| if n == 1 { format!("1 {one}") } else { format!("{n} {many}") };
    let mut found = Vec::new();
    if cameras > 0 {
        found.push(plural(cameras, "camera", "cameras"));
    }
    if probable > 0 {
        found.push(plural(probable, "probable camera or recorder", "probable cameras or recorders"));
    }
    match (found.is_empty(), look) {
        (true, 0) if check.assessment == Assessment::Unable => {
            "Unable to check: no other devices are visible on this network".to_string()
        }
        (true, 0) => format!(
            "No camera indicators on the {} NattoWok could see",
            plural(check.devices.len(), "device", "devices")
        ),
        (true, n) => format!("No camera identified, but {} to look at", plural(n, "thing", "things")),
        (false, 0) => format!("Found {}", found.join(" and ")),
        (false, n) => {
            format!("Found {}, and {} to look at", found.join(" and "), plural(n, "other thing", "other things"))
        }
    }
}

/// Runs a check, compares it with the previous one on the same network
/// (from disk, or `recent` when nothing is kept on disk) and keeps it for
/// `keep_hours`.
pub async fn run(
    opts: &ScanOptions,
    progress: Progress,
    root: &Path,
    keep_hours: u32,
    recent: Option<&RoomCheck>,
) -> anyhow::Result<RoomCheck> {
    let report = scan::run(opts, progress).await?;
    let mut check = from_report(&report);
    let mut history = History::load(root, keep_hours, Utc::now());
    let previous = history.latest_for(&check.network_key).cloned().or_else(|| recent.cloned());
    if let Some(previous) = previous {
        compare(&previous, &mut check);
    }
    if keep_hours == 0 {
        forget(root)?;
    } else {
        history.put(check.clone());
        history.save(root)?;
    }
    Ok(check)
}

/// The latest room check per network, deleted after `room_keep_hours`.
#[derive(Serialize, Deserialize, Default, Debug)]
pub struct History {
    pub checks: Vec<RoomCheck>,
}

fn history_path(root: &Path) -> PathBuf {
    root.join("room-checks.json")
}

/// Where versions before 0.2 kept the single latest check.
fn legacy_path(root: &Path) -> PathBuf {
    root.join("room-check.json")
}

impl History {
    /// Loads the history, dropping checks older than `keep_hours` (all of
    /// them when it's 0). A file from an older version is read too.
    pub fn load(root: &Path, keep_hours: u32, now: DateTime<Utc>) -> History {
        let mut history: History = std::fs::read_to_string(history_path(root))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        if let Some(mut old) =
            std::fs::read_to_string(legacy_path(root)).ok().and_then(|t| serde_json::from_str::<RoomCheck>(&t).ok())
        {
            if old.network_key.is_empty() {
                old.network_key = format!("{}|", old.network);
            }
            history.put(old);
        }
        let cutoff = now - Duration::hours(i64::from(keep_hours));
        history.checks.retain(|c| keep_hours > 0 && c.checked_at >= cutoff);
        history
    }

    pub fn latest_for(&self, key: &str) -> Option<&RoomCheck> {
        self.checks.iter().find(|c| c.network_key == key)
    }

    /// The most recent check on any network.
    pub fn latest(&self) -> Option<&RoomCheck> {
        self.checks.iter().max_by_key(|c| c.checked_at)
    }

    pub fn put(&mut self, check: RoomCheck) {
        self.checks.retain(|c| c.network_key != check.network_key);
        self.checks.push(check);
        self.checks.sort_by_key(|c| std::cmp::Reverse(c.checked_at));
    }

    pub fn save(&self, root: &Path) -> anyhow::Result<()> {
        crate::files::write_json(&history_path(root), self)?;
        let _ = std::fs::remove_file(legacy_path(root));
        Ok(())
    }
}

/// The most recent room check still kept, if any.
pub fn load_last(root: &Path, keep_hours: u32) -> Option<RoomCheck> {
    History::load(root, keep_hours, Utc::now()).latest().cloned()
}

/// Deletes every kept room check.
pub fn forget(root: &Path) -> anyhow::Result<()> {
    for path in [history_path(root), legacy_path(root)] {
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Advertised, Evidence, OpenPort};
    use std::net::Ipv4Addr;

    fn device(last: u8, vendor: Option<&str>) -> Device {
        let mut d = Device::new(Ipv4Addr::new(192, 168, 1, last), Some(format!("AA:BB:CC:00:00:{last:02X}")));
        d.vendor = vendor.map(str::to_string);
        d
    }

    fn port(p: u16) -> OpenPort {
        OpenPort { port: p, service: crate::probe::service_name(p).into(), banner: None }
    }

    fn identified(mut d: Device, kind: DeviceKind, confidence: u8) -> Device {
        d.kind = kind;
        d.confidence = confidence;
        d.evidence.push(Evidence { source: "test".into(), detail: "a clue".into(), weight: 50 });
        d
    }

    #[test]
    fn onvif_video_and_upnp_cameras_are_identified_cameras() {
        let mut d = device(10, None);
        d.advertised.push(Advertised {
            service: ONVIF_VIDEO.into(),
            description: "ONVIF video".into(),
            instance: Some("IPC".into()),
            port: None,
        });
        assert_eq!(assess(&d).0, Verdict::Camera);

        let mut d = device(11, None);
        d.upnp = Some(crate::model::UpnpInfo {
            device_type: Some("urn:schemas-upnp-org:device:SecurityCamera:1".into()),
            ..Default::default()
        });
        assert_eq!(assess(&d).0, Verdict::Camera);
    }

    #[test]
    fn an_open_port_alone_is_not_proof_of_a_camera() {
        // RTSP on an unidentified gadget: probable, not identified.
        let mut d = device(12, Some("Espressif"));
        d.open_ports.push(port(554));
        let (v, why) = assess(&d);
        assert_eq!(v, Verdict::Probable);
        assert!(why[0].contains("RTSP"));

        // RTSP on a media server or TV: only possible, and it says why.
        let mut nas = identified(device(13, Some("Synology")), DeviceKind::Nas, 90);
        nas.open_ports.push(port(554));
        let (v, why) = assess(&nas);
        assert_eq!(v, Verdict::Possible);
        assert!(why[0].contains("Media servers"), "{why:?}");

        // Camera makers' control ports are strong signs, not proof.
        let mut d = device(14, None);
        d.open_ports.push(port(37777));
        assert_eq!(assess(&d).0, Verdict::Probable);

        // A weakly identified camera is probable, a confident one identified.
        assert_eq!(assess(&identified(device(15, None), DeviceKind::Camera, 40)).0, Verdict::Probable);
        assert_eq!(assess(&identified(device(16, None), DeviceKind::Camera, 90)).0, Verdict::Camera);
    }

    #[test]
    fn video_recorders_are_not_called_cameras() {
        let mut d = device(17, None);
        d.open_ports.push(OpenPort { port: 80, service: "Web".into(), banner: Some("Home NVR login".into()) });
        let (v, why) = assess(&d);
        assert_eq!(v, Verdict::Probable);
        assert!(why[0].contains("video recorder"), "{why:?}");

        let mut d = device(18, None);
        d.open_ports.push(OpenPort {
            port: 80,
            service: "Web".into(),
            banner: Some("NETSurveillance WEB (XMEye)".into()),
        });
        assert_eq!(assess(&d).0, Verdict::Probable);
    }

    #[test]
    fn a_private_address_does_not_clear_an_unknown_device() {
        let mut phone = device(22, None);
        phone.private_mac = true;
        let (v, why) = assess(&phone);
        assert_eq!(v, Verdict::Unidentified, "unknown with a private address is still unidentified");
        assert!(why.iter().any(|r| r.contains("doesn't rule out a camera")), "{why:?}");
        assert_eq!(assess(&device(21, None)).0, Verdict::Unidentified);
    }

    #[test]
    fn identification_is_separate_from_suspicion() {
        let mut gadget = identified(device(20, Some("Tuya Smart")), DeviceKind::SmartHome, 80);
        gadget.vendor = Some("Tuya Smart".into());
        let (v, why) = assess(&gadget);
        assert_eq!(v, Verdict::Possible);
        assert!(why.iter().any(|r| r.contains("Tuya Smart")), "{why:?}");
        assert_eq!(Identification::of(&gadget), Identification::Confident);

        let laptop = identified(device(23, Some("REALTEK SEMICONDUCTOR")), DeviceKind::Computer, 80);
        let (v, why) = assess(&laptop);
        assert_eq!(v, Verdict::NoIndicators, "a Realtek chip alone isn't suspicious");
        assert!(why[0].starts_with("Identified as: Computer"), "{why:?}");

        let guess = identified(device(25, None), DeviceKind::Tv, 30);
        assert!(assess(&guess).1[0].starts_with("Best guess"), "weak identifications say so");

        let speaker = identified(device(24, Some("Amazon Technologies")), DeviceKind::Speaker, 80);
        let (v, why) = assess(&speaker);
        assert_eq!(v, Verdict::Possible);
        assert!(why[0].contains("microphone"));
    }

    #[test]
    fn spots_camera_hotspots() {
        for name in ["IPC-3F2A", "HDcam_8812", "V380-123456", "BabyCam", "cam01", "NVR_home"] {
            assert!(camera_ssid(name), "{name}");
        }
        for name in ["Campbell Family", "Cambridge-Guest", "TP-Link_5G", "Scam Likely", "Camden"] {
            assert!(!camera_ssid(name), "{name}");
        }
    }

    fn check(key: &str, at: DateTime<Utc>, ids: &[(&str, Verdict)]) -> RoomCheck {
        let mut c = RoomCheck {
            checked_at: at,
            network: "Cosy Loft".into(),
            network_key: key.into(),
            headline: String::new(),
            assessment: Assessment::Assessed,
            on_wifi: true,
            isolated: false,
            devices: ids
                .iter()
                .map(|(id, v)| RoomDevice {
                    id: id.to_string(),
                    name: id.to_string(),
                    ip: Ipv4Addr::new(10, 0, 0, 2),
                    vendor: None,
                    kind: DeviceKind::Unknown,
                    identification: Identification::Unknown,
                    private_mac: false,
                    verdict: *v,
                    reasons: vec![],
                })
                .collect(),
            hotspots: vec![],
            gone: vec![],
            limits: vec![],
            notes: vec![],
        };
        c.headline = headline(&c);
        c
    }

    #[test]
    fn notices_unplugged_gadgets_only_on_the_same_network_and_visit() {
        let t = Utc::now();
        let before = check(
            "Cosy Loft|AA",
            t - Duration::minutes(5),
            &[("clock", Verdict::Possible), ("tv", Verdict::NoIndicators), ("plug", Verdict::Possible)],
        );
        let mut after = check("Cosy Loft|AA", t, &[("plug", Verdict::Possible)]);
        compare(&before, &mut after);
        assert_eq!(after.gone.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(), ["clock"]);
        assert_eq!(headline(&after), "No camera identified, but 1 thing to look at");

        // Same Wi-Fi name, different router: another place, no comparison.
        let mut elsewhere = check("Cosy Loft|BB", t, &[]);
        compare(&before, &mut elsewhere);
        assert!(elsewhere.gone.is_empty());

        // Same network but days later: another visit.
        let old = check("Cosy Loft|AA", t - Duration::days(3), &[("clock", Verdict::Possible)]);
        let mut later = check("Cosy Loft|AA", t, &[]);
        compare(&old, &mut later);
        assert!(later.gone.is_empty());
    }

    #[test]
    fn headlines_never_call_a_room_safe() {
        let t = Utc::now();
        let clean = check("k", t, &[("tv", Verdict::NoIndicators)]);
        assert_eq!(clean.headline, "No camera indicators on the 1 device NattoWok could see");
        let mut empty = check("k", t, &[]);
        empty.assessment = Assessment::Unable;
        assert!(headline(&empty).starts_with("Unable to check"));
        let found = check("k", t, &[("a", Verdict::Camera), ("b", Verdict::Probable), ("c", Verdict::Unidentified)]);
        assert_eq!(found.headline, "Found 1 camera and 1 probable camera or recorder, and 1 other thing to look at");
        for v in Verdict::ALL {
            assert!(!v.label().to_lowercase().contains("safe") && !v.label().to_lowercase().contains("fine"));
        }
    }

    #[test]
    fn history_keeps_one_per_network_and_expires() {
        let root = std::env::temp_dir().join(format!("nattowok-room-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let now = Utc::now();
        // A file from an older version is picked up.
        std::fs::create_dir_all(&root).unwrap();
        let mut legacy = check("", now - Duration::hours(1), &[("x", Verdict::Possible)]);
        legacy.network = "Old Place".into();
        std::fs::write(root.join("room-check.json"), serde_json::to_string(&legacy).unwrap()).unwrap();
        let mut h = History::load(&root, 72, now);
        assert_eq!(h.checks.len(), 1);
        assert_eq!(h.checks[0].network_key, "Old Place|");

        h.put(check("A|1", now - Duration::hours(2), &[]));
        h.put(check("A|1", now, &[]));
        h.put(check("B|2", now - Duration::hours(100), &[]));
        h.save(&root).unwrap();
        assert!(!root.join("room-check.json").exists(), "the old file is replaced");

        let back = History::load(&root, 72, now);
        let keys: Vec<_> = back.checks.iter().map(|c| c.network_key.as_str()).collect();
        assert_eq!(keys, ["A|1", "Old Place|"], "one per network, the 100-hour-old one expired");
        assert!(History::load(&root, 0, now).checks.is_empty(), "keeping 0 hours keeps nothing");
        forget(&root).unwrap();
        assert!(History::load(&root, 72, now).checks.is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
