//! The device inventory: names people gave their devices, what's trusted, and
//! a timeline of what changed between scans. Stored as one JSON file.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::matching;
use crate::model::{
    Device, DeviceKind, Evidence, MergeInfo, NetworkInfo, PossibleMatch, Presence, ScanReport, Session, UNRECOGNISED,
};
use crate::security;

const MAX_EVENTS: usize = 2000;
const MAX_IP_HISTORY: usize = 20;
const MAX_SESSIONS: usize = 1500;
const MAX_SCAN_LOG: usize = 5000;
/// Scans further apart than this can't vouch for what happened in between.
pub const WATCH_GAP_HOURS: i64 = 6;
/// How much history the dashboard shows.
pub const PRESENCE_DAYS: i64 = 7;

/// How long a device must be gone before the dashboard offers to forget it.
pub const LONG_GONE_DAYS: u32 = 90;

/// When a device that stopped answering counts as offline, and when it's
/// forgotten.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PresencePolicy {
    /// Scans in a row a device must miss before it's called offline (and a
    /// "went offline" event or alert is sent). At least 1.
    pub offline_after_misses: u32,
    /// Extra misses allowed for phones, tablets, watches and devices with a
    /// private address: they sleep to save battery and stop answering.
    pub extra_for_mobile: u32,
    /// Forget devices not seen for this many days that nobody named or
    /// wrote anything about. 0 keeps them for good.
    pub forget_after_days: u32,
}

impl Default for PresencePolicy {
    fn default() -> Self {
        PresencePolicy { offline_after_misses: 2, extra_for_mobile: 2, forget_after_days: 0 }
    }
}

impl PresencePolicy {
    /// From the person's setting (0 is treated as the default).
    pub fn with_misses(misses: u32) -> Self {
        let default = Self::default();
        PresencePolicy {
            offline_after_misses: if misses == 0 { default.offline_after_misses } else { misses.min(20) },
            ..default
        }
    }

    fn threshold(&self, d: &Device) -> u32 {
        let base = self.offline_after_misses.max(1);
        if sleepy(d) { base + self.extra_for_mobile } else { base }
    }
}

/// Devices that sleep and stop answering while still being around.
fn sleepy(d: &Device) -> bool {
    matches!(d.kind, DeviceKind::Phone | DeviceKind::Tablet | DeviceKind::Wearable) || d.private_mac
}

/// Whether `ip` is inside a range like `192.168.1.0/24`.
pub fn in_range(ip: Ipv4Addr, range: &str) -> bool {
    let Some((net, prefix)) = range.split_once('/') else {
        return range.parse::<Ipv4Addr>().is_ok_and(|r| r == ip);
    };
    let (Ok(net), Ok(prefix)) = (net.parse::<Ipv4Addr>(), prefix.parse::<u32>()) else {
        return false;
    };
    if prefix > 32 {
        return false;
    }
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    u32::from(ip) & mask == u32::from(net) & mask
}

/// A scan that saw fewer than this share of the devices online before
/// (when there were at least `DEGRADED_MIN_DEVICES`) probably had a problem
/// of its own: missing devices aren't counted against them.
const DEGRADED_SHARE: f64 = 0.3;
const DEGRADED_MIN_DEVICES: usize = 5;
/// After this many such scans in a row, believe them.
const DEGRADED_MAX_STREAK: u32 = 3;

/// Extends the current session if the device was also online in the
/// previous scan (and that scan was recent), otherwise starts a new one.
fn record_presence(sessions: &mut Vec<Session>, at: DateTime<Utc>, continuous: bool) {
    match sessions.last_mut() {
        Some(s) if continuous => s.to = at,
        _ => sessions.push(Session { from: at, to: at }),
    }
    if sessions.len() > MAX_SESSIONS {
        sessions.remove(0);
    }
}

/// Sorts sessions and joins overlapping ones (after a merge).
fn normalize_sessions(sessions: &mut Vec<Session>) {
    sessions.sort_by_key(|s| s.from);
    let mut out: Vec<Session> = Vec::with_capacity(sessions.len());
    for s in sessions.drain(..) {
        match out.last_mut() {
            Some(last) if s.from <= last.to => last.to = last.to.max(s.to),
            _ => out.push(s),
        }
    }
    *sessions = out;
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct KnownDevice {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub trusted: bool,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    #[serde(default)]
    pub times_seen: u32,
    #[serde(default)]
    pub ip_history: Vec<(Ipv4Addr, DateTime<Utc>)>,
    /// When it was online, from consecutive scans.
    #[serde(default)]
    pub sessions: Vec<Session>,
    /// The type the person says it is, overriding detection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind_override: Option<DeviceKind>,
    /// When each port was last seen open, so one that misses a scan now and
    /// then isn't announced as newly opened each time.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ports_seen: BTreeMap<u16, DateTime<Utc>>,
    /// The device as it looked when last seen.
    pub snapshot: Device,
}

/// A device removed with [`Inventory::forget`], with what's needed to undo it.
#[derive(Clone, Debug)]
pub struct Forgotten {
    known: KnownDevice,
    online: bool,
    missed: Option<u32>,
    /// The scan it was in, its place in the list, and how it looked.
    in_report: Option<(DateTime<Utc>, usize, Device)>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Baseline,
    NewDevice,
    Returned,
    WentOffline,
    IpChanged,
    NewOpenPort,
    NewFinding,
    /// A known device came back under a new hardware address.
    Recognized,
    /// A security issue from the previous scan is gone (the device is still
    /// here, so it was fixed rather than switched off).
    FindingFixed,
    /// Far fewer devices than usual answered a scan: more likely a problem
    /// with the router, the Wi-Fi or this computer than everyone leaving.
    FewAnswered,
    /// A device marked as recognised seemed to come back under a new
    /// hardware address. Its name carried over, its trust didn't: someone
    /// should check it's really the same device.
    CheckReturning,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Event {
    pub at: DateTime<Utc>,
    pub kind: EventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    pub message: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Inventory {
    #[serde(default)]
    pub devices: BTreeMap<String, KnownDevice>,
    #[serde(default)]
    pub events: Vec<Event>,
    #[serde(default)]
    pub ignored_findings: BTreeSet<String>,
    #[serde(default)]
    pub online: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_report: Option<ScanReport>,
    /// What the owner calls this network. Not carried over when the router
    /// changes: something impersonating the router mustn't get the name too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The Wi-Fi name it was last scanned over, kept for scans by cable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    /// Set when this network's router replaced one seen before on the same
    /// network (same address range, same devices): MAC of the old router.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_router: Option<String>,
    /// Pairs of device ids people said are different devices, so we stop
    /// suggesting they're the same.
    #[serde(default)]
    pub not_same: BTreeSet<(String, String)>,
    /// When scans ran, so "offline" can be told apart from "not watching".
    #[serde(default)]
    pub scan_log: Vec<DateTime<Utc>>,
    /// Scans in a row each device in `online` has missed. A device stays in
    /// `online` until it has missed enough of them (see [`PresencePolicy`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub missed: BTreeMap<String, u32>,
    /// Scans in a row that saw far fewer devices than usual.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub degraded_streak: u32,
    /// Recent merges, newest last, so they can be confirmed or undone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub merges: Vec<MergeRecord>,
    /// Every security issue seen, with when it was last seen, so one that
    /// flickers (a device asleep for a scan, a router that didn't answer)
    /// isn't announced as new again.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub known_findings: BTreeMap<String, DateTime<Utc>>,
}

/// Longest name a network can have, in characters.
const MAX_NETWORK_NAME: usize = 60;

/// Shown when a scan of another network wasn't saved.
pub const OTHER_NETWORK_NOTE: &str =
    "This range isn't part of this computer's network, so the results weren't added to your device list.";

/// An issue not seen for this long is announced again if it comes back.
const FINDING_MEMORY_DAYS: i64 = 30;
/// A port not seen open for this long is announced again if it opens.
const PORT_MEMORY_DAYS: i64 = 7;

/// Whether this scan actually checked what a finding is about, so its
/// absence means it's gone rather than unchecked.
fn finding_checked(id: &str, report: &ScanReport, here: &BTreeSet<&str>, device: Option<&str>) -> bool {
    if let Some(device) = device
        && !here.contains(device)
    {
        return false;
    }
    if id.starts_with("port-") || id.starts_with("router-http:") {
        return report.scope.ports;
    }
    if id.starts_with("exposed-") {
        return report.exposure.is_some();
    }
    if id.starts_with("wifi-") {
        return report.wifi.is_some();
    }
    true
}

/// How many merges to remember for undo.
const MAX_MERGES: usize = 50;
/// How many moved events and dismissed findings a merge remembers.
const MAX_MOVED: usize = 1000;

/// Two entries joined into one, kept so it can be undone.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MergeRecord {
    pub at: DateTime<Utc>,
    /// The entry that remains.
    pub into: String,
    /// The entry that was folded in, as it was just before.
    pub from: KnownDevice,
    /// `into` just before the merge; none when it was a newcomer that
    /// NattoWok recognised on its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<KnownDevice>,
    pub automatic: bool,
    /// Waiting for someone to say whether it's really the same device.
    #[serde(default)]
    pub unconfirmed: bool,
    #[serde(default)]
    pub reasons: Vec<String>,
    /// Events and dismissed findings that moved from `from` to `into`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub moved_events: Vec<(DateTime<Utc>, String)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub moved_findings: Vec<String>,
}

impl MergeRecord {
    fn info(&self) -> MergeInfo {
        MergeInfo {
            name: self.from.custom_name.clone().unwrap_or_else(|| self.from.snapshot.name.clone()),
            at: self.at,
            automatic: self.automatic,
            unconfirmed: self.unconfirmed,
            was_trusted: self.from.trusted,
            reasons: self.reasons.clone(),
        }
    }
}

/// What merging two entries would do, shown before people confirm it.
#[derive(Serialize, Clone, Debug)]
pub struct MergePreview {
    /// The name the merged device will have.
    pub name: String,
    pub notes: bool,
    pub tags: Vec<String>,
    /// The merged device will be marked as recognised.
    pub trusted: bool,
    pub first_seen: DateTime<Utc>,
    pub times_seen: u32,
    pub addresses: usize,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// Fields people can change about a device.
#[derive(Deserialize, Debug, Default, Clone)]
pub struct DeviceUpdate {
    /// `Some("")` clears the name.
    pub custom_name: Option<String>,
    pub notes: Option<String>,
    pub tags: Option<Vec<String>>,
    pub trusted: Option<bool>,
    /// A device type like `"tv"`, or `"auto"` to go back to detection.
    pub kind: Option<String>,
}

/// Parses a device type as written in the API and CLI (`tv`, `smart_home`, ...).
pub fn parse_kind(s: &str) -> Option<DeviceKind> {
    serde_json::from_value(serde_json::Value::String(s.trim().to_lowercase().replace([' ', '-'], "_"))).ok()
}

const YOUR_CHOICE: &str = "You set this type";

pub fn default_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("NATTOWOK_DATA") {
        return PathBuf::from(dir);
    }
    dirs::data_dir().unwrap_or_else(|| PathBuf::from(".")).join("nattowok")
}

/// Keeps a separate inventory per network, so a laptop that visits home,
/// the office and a café doesn't mix their devices together.
///
/// Networks are told apart by their router's hardware address, falling back
/// to the address range when that's unknown.
pub struct Workspace {
    root: PathBuf,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub(crate) struct LastNetwork {
    key: String,
    scan_range: String,
    gateway: Option<Ipv4Addr>,
}

#[derive(Serialize, Clone, Debug)]
pub struct NetworkSummary {
    pub key: String,
    /// The owner's name for it, or else its Wi-Fi name.
    pub name: Option<String>,
    /// The owner chose the name.
    pub named: bool,
    pub scan_range: String,
    pub gateway: Option<Ipv4Addr>,
    pub devices: usize,
    pub last_scan: Option<DateTime<Utc>>,
    pub current: bool,
}

impl Workspace {
    pub fn new(root: PathBuf) -> Self {
        Workspace { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn dir(&self, key: &str) -> PathBuf {
        self.root.join("networks").join(key)
    }

    fn last(&self) -> Option<LastNetwork> {
        crate::files::read_json(&self.root.join("last-network.json")).ok().flatten()
    }

    fn remember(&self, key: &str, info: &NetworkInfo) -> Result<()> {
        let last = LastNetwork { key: key.to_string(), scan_range: info.scan_range.clone(), gateway: info.gateway };
        crate::files::write_json(&self.root.join("last-network.json"), &last)
    }

    /// Loads a network's inventory, lets `change` modify it and saves it,
    /// while holding the data-folder lock: a change made at the same time by
    /// the command line, the dashboard or the background service is never
    /// lost. Returns the saved inventory and what `change` returned.
    pub fn update<R>(&self, key: &str, change: impl FnOnce(&mut Inventory) -> R) -> Result<(Inventory, R)> {
        let _lock = crate::files::lock(&self.root)?;
        let mut inv = Inventory::load(&self.dir(key))?;
        let result = change(&mut inv);
        inv.save(&self.dir(key))?;
        Ok((inv, result))
    }

    pub fn key_from_router(mac: &str) -> String {
        format!("router-{}", mac.replace(':', "").to_lowercase())
    }

    /// Which network we're on. Without a router MAC (it isn't always in the
    /// ARP cache yet), reuse the last network if the addresses still match.
    pub fn key_for(&self, info: Option<&NetworkInfo>) -> String {
        let last = self.last();
        let Some(info) = info else {
            return last.map_or_else(|| "default".to_string(), |l| l.key);
        };
        if let Some(mac) = &info.gateway_mac {
            return Self::key_from_router(mac);
        }
        match last {
            Some(l) if l.scan_range == info.scan_range && l.gateway == info.gateway => l.key,
            _ => format!("range-{}", info.scan_range.replace(['/', '.'], "-")),
        }
    }

    /// The inventory of the network this computer is on now (or was on last).
    pub fn load_current(&self, interface: Option<&str>) -> Result<(String, Inventory)> {
        let info = crate::netinfo::detect(interface, None).ok();
        let key = self.key_for(info.as_ref());
        Ok((key.clone(), Inventory::load(&self.dir(&key))?))
    }

    pub fn save(&self, key: &str, inv: &Inventory) -> Result<()> {
        inv.save(&self.dir(key))
    }

    /// Files a finished scan under the right network and returns that
    /// network's key, its updated inventory and what changed.
    pub fn record_scan(&self, report: &mut ScanReport) -> Result<(String, Inventory, Vec<Event>)> {
        self.record_scan_with(report, PresencePolicy::default())
    }

    /// [`Workspace::record_scan`] with the person's offline threshold.
    pub fn record_scan_with(
        &self,
        report: &mut ScanReport,
        policy: PresencePolicy,
    ) -> Result<(String, Inventory, Vec<Event>)> {
        if !report.scope.own_network {
            // Another network's devices don't belong in this one's list, and
            // its own list would be keyed by a router this scan can't see.
            let mut scratch = Inventory::default();
            scratch.apply_scan_with(report, policy);
            report.notes.push(OTHER_NETWORK_NOTE.into());
            return Ok((String::new(), scratch, Vec::new()));
        }
        let router_mac = report.devices.iter().find(|d| d.is_gateway).and_then(|d| d.mac.clone());
        let key = match &router_mac {
            Some(mac) => Self::key_from_router(mac),
            None => self.key_for(Some(&report.network)),
        };
        let _lock = crate::files::lock(&self.root)?;
        let mut inv = Inventory::load(&self.dir(&key))?;
        if inv.devices.is_empty() {
            inv.previous_router = self.replaced_router(&key, report);
        }
        let events = inv.apply_scan_with(report, policy);
        if policy.forget_after_days > 0 {
            inv.forget_long_gone(policy.forget_after_days, report.finished_at);
        }
        self.save(&key, &inv)?;
        self.remember(&key, &report.network)?;
        Ok((key, inv, events))
    }

    /// A "new" network that has the same addresses as the last one *and* the
    /// same devices is really the old network with a different router: either
    /// a replacement, or something impersonating it.
    fn replaced_router(&self, key: &str, report: &ScanReport) -> Option<String> {
        let last = self.last()?;
        if last.key == key || last.scan_range != report.network.scan_range || last.gateway != report.network.gateway {
            return None;
        }
        let previous = Inventory::load(&self.dir(&last.key)).ok()?;
        let familiar = report
            .devices
            .iter()
            .filter(|d| !d.is_gateway && !d.is_self && d.mac.is_some())
            .filter(|d| previous.devices.contains_key(&d.id))
            .count();
        if familiar == 0 {
            return None;
        }
        previous.last_report.as_ref().and_then(|r| r.devices.iter().find(|d| d.is_gateway)).and_then(|d| d.mac.clone())
    }

    /// Names a remembered network. `key` must be one of [`Workspace::networks`].
    pub fn rename_network(&self, key: &str, name: &str) -> Result<Option<Inventory>> {
        // Compared with what's there, so a made-up key can't point elsewhere.
        if !self.networks("").iter().any(|n| n.key == key) {
            return Ok(None);
        }
        Ok(Some(self.update(key, |inv| inv.set_name(name))?.0))
    }

    pub fn networks(&self, current: &str) -> Vec<NetworkSummary> {
        let Ok(entries) = std::fs::read_dir(self.root.join("networks")) else {
            return Vec::new();
        };
        let mut out: Vec<NetworkSummary> = entries
            .flatten()
            .filter_map(|e| {
                let key = e.file_name().to_string_lossy().into_owned();
                let inv = Inventory::load(&e.path()).ok()?;
                let report = inv.last_report.as_ref();
                Some(NetworkSummary {
                    current: key == current,
                    name: inv.network_name().map(str::to_string),
                    named: inv.name.is_some(),
                    scan_range: report.map(|r| r.network.scan_range.clone()).unwrap_or_default(),
                    gateway: report.and_then(|r| r.network.gateway),
                    devices: inv.devices.len(),
                    last_scan: report.map(|r| r.finished_at),
                    key,
                })
            })
            .collect();
        out.sort_by_key(|n| std::cmp::Reverse(n.last_scan));
        out
    }
}

impl Inventory {
    pub fn path(dir: &Path) -> PathBuf {
        dir.join("inventory.json")
    }

    /// Loads a network's inventory. A corrupted file is moved aside (see
    /// [`crate::files::quarantine`]) and an empty inventory returned; a file
    /// that can't be opened at all is an error, so it isn't overwritten.
    pub fn load(dir: &Path) -> Result<Self> {
        Ok(crate::files::read_json(&Self::path(dir))?.unwrap_or_default())
    }

    /// Writes privately and atomically so a crash never leaves a
    /// half-written inventory. Use [`Workspace::update`] to change one.
    pub fn save(&self, dir: &Path) -> Result<()> {
        crate::files::write_private(&Self::path(dir), &serde_json::to_vec(self)?)
    }

    fn push_event(&mut self, at: DateTime<Utc>, kind: EventKind, device_id: Option<&str>, message: String) -> Event {
        let e = Event { at, kind, device_id: device_id.map(str::to_string), message };
        self.events.push(e.clone());
        if self.events.len() > MAX_EVENTS {
            let excess = self.events.len() - MAX_EVENTS;
            self.events.drain(..excess);
        }
        e
    }

    /// Copies people's labels onto freshly scanned devices.
    pub fn decorate(&self, d: &mut Device) {
        d.merged = self.merges.iter().rev().find(|m| m.into == d.id).map(MergeRecord::info);
        if let Some(k) = self.devices.get(&d.id) {
            d.custom_name = k.custom_name.clone();
            d.notes = k.notes.clone();
            d.tags = k.tags.clone();
            d.trusted = k.trusted;
            d.first_seen = Some(k.first_seen);
            d.last_seen = Some(k.last_seen);
            match k.kind_override {
                Some(kind) => {
                    if d.detected_kind.is_none() {
                        d.detected_kind = Some(d.kind);
                        d.detected_confidence = Some(d.confidence);
                    }
                    d.kind = kind;
                    d.confidence = 100;
                    if !d.evidence.iter().any(|e| e.detail == YOUR_CHOICE) {
                        d.evidence
                            .insert(0, Evidence { source: "You".into(), detail: YOUR_CHOICE.into(), weight: 1000 });
                    }
                }
                // The choice was undone since this copy was decorated.
                None => {
                    if let Some(detected) = d.detected_kind.take() {
                        d.kind = detected;
                        d.confidence = d.detected_confidence.take().unwrap_or(d.confidence);
                        d.evidence.retain(|e| e.detail != YOUR_CHOICE);
                    }
                }
            }
        }
    }

    /// Merges a finished scan into the inventory, fills in labels, re-scores
    /// findings, and returns what changed.
    pub fn apply_scan(&mut self, report: &mut ScanReport) -> Vec<Event> {
        self.apply_scan_with(report, PresencePolicy::default())
    }

    /// [`Inventory::apply_scan`] with a given offline threshold.
    pub fn apply_scan_with(&mut self, report: &mut ScanReport, policy: PresencePolicy) -> Vec<Event> {
        let at = report.finished_at;
        let first_scan = self.devices.is_empty();
        let mut events = Vec::new();
        let scope = report.scope;
        if !scope.hardware_addresses {
            // Without hardware addresses every device would look new: use the
            // address each known device was last seen at instead.
            for d in &mut report.devices {
                if d.mac.is_none()
                    && let Some(k) = self.devices.values().find(|k| k.snapshot.ip == d.ip && k.snapshot.mac.is_some())
                {
                    d.id = k.id.clone();
                    d.mac = k.snapshot.mac.clone();
                }
            }
            report.notes.push(
                "Hardware addresses couldn't be read, so devices were matched by IP address only, nobody was counted as offline and no new devices were added."
                    .into(),
            );
        }
        let now_online: BTreeSet<String> = report.devices.iter().map(|d| d.id.clone()).collect();
        let mut claimed = BTreeSet::new();
        let recent_previous_scan =
            self.scan_log.last().is_some_and(|last| at - *last <= chrono::Duration::hours(WATCH_GAP_HOURS));
        // Presence sessions only continue for devices that actually answered
        // the previous scan, not ones merely not yet called offline.
        let answered_previous: BTreeSet<String> =
            self.last_report.as_ref().map(|r| r.devices.iter().map(|d| d.id.clone()).collect()).unwrap_or_default();

        for d in &mut report.devices {
            // Without hardware addresses, strangers can't be told apart from
            // known devices at new addresses: show them, but don't add them.
            if !scope.hardware_addresses && !first_scan && !self.devices.contains_key(&d.id) {
                d.findings = security::device_findings(d);
                continue;
            }
            // Ports weren't checked: keep what's known. Ports found by a deep
            // scan stay until the next deep scan, since a quick scan doesn't
            // look at them.
            if let Some(k) = self.devices.get(&d.id) {
                if !scope.ports {
                    d.open_ports = k.snapshot.open_ports.clone();
                } else {
                    for p in &k.snapshot.open_ports {
                        if !crate::probe::QUICK_PORTS.contains(&p.port) && !d.has_port(p.port) {
                            d.open_ports.push(p.clone());
                        }
                    }
                    d.open_ports.sort_by_key(|p| p.port);
                }
            }
            // A stranger may be a known device with a new hardware address.
            let mut recognised = None;
            if !first_scan
                && !self.devices.contains_key(&d.id)
                && !d.is_gateway
                && !d.is_self
                && let Some((m, auto)) = self.best_match(d, &now_online, &claimed)
            {
                claimed.insert(m.id.clone());
                if auto {
                    self.recognise(&m, &d.id, at);
                    recognised = Some(m);
                } else {
                    d.possible_match = Some(m);
                }
            }
            match self.devices.get_mut(&d.id) {
                None => {
                    d.is_new = !first_scan;
                    self.devices.insert(
                        d.id.clone(),
                        KnownDevice {
                            id: d.id.clone(),
                            custom_name: None,
                            notes: None,
                            tags: Vec::new(),
                            trusted: d.is_self,
                            first_seen: at,
                            last_seen: at,
                            times_seen: 1,
                            ip_history: vec![(d.ip, at)],
                            sessions: vec![Session { from: at, to: at }],
                            kind_override: None,
                            ports_seen: d.open_ports.iter().map(|p| (p.port, at)).collect(),
                            snapshot: d.clone(),
                        },
                    );
                    if !first_scan {
                        let vendor = d.vendor.as_deref().map(|v| format!(" by {v}")).unwrap_or_default();
                        let msg = format!("New device joined: {} ({}{vendor}) at {}", d.name, d.kind.label(), d.ip);
                        events.push(self.push_event(at, EventKind::NewDevice, Some(&d.id), msg));
                    }
                }
                Some(known) => {
                    let label = known.custom_name.clone().unwrap_or_else(|| d.name.clone());
                    let mut changes = Vec::new();
                    if !self.online.contains(&d.id) {
                        changes.push((EventKind::Returned, format!("{label} is back online at {}", d.ip)));
                    }
                    if known.snapshot.ip != d.ip {
                        changes.push((
                            EventKind::IpChanged,
                            format!("{label} moved from {} to {}", known.snapshot.ip, d.ip),
                        ));
                        known.ip_history.push((d.ip, at));
                        if known.ip_history.len() > MAX_IP_HISTORY {
                            known.ip_history.remove(0);
                        }
                    }
                    // A device with no open ports last time may simply not have
                    // been port-scanned, so only compare against a real baseline.
                    let previous = known.last_seen;
                    for p in &known.snapshot.open_ports {
                        known.ports_seen.entry(p.port).or_insert(previous);
                    }
                    known.ports_seen.retain(|_, seen| at - *seen <= chrono::Duration::days(PORT_MEMORY_DAYS));
                    if !known.snapshot.open_ports.is_empty() || !known.ports_seen.is_empty() {
                        for p in d.open_ports.iter().filter(|p| !known.ports_seen.contains_key(&p.port)) {
                            changes.push((
                                EventKind::NewOpenPort,
                                format!("{label} opened port {} ({})", p.port, p.service),
                            ));
                        }
                    }
                    if scope.ports {
                        known.ports_seen.extend(d.open_ports.iter().map(|p| (p.port, at)));
                    }
                    known.last_seen = at;
                    known.times_seen += 1;
                    record_presence(&mut known.sessions, at, recent_previous_scan && answered_previous.contains(&d.id));
                    known.snapshot = d.clone();
                    if let Some(m) = &recognised {
                        let why = m.reasons.iter().take(2).map(|r| r.to_lowercase()).collect::<Vec<_>>().join(", ");
                        let was_trusted = self.merges.last().is_some_and(|r| r.into == d.id && r.from.trusted);
                        changes.insert(
                            0,
                            if was_trusted {
                                (
                                    EventKind::CheckReturning,
                                    format!(
                                        "{label} seems to be back with a new hardware address ({why}). Its name carried over, but check it's really {label} before marking it as recognised again"
                                    ),
                                )
                            } else {
                                (
                                    EventKind::Recognized,
                                    format!("{label} came back with a new hardware address and was recognised ({why})"),
                                )
                            },
                        );
                    }
                    for (kind, msg) in changes {
                        events.push(self.push_event(at, kind, Some(&d.id), msg));
                    }
                }
            }
            self.decorate(d);
            d.findings = security::device_findings(d);
        }

        // Devices that didn't answer. One missed scan isn't proof a device
        // left, and a scan that missed most devices probably had a problem of
        // its own, so neither counts as "went offline" straight away.
        let missing: Vec<String> = self.online.difference(&now_online).cloned().collect();
        let usual = self.online.len();
        let answered = self.online.intersection(&now_online).count();
        let degraded = !first_scan
            && usual >= DEGRADED_MIN_DEVICES
            && (answered as f64) < usual as f64 * DEGRADED_SHARE
            && self.degraded_streak < DEGRADED_MAX_STREAK;
        let unsure = !scope.hardware_addresses;
        if degraded {
            self.degraded_streak += 1;
            report.notes.push(format!(
                "Only {answered} of the {usual} devices online before answered this scan, so the others aren't counted as offline yet. The router, the Wi-Fi or this computer's connection may have had a problem."
            ));
            if self.degraded_streak == 1 {
                let msg = format!(
                    "Only {answered} of {usual} devices answered a scan: possibly a router, Wi-Fi or connection problem rather than devices leaving"
                );
                events.push(self.push_event(at, EventKind::FewAnswered, None, msg));
            }
        } else {
            self.degraded_streak = 0;
        }
        let mut still_online = now_online.clone();
        for id in missing {
            let Some(k) = self.devices.get(&id) else {
                self.missed.remove(&id);
                continue;
            };
            let outside = !in_range(k.snapshot.ip, &report.network.scan_range);
            if degraded || outside || unsure {
                still_online.insert(id);
                continue;
            }
            let misses = self.missed.get(&id).copied().unwrap_or(0) + 1;
            let threshold = policy.threshold(&k.snapshot);
            if misses < threshold {
                self.missed.insert(id.clone(), misses);
                still_online.insert(id);
                continue;
            }
            self.missed.remove(&id);
            let label = k.custom_name.clone().unwrap_or_else(|| k.snapshot.name.clone());
            let msg = if threshold == 1 {
                format!("{label} went offline")
            } else {
                format!("{label} seems to be offline: it didn't answer {threshold} scans in a row")
            };
            events.push(self.push_event(at, EventKind::WentOffline, Some(&id), msg));
        }
        for id in &now_online {
            self.missed.remove(id);
        }

        if first_scan {
            let msg = match report.devices.len() {
                1 => "First scan: found 1 device. From now on you'll see what changes.".to_string(),
                n => format!("First scan: found {n} devices. From now on you'll see what changes."),
            };
            events.push(self.push_event(at, EventKind::Baseline, None, msg));
        }

        // Re-evaluate network findings now that trust and history are known.
        report.findings = security::network_findings(
            &report.network,
            &report.devices,
            report.exposure.as_ref(),
            report.wifi.as_ref(),
            self.previous_router.as_deref(),
        );
        // Inventories from before findings were remembered start from the
        // last scan's, so upgrading doesn't announce every issue again.
        if self.known_findings.is_empty()
            && let Some(r) = &self.last_report
        {
            self.known_findings = r.all_findings().map(|f| (f.id.clone(), r.finished_at)).collect();
        }
        let forget_before = at - chrono::Duration::days(FINDING_MEMORY_DAYS);
        let previously_seen: BTreeSet<String> =
            self.known_findings.iter().filter(|(_, seen)| **seen >= forget_before).map(|(id, _)| id.clone()).collect();
        let now_seen: BTreeSet<String> = report.all_findings().map(|f| f.id.clone()).collect();
        // Warnings about known flaws change id when the list of flaws does.
        // The device then has other flaws, not one fixed.
        let flawed: BTreeSet<Option<String>> = report
            .all_findings()
            .filter(|f| crate::flaws::old_id(&f.id).is_some())
            .map(|f| f.device_id.clone())
            .collect();
        let here: BTreeSet<&str> = report.devices.iter().map(|d| d.id.as_str()).collect();
        let fixed: Vec<(String, Option<String>)> = self
            .last_report
            .iter()
            .flat_map(|r| r.all_findings())
            .filter(|f| {
                f.severity >= crate::model::Severity::Low
                    && !now_seen.contains(&f.id)
                    && !(f.id.starts_with("flaw") && flawed.contains(&f.device_id))
                    && finding_checked(&f.id, report, &here, f.device_id.as_deref())
            })
            .map(|f| (f.title.clone(), f.device_id.clone()))
            .collect();
        for id in &now_seen {
            self.known_findings.insert(id.clone(), at);
        }
        let prune_before = at - chrono::Duration::days(FINDING_MEMORY_DAYS * 3);
        self.known_findings.retain(|_, seen| *seen >= prune_before);
        // A flaw warning dismissed before its id named the flaws stays
        // dismissed for the ones listed now, but not for later ones.
        let renamed: Vec<(String, String)> = report
            .all_findings()
            .filter_map(|f| Some((crate::flaws::old_id(&f.id)?, f.id.clone())))
            .filter(|(old, _)| self.ignored_findings.contains(old))
            .collect();
        for (old, new) in renamed {
            self.ignored_findings.remove(&old);
            self.ignored_findings.insert(new);
        }
        if let Some(ssid) = report.wifi.as_ref().and_then(|w| w.ssid.clone()).filter(|s| !s.trim().is_empty()) {
            self.ssid = Some(ssid);
        }
        self.mark_ignored(report);
        report.router_guide = report.devices.iter().find(|d| d.is_gateway).map(crate::routers::guide);
        let new_serious: Vec<(String, Option<String>)> = report
            .all_findings()
            .filter(|f| !f.ignored && f.severity >= crate::model::Severity::Medium && !previously_seen.contains(&f.id))
            // From before their ids named the flaws.
            .filter(|f| crate::flaws::old_id(&f.id).is_none_or(|old| !previously_seen.contains(&old)))
            .map(|f| (f.title.clone(), f.device_id.clone()))
            .collect();
        if !first_scan {
            for (title, device) in fixed {
                events.push(self.push_event(at, EventKind::FindingFixed, device.as_deref(), format!("Fixed: {title}")));
            }
            for (title, device) in new_serious {
                events.push(self.push_event(
                    at,
                    EventKind::NewFinding,
                    device.as_deref(),
                    format!("New security issue: {title}"),
                ));
            }
        }

        self.scan_log.push(at);
        if self.scan_log.len() > MAX_SCAN_LOG {
            self.scan_log.remove(0);
        }
        self.online = still_online;
        self.last_report = Some(report.clone());
        events
    }

    pub fn mark_ignored(&self, report: &mut ScanReport) {
        for f in report.findings.iter_mut().chain(report.devices.iter_mut().flat_map(|d| d.findings.iter_mut())) {
            f.ignored = self.ignored_findings.contains(&f.id)
                || crate::flaws::old_id(&f.id).is_some_and(|old| self.ignored_findings.contains(&old));
        }
        // A device that's switched off takes its warnings with it. That's not
        // the same as fixing them, so say so next to the score.
        let offline: Vec<Device> = self
            .devices
            .values()
            .filter(|k| !report.devices.iter().any(|d| d.id == k.id))
            .map(|k| {
                let mut d = k.snapshot.clone();
                d.online = false;
                self.decorate(&mut d);
                d
            })
            .collect();
        security::rate(report, &offline);
        let away = offline
            .iter()
            .filter(|d| d.last_seen.is_some_and(|t| report.finished_at - t < chrono::Duration::days(30)))
            .filter(|d| security::device_findings(d).iter().any(|f| f.severity > crate::model::Severity::Info))
            .count();
        match away {
            0 => {}
            1 => report.score_gaps.push("1 device that had warnings is offline, so they aren't counted.".into()),
            n => report.score_gaps.push(format!("{n} devices that had warnings are offline, so those aren't counted.")),
        }
        report.network_name = self.network_name().map(str::to_string);
    }

    /// What the owner calls this network, or else the Wi-Fi name it was last
    /// scanned over.
    pub fn network_name(&self) -> Option<&str> {
        let last = || self.last_report.as_ref()?.wifi.as_ref()?.ssid.as_deref();
        self.name.as_deref().or(self.ssid.as_deref()).or_else(last).filter(|n| !n.trim().is_empty())
    }

    /// Names this network. An empty name goes back to the Wi-Fi name.
    pub fn set_name(&mut self, name: &str) {
        let name = crate::untrusted::clean(name.trim(), MAX_NETWORK_NAME);
        self.name = (!name.is_empty()).then_some(name);
    }

    /// The last report with current labels, plus known devices that are offline.
    pub fn current_view(&self) -> Option<ScanReport> {
        let mut report = self.last_report.clone()?;
        for d in &mut report.devices {
            self.decorate(d);
            d.findings = security::device_findings(d);
        }
        // Trust and names may have changed since the scan.
        report.findings = security::network_findings(
            &report.network,
            &report.devices,
            report.exposure.as_ref(),
            report.wifi.as_ref(),
            self.previous_router.as_deref(),
        );
        self.mark_ignored(&mut report);
        report.router_guide = report.devices.iter().find(|d| d.is_gateway).map(crate::routers::guide);
        let online: BTreeSet<String> = report.devices.iter().map(|d| d.id.clone()).collect();
        // Drop suggestions that no longer make sense: both are online (so they
        // can't be one device), the old entry is gone, or someone said no.
        let stale: Vec<String> = report
            .devices
            .iter()
            .filter(|d| {
                d.possible_match.as_ref().is_some_and(|m| {
                    online.contains(&m.id) || !self.devices.contains_key(&m.id) || self.is_not_same(&d.id, &m.id)
                })
            })
            .map(|d| d.id.clone())
            .collect();
        for d in &mut report.devices {
            if stale.contains(&d.id) {
                d.possible_match = None;
            } else if let Some(m) = d.possible_match.as_mut()
                && let Some(k) = self.devices.get(&m.id)
            {
                m.name = k.custom_name.clone().unwrap_or_else(|| k.snapshot.name.clone());
            }
        }
        let watching = self.watching(Utc::now());
        for d in &mut report.devices {
            d.status = Some(if watching { Presence::Online } else { Presence::NotWatched });
        }
        let mut offline: Vec<Device> = self
            .devices
            .values()
            .filter(|k| !online.contains(&k.id))
            .map(|k| {
                let mut d = k.snapshot.clone();
                d.online = false;
                d.is_new = false;
                d.possible_match = None;
                d.findings.clear();
                self.decorate(&mut d);
                d.status = Some(if !watching {
                    Presence::NotWatched
                } else if !in_range(d.ip, &report.network.scan_range) {
                    Presence::OutsideCoverage
                } else if self.online.contains(&k.id) {
                    if sleepy(&d) { Presence::Asleep } else { Presence::NotResponding }
                } else {
                    Presence::Offline
                });
                d
            })
            .collect();
        offline.sort_by_key(|d| std::cmp::Reverse(d.last_seen));
        report.devices.extend(offline);
        let since = report.finished_at - chrono::Duration::days(PRESENCE_DAYS + 1);
        for d in &mut report.devices {
            d.review = Some(d.review());
            d.presence = self
                .devices
                .get(&d.id)
                .map(|k| k.sessions.iter().filter(|s| s.to >= since).copied().collect())
                .unwrap_or_default();
        }
        Some(report)
    }

    /// Whether scans have run recently enough to say who's online.
    pub fn watching(&self, now: DateTime<Utc>) -> bool {
        self.scan_log.last().is_some_and(|t| now - *t <= chrono::Duration::hours(WATCH_GAP_HOURS))
    }

    /// Finds a device by id, MAC, IP, or (case-insensitive) name.
    pub fn resolve(&self, query: &str) -> Option<&KnownDevice> {
        let q = query.trim();
        let mac = crate::oui::normalize(q);
        self.devices
            .get(q)
            .or_else(|| mac.and_then(|m| self.devices.get(&m)))
            .or_else(|| {
                let ip: Ipv4Addr = q.parse().ok()?;
                self.devices.values().filter(|k| k.snapshot.ip == ip).max_by_key(|k| k.last_seen)
            })
            .or_else(|| {
                let lower = q.to_lowercase();
                self.devices.values().find(|k| {
                    k.custom_name.as_deref().is_some_and(|n| n.to_lowercase() == lower)
                        || k.snapshot.name.to_lowercase() == lower
                })
            })
    }

    pub fn update(&mut self, id: &str, update: DeviceUpdate) -> Option<&KnownDevice> {
        let k = self.devices.get_mut(id)?;
        if let Some(name) = update.custom_name {
            let name = name.trim().to_string();
            k.custom_name = (!name.is_empty()).then_some(name);
        }
        if let Some(notes) = update.notes {
            let notes = notes.trim().to_string();
            k.notes = (!notes.is_empty()).then_some(notes);
        }
        if let Some(tags) = update.tags {
            let mut tags: Vec<String> =
                tags.into_iter().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect();
            tags.sort();
            tags.dedup();
            // "Mine" and "I don't recognise it" are answers to one question:
            // the latest replaces the other.
            if tags.iter().any(|t| t == UNRECOGNISED) {
                k.trusted = false;
            }
            k.tags = tags;
        }
        if let Some(trusted) = update.trusted {
            if trusted || k.trusted {
                k.tags.retain(|t| t != UNRECOGNISED);
            }
            k.trusted = trusted;
        }
        if let Some(kind) = update.kind {
            k.kind_override = if kind == "auto" { None } else { parse_kind(&kind) };
        }
        Some(k)
    }

    /// A second look found this port closed: forgets it and records the
    /// warnings that were about it as fixed.
    pub fn port_closed(&mut self, id: &str, port: u16, at: DateTime<Utc>) {
        if let Some(k) = self.devices.get_mut(id) {
            k.snapshot.open_ports.retain(|p| p.port != port);
            // Known to be closed: opening it again is news.
            k.ports_seen.remove(&port);
        }
        let Some(mut d) = self.last_report.as_ref().and_then(|r| r.devices.iter().find(|d| d.id == id)).cloned() else {
            return;
        };
        self.decorate(&mut d);
        let before = security::device_findings(&d);
        d.open_ports.retain(|p| p.port != port);
        let after = security::device_findings(&d);
        if let Some(seen) = self.last_report.as_mut().and_then(|r| r.devices.iter_mut().find(|d| d.id == id)) {
            seen.open_ports.retain(|p| p.port != port);
            seen.findings = after.clone();
        }
        for f in before {
            if f.severity >= crate::model::Severity::Low && !after.iter().any(|a| a.id == f.id) {
                self.push_event(at, EventKind::FindingFixed, Some(id), format!("Fixed: {}", f.title));
            }
        }
    }

    /// Removes a device and everything known about it. What it returns can
    /// be handed to [`Inventory::unforget`].
    pub fn forget(&mut self, id: &str) -> Option<Forgotten> {
        let known = self.devices.remove(id)?;
        let online = self.online.remove(id);
        let missed = self.missed.remove(id);
        let mut in_report = None;
        if let Some(r) = self.last_report.as_mut()
            && let Some(i) = r.devices.iter().position(|d| d.id == id)
        {
            in_report = Some((r.finished_at, i, r.devices.remove(i)));
        }
        Some(Forgotten { known, online, missed, in_report })
    }

    /// Devices not seen for `days` days that carry nothing the person wrote:
    /// mostly visitors, and phones that change their address. Longest gone first.
    pub fn long_gone(&self, days: u32, now: DateTime<Utc>) -> Vec<&KnownDevice> {
        let before = now - chrono::Duration::days(i64::from(days.max(1)));
        let mut gone: Vec<&KnownDevice> = self
            .devices
            .values()
            .filter(|k| k.last_seen < before && !self.online.contains(&k.id))
            .filter(|k| !k.snapshot.is_self && !k.snapshot.is_gateway)
            .filter(|k| k.custom_name.is_none() && k.notes.is_none() && k.tags.is_empty() && k.kind_override.is_none())
            .collect();
        gone.sort_by_key(|k| k.last_seen);
        gone
    }

    /// Forgets the devices [`Inventory::long_gone`] lists.
    pub fn forget_long_gone(&mut self, days: u32, now: DateTime<Utc>) -> Vec<Forgotten> {
        let ids: Vec<String> = self.long_gone(days, now).into_iter().map(|k| k.id.clone()).collect();
        ids.iter().filter_map(|id| self.forget(id)).collect()
    }

    /// Brings back a device removed with [`Inventory::forget`]. If a scan
    /// found it again meanwhile, its name, notes and history return and what
    /// the scan saw stays.
    pub fn unforget(&mut self, gone: Forgotten) {
        let Forgotten { mut known, online, missed, in_report } = gone;
        let id = known.id.clone();
        if let Some(since) = self.devices.remove(&id) {
            known.last_seen = since.last_seen;
            known.times_seen += since.times_seen;
            known.ip_history.extend(since.ip_history);
            known.sessions.extend(since.sessions);
            known.snapshot = since.snapshot;
        } else if let (Some(r), Some((scan, i, device))) = (self.last_report.as_mut(), in_report)
            && r.finished_at == scan
        {
            // No scan since: exactly as it was.
            r.devices.insert(i.min(r.devices.len()), device);
            if online {
                self.online.insert(id.clone());
            }
            if let Some(n) = missed {
                self.missed.insert(id.clone(), n);
            }
        }
        self.devices.insert(id, known);
    }

    fn is_not_same(&self, a: &str, b: &str) -> bool {
        let pair = if a < b { (a.to_string(), b.to_string()) } else { (b.to_string(), a.to_string()) };
        self.not_same.contains(&pair)
    }

    /// The offline known device a newcomer most resembles, and whether the
    /// match is certain enough to apply without asking.
    fn best_match(
        &self,
        d: &Device,
        now_online: &BTreeSet<String>,
        claimed: &BTreeSet<String>,
    ) -> Option<(PossibleMatch, bool)> {
        let mut scored: Vec<(matching::Similarity, &KnownDevice)> = self
            .devices
            .values()
            .filter(|k| !now_online.contains(&k.id) && !claimed.contains(&k.id))
            .filter(|k| !k.snapshot.is_gateway && !k.snapshot.is_self && !self.is_not_same(&d.id, &k.id))
            .map(|k| (matching::similarity(d, &k.snapshot), k))
            .filter(|(s, _)| s.score >= matching::SUGGEST)
            .collect();
        scored.sort_by_key(|(s, _)| std::cmp::Reverse(s.score));
        let runner_up = scored.get(1).map_or(0, |s| s.0.score);
        let (s, k) = scored.into_iter().next()?;
        // A device that's online right now with the same name means the name
        // isn't unique after all (or someone is copying it).
        let contested = self
            .devices
            .values()
            .filter(|o| now_online.contains(&o.id) && o.id != d.id)
            .any(|o| matching::similarity(d, &o.snapshot).by_name);
        // Only private addresses rotate, so only those are carried over
        // without asking, and only with more to go on than a name the device
        // gives itself.
        let auto = s.score >= matching::AUTO
            && s.by_name
            && s.corroborated
            && !contested
            && d.private_mac
            && k.snapshot.private_mac
            && runner_up < matching::SUGGEST;
        let name = k.custom_name.clone().unwrap_or_else(|| k.snapshot.name.clone());
        Some((PossibleMatch { id: k.id.clone(), name, score: s.score, reasons: s.reasons }, auto))
    }

    /// A newcomer is a known device with a new hardware address: move the
    /// known entry to the new id, keeping its name and history but not its
    /// trust, and remember it so people can confirm or undo it.
    fn recognise(&mut self, m: &PossibleMatch, new: &str, at: DateTime<Utc>) {
        let Some(mut k) = self.devices.remove(&m.id) else { return };
        let from = k.clone();
        k.id = new.to_string();
        // Names are what devices say about themselves; trust needs a person.
        k.trusted = false;
        self.devices.insert(new.to_string(), k);
        if self.online.remove(&m.id) {
            self.online.insert(new.to_string());
        }
        if let Some(n) = self.missed.remove(&m.id) {
            self.missed.insert(new.to_string(), n);
        }
        let (moved_events, moved_findings) = self.remap(&m.id, new);
        self.record_merge(MergeRecord {
            at,
            into: new.to_string(),
            from,
            before: None,
            automatic: true,
            unconfirmed: true,
            reasons: m.reasons.clone(),
            moved_events,
            moved_findings,
        });
    }

    fn record_merge(&mut self, record: MergeRecord) {
        self.merges.push(record);
        let excess = self.merges.len().saturating_sub(MAX_MERGES);
        self.merges.drain(..excess);
    }

    /// Points events, dismissed findings and suggestions at `new` instead of
    /// `old`, and says which events and findings moved.
    fn remap(&mut self, old: &str, new: &str) -> (Vec<(DateTime<Utc>, String)>, Vec<String>) {
        let mut moved_events = Vec::new();
        for e in &mut self.events {
            if e.device_id.as_deref() == Some(old) {
                e.device_id = Some(new.to_string());
                if moved_events.len() < MAX_MOVED {
                    moved_events.push((e.at, e.message.clone()));
                }
            }
        }
        let suffix = format!(":{old}");
        let mut moved_findings = Vec::new();
        self.ignored_findings = self
            .ignored_findings
            .iter()
            .map(|f| match f.strip_suffix(&suffix) {
                Some(prefix) => {
                    let moved = format!("{prefix}:{new}");
                    if moved_findings.len() < MAX_MOVED {
                        moved_findings.push(moved.clone());
                    }
                    moved
                }
                None => f.clone(),
            })
            .collect();
        if let Some(r) = self.last_report.as_mut() {
            r.devices.retain(|d| d.id != old);
            for d in &mut r.devices {
                if d.possible_match.as_ref().is_some_and(|m| m.id == old) {
                    d.possible_match = None;
                }
            }
        }
        (moved_events, moved_findings)
    }

    /// What merging `from` into `keep` would carry over.
    pub fn merge_preview(&self, keep: &str, from: &str) -> Result<MergePreview> {
        ensure!(keep != from, "those are the same entry already");
        let old = self.devices.get(from).context("the earlier device wasn't found")?;
        let k = self.devices.get(keep).context("device not found")?;
        let mut tags: Vec<String> = k.tags.iter().chain(&old.tags).cloned().collect();
        tags.sort();
        tags.dedup();
        let mut addresses: Vec<Ipv4Addr> = k.ip_history.iter().chain(&old.ip_history).map(|(ip, _)| *ip).collect();
        addresses.sort();
        addresses.dedup();
        Ok(MergePreview {
            name: k.custom_name.clone().or_else(|| old.custom_name.clone()).unwrap_or_else(|| k.snapshot.name.clone()),
            notes: k.notes.is_some() || old.notes.is_some(),
            tags,
            trusted: k.trusted || old.trusted,
            first_seen: k.first_seen.min(old.first_seen),
            times_seen: k.times_seen + old.times_seen,
            addresses: addresses.len(),
        })
    }

    /// Someone confirmed an automatic recognition: it's the same device, so
    /// it gets back the trust the earlier entry had.
    pub fn confirm_merge(&mut self, id: &str) -> Result<String> {
        let record = self
            .merges
            .iter_mut()
            .rev()
            .find(|m| m.into == id)
            .context("there's nothing to confirm for this device")?;
        record.unconfirmed = false;
        let was_trusted = record.from.trusted;
        let k = self.devices.get_mut(id).context("device not found")?;
        k.trusted |= was_trusted;
        Ok(k.custom_name.clone().unwrap_or_else(|| k.snapshot.name.clone()))
    }

    /// Undoes the latest merge into `id`: the earlier entry comes back as it
    /// was, this one keeps only what happened since, and the two are
    /// remembered as different devices. Returns both names.
    pub fn undo_merge(&mut self, id: &str) -> Result<(String, String)> {
        let pos = self.merges.iter().rposition(|m| m.into == id).context("there's no merge to undo for this device")?;
        let record = self.merges.remove(pos);
        let current = self.devices.get(id).cloned().context("device not found")?;
        let since = |at: &DateTime<Utc>| *at >= record.at;
        let mut split = match &record.before {
            // It was its own entry before: back to how it was, plus what happened since.
            Some(before) => {
                let mut k = before.clone();
                k.times_seen += current.times_seen.saturating_sub(before.times_seen + record.from.times_seen);
                k.sessions.extend(current.sessions.iter().filter(|s| since(&s.from)).cloned());
                normalize_sessions(&mut k.sessions);
                k.ip_history.extend(current.ip_history.iter().filter(|(_, at)| since(at)).cloned());
                k
            }
            // A newcomer NattoWok took for the earlier device: a stranger again.
            None => KnownDevice {
                id: id.to_string(),
                custom_name: None,
                notes: None,
                tags: Vec::new(),
                trusted: false,
                first_seen: record.at,
                last_seen: current.last_seen,
                times_seen: current.times_seen.saturating_sub(record.from.times_seen).max(1),
                ip_history: current.ip_history.iter().filter(|(_, at)| since(at)).cloned().collect(),
                sessions: current.sessions.iter().filter(|s| since(&s.from)).cloned().collect(),
                kind_override: None,
                ports_seen: current.ports_seen.clone(),
                snapshot: current.snapshot.clone(),
            },
        };
        split.id = id.to_string();
        split.last_seen = current.last_seen;
        split.snapshot = current.snapshot.clone();
        let label = split.custom_name.clone().unwrap_or_else(|| split.snapshot.name.clone());
        let from_id = record.from.id.clone();
        let from_label = record.from.custom_name.clone().unwrap_or_else(|| record.from.snapshot.name.clone());
        self.devices.insert(id.to_string(), split);
        // The earlier entry comes back unless something else took its id since.
        self.devices.entry(from_id.clone()).or_insert_with(|| record.from.clone());
        for e in &mut self.events {
            if e.device_id.as_deref() == Some(id)
                && record.moved_events.iter().any(|(at, m)| *at == e.at && *m == e.message)
            {
                e.device_id = Some(from_id.clone());
            }
        }
        let suffix = format!(":{id}");
        let from_suffix = format!(":{from_id}");
        self.ignored_findings = self
            .ignored_findings
            .iter()
            .map(|f| {
                if record.moved_findings.contains(f) {
                    f.strip_suffix(&suffix).map_or_else(|| f.clone(), |p| format!("{p}{from_suffix}"))
                } else {
                    f.clone()
                }
            })
            .collect();
        self.mark_not_same(id, &from_id);
        self.push_event(
            Utc::now(),
            EventKind::Recognized,
            Some(id),
            format!("{label} and {from_label} are separate devices again"),
        );
        Ok((label, from_label))
    }

    /// People confirmed that `from` (an older entry) is the same device as
    /// `keep`: fold its name, notes, tags, trust and history into `keep`.
    pub fn merge(&mut self, keep: &str, from: &str) -> Result<String> {
        ensure!(keep != from, "those are the same entry already");
        let old = self.devices.get(from).cloned().context("the earlier device wasn't found")?;
        let before = self.devices.get(keep).cloned().context("device not found")?;
        let k = self.devices.get_mut(keep).context("device not found")?;
        if k.custom_name.is_none() {
            k.custom_name = old.custom_name.clone();
        }
        k.notes = match (k.notes.take(), old.notes.clone()) {
            (Some(a), Some(b)) if a != b => Some(format!("{b}\n{a}")),
            (a, b) => a.or(b),
        };
        k.tags.extend(old.tags.clone());
        k.tags.sort();
        k.tags.dedup();
        k.trusted |= old.trusted;
        k.first_seen = k.first_seen.min(old.first_seen);
        k.times_seen += old.times_seen;
        k.sessions.extend(old.sessions.clone());
        normalize_sessions(&mut k.sessions);
        let mut history = old.ip_history.clone();
        history.append(&mut k.ip_history);
        history.sort_by_key(|(_, at)| *at);
        history.dedup_by_key(|(ip, _)| *ip);
        let excess = history.len().saturating_sub(MAX_IP_HISTORY);
        k.ip_history = history.split_off(excess);
        k.snapshot.possible_match = None;
        k.snapshot.is_new = false;
        let label = k.custom_name.clone().unwrap_or_else(|| k.snapshot.name.clone());
        self.devices.remove(from);
        self.online.remove(from);
        self.missed.remove(from);
        let (moved_events, moved_findings) = self.remap(from, keep);
        self.record_merge(MergeRecord {
            at: Utc::now(),
            into: keep.to_string(),
            from: old,
            before: Some(before),
            automatic: false,
            unconfirmed: false,
            reasons: Vec::new(),
            moved_events,
            moved_findings,
        });
        if let Some(d) = self.last_report.as_mut().and_then(|r| r.devices.iter_mut().find(|d| d.id == keep)) {
            d.possible_match = None;
            d.is_new = false;
        }
        self.push_event(
            Utc::now(),
            EventKind::Recognized,
            Some(keep),
            format!("{label} was merged with its earlier entry"),
        );
        Ok(label)
    }

    /// People said these two are different devices.
    pub fn mark_not_same(&mut self, a: &str, b: &str) {
        let pair = if a < b { (a.to_string(), b.to_string()) } else { (b.to_string(), a.to_string()) };
        self.not_same.insert(pair);
        if let Some(r) = self.last_report.as_mut() {
            for d in r.devices.iter_mut().filter(|d| d.id == a || d.id == b) {
                d.possible_match = None;
            }
        }
        for id in [a, b] {
            if let Some(k) = self.devices.get_mut(id) {
                k.snapshot.possible_match = None;
            }
        }
    }

    /// Marks online devices as the owner's. With `only`, just those of them
    /// (the ones the owner was shown), so a device that joined a moment
    /// ago isn't trusted unseen. Devices marked "unrecognised" are skipped.
    /// Returns the ids that changed, for an undo.
    pub fn trust_all_online(&mut self, only: Option<&[String]>) -> Vec<String> {
        let mut changed = Vec::new();
        for id in &self.online {
            if only.is_some_and(|only| !only.contains(id)) {
                continue;
            }
            if let Some(k) = self.devices.get_mut(id)
                && !k.trusted
                && !k.tags.iter().any(|t| t == UNRECOGNISED)
            {
                k.trusted = true;
                changed.push(id.clone());
            }
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NetworkInfo, OpenPort};

    fn report(devices: Vec<Device>, minute: u32) -> ScanReport {
        let at = DateTime::parse_from_rfc3339(&format!("2026-01-01T10:{minute:02}:00Z")).unwrap().with_timezone(&Utc);
        ScanReport {
            started_at: at,
            finished_at: at,
            network: NetworkInfo {
                interface: "en0".into(),
                interface_label: None,
                ip: "192.168.1.2".parse().unwrap(),
                prefix: 24,
                scan_range: "192.168.1.0/24".into(),
                mac: None,
                gateway: None,
                gateway_mac: None,
                dns_servers: vec![],
                mtu: None,
                link_speed_mbps: None,
                wireless: false,
            },
            devices,
            findings: vec![],
            health_score: 100,
            score_lines: Vec::new(),
            outstanding: Default::default(),
            network_name: None,
            score_gaps: Vec::new(),
            notes: vec![],
            exposure: None,
            wifi: None,
            router_guide: None,
            scope: Default::default(),
        }
    }

    fn dev(ip: u8, mac: &str) -> Device {
        Device::new(Ipv4Addr::new(192, 168, 1, ip), Some(mac.into()))
    }

    #[test]
    fn tracks_changes_between_scans() {
        let mut inv = Inventory::default();
        let a = dev(10, "00:00:00:00:00:0A");
        let b = dev(11, "00:00:00:00:00:0B");
        let ev = inv.apply_scan(&mut report(vec![a.clone(), b.clone()], 0));
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].kind, EventKind::Baseline);

        let mut a2 = a.clone();
        a2.ip = Ipv4Addr::new(192, 168, 1, 40);
        let c = dev(12, "00:00:00:00:00:0C");
        let mut r = report(vec![a2, c], 1);
        let eager = PresencePolicy { offline_after_misses: 1, extra_for_mobile: 0, forget_after_days: 0 };
        let ev = inv.apply_scan_with(&mut r, eager);
        let kinds: Vec<EventKind> = ev.iter().map(|e| e.kind).collect();
        assert!(kinds.contains(&EventKind::IpChanged));
        assert!(kinds.contains(&EventKind::NewDevice));
        assert!(kinds.contains(&EventKind::WentOffline));
        assert!(r.devices.iter().find(|d| d.id.ends_with("0C")).unwrap().is_new);

        let ev = inv.apply_scan_with(&mut report(vec![b], 2), eager);
        assert!(ev.iter().any(|e| e.kind == EventKind::Returned));
    }

    #[test]
    fn one_missed_scan_is_not_offline() {
        let mut inv = Inventory::default();
        let tv = dev(10, "00:00:00:00:00:0A");
        let mut phone = dev(11, "00:00:00:00:00:0B");
        phone.kind = DeviceKind::Phone;
        inv.apply_scan(&mut report(vec![tv.clone(), phone.clone()], 0));

        // Both miss one scan: no events, they're "not responding" / "asleep".
        let ev = inv.apply_scan(&mut report(vec![], 1));
        assert!(!ev.iter().any(|e| e.kind == EventKind::WentOffline), "{ev:?}");
        let view = inv.current_view().unwrap();
        let status = |id: &str| view.devices.iter().find(|d| d.id == id).unwrap().status;
        // The view is computed "now", long after these 2026-01-01 scans.
        assert_eq!(status(&tv.id), Some(Presence::NotWatched));

        // A second miss confirms the TV; the phone gets longer (it sleeps).
        let ev = inv.apply_scan(&mut report(vec![], 2));
        let offline: Vec<_> = ev.iter().filter(|e| e.kind == EventKind::WentOffline).collect();
        assert_eq!(offline.len(), 1);
        assert_eq!(offline[0].device_id.as_deref(), Some(tv.id.as_str()));
        assert!(offline[0].message.contains("didn't answer 2 scans in a row"));
        inv.apply_scan(&mut report(vec![], 3));
        let ev = inv.apply_scan(&mut report(vec![], 4));
        assert!(
            ev.iter().any(|e| e.kind == EventKind::WentOffline && e.device_id.as_deref() == Some(phone.id.as_str()))
        );

        // Coming back after a single miss isn't "back online" news.
        let mut inv = Inventory::default();
        inv.apply_scan(&mut report(vec![tv.clone()], 0));
        inv.apply_scan(&mut report(vec![], 1));
        let ev = inv.apply_scan(&mut report(vec![tv.clone()], 2));
        assert!(!ev.iter().any(|e| e.kind == EventKind::Returned), "{ev:?}");
    }

    #[test]
    fn a_scan_that_misses_most_devices_marks_nobody_offline() {
        let mut inv = Inventory::default();
        let devices: Vec<Device> = (10..20).map(|i| dev(i, &format!("00:00:00:00:00:{i:02X}"))).collect();
        inv.apply_scan(&mut report(devices.clone(), 0));
        let eager = PresencePolicy { offline_after_misses: 1, extra_for_mobile: 0, forget_after_days: 0 };
        let mut r = report(devices[..1].to_vec(), 1);
        let ev = inv.apply_scan_with(&mut r, eager);
        assert!(!ev.iter().any(|e| e.kind == EventKind::WentOffline), "{ev:?}");
        assert_eq!(ev.iter().filter(|e| e.kind == EventKind::FewAnswered).count(), 1);
        assert!(r.notes.iter().any(|n| n.contains("Only 1 of the 10")));
        // A second bad scan doesn't repeat the event.
        let ev = inv.apply_scan_with(&mut report(devices[..1].to_vec(), 2), eager);
        assert!(!ev.iter().any(|e| e.kind == EventKind::FewAnswered));
        // After a few in a row, it's believed.
        inv.apply_scan_with(&mut report(devices[..1].to_vec(), 3), eager);
        let ev = inv.apply_scan_with(&mut report(devices[..1].to_vec(), 4), eager);
        assert_eq!(ev.iter().filter(|e| e.kind == EventKind::WentOffline).count(), 9);
    }

    #[test]
    fn devices_outside_the_scanned_range_are_not_offline() {
        let mut inv = Inventory::default();
        let far = Device::new(Ipv4Addr::new(10, 0, 0, 5), Some("00:00:00:00:00:0F".into()));
        let near = dev(10, "00:00:00:00:00:0A");
        inv.apply_scan(&mut report(vec![far.clone(), near.clone()], 0));
        let eager = PresencePolicy { offline_after_misses: 1, extra_for_mobile: 0, forget_after_days: 0 };
        let ev = inv.apply_scan_with(&mut report(vec![near], 1), eager);
        assert!(!ev.iter().any(|e| e.kind == EventKind::WentOffline), "{ev:?}");
        assert!(inv.online.contains(&far.id));
        assert!(in_range(Ipv4Addr::new(192, 168, 1, 77), "192.168.1.0/24"));
        assert!(!in_range(Ipv4Addr::new(192, 168, 2, 77), "192.168.1.0/24"));
        assert!(in_range(Ipv4Addr::new(10, 1, 2, 3), "10.0.0.0/8"));
        assert!(!in_range(Ipv4Addr::new(10, 1, 2, 3), "nonsense"));
    }

    #[test]
    fn notices_fixed_issues_but_not_devices_switched_off() {
        let mut inv = Inventory::default();
        let mut a = dev(10, "00:00:00:00:00:0A");
        let b = dev(11, "00:00:00:00:00:0B");
        a.open_ports.push(OpenPort { port: 23, service: "telnet".into(), banner: None });
        inv.apply_scan(&mut report(vec![a.clone(), b.clone()], 0));
        // Telnet turned off: fixed.
        let mut fixed = a.clone();
        fixed.open_ports.clear();
        let ev = inv.apply_scan(&mut report(vec![fixed, b.clone()], 1));
        assert!(ev.iter().any(|e| e.kind == EventKind::FindingFixed && e.message.starts_with("Fixed: ")), "{ev:?}");
        // Telnet back, then the device is switched off: not a fix.
        inv.apply_scan(&mut report(vec![a, b.clone()], 2));
        let ev = inv.apply_scan(&mut report(vec![b], 3));
        assert!(!ev.iter().any(|e| e.kind == EventKind::FindingFixed), "{ev:?}");
    }

    #[test]
    fn reports_new_ports_and_keeps_labels() {
        let mut inv = Inventory::default();
        let mut a = dev(10, "00:00:00:00:00:0A");
        a.open_ports.push(OpenPort { port: 80, service: "web".into(), banner: None });
        inv.apply_scan(&mut report(vec![a.clone()], 0));
        inv.update(
            &a.id,
            DeviceUpdate { custom_name: Some("Hall camera".into()), trusted: Some(true), ..Default::default() },
        );

        a.open_ports.push(OpenPort { port: 23, service: "telnet".into(), banner: None });
        let mut r = report(vec![a], 1);
        let ev = inv.apply_scan(&mut r);
        assert!(ev.iter().any(|e| e.kind == EventKind::NewOpenPort && e.message.contains("Hall camera")));
        assert!(ev.iter().any(|e| e.kind == EventKind::NewFinding));
        assert_eq!(r.devices[0].custom_name.as_deref(), Some("Hall camera"));
        assert!(r.devices[0].trusted);
        assert!(r.health_score < 100);

        inv.ignored_findings.insert(r.devices[0].findings[0].id.clone());
        let view = inv.current_view().unwrap();
        assert_eq!(view.health_score, r.health_score, "accepting isn't fixing");
    }

    #[test]
    fn resolves_by_name_ip_and_mac() {
        let mut inv = Inventory::default();
        let a = dev(10, "00:00:00:00:00:0A");
        inv.apply_scan(&mut report(vec![a.clone()], 0));
        inv.update(&a.id, DeviceUpdate { custom_name: Some("NAS".into()), ..Default::default() });
        assert!(inv.resolve("nas").is_some());
        assert!(inv.resolve("192.168.1.10").is_some());
        assert!(inv.resolve("00-00-00-00-00-0a").is_some());
        assert!(inv.resolve("nope").is_none());
    }

    #[test]
    fn keeps_networks_apart_and_spots_replaced_routers() {
        let dir = std::env::temp_dir().join(format!("nattowok-ws-{}", std::process::id()));
        let ws = Workspace::new(dir.clone());
        let mut home_router = dev(1, "00:00:00:00:00:01");
        home_router.is_gateway = true;
        let laptop = dev(10, "00:00:00:00:00:0A");
        let (home, _, _) = ws.record_scan(&mut report(vec![home_router, laptop.clone()], 0)).unwrap();

        // A café on the same address range with none of our devices: a different network, no alarm.
        let mut cafe_router = dev(1, "00:00:00:00:00:CA");
        cafe_router.is_gateway = true;
        let (cafe, inv, _) = ws.record_scan(&mut report(vec![cafe_router], 1)).unwrap();
        assert_ne!(home, cafe);
        assert!(inv.previous_router.is_none());
        assert_eq!(ws.networks(&cafe).len(), 2);

        // Back home: same devices, but a router we've never seen.
        let mut home_router_a = dev(1, "00:00:00:00:00:01");
        home_router_a.is_gateway = true;
        ws.record_scan(&mut report(vec![home_router_a, laptop.clone()], 2)).unwrap();
        let mut new_router = dev(1, "00:00:00:00:00:EE");
        new_router.is_gateway = true;
        let (_, inv, _) = ws.record_scan(&mut report(vec![new_router, laptop], 3)).unwrap();
        assert_eq!(inv.previous_router.as_deref(), Some("00:00:00:00:00:01"));
        let view = inv.current_view().unwrap();
        assert!(view.findings.iter().any(|f| f.id.starts_with("gateway-changed")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn phone(ip: u8, mac: &str, host: &str) -> Device {
        let mut d = dev(ip, mac);
        d.private_mac = true;
        d.kind = crate::model::DeviceKind::Phone;
        d.hostname = Some(host.into());
        d.name = host.into();
        d
    }

    /// A phone that says which model it is (Apple devices do over Bonjour).
    fn iphone(ip: u8, mac: &str, host: &str) -> Device {
        let mut d = phone(ip, mac, host);
        d.model = Some("iPhone15,2".into());
        d
    }

    /// Kim's phone is seen, named and marked as recognised, then leaves.
    fn kims_phone_left() -> (Inventory, Device, Device) {
        let mut inv = Inventory::default();
        let other = dev(2, "00:00:00:00:00:02");
        let old = iphone(23, "DA:00:00:00:00:01", "Kims-iPhone");
        inv.apply_scan(&mut report(vec![other.clone(), old.clone()], 0));
        inv.update(
            &old.id,
            DeviceUpdate { custom_name: Some("Kim's phone".into()), trusted: Some(true), ..Default::default() },
        );
        inv.push_event(Utc::now(), EventKind::IpChanged, Some(&old.id), "Kim's phone moved to 192.168.1.23".into());
        inv.apply_scan(&mut report(vec![other.clone()], 1));
        (inv, other, old)
    }

    #[test]
    fn recognises_rotated_private_addresses_without_carrying_trust() {
        let (mut inv, other, old) = kims_phone_left();
        let new = iphone(23, "DA:00:00:00:00:99", "Kims-iPhone");
        let mut r = report(vec![other, new.clone()], 2);
        let ev = inv.apply_scan(&mut r);
        // Not a stranger, but someone is asked to check, and it notifies.
        assert!(ev.iter().any(|e| e.kind == EventKind::CheckReturning), "{ev:?}");
        assert!(crate::notify::is_important(EventKind::CheckReturning));
        assert!(!ev.iter().any(|e| e.kind == EventKind::NewDevice));
        let d = r.devices.iter().find(|d| d.id == new.id).unwrap();
        assert_eq!(d.custom_name.as_deref(), Some("Kim's phone"));
        assert!(!d.trusted, "a name a device gives itself mustn't make it trusted");
        assert!(!d.is_new);
        let merged = d.merged.as_ref().expect("merge shown");
        assert!(merged.automatic && merged.unconfirmed && merged.was_trusted);
        assert!(!inv.devices.contains_key(&old.id));
        assert!(inv.events.iter().all(|e| e.device_id.as_deref() != Some(old.id.as_str())));

        // "Yes, it's Kim's phone": trust comes back.
        assert_eq!(inv.confirm_merge(&new.id).unwrap(), "Kim's phone");
        let view = inv.current_view().unwrap();
        let d = view.devices.iter().find(|d| d.id == new.id).unwrap();
        assert!(d.trusted);
        assert!(!d.merged.as_ref().unwrap().unconfirmed);
    }

    #[test]
    fn a_name_alone_only_suggests() {
        let (mut inv, other, old) = kims_phone_left();
        // Same self-given name, nothing else in common beyond the address.
        let new = phone(23, "DA:00:00:00:00:99", "Kims-iPhone");
        let mut r = report(vec![other, new.clone()], 2);
        let ev = inv.apply_scan(&mut r);
        assert!(ev.iter().any(|e| e.kind == EventKind::NewDevice), "{ev:?}");
        let d = r.devices.iter().find(|d| d.id == new.id).unwrap();
        assert_eq!(d.possible_match.as_ref().map(|m| m.id.as_str()), Some(old.id.as_str()));
        assert!(d.custom_name.is_none() && !d.trusted);
        assert!(inv.devices.contains_key(&old.id));
    }

    #[test]
    fn trusting_all_takes_only_what_was_shown_and_skips_unrecognised() {
        let mut inv = Inventory::default();
        let (a, b, c) = (dev(2, "00:00:00:00:00:02"), dev(3, "00:00:00:00:00:03"), dev(4, "00:00:00:00:00:04"));
        inv.apply_scan(&mut report(vec![a.clone(), b.clone(), c.clone()], 0));
        inv.update(&b.id, DeviceUpdate { tags: Some(vec!["unrecognised".into()]), ..Default::default() });
        // The owner was shown a and b; c joined after the page loaded.
        let changed = inv.trust_all_online(Some(&[a.id.clone(), b.id.clone()]));
        assert_eq!(changed, vec![a.id.clone()]);
        assert!(inv.devices[&a.id].trusted);
        assert!(!inv.devices[&b.id].trusted, "marked as not recognised");
        assert!(!inv.devices[&c.id].trusted, "not shown");
        assert_eq!(inv.trust_all_online(None), vec![c.id.clone()]);
    }

    #[test]
    fn one_answer_replaces_the_other_and_counters_agree() {
        use crate::model::Review;
        let mut inv = Inventory::default();
        let (a, b) = (dev(2, "00:00:00:00:00:02"), dev(3, "00:00:00:00:00:03"));
        inv.apply_scan(&mut report(vec![a.clone(), b.clone()], 0));
        let states = |inv: &Inventory| {
            let view = inv.current_view().unwrap();
            let left = view.devices.iter().filter(|d| d.review == Some(Review::ToReview)).count();
            let said = view.findings.iter().find(|f| f.id == "unreviewed-devices").map(|f| f.title.clone());
            (view.devices.iter().find(|d| d.id == a.id).unwrap().review.unwrap(), left, said)
        };
        assert_eq!(states(&inv), (Review::ToReview, 2, Some("2 devices to review".into())));

        let unknown = || DeviceUpdate { tags: Some(vec!["kids".into(), UNRECOGNISED.into()]), ..Default::default() };
        let mine = |yes| DeviceUpdate { trusted: Some(yes), ..Default::default() };
        inv.update(&a.id, unknown());
        assert_eq!(states(&inv), (Review::Unrecognised, 1, Some("1 device to review".into())));

        // Changing the answer to "mine" clears the other one, but not other tags.
        inv.update(&a.id, mine(true));
        assert_eq!(inv.devices[&a.id].tags, vec!["kids".to_string()]);
        assert_eq!(states(&inv).0, Review::Yours);
        inv.update(&a.id, unknown());
        assert!(!inv.devices[&a.id].trusted);

        // Taking an answer back asks again.
        inv.update(&a.id, mine(true));
        inv.update(&a.id, mine(false));
        assert_eq!(states(&inv).0, Review::ToReview);

        // Both answered: nothing is left to review anywhere.
        inv.update(&a.id, mine(true));
        inv.update(&b.id, unknown());
        assert_eq!((states(&inv).1, states(&inv).2), (0, None));
    }

    #[test]
    fn a_device_switched_off_is_not_a_fixed_warning() {
        let mut inv = Inventory::default();
        let mut cam = dev(9, "00:00:00:00:00:09");
        cam.open_ports.push(OpenPort { port: 23, service: "telnet".into(), banner: None });
        let other = dev(2, "00:00:00:00:00:02");
        let eager = PresencePolicy { offline_after_misses: 1, extra_for_mobile: 0, forget_after_days: 0 };
        inv.apply_scan_with(&mut report(vec![cam.clone(), other.clone()], 0), eager);
        assert_eq!(inv.current_view().unwrap().health_score, 80);
        inv.apply_scan_with(&mut report(vec![other], 1), eager);
        let view = inv.current_view().unwrap();
        assert_eq!(view.health_score, 100);
        assert!(
            view.score_gaps.iter().any(|g| g.contains("1 device that had warnings is offline")),
            "{:?}",
            view.score_gaps
        );
        // Accepted or not, its absence is why the score went up.
        inv.ignored_findings.insert(format!("port-23:{}", cam.id));
        assert!(inv.current_view().unwrap().score_gaps.iter().any(|g| g.contains("offline")));
    }

    #[test]
    fn an_unrecognised_device_counts_only_while_connected() {
        let mut inv = Inventory::default();
        let (a, b) = (dev(9, "00:00:00:00:00:09"), dev(2, "00:00:00:00:00:02"));
        let eager = PresencePolicy { offline_after_misses: 1, extra_for_mobile: 0, forget_after_days: 0 };
        inv.apply_scan_with(&mut report(vec![a.clone(), b.clone()], 0), eager);
        assert_eq!(inv.current_view().unwrap().health_score, 100, "not reviewed yet");
        let unknown = DeviceUpdate { tags: Some(vec![UNRECOGNISED.into()]), ..Default::default() };
        inv.update(&a.id, unknown);
        assert_eq!(inv.current_view().unwrap().health_score, 92);

        let mut scan = report(vec![b.clone()], 1);
        inv.apply_scan_with(&mut scan, eager);
        let view = inv.current_view().unwrap();
        // What the command line prints and what the page shows are the same.
        assert_eq!((scan.health_score, &scan.score_lines), (view.health_score, &view.score_lines));
        assert_eq!((scan.outstanding, &scan.score_gaps), (view.outstanding, &view.score_gaps));
        assert_eq!((view.health_score, view.outstanding.unrecognised), (100, 0));
        assert_eq!(view.score_lines[0].uncounted, Some(crate::model::Uncounted::Offline));
        let gone = view.devices.iter().find(|d| d.id == a.id).unwrap();
        assert_eq!((gone.online, gone.review), (false, Some(crate::model::Review::Unrecognised)));
        // Its history stays, even when tidying up, and it counts again later.
        let years = Utc::now() + chrono::Duration::days(2000);
        assert!(inv.long_gone(90, years).iter().all(|k| k.id != a.id));
        inv.apply_scan_with(&mut report(vec![a, b], 2), eager);
        assert_eq!(inv.current_view().unwrap().health_score, 92);
    }

    #[test]
    fn networks_keep_their_names() {
        let root = std::env::temp_dir().join(format!("nattowok-netname-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let ws = Workspace::new(root.clone());
        let scan = |ssid: Option<&str>, minute: u32| {
            let mut gw = dev(1, "00:00:00:00:00:01");
            gw.is_gateway = true;
            let mut r = report(vec![gw], minute);
            r.wifi = ssid.map(|s| crate::wifi::WifiInfo { ssid: Some(s.into()), ..Default::default() });
            r
        };
        let mut r = scan(Some("TP-LINK_5G"), 0);
        let (key, ..) = ws.record_scan(&mut r).unwrap();
        assert_eq!(r.network_name.as_deref(), Some("TP-LINK_5G"));
        // By cable there's no Wi-Fi name to read; the last one is kept.
        let mut r = scan(None, 1);
        ws.record_scan(&mut r).unwrap();
        assert_eq!(r.network_name.as_deref(), Some("TP-LINK_5G"));
        // A chosen name wins, survives scans, and is seen from elsewhere.
        ws.rename_network(&key, "  Mum's\u{202e} house ").unwrap().unwrap();
        let mut r = scan(Some("Renamed"), 2);
        let (_, inv, _) = ws.record_scan(&mut r).unwrap();
        assert_eq!(r.network_name.as_deref(), Some("Mum's house"));
        assert_eq!(inv.current_view().unwrap().network_name, r.network_name);
        let listed = &ws.networks("somewhere-else")[0];
        assert_eq!((listed.name.as_deref(), listed.named), (Some("Mum's house"), true));
        // It isn't part of the anonymised export.
        assert!(!crate::report::to_anonymised_json(&inv.current_view().unwrap()).contains("house"));
        assert!(crate::report::to_markdown(&r).contains("Mum's house"));
        let inv = ws.rename_network(&key, "").unwrap().unwrap();
        assert_eq!(inv.network_name(), Some("Renamed"));
        assert_eq!(inv.last_report.as_ref().unwrap().devices.len(), 1, "renaming changes nothing else");
        // Files from before names and score lines existed still open.
        let path = Inventory::path(&ws.dir(&key));
        let mut old: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        old.as_object_mut().unwrap().remove("ssid");
        let r = old["last_report"].as_object_mut().unwrap();
        for field in ["score_lines", "outstanding", "network_name"] {
            r.remove(field);
        }
        r.insert("score_with_dismissed".into(), 61.into());
        std::fs::write(&path, old.to_string()).unwrap();
        let inv = Inventory::load(&ws.dir(&key)).unwrap();
        assert_eq!(inv.current_view().unwrap().network_name.as_deref(), Some("Renamed"));
        for bad in ["../..", "nope", ""] {
            assert!(ws.rename_network(bad, "x").unwrap().is_none(), "{bad}");
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_name_used_by_a_device_online_now_is_not_enough() {
        let mut inv = Inventory::default();
        let other = dev(2, "00:00:00:00:00:02");
        let kim = iphone(23, "DA:00:00:00:00:01", "Kims-iPhone");
        // Something else on the network calls itself the same.
        let copycat = iphone(30, "DA:00:00:00:00:30", "Kims-iPhone");
        inv.apply_scan(&mut report(vec![other.clone(), kim.clone(), copycat.clone()], 0));
        inv.update(&kim.id, DeviceUpdate { trusted: Some(true), ..Default::default() });
        inv.apply_scan(&mut report(vec![other.clone(), copycat.clone()], 1));
        let newcomer = iphone(23, "DA:00:00:00:00:99", "Kims-iPhone");
        let mut r = report(vec![other, copycat, newcomer.clone()], 2);
        inv.apply_scan(&mut r);
        let d = r.devices.iter().find(|d| d.id == newcomer.id).unwrap();
        assert!(d.merged.is_none() && !d.trusted);
        assert!(inv.devices.contains_key(&kim.id), "Kim's entry stays put");
    }

    #[test]
    fn forgets_only_long_gone_devices_nobody_wrote_about() {
        let mut inv = Inventory::default();
        let macs = ["b8:27:eb:00:00:01", "b8:27:eb:00:00:02", "b8:27:eb:00:00:03", "b8:27:eb:00:00:04"];
        let all = macs.iter().zip(10u8..).map(|(m, n)| dev(n, m)).collect();
        inv.apply_scan(&mut report(all, 0));
        let ids: Vec<String> = macs
            .iter()
            .map(|m| inv.devices.values().find(|k| k.snapshot.mac.as_deref() == Some(m)).unwrap().id.clone())
            .collect();
        let name = |name: &str| DeviceUpdate { custom_name: Some(name.into()), ..Default::default() };
        inv.update(&ids[1], name("Grandma's tablet"));
        let note = DeviceUpdate { notes: Some("the old one".into()), ..Default::default() };
        inv.update(&ids[2], note);
        inv.online.clear();
        inv.online.insert(ids[3].clone());
        let scan = inv.devices[&ids[0]].last_seen;
        assert!(inv.long_gone(90, scan + chrono::Duration::days(89)).is_empty());

        let later = scan + chrono::Duration::days(91);
        let gone = inv.forget_long_gone(90, later);
        assert_eq!(gone.len(), 1);
        assert!(!inv.devices.contains_key(&ids[0]) && inv.devices.len() == 3);
        gone.into_iter().for_each(|g| inv.unforget(g));
        assert_eq!(inv.devices.len(), 4);
        assert_eq!(inv.long_gone(90, later).len(), 1);
    }

    #[test]
    fn undoing_a_recognition_splits_them_for_good() {
        let (mut inv, other, old) = kims_phone_left();
        let new = iphone(23, "DA:00:00:00:00:99", "Kims-iPhone");
        inv.apply_scan(&mut report(vec![other.clone(), new.clone()], 2));
        let (name, earlier) = inv.undo_merge(&new.id).unwrap();
        assert_eq!(earlier, "Kim's phone");
        assert_eq!(name, "Kims-iPhone");
        let kim = &inv.devices[&old.id];
        assert_eq!(kim.custom_name.as_deref(), Some("Kim's phone"));
        assert!(kim.trusted);
        let stranger = &inv.devices[&new.id];
        assert!(stranger.custom_name.is_none() && !stranger.trusted);
        assert!(inv.is_not_same(&new.id, &old.id));
        // Kim's earlier events are Kim's again.
        assert!(inv.events.iter().any(|e| e.device_id.as_deref() == Some(old.id.as_str())));
        assert!(inv.merges.is_empty());
        // And it isn't suggested or merged again on the next scan.
        let mut r = report(vec![other, new.clone()], 3);
        inv.apply_scan(&mut r);
        let d = r.devices.iter().find(|d| d.id == new.id).unwrap();
        assert!(d.possible_match.is_none() && d.merged.is_none());
        assert!(inv.undo_merge(&new.id).is_err());
    }

    #[test]
    fn suggests_then_merges_or_dismisses() {
        let mut inv = Inventory::default();
        let mut old = dev(40, "00:80:92:00:00:01");
        old.kind = crate::model::DeviceKind::Printer;
        old.vendor = Some("Seiko Epson".into());
        inv.apply_scan(&mut report(vec![old.clone()], 0));
        inv.update(&old.id, DeviceUpdate { custom_name: Some("Office printer".into()), ..Default::default() });
        inv.apply_scan(&mut report(vec![], 1));

        // Same IP, kind and maker but a different (global) MAC: ask, don't assume.
        let mut new = dev(40, "00:80:92:00:00:02");
        new.kind = crate::model::DeviceKind::Printer;
        new.vendor = Some("Seiko Epson".into());
        let mut r = report(vec![new.clone()], 2);
        inv.apply_scan(&mut r);
        let m = r.devices[0].possible_match.clone().expect("suggestion");
        assert_eq!(m.id, old.id);
        assert_eq!(inv.current_view().unwrap().devices[0].possible_match.as_ref().unwrap().name, "Office printer");

        let mut no = inv.clone();
        no.mark_not_same(&new.id, &old.id);
        assert!(no.current_view().unwrap().devices[0].possible_match.is_none());

        let preview = inv.merge_preview(&new.id, &old.id).unwrap();
        assert_eq!(preview.name, "Office printer");
        assert!(!preview.trusted);
        assert_eq!(inv.merge(&new.id, &old.id).unwrap(), "Office printer");
        let view = inv.current_view().unwrap();
        assert_eq!(view.devices.len(), 1);
        assert_eq!(view.devices[0].custom_name.as_deref(), Some("Office printer"));
        assert!(view.devices[0].possible_match.is_none());
        assert!(!view.devices[0].is_new);
        assert!(!view.devices[0].merged.as_ref().unwrap().automatic);

        // Changed my mind: both entries come back as they were.
        inv.undo_merge(&new.id).unwrap();
        assert_eq!(inv.devices[&old.id].custom_name.as_deref(), Some("Office printer"));
        assert!(inv.devices[&new.id].custom_name.is_none());
        assert!(inv.is_not_same(&new.id, &old.id));
    }

    fn telnet(ip: u8, mac: &str) -> Device {
        let mut d = dev(ip, mac);
        d.open_ports.push(OpenPort { port: 23, service: "Telnet".into(), banner: None });
        d
    }

    fn count(ev: &[Event], kind: EventKind) -> usize {
        ev.iter().filter(|e| e.kind == kind).count()
    }

    #[test]
    fn a_flickering_issue_is_announced_once() {
        let mut inv = Inventory::default();
        let other = dev(2, "00:00:00:00:00:02");
        let cam = telnet(9, "00:00:00:00:00:09");
        let mut all = Vec::new();
        all.extend(inv.apply_scan(&mut report(vec![other.clone()], 0)));
        all.extend(inv.apply_scan(&mut report(vec![other.clone(), cam.clone()], 1)));
        // Asleep for a scan, then back with the same issue.
        all.extend(inv.apply_scan(&mut report(vec![other.clone()], 2)));
        all.extend(inv.apply_scan(&mut report(vec![other.clone(), cam.clone()], 3)));
        assert_eq!(count(&all, EventKind::NewFinding), 1, "{all:?}");
        assert_eq!(count(&all, EventKind::FindingFixed), 0, "it wasn't checked, so it wasn't fixed: {all:?}");
        // Really closed while the device answered: that's a fix.
        let ev = inv.apply_scan(&mut report(vec![other, dev(9, "00:00:00:00:00:09")], 4));
        assert_eq!(count(&ev, EventKind::FindingFixed), 1, "{ev:?}");
    }

    #[test]
    fn a_wifi_reading_that_failed_doesnt_fix_or_renew_issues() {
        let wep =
            crate::wifi::WifiInfo { ssid: Some("Home".into()), security: Some("WEP".into()), ..Default::default() };
        let mut inv = Inventory::default();
        let a = dev(2, "00:00:00:00:00:02");
        let with_wifi = |minute| {
            let mut r = report(vec![a.clone()], minute);
            r.wifi = Some(wep.clone());
            r
        };
        inv.apply_scan(&mut with_wifi(0));
        let mut all = inv.apply_scan(&mut report(vec![a.clone()], 1)); // Wi-Fi couldn't be read
        all.extend(inv.apply_scan(&mut with_wifi(2)));
        assert_eq!(count(&all, EventKind::FindingFixed), 0, "{all:?}");
        assert_eq!(count(&all, EventKind::NewFinding), 0, "{all:?}");
    }

    #[test]
    fn a_scan_without_ports_keeps_them() {
        let mut inv = Inventory::default();
        let cam = telnet(9, "00:00:00:00:00:09");
        inv.apply_scan(&mut report(vec![cam.clone()], 0));
        let mut r = report(vec![dev(9, "00:00:00:00:00:09")], 1);
        r.scope.ports = false;
        let ev = inv.apply_scan(&mut r);
        assert_eq!(count(&ev, EventKind::FindingFixed), 0, "{ev:?}");
        assert!(r.devices[0].has_port(23));
        assert!(inv.devices[&cam.id].snapshot.has_port(23));
    }

    #[test]
    fn deep_scan_ports_stay_until_the_next_deep_scan() {
        let mut inv = Inventory::default();
        let mut d = dev(9, "00:00:00:00:00:09");
        d.open_ports.push(OpenPort { port: 2049, service: "NFS".into(), banner: None });
        inv.apply_scan(&mut report(vec![d.clone()], 0));
        // A quick scan doesn't look at 2049, so it can't say it closed.
        let mut r = report(vec![dev(9, "00:00:00:00:00:09")], 1);
        let ev = inv.apply_scan(&mut r);
        assert!(r.devices[0].has_port(2049));
        assert_eq!(count(&ev, EventKind::FindingFixed), 0);
    }

    #[test]
    fn without_hardware_addresses_nobody_is_new_or_offline() {
        let mut inv = Inventory::default();
        let a = dev(10, "00:00:00:00:00:0A");
        let b = dev(11, "00:00:00:00:00:0B");
        inv.apply_scan(&mut report(vec![a.clone(), b.clone()], 0));
        // The neighbour table couldn't be read: devices come back keyed by IP.
        let no_mac = |ip: u8| Device::new(Ipv4Addr::new(192, 168, 1, ip), None);
        for minute in 1..5 {
            let mut r = report(vec![no_mac(10), no_mac(50)], minute);
            r.scope.hardware_addresses = false;
            let ev = inv.apply_scan_with(&mut r, PresencePolicy::with_misses(1));
            assert_eq!(count(&ev, EventKind::NewDevice), 0, "{ev:?}");
            assert_eq!(count(&ev, EventKind::WentOffline), 0, "{ev:?}");
            assert_eq!(r.devices[0].id, a.id, "matched by its last address");
        }
        assert_eq!(inv.devices.len(), 2, "the stranger wasn't added");
    }

    #[test]
    fn scans_of_another_network_arent_saved() {
        let dir = std::env::temp_dir().join(format!("nattowok-other-net-{}", std::process::id()));
        let ws = Workspace::new(dir.clone());
        let mut r = report(vec![dev(9, "00:00:00:00:00:09")], 0);
        r.scope.own_network = false;
        let (_, _, events) = ws.record_scan_with(&mut r, PresencePolicy::default()).unwrap();
        assert!(events.is_empty());
        assert!(r.notes.iter().any(|n| n == OTHER_NETWORK_NOTE));
        assert!(!dir.join("networks").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn records_presence_sessions() {
        let mut inv = Inventory::default();
        let a = dev(10, "00:00:00:00:00:0A");
        let b = dev(11, "00:00:00:00:00:0B");
        inv.apply_scan(&mut report(vec![a.clone(), b.clone()], 0));
        inv.apply_scan(&mut report(vec![a.clone(), b.clone()], 15));
        inv.apply_scan(&mut report(vec![a.clone()], 30)); // b leaves
        inv.apply_scan(&mut report(vec![a.clone(), b.clone()], 45)); // b is back
        let sa = &inv.devices[&a.id].sessions;
        assert_eq!(sa.len(), 1, "continuously online: one session");
        assert_eq!((sa[0].to - sa[0].from).num_minutes(), 45);
        let sb = &inv.devices[&b.id].sessions;
        assert_eq!(sb.len(), 2);
        assert_eq!((sb[0].to - sb[0].from).num_minutes(), 15);
        assert_eq!(inv.scan_log.len(), 4);
        let view = inv.current_view().unwrap();
        assert_eq!(view.devices.iter().find(|d| d.id == b.id).unwrap().presence.len(), 2);

        let mut merged = vec![sb[1], sb[0], Session { from: sb[0].from, to: sb[0].to + chrono::Duration::minutes(1) }];
        normalize_sessions(&mut merged);
        assert_eq!(merged.len(), 2);
    }

    #[test]
    fn people_can_correct_the_type() {
        let mut inv = Inventory::default();
        let mut a = dev(10, "00:00:00:00:00:0A");
        a.kind = DeviceKind::Speaker;
        a.confidence = 40;
        inv.apply_scan(&mut report(vec![a.clone()], 0));
        assert_eq!(parse_kind("smart home"), Some(DeviceKind::SmartHome));
        inv.update(&a.id, DeviceUpdate { kind: Some("tv".into()), ..Default::default() });
        let v = inv.current_view().unwrap();
        assert_eq!(v.devices[0].kind, DeviceKind::Tv);
        assert_eq!(v.devices[0].detected_kind, Some(DeviceKind::Speaker));
        assert_eq!(v.devices[0].evidence[0].detail, YOUR_CHOICE);
        // Survives a rescan that still detects a speaker.
        let mut r = report(vec![a.clone()], 1);
        inv.apply_scan(&mut r);
        assert_eq!(r.devices[0].kind, DeviceKind::Tv);
        // And can be undone.
        inv.update(&a.id, DeviceUpdate { kind: Some("auto".into()), ..Default::default() });
        let v = inv.current_view().unwrap();
        assert_eq!(v.devices[0].kind, DeviceKind::Speaker);
        assert!(v.devices[0].detected_kind.is_none());
        assert_eq!(v.devices[0].confidence, 40);
        assert!(v.devices[0].evidence.iter().all(|e| e.detail != YOUR_CHOICE));
    }

    #[test]
    fn saves_and_loads() {
        let dir = std::env::temp_dir().join(format!("nattowok-test-{}", std::process::id()));
        let mut inv = Inventory::default();
        inv.apply_scan(&mut report(vec![dev(10, "00:00:00:00:00:0A")], 0));
        inv.save(&dir).unwrap();
        let loaded = Inventory::load(&dir).unwrap();
        assert_eq!(loaded.devices.len(), 1);
        assert!(loaded.last_report.is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_port_that_misses_a_scan_isnt_news_when_it_returns() {
        let mut inv = Inventory::default();
        let tv = |ports: &[u16]| {
            let mut d = dev(9, "00:00:00:00:00:09");
            d.open_ports = ports.iter().map(|&port| OpenPort { port, service: "x".into(), banner: None }).collect();
            vec![d]
        };
        let opened = |events: &[Event]| events.iter().filter(|e| e.kind == EventKind::NewOpenPort).count();
        inv.apply_scan(&mut report(tv(&[80, 8009]), 0));
        assert_eq!(opened(&inv.apply_scan(&mut report(tv(&[80]), 1))), 0);
        assert_eq!(opened(&inv.apply_scan(&mut report(tv(&[80, 8009]), 2))), 0, "it was open two scans ago");
        assert_eq!(opened(&inv.apply_scan(&mut report(tv(&[]), 3))), 0);
        assert_eq!(opened(&inv.apply_scan(&mut report(tv(&[80, 22]), 4))), 1, "SSH really is new");
        // Closed on purpose and confirmed with "Check again": reopening is news.
        inv.port_closed("00:00:00:00:00:09", 22, Utc::now());
        assert_eq!(opened(&inv.apply_scan(&mut report(tv(&[80, 22]), 5))), 1);
    }

    #[test]
    fn dismissed_flaws_stay_dismissed_until_the_list_changes() {
        let mut inv = Inventory::default();
        let mut router = dev(1, "00:00:00:00:00:01");
        router.vendor = Some("TP-LINK".into());
        router.model = Some("Archer AX21".into());
        router.kind = DeviceKind::Router;
        inv.apply_scan(&mut report(vec![router.clone()], 0));
        let id = inv.last_report.as_ref().unwrap().devices[0].findings[0].id.clone();
        assert!(id.starts_with("flaw-"), "{id}");
        // Dismissed by a version whose ids didn't name the flaws.
        inv.ignored_findings.insert(crate::flaws::old_id(&id).unwrap());
        assert!(inv.current_view().unwrap().devices[0].findings[0].ignored);
        let events = inv.apply_scan(&mut report(vec![router], 1));
        assert!(events.is_empty(), "{events:?}");
        assert_eq!(inv.ignored_findings, BTreeSet::from([id]), "tied to today's flaws");
    }

    #[test]
    fn the_score_says_what_it_leaves_out() {
        let mut inv = Inventory::default();
        let mut cam = dev(9, "00:00:00:00:00:09");
        cam.open_ports.push(OpenPort { port: 23, service: "telnet".into(), banner: None });
        let mut r = report(vec![cam], 0);
        inv.apply_scan(&mut r);
        assert_eq!((r.health_score, r.score_gaps.len()), (80, 0));
        inv.ignored_findings.insert("port-23:00:00:00:00:00:09".into());
        let view = inv.current_view().unwrap();
        assert_eq!((view.health_score, view.outstanding.high), (80, 0), "accepting isn't fixing");
        let md = crate::report::to_markdown(&view);
        assert!(
            md.contains("**Health score:** 80/100") && md.contains("−20: ") && md.contains("accepted, still counts")
        );
        // Nothing found because nothing was checked.
        let mut r = report(vec![], 1);
        r.scope.ports = false;
        inv.apply_scan(&mut r);
        assert_eq!(r.score_gaps.len(), 3, "{:?}", r.score_gaps);
    }
}
