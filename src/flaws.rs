//! Known security flaws that attackers are actively using, from the US
//! cybersecurity agency's (CISA) Known Exploited Vulnerabilities catalog,
//! filtered to home router, camera and storage brands.
//!
//! A device matches only when both its brand and an exact model name agree
//! (e.g. a TP-Link device reporting "Archer AX21"), or, for a few brands
//! whose own system software is targeted (MikroTik RouterOS, Synology DSM,
//! Hikvision cameras...), when brand and device type agree. Devices rarely
//! say which firmware they run, so the advice is "make sure it's updated",
//! unless the maker no longer fixes that model.
//!
//! A copy is built in; `nattowok update-flaws` downloads the current list.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::SystemTime;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::model::{Device, DeviceKind, Finding, FixTopic, Severity};

static BUILT_IN: &str = include_str!("../data/flaws.json");
static OVERRIDE_DIR: OnceLock<PathBuf> = OnceLock::new();

/// File name of a downloaded list inside the data folder.
pub const UPDATED_FILE: &str = "flaws.json";
pub const KEV_URL: &str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Flaw {
    pub cve: String,
    pub vendor: String,
    pub product: String,
    /// Model names, upper case without spaces or hyphens ("TLWR841N").
    #[serde(default)]
    pub models: Vec<String>,
    pub added: String,
    pub summary: String,
    /// The maker no longer fixes the affected products.
    #[serde(default)]
    pub unsupported: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Catalog {
    pub version: String,
    pub flaws: Vec<Flaw>,
}

/// Brands covered: CISA's vendor name, how it shows up in hardware
/// addresses or device descriptions, the kind of device it makes, and the
/// products that apply to every device of that kind ("*" for all).
const BRANDS: &[(&str, &[&str], DeviceKind, &[&str])] = &[
    ("TP-Link", &["TPLINK"], DeviceKind::Router, &[]),
    ("D-Link", &["DLINK"], DeviceKind::Router, &[]),
    ("NETGEAR", &["NETGEAR"], DeviceKind::Router, &[]),
    ("ASUS", &["ASUS"], DeviceKind::Router, &[]),
    ("Linksys", &["LINKSYS"], DeviceKind::Router, &[]),
    ("Zyxel", &["ZYXEL"], DeviceKind::Router, &[]),
    ("DrayTek", &["DRAYTEK"], DeviceKind::Router, &[]),
    ("Tenda", &["TENDA"], DeviceKind::Router, &[]),
    ("MikroTik", &["MIKROTIK", "ROUTERBOARD"], DeviceKind::Router, &["RouterOS"]),
    ("Ubiquiti", &["UBIQUITI"], DeviceKind::Router, &["UniFi OS"]),
    ("Hikvision", &["HIKVISION"], DeviceKind::Camera, &["*"]),
    ("Dahua", &["DAHUA"], DeviceKind::Camera, &["*"]),
    ("Edimax", &["EDIMAX"], DeviceKind::Camera, &[]),
    ("Synology", &["SYNOLOGY"], DeviceKind::Nas, &["DiskStation Manager", "DSM"]),
    ("QNAP", &["QNAP"], DeviceKind::Nas, &["QTS", "Network Attached Storage", "NAS", "Photo Station"]),
];

fn norm(text: &str) -> String {
    text.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_uppercase()).collect()
}

/// Model-like words in a product name or description: letters and digits,
/// at least three characters, not a hardware revision ("V10") or a speed
/// class ("AC1900", "AX3000").
fn model_tokens(text: &str) -> Vec<String> {
    let mut out: Vec<String> = text
        .split(|c: char| c.is_whitespace() || ",/();:.'\"".contains(c))
        // Model names are written with capitals; "ncc2" is a file name.
        .filter(|w| w.chars().any(|c| c.is_ascii_uppercase()))
        .map(norm)
        .filter(|t| {
            t.len() >= 3
                && t.chars().any(|c| c.is_ascii_digit())
                && !is_hardware_version(t)
                && t.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && !t.starts_with("CVE")
                && !is_speed_class(t)
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// "V2", "V10": hardware revisions, not models.
fn is_hardware_version(t: &str) -> bool {
    t.strip_prefix('V').is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit()))
}

fn is_speed_class(t: &str) -> bool {
    ["AC", "AX", "BE", "N"]
        .iter()
        .any(|p| t.strip_prefix(p).is_some_and(|rest| rest.len() >= 3 && rest.chars().all(|c| c.is_ascii_digit())))
}

/// Picks the home-device entries out of CISA's catalog JSON.
pub fn from_kev(json: &str) -> Result<Catalog> {
    let v: serde_json::Value = serde_json::from_str(json).context("the flaw list isn't valid JSON")?;
    let version = v.get("catalogVersion").and_then(|s| s.as_str()).unwrap_or_default().to_string();
    let list = v.get("vulnerabilities").and_then(|l| l.as_array()).context("the flaw list has no entries")?;
    let text = |e: &serde_json::Value, k: &str| e.get(k).and_then(|s| s.as_str()).unwrap_or_default().to_string();
    let mut flaws = Vec::new();
    for e in list {
        let vendor = text(e, "vendorProject");
        let Some((name, _, _, family)) = BRANDS.iter().find(|(n, ..)| n.eq_ignore_ascii_case(&vendor)) else {
            continue;
        };
        let product = text(e, "product");
        let description = text(e, "shortDescription");
        // Models are named in the first sentence; later ones hold file paths.
        let summary = description.split(". ").next().unwrap_or(&description).trim_end_matches('.').to_string();
        let mut models = model_tokens(&product);
        models.extend(model_tokens(&summary));
        models.sort();
        models.dedup();
        let family_wide = family.iter().any(|f| *f == "*" || product.to_lowercase().contains(&f.to_lowercase()));
        if models.is_empty() && !family_wide {
            continue; // Too vague to match to a device ("Routers", "Live Update").
        }
        let action = format!("{} {} {description}", text(e, "requiredAction"), text(e, "notes")).to_lowercase();
        let unsupported = ["end-of-life", "(eol)", "end-of-service", "legacy", "no longer supported"]
            .iter()
            .any(|w| action.contains(w));
        flaws.push(Flaw {
            cve: text(e, "cveID"),
            vendor: name.to_string(),
            product,
            models,
            added: text(e, "dateAdded"),
            summary,
            unsupported,
        });
    }
    flaws.sort_by(|a, b| b.added.cmp(&a.added).then(a.cve.cmp(&b.cve)));
    Ok(Catalog { version, flaws })
}

/// Use a downloaded list from `data_dir` if there is one. Call before the
/// first lookup.
pub fn init(data_dir: &Path) {
    let _ = OVERRIDE_DIR.set(data_dir.to_path_buf());
}

/// The loaded list and the modification time of the downloaded file it came
/// from; replaced when the file changes (see `oui::refresh`). Callers hold an
/// `Arc`, so an old list is freed once nobody uses it.
static CATALOG: RwLock<Option<(Arc<Catalog>, Option<SystemTime>)>> = RwLock::new(None);

fn downloaded_mtime() -> Option<SystemTime> {
    let dir = OVERRIDE_DIR.get()?;
    std::fs::metadata(dir.join(UPDATED_FILE)).and_then(|m| m.modified()).ok()
}

pub fn catalog() -> Arc<Catalog> {
    if let Some((c, _)) = &*CATALOG.read().unwrap() {
        return Arc::clone(c);
    }
    let mut w = CATALOG.write().unwrap();
    if let Some((c, _)) = &*w {
        return Arc::clone(c);
    }
    let c = Arc::new(load_catalog(OVERRIDE_DIR.get().map(PathBuf::as_path)));
    *w = Some((Arc::clone(&c), downloaded_mtime()));
    c
}

/// Re-reads the list if a newer download has been saved since it was loaded.
pub fn refresh() {
    let now = downloaded_mtime();
    let stale = CATALOG.read().unwrap().as_ref().is_some_and(|(_, loaded)| *loaded != now);
    if stale {
        let c = Arc::new(load_catalog(OVERRIDE_DIR.get().map(PathBuf::as_path)));
        *CATALOG.write().unwrap() = Some((c, now));
    }
}

/// A catalog version ("2026.11.20", CISA's dates) as numbers, so that
/// "2026.11.20" is newer than "2026.9.30". None if it isn't one.
fn parse_version(version: &str) -> Option<Vec<u64>> {
    let parts: Option<Vec<u64>> = version.trim().split(['.', '-']).map(|p| p.parse().ok()).collect();
    parts.filter(|p| !p.is_empty())
}

/// Whether catalog version `a` is older than `b`. Missing parts count as 0.
/// None if either isn't a version.
fn is_older(a: &str, b: &str) -> Option<bool> {
    let (mut a, mut b) = (parse_version(a)?, parse_version(b)?);
    let len = a.len().max(b.len());
    a.resize(len, 0);
    b.resize(len, 0);
    Some(a < b)
}

/// Which list to use: a download unless it's older than the built-in one
/// (after an upgrade) or its version can't be read.
fn choose(built_in: Catalog, downloaded: Option<Catalog>) -> Catalog {
    match downloaded {
        Some(d) if is_older(&d.version, &built_in.version) == Some(false) => d,
        _ => built_in,
    }
}

fn load_catalog(dir: Option<&Path>) -> Catalog {
    let built_in: Catalog = serde_json::from_str(BUILT_IN).unwrap_or_default();
    let downloaded = dir
        .and_then(|d| std::fs::read_to_string(d.join(UPDATED_FILE)).ok())
        .and_then(|t| serde_json::from_str::<Catalog>(&t).ok());
    choose(built_in, downloaded)
}

/// Refuses a downloaded catalog older than the one in use: older lists can
/// leave out flaws that attackers have started using since.
#[cfg(any(feature = "tls", test))]
fn check_not_older(downloaded: &str, current: &str) -> Result<()> {
    match is_older(downloaded, current) {
        Some(false) => Ok(()),
        Some(true) => anyhow::bail!(
            "the downloaded list (catalog {downloaded}) is older than the one in use (catalog {current}); keeping the current list"
        ),
        None => anyhow::bail!("the downloaded list has no catalog date NattoWok understands; keeping the current list"),
    }
}

/// Downloads CISA's catalog into the data folder and starts using it.
/// Returns a one-line summary.
#[cfg(feature = "tls")]
pub async fn download(data_dir: &Path) -> anyhow::Result<String> {
    let before = source();
    let json = crate::fetch::get(KEV_URL, 30_000_000).await?;
    let catalog = from_kev(&String::from_utf8_lossy(&json))?;
    // A partial or garbled download must never replace a good list.
    anyhow::ensure!(
        catalog.flaws.len() > 30 && !catalog.version.is_empty(),
        "the download looks incomplete ({} entries); keeping the current list",
        catalog.flaws.len()
    );
    // Nor may an older one (a stale mirror, or someone replaying an old copy).
    check_not_older(&catalog.version, &load_catalog(Some(data_dir)).version)?;
    crate::files::write_json(&data_dir.join(UPDATED_FILE), &catalog)?;
    refresh();
    Ok(format!(
        "catalog {} with {} entries for home routers, cameras and storage (was {before})",
        catalog.version,
        catalog.flaws.len()
    ))
}

/// Whether a model name (from [`norm`]) appears in `text` as a name of its
/// own: "AC15" is in "Tenda AC-15 V2" and "TendaAC15", but not in "AC1500"
/// or "MAC15".
fn has_model(text: &str, token: &str) -> bool {
    let mut hay = String::new();
    // Where in `hay` a name can start.
    let mut starts = Vec::new();
    let mut before = None::<char>;
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            starts.push(
                before.is_none_or(|b| !b.is_ascii_alphanumeric() || (b.is_ascii_lowercase() && c.is_ascii_uppercase())),
            );
            hay.push(c.to_ascii_uppercase());
        }
        before = Some(c);
    }
    hay.match_indices(token)
        .any(|(i, _)| starts[i] && !hay[i + token.len()..].starts_with(|c: char| c.is_ascii_digit()))
}

/// Short stable code for a set of flaws, so that dismissing today's flaws
/// doesn't hide one found later.
fn set_code(flaws: &[&Flaw]) -> String {
    let mut ids: Vec<&str> = flaws.iter().map(|f| f.cve.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    let hash =
        ids.join(",").bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3));
    format!("{:08x}", hash as u32)
}

/// The id a flaw warning had before it named the set of flaws.
pub fn old_id(id: &str) -> Option<String> {
    let (kind, device) = id.split_once(':')?;
    if kind.starts_with("flaw-brand-") {
        Some(format!("flaw-brand:{device}"))
    } else if kind.starts_with("flaw-") && kind != "flaw-brand" {
        Some(format!("flaw:{device}"))
    } else {
        None
    }
}

/// The flaws that apply to a device: (matched by model, the model name
/// matched) and those matched by brand and type alone.
pub fn matching<'a>(d: &Device, catalog: &'a Catalog) -> (Vec<(&'a Flaw, String)>, Vec<&'a Flaw>) {
    // Whole words of the maker's name, hyphens dropped ("TP-LINK" -> "TPLINK"),
    // matched at the start so "ASUSTek" is ASUS but "Pegasus" isn't.
    let maker = format!(
        "{} {}",
        d.vendor.as_deref().unwrap_or_default(),
        d.upnp.as_ref().and_then(|u| u.manufacturer.as_deref()).unwrap_or_default()
    );
    let words: Vec<String> =
        maker.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')).map(norm).filter(|w| !w.is_empty()).collect();
    let brand = BRANDS.iter().find(|(_, aliases, ..)| aliases.iter().any(|a| words.iter().any(|w| w.starts_with(a))));
    let Some((brand, _, kind, family)) = brand else { return (Vec::new(), Vec::new()) };
    let mut texts: Vec<&str> = Vec::new();
    texts.extend(d.model.as_deref());
    if let Some(u) = &d.upnp {
        texts.extend(u.model.as_deref());
        texts.extend(u.friendly_name.as_deref());
    }
    // Not the hostname: people choose those themselves.
    texts.extend(d.open_ports.iter().filter_map(|p| p.banner.as_deref()));
    let mut by_model = Vec::new();
    let mut by_family = Vec::new();
    for f in catalog.flaws.iter().filter(|f| f.vendor == *brand) {
        if let Some(m) = f.models.iter().find(|m| texts.iter().any(|t| has_model(t, m))) {
            by_model.push((f, m.clone()));
        } else if d.kind == *kind
            && family.iter().any(|p| *p == "*" || f.product.to_lowercase().contains(&p.to_lowercase()))
        {
            by_family.push(f);
        }
    }
    (by_model, by_family)
}

fn cves(list: &[&Flaw]) -> String {
    let ids: Vec<&str> = list.iter().map(|f| f.cve.as_str()).collect();
    match ids.len() {
        0 => String::new(),
        1..=3 => ids.join(", "),
        n => format!("{} and {} more", ids[..2].join(", "), n - 2),
    }
}

pub fn findings(d: &Device) -> Vec<Finding> {
    findings_with(d, &catalog())
}

pub fn findings_with(d: &Device, catalog: &Catalog) -> Vec<Finding> {
    let (by_model, by_family) = matching(d, catalog);
    let name = d.display_name();
    if !by_model.is_empty() {
        let flaws: Vec<&Flaw> = by_model.iter().map(|(f, _)| *f).collect();
        let first = flaws[0];
        let unsupported = flaws.iter().any(|f| f.unsupported);
        let model = d
            .model
            .clone()
            .or_else(|| d.upnp.as_ref().and_then(|u| u.model.clone()))
            .unwrap_or_else(|| by_model[0].1.clone());
        let (count, versions) = if flaws.len() == 1 {
            ("a flaw".to_string(), "It may only affect certain hardware or firmware versions.")
        } else {
            (format!("{} flaws", flaws.len()), "Some only affect certain hardware or firmware versions.")
        };
        let verb = if flaws.len() == 1 { "is" } else { "are" };
        let fix = if unsupported {
            "The maker no longer fixes this model. Replace it when you can. Until then, make sure remote management is off and its admin page isn't reachable from the internet."
        } else {
            "Update its firmware to the latest version, from its app or admin page, and turn on automatic updates if it has them. NattoWok can't see which version it runs: if it's up to date, dismiss this, and you'll be told if another flaw is added."
        };
        return vec![Finding {
            id: format!("flaw-{}:{}", set_code(&flaws), d.id),
            severity: if unsupported { Severity::High } else { Severity::Medium },
            title: format!("{name} is a model attackers are targeting"),
            explanation: format!(
                "The US cybersecurity agency (CISA) lists {count} in the {} {model} that {verb} being used in real attacks: {} ({}). {versions}",
                first.vendor,
                first.summary,
                cves(&flaws)
            ),
            fix: fix.to_string(),
            device_id: Some(d.id.clone()),
            ignored: false,
            topic: Some(FixTopic::Firmware),
        }];
    }
    if let Some(latest) = by_family.first() {
        return vec![Finding {
            id: format!("flaw-brand-{}:{}", set_code(&by_family), d.id),
            // Advice, not a known problem: this model may not be affected.
            severity: Severity::Info,
            title: format!("Keep {name} updated: attackers target {} {}", latest.vendor, latest.product),
            explanation: format!(
                "The US cybersecurity agency (CISA) lists {} in {} {} that attackers have used, most recently added {}: {} ({}).",
                if by_family.len() == 1 { "a flaw".to_string() } else { format!("{} flaws", by_family.len()) },
                latest.vendor,
                latest.product,
                latest.added,
                latest.summary,
                cves(&by_family)
            ),
            fix: "Make sure it runs the latest firmware: check in its app or admin page, and turn on automatic updates if it has them.".into(),
            device_id: Some(d.id.clone()),
            ignored: false,
            topic: Some(FixTopic::Firmware),
        }];
    }
    Vec::new()
}

/// "built in, catalog 2026.11.20 (151 entries)".
pub fn source() -> String {
    let c = catalog();
    format!("catalog {} ({} entries)", c.version, c.flaws.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::UpnpInfo;
    use std::net::Ipv4Addr;

    const KEV: &str = r#"{"catalogVersion":"2026.11.20","vulnerabilities":[
      {"cveID":"CVE-2023-1389","vendorProject":"TP-Link","product":"Archer AX21","dateAdded":"2023-05-01",
       "shortDescription":"TP-Link Archer AX-21 contains a command injection vulnerability that allows for remote code execution.",
       "requiredAction":"Apply updates per vendor instructions.","notes":""},
      {"cveID":"CVE-2018-14558","vendorProject":"Tenda","product":"AC7, AC9, and AC10 Routers","dateAdded":"2021-11-03",
       "shortDescription":"Tenda AC7, AC9, and AC10 devices contain a command injection vulnerability.","requiredAction":"Apply updates.","notes":""},
      {"cveID":"CVE-2020-10987","vendorProject":"Tenda","product":"AC1900 Router AC15 Model","dateAdded":"2021-11-03",
       "shortDescription":"Tenda AC1900 Router AC15 Model contains an unspecified vulnerability.","requiredAction":"Apply updates.","notes":""},
      {"cveID":"CVE-2023-25280","vendorProject":"D-Link","product":"DIR-820 Router","dateAdded":"2024-09-30",
       "shortDescription":"D-Link DIR-820 routers contain an OS command injection vulnerability. More text.",
       "requiredAction":"The impacted product is end-of-life (EoL) and/or end-of-service (EoS). Users should discontinue utilization of the product.","notes":""},
      {"cveID":"CVE-2022-37055","vendorProject":"D-Link","product":"Routers","dateAdded":"2025-12-08",
       "shortDescription":"D-Link Routers contains a buffer overflow vulnerability.","requiredAction":"Apply mitigations.","notes":""},
      {"cveID":"CVE-2025-59374","vendorProject":"ASUS","product":"Live Update","dateAdded":"2025-12-17",
       "shortDescription":"ASUS Live Update contains an embedded malicious code vulnerability.","requiredAction":"Apply mitigations.","notes":""},
      {"cveID":"CVE-2026-67279","vendorProject":"MikroTik","product":"RouterOS","dateAdded":"2026-09-25",
       "shortDescription":"Mikrotik RouterOS contains an improper enforcement of behavioral workflow vulnerability.","requiredAction":"Apply mitigations.","notes":""},
      {"cveID":"CVE-2021-44228","vendorProject":"Apache","product":"Log4j2","dateAdded":"2021-12-10",
       "shortDescription":"Apache Log4j2 contains a remote code execution vulnerability.","requiredAction":"Apply updates.","notes":""}
    ]}"#;

    fn device(vendor: &str, model: Option<&str>, kind: DeviceKind) -> Device {
        let mut d = Device::new(Ipv4Addr::new(192, 168, 1, 1), Some("AA:BB:CC:00:00:01".into()));
        d.vendor = Some(vendor.into());
        d.model = model.map(str::to_string);
        d.kind = kind;
        d.name = "Router".into();
        d
    }

    #[test]
    fn filters_the_catalog() {
        let c = from_kev(KEV).unwrap();
        assert_eq!(c.version, "2026.11.20");
        let cves: Vec<&str> = c.flaws.iter().map(|f| f.cve.as_str()).collect();
        assert!(!cves.contains(&"CVE-2022-37055"), "too vague to match");
        assert!(!cves.contains(&"CVE-2025-59374"), "not a device");
        assert!(!cves.contains(&"CVE-2021-44228"), "not a home brand");
        let ac7 = c.flaws.iter().find(|f| f.cve == "CVE-2018-14558").unwrap();
        assert_eq!(ac7.models, vec!["AC10", "AC7", "AC9"]);
        let tenda = c.flaws.iter().find(|f| f.cve == "CVE-2020-10987").unwrap();
        assert_eq!(tenda.models, vec!["AC15"], "speed classes aren't models");
        let dlink = c.flaws.iter().find(|f| f.cve == "CVE-2023-25280").unwrap();
        assert!(dlink.unsupported);
        assert_eq!(dlink.summary, "D-Link DIR-820 routers contain an OS command injection vulnerability");
    }

    #[test]
    fn matches_by_brand_and_model() {
        let c = from_kev(KEV).unwrap();
        let mut archer = device("TP-LINK TECHNOLOGIES CO.,LTD.", None, DeviceKind::Router);
        archer.upnp = Some(UpnpInfo { model: Some("Archer AX21".into()), ..Default::default() });
        let f = findings_with(&archer, &c);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Medium);
        assert!(f[0].explanation.contains("CVE-2023-1389"));
        assert!(
            f[0].explanation.starts_with(
                "The US cybersecurity agency (CISA) lists a flaw in the TP-Link Archer AX21 that is being used"
            ),
            "{}",
            f[0].explanation
        );

        // A maker whose name merely contains a brand isn't that brand.
        let mut pegasus = archer.clone();
        pegasus.vendor = Some("Pegasus Technologies".into());
        pegasus.upnp = Some(UpnpInfo { model: Some("RT-AX55".into()), ..Default::default() });
        assert!(findings_with(&pegasus, &c).is_empty());

        // Same model name, different brand: no match.
        let mut other = archer.clone();
        other.vendor = Some("ASUSTek COMPUTER INC.".into());
        assert!(findings_with(&other, &c).is_empty());

        // "AC15" mustn't match an "AC1500".
        assert!(findings_with(&device("Shenzhen Tenda Technology", Some("AC1500"), DeviceKind::Router), &c).is_empty());
        assert_eq!(
            findings_with(&device("Shenzhen Tenda Technology", Some("AC15 V2"), DeviceKind::Router), &c).len(),
            1
        );

        let old = findings_with(&device("D-Link International", Some("DIR-820L"), DeviceKind::Router), &c);
        assert_eq!(old[0].severity, Severity::High);
        assert!(old[0].fix.contains("no longer fixes"));
    }

    #[test]
    fn brand_wide_advice_needs_the_right_kind() {
        let c = from_kev(KEV).unwrap();
        let router = findings_with(&device("Routerboard.com", Some("hAP ax2"), DeviceKind::Router), &c);
        assert_eq!(router.len(), 1);
        assert_eq!(router[0].severity, Severity::Info, "it may not be affected");
        assert!(router[0].title.contains("MikroTik RouterOS"));
        assert!(findings_with(&device("Routerboard.com", None, DeviceKind::Computer), &c).is_empty());
    }

    #[test]
    fn built_in_list_loads() {
        let c: Catalog = serde_json::from_str(BUILT_IN).unwrap();
        assert!(c.flaws.len() > 50, "built-in list looks empty");
        assert!(parse_version(&c.version).is_some_and(|v| v.len() == 3), "{} isn't YYYY.MM.DD", c.version);
    }

    #[test]
    fn parses_catalog_versions() {
        assert_eq!(parse_version("2026.11.20"), Some(vec![2026, 11, 20]));
        assert_eq!(parse_version("2026-09-30"), Some(vec![2026, 9, 30]));
        assert_eq!(parse_version(""), None);
        assert_eq!(parse_version("2026.11.x"), None);
        assert_eq!(parse_version("latest"), None);
        // Compared as numbers, not text: "2026.9.30" < "2026.11.20".
        assert_eq!(is_older("2026.9.30", "2026.11.20"), Some(true));
        assert_eq!(is_older("2026.11.20", "2026.9.30"), Some(false));
        assert_eq!(is_older("2026.11.20", "2026.11.20"), Some(false));
        assert_eq!(is_older("2027.1", "2026.12.31"), Some(false));
        assert_eq!(is_older("2026.11", "2026.11.1"), Some(true));
        assert_eq!(is_older("junk", "2026.11.20"), None);
    }

    #[test]
    fn older_downloads_are_refused() {
        let err = check_not_older("2026.10.01", "2026.11.20").unwrap_err().to_string();
        assert_eq!(
            err,
            "the downloaded list (catalog 2026.10.01) is older than the one in use (catalog 2026.11.20); keeping the current list"
        );
        assert!(check_not_older("2026.11.20", "2026.11.20").is_ok(), "the same catalog again is fine");
        assert!(check_not_older("2026.12.01", "2026.11.20").is_ok());
        assert!(check_not_older("2026.12.1", "2026.9.30").is_ok());
        assert!(check_not_older("soon", "2026.11.20").is_err());

        // A download older than the built-in list (e.g. after an upgrade) isn't used.
        let built_in = Catalog { version: "2026.11.20".into(), flaws: vec![] };
        let old = Catalog { version: "2026.9.30".into(), ..Default::default() };
        let new = Catalog { version: "2026.12.01".into(), ..Default::default() };
        assert_eq!(choose(built_in.clone(), Some(old)).version, "2026.11.20");
        assert_eq!(choose(built_in.clone(), Some(new)).version, "2026.12.01");
        assert_eq!(choose(built_in.clone(), Some(built_in.clone())).version, "2026.11.20");
        let junk = Catalog { version: "junk".into(), ..Default::default() };
        assert_eq!(choose(built_in.clone(), Some(junk)).version, "2026.11.20");
        assert_eq!(choose(built_in, None).version, "2026.11.20");
    }

    #[test]
    fn model_names_match_whole_and_not_across_texts() {
        for yes in ["AC9", "Tenda AC-9", "TendaAC9", "AC9 V3.0", "router (AC9)"] {
            assert!(has_model(yes, "AC9"), "{yes}");
        }
        for no in ["AC95", "MAC9", "tenda-mac9f3", "A C 95", ""] {
            assert!(!has_model(no, "AC9"), "{no}");
        }
        let c = from_kev(KEV).unwrap();
        let mut d = device("Shenzhen Tenda Technology", Some("AC1206"), DeviceKind::Router);
        d.hostname = Some("ac9".into());
        assert!(findings_with(&d, &c).is_empty(), "people choose hostnames");
    }

    #[test]
    fn a_new_flaw_is_a_new_warning() {
        let mut c = from_kev(KEV).unwrap();
        let d = device("Shenzhen Tenda Technology", Some("AC15"), DeviceKind::Router);
        let before = findings_with(&d, &c)[0].id.clone();
        assert_eq!(findings_with(&d, &c)[0].id, before, "stable");
        assert_eq!(old_id(&before).unwrap(), format!("flaw:{}", d.id));
        let mut another = c.flaws.iter().find(|f| f.cve == "CVE-2020-10987").unwrap().clone();
        another.cve = "CVE-2026-1".into();
        c.flaws.push(another);
        assert_ne!(findings_with(&d, &c)[0].id, before);
    }
}
