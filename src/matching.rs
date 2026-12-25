//! Recognises a device that came back under a new hardware address.
//!
//! Phones and laptops can rotate their private Wi-Fi address, and a device
//! moved to a new network adapter or dock gets a new one too. Without help,
//! it would come back as a stranger and lose the name it was given.

use crate::model::{Device, DeviceKind};

/// Suggest "is this the same as …?" at or above this score.
pub const SUGGEST: u32 = 35;
/// Carry the name over without asking at or above this score (only for
/// private addresses, and only when the device's own name matches too).
pub const AUTO: u32 = 75;

/// Default names shared by thousands of devices; matching on them proves nothing.
const GENERIC: &[&str] = &[
    "iphone",
    "ipad",
    "android",
    "localhost",
    "galaxy",
    "pixel",
    "macbook",
    "macbookpro",
    "macbookair",
    "imac",
    "macmini",
    "espressif",
    "esp32",
    "esp8266",
    "raspberrypi",
    "ubuntu",
    "debian",
    "linux",
    "windows",
    "desktop",
    "laptop",
    "unknown",
    "chromecast",
    "printer",
    "camera",
    "privatedevice",
    "yourrouter",
    "thiscomputer",
];

fn norm(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect()
}

/// Product names phones and laptops call themselves out of the box, often
/// followed by a model number ("Galaxy-A54-5G", "iPhone15ProMax").
const PRODUCT_PREFIXES: &[&str] =
    &["iphone", "ipad", "galaxy", "pixel", "macbook", "android", "redmi", "oneplus", "oppo", "vivo", "huawei"];

fn distinctive(s: &str) -> bool {
    let n = norm(s);
    n.len() >= 4 && !GENERIC.contains(&n.as_str()) && !n.chars().all(|c| c.is_ascii_digit())
}

/// A factory default name with a model number: many devices share it.
fn default_model_name(n: &str) -> bool {
    PRODUCT_PREFIXES
        .iter()
        .any(|p| n.strip_prefix(p).is_some_and(|rest| rest.len() <= 8 && rest.chars().any(|c| c.is_ascii_digit())))
}

/// How much a shared name says: `Strong` for a name someone chose, `Weak`
/// for a factory default with a model number, nothing for generic names or
/// names made from the device's address (`PC-192-168-1-23`), which belong to
/// whoever holds that address.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum NameStrength {
    Strong,
    Weak,
}

fn same_name(a: Option<&str>, b: Option<&str>, addresses: &[String]) -> Option<(String, NameStrength)> {
    let (a, b) = (a?, b?);
    let n = norm(a);
    if !distinctive(a) || n != norm(b) || addresses.iter().any(|ip| n.contains(ip.as_str())) {
        return None;
    }
    Some((a.to_string(), if default_model_name(&n) { NameStrength::Weak } else { NameStrength::Strong }))
}

/// Names a device announces about itself (Bonjour instances, UPnP name).
fn announced_names(d: &Device) -> Vec<String> {
    d.advertised
        .iter()
        .filter_map(|a| a.instance.clone())
        .chain(d.upnp.as_ref().and_then(|u| u.friendly_name.clone()))
        .filter(|n| distinctive(n))
        .collect()
}

/// How alike two devices are, and why.
#[derive(Clone, Debug, Default)]
pub struct Similarity {
    pub score: u32,
    /// Part of the score comes from a name someone gave the device, the
    /// most telling signal (but still only what the device says about itself).
    pub by_name: bool,
    /// Independent signs besides the name: the same model, the same set of
    /// open ports, or two different names that both match.
    pub corroborated: bool,
    pub reasons: Vec<String>,
}

pub fn similarity(new: &Device, old: &Device) -> Similarity {
    let mut reasons = Vec::new();
    // Names built from either device's address prove nothing.
    let addresses: Vec<String> = [new.ip, old.ip].iter().map(|ip| norm(&ip.to_string())).collect();
    let mut name_score = 0;
    let mut strong_names = 0;
    let mut add_name = |found: Option<(String, NameStrength)>, strong: u32, what: &str| {
        if let Some((n, strength)) = found {
            if strength == NameStrength::Strong {
                name_score += strong;
                strong_names += 1;
            } else {
                name_score += 20;
            }
            reasons.push(format!("{what} (\"{n}\")"));
        }
    };
    add_name(same_name(new.hostname.as_deref(), old.hostname.as_deref(), &addresses), 50, "Same network name");
    add_name(same_name(new.netbios_name.as_deref(), old.netbios_name.as_deref(), &addresses), 50, "Same Windows name");
    let old_announced: Vec<String> = announced_names(old).iter().map(|n| norm(n)).collect();
    let announced = announced_names(new).into_iter().find(|n| old_announced.contains(&norm(n)));
    add_name(announced.and_then(|n| same_name(Some(&n), Some(&n), &addresses)), 40, "Announces the same name");
    let name_score = name_score.min(60);
    let mut score = name_score;
    let mut corroborated = strong_names >= 2;

    if let (Some(a), Some(b)) = (&new.model, &old.model)
        && norm(a) == norm(b)
    {
        score += 15;
        corroborated = true;
        reasons.push(format!("Same model ({a})"));
    }
    if new.kind == old.kind && new.kind != DeviceKind::Unknown {
        score += 10;
        reasons.push(format!("Same type ({})", new.kind.label()));
    }
    if let (Some(a), Some(b)) = (&new.vendor, &old.vendor)
        && a == b
    {
        score += 10;
        reasons.push(format!("Same manufacturer ({a})"));
    }
    let ports = |d: &Device| d.open_ports.iter().map(|p| p.port).collect::<Vec<_>>();
    if !new.open_ports.is_empty() && ports(new) == ports(old) {
        score += 15;
        corroborated = true;
        reasons.push("Same open ports".to_string());
    }
    if new.private_mac && old.private_mac {
        score += 5;
        reasons.push("Both use a private Wi-Fi address".to_string());
    }
    if new.ip == old.ip {
        score += 15;
        reasons.push(format!("Same IP address ({})", new.ip));
    }
    Similarity { score, by_name: strong_names > 0, corroborated, reasons }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::OpenPort;
    use std::net::Ipv4Addr;

    fn phone(ip: u8, mac: &str, host: &str) -> Device {
        let mut d = Device::new(Ipv4Addr::new(192, 168, 1, ip), Some(mac.into()));
        d.private_mac = true;
        d.kind = DeviceKind::Phone;
        d.model = Some("iPhone".into());
        d.hostname = Some(host.into());
        d.open_ports.push(OpenPort { port: 62078, service: String::new(), banner: None });
        d
    }

    #[test]
    fn rotated_private_address_is_a_strong_match() {
        let s =
            similarity(&phone(23, "DA:00:00:00:00:02", "Kims-iPhone"), &phone(23, "DA:00:00:00:00:01", "Kims-iPhone"));
        assert!(s.score >= AUTO, "score {}", s.score);
        assert!(s.by_name && s.corroborated);
        assert!(s.reasons.iter().any(|r| r.contains("Kims-iPhone")));
    }

    #[test]
    fn a_name_alone_is_not_corroboration() {
        let mut a = phone(23, "DA:00:00:00:00:02", "Kims-iPhone");
        let mut b = phone(23, "DA:00:00:00:00:01", "Kims-iPhone");
        for d in [&mut a, &mut b] {
            d.model = None;
            d.open_ports.clear();
        }
        let s = similarity(&a, &b);
        assert!(s.by_name);
        assert!(!s.corroborated);
    }

    #[test]
    fn generic_names_prove_nothing() {
        let s = similarity(&phone(23, "DA:00:00:00:00:02", "iPhone"), &phone(40, "DA:00:00:00:00:01", "iPhone"));
        assert!(!s.by_name);
        assert!(s.score < AUTO);
    }

    #[test]
    fn default_model_names_and_address_names_are_weak() {
        for (a, b) in [("Galaxy-A54-5G", "Galaxy-A54-5G"), ("iPhone15ProMax", "iPhone15ProMax")] {
            let s = similarity(&phone(23, "DA:00:00:00:00:02", a), &phone(40, "DA:00:00:00:00:01", b));
            assert!(!s.by_name, "{a}");
            assert!(s.score < AUTO, "{a}: {}", s.score);
        }
        // A router-made name from the address belongs to whoever holds the lease.
        let s = similarity(
            &phone(23, "DA:00:00:00:00:02", "PC-192-168-1-23"),
            &phone(23, "DA:00:00:00:00:01", "PC-192-168-1-23"),
        );
        assert!(!s.by_name);
        assert!(!s.reasons.iter().any(|r| r.contains("PC-192")));
        // A name someone chose still counts, even with a product word in it.
        assert!(
            similarity(
                &phone(23, "DA:00:00:00:00:02", "iPhone-de-Ana"),
                &phone(40, "DA:00:00:00:00:01", "iPhone-de-Ana")
            )
            .by_name
        );
    }

    #[test]
    fn different_devices_score_low() {
        let a = Device::new(Ipv4Addr::new(192, 168, 1, 5), Some("00:11:22:33:44:55".into()));
        let mut b = Device::new(Ipv4Addr::new(192, 168, 1, 9), Some("66:11:22:33:44:55".into()));
        b.hostname = Some("printer-upstairs".into());
        assert!(similarity(&a, &b).score < SUGGEST);
    }
}
