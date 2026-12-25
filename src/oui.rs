//! MAC address helpers and the IEEE vendor registry: a copy is built in, and
//! `nattowok update-vendors` can fetch a newer one into the data folder.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, SystemTime};

use flate2::read::GzDecoder;
use flate2::{Compression, GzBuilder};

static OUI_GZ: &[u8] = include_bytes!("../data/oui.tsv.gz");
static OVERRIDE_DIR: OnceLock<PathBuf> = OnceLock::new();

/// File name of a downloaded vendor list inside the data folder.
pub const UPDATED_FILE: &str = "oui.tsv.gz";

/// Use a downloaded vendor list from `data_dir` if there is one. Call before
/// the first lookup.
pub fn init(data_dir: &Path) {
    let _ = OVERRIDE_DIR.set(data_dir.to_path_buf());
}

/// When the built-in table was made, for tables from before `encode_table`
/// recorded it: the day `data/oui.tsv.gz` was generated and added to the
/// project (its gzip header has no date). Rebuilt tables carry their own.
const BUILT_IN_MADE: &str = "2026-10-10";

/// When a gzipped list was made, if its header says (bytes 4-7, Unix time;
/// 0 means not recorded).
fn made(gz: &[u8]) -> Option<SystemTime> {
    let header: [u8; 8] = gz.get(..8)?.try_into().ok()?;
    let secs = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    (header[..2] == [0x1f, 0x8b] && secs != 0).then(|| SystemTime::UNIX_EPOCH + Duration::from_secs(u64::from(secs)))
}

fn decode(gz: &[u8]) -> Option<HashMap<u32, String>> {
    let mut text = String::new();
    GzDecoder::new(gz).read_to_string(&mut text).ok()?;
    let table: HashMap<u32, String> = text
        .lines()
        .filter_map(|line| {
            let (prefix, name) = line.split_once('\t')?;
            Some((u32::from_str_radix(prefix, 16).ok()?, name.to_string()))
        })
        .collect();
    (!table.is_empty()).then_some(table)
}

type Table = (HashMap<u32, String>, String);

/// The loaded table, and the modification time of the downloaded file it
/// came from. Replaced when the file changes, so a running dashboard picks
/// up `update-vendors`; lookups hold an `Arc`, so the old table is freed.
static TABLE: RwLock<Option<(Arc<Table>, Option<SystemTime>)>> = RwLock::new(None);

fn downloaded_mtime() -> Option<SystemTime> {
    let dir = OVERRIDE_DIR.get()?;
    std::fs::metadata(dir.join(UPDATED_FILE)).and_then(|m| m.modified()).ok()
}

/// The vendor table and where it came from.
fn loaded() -> Arc<Table> {
    if let Some((t, _)) = &*TABLE.read().unwrap() {
        return Arc::clone(t);
    }
    let mut w = TABLE.write().unwrap();
    if let Some((t, _)) = &*w {
        return Arc::clone(t);
    }
    let t = Arc::new(load_table());
    *w = Some((Arc::clone(&t), downloaded_mtime()));
    t
}

/// Re-reads the list if a newer download has been saved since it was loaded.
pub fn refresh() {
    let now = downloaded_mtime();
    let stale = TABLE.read().unwrap().as_ref().is_some_and(|(_, loaded)| *loaded != now);
    if stale {
        let t = Arc::new(load_table());
        *TABLE.write().unwrap() = Some((t, now));
    }
}

/// Whether to use a downloaded table rather than the built-in one: not when
/// the built-in table is newer (NattoWok was upgraded since the download), or
/// when it isn't known when the download was made.
fn prefer_download(downloaded: Option<SystemTime>, built_in: SystemTime) -> bool {
    downloaded.is_some_and(|d| d >= built_in)
}

fn built_in_made(header: Option<SystemTime>) -> SystemTime {
    header.unwrap_or_else(|| {
        let day = chrono::NaiveDate::parse_from_str(BUILT_IN_MADE, "%Y-%m-%d").expect("valid date");
        day.and_time(chrono::NaiveTime::MIN).and_utc().into()
    })
}

fn load_table() -> Table {
    if let Some(dir) = OVERRIDE_DIR.get() {
        let path = dir.join(UPDATED_FILE);
        if let Ok(gz) = std::fs::read(&path) {
            // Downloads from before the date was recorded: the file's own time.
            let when = made(&gz).or_else(|| std::fs::metadata(&path).and_then(|m| m.modified()).ok());
            if prefer_download(when, built_in_made(made(OUI_GZ)))
                && let Some(table) = decode(&gz)
            {
                let day = when
                    .map(|t| chrono::DateTime::<chrono::Utc>::from(t).format("%Y-%m-%d").to_string())
                    .unwrap_or_default();
                return (table, format!("downloaded {day}"));
            }
        }
    }
    (decode(OUI_GZ).unwrap_or_default(), "built in".to_string())
}

/// Downloads the IEEE registry into the data folder and starts using it.
/// Returns a one-line summary.
#[cfg(feature = "tls")]
pub async fn download(data_dir: &Path) -> anyhow::Result<String> {
    let before = source();
    let csv = crate::fetch::get("https://standards-oui.ieee.org/oui/oui.csv", 20_000_000).await?;
    let rows = parse_ieee_csv(&String::from_utf8_lossy(&csv));
    // A partial or garbled download must never replace a good list.
    anyhow::ensure!(
        rows.len() > 20_000,
        "the download looks incomplete ({} vendors); keeping the current list",
        rows.len()
    );
    crate::files::write_private(&data_dir.join(UPDATED_FILE), &encode_table(&rows)?)?;
    refresh();
    Ok(format!("{} manufacturers (was: {before})", rows.len()))
}

/// "built in, 40316 vendors" / "downloaded 2026-10-11, 40400 vendors".
pub fn source() -> String {
    let table = loaded();
    let (t, origin) = &*table;
    format!("{origin}, {} vendors", t.len())
}

fn split_csv(line: &str) -> Vec<String> {
    let mut fields = vec![String::new()];
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                fields.last_mut().expect("non-empty").push('"');
            }
            '"' => quoted = !quoted,
            ',' if !quoted => fields.push(String::new()),
            _ => fields.last_mut().expect("non-empty").push(c),
        }
    }
    fields
}

/// Strips legal-entity noise so people see "Apple" rather than "Apple, Inc.".
pub fn tidy_vendor(name: &str) -> String {
    const SUFFIXES: &[&str] = &[
        "co., ltd.",
        "co.,ltd.",
        "co., ltd",
        "co.,ltd",
        "co. ltd.",
        "co ltd",
        "corporation",
        "corp.",
        "corp",
        "incorporated",
        "inc.",
        "inc",
        "limited",
        "ltd.",
        "ltd",
        "llc",
        "l.l.c.",
        "gmbh",
        "s.a.",
        "s.p.a.",
        "b.v.",
        "pty",
        "a/s",
        "ab",
        "oy",
        "sas",
        "s.r.l.",
        "srl",
        "technology",
        "technologies",
        "electronics",
        "co.",
        "co",
    ];
    let mut s = name.split_whitespace().collect::<Vec<_>>().join(" ");
    loop {
        let trimmed = s.trim_end_matches([',', ' ', '.']).to_string();
        let lower = trimmed.to_ascii_lowercase();
        let Some(suffix) = SUFFIXES.iter().find(|suf| {
            lower.ends_with(*suf) && lower.len() > suf.len() + 2 && {
                let boundary = lower.as_bytes()[lower.len() - suf.len() - 1];
                boundary == b' ' || boundary == b','
            }
        }) else {
            return trimmed;
        };
        s = trimmed[..trimmed.len() - suffix.len()].to_string();
    }
}

/// Turns the IEEE MA-L registry CSV into sorted `(prefix, vendor)` rows.
pub fn parse_ieee_csv(text: &str) -> Vec<(String, String)> {
    let mut rows: Vec<(String, String)> = text
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields = split_csv(line);
            let prefix = fields.get(1)?.trim().to_ascii_uppercase();
            let name = tidy_vendor(fields.get(2)?);
            (prefix.len() == 6 && prefix.chars().all(|c| c.is_ascii_hexdigit()) && !name.is_empty())
                .then_some((prefix, name))
        })
        .collect();
    rows.sort();
    rows.dedup_by(|a, b| a.0 == b.0);
    rows
}

/// The compact gzipped form the table is stored in. The gzip header records
/// when it was made, so a download can be compared with the built-in table.
pub fn encode_table(rows: &[(String, String)]) -> std::io::Result<Vec<u8>> {
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let mut out = GzBuilder::new().mtime(u32::try_from(now).unwrap_or(0)).write(Vec::new(), Compression::best());
    for (prefix, name) in rows {
        writeln!(out, "{prefix}\t{name}")?;
    }
    out.finish()
}

/// Parses the many spellings of a MAC address (`aa:bb:..`, `AA-BB-..`,
/// `aabb.ccdd.eeff`, and macOS's zero-stripped `a:b:c:..`) into canonical
/// upper-case colon form. Returns `None` for all-zero, broadcast or malformed
/// addresses.
pub fn normalize(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let octets: Vec<u8> = if raw.contains(':') || raw.contains('-') {
        let parts: Vec<&str> = raw.split([':', '-']).collect();
        if parts.len() != 6 {
            return None;
        }
        parts
            .iter()
            .map(|p| if p.is_empty() || p.len() > 2 { None } else { u8::from_str_radix(p, 16).ok() })
            .collect::<Option<_>>()?
    } else {
        let hex: String = raw.chars().filter(|c| *c != '.').collect();
        if hex.len() != 12 {
            return None;
        }
        (0..6).map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()).collect::<Option<_>>()?
    };
    if octets.iter().all(|b| *b == 0) || octets.iter().all(|b| *b == 0xff) {
        return None;
    }
    Some(octets.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"))
}

pub fn octets(mac: &str) -> Option<[u8; 6]> {
    let canon = normalize(mac)?;
    let mut out = [0u8; 6];
    for (i, part) in canon.split(':').enumerate() {
        out[i] = u8::from_str_radix(part, 16).ok()?;
    }
    Some(out)
}

/// Locally administered addresses are not tied to a manufacturer. On a home
/// network that almost always means a phone, tablet or laptop using a private
/// ("randomized") Wi-Fi address.
pub fn is_locally_administered(mac: &str) -> bool {
    octets(mac).is_some_and(|o| o[0] & 0x02 != 0)
}

pub fn is_multicast(mac: &str) -> bool {
    octets(mac).is_some_and(|o| o[0] & 0x01 != 0)
}

/// Vendor that registered this MAC's prefix, if it is a globally unique one.
pub fn vendor(mac: &str) -> Option<String> {
    let o = octets(mac)?;
    if o[0] & 0x03 != 0 {
        return None;
    }
    let key = (u32::from(o[0]) << 16) | (u32::from(o[1]) << 8) | u32::from(o[2]);
    loaded().0.get(&key).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_common_formats() {
        assert_eq!(normalize("aa:bb:cc:dd:ee:ff").as_deref(), Some("AA:BB:CC:DD:EE:FF"));
        assert_eq!(normalize("AA-BB-CC-DD-EE-0F").as_deref(), Some("AA:BB:CC:DD:EE:0F"));
        assert_eq!(normalize("0:11:2:33:4:55").as_deref(), Some("00:11:02:33:04:55"));
        assert_eq!(normalize("0011.2233.4455").as_deref(), Some("00:11:22:33:44:55"));
        assert_eq!(normalize("00:00:00:00:00:00"), None);
        assert_eq!(normalize("ff:ff:ff:ff:ff:ff"), None);
        assert_eq!(normalize("(incomplete)"), None);
        assert_eq!(normalize("aa:bb:cc:dd:ee"), None);
    }

    #[test]
    fn looks_up_vendors() {
        assert_eq!(vendor("B8:27:EB:12:34:56").as_deref(), Some("Raspberry Pi Foundation"));
        assert_eq!(vendor("00:0c:29:aa:bb:cc").as_deref(), Some("VMware"));
        assert_eq!(vendor("DA:A1:19:00:00:01"), None, "randomized MACs have no vendor");
    }

    #[test]
    fn converts_ieee_csv() {
        let csv = "Registry,Assignment,Organization Name,Organization Address\n\
                   MA-L,ACBC32,\"Apple, Inc.\",\"1 Infinite Loop Cupertino CA US 95014 \"\n\
                   MA-L,286fb9,\"Nokia Shanghai Bell Co., Ltd.\",somewhere\n\
                   MA-L,XYZ123,Broken,nowhere\n";
        let rows = parse_ieee_csv(csv);
        assert_eq!(rows, vec![("286FB9".into(), "Nokia Shanghai Bell".into()), ("ACBC32".into(), "Apple".into())]);
        let gz = encode_table(&rows).unwrap();
        let table = decode(&gz).unwrap();
        assert_eq!(table.get(&0xACBC32).map(String::as_str), Some("Apple"));
        let age = SystemTime::now().duration_since(made(&gz).expect("tables record when they were made")).unwrap();
        assert!(age < Duration::from_secs(60));
    }

    #[test]
    fn newer_built_in_table_wins_over_an_old_download() {
        let day = |d: &str| -> SystemTime {
            chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d").unwrap().and_time(chrono::NaiveTime::MIN).and_utc().into()
        };
        let built_in = day("2026-10-10");
        assert!(prefer_download(Some(day("2026-11-01")), built_in));
        assert!(prefer_download(Some(built_in), built_in));
        assert!(!prefer_download(Some(day("2026-03-01")), built_in), "downloaded before an upgrade");
        assert!(!prefer_download(None, built_in), "unknown age");

        // A table without a date in it falls back to the recorded one.
        let header = made(OUI_GZ);
        assert_eq!(built_in_made(header), header.unwrap_or(day(BUILT_IN_MADE)));
        assert_eq!(built_in_made(None), day(BUILT_IN_MADE));
        assert_eq!(built_in_made(Some(day("2027-01-02"))), day("2027-01-02"));
        assert_eq!(made(b"not gzip"), None);
        assert_eq!(made(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0]), None, "0 means no date");
        assert_eq!(made(&[0x1f, 0x8b, 8, 0, 0x80, 0x58, 0x44, 0x6a]), Some(day("2026-07-01")));
    }

    #[test]
    fn detects_private_addresses() {
        assert!(is_locally_administered("DA:A1:19:00:00:01"));
        assert!(is_locally_administered("02:00:00:00:00:01"));
        assert!(!is_locally_administered("B8:27:EB:12:34:56"));
        assert!(is_multicast("01:00:5E:00:00:FB"));
    }
}
