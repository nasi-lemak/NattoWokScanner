//! Tells you when a newer NattoWok is out.
//!
//! Off until you turn it on (or press "Check now"). A check is one request to
//! GitHub asking where the latest release lives; it says nothing about your
//! network. With the setting on, the dashboard or background service checks
//! at most once a day.

use std::path::{Path, PathBuf};

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Where releases are published.
pub const RELEASES: &str = "https://github.com/nasi-lemak/NattoWokScanner/releases";

/// How often the automatic check runs.
pub const EVERY: chrono::Duration = chrono::Duration::hours(24);

/// The outcome of the last check, kept in the data folder so the dashboard,
/// the background service and the CLI share it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Status {
    pub checked_at: DateTime<Utc>,
    /// The newest published version, e.g. "0.2.0"; none before the first release.
    pub latest: Option<String>,
    /// Whether `latest` is newer than this copy.
    pub newer: bool,
    /// The page to download it from.
    pub url: String,
    /// The newest version a notification was already sent for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notified: Option<String>,
}

fn path(root: &Path) -> PathBuf {
    root.join("update-check.json")
}

pub fn load(root: &Path) -> Option<Status> {
    std::fs::read_to_string(path(root)).ok().and_then(|t| serde_json::from_str(&t).ok())
}

pub fn save(root: &Path, status: &Status) -> Result<()> {
    std::fs::create_dir_all(root)?;
    std::fs::write(path(root), serde_json::to_vec_pretty(status)?)?;
    Ok(())
}

/// Whether an automatic check is due.
pub fn due(last: Option<&Status>, now: DateTime<Utc>) -> bool {
    last.is_none_or(|s| now - s.checked_at >= EVERY || s.checked_at > now)
}

/// "v1.2.3", "1.2" or "1.2.3-beta" as numbers; pre-release labels are ignored.
pub fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let core = v.trim().trim_start_matches(['v', 'V']).split(['-', '+']).next()?;
    let mut parts = core.split('.').map(|p| p.parse::<u64>());
    let major = parts.next()?.ok()?;
    let minor = parts.next().unwrap_or(Ok(0)).ok()?;
    let patch = parts.next().unwrap_or(Ok(0)).ok()?;
    Some((major, minor, patch))
}

pub fn is_newer(latest: &str, current: &str) -> bool {
    matches!((parse_version(latest), parse_version(current)), (Some(l), Some(c)) if l > c)
}

/// The version from where `/releases/latest` points, e.g.
/// `https://github.com/o/r/releases/tag/v0.2.0` gives "0.2.0".
pub fn version_from_location(location: &str) -> Option<String> {
    let tag = location.split("/releases/tag/").nth(1)?.split(['?', '#', '/']).next()?;
    parse_version(tag)?;
    Some(tag.trim_start_matches(['v', 'V']).to_string())
}

/// Builds the status for a check that found `latest` (none: nothing published).
pub fn status_for(latest: Option<String>, previous: Option<&Status>, now: DateTime<Utc>) -> Status {
    let current = env!("CARGO_PKG_VERSION");
    let newer = latest.as_deref().is_some_and(|l| is_newer(l, current));
    let url = match (&latest, newer) {
        (Some(v), true) => format!("{RELEASES}/tag/v{v}"),
        _ => RELEASES.to_string(),
    };
    Status { checked_at: now, latest, newer, url, notified: previous.and_then(|p| p.notified.clone()) }
}

/// Asks GitHub for the latest release and saves the answer.
#[cfg(feature = "tls")]
pub async fn check(root: &Path) -> Result<Status> {
    let location = crate::fetch::redirect_location(&format!("{RELEASES}/latest")).await?;
    let latest = location.as_deref().and_then(version_from_location);
    let status = status_for(latest, load(root).as_ref(), Utc::now());
    save(root, &status)?;
    Ok(status)
}

/// A one-line summary for people, e.g. for the CLI.
pub fn describe(status: &Status) -> String {
    let current = env!("CARGO_PKG_VERSION");
    match (&status.latest, status.newer) {
        (Some(v), true) => format!("NattoWok {v} is out (you have {current}). Download it from {}", status.url),
        (Some(_), false) => format!("You have the latest NattoWok ({current})."),
        (None, _) => format!("No releases are published yet; you have {current}."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_versions() {
        assert_eq!(parse_version("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_version("0.2"), Some((0, 2, 0)));
        assert_eq!(parse_version("1.0.0-beta.1"), Some((1, 0, 0)));
        assert_eq!(parse_version("latest"), None);
        assert!(is_newer("0.2.0", "0.1.0"));
        assert!(is_newer("v0.10.0", "0.9.9"));
        assert!(!is_newer("0.1.0", "0.1.0"));
        assert!(!is_newer("0.0.9", "0.1.0"));
        assert!(!is_newer("garbage", "0.1.0"));
    }

    #[test]
    fn reads_the_release_redirect() {
        assert_eq!(
            version_from_location("https://github.com/nasi-lemak/NattoWokScanner/releases/tag/v0.2.0").as_deref(),
            Some("0.2.0")
        );
        assert_eq!(version_from_location("/nasi-lemak/NattoWokScanner/releases/tag/1.4").as_deref(), Some("1.4"));
        // No release yet: GitHub points back at the release list.
        assert_eq!(version_from_location("https://github.com/nasi-lemak/NattoWokScanner/releases"), None);
        assert_eq!(version_from_location("https://github.com/o/r/releases/tag/nightly"), None);
    }

    #[test]
    fn status_links_to_the_new_release_and_keeps_what_was_notified() {
        let now = Utc::now();
        let old = Status {
            checked_at: now - chrono::Duration::days(2),
            latest: Some("99.0.0".into()),
            newer: true,
            url: String::new(),
            notified: Some("99.0.0".into()),
        };
        let s = status_for(Some("99.1.0".into()), Some(&old), now);
        assert!(s.newer);
        assert!(s.url.ends_with("/releases/tag/v99.1.0"));
        assert_eq!(s.notified.as_deref(), Some("99.0.0"));
        let none = status_for(None, None, now);
        assert!(!none.newer);
        assert_eq!(none.url, RELEASES);
        assert!(due(Some(&old), now));
        assert!(!due(Some(&s), now));
        assert!(due(None, now));
    }
}
