//! Preferences shared by the dashboard, the background service and the CLI.

use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Settings {
    /// Scan automatically this often while the dashboard (or background
    /// service) is running. 0 turns it off.
    pub auto_scan_minutes: u32,
    /// Desktop notifications for new devices and security issues found by
    /// automatic scans.
    pub notifications: bool,
    /// Phone alerts for the same events (contains tokens, so the file is
    /// readable only by its owner).
    pub alerts: Vec<crate::alerts::AlertTarget>,
    /// Check the internet connection once a minute and log outages.
    pub outage_log: bool,
    /// The internet plan's advertised speeds, to compare test results with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_down_mbps: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_up_mbps: Option<f64>,
    /// Scheduled speed tests per day (0, 1, 2 or 4), only on the network
    /// they were turned on for, so a phone hotspot isn't used up.
    pub speed_tests_per_day: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed_test_network: Option<String>,
    /// Let devices on the local network open the dashboard with `phone_key`.
    pub phone_access: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone_key: Option<String>,
    /// Ask GitHub once a day whether a newer NattoWok is out.
    pub update_check: bool,
    /// How long room checks are kept, in hours. They name the places you
    /// stayed, so they're deleted automatically; 0 keeps none on disk.
    pub room_keep_hours: u32,
    /// Scans in a row a device must miss before it's called offline and a
    /// "went offline" alert is sent (phones and watches get two more, since
    /// they sleep). 0 means the default.
    pub offline_after_misses: u32,
}

/// Room checks are kept for three days unless changed.
pub const ROOM_KEEP_HOURS: u32 = 72;

impl Default for Settings {
    fn default() -> Self {
        Settings {
            auto_scan_minutes: 0,
            notifications: false,
            alerts: Vec::new(),
            outage_log: false,
            plan_down_mbps: None,
            plan_up_mbps: None,
            speed_tests_per_day: 0,
            speed_test_network: None,
            phone_access: false,
            phone_key: None,
            update_check: false,
            room_keep_hours: ROOM_KEEP_HOURS,
            offline_after_misses: 2,
        }
    }
}

impl Settings {
    /// When a device that stopped answering counts as offline.
    pub fn presence_policy(&self) -> crate::store::PresencePolicy {
        crate::store::PresencePolicy::with_misses(self.offline_after_misses)
    }

    fn path(root: &Path) -> std::path::PathBuf {
        root.join("settings.json")
    }

    pub fn path_in(root: &Path) -> std::path::PathBuf {
        Self::path(root)
    }

    pub fn load(root: &Path) -> Settings {
        std::fs::read_to_string(Self::path(root)).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }

    pub fn save(&self, root: &Path) -> Result<()> {
        std::fs::create_dir_all(root).with_context(|| format!("couldn't create {}", root.display()))?;
        let path = Self::path(root);
        let tmp = path.with_extension("json.tmp");
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        // Created private from the start: it can hold alert tokens.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        std::io::Write::write_all(&mut opts.open(&tmp)?, &serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_and_defaults() {
        let dir = std::env::temp_dir().join(format!("nattowok-settings-{}", std::process::id()));
        assert_eq!(Settings::load(&dir), Settings::default());
        let s = Settings { auto_scan_minutes: 15, notifications: true, ..Default::default() };
        s.save(&dir).unwrap();
        assert_eq!(Settings::load(&dir), s);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("settings.json")).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
