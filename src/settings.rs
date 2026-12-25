//! Preferences shared by the dashboard, the background service and the CLI.

use std::path::Path;

use anyhow::Result;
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
    /// Let paired phones on the local network open the dashboard.
    pub phone_access: bool,
    /// The network phone access was turned on for: it pauses on any other
    /// network (a café, a hotel), so the dashboard isn't offered there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone_network: Option<String>,
    /// Ask GitHub once a day whether a newer NattoWok is out.
    pub update_check: bool,
    /// How long room checks are kept, in hours. They name the places you
    /// stayed, so they're deleted automatically; 0 keeps none on disk.
    pub room_keep_hours: u32,
    /// Scans in a row a device must miss before it's called offline and a
    /// "went offline" alert is sent (phones and watches get two more, since
    /// they sleep). 0 means the default.
    pub offline_after_misses: u32,
    /// Forget devices that haven't been seen for this many days and that
    /// nobody named or wrote anything about. 0 keeps them for good.
    pub forget_after_days: u32,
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
            phone_network: None,
            update_check: false,
            room_keep_hours: ROOM_KEEP_HOURS,
            offline_after_misses: 2,
            forget_after_days: 0,
        }
    }
}

impl Settings {
    /// When a device that stopped answering counts as offline.
    pub fn presence_policy(&self) -> crate::store::PresencePolicy {
        crate::store::PresencePolicy {
            forget_after_days: self.forget_after_days,
            ..crate::store::PresencePolicy::with_misses(self.offline_after_misses)
        }
    }

    fn path(root: &Path) -> std::path::PathBuf {
        root.join("settings.json")
    }

    pub fn path_in(root: &Path) -> std::path::PathBuf {
        Self::path(root)
    }

    /// Loads the settings. A corrupted file is moved aside (so its alert
    /// tokens aren't lost to a save of the defaults) and defaults are used.
    pub fn load(root: &Path) -> Settings {
        crate::files::read_json_or_default(&Self::path(root))
    }

    /// Created private from the start: it can hold alert tokens. Prefer
    /// [`Settings::update`], which can't lose a change made elsewhere.
    pub fn save(&self, root: &Path) -> Result<()> {
        crate::files::write_json(&Self::path(root), self)
    }

    /// Loads, changes and saves the settings while holding the data-folder
    /// lock, so changes from the dashboard and the command line can't
    /// overwrite each other. Returns the saved settings.
    pub fn update<R>(root: &Path, change: impl FnOnce(&mut Settings) -> R) -> Result<(Settings, R)> {
        let _lock = crate::files::lock(root)?;
        // A settings file that exists but can't be opened isn't replaced.
        let mut s: Settings = crate::files::read_json(&Self::path(root))?.unwrap_or_default();
        let result = change(&mut s);
        s.save(root)?;
        Ok((s, result))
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
