//! Backing up, restoring and deleting everything NattoWok remembers.
//!
//! A backup is one gzip-compressed JSON file. It holds the settings, every
//! network's devices, outages and coverage, and past speed tests. It leaves
//! out what shouldn't outlive the computer it's on: phone pairings (each
//! phone pairs again) and room checks (they name places you stayed and are
//! deleted on a schedule). Settings include alert targets, whose tokens let
//! anyone holding the file send you alerts, so it's written privately.
//!
//! Restoring reads and checks the whole file before changing anything.
//! Deleting only touches files NattoWok wrote, since `--data-dir` may point
//! at a folder that holds other things too.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const FORMAT: &str = "nattowok-backup";
const VERSION: u32 = 1;
/// Far more than years of history take; stops a tiny file that unpacks into
/// something enormous.
const MOST_BYTES: u64 = 512 * 1024 * 1024;

/// Files in the data folder that go into a backup.
const ROOT_FILES: &[&str] = &["settings.json", "speedtests.json", "last-network.json"];
/// The same for each network's own folder.
const NETWORK_FILES: &[&str] = &["inventory.json", "outages.json", "coverage.json"];
/// Written by NattoWok but not backed up.
const OTHER_FILES: &[&str] = &[
    "pairing.json",
    "room-checks.json",
    "room-check.json",
    "update-check.json",
    "dashboard.json",
    crate::oui::UPDATED_FILE,
    crate::flaws::UPDATED_FILE,
    "service.log",
];
const BEFORE_RESTORE: &str = "before-restore-";

#[derive(Serialize, Deserialize)]
pub struct Backup {
    format: String,
    version: u32,
    pub made: DateTime<Utc>,
    /// The NattoWok version that made it.
    pub by: String,
    /// Path inside the data folder (with `/`) and the file's contents.
    files: BTreeMap<String, Value>,
}

/// What a backup holds, for telling the person.
#[derive(Debug, PartialEq)]
pub struct Contents {
    pub networks: usize,
    pub devices: usize,
}

impl Backup {
    /// Collects everything under the data-folder lock, so it's consistent.
    pub fn collect(root: &Path) -> Result<Backup> {
        let _lock = crate::files::lock(root)?;
        Self::collect_locked(root)
    }

    fn collect_locked(root: &Path) -> Result<Backup> {
        let mut files = BTreeMap::new();
        let mut add = |name: String, path: PathBuf| -> Result<()> {
            match std::fs::read(&path) {
                Ok(bytes) => {
                    let value = serde_json::from_slice(&bytes)
                        .with_context(|| format!("{} is damaged, so nothing was backed up", path.display()))?;
                    files.insert(name, value);
                    Ok(())
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e).with_context(|| format!("couldn't read {}", path.display())),
            }
        };
        for name in ROOT_FILES {
            add(name.to_string(), root.join(name))?;
        }
        for dir in network_dirs(root)? {
            let key = dir.file_name().unwrap_or_default().to_string_lossy().into_owned();
            for name in NETWORK_FILES {
                add(format!("networks/{key}/{name}"), dir.join(name))?;
            }
        }
        Ok(Backup {
            format: FORMAT.into(),
            version: VERSION,
            made: Utc::now(),
            by: env!("CARGO_PKG_VERSION").into(),
            files,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    pub fn contents(&self) -> Contents {
        let inventories = self.files.iter().filter(|(k, _)| k.ends_with("/inventory.json"));
        let (mut networks, mut devices) = (0, 0);
        for (_, inv) in inventories {
            networks += 1;
            devices += inv["devices"].as_object().map_or(0, |d| d.len());
        }
        Contents { networks, devices }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&serde_json::to_vec(self)?)?;
        Ok(gz.finish()?)
    }

    /// Reads a backup and checks every file in it, so that restoring it
    /// can't fail halfway on something NattoWok wouldn't understand.
    pub fn from_bytes(bytes: &[u8]) -> Result<Backup> {
        let mut text = Vec::new();
        flate2::read::GzDecoder::new(bytes)
            .take(MOST_BYTES + 1)
            .read_to_end(&mut text)
            .context("this isn't a NattoWok backup, or it's damaged")?;
        ensure!(text.len() as u64 <= MOST_BYTES, "this file is too big to be a NattoWok backup");
        let head: Value = serde_json::from_slice(&text).context("this isn't a NattoWok backup, or it's damaged")?;
        ensure!(head["format"] == FORMAT, "this isn't a NattoWok backup");
        ensure!(
            head["version"].as_u64().is_some_and(|v| v <= u64::from(VERSION)),
            "this backup was made by a newer NattoWok; update NattoWok first"
        );
        let backup: Backup = serde_json::from_value(head).context("this backup is damaged")?;
        for (name, value) in &backup.files {
            check(name, value).with_context(|| format!("this backup can't be used: {name}"))?;
        }
        Ok(backup)
    }

    /// Replaces the data folder's contents with the backup. What was there
    /// is saved first; returns where, unless there was nothing.
    pub fn restore(&self, root: &Path) -> Result<Option<PathBuf>> {
        let _lock = crate::files::lock(root)?;
        let before = Self::collect_locked(root)?;
        let saved = if before.is_empty() {
            None
        } else {
            let name = format!("{BEFORE_RESTORE}{}.nattowok-backup", Utc::now().format("%Y%m%d-%H%M%S%3f"));
            let path = root.join(name);
            crate::files::write_private(&path, &before.to_bytes()?)?;
            Some(path)
        };
        for (name, value) in &self.files {
            crate::files::write_private(&root.join(name), &serde_json::to_vec_pretty(value)?)?;
        }
        for name in before.files.keys().filter(|n| !self.files.contains_key(*n)) {
            remove(&root.join(name))?;
        }
        Ok(saved)
    }
}

/// Whether `name` is a file a backup may hold and `value` something
/// NattoWok can read as that file.
fn check(name: &str, value: &Value) -> Result<()> {
    fn reads_as<T: DeserializeOwned>(value: &Value) -> Result<()> {
        T::deserialize(value)?;
        Ok(())
    }
    match name.split('/').collect::<Vec<_>>()[..] {
        ["settings.json"] => reads_as::<crate::settings::Settings>(value),
        #[cfg(feature = "tls")]
        ["speedtests.json"] => reads_as::<Vec<crate::speedtest::SpeedResult>>(value),
        // This build has no speed test, but keeps the results for one that does.
        #[cfg(not(feature = "tls"))]
        ["speedtests.json"] => reads_as::<Vec<Value>>(value),
        ["last-network.json"] => reads_as::<crate::store::LastNetwork>(value),
        ["networks", key, file] => {
            // Keys are made by `Workspace::key_for`; anything else could
            // point outside the data folder.
            ensure!(
                !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "unexpected network name"
            );
            match file {
                "inventory.json" => reads_as::<crate::store::Inventory>(value),
                "outages.json" => reads_as::<crate::outages::Log>(value),
                "coverage.json" => reads_as::<crate::coverage::Survey>(value),
                _ => bail!("unexpected file"),
            }
        }
        _ => bail!("unexpected file"),
    }
}

fn network_dirs(root: &Path) -> Result<Vec<PathBuf>> {
    let dir = root.join("networks");
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("couldn't read {}", dir.display())),
    };
    let mut dirs = Vec::new();
    for entry in entries {
        let entry = entry?;
        // Not a link to a folder somewhere else.
        if entry.file_type()?.is_dir() {
            dirs.push(entry.path());
        }
    }
    dirs.sort();
    Ok(dirs)
}

fn remove(path: &Path) -> Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("couldn't delete {}", path.display())),
    }
}

/// Whether `file` is one of `names`, a damaged copy of one that was set
/// aside, or what's left of an interrupted write.
fn ours(file: &str, names: &[&[&str]]) -> bool {
    names.iter().copied().flatten().any(|name| {
        let stem = name.rsplit_once('.').map_or(*name, |(s, _)| s);
        file == *name
            || file.strip_prefix(name).is_some_and(|rest| rest.starts_with(".corrupt-"))
            || file.strip_prefix(stem).is_some_and(|rest| rest.starts_with(".tmp-"))
    })
}

fn erase_in(dir: &Path, is_ours: impl Fn(&str) -> bool) -> Result<usize> {
    let mut n = 0;
    for entry in std::fs::read_dir(dir).with_context(|| format!("couldn't read {}", dir.display()))? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() && is_ours(&entry.file_name().to_string_lossy()) {
            n += usize::from(remove(&entry.path())?);
        }
    }
    Ok(n)
}

/// Deletes everything NattoWok wrote in the data folder and returns how many
/// files that was. Files it doesn't know, and the empty lock file other
/// NattoWok programs may be waiting on, stay.
pub fn erase(root: &Path) -> Result<usize> {
    if !root.is_dir() {
        return Ok(0);
    }
    let _lock = crate::files::lock(root)?;
    let mut n = 0;
    for dir in network_dirs(root)? {
        n += erase_in(&dir, |f| ours(f, &[NETWORK_FILES]))?;
        // Fails, as it should, when something else is in there.
        let _ = std::fs::remove_dir(&dir);
    }
    let _ = std::fs::remove_dir(root.join("networks"));
    n += erase_in(root, |f| {
        ours(f, &[ROOT_FILES, OTHER_FILES]) || (f.starts_with(BEFORE_RESTORE) && f.contains(".nattowok-backup"))
    })?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Workspace;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("nattowok-backup-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn packed(files: Value) -> Vec<u8> {
        let v = serde_json::json!({ "format": FORMAT, "version": 1, "made": Utc::now(), "by": "0", "files": files });
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&serde_json::to_vec(&v).unwrap()).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn restores_what_was_backed_up_and_keeps_what_it_replaced() {
        let (from, to) = (temp("from"), temp("to"));
        crate::demo::seed(&Workspace::new(from.clone())).unwrap();
        std::fs::write(from.join("pairing.json"), "{}").unwrap();
        let made = Backup::collect(&from).unwrap();
        assert!(!made.files.contains_key("pairing.json"));
        assert!(made.contents().networks >= 1 && made.contents().devices > 3);

        crate::files::write_json(&to.join("networks/old/coverage.json"), &crate::coverage::Survey::default()).unwrap();
        let read = Backup::from_bytes(&made.to_bytes().unwrap()).unwrap();
        let saved = read.restore(&to).unwrap().expect("there was something to save");
        assert_eq!(Backup::collect(&to).unwrap().files, made.files);
        assert!(!to.join("networks/old/coverage.json").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&saved).unwrap().permissions().mode() & 0o777, 0o600);
        }

        // The copy made first brings the old data back.
        Backup::from_bytes(&std::fs::read(&saved).unwrap()).unwrap().restore(&to).unwrap();
        assert!(to.join("networks/old/coverage.json").exists());
        assert_eq!(Backup::collect(&to).unwrap().files.len(), 1);
        std::fs::remove_dir_all(&from).unwrap();
        std::fs::remove_dir_all(&to).unwrap();
    }

    #[test]
    fn refuses_files_that_arent_usable_backups() {
        assert!(Backup::from_bytes(b"hello").is_err());
        assert!(Backup::from_bytes(&packed(serde_json::json!({}))).unwrap().is_empty());
        for (name, value) in [
            ("../settings.json", serde_json::json!({})),
            ("networks/../coverage.json", serde_json::json!({})),
            ("networks/a/b/coverage.json", serde_json::json!({})),
            ("networks/C:/coverage.json", serde_json::json!({})),
            ("pairing.json", serde_json::json!({})),
            ("settings.json", serde_json::json!({ "auto_scan_minutes": "often" })),
        ] {
            assert!(Backup::from_bytes(&packed(serde_json::json!({ name: value }))).is_err(), "{name}");
        }
    }

    #[test]
    fn erases_only_its_own_files() {
        let dir = temp("erase");
        crate::demo::seed(&Workspace::new(dir.clone())).unwrap();
        for name in ["pairing.json", "settings.json.corrupt-20260101-000000", "settings.tmp-1-2", "taxes.json"] {
            std::fs::write(dir.join(name), "{}").unwrap();
        }
        Backup::collect(&dir).unwrap().restore(&dir).unwrap();
        assert!(erase(&dir).unwrap() > 4);
        let mut left: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        left.sort();
        assert_eq!(left, [".lock", "taxes.json"]);
        assert_eq!(erase(&dir).unwrap(), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
