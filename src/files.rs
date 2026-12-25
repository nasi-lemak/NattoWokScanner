//! Reading and writing NattoWok's own data files safely.
//!
//! * Every file goes to a temporary name first and is then renamed over the
//!   old one, so a crash or power cut leaves either the old or the new file,
//!   never half of one.
//! * Files and folders are created readable only by their owner (on Unix):
//!   they hold network names, device histories and sometimes tokens.
//! * A file that can't be understood is never silently replaced: it's moved
//!   aside as `<name>.corrupt-<time>` and the problem is reported, so a
//!   default doesn't overwrite someone's history.
//! * [`lock`] serializes read-modify-write between the dashboard, the
//!   background service and the command line, which may all run at once.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result};
use serde::de::DeserializeOwned;

/// Creates `dir` (and its parents) readable only by its owner.
pub fn create_private_dir(dir: &Path) -> Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir).with_context(|| format!("couldn't create {}", dir.display()))
}

/// Makes an existing data folder private: older versions created it and
/// its files readable by other users of the computer. Only touches the
/// folder itself, `networks/` below it and the files directly in them.
pub fn tighten(root: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fix = |path: &Path, private: u32| {
            if let Ok(meta) = std::fs::symlink_metadata(path)
                && !meta.file_type().is_symlink()
                && meta.permissions().mode() & 0o077 != 0
            {
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(private));
            }
        };
        let mut dirs = vec![root.to_path_buf(), root.join("networks")];
        if let Ok(entries) = std::fs::read_dir(root.join("networks")) {
            dirs.extend(entries.flatten().map(|e| e.path()).filter(|p| p.is_dir()));
        }
        for dir in dirs {
            fix(&dir, 0o700);
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for e in entries.flatten() {
                    if e.file_type().is_ok_and(|t| t.is_file()) {
                        fix(&e.path(), 0o600);
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = root;
}

/// Problems found while reading data files, for the dashboard to show.
static RECOVERED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// What was set aside since the program started.
pub fn recoveries() -> Vec<String> {
    RECOVERED.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Moves an unreadable file aside so nothing overwrites it, and records why.
pub fn quarantine(path: &Path, why: &str) -> Option<PathBuf> {
    let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
    let name = path.file_name()?.to_string_lossy();
    let aside = path.with_file_name(format!("{name}.corrupt-{stamp}"));
    std::fs::rename(path, &aside).ok()?;
    let msg = format!(
        "{} couldn't be read ({why}), so it was set aside as {} and NattoWok started that part afresh. Nothing was deleted.",
        path.display(),
        aside.display()
    );
    eprintln!("warning: {msg}");
    RECOVERED.lock().unwrap_or_else(|e| e.into_inner()).push(msg);
    Some(aside)
}

/// Reads JSON from `path`: `None` when it doesn't exist, or when it was
/// corrupt (then it's moved aside with [`quarantine`]). Other errors, like
/// missing permissions, are returned so the caller doesn't overwrite a file
/// it simply couldn't open.
pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let text = match std::fs::read(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("couldn't read {}", path.display())),
    };
    match serde_json::from_slice(&text) {
        Ok(v) => Ok(Some(v)),
        Err(e) => {
            if quarantine(path, &e.to_string()).is_none() {
                anyhow::bail!("{} is corrupted ({e}) and couldn't be moved aside", path.display());
            }
            Ok(None)
        }
    }
}

/// Like [`read_json`], falling back to the default (and reporting the error)
/// when the file can't be read at all.
pub fn read_json_or_default<T: DeserializeOwned + Default>(path: &Path) -> T {
    match read_json(path) {
        Ok(v) => v.unwrap_or_default(),
        Err(e) => {
            eprintln!("warning: {e:#}");
            T::default()
        }
    }
}

/// Held while reading, changing and saving data files; dropped to release.
pub struct Lock {
    _file: std::fs::File,
}

/// Waits for exclusive use of the data folder `root`. Hold it only around a
/// load-change-save, never across a scan or a network request, and never
/// take it twice in one thread.
pub fn lock(root: &Path) -> Result<Lock> {
    create_private_dir(root)?;
    let path = root.join(".lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .with_context(|| format!("couldn't open {}", path.display()))?;
    file.lock().with_context(|| format!("couldn't lock {}", path.display()))?;
    Ok(Lock { _file: file })
}

/// Replaces `path` with `bytes`, privately and atomically.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        create_private_dir(dir)?;
    }
    // A unique temporary name, so two processes saving at once can't write
    // into the same temporary file.
    let tmp = path.with_extension(format!("tmp-{}-{}", std::process::id(), unique()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let result = (|| -> Result<()> {
        let mut file = opts.open(&tmp).with_context(|| format!("couldn't write {}", tmp.display()))?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .with_context(|| format!("couldn't write {}", path.display()))?;
        drop(file);
        std::fs::rename(&tmp, path).with_context(|| format!("couldn't replace {}", path.display()))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Serializes `value` as pretty JSON and writes it with [`write_private`].
pub fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<()> {
    write_private(path, &serde_json::to_vec_pretty(value)?)
}

fn unique() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_privately_and_leaves_no_temporary_files() {
        let dir = std::env::temp_dir().join(format!("nattowok-files-{}", std::process::id()));
        let path = dir.join("thing.json");
        write_json(&path, &serde_json::json!({ "a": 1 })).unwrap();
        write_json(&path, &serde_json::json!({ "a": 2 })).unwrap();
        let back: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(back["a"], 2);
        let names: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, ["thing.json"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn corrupt_files_are_set_aside_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("nattowok-corrupt-{}", std::process::id()));
        create_private_dir(&dir).unwrap();
        let path = dir.join("history.json");
        assert_eq!(read_json::<Vec<u32>>(&path).unwrap(), None, "missing is fine");
        std::fs::write(&path, b"[1, 2, 3").unwrap();
        assert_eq!(read_json::<Vec<u32>>(&path).unwrap(), None);
        assert!(!path.exists());
        let aside: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(aside.len(), 1);
        assert!(aside[0].to_string_lossy().starts_with("history.json.corrupt-"));
        assert!(recoveries().iter().any(|m| m.contains("history.json")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn lock_serializes_writers() {
        let dir = std::env::temp_dir().join(format!("nattowok-lock-{}", std::process::id()));
        let counter = dir.join("n.json");
        write_json(&counter, &0u32).unwrap();
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let (dir, counter) = (dir.clone(), counter.clone());
                std::thread::spawn(move || {
                    for _ in 0..25 {
                        let _l = lock(&dir).unwrap();
                        let n: u32 = read_json(&counter).unwrap().unwrap();
                        write_json(&counter, &(n + 1)).unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(read_json::<u32>(&counter).unwrap(), Some(200), "no lost updates");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
