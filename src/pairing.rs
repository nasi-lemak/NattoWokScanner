//! Pairing phones and other devices with the dashboard.
//!
//! Instead of one long-lived key in a link (which ends up in browser
//! history, screenshots and chats, and can't be taken back from one phone
//! without breaking all the others), a device pairs once:
//!
//! 1. The person at the computer asks for a pairing code. It works once,
//!    for 10 minutes, and says what the device may do ([`Role`]).
//! 2. The device opens the dashboard's address and enters the code (or scans
//!    the QR code, which fills it in).
//! 3. It gets its own session: a random secret kept in a cookie the page's
//!    scripts can't read. Each paired device is listed and can be removed
//!    on its own; unused sessions expire.
//!
//! Only hashes of codes and session secrets are stored, so the data file
//! alone doesn't let anyone in. Wrong codes are rate-limited.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// What a paired device may do.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Look at everything, change nothing.
    #[default]
    Viewer,
    /// Also scan, name devices, dismiss findings and change preferences.
    /// Pairing, phone alerts and the background service stay with the
    /// computer itself.
    Admin,
}

impl Role {
    pub fn label(self) -> &'static str {
        match self {
            Role::Viewer => "View only",
            Role::Admin => "Can make changes",
        }
    }
}

/// How long a pairing code works.
pub const CODE_MINUTES: i64 = 10;
/// A session nobody used for this long ends.
pub const IDLE_DAYS: i64 = 30;
/// Every session ends after this long, used or not.
pub const MAX_DAYS: i64 = 180;
/// Wrong codes allowed per code before it stops working.
const CODE_ATTEMPTS: u32 = 5;
/// Wrong codes allowed across all codes within [`FAILURE_WINDOW_MINUTES`].
const MAX_FAILURES: usize = 10;
const FAILURE_WINDOW_MINUTES: i64 = 10;
/// Recording each use would rewrite the file on every request.
const TOUCH_MINUTES: i64 = 10;
/// Letters that can't be mistaken for each other (no 0/O, 1/I/L).
const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
const CODE_LEN: usize = 8;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Code {
    hash: String,
    pub role: Role,
    pub created: DateTime<Utc>,
    pub expires: DateTime<Utc>,
    #[serde(default)]
    failures: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Session {
    /// A short public id, used to list and remove it.
    pub id: String,
    hash: String,
    /// Proves a request came from NattoWok's own page (sent in a header,
    /// which other websites can't add).
    pub csrf: String,
    pub name: String,
    pub role: Role,
    pub created: DateTime<Utc>,
    pub last_used: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ip: Option<IpAddr>,
}

impl Session {
    pub fn expires(&self) -> DateTime<Utc> {
        (self.last_used + Duration::days(IDLE_DAYS)).min(self.created + Duration::days(MAX_DAYS))
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Pairing {
    #[serde(default)]
    pub codes: Vec<Code>,
    #[serde(default)]
    pub sessions: Vec<Session>,
    /// When wrong codes were tried, for rate limiting.
    #[serde(default)]
    failures: Vec<DateTime<Utc>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PairError {
    /// No code is active, or it expired or was used up.
    NoCode,
    Wrong,
    /// Too many wrong codes recently; wait and ask for a new one.
    TooMany,
}

impl std::fmt::Display for PairError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            PairError::NoCode => "That code has expired or was already used. Ask for a new one on the computer.",
            PairError::Wrong => "That code isn't right. Check it and try again.",
            PairError::TooMany => "Too many wrong codes. Wait 10 minutes, then ask for a new code on the computer.",
        })
    }
}

impl std::error::Error for PairError {}

fn path(root: &Path) -> PathBuf {
    root.join("pairing.json")
}

fn hash(secret: &str) -> String {
    Sha256::digest(secret.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).expect("the OS random number generator is unavailable");
    bytes
}

fn random_hex<const N: usize>() -> String {
    random_bytes::<N>().iter().map(|b| format!("{b:02x}")).collect()
}

fn random_code() -> String {
    // Rejection sampling keeps every letter equally likely.
    let mut out = String::with_capacity(CODE_LEN);
    while out.len() < CODE_LEN {
        for b in random_bytes::<16>() {
            let limit = 256 - 256 % ALPHABET.len();
            if (b as usize) < limit && out.len() < CODE_LEN {
                out.push(ALPHABET[b as usize % ALPHABET.len()] as char);
            }
        }
    }
    out
}

/// Turns what someone typed (any case, with spaces or dashes) into a code.
pub fn normalize_code(typed: &str) -> String {
    typed.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect()
}

/// "ABCD2345" as "ABCD-2345", easier to read out and type.
pub fn display_code(code: &str) -> String {
    if code.len() == CODE_LEN { format!("{}-{}", &code[..4], &code[4..]) } else { code.to_string() }
}

/// Compares secrets in constant time.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl Pairing {
    pub fn load(root: &Path) -> Pairing {
        crate::files::read_json_or_default(&path(root))
    }

    /// Loads, changes and saves under the data-folder lock.
    pub fn update<R>(root: &Path, change: impl FnOnce(&mut Pairing) -> R) -> Result<R> {
        let _lock = crate::files::lock(root)?;
        let mut p: Pairing = crate::files::read_json(&path(root))?.unwrap_or_default();
        let result = change(&mut p);
        crate::files::write_json(&path(root), &p)?;
        Ok(result)
    }

    /// Drops expired codes, sessions and old failures.
    pub fn prune(&mut self, now: DateTime<Utc>) {
        self.codes.retain(|c| c.expires > now && c.failures < CODE_ATTEMPTS);
        self.sessions.retain(|s| s.expires() > now);
        self.failures.retain(|t| now - *t < Duration::minutes(FAILURE_WINDOW_MINUTES));
    }

    /// Makes a new pairing code, replacing any earlier one. Returns the code
    /// to show (it isn't stored, only its hash).
    pub fn new_code(&mut self, role: Role, now: DateTime<Utc>) -> String {
        self.prune(now);
        let code = random_code();
        self.codes = vec![Code {
            hash: hash(&code),
            role,
            created: now,
            expires: now + Duration::minutes(CODE_MINUTES),
            failures: 0,
        }];
        code
    }

    /// The active code, if any (for showing its expiry and role).
    pub fn active_code(&self, now: DateTime<Utc>) -> Option<&Code> {
        self.codes.iter().find(|c| c.expires > now && c.failures < CODE_ATTEMPTS)
    }

    /// Trades a pairing code for a session. Returns the session and its
    /// secret (to put in the cookie; only its hash is kept).
    pub fn redeem(
        &mut self,
        typed: &str,
        name: &str,
        ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> Result<(Session, String), PairError> {
        self.prune(now);
        if self.failures.len() >= MAX_FAILURES {
            self.codes.clear();
            return Err(PairError::TooMany);
        }
        if self.codes.is_empty() {
            self.failures.push(now);
            return Err(PairError::NoCode);
        }
        let wanted = hash(&normalize_code(typed));
        let Some(i) = self.codes.iter().position(|c| same(&c.hash, &wanted)) else {
            self.failures.push(now);
            for c in &mut self.codes {
                c.failures += 1;
            }
            self.prune(now);
            return Err(if self.failures.len() >= MAX_FAILURES { PairError::TooMany } else { PairError::Wrong });
        };
        let code = self.codes.remove(i);
        let secret = random_hex::<32>();
        let name: String = name.chars().filter(|c| !c.is_control()).take(60).collect::<String>().trim().to_string();
        let session = Session {
            id: random_hex::<6>(),
            hash: hash(&secret),
            csrf: random_hex::<16>(),
            name: if name.is_empty() { "Phone".into() } else { name },
            role: code.role,
            created: now,
            last_used: now,
            last_ip: ip,
        };
        self.sessions.push(session.clone());
        Ok((session, secret))
    }

    /// The session a cookie secret belongs to, if it's still valid.
    pub fn find(&self, secret: &str, now: DateTime<Utc>) -> Option<&Session> {
        let wanted = hash(secret);
        self.sessions.iter().find(|s| same(&s.hash, &wanted) && s.expires() > now)
    }

    /// Whether using this session now should be written down (it keeps it
    /// from expiring); only every few minutes to spare the disk.
    pub fn needs_touch(session: &Session, ip: Option<IpAddr>, now: DateTime<Utc>) -> bool {
        now - session.last_used >= Duration::minutes(TOUCH_MINUTES) || (ip.is_some() && session.last_ip != ip)
    }

    pub fn touch(&mut self, id: &str, ip: Option<IpAddr>, now: DateTime<Utc>) {
        if let Some(s) = self.sessions.iter_mut().find(|s| s.id == id) {
            s.last_used = now;
            if ip.is_some() {
                s.last_ip = ip;
            }
        }
    }

    /// Ends one session; returns whether it existed.
    pub fn revoke(&mut self, id: &str) -> bool {
        let before = self.sessions.len();
        self.sessions.retain(|s| s.id != id);
        before != self.sessions.len()
    }

    /// Ends every session and cancels any pairing code.
    pub fn revoke_all(&mut self) -> usize {
        self.codes.clear();
        std::mem::take(&mut self.sessions).len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(minutes: i64) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-03-01T12:00:00Z").unwrap().with_timezone(&Utc) + Duration::minutes(minutes)
    }

    #[test]
    fn codes_work_once_and_expire() {
        let mut p = Pairing::default();
        let code = p.new_code(Role::Viewer, t(0));
        assert_eq!(code.len(), 8);
        assert!(code.bytes().all(|b| ALPHABET.contains(&b)));
        // Typed sloppily: still fine.
        let typed = format!(" {}-{} ", code[..4].to_lowercase(), &code[4..]);
        let (session, secret) = p.redeem(&typed, "Kim's phone", None, t(1)).unwrap();
        assert_eq!(session.role, Role::Viewer);
        assert_eq!(session.name, "Kim's phone");
        assert_eq!(p.find(&secret, t(2)).map(|s| s.id.as_str()), Some(session.id.as_str()));
        assert_eq!(p.redeem(&code, "again", None, t(2)), Err(PairError::NoCode), "one use only");

        let late = p.new_code(Role::Admin, t(10));
        assert_eq!(p.redeem(&late, "x", None, t(10 + CODE_MINUTES + 1)), Err(PairError::NoCode), "expired");
    }

    #[test]
    fn secrets_are_not_stored_and_sessions_end() {
        let mut p = Pairing::default();
        let code = p.new_code(Role::Admin, t(0));
        let (session, secret) = p.redeem(&code, "Tablet", None, t(0)).unwrap();
        let text = serde_json::to_string(&p).unwrap();
        assert!(!text.contains(&secret) && !text.contains(&code), "only hashes are kept");
        assert!(p.find("not-the-secret", t(1)).is_none());
        // Idle too long: gone.
        assert!(p.find(&secret, t(60 * 24 * (IDLE_DAYS + 1))).is_none());
        // Used regularly, it still ends after MAX_DAYS.
        p.touch(&session.id, None, t(60 * 24 * (MAX_DAYS - 1)));
        assert!(p.find(&secret, t(60 * 24 * (MAX_DAYS - 1))).is_some());
        assert!(p.find(&secret, t(60 * 24 * (MAX_DAYS + 1))).is_none());
        assert!(p.revoke(&session.id));
        assert!(p.find(&secret, t(1)).is_none(), "revoked");
    }

    #[test]
    fn wrong_codes_are_limited() {
        let mut p = Pairing::default();
        let code = p.new_code(Role::Viewer, t(0));
        for _ in 0..CODE_ATTEMPTS - 1 {
            assert_eq!(p.redeem("AAAA-AAAA", "x", None, t(1)).unwrap_err(), PairError::Wrong);
        }
        // The last allowed wrong guess uses the code up.
        assert!(p.redeem("AAAA-AAAA", "x", None, t(1)).is_err());
        assert_eq!(p.redeem(&code, "x", None, t(1)).unwrap_err(), PairError::NoCode, "the code is burnt");

        // Across codes, the window limit applies.
        let mut p = Pairing::default();
        for _ in 0..MAX_FAILURES {
            p.new_code(Role::Viewer, t(5));
            let _ = p.redeem("AAAA-AAAA", "x", None, t(5));
        }
        let code = p.new_code(Role::Viewer, t(11));
        assert_eq!(p.redeem(&code, "x", None, t(11)).unwrap_err(), PairError::TooMany);
        // After the window, it works again.
        let code = p.new_code(Role::Viewer, t(30));
        assert!(p.redeem(&code, "x", None, t(30)).is_ok());
    }

    #[test]
    fn names_are_cleaned() {
        let mut p = Pairing::default();
        let code = p.new_code(Role::Viewer, t(0));
        let (s, _) = p.redeem(&code, "  \u{1b}[31mEvil\n  ", None, t(0)).unwrap();
        assert_eq!(s.name, "[31mEvil");
        assert_eq!(display_code("ABCD2345"), "ABCD-2345");
        assert!(same("abc", "abc") && !same("abc", "abd") && !same("abc", "ab"));
    }
}
