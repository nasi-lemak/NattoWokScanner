//! The local dashboard: a small JSON API plus an embedded single-page UI.
//!
//! It binds to localhost by default. Because any website you visit could try
//! to talk to localhost, every API call must carry a per-run secret token
//! (which other sites can't read), and the Host header is checked to block
//! DNS-rebinding tricks.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use anyhow::Result;
use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::doctor::{self, Diagnosis};
use crate::model::OpenPort;
use crate::pairing::{Pairing, Role};
use crate::room::RoomCheck;
use crate::scan::{self, ScanOptions};
use crate::settings::Settings;
#[cfg(feature = "tls")]
use crate::speedtest;
use crate::store::{DeviceUpdate, Inventory, Workspace};
use crate::{alerts, netinfo, notify, probe, report, security, wol};

mod devices;
mod internet;
mod jobs;
mod phone;
mod settings_api;
mod undo;

use devices::*;
use internet::*;
use jobs::*;
use phone::*;
use settings_api::*;
use undo::*;

const INDEX: &str = include_str!("../web/index.html");
/// The dashboard's scripts, in the order they load. Of the languages, a page
/// only asks for the one it shows (see i18n.js).
const SCRIPTS: &[(&str, &str)] = &[
    ("i18n.js", include_str!("../web/js/i18n.js")),
    ("lang-ms.js", include_str!("../web/js/lang-ms.js")),
    ("lang-zh-CN.js", include_str!("../web/js/lang-zh-CN.js")),
    ("lang-id.js", include_str!("../web/js/lang-id.js")),
    ("lang-ta.js", include_str!("../web/js/lang-ta.js")),
    ("core.js", include_str!("../web/js/core.js")),
    ("devices.js", include_str!("../web/js/devices.js")),
    ("review.js", include_str!("../web/js/review.js")),
    ("overview.js", include_str!("../web/js/overview.js")),
    ("security.js", include_str!("../web/js/security.js")),
    ("internet.js", include_str!("../web/js/internet.js")),
    ("room.js", include_str!("../web/js/room.js")),
    ("timeline.js", include_str!("../web/js/timeline.js")),
    ("drawer.js", include_str!("../web/js/drawer.js")),
    ("events.js", include_str!("../web/js/events.js")),
    ("pair.js", include_str!("../web/js/pair.js")),
];

async fn script(Path(name): Path<String>, headers: HeaderMap) -> Response {
    match SCRIPTS.iter().find(|(n, _)| *n == name) {
        Some((_, body)) => asset(&headers, "text/javascript; charset=utf-8", body),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
const STYLE: &str = include_str!("../web/style.css");
const ICON: &str = include_str!("../web/icon.svg");
/// PNG icons for "Add to Home Screen" and installed-app launchers.
const PNG_ICONS: &[(&str, &[u8])] = &[
    ("icon-192.png", include_bytes!("../web/icon-192.png")),
    ("icon-512.png", include_bytes!("../web/icon-512.png")),
    ("icon-maskable-512.png", include_bytes!("../web/icon-maskable-512.png")),
    ("apple-touch-icon.png", include_bytes!("../web/apple-touch-icon.png")),
];

async fn png_icon(Path(name): Path<String>) -> Response {
    match PNG_ICONS.iter().find(|(n, _)| *n == name) {
        Some((_, body)) => {
            ([(header::CONTENT_TYPE, "image/png"), (header::CACHE_CONTROL, "max-age=86400")], *body).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Lets phones and desktop browsers add the dashboard to the home screen or
/// app list. The start address carries the key when the listener needs one,
/// so the icon keeps working; the key is only given to someone who has it.
/// The home-screen app description. It holds no secrets: a paired phone's
/// session lives in a cookie.
async fn manifest() -> Response {
    let body = json!({
        "name": "NattoWok Scanner",
        "short_name": "NattoWok",
        "description": "See every device on your network and what needs attention.",
        "start_url": "/",
        "scope": "/",
        "display": "standalone",
        "background_color": "#f6f3ec",
        "theme_color": "#2f6f4f",
        "icons": [
            { "src": "/icons/icon-192.png", "sizes": "192x192", "type": "image/png" },
            { "src": "/icons/icon-512.png", "sizes": "512x512", "type": "image/png" },
            { "src": "/icons/icon-maskable-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable" },
            { "src": "/icon.svg", "sizes": "any", "type": "image/svg+xml" },
        ],
    });
    ([(header::CONTENT_TYPE, "application/manifest+json"), (header::CACHE_CONTROL, "no-cache")], body.to_string())
        .into_response()
}

#[derive(Serialize, Clone, Default)]
pub struct Job {
    pub running: bool,
    pub phase: String,
    pub progress: f32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    /// Devices a running scan has seen so far, in the order they answered.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub found: Vec<scan::Found>,
    /// Stops the task behind a running job.
    #[serde(skip)]
    pub abort: Option<tokio::task::AbortHandle>,
    /// Counts runs, so a finished run can't touch the next one.
    #[serde(skip)]
    pub run: u64,
}

/// The network being shown and its inventory.
///
/// The file on disk is the source of truth: the CLI may change it while the
/// dashboard (or background service) runs, so it's re-read when it changes.
struct Current {
    key: String,
    inv: Inventory,
    mtime: Option<SystemTime>,
}

fn modified(ws: &Workspace, key: &str) -> Option<SystemTime> {
    std::fs::metadata(Inventory::path(&ws.dir(key))).and_then(|m| m.modified()).ok()
}

impl Current {
    fn new(ws: &Workspace, key: String, inv: Inventory) -> Self {
        let mtime = modified(ws, &key);
        Current { key, inv, mtime }
    }

    fn refresh(&mut self, ws: &Workspace) {
        let now = modified(ws, &self.key);
        // Also when it's gone: `nattowok delete-data` ran meanwhile.
        if now != self.mtime
            && let Ok(inv) = Inventory::load(&ws.dir(&self.key))
        {
            self.inv = inv;
            self.mtime = now;
        }
    }

    /// Changes the inventory on disk under the data-folder lock (so a change
    /// the command line made meanwhile isn't overwritten) and shows the
    /// result.
    fn update<R>(&mut self, ws: &Workspace, change: impl FnOnce(&mut Inventory) -> R) -> Result<R> {
        let (inv, result) = ws.update(&self.key, change)?;
        self.inv = inv;
        self.mtime = modified(ws, &self.key);
        Ok(result)
    }
}

pub struct AppState {
    workspace: Workspace,
    current: Mutex<Current>,
    scan: Arc<Mutex<Job>>,
    doctor: Arc<Mutex<Job>>,
    /// The last diagnosis and the network it was made on.
    diagnosis: Mutex<Option<(String, Diagnosis)>>,
    speed: Arc<Mutex<Job>>,
    room: Arc<Mutex<Job>>,
    room_check: Mutex<Option<RoomCheck>>,
    /// What the outage monitor saw last.
    outage_live: Mutex<crate::outages::Live>,
    scan_opts: ScanOptions,
    settings: Mutex<SettingsCell>,
    /// The extra listener on the local network for phones, when on.
    phone: Mutex<Option<PhoneListener>>,
    /// The port the dashboard listens on, once bound.
    /// Where the dashboard really listens, once it does.
    addr: std::sync::OnceLock<SocketAddr>,
    /// Started by `nattowok service install` rather than by hand.
    service_mode: bool,
    /// Whether the background service is installed (checked every 20 s;
    /// asking the OS can be slow on Windows).
    bg_installed: std::sync::atomic::AtomicBool,
    /// Stops the server, e.g. to hand over to the background service.
    shutdown: tokio::sync::Notify,
    /// After stopping, start the background service in our place.
    handover: std::sync::atomic::AtomicBool,
    /// A check for a new version is running.
    update_checking: std::sync::atomic::AtomicBool,
    /// A deep port check or a list download is running; one at a time.
    deep_scanning: std::sync::atomic::AtomicBool,
    #[cfg_attr(not(feature = "tls"), allow(dead_code))]
    lists_updating: std::sync::atomic::AtomicBool,
    /// When the last automatic check was tried, so a failing one waits an hour.
    #[cfg_attr(not(feature = "tls"), allow(dead_code))]
    update_attempt: Mutex<Option<DateTime<Utc>>>,
    /// Recently removed things that can still be brought back.
    undos: Mutex<Undos>,
    token: String,
    remote: bool,
    /// Serving the made-up demo network: nothing that touches the real
    /// network or sends anything is allowed.
    demo: bool,
}

type Shared = Arc<AppState>;

/// Preferences, re-read when the CLI changes the file (e.g. `nattowok alerts`).
pub struct SettingsCell {
    value: Settings,
    mtime: Option<SystemTime>,
}

fn settings_mtime(root: &std::path::Path) -> Option<SystemTime> {
    std::fs::metadata(Settings::path_in(root)).and_then(|m| m.modified()).ok()
}

impl SettingsCell {
    fn new(root: &std::path::Path) -> Self {
        SettingsCell { value: Settings::load(root), mtime: settings_mtime(root) }
    }

    /// Changes the settings on disk under the data-folder lock, so a change
    /// the command line made meanwhile isn't overwritten.
    fn update<R>(&mut self, root: &std::path::Path, change: impl FnOnce(&mut Settings) -> R) -> Result<R> {
        let (value, result) = Settings::update(root, change)?;
        self.value = value;
        self.mtime = settings_mtime(root);
        Ok(result)
    }
}

impl std::ops::Deref for SettingsCell {
    type Target = Settings;
    fn deref(&self) -> &Settings {
        &self.value
    }
}

impl std::ops::DerefMut for SettingsCell {
    fn deref_mut(&mut self) -> &mut Settings {
        &mut self.value
    }
}

fn settings(state: &AppState) -> MutexGuard<'_, SettingsCell> {
    let mut s = state.settings.locked();
    let now = settings_mtime(state.workspace.root());
    if now != s.mtime {
        s.value = Settings::load(state.workspace.root());
        s.mtime = now;
    }
    s
}

/// The current network's inventory, re-read first if the CLI changed it.
fn current(state: &AppState) -> MutexGuard<'_, Current> {
    let mut cur = state.current.locked();
    cur.refresh(&state.workspace);
    cur
}

struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"))
    }
}

type ApiResult<T> = Result<T, ApiError>;

fn not_found(what: &str) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, format!("{what} not found"))
}

pub fn random_token() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("the OS random number generator is unavailable");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn host_is_local(headers: &HeaderMap) -> bool {
    let Some(host) = headers.get(header::HOST).and_then(|h| h.to_str().ok()) else {
        return false;
    };
    let name = if host.starts_with('[') {
        host.split(']').next().map(|h| format!("{h}]")).unwrap_or_default()
    } else {
        host.split(':').next().unwrap_or_default().to_string()
    };
    matches!(name.as_str(), "localhost" | "127.0.0.1" | "[::1]")
}

/// Who a listener serves.
#[derive(Clone)]
pub enum Access {
    /// This computer, via localhost: the owner, no pairing needed.
    Local,
    /// Other devices, which must pair first (see [`crate::pairing`]).
    /// `host` is the exact address they must use (blocks DNS rebinding);
    /// `None` with `--listen` on a public address. `phone` listeners stop
    /// answering as soon as phone access is turned off.
    Paired { host: Option<String>, phone: bool },
}

/// Who is asking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    /// Someone at this computer.
    Owner,
    /// A paired phone or browser, with what it may do.
    Device(Role),
}

impl Who {
    fn as_str(self) -> &'static str {
        match self {
            Who::Owner => "owner",
            Who::Device(Role::Viewer) => "viewer",
            Who::Device(Role::Admin) => "admin",
        }
    }
}

/// What the guard decided about a request.
#[derive(Clone)]
struct PageAccess {
    /// Sent back in a header on every API call, which other websites can't
    /// do: the per-run token for the owner, the session's own for devices.
    token: String,
    who: Who,
    /// The paired device's name.
    name: Option<String>,
}

pub(crate) const SESSION_COOKIE: &str = "nattowok_session";

/// Paths anyone may load: the pairing page and the files it needs.
fn public_path(method: &axum::http::Method, path: &str) -> bool {
    matches!(path, "/pair" | "/style.css" | "/icon.svg" | "/apple-touch-icon.png" | "/manifest.webmanifest")
        || path.starts_with("/js/")
        || path.starts_with("/icons/")
        || (path == "/api/pair" && method == axum::http::Method::POST)
}

/// API paths only someone at the computer may use, even when a paired
/// device may otherwise make changes: they decide who else gets in and
/// where data goes.
const OWNER_ONLY: &[&str] =
    &["/api/phone", "/api/alerts", "/api/service", "/api/notify-test", "/api/data", "/api/quit"];

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

fn client_ip(req: &Request) -> Option<std::net::IpAddr> {
    req.extensions().get::<axum::extract::ConnectInfo<SocketAddr>>().map(|c| c.0.ip())
}

/// Holds a "one at a time" flag until dropped, so a failure or panic
/// can't leave it set.
struct OneAtATime<'a>(&'a std::sync::atomic::AtomicBool);

impl<'a> OneAtATime<'a> {
    fn start(flag: &'a std::sync::atomic::AtomicBool, what: &str) -> ApiResult<Self> {
        if flag.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return Err(ApiError(StatusCode::CONFLICT, format!("{what} is already running")));
        }
        Ok(OneAtATime(flag))
    }
}

impl Drop for OneAtATime<'_> {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Constant-time comparison for tokens.
fn same_token(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// What the demo can't do: anything that would check the real network or
/// internet, send something, or change this computer.
fn demo_blocked(method: &axum::http::Method, path: &str) -> bool {
    if method == axum::http::Method::GET {
        return false;
    }
    const BLOCKED: &[&str] = &[
        "/api/doctor",
        "/api/speedtest",
        "/api/room-check",
        "/api/service",
        "/api/update-lists",
        "/api/update-check",
        "/api/coverage",
        "/api/alerts",
        "/api/notify-test",
        "/api/phone",
        "/api/data",
    ];
    BLOCKED.iter().any(|p| path == *p || path.starts_with(&format!("{p}/")))
        || (path.starts_with("/api/devices/") && ["/wake", "/deep-scan", "/why"].iter().any(|end| path.ends_with(end)))
        || (path.starts_with("/api/findings/") && path.ends_with("/check"))
}

async fn guard(State((state, access)): State<(Shared, Access)>, mut req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    if state.demo && demo_blocked(req.method(), &path) {
        return ApiError(StatusCode::FORBIDDEN, "Not available with demo data: this is a made-up network.".into())
            .into_response();
    }
    let api = path.starts_with("/api/");
    let page = match &access {
        Access::Local => {
            if !host_is_local(req.headers()) {
                return (StatusCode::FORBIDDEN, "NattoWok only answers requests addressed to localhost.")
                    .into_response();
            }
            PageAccess { token: state.token.clone(), who: Who::Owner, name: None }
        }
        Access::Paired { host, phone } => {
            if let Some(host) = host
                && req.headers().get(header::HOST).and_then(|h| h.to_str().ok()) != Some(host.as_str())
            {
                return (StatusCode::FORBIDDEN, format!("NattoWok only answers requests addressed to {host}."))
                    .into_response();
            }
            // Read live, so turning access off applies at once.
            if *phone && !settings(&state).phone_access {
                return (StatusCode::FORBIDDEN, "Phone access to NattoWok is turned off.").into_response();
            }
            if public_path(req.method(), &path) {
                return next.run(req).await;
            }
            let now = Utc::now();
            let root = state.workspace.root().to_path_buf();
            let session = cookie(req.headers(), SESSION_COOKIE)
                .and_then(|secret| crate::pairing::Pairing::load(&root).find(secret, now).cloned());
            let Some(session) = session else {
                if api {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({ "error": "This device isn't paired, or its pairing was removed. Pair it again.", "pair": true })),
                    )
                        .into_response();
                }
                return axum::response::Redirect::to("/pair").into_response();
            };
            let ip = client_ip(&req);
            if crate::pairing::Pairing::needs_touch(&session, ip, now) {
                let _ = crate::pairing::Pairing::update(&root, |p| p.touch(&session.id, ip, now));
            }
            if api {
                let readonly = !matches!(*req.method(), axum::http::Method::GET | axum::http::Method::HEAD);
                if session.role == Role::Viewer && readonly {
                    return ApiError(
                        StatusCode::FORBIDDEN,
                        "This device can only look. To change things, pair it again with \"Can make changes\".".into(),
                    )
                    .into_response();
                }
                if OWNER_ONLY.iter().any(|p| path == *p || path.starts_with(&format!("{p}/"))) {
                    return ApiError(
                        StatusCode::FORBIDDEN,
                        "Only the computer running NattoWok can change this.".into(),
                    )
                    .into_response();
                }
            }
            PageAccess { token: session.csrf.clone(), who: Who::Device(session.role), name: Some(session.name) }
        }
    };
    if api {
        let token = req.headers().get("x-nattowok-token").and_then(|v| v.to_str().ok());
        if !token.is_some_and(|t| same_token(t, &page.token)) {
            return ApiError(StatusCode::UNAUTHORIZED, "missing or wrong access token; reload the page".into())
                .into_response();
        }
    }
    req.extensions_mut().insert(page);
    next.run(req).await
}

/// Headers that keep other websites from framing or reading the dashboard.
async fn security_headers(req: Request, next: Next) -> Response {
    let api = req.uri().path().starts_with("/api/");
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    let set = |h: &mut HeaderMap, name: &'static str, value: &'static str| {
        h.insert(header::HeaderName::from_static(name), header::HeaderValue::from_static(value));
    };
    set(
        h,
        "content-security-policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'",
    );
    set(h, "x-frame-options", "DENY");
    set(h, "x-content-type-options", "nosniff");
    set(h, "referrer-policy", "no-referrer");
    set(h, "cross-origin-opener-policy", "same-origin");
    set(h, "cross-origin-resource-policy", "same-origin");
    set(h, "permissions-policy", "camera=(), microphone=(), geolocation=(), payment=()");
    if api && !h.contains_key(header::CACHE_CONTROL) {
        set(h, "cache-control", "no-store");
    }
    resp
}

async fn index(Extension(page): Extension<PageAccess>) -> Response {
    let page = INDEX
        .replace("__NATTOWOK_TOKEN__", &page.token)
        .replace("__NATTOWOK_ROLE__", page.who.as_str())
        .replace("__NATTOWOK_DEVICE__", &html_escape(page.name.as_deref().unwrap_or_default()))
        .replace("__VERSION__", env!("CARGO_PKG_VERSION"));
    ([(header::CACHE_CONTROL, "no-store")], Html(page)).into_response()
}

fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

/// A file built into the program, compressed once, the first time it's asked for.
struct Packed {
    tag: String,
    gzip: Vec<u8>,
}

fn packed(body: &'static str) -> Arc<Packed> {
    static PACKED: Mutex<Vec<(usize, Arc<Packed>)>> = Mutex::new(Vec::new());
    // The files never move or change while the program runs.
    let place = body.as_ptr() as usize;
    if let Some((_, p)) = PACKED.locked().iter().find(|(at, _)| *at == place) {
        return p.clone();
    }
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let gzip = std::io::Write::write_all(&mut enc, body.as_bytes()).and_then(|()| enc.finish()).unwrap_or_default();
    let p = Arc::new(Packed { tag: format!("W/{}", etag(body.as_bytes())), gzip });
    PACKED.locked().push((place, p.clone()));
    p
}

/// The browser asks each time whether its copy is current (a new version of
/// NattoWok shows at once) and gets the file again only when it isn't.
fn asset(headers: &HeaderMap, content_type: &'static str, body: &'static str) -> Response {
    let file = packed(body);
    let says = |name, what: &str| {
        headers.get(name).and_then(|v| v.to_str().ok()).is_some_and(|v| v.split(',').any(|x| x.trim() == what))
    };
    let common = [
        (header::ETAG, file.tag.clone()),
        (header::CACHE_CONTROL, "no-cache".into()),
        (header::VARY, "accept-encoding".into()),
    ];
    if says(header::IF_NONE_MATCH, &file.tag) {
        return (StatusCode::NOT_MODIFIED, common).into_response();
    }
    if says(header::ACCEPT_ENCODING, "gzip") && !file.gzip.is_empty() {
        let kind = [(header::CONTENT_TYPE, content_type), (header::CONTENT_ENCODING, "gzip")];
        return (common, kind, file.gzip.clone()).into_response();
    }
    (common, [(header::CONTENT_TYPE, content_type)], body).into_response()
}

fn etag(bytes: &[u8]) -> String {
    use sha2::Digest;
    let hash = sha2::Sha256::digest(bytes);
    format!("\"{}\"", hash[..16].iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// Everything the dashboard shows. Answers 304 without a body when nothing
/// changed since the version the page already has, which is most polls.
async fn state_json(State(state): State<Shared>, headers: HeaderMap) -> ApiResult<Response> {
    let body = serde_json::to_vec(&state_view(&state)).map_err(anyhow::Error::from)?;
    let tag = etag(&body);
    let known = headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok());
    if known == Some(tag.as_str()) {
        return Ok((StatusCode::NOT_MODIFIED, [(header::ETAG, tag)]).into_response());
    }
    Ok(([(header::ETAG, tag), (header::CONTENT_TYPE, "application/json".into())], body).into_response())
}

/// Only what's running, for the quick polls while a job shows its progress.
async fn jobs_json(State(state): State<Shared>) -> Json<serde_json::Value> {
    Json(json!({
        "scan": *state.scan.locked(),
        "doctor": *state.doctor.locked(),
        "speed": *state.speed.locked(),
        "room": *state.room.locked(),
    }))
}

fn state_view(state: &AppState) -> serde_json::Value {
    let cur = current(state);
    let events: Vec<_> = cur.inv.events.iter().rev().take(300).cloned().collect();
    let since = Utc::now() - chrono::Duration::days(crate::store::PRESENCE_DAYS + 1);
    let scan_log: Vec<_> = cur.inv.scan_log.iter().filter(|t| **t >= since).collect();
    let settings = settings(state).clone();
    let next_scan_at = next_scan_due(state, &cur, &settings);
    // Alert targets hold tokens; the page only ever sees descriptions.
    let settings_view = json!({
        "auto_scan_minutes": settings.auto_scan_minutes,
        "notifications": settings.notifications,
        "outage_log": settings.outage_log,
        "plan_down_mbps": settings.plan_down_mbps,
        "plan_up_mbps": settings.plan_up_mbps,
        "speed_tests_per_day": settings.speed_tests_per_day,
        "speed_tests_here": settings.speed_test_network.as_deref() == Some(cur.key.as_str()),
        "update_check": settings.update_check,
        "room_keep_hours": settings.room_keep_hours,
        "offline_after_misses": settings.presence_policy().offline_after_misses,
        "forget_after_days": settings.forget_after_days,
        "alerts": settings.alerts.iter().map(|a| json!({ "id": a.id(), "description": a.describe() })).collect::<Vec<_>>(),
    });
    json!({
        "settings": settings_view,
        "recovered": crate::files::recoveries(),
        "scan_log": scan_log,
        "long_gone": cur.inv.long_gone(crate::store::LONG_GONE_DAYS, Utc::now()).len(),
        "watch_gap_hours": crate::store::WATCH_GAP_HOURS,
        "next_scan_at": next_scan_at,
        "service_mode": state.service_mode,
        "version": env!("CARGO_PKG_VERSION"),
        "network_key": cur.key,
        "report": cur.inv.current_view(),
        "events": events,
        "scan": *state.scan.locked(),
        "doctor": *state.doctor.locked(),
        "speed": *state.speed.locked(),
        "speed_history": speed_history(state, &cur.key),
        "diagnosis": state.diagnosis.locked().as_ref().filter(|(key, _)| *key == cur.key).map(|(_, d)| d),
        "room": *state.room.locked(),
        "room_check": *state.room_check.locked(),
        "room_guide": crate::room::guide(),
        "outages": outage_view(state, &cur.key, Some(7)),
        "background": {
            "installed": state.bg_installed.load(std::sync::atomic::Ordering::Relaxed),
            "service_mode": state.service_mode,
        },
        "lists": { "vendors": crate::oui::source(), "flaws": crate::flaws::source(), "can_update": cfg!(feature = "tls") },
        "update": {
            "status": crate::updates::load(state.workspace.root()),
            "checking": state.update_checking.load(std::sync::atomic::Ordering::Relaxed),
            "can_check": cfg!(feature = "tls"),
        },
        "coverage": coverage_view(state, &cur.key),
        "plan": plan_view(state, &cur.key, &settings),
        "demo": state.demo,
    })
}

fn progress_into(job: Arc<Mutex<Job>>) -> scan::Progress {
    Arc::new(move |phase: &str, p: f32| {
        let mut j = job.locked();
        j.phase = phase.to_string();
        j.progress = p;
    })
}

/// Keeps what a running scan has seen so far on its job.
fn found_into(job: Arc<Mutex<Job>>) -> scan::OnFound {
    const MOST: usize = 512;
    Arc::new(move |new: scan::Found| {
        let mut j = job.locked();
        if !j.running {
            return;
        }
        if let Some(old) = j.found.iter_mut().find(|f| f.ip == new.ip) {
            // Later reports know more; never less.
            let (name, vendor) = (new.name.or(old.name.take()), new.vendor.or(old.vendor.take()));
            *old = scan::Found { name, vendor, ..*old };
        } else if j.found.len() < MOST {
            j.found.push(new);
        }
    })
}

/// Locks a mutex even if a panic poisoned it: the job state and caches it
/// guards stay usable, so one failed task can't take the dashboard down.
trait Locked<T> {
    fn locked(&self) -> MutexGuard<'_, T>;
}

impl<T> Locked<T> for Mutex<T> {
    fn locked(&self) -> MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Starts `work` as a background job unless one is running already.
fn start_job<F>(job: &Arc<Mutex<Job>>, work: impl FnOnce(JobRun) -> F) -> ApiResult<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let run = {
        let mut j = job.locked();
        if j.running {
            return Err(ApiError(StatusCode::CONFLICT, "already running".into()));
        }
        let run = j.run + 1;
        *j = Job { running: true, phase: "Starting".into(), run, ..Default::default() };
        run
    };
    let task = tokio::spawn(work(JobRun { job: job.clone(), run, done: false }));
    let mut j = job.locked();
    // Unless it has finished already.
    if j.running && j.run == run {
        j.abort = Some(task.abort_handle());
    }
    Ok(())
}

/// A running job. Ends the job when dropped, so a task that panics or is
/// stopped can't leave it "running" for ever.
struct JobRun {
    job: Arc<Mutex<Job>>,
    run: u64,
    done: bool,
}

impl JobRun {
    fn done(mut self, error: Option<String>) {
        self.done = true;
        finish(&self.job, self.run, error);
    }
}

impl Drop for JobRun {
    fn drop(&mut self) {
        if !self.done {
            let why = if std::thread::panicking() {
                "This stopped because of an error in NattoWok. Try again; if it keeps happening, please report it."
            } else {
                "Stopped. Nothing from this run was saved."
            };
            finish(&self.job, self.run, Some(why.into()));
        }
    }
}

fn finish(job: &Mutex<Job>, run: u64, error: Option<String>) {
    let mut j = job.locked();
    if j.run != run {
        return;
    }
    j.running = false;
    j.progress = 1.0;
    j.found.clear();
    j.error = error;
    j.finished_at = Some(Utc::now());
    j.abort = None;
}

/// Stops a running scan, room check, speed test or doctor.
/// Every network NattoWok has scanned, newest first. Read from disk, so it is
/// fetched when the Settings page opens rather than on every poll.
async fn networks(State(state): State<Shared>) -> ApiResult<Json<Vec<crate::store::NetworkSummary>>> {
    let key = current(&state).key.clone();
    let state = state.clone();
    let list = tokio::task::spawn_blocking(move || state.workspace.networks(&key))
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "Couldn't read the list of networks.".into()))?;
    Ok(Json(list))
}

#[derive(Deserialize)]
struct NetworkUpdate {
    name: String,
}

async fn rename_network(
    State(state): State<Shared>,
    Path(key): Path<String>,
    Json(update): Json<NetworkUpdate>,
) -> ApiResult<StatusCode> {
    let mut cur = current(&state);
    let inv = state
        .workspace
        .rename_network(&key, &update.name)?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "NattoWok doesn't remember that network".into()))?;
    if cur.key == key {
        *cur = Current::new(&state.workspace, key, inv);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn licenses() -> Response {
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], crate::licenses::text()).into_response()
}

/// Stops the program. Someone who opened it from the app menu has no
/// terminal to press Ctrl+C in, and closing the page doesn't stop it.
async fn quit(State(state): State<Shared>) -> ApiResult<StatusCode> {
    if state.service_mode {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "NattoWok runs in the background. Use “Stop running in the background” instead.".into(),
        ));
    }
    let s = state.clone();
    tokio::spawn(async move {
        // Answer first.
        tokio::time::sleep(Duration::from_millis(300)).await;
        s.shutdown.notify_one();
    });
    Ok(StatusCode::ACCEPTED)
}

async fn stop_job(State(state): State<Shared>, Path(name): Path<String>) -> ApiResult<StatusCode> {
    let job = match name.as_str() {
        "scan" => &state.scan,
        "room" => &state.room,
        "speed" => &state.speed,
        "doctor" => &state.doctor,
        _ => return Err(ApiError(StatusCode::NOT_FOUND, "no such job".into())),
    };
    let abort = job.locked().abort.clone();
    match abort {
        Some(task) => {
            task.abort();
            Ok(StatusCode::ACCEPTED)
        }
        None => Err(ApiError(StatusCode::CONFLICT, "nothing to stop".into())),
    }
}

pub fn router(state: Shared, access: Access) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/js/{name}", get(script))
        .route("/style.css", get(|h: HeaderMap| async move { asset(&h, "text/css; charset=utf-8", STYLE) }))
        .route("/icon.svg", get(|h: HeaderMap| async move { asset(&h, "image/svg+xml", ICON) }))
        .route("/icons/{name}", get(png_icon))
        .route("/apple-touch-icon.png", get(|| png_icon(Path("apple-touch-icon.png".into()))))
        .route("/manifest.webmanifest", get(manifest))
        .route("/api/state", get(state_json))
        .route("/api/jobs", get(jobs_json))
        .route("/api/networks", get(networks))
        .route("/api/networks/{key}", patch(rename_network))
        .route("/api/undo/{id}", post(undo))
        .route("/licenses.txt", get(licenses))
        .route("/api/quit", post(quit))
        .route("/api/data", axum::routing::delete(delete_data))
        .route("/api/scan", post(start_scan))
        .route("/api/doctor", post(start_doctor))
        .route("/api/jobs/{name}/stop", post(stop_job))
        .route("/api/speedtest", post(start_speedtest_route))
        .route("/api/room-check", post(start_room_check).delete(forget_room_checks))
        .route("/api/service", post(background_service))
        .route("/api/update-lists", post(update_lists))
        .route("/api/update-check", post(check_update_now))
        .route("/api/outages", get(outages))
        .route("/api/coverage", post(measure_coverage))
        .route("/api/coverage/{room}", axum::routing::delete(remove_coverage))
        .route("/api/outages/report", get(outage_report))
        .route("/api/trust-all", post(trust_all))
        .route("/api/forget-long-gone", post(forget_long_gone))
        .route("/api/devices/{id}", patch(update_device).delete(forget_device))
        .route("/api/devices/{id}/wake", post(wake_device))
        .route("/api/devices/{id}/deep-scan", post(deep_scan))
        .route("/api/devices/{id}/why", post(why_device))
        .route("/api/devices/{id}/merge", post(merge_devices))
        .route("/api/devices/{id}/not-same", post(not_same))
        .route("/api/devices/{id}/merge-preview", get(merge_preview))
        .route("/api/devices/{id}/confirm-match", post(confirm_merge))
        .route("/api/devices/{id}/undo-merge", post(undo_merge))
        .route("/api/presence", get(presence))
        .route("/api/events", get(all_events))
        .route("/api/findings/{id}/check", post(check_finding))
        .route("/api/findings/{id}/ignore", post(ignore_finding).delete(unignore_finding))
        .route("/api/export/{format}", get(export))
        .route("/api/settings", patch(update_settings))
        .route("/api/notify-test", post(test_notification))
        .route("/api/alerts", post(add_alert))
        .route("/api/alerts/test", post(test_alerts))
        .route("/api/alerts/{id}", axum::routing::delete(remove_alert))
        .route("/api/phone", get(phone_status).post(update_phone))
        .route("/api/phone/code", post(new_pairing_code))
        .route("/api/phone/sessions", axum::routing::delete(unpair_all))
        .route("/api/phone/sessions/{id}", axum::routing::delete(unpair))
        .route("/pair", get(pair_page))
        .route("/api/pair", post(redeem_code).delete(unpair_self))
        .layer(middleware::from_fn_with_state((state.clone(), access), guard))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

pub struct ServeOptions {
    pub listen: SocketAddr,
    pub open_browser: bool,
    pub scan_on_start: bool,
    pub scan_opts: ScanOptions,
    pub data_dir: PathBuf,
    pub service_mode: bool,
}

/// Whether a NattoWok dashboard is already answering at `addr`.
pub async fn serve(opts: ServeOptions) -> Result<()> {
    let workspace = Workspace::new(opts.data_dir);
    let (key, inventory) = if opts.scan_opts.demo {
        // The demo network, whatever network this computer is really on.
        let key = Workspace::key_from_router(crate::demo::ROUTER_MAC);
        let inv = crate::store::Inventory::load(&workspace.dir(&key))?;
        (key, inv)
    } else {
        workspace.load_current(opts.scan_opts.interface.as_deref())?
    };
    let settings = SettingsCell::new(workspace.root());
    let current = Current::new(&workspace, key, inventory.clone());
    let demo = opts.scan_opts.demo;
    // Demo data is only ever served to this computer.
    anyhow::ensure!(!demo || opts.listen.ip().is_loopback(), "the demo can only be opened on this computer");
    let remote = !opts.listen.ip().is_loopback();
    let token = random_token();
    let has_report = inventory.last_report.is_some();
    let last_room_check = crate::room::load_last(workspace.root(), settings.room_keep_hours);
    let state = Arc::new(AppState {
        workspace,
        current: Mutex::new(current),
        scan: Arc::default(),
        doctor: Arc::default(),
        diagnosis: Mutex::new(None),
        speed: Arc::default(),
        room: Arc::default(),
        room_check: Mutex::new(last_room_check),
        outage_live: Mutex::default(),
        scan_opts: opts.scan_opts,
        settings: Mutex::new(settings),
        phone: Mutex::new(None),
        addr: std::sync::OnceLock::new(),
        service_mode: opts.service_mode,
        bg_installed: std::sync::atomic::AtomicBool::new(crate::service::installed()),
        shutdown: tokio::sync::Notify::new(),
        handover: std::sync::atomic::AtomicBool::new(false),
        update_checking: std::sync::atomic::AtomicBool::new(false),
        deep_scanning: std::sync::atomic::AtomicBool::new(false),
        lists_updating: std::sync::atomic::AtomicBool::new(false),
        update_attempt: Mutex::new(None),
        undos: Mutex::default(),
        token: token.clone(),
        remote,
        demo,
    });
    let listener = match tokio::net::TcpListener::bind(opts.listen).await {
        Ok(l) => l,
        // Most likely the background service: just open that one.
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && crate::service::answers(opts.listen).await => {
            let url = format!("http://localhost:{}/", opts.listen.port());
            println!("NattoWok is already running (probably in the background): {url}");
            if opts.open_browser {
                open_browser(&url);
            }
            return Ok(());
        }
        Err(e) => anyhow::bail!(
            "couldn't listen on {}: {e}. Another program is using that port; try --listen 127.0.0.1:0",
            opts.listen
        ),
    };
    let addr = listener.local_addr()?;
    let _ = state.addr.set(addr);
    if !demo && let Err(e) = crate::service::remember_port(state.workspace.root(), addr.port()) {
        eprintln!("warning: {e:#}");
    }
    let url = if remote {
        // A wildcard address isn't something to type into a phone.
        let shown = if addr.ip().is_unspecified() {
            phone::lan_address(&state).unwrap_or_else(|| format!("http://{addr}"))
        } else {
            format!("http://{addr}")
        };
        format!("{shown}/pair")
    } else {
        format!("http://localhost:{}/", addr.port())
    };
    println!("NattoWok dashboard: {url}");
    if remote {
        // Nobody can sit at this computer's browser, so start with a code
        // that may change things. It's printed here only, works once and
        // expires; `nattowok pair` makes more.
        let code = Pairing::update(state.workspace.root(), |p| p.new_code(Role::Admin, Utc::now()))?;
        println!(
            "Open it on another device and enter the pairing code {} (works once, for {} minutes).",
            crate::pairing::display_code(&code),
            crate::pairing::CODE_MINUTES
        );
        println!(
            "Make another with `nattowok pair`. The connection isn't encrypted: use it only on a network you trust."
        );
    } else {
        println!("Only this computer can open it. Press Ctrl+C to stop.");
    }
    if opts.open_browser && !remote {
        open_browser(&url);
    }
    if opts.scan_on_start || !has_report {
        let _ = spawn_scan(state.clone(), opts.service_mode);
    }
    sync_phone(&state).await;
    if let Some(phone) = state.phone.locked().as_ref() {
        println!("Paired phones on your network can open: http://{}/", phone.addr);
    }
    tokio::spawn(auto_scan_loop(state.clone()));
    if !demo {
        spawn_outage_monitor(state.clone());
        #[cfg(feature = "tls")]
        tokio::spawn(speed_schedule_loop(state.clone()));
    }
    let stop = state.clone();
    let access = if remote { Access::Paired { host: None, phone: false } } else { Access::Local };
    axum::serve(listener, router(state.clone(), access).into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async move {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminated() => {}
                _ = stop.shutdown.notified() => {}
            }
        })
        .await?;
    if state.handover.load(std::sync::atomic::Ordering::Relaxed) {
        if let Some(phone) = state.phone.locked().take() {
            phone.task.abort();
        }
        match crate::service::start() {
            Ok(()) => println!("NattoWok now runs in the background: http://localhost:{}/", addr.port()),
            Err(e) => eprintln!("couldn't start the background service: {e:#}"),
        }
    }
    Ok(())
}

/// The system asking the program to stop (`kill`, logging out).
async fn terminated() {
    #[cfg(unix)]
    if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        term.recv().await;
        return;
    }
    std::future::pending::<()>().await
}

fn open_browser(url: &str) {
    let result = if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(url).spawn()
    } else if cfg!(windows) {
        std::process::Command::new("cmd").args(["/C", "start", "", url]).spawn()
    } else {
        std::process::Command::new("xdg-open").arg(url).spawn()
    };
    if result.is_err() {
        println!("(Couldn't open a browser automatically; copy the link above.)");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_job_that_panics_or_is_stopped_doesnt_stay_running() {
        let job = Arc::new(Mutex::new(Job::default()));
        start_job(&job, |run| async move {
            let _run = run;
            panic!("boom")
        })
        .ok()
        .unwrap();
        for _ in 0..100 {
            if !job.locked().running {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let j = job.locked().clone();
        assert!(!j.running);
        assert!(j.error.unwrap().contains("error in NattoWok"));

        start_job(&job, |run| async move {
            tokio::time::sleep(Duration::from_secs(60)).await;
            run.done(None);
        })
        .ok()
        .unwrap();
        assert!(start_job(&job, |run| async move { run.done(None) }).is_err(), "only one at a time");
        job.locked().abort.clone().unwrap().abort();
        for _ in 0..100 {
            if !job.locked().running {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let j = job.locked().clone();
        assert!(!j.running);
        assert!(j.error.unwrap().starts_with("Stopped."));
    }

    #[tokio::test]
    async fn scripts_are_compressed_and_only_sent_again_when_they_change() {
        let ask = |headers: &[(&str, &str)]| {
            let mut req = HttpRequest::get("/js/lang-ta.js").header("host", "localhost:7878");
            for (k, v) in headers {
                req = req.header(*k, *v);
            }
            router(test_state(), Access::Local).oneshot(req.body(Body::empty()).unwrap())
        };
        let body = |r: Response| async { axum::body::to_bytes(r.into_body(), 10 << 20).await.unwrap() };
        let plain = ask(&[]).await.unwrap();
        assert!(!plain.headers().contains_key(header::CONTENT_ENCODING));
        let tag = plain.headers()[header::ETAG].to_str().unwrap().to_string();
        let plain = body(plain).await;

        let small = ask(&[("accept-encoding", "gzip, deflate, br")]).await.unwrap();
        assert_eq!(small.headers()[header::CONTENT_ENCODING], "gzip");
        let small = body(small).await;
        assert!(small.len() * 3 < plain.len(), "{} of {}", small.len(), plain.len());
        let mut back = Vec::new();
        std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&small[..]), &mut back).unwrap();
        assert_eq!(back, plain);

        let same = ask(&[("if-none-match", &tag)]).await.unwrap();
        assert_eq!(same.status(), StatusCode::NOT_MODIFIED);
        assert!(body(same).await.is_empty());
    }

    #[test]
    fn one_job_at_a_time_and_the_flag_clears_on_failure() {
        let flag = std::sync::atomic::AtomicBool::new(false);
        let Ok(first) = OneAtATime::start(&flag, "A port check") else { panic!("didn't start") };
        let Err(second) = OneAtATime::start(&flag, "A port check") else { panic!("ran twice at once") };
        assert_eq!(second.0, StatusCode::CONFLICT);
        drop(first);
        let again = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = OneAtATime::start(&flag, "A port check");
            panic!("job failed");
        }));
        assert!(again.is_err());
        assert!(OneAtATime::start(&flag, "A port check").is_ok());
    }
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use tower::ServiceExt;

    fn test_state() -> Shared {
        test_state_in(&format!("nattowok-web-{}", std::process::id()))
    }

    fn test_state_in(dir: &str) -> Shared {
        Arc::new(AppState {
            workspace: Workspace::new(std::env::temp_dir().join(dir)),
            current: Mutex::new(Current { key: "test".into(), inv: Inventory::default(), mtime: None }),
            settings: Mutex::new(SettingsCell { value: Settings::default(), mtime: None }),
            phone: Mutex::new(None),
            addr: std::sync::OnceLock::new(),
            service_mode: false,
            bg_installed: std::sync::atomic::AtomicBool::new(false),
            shutdown: tokio::sync::Notify::new(),
            handover: std::sync::atomic::AtomicBool::new(false),
            update_checking: std::sync::atomic::AtomicBool::new(false),
            deep_scanning: std::sync::atomic::AtomicBool::new(false),
            lists_updating: std::sync::atomic::AtomicBool::new(false),
            update_attempt: Mutex::new(None),
            scan: Arc::default(),
            doctor: Arc::default(),
            diagnosis: Mutex::new(None),
            speed: Arc::default(),
            room: Arc::default(),
            room_check: Mutex::default(),
            outage_live: Mutex::default(),
            scan_opts: ScanOptions::default(),
            undos: Mutex::default(),
            token: "secret".into(),
            remote: false,
            demo: false,
        })
    }

    async fn status(req: HttpRequest<Body>) -> StatusCode {
        router(test_state(), Access::Local).oneshot(req).await.unwrap().status()
    }

    #[tokio::test]
    async fn serves_index_with_token() {
        let resp = router(test_state(), Access::Local)
            .oneshot(HttpRequest::get("/").header("host", "localhost:7878").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert!(String::from_utf8_lossy(&body).contains("secret"));
    }

    #[tokio::test]
    async fn blocks_dns_rebinding() {
        let req = HttpRequest::get("/").header("host", "evil.example:7878").body(Body::empty()).unwrap();
        assert_eq!(status(req).await, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn api_requires_token() {
        let req = HttpRequest::get("/api/state").header("host", "127.0.0.1:7878").body(Body::empty()).unwrap();
        assert_eq!(status(req).await, StatusCode::UNAUTHORIZED);
        let req = HttpRequest::get("/api/state")
            .header("host", "127.0.0.1:7878")
            .header("x-nattowok-token", "secret")
            .body(Body::empty())
            .unwrap();
        assert_eq!(status(req).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn quitting_stops_a_copy_opened_by_hand() {
        let ask = |state: &Shared, token: bool| {
            let mut req = HttpRequest::post("/api/quit").header("host", "localhost");
            if token {
                req = req.header("x-nattowok-token", "secret");
            }
            router(state.clone(), Access::Local).oneshot(req.body(Body::empty()).unwrap())
        };
        let state = test_state();
        assert_eq!(ask(&state, false).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(ask(&state, true).await.unwrap().status(), StatusCode::ACCEPTED);
        let stopped = tokio::time::timeout(Duration::from_secs(3), state.shutdown.notified()).await;
        assert!(stopped.is_ok(), "the server was told to stop");
        // The background copy is turned off with its own button, which also
        // keeps it from starting again at log-in.
        let mut state = test_state();
        Arc::get_mut(&mut state).unwrap().service_mode = true;
        assert_eq!(ask(&state, true).await.unwrap().status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn networks_endpoint_lists_known_networks() {
        let req = HttpRequest::get("/api/networks")
            .header("host", "localhost")
            .header("x-nattowok-token", "secret")
            .body(Body::empty())
            .unwrap();
        let resp = router(test_state(), Access::Local).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let list: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(list.is_array());
        let req = HttpRequest::get("/api/networks").header("host", "localhost").body(Body::empty()).unwrap();
        assert_eq!(status(req).await, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn presence_and_merge_endpoints() {
        let req = HttpRequest::get("/api/presence")
            .header("host", "localhost")
            .header("x-nattowok-token", "secret")
            .body(Body::empty())
            .unwrap();
        assert_eq!(status(req).await, StatusCode::OK);
        let req = HttpRequest::post("/api/devices/AA:AA:AA:AA:AA:AA/merge")
            .header("host", "localhost")
            .header("x-nattowok-token", "secret")
            .header("content-type", "application/json")
            .body(Body::from("{\"other\":\"BB:BB:BB:BB:BB:BB\"}"))
            .unwrap();
        assert_eq!(status(req).await, StatusCode::BAD_REQUEST);
    }

    fn get(path: &str, host: &str, token: Option<&str>, cookie: Option<&str>) -> HttpRequest<Body> {
        let mut r = HttpRequest::get(path).header("host", host);
        if let Some(t) = token {
            r = r.header("x-nattowok-token", t);
        }
        if let Some(c) = cookie {
            r = r.header("cookie", format!("{SESSION_COOKIE}={c}"));
        }
        r.body(Body::empty()).unwrap()
    }

    async fn body_text(resp: Response) -> String {
        String::from_utf8_lossy(&axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap()).into_owned()
    }

    #[tokio::test]
    async fn phones_must_pair_and_get_only_what_their_role_allows() {
        let dir = format!("nattowok-web-pair-{}", std::process::id());
        let state = test_state_in(&dir);
        state.settings.locked().value.phone_access = true;
        let host = "192.168.1.10:7878";
        let app = || router(state.clone(), Access::Paired { host: Some(host.into()), phone: true });
        let send = |req| async { app().oneshot(req).await.unwrap() };

        // Rebinding attempt with another host name.
        assert_eq!(send(get("/", "evil.example:7878", None, None)).await.status(), StatusCode::FORBIDDEN);
        // Not paired: the page sends you to pairing, the API refuses, and
        // the desktop token doesn't help.
        let resp = send(get("/", host, None, None)).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers()[header::LOCATION], "/pair");
        assert_eq!(send(get("/api/state", host, Some("secret"), None)).await.status(), StatusCode::UNAUTHORIZED);
        // The pairing page and its files are open to everyone.
        assert_eq!(send(get("/pair", host, None, None)).await.status(), StatusCode::OK);
        assert_eq!(send(get("/js/pair.js", host, None, None)).await.status(), StatusCode::OK);
        let manifest = body_text(send(get("/manifest.webmanifest", host, None, None)).await).await;
        assert!(manifest.contains("\"start_url\":\"/\""), "no secrets in the manifest: {manifest}");

        // Pair with a view-only code.
        let root = state.workspace.root().to_path_buf();
        let code = Pairing::update(&root, |p| p.new_code(Role::Viewer, Utc::now())).unwrap();
        let redeem = |code: &str| {
            HttpRequest::post("/api/pair")
                .header("host", host)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "code": code, "name": "Kim's phone" }).to_string()))
                .unwrap()
        };
        assert_eq!(send(redeem("WRONG-CODE")).await.status(), StatusCode::BAD_REQUEST);
        let resp = send(redeem(&code)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let set_cookie = resp.headers()[header::SET_COOKIE].to_str().unwrap().to_string();
        assert!(set_cookie.contains("HttpOnly") && set_cookie.contains("SameSite=Strict"), "{set_cookie}");
        let secret = set_cookie.split(';').next().unwrap().split_once('=').unwrap().1.to_string();
        assert_eq!(send(redeem(&code)).await.status(), StatusCode::BAD_REQUEST, "codes work once");

        // The page carries this session's own token and role.
        let page = body_text(send(get("/", host, None, Some(&secret))).await).await;
        let session = Pairing::load(&root).find(&secret, Utc::now()).cloned().unwrap();
        assert!(page.contains(&session.csrf) && page.contains("content=\"viewer\""));
        assert!(!page.contains("secret\""), "the desktop token isn't handed out");
        // Reading works with the session's token, not without it.
        assert_eq!(send(get("/api/state", host, Some(&session.csrf), Some(&secret))).await.status(), StatusCode::OK);
        assert_eq!(send(get("/api/state", host, None, Some(&secret))).await.status(), StatusCode::UNAUTHORIZED);
        // View only: no changes.
        let post = |path: &str| {
            HttpRequest::post(path)
                .header("host", host)
                .header("x-nattowok-token", &session.csrf)
                .header("cookie", format!("{SESSION_COOKIE}={secret}"))
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap()
        };
        assert_eq!(send(post("/api/scan")).await.status(), StatusCode::FORBIDDEN);
        let mut rename = post("/api/networks/router-000000000001");
        *rename.method_mut() = axum::http::Method::PATCH;
        *rename.body_mut() = Body::from(r#"{"name":"x"}"#);
        assert_eq!(send(rename).await.status(), StatusCode::FORBIDDEN);

        // An admin phone may scan but not manage pairing, alerts or the service.
        let code = Pairing::update(&root, |p| p.new_code(Role::Admin, Utc::now())).unwrap();
        let resp = send(redeem(&code)).await;
        let admin_secret = resp.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap()
            .1
            .to_string();
        let admin = Pairing::load(&root).find(&admin_secret, Utc::now()).cloned().unwrap();
        let admin_post = |path: &str| {
            HttpRequest::post(path)
                .header("host", host)
                .header("x-nattowok-token", &admin.csrf)
                .header("cookie", format!("{SESSION_COOKIE}={admin_secret}"))
                .header("content-type", "application/json")
                .body(Body::from("{\"role\":\"admin\"}"))
                .unwrap()
        };
        assert_eq!(send(admin_post("/api/phone/code")).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(send(admin_post("/api/alerts")).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(send(admin_post("/api/service")).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(send(admin_post("/api/quit")).await.status(), StatusCode::FORBIDDEN, "only at the computer itself");

        // Removing a session shuts it out at once.
        Pairing::update(&root, |p| p.revoke(&session.id)).unwrap();
        assert_eq!(
            send(get("/api/state", host, Some(&session.csrf), Some(&secret))).await.status(),
            StatusCode::UNAUTHORIZED
        );
        // Turning phone access off applies immediately, even to the admin phone.
        state.settings.locked().value.phone_access = false;
        assert_eq!(
            send(get("/api/state", host, Some(&admin.csrf), Some(&admin_secret))).await.status(),
            StatusCode::FORBIDDEN
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn security_headers_are_set() {
        let resp = router(test_state(), Access::Local).oneshot(get("/", "localhost:7878", None, None)).await.unwrap();
        let h = resp.headers();
        assert!(h["content-security-policy"].to_str().unwrap().contains("frame-ancestors 'none'"));
        assert_eq!(h["x-frame-options"], "DENY");
        assert_eq!(h["x-content-type-options"], "nosniff");
        assert_eq!(h["referrer-policy"], "no-referrer");
        // Rejections carry them too.
        let resp = router(test_state(), Access::Local).oneshot(get("/", "evil.example", None, None)).await.unwrap();
        assert_eq!(resp.headers()["x-frame-options"], "DENY");
        let resp = router(test_state(), Access::Local)
            .oneshot(get("/api/state", "localhost", Some("secret"), None))
            .await
            .unwrap();
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    }

    #[tokio::test]
    async fn settings_are_never_echoed() {
        let state = test_state();
        state
            .settings
            .lock()
            .unwrap()
            .value
            .alerts
            .push(crate::alerts::AlertTarget::Telegram { bot_token: "123:bottoken".into(), chat_id: "4567".into() });
        let resp =
            router(state, Access::Local).oneshot(get("/api/state", "localhost", Some("secret"), None)).await.unwrap();
        assert!(!body_text(resp).await.contains("bottoken"));
    }

    #[tokio::test]
    async fn unknown_device_is_404() {
        let req = HttpRequest::patch("/api/devices/AA:BB:CC:DD:EE:FF")
            .header("host", "localhost")
            .header("x-nattowok-token", "secret")
            .header("content-type", "application/json")
            .body(Body::from("{\"trusted\":true}"))
            .unwrap();
        assert_eq!(status(req).await, StatusCode::NOT_FOUND);
    }

    /// Sends a request with the page's token; returns the status, the
    /// version tag and the JSON answer (null when there's none).
    async fn send(
        state: &Shared,
        method: &str,
        path: &str,
        tag: Option<&str>,
    ) -> (StatusCode, Option<String>, serde_json::Value) {
        let mut req = HttpRequest::builder()
            .method(method)
            .uri(path)
            .header("host", "localhost:7878")
            .header("x-nattowok-token", "secret");
        if let Some(t) = tag {
            req = req.header("if-none-match", t);
        }
        let resp = router(state.clone(), Access::Local).oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
        let status = resp.status();
        let tag = resp.headers().get("etag").map(|v| v.to_str().unwrap().to_string());
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        (status, tag, serde_json::from_slice(&body).unwrap_or_default())
    }

    /// State over a copy of the demo network, in its own folder.
    fn seeded_state(name: &str) -> Shared {
        let dir = format!("nattowok-{name}-{}", std::process::id());
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join(&dir));
        let state = test_state_in(&dir);
        crate::demo::seed(&state.workspace).unwrap();
        let networks = std::fs::read_dir(state.workspace.root().join("networks")).unwrap();
        let key = networks.map(|e| e.unwrap().file_name().into_string().unwrap()).max().unwrap();
        let inv = Inventory::load(&state.workspace.dir(&key)).unwrap();
        *state.current.locked() = Current::new(&state.workspace, key, inv);
        state
    }

    #[tokio::test]
    async fn unchanged_state_isnt_sent_twice() {
        let state = seeded_state("etag");
        let (status, tag, body) = send(&state, "GET", "/api/state", None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body["report"]["devices"].as_array().unwrap().len() > 3);
        let mut tag = tag.unwrap();
        // Another test setting a damaged file aside changes the answer too,
        // so allow for that happening in between.
        let mut answer = send(&state, "GET", "/api/state", Some(&tag)).await;
        for _ in 0..3 {
            if answer.0 != StatusCode::OK {
                break;
            }
            tag = answer.1.unwrap();
            answer = send(&state, "GET", "/api/state", Some(&tag)).await;
        }
        assert_eq!((answer.0, answer.2), (StatusCode::NOT_MODIFIED, serde_json::Value::Null));
        settings(&state).update(state.workspace.root(), |s| s.outage_log = !s.outage_log).unwrap();
        assert_eq!(send(&state, "GET", "/api/state", Some(&tag)).await.0, StatusCode::OK);
        std::fs::remove_dir_all(state.workspace.root()).unwrap();
    }

    #[tokio::test]
    async fn removed_things_can_be_brought_back_once() {
        let state = seeded_state("undo");
        let before = current(&state).inv.clone();
        let id = before.last_report.as_ref().unwrap().devices[2].id.clone();
        let (status, _, r) = send(&state, "DELETE", &format!("/api/devices/{id}"), None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!current(&state).inv.devices.contains_key(&id));
        let undo = format!("/api/undo/{}", r["undo"].as_str().unwrap());
        assert_eq!(send(&state, "POST", &undo, None).await.0, StatusCode::NO_CONTENT);
        assert_eq!(
            serde_json::to_value(&current(&state).inv).unwrap(),
            serde_json::to_value(&before).unwrap(),
            "exactly as it was"
        );
        assert_eq!(send(&state, "POST", &undo, None).await.0, StatusCode::GONE);

        let target = alerts::AlertTarget::Webhook { url: "https://example.com/very-secret".into() };
        let path = format!("/api/alerts/{}", target.id());
        settings(&state).update(state.workspace.root(), |s| s.alerts.push(target.clone())).unwrap();
        let (_, _, r) = send(&state, "DELETE", &path, None).await;
        assert!(!r.to_string().contains("very-secret"));
        assert!(settings(&state).value.alerts.is_empty());
        send(&state, "POST", &format!("/api/undo/{}", r["undo"].as_str().unwrap()), None).await;
        assert_eq!(settings(&state).value.alerts, [target]);
        std::fs::remove_dir_all(state.workspace.root()).unwrap();
    }

    #[tokio::test]
    async fn deleting_everything_also_clears_what_the_page_shows() {
        let state = seeded_state("delete");
        settings(&state).update(state.workspace.root(), |s| s.auto_scan_minutes = 60).unwrap();
        assert_eq!(send(&state, "DELETE", "/api/data", None).await.0, StatusCode::NO_CONTENT);
        let (_, _, body) = send(&state, "GET", "/api/state", None).await;
        assert!(body["report"].is_null() && body["events"].as_array().unwrap().is_empty());
        assert_eq!(body["settings"]["auto_scan_minutes"], 0);
        std::fs::remove_dir_all(state.workspace.root()).unwrap();
    }

    #[tokio::test]
    async fn checking_a_warning_again_says_what_it_found() {
        let state = seeded_state("recheck");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // A device at this computer's own address, with a port that's really open.
        let id = {
            let mut cur = current(&state);
            let id = cur.inv.last_report.as_ref().unwrap().devices[2].id.clone();
            let open = |list: &mut Vec<OpenPort>| {
                *list = vec![
                    OpenPort { port, service: "x".into(), banner: None },
                    OpenPort { port: 23, service: "x".into(), banner: None },
                ]
            };
            cur.update(&state.workspace, |inv| {
                let k = inv.devices.get_mut(&id).unwrap();
                k.snapshot.ip = std::net::Ipv4Addr::LOCALHOST;
                k.snapshot.mac = None;
                open(&mut k.snapshot.open_ports);
                open(
                    &mut inv.last_report.as_mut().unwrap().devices.iter_mut().find(|d| d.id == id).unwrap().open_ports,
                );
            })
            .unwrap();
            id
        };
        let check = |finding: String| {
            let state = state.clone();
            async move { send(&state, "POST", &format!("/api/findings/{finding}/check"), None).await }
        };
        assert_eq!(check(format!("port-{port}:{id}")).await.2["result"], "still");
        assert_eq!(check("wifi-open:x".into()).await.0, StatusCode::BAD_REQUEST);
        // Nothing listens on Telnet here, and this computer answers.
        assert_eq!(check(format!("port-23:{id}")).await.2["result"], "fixed");
        let (_, _, events) = send(&state, "GET", "/api/events", None).await;
        assert_eq!(events[0]["kind"], "finding_fixed");
        assert!(events[0]["message"].as_str().unwrap().contains("Telnet"));
        let view = current(&state).inv.current_view().unwrap();
        assert!(!view.devices.iter().any(|d| d.id == id && d.has_port(23)));
        std::fs::remove_dir_all(state.workspace.root()).unwrap();
    }

    #[test]
    fn found_devices_gain_detail_and_are_cleared_at_the_end() {
        let job = Arc::new(Mutex::new(Job { running: true, ..Default::default() }));
        let found = found_into(job.clone());
        let at = |name: Option<&str>, vendor: Option<&str>| scan::Found {
            ip: std::net::Ipv4Addr::new(192, 0, 2, 9),
            name: name.map(Into::into),
            vendor: vendor.map(Into::into),
            router: false,
            this_computer: false,
        };
        found(at(None, None));
        found(at(None, Some("Maker")));
        found(at(Some("tv"), None));
        assert_eq!(job.locked().found, [at(Some("tv"), Some("Maker"))]);
        finish(&job, 0, None);
        found(at(None, None));
        assert!(job.locked().found.is_empty());
    }
}
