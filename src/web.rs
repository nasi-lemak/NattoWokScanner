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

use devices::*;
use internet::*;
use jobs::*;
use phone::*;
use settings_api::*;

const INDEX: &str = include_str!("../web/index.html");
/// The dashboard's scripts, in the order index.html loads them.
const SCRIPTS: &[(&str, &str)] = &[
    ("i18n.js", include_str!("../web/js/i18n.js")),
    ("lang-ms.js", include_str!("../web/js/lang-ms.js")),
    ("lang-zh-CN.js", include_str!("../web/js/lang-zh-CN.js")),
    ("lang-id.js", include_str!("../web/js/lang-id.js")),
    ("lang-ta.js", include_str!("../web/js/lang-ta.js")),
    ("core.js", include_str!("../web/js/core.js")),
    ("devices.js", include_str!("../web/js/devices.js")),
    ("review.js", include_str!("../web/js/review.js")),
    ("security.js", include_str!("../web/js/security.js")),
    ("internet.js", include_str!("../web/js/internet.js")),
    ("room.js", include_str!("../web/js/room.js")),
    ("timeline.js", include_str!("../web/js/timeline.js")),
    ("drawer.js", include_str!("../web/js/drawer.js")),
    ("events.js", include_str!("../web/js/events.js")),
];

async fn script(Path(name): Path<String>) -> Response {
    match SCRIPTS.iter().find(|(n, _)| *n == name) {
        Some((_, body)) => asset("text/javascript; charset=utf-8", body),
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
async fn manifest(Extension(page): Extension<PageAccess>, Query(q): Query<KeyQuery>) -> Response {
    if page.require_key && q.key.as_deref() != Some(page.token.as_str()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let start = if page.require_key { format!("/?key={}", page.token) } else { "/".to_string() };
    let body = json!({
        "name": "NattoWok Scanner",
        "short_name": "NattoWok",
        "description": "See every device on your network and what needs attention.",
        "start_url": start,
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
    ([(header::CONTENT_TYPE, "application/manifest+json"), (header::CACHE_CONTROL, "no-store")], body.to_string())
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
        if now.is_some()
            && now != self.mtime
            && let Ok(inv) = Inventory::load(&ws.dir(&self.key))
        {
            self.inv = inv;
            self.mtime = now;
        }
    }

    fn save(&mut self, ws: &Workspace) -> Result<()> {
        ws.save(&self.key, &self.inv)?;
        self.mtime = modified(ws, &self.key);
        Ok(())
    }
}

pub struct AppState {
    workspace: Workspace,
    current: Mutex<Current>,
    scan: Arc<Mutex<Job>>,
    doctor: Arc<Mutex<Job>>,
    diagnosis: Mutex<Option<Diagnosis>>,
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
    port: std::sync::OnceLock<u16>,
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
    /// When the last automatic check was tried, so a failing one waits an hour.
    #[cfg_attr(not(feature = "tls"), allow(dead_code))]
    update_attempt: Mutex<Option<DateTime<Utc>>>,
    token: String,
    remote: bool,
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

    fn save(&mut self, root: &std::path::Path) -> Result<()> {
        self.value.save(root)?;
        self.mtime = settings_mtime(root);
        Ok(())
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
    let mut s = state.settings.lock().unwrap();
    let now = settings_mtime(state.workspace.root());
    if now.is_some() && now != s.mtime {
        s.value = Settings::load(state.workspace.root());
        s.mtime = now;
    }
    s
}

/// The current network's inventory, re-read first if the CLI changed it.
fn current(state: &AppState) -> MutexGuard<'_, Current> {
    let mut cur = state.current.lock().unwrap();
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
    /// This computer, via localhost (or everyone, with `--listen` and a key).
    Local,
    /// Devices on the local network, addressed exactly as `host`, with the
    /// phone key from the settings.
    Phone { host: String },
}

/// The token a request must carry, decided by the guard.
#[derive(Clone)]
struct PageAccess {
    token: String,
    require_key: bool,
}

async fn guard(State((state, access)): State<(Shared, Access)>, mut req: Request, next: Next) -> Response {
    let page = match &access {
        Access::Local => {
            if !state.remote && !host_is_local(req.headers()) {
                return (StatusCode::FORBIDDEN, "NattoWok only answers requests addressed to localhost.")
                    .into_response();
            }
            PageAccess { token: state.token.clone(), require_key: state.remote }
        }
        Access::Phone { host } => {
            // Exact Host match blocks DNS-rebinding, as for localhost.
            if req.headers().get(header::HOST).and_then(|h| h.to_str().ok()) != Some(host.as_str()) {
                return (StatusCode::FORBIDDEN, format!("NattoWok only answers requests addressed to {host}."))
                    .into_response();
            }
            // Read live, so turning access off or making a new link applies at once.
            let s = settings(&state);
            match s.phone_key.clone().filter(|_| s.phone_access) {
                Some(key) => PageAccess { token: key, require_key: true },
                None => return (StatusCode::FORBIDDEN, "Phone access to NattoWok is turned off.").into_response(),
            }
        }
    };
    if req.uri().path().starts_with("/api/") {
        let token = req.headers().get("x-nattowok-token").and_then(|v| v.to_str().ok());
        if token != Some(page.token.as_str()) {
            return ApiError(StatusCode::UNAUTHORIZED, "missing or wrong access token; reload the page".into())
                .into_response();
        }
    }
    req.extensions_mut().insert(page);
    next.run(req).await
}

#[derive(Deserialize)]
struct KeyQuery {
    key: Option<String>,
}

async fn index(Extension(page): Extension<PageAccess>, Query(q): Query<KeyQuery>) -> Response {
    if page.require_key && q.key.as_deref() != Some(page.token.as_str()) {
        return (
            StatusCode::UNAUTHORIZED,
            Html(
                "<p>This link is missing its access key or has been replaced. Scan the QR code in NattoWok again.</p>",
            ),
        )
            .into_response();
    }
    let key = if page.require_key { format!("?key={}", page.token) } else { String::new() };
    let page = INDEX
        .replace("__NATTOWOK_TOKEN__", &page.token)
        .replace("__MANIFEST_KEY__", &key)
        .replace("__VERSION__", env!("CARGO_PKG_VERSION"));
    ([(header::CACHE_CONTROL, "no-store")], Html(page)).into_response()
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    ([(header::CONTENT_TYPE, content_type), (header::CACHE_CONTROL, "no-cache")], body).into_response()
}

async fn state_json(State(state): State<Shared>) -> Json<serde_json::Value> {
    let cur = current(&state);
    let events: Vec<_> = cur.inv.events.iter().rev().take(300).cloned().collect();
    let since = Utc::now() - chrono::Duration::days(crate::store::PRESENCE_DAYS + 1);
    let scan_log: Vec<_> = cur.inv.scan_log.iter().filter(|t| **t >= since).collect();
    let settings = settings(&state).clone();
    let next_scan_at = next_scan_due(&state, &cur, &settings);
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
        "alerts": settings.alerts.iter().map(|a| a.describe()).collect::<Vec<_>>(),
    });
    Json(json!({
        "settings": settings_view,
        "scan_log": scan_log,
        "watch_gap_hours": crate::store::WATCH_GAP_HOURS,
        "next_scan_at": next_scan_at,
        "service_mode": state.service_mode,
        "version": env!("CARGO_PKG_VERSION"),
        "network_key": cur.key,
        "networks": state.workspace.networks(&cur.key).len(),
        "report": cur.inv.current_view(),
        "events": events,
        "scan": *state.scan.lock().unwrap(),
        "doctor": *state.doctor.lock().unwrap(),
        "speed": *state.speed.lock().unwrap(),
        "speed_history": speed_history(&state),
        "diagnosis": *state.diagnosis.lock().unwrap(),
        "room": *state.room.lock().unwrap(),
        "room_check": *state.room_check.lock().unwrap(),
        "room_guide": crate::room::guide(),
        "outages": outage_view(&state, &cur.key, Some(7)),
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
        "coverage": coverage_view(&state, &cur.key),
        "plan": plan_view(&state, &cur.key, &settings),
    }))
}

fn progress_into(job: Arc<Mutex<Job>>) -> scan::Progress {
    Arc::new(move |phase: &str, p: f32| {
        let mut j = job.lock().unwrap();
        j.phase = phase.to_string();
        j.progress = p;
    })
}

fn begin(job: &Mutex<Job>) -> ApiResult<()> {
    let mut j = job.lock().unwrap();
    if j.running {
        return Err(ApiError(StatusCode::CONFLICT, "already running".into()));
    }
    *j = Job { running: true, phase: "Starting".into(), ..Default::default() };
    Ok(())
}

fn finish(job: &Mutex<Job>, error: Option<String>) {
    let mut j = job.lock().unwrap();
    j.running = false;
    j.progress = 1.0;
    j.error = error;
    j.finished_at = Some(Utc::now());
}

pub fn router(state: Shared, access: Access) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/js/{name}", get(script))
        .route("/style.css", get(|| async { asset("text/css; charset=utf-8", STYLE) }))
        .route("/icon.svg", get(|| async { asset("image/svg+xml", ICON) }))
        .route("/icons/{name}", get(png_icon))
        .route("/apple-touch-icon.png", get(|| png_icon(Path("apple-touch-icon.png".into()))))
        .route("/manifest.webmanifest", get(manifest))
        .route("/api/state", get(state_json))
        .route("/api/scan", post(start_scan))
        .route("/api/doctor", post(start_doctor))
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
        .route("/api/devices/{id}", patch(update_device).delete(forget_device))
        .route("/api/devices/{id}/wake", post(wake_device))
        .route("/api/devices/{id}/deep-scan", post(deep_scan))
        .route("/api/devices/{id}/why", post(why_device))
        .route("/api/devices/{id}/merge", post(merge_devices))
        .route("/api/devices/{id}/not-same", post(not_same))
        .route("/api/presence", get(presence))
        .route("/api/findings/{id}/ignore", post(ignore_finding).delete(unignore_finding))
        .route("/api/export/{format}", get(export))
        .route("/api/settings", patch(update_settings))
        .route("/api/notify-test", post(test_notification))
        .route("/api/alerts", post(add_alert))
        .route("/api/alerts/test", post(test_alerts))
        .route("/api/alerts/{index}", axum::routing::delete(remove_alert))
        .route("/api/phone", get(phone_status).post(update_phone))
        .layer(middleware::from_fn_with_state((state.clone(), access), guard))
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
async fn already_running(addr: SocketAddr) -> bool {
    let probe_addr = if addr.ip().is_unspecified() { SocketAddr::from(([127, 0, 0, 1], addr.port())) } else { addr };
    crate::http::get(probe_addr, &format!("localhost:{}", addr.port()), "/", Duration::from_secs(2))
        .await
        .is_ok_and(|r| r.body.contains("nattowok-token"))
}

pub async fn serve(opts: ServeOptions) -> Result<()> {
    let workspace = Workspace::new(opts.data_dir);
    let (key, inventory) = workspace.load_current(opts.scan_opts.interface.as_deref())?;
    let settings = SettingsCell::new(workspace.root());
    let current = Current::new(&workspace, key, inventory.clone());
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
        port: std::sync::OnceLock::new(),
        service_mode: opts.service_mode,
        bg_installed: std::sync::atomic::AtomicBool::new(crate::service::installed()),
        shutdown: tokio::sync::Notify::new(),
        handover: std::sync::atomic::AtomicBool::new(false),
        update_checking: std::sync::atomic::AtomicBool::new(false),
        update_attempt: Mutex::new(None),
        token: token.clone(),
        remote,
    });
    let listener = match tokio::net::TcpListener::bind(opts.listen).await {
        Ok(l) => l,
        // Most likely the background service: just open that one.
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && already_running(opts.listen).await => {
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
    let _ = state.port.set(addr.port());
    let url = if remote { format!("http://{addr}/?key={token}") } else { format!("http://localhost:{}/", addr.port()) };
    println!("NattoWok dashboard: {url}");
    if remote {
        println!("Anyone with this link can see your scan results. Press Ctrl+C to stop.");
    } else {
        println!("Only this computer can open it. Press Ctrl+C to stop.");
    }
    if opts.open_browser {
        open_browser(&url);
    }
    if opts.scan_on_start || !has_report {
        let _ = spawn_scan(state.clone(), opts.service_mode);
    }
    sync_phone(&state).await;
    if let Some(link) = phone_link(&state) {
        println!("Phones on your network can open: {link}");
    }
    tokio::spawn(auto_scan_loop(state.clone()));
    spawn_outage_monitor(state.clone());
    #[cfg(feature = "tls")]
    tokio::spawn(speed_schedule_loop(state.clone()));
    let stop = state.clone();
    axum::serve(listener, router(state.clone(), Access::Local))
        .with_graceful_shutdown(async move {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = stop.shutdown.notified() => {}
            }
        })
        .await?;
    if state.handover.load(std::sync::atomic::Ordering::Relaxed) {
        if let Some(phone) = state.phone.lock().unwrap().take() {
            phone.task.abort();
        }
        match crate::service::start() {
            Ok(()) => println!("NattoWok now runs in the background: http://localhost:{}/", addr.port()),
            Err(e) => eprintln!("couldn't start the background service: {e:#}"),
        }
    }
    Ok(())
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
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use tower::ServiceExt;

    fn test_state() -> Shared {
        Arc::new(AppState {
            workspace: Workspace::new(std::env::temp_dir().join(format!("nattowok-web-{}", std::process::id()))),
            current: Mutex::new(Current { key: "test".into(), inv: Inventory::default(), mtime: None }),
            settings: Mutex::new(SettingsCell { value: Settings::default(), mtime: None }),
            phone: Mutex::new(None),
            port: std::sync::OnceLock::new(),
            service_mode: false,
            bg_installed: std::sync::atomic::AtomicBool::new(false),
            shutdown: tokio::sync::Notify::new(),
            handover: std::sync::atomic::AtomicBool::new(false),
            update_checking: std::sync::atomic::AtomicBool::new(false),
            update_attempt: Mutex::new(None),
            scan: Arc::default(),
            doctor: Arc::default(),
            diagnosis: Mutex::new(None),
            speed: Arc::default(),
            room: Arc::default(),
            room_check: Mutex::default(),
            outage_live: Mutex::default(),
            scan_opts: ScanOptions::default(),
            token: "secret".into(),
            remote: false,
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

    #[tokio::test]
    async fn phone_access_needs_its_own_key_and_address() {
        let state = test_state();
        {
            let mut s = state.settings.lock().unwrap();
            s.value.phone_access = true;
            s.value.phone_key = Some("phonekey".into());
        }
        let app = || router(state.clone(), Access::Phone { host: "192.168.1.10:7878".into() });
        let get = |path: &str, host: &str, token: Option<&str>| {
            let mut r = HttpRequest::get(path).header("host", host);
            if let Some(t) = token {
                r = r.header("x-nattowok-token", t);
            }
            r.body(Body::empty()).unwrap()
        };
        let code = |r: Response| r.status();
        // Rebinding attempt with another host name.
        assert_eq!(
            code(app().oneshot(get("/?key=phonekey", "evil.example:7878", None)).await.unwrap()),
            StatusCode::FORBIDDEN
        );
        // No key, wrong key, the desktop token: all refused.
        assert_eq!(code(app().oneshot(get("/", "192.168.1.10:7878", None)).await.unwrap()), StatusCode::UNAUTHORIZED);
        assert_eq!(
            code(app().oneshot(get("/api/state", "192.168.1.10:7878", Some("secret"))).await.unwrap()),
            StatusCode::UNAUTHORIZED
        );
        // The phone key works, and the page carries it.
        let resp = app().oneshot(get("/?key=phonekey", "192.168.1.10:7878", None)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert!(String::from_utf8_lossy(&body).contains("phonekey"));
        assert_eq!(
            code(app().oneshot(get("/api/state", "192.168.1.10:7878", Some("phonekey"))).await.unwrap()),
            StatusCode::OK
        );
        // The home-screen manifest only hands its keyed start address to
        // someone who already has the key.
        assert_eq!(
            code(app().oneshot(get("/manifest.webmanifest", "192.168.1.10:7878", None)).await.unwrap()),
            StatusCode::UNAUTHORIZED
        );
        let resp = app().oneshot(get("/manifest.webmanifest?key=phonekey", "192.168.1.10:7878", None)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let manifest: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(manifest["start_url"], "/?key=phonekey");
        // Turning it off applies immediately.
        state.settings.lock().unwrap().value.phone_access = false;
        assert_eq!(
            code(app().oneshot(get("/api/state", "192.168.1.10:7878", Some("phonekey"))).await.unwrap()),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn settings_are_never_echoed() {
        let state = test_state();
        state.settings.lock().unwrap().value.phone_key = Some("phonekey".into());
        let req = HttpRequest::get("/api/state")
            .header("host", "localhost")
            .header("x-nattowok-token", "secret")
            .body(Body::empty())
            .unwrap();
        let resp = router(state, Access::Local).oneshot(req).await.unwrap();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert!(!String::from_utf8_lossy(&body).contains("phonekey"));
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
}
