//! Phone access: a second listener on the local network for paired devices.
//!
//! Off by default. When on, it only runs on the network it was turned on
//! for, and every phone or browser must pair with a one-time code (see
//! [`crate::pairing`]) before it sees anything.

use super::*;

pub struct PhoneListener {
    pub(super) addr: SocketAddr,
    pub(super) task: tokio::task::JoinHandle<()>,
}

/// This computer's address on the local network.
pub(super) fn lan_ip(state: &AppState) -> Result<std::net::Ipv4Addr> {
    let ip = netinfo::detect(state.scan_opts.interface.as_deref(), None)?.ip;
    anyhow::ensure!(!ip.is_loopback() && !ip.is_link_local(), "this computer has no usable local network address");
    Ok(ip)
}

/// The address other devices open, when they can.
pub(super) fn lan_address(state: &AppState) -> Option<String> {
    let port = *state.port.get()?;
    let ip = lan_ip(state).ok()?;
    Some(format!("http://{ip}:{port}"))
}

/// Why phone access is on but not offered right now.
fn paused(state: &AppState, s: &Settings) -> Option<&'static str> {
    let here = current(state).key.clone();
    match &s.phone_network {
        Some(network) if *network != here => Some("other_network"),
        _ => None,
    }
}

/// Starts, moves or stops the phone listener to match the settings, the
/// network and the computer's current address. Safe to call often.
pub(super) async fn sync_phone(state: &Shared) {
    let wanted = {
        let s = settings(state).clone();
        s.phone_access && paused(state, &s).is_none()
    };
    let Some(&port) = state.port.get() else { return };
    // With --listen on all addresses, the main listener already serves them.
    if state.remote {
        return;
    }
    let target = if wanted { lan_ip(state).ok().map(|ip| SocketAddr::from((ip, port))) } else { None };
    let running = state.phone.lock().unwrap().as_ref().map(|p| p.addr);
    if running == target {
        return;
    }
    if let Some(old) = state.phone.lock().unwrap().take() {
        old.task.abort();
    }
    let Some(addr) = target else { return };
    match tokio::net::TcpListener::bind(addr).await {
        Ok(listener) => {
            let app = router(state.clone(), Access::Paired { host: Some(addr.to_string()), phone: true });
            let task = tokio::spawn(async move {
                let _ = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await;
            });
            *state.phone.lock().unwrap() = Some(PhoneListener { addr, task });
        }
        Err(e) => eprintln!("couldn't open phone access on {addr}: {e}"),
    }
}

pub(super) fn qr_svg(text: &str) -> Option<String> {
    use qrcode::render::svg;
    let code = qrcode::QrCode::new(text.as_bytes()).ok()?;
    Some(
        code.render::<svg::Color>()
            .min_dimensions(200, 200)
            .dark_color(svg::Color("#000"))
            .light_color(svg::Color("#fff"))
            .build(),
    )
}

/// Phone access, the active pairing code and the paired devices (for the
/// person at the computer only).
pub(super) async fn phone_status(State(state): State<Shared>) -> Json<serde_json::Value> {
    let s = settings(&state).clone();
    let now = Utc::now();
    let mut pairing = Pairing::load(state.workspace.root());
    pairing.prune(now);
    let running = state.phone.lock().unwrap().is_some() || state.remote;
    Json(json!({
        "enabled": s.phone_access || state.remote,
        "always_on": state.remote,
        "running": running,
        "paused": if s.phone_access { paused(&state, &s) } else { None },
        "address": lan_address(&state),
        "code": pairing.active_code(now).map(|c| json!({ "role": c.role, "expires": c.created + chrono::Duration::minutes(crate::pairing::CODE_MINUTES) })),
        "sessions": pairing.sessions.iter().map(|x| json!({
            "id": x.id,
            "name": x.name,
            "role": x.role,
            "created": x.created,
            "last_used": x.last_used,
            "last_ip": x.last_ip,
            "expires": x.expires(),
        })).collect::<Vec<_>>(),
    }))
}

#[derive(Deserialize)]
pub(super) struct PhoneUpdate {
    enabled: Option<bool>,
    /// Allow it on the network this computer is on now (after it paused
    /// because the computer moved).
    #[serde(default)]
    here: bool,
}

pub(super) async fn update_phone(
    State(state): State<Shared>,
    Json(update): Json<PhoneUpdate>,
) -> ApiResult<Json<serde_json::Value>> {
    let here = current(&state).key.clone();
    settings(&state).update(state.workspace.root(), |s| {
        if let Some(on) = update.enabled {
            s.phone_access = on;
            if on {
                s.phone_network = Some(here.clone());
            }
        }
        if update.here {
            s.phone_network = Some(here);
        }
    })?;
    sync_phone(&state).await;
    Ok(phone_status(State(state)).await)
}

#[derive(Deserialize)]
pub(super) struct CodeRequest {
    #[serde(default)]
    role: Role,
}

/// Makes a one-time pairing code (replacing any earlier one).
pub(super) async fn new_pairing_code(
    State(state): State<Shared>,
    Json(req): Json<CodeRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let now = Utc::now();
    let code = Pairing::update(state.workspace.root(), |p| p.new_code(req.role, now))?;
    let address = lan_address(&state);
    // The code rides in the fragment, which browsers never send to servers
    // or put in Referer headers.
    let url = address.as_ref().map(|a| format!("{a}/pair#code={code}"));
    Ok(Json(json!({
        "code": crate::pairing::display_code(&code),
        "role": req.role,
        "expires": now + chrono::Duration::minutes(crate::pairing::CODE_MINUTES),
        "address": address.map(|a| format!("{a}/pair")),
        "qr_svg": url.as_deref().and_then(qr_svg),
    })))
}

pub(super) async fn unpair(State(state): State<Shared>, Path(id): Path<String>) -> ApiResult<StatusCode> {
    if !Pairing::update(state.workspace.root(), |p| p.revoke(&id))? {
        return Err(not_found("paired device"));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn unpair_all(State(state): State<Shared>) -> ApiResult<Json<serde_json::Value>> {
    let n = Pairing::update(state.workspace.root(), |p| p.revoke_all())?;
    Ok(Json(json!({ "removed": n })))
}

const PAIR_PAGE: &str = include_str!("../../web/pair.html");

/// The page a device opens to pair.
pub(super) async fn pair_page() -> Response {
    ([(header::CACHE_CONTROL, "no-store")], Html(PAIR_PAGE.replace("__VERSION__", env!("CARGO_PKG_VERSION"))))
        .into_response()
}

#[derive(Deserialize)]
pub(super) struct Redeem {
    code: String,
    #[serde(default)]
    name: String,
}

/// Trades a pairing code for a session cookie.
pub(super) async fn redeem_code(State(state): State<Shared>, req: Request) -> Response {
    let now = Utc::now();
    let ip = client_ip(&req);
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), 4096).await else {
        return ApiError(StatusCode::PAYLOAD_TOO_LARGE, "too much data".into()).into_response();
    };
    let Ok(body) = serde_json::from_slice::<Redeem>(&bytes) else {
        return ApiError(StatusCode::BAD_REQUEST, "expected a pairing code".into()).into_response();
    };
    let result = Pairing::update(state.workspace.root(), |p| p.redeem(&body.code, &body.name, ip, now));
    match result {
        Ok(Ok((session, secret))) => {
            let max_age = crate::pairing::MAX_DAYS * 24 * 3600;
            // HttpOnly: the page's scripts can't read it. SameSite=Strict:
            // other websites can't make the browser send it.
            let cookie = format!("{SESSION_COOKIE}={secret}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}");
            (
                [(header::SET_COOKIE, cookie), (header::CACHE_CONTROL, "no-store".to_string())],
                Json(json!({ "paired": true, "name": session.name, "role": session.role })),
            )
                .into_response()
        }
        Ok(Err(e)) => {
            let status = match e {
                crate::pairing::PairError::TooMany => StatusCode::TOO_MANY_REQUESTS,
                _ => StatusCode::BAD_REQUEST,
            };
            ApiError(status, e.to_string()).into_response()
        }
        Err(e) => ApiError::from(e).into_response(),
    }
}

/// "Unpair this device", from the device itself.
pub(super) async fn unpair_self(State(state): State<Shared>, headers: HeaderMap) -> Response {
    if let Some(secret) = cookie(&headers, SESSION_COOKIE) {
        let root = state.workspace.root();
        let now = Utc::now();
        if let Some(id) = Pairing::load(root).find(secret, now).map(|s| s.id.clone()) {
            let _ = Pairing::update(root, |p| p.revoke(&id));
        }
    }
    let clear = format!("{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0");
    ([(header::SET_COOKIE, clear)], StatusCode::NO_CONTENT).into_response()
}
