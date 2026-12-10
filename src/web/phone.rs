//! Phone access: a second listener on the local network with its own key.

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

/// The link phones open, when phone access is on.
pub(super) fn phone_link(state: &AppState) -> Option<String> {
    let port = *state.port.get()?;
    let ip = lan_ip(state).ok()?;
    if state.remote {
        return Some(format!("http://{ip}:{port}/?key={}", state.token));
    }
    let s = settings(state);
    let key = s.phone_key.clone().filter(|_| s.phone_access)?;
    Some(format!("http://{ip}:{port}/?key={key}"))
}

/// Starts, moves or stops the phone listener to match the settings and the
/// computer's current address. Safe to call often.
pub(super) async fn sync_phone(state: &Shared) {
    let wanted = {
        let s = settings(state);
        s.phone_access && s.phone_key.is_some()
    };
    let Some(&port) = state.port.get() else { return };
    // With --listen on all addresses, the main listener already serves phones.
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
            let app = router(state.clone(), Access::Phone { host: addr.to_string() });
            let task = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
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

pub(super) async fn phone_status(State(state): State<Shared>) -> Json<serde_json::Value> {
    let link = phone_link(&state);
    Json(json!({
        "enabled": link.is_some(),
        "always_on": state.remote,
        "url": link,
        "qr_svg": link.as_deref().and_then(qr_svg),
    }))
}

#[derive(Deserialize)]
pub(super) struct PhoneUpdate {
    enabled: Option<bool>,
    #[serde(default)]
    new_key: bool,
}

pub(super) async fn update_phone(
    State(state): State<Shared>,
    Json(update): Json<PhoneUpdate>,
) -> ApiResult<Json<serde_json::Value>> {
    {
        let mut s = settings(&state);
        if let Some(on) = update.enabled {
            s.phone_access = on;
        }
        if update.new_key || (s.phone_access && s.phone_key.is_none()) {
            s.phone_key = Some(random_token());
        }
        s.save(state.workspace.root())?;
    }
    sync_phone(&state).await;
    Ok(phone_status(State(state)).await)
}
