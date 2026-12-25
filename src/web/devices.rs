//! Actions on single devices, findings and exports.

use super::*;

pub(super) async fn update_device(
    State(state): State<Shared>,
    Path(id): Path<String>,
    Json(update): Json<DeviceUpdate>,
) -> ApiResult<StatusCode> {
    let mut cur = current(&state);
    cur.update(&state.workspace, |inv| inv.update(&id, update).is_some())?
        .then_some(())
        .ok_or_else(|| not_found("device"))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn forget_device(
    State(state): State<Shared>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut cur = current(&state);
    let device = Box::new(cur.update(&state.workspace, |inv| inv.forget(&id))?.ok_or_else(|| not_found("device"))?);
    Ok(removed(&state, Removed::Device { network: cur.key.clone(), device }))
}

/// Forgets every device that hasn't been seen for months and that nobody
/// named or wrote anything about. One undo brings them all back.
pub(super) async fn forget_long_gone(State(state): State<Shared>) -> ApiResult<Json<serde_json::Value>> {
    let mut cur = current(&state);
    let devices = cur.update(&state.workspace, |inv| inv.forget_long_gone(crate::store::LONG_GONE_DAYS, Utc::now()))?;
    let count = devices.len();
    let undo = state.undos.locked().keep(Removed::Devices { network: cur.key.clone(), devices });
    Ok(Json(json!({ "undo": undo, "count": count })))
}

pub(super) async fn wake_device(
    State(state): State<Shared>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let (mac, broadcast) = {
        let cur = current(&state);
        let inv = &cur.inv;
        let known = inv.devices.get(&id).ok_or_else(|| not_found("device"))?;
        let mac = known
            .snapshot
            .mac
            .clone()
            .ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, "this device's hardware address is unknown".into()))?;
        let broadcast =
            inv.last_report.as_ref().map(|r| netinfo::broadcast(&r.network)).unwrap_or(std::net::Ipv4Addr::BROADCAST);
        (mac, broadcast)
    };
    wol::wake(&mac, broadcast).await?;
    Ok(Json(json!({ "sent_to": mac })))
}

pub(super) async fn deep_scan(State(state): State<Shared>, Path(id): Path<String>) -> ApiResult<Json<Vec<OpenPort>>> {
    let _running = OneAtATime::start(&state.deep_scanning, "A port check")?;
    let ip = {
        let cur = current(&state);
        cur.inv.devices.get(&id).ok_or_else(|| not_found("device"))?.snapshot.ip
    };
    let limit = Arc::new(tokio::sync::Semaphore::new(256));
    let open = probe::scan_ports(ip, &probe::deep_ports(), std::time::Duration::from_millis(800), limit).await;
    let described = probe::describe_ports(ip, &open).await;
    let mut cur = current(&state);
    cur.update(&state.workspace, |inv| {
        if let Some(report) = inv.last_report.as_mut()
            && let Some(d) = report.devices.iter_mut().find(|d| d.id == id)
        {
            d.open_ports = described.clone();
            d.findings = security::device_findings(d);
        }
        if let Some(k) = inv.devices.get_mut(&id) {
            k.snapshot.open_ports = described.clone();
        }
    })?;
    Ok(Json(described))
}

/// "Why can't I print or cast to it?"
pub(super) async fn why_device(
    State(state): State<Shared>,
    Path(id): Path<String>,
) -> ApiResult<Json<crate::reach::Help>> {
    let (device, inv) = {
        let cur = current(&state);
        let view = cur.inv.current_view().ok_or_else(|| not_found("scan"))?;
        let device = view.devices.into_iter().find(|d| d.id == id).ok_or_else(|| not_found("device"))?;
        (device, cur.inv.clone())
    };
    let info = netinfo::detect(state.scan_opts.interface.as_deref(), None)
        .map_err(|e| ApiError(StatusCode::SERVICE_UNAVAILABLE, format!("{e:#}")))?;
    Ok(Json(crate::reach::diagnose(&device, &inv, &info).await))
}

#[derive(Deserialize)]
pub(super) struct OtherDevice {
    other: String,
}

/// "These two entries are the same device": keep `id`, fold `other` into it.
pub(super) async fn merge_devices(
    State(state): State<Shared>,
    Path(id): Path<String>,
    Json(body): Json<OtherDevice>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut cur = current(&state);
    let name = cur
        .update(&state.workspace, |inv| inv.merge(&id, &body.other))?
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("{e:#}")))?;
    Ok(Json(json!({ "name": name })))
}

#[derive(Deserialize)]
pub(super) struct PreviewQuery {
    other: String,
}

/// What a merge would carry over, before anyone confirms it.
pub(super) async fn merge_preview(
    State(state): State<Shared>,
    Path(id): Path<String>,
    Query(q): Query<PreviewQuery>,
) -> ApiResult<Json<crate::store::MergePreview>> {
    let cur = current(&state);
    let preview =
        cur.inv.merge_preview(&id, &q.other).map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("{e:#}")))?;
    Ok(Json(preview))
}

/// "Yes, NattoWok recognised it correctly."
pub(super) async fn confirm_merge(
    State(state): State<Shared>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut cur = current(&state);
    let name = cur
        .update(&state.workspace, |inv| inv.confirm_merge(&id))?
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("{e:#}")))?;
    Ok(Json(json!({ "name": name })))
}

/// "These aren't the same device": split the latest merge.
pub(super) async fn undo_merge(
    State(state): State<Shared>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut cur = current(&state);
    let (name, earlier) = cur
        .update(&state.workspace, |inv| inv.undo_merge(&id))?
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("{e:#}")))?;
    Ok(Json(json!({ "name": name, "earlier": earlier })))
}

pub(super) async fn not_same(
    State(state): State<Shared>,
    Path(id): Path<String>,
    Json(body): Json<OtherDevice>,
) -> ApiResult<StatusCode> {
    let mut cur = current(&state);
    cur.update(&state.workspace, |inv| inv.mark_not_same(&id, &body.other))?;
    Ok(StatusCode::NO_CONTENT)
}

/// Live mode: is each known device answering right now?
pub(super) async fn presence(State(state): State<Shared>) -> Json<serde_json::Value> {
    let targets: Vec<(String, std::net::Ipv4Addr, Vec<u16>)> = {
        let cur = current(&state);
        cur.inv
            .current_view()
            .map(|r| {
                r.devices
                    .iter()
                    .filter(|d| !d.is_self)
                    .map(|d| (d.id.clone(), d.ip, d.open_ports.iter().map(|p| p.port).collect()))
                    .collect()
            })
            .unwrap_or_default()
    };
    let results = probe::check_many(targets, std::time::Duration::from_millis(900)).await;
    let map: serde_json::Map<String, serde_json::Value> =
        results.into_iter().map(|(id, rtt)| (id, json!(rtt))).collect();
    Json(json!({ "at": Utc::now(), "devices": map }))
}

#[derive(Deserialize, Default)]
pub(super) struct TrustAll {
    /// The devices the owner was shown; others aren't touched.
    ids: Option<Vec<String>>,
}

pub(super) async fn trust_all(
    State(state): State<Shared>,
    body: Option<Json<TrustAll>>,
) -> ApiResult<Json<serde_json::Value>> {
    let ids = body.map(|b| b.0).unwrap_or_default().ids;
    let mut cur = current(&state);
    let changed = cur.update(&state.workspace, |inv| inv.trust_all_online(ids.as_deref()))?;
    Ok(Json(json!({ "trusted": changed.len(), "ids": changed })))
}

pub(super) async fn ignore_finding(State(state): State<Shared>, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let mut cur = current(&state);
    cur.update(&state.workspace, |inv| inv.ignored_findings.insert(id))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn unignore_finding(State(state): State<Shared>, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let mut cur = current(&state);
    cur.update(&state.workspace, |inv| {
        inv.ignored_findings.remove(&id);
        if let Some(old) = crate::flaws::old_id(&id) {
            inv.ignored_findings.remove(&old);
        }
    })?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn export(State(state): State<Shared>, Path(format): Path<String>) -> ApiResult<Response> {
    let cur = current(&state);
    let report = cur.inv.current_view().ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "run a scan first".into()))?;
    let stamp = report.finished_at.format("%Y%m%d-%H%M");
    let (body, mime, ext) = match format.as_str() {
        "csv" => (report::to_csv(&report), "text/csv; charset=utf-8", "csv"),
        "md" => (report::to_markdown(&report), "text/markdown; charset=utf-8", "md"),
        "json" => (serde_json::to_string_pretty(&report).map_err(anyhow::Error::from)?, "application/json", "json"),
        "anonymised" => (report::to_anonymised_json(&report), "application/json", "anonymised.json"),
        _ => return Err(ApiError(StatusCode::BAD_REQUEST, "format must be csv, md, json or anonymised".into())),
    };
    let disposition = format!("attachment; filename=\"network-{stamp}.{ext}\"");
    Ok(([(header::CONTENT_TYPE, mime.to_string()), (header::CONTENT_DISPOSITION, disposition)], body).into_response())
}

/// Everything in the change history, newest first. The page normally gets
/// only the latest; this is for searching further back.
pub(super) async fn all_events(State(state): State<Shared>) -> Json<Vec<crate::store::Event>> {
    Json(current(&state).inv.events.iter().rev().cloned().collect())
}

/// Looks again at the open port behind one warning, so someone who just
/// fixed it doesn't need a whole scan. Other kinds of warnings need one.
pub(super) async fn check_finding(
    State(state): State<Shared>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let (port, device) = security::port_of(&id)
        .ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, "This one needs a new scan to check.".into()))?;
    let (key, ip, mac) = {
        let cur = current(&state);
        let known = cur.inv.devices.get(device).ok_or_else(|| not_found("device"))?;
        (cur.key.clone(), known.snapshot.ip, known.snapshot.mac.clone())
    };
    let result = match probe::recheck_port(ip, port, mac.as_deref()).await {
        probe::Recheck::Open => "still",
        probe::Recheck::NoAnswer => "no_answer",
        probe::Recheck::Closed => {
            let mut cur = current(&state);
            // The computer may have moved to another network meanwhile.
            if cur.key != key {
                return Err(not_found("device"));
            }
            cur.update(&state.workspace, |inv| inv.port_closed(device, port, Utc::now()))?;
            "fixed"
        }
    };
    Ok(Json(json!({ "result": result })))
}
