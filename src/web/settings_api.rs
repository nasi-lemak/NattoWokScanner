//! Preferences and alert targets.

use super::*;

#[derive(Deserialize)]
pub(super) struct SettingsUpdate {
    auto_scan_minutes: Option<u32>,
    notifications: Option<bool>,
    outage_log: Option<bool>,
    plan_down_mbps: Option<f64>,
    plan_up_mbps: Option<f64>,
    speed_tests_per_day: Option<u8>,
    update_check: Option<bool>,
    room_keep_hours: Option<u32>,
    offline_after_misses: Option<u32>,
}

pub(super) async fn update_settings(
    State(state): State<Shared>,
    Json(update): Json<SettingsUpdate>,
) -> ApiResult<StatusCode> {
    // Taken before the settings lock: elsewhere `current` is locked first.
    let key = current(&state).key.clone();
    let mut s = settings(&state);
    if let Some(m) = update.auto_scan_minutes {
        s.auto_scan_minutes = m.min(24 * 60);
    }
    if let Some(n) = update.notifications {
        s.notifications = n;
    }
    if let Some(o) = update.outage_log {
        s.outage_log = o;
    }
    // 0 clears the plan.
    if let Some(d) = update.plan_down_mbps {
        s.plan_down_mbps = (d > 0.0).then_some(d);
    }
    if let Some(u) = update.plan_up_mbps {
        s.plan_up_mbps = (u > 0.0).then_some(u);
    }
    if let Some(n) = update.speed_tests_per_day {
        s.speed_tests_per_day = n.min(4);
        s.speed_test_network = (n > 0).then_some(key);
    }
    if let Some(u) = update.update_check {
        s.update_check = u;
    }
    if let Some(m) = update.offline_after_misses {
        s.offline_after_misses = m.clamp(1, 20);
    }
    if let Some(h) = update.room_keep_hours {
        // At most 30 days: these name the places you stayed.
        s.room_keep_hours = h.min(30 * 24);
    }
    s.save(state.workspace.root())?;
    if update.room_keep_hours.is_some() {
        // Apply a shorter time straight away.
        let root = state.workspace.root();
        if s.room_keep_hours == 0 {
            crate::room::forget(root)?;
        } else {
            crate::room::History::load(root, s.room_keep_hours, chrono::Utc::now()).save(root)?;
        }
    }
    // Never echo settings back: they hold alert tokens and the phone key.
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn add_alert(
    State(state): State<Shared>,
    Json(target): Json<alerts::AlertTarget>,
) -> ApiResult<StatusCode> {
    target.validate().map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("{e:#}")))?;
    let mut s = settings(&state);
    s.alerts.push(target);
    s.save(state.workspace.root())?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn remove_alert(State(state): State<Shared>, Path(index): Path<usize>) -> ApiResult<StatusCode> {
    let mut s = settings(&state);
    if index >= s.alerts.len() {
        return Err(not_found("alert"));
    }
    s.alerts.remove(index);
    s.save(state.workspace.root())?;
    Ok(StatusCode::NO_CONTENT)
}

/// Sends a test to every alert target and reports each result.
pub(super) async fn test_alerts(State(state): State<Shared>) -> Json<Vec<serde_json::Value>> {
    let targets = settings(&state).alerts.clone();
    let mut out = Vec::new();
    for t in &targets {
        let r = alerts::send(t, "NattoWok test", "Alerts from NattoWok will arrive here.", &[]).await;
        out.push(json!({ "target": t.describe(), "error": r.err().map(|e| format!("{e:#}")) }));
    }
    Json(out)
}

pub(super) async fn test_notification() -> ApiResult<StatusCode> {
    notify::send("NattoWok notifications are on", "You'll hear about new devices and security issues here.")
        .await
        .map_err(|e| ApiError(StatusCode::SERVICE_UNAVAILABLE, format!("{e:#}")))?;
    Ok(StatusCode::NO_CONTENT)
}
