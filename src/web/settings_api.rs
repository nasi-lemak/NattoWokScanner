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
    forget_after_days: Option<u32>,
}

pub(super) async fn update_settings(
    State(state): State<Shared>,
    Json(update): Json<SettingsUpdate>,
) -> ApiResult<StatusCode> {
    // Taken before the settings lock: elsewhere `current` is locked first.
    let key = current(&state).key.clone();
    let root = state.workspace.root();
    let keep_hours = settings(&state).update(root, |s| {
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
        if let Some(days) = update.forget_after_days {
            // Shorter than a month would forget people on holiday.
            s.forget_after_days = if days == 0 { 0 } else { days.clamp(30, 3650) };
        }
        if let Some(m) = update.offline_after_misses {
            s.offline_after_misses = m.clamp(1, 20);
        }
        // At most 30 days: these name the places you stayed.
        update.room_keep_hours.map(|h| {
            s.room_keep_hours = h.min(30 * 24);
            s.room_keep_hours
        })
    })?;
    // Apply a shorter room-check retention straight away.
    match keep_hours {
        Some(0) => crate::room::forget(root)?,
        Some(h) => crate::room::History::load(root, h, chrono::Utc::now()).save(root)?,
        None => {}
    }
    // Never echo settings back: they hold alert tokens and the phone key.
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn add_alert(
    State(state): State<Shared>,
    Json(target): Json<alerts::AlertTarget>,
) -> ApiResult<StatusCode> {
    target.validate().map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("{e:#}")))?;
    settings(&state).update(state.workspace.root(), |s| s.alerts.push(target))?;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes the alert target with this id (see `AlertTarget::id`).
pub(super) async fn remove_alert(
    State(state): State<Shared>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let target = settings(&state)
        .update(state.workspace.root(), |s| {
            let i = s.alerts.iter().position(|a| a.id() == id)?;
            Some(s.alerts.remove(i))
        })?
        .ok_or_else(|| not_found("alert"))?;
    Ok(removed(&state, Removed::Alert(target)))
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

/// Deletes everything NattoWok remembers. Running jobs are stopped first so
/// none of them writes something back afterwards.
pub(super) async fn delete_data(State(state): State<Shared>) -> ApiResult<StatusCode> {
    let jobs = [&state.scan, &state.doctor, &state.speed, &state.room];
    for job in jobs {
        if let Some(task) = job.locked().abort.clone() {
            task.abort();
        }
    }
    for _ in 0..50 {
        if jobs.iter().all(|j| !j.locked().running) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if jobs.iter().any(|j| j.locked().running) {
        return Err(ApiError(StatusCode::CONFLICT, "Something is still running. Stop it, then try again.".into()));
    }
    let root = state.workspace.root().to_path_buf();
    tokio::task::spawn_blocking(move || crate::backup::erase(&root)).await.map_err(anyhow::Error::from)??;
    state.undos.locked().clear();
    *state.diagnosis.locked() = None;
    *state.room_check.locked() = None;
    // Notices the settings are gone, so phones lose access now.
    sync_phone(&state).await;
    Ok(StatusCode::NO_CONTENT)
}
