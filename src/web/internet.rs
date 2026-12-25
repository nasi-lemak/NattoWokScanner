//! Data for the Internet tab: the outage log and the Wi-Fi coverage walk.

use chrono::DurationRound;

use super::*;

#[derive(Deserialize)]
pub(super) struct DaysQuery {
    days: Option<i64>,
}

/// Callers pass the network key so they never lock `current` twice.
pub(super) fn outage_summary(state: &AppState, key: &str, days: Option<i64>) -> crate::outages::Summary {
    let log = crate::outages::Log::load(&state.workspace.dir(key));
    crate::outages::summarize(&log, days.unwrap_or(7).clamp(1, 90), Utc::now())
}

pub(super) async fn outages(State(state): State<Shared>, Query(q): Query<DaysQuery>) -> Json<serde_json::Value> {
    let key = current(&state).key.clone();
    Json(outage_view(&state, &key, q.days))
}

pub(super) fn outage_view(state: &AppState, key: &str, days: Option<i64>) -> serde_json::Value {
    let log = crate::outages::Log::load(&state.workspace.dir(key));
    let days = days.unwrap_or(7).clamp(1, 90);
    // The window moves a minute at a time, and its exact ends are left out,
    // so that a poll with nothing new gives the same answer.
    let now = Utc::now();
    let since = now - chrono::TimeDelta::days(days);
    let since = since.duration_trunc(chrono::TimeDelta::minutes(1)).unwrap_or(since);
    let mut summary = crate::outages::summarize_from(&log, since, now);
    summary.period_secs = chrono::TimeDelta::days(days).num_seconds();
    let live = state.outage_live.locked().clone();
    let by_cause: Vec<_> = summary
        .by_cause
        .iter()
        .map(|(c, (n, secs))| json!({ "cause": c, "label": c.label(), "count": n, "secs": secs }))
        .collect();
    let watched: Vec<_> = log.watched.iter().filter(|w| w.to >= since).collect();
    let causes: Vec<_> = crate::outages::Cause::ALL
        .iter()
        .map(|c| json!({ "cause": c, "label": c.label(), "explain": c.explain() }))
        .collect();
    let mut summary = json!(summary);
    if let Some(s) = summary.as_object_mut() {
        s.remove("from");
        s.remove("to");
    }
    json!({
        "enabled": settings(state).outage_log,
        "network": crate::outages::network_label(&state.workspace, key),
        "live": live,
        "summary": summary,
        "by_cause": by_cause,
        "watched": watched,
        "causes": causes,
    })
}

pub(super) async fn outage_report(State(state): State<Shared>, Query(q): Query<DaysQuery>) -> Response {
    let key = current(&state).key.clone();
    let summary = outage_summary(&state, &key, Some(q.days.unwrap_or(30)));
    let body = crate::outages::report(&summary, &crate::outages::network_label(&state.workspace, &key));
    let disposition = format!("attachment; filename=\"outage-report-{}.md\"", Utc::now().format("%Y-%m-%d"));
    (
        [
            (header::CONTENT_TYPE, "text/markdown; charset=utf-8".to_string()),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        body,
    )
        .into_response()
}

pub(super) fn coverage_view(state: &AppState, key: &str) -> serde_json::Value {
    let survey = crate::coverage::Survey::load(&state.workspace.dir(key));
    let (headline, advice) = crate::coverage::advise(&survey);
    let spots: Vec<_> = survey
        .spots
        .iter()
        .map(|s| {
            let mut v = serde_json::to_value(s).unwrap_or_default();
            v["strength"] = json!(s.strength());
            v["reading"] = json!(s.reading());
            v["previous_reading"] = json!(s.previous.as_ref().map(|p| p.reading()));
            v
        })
        .collect();
    json!({ "spots": spots, "headline": headline, "advice": advice })
}

#[derive(Deserialize)]
pub(super) struct RoomName {
    room: String,
}

pub(super) async fn measure_coverage(State(state): State<Shared>, Json(body): Json<RoomName>) -> ApiResult<StatusCode> {
    let spot = crate::coverage::measure(&body.room, state.scan_opts.interface.as_deref())
        .await
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("{e:#}")))?;
    let key = current(&state).key.clone();
    crate::coverage::Survey::update(&state.workspace, &key, |s| s.record(spot))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn remove_coverage(
    State(state): State<Shared>,
    Path(room): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let network = current(&state).key.clone();
    let spot = crate::coverage::Survey::update(&state.workspace, &network, |s| s.remove(&room))?
        .ok_or_else(|| not_found("room"))?;
    Ok(removed(&state, Removed::Room { network, spot: Box::new(spot) }))
}
