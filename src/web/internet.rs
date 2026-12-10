//! Data for the Internet tab: the outage log and the Wi-Fi coverage walk.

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
    let summary = outage_summary(state, key, days);
    let live = state.outage_live.lock().unwrap().clone();
    let by_cause: Vec<_> = summary
        .by_cause
        .iter()
        .map(|(c, (n, secs))| json!({ "cause": c, "label": c.label(), "count": n, "secs": secs }))
        .collect();
    let log = crate::outages::Log::load(&state.workspace.dir(key));
    let since = Utc::now() - chrono::TimeDelta::days(days.unwrap_or(7).clamp(1, 90));
    let watched: Vec<_> = log.watched.iter().filter(|w| w.to >= since).collect();
    let causes: Vec<_> = crate::outages::Cause::ALL
        .iter()
        .map(|c| json!({ "cause": c, "label": c.label(), "explain": c.explain() }))
        .collect();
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
    let dir = state.workspace.dir(&current(&state).key);
    let mut survey = crate::coverage::Survey::load(&dir);
    survey.record(spot);
    survey.save(&dir)?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn remove_coverage(State(state): State<Shared>, Path(room): Path<String>) -> ApiResult<StatusCode> {
    let dir = state.workspace.dir(&current(&state).key);
    let mut survey = crate::coverage::Survey::load(&dir);
    if !survey.remove(&room) {
        return Err(not_found("room"));
    }
    survey.save(&dir)?;
    Ok(StatusCode::NO_CONTENT)
}
