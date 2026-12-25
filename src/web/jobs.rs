//! Work that runs in the background: scans, the doctor, the outage monitor, scheduled speed tests, room checks, the background service and list updates.

use super::*;

/// Starts a scan in the background. Automatic scans notify about changes
/// (when enabled); someone pressing "Scan" is already looking.
pub(super) fn spawn_scan(state: Shared, automatic: bool) -> ApiResult<()> {
    let job = state.scan.clone();
    start_job(&job, move |run| async move {
        let result =
            scan::run_showing(&state.scan_opts, progress_into(state.scan.clone()), found_into(state.scan.clone()))
                .await;
        let mut events = Vec::new();
        let error = match result {
            Ok(mut report) => match state.workspace.record_scan_with(&mut report, settings(&state).presence_policy()) {
                Ok((key, inv, changes)) => {
                    *state.current.locked() = Current::new(&state.workspace, key, inv);
                    events = changes;
                    None
                }
                Err(e) => Some(format!("Scan finished but couldn't be saved: {e:#}")),
            },
            Err(e) => Some(format!("{e:#}")),
        };
        run.done(error);
        if automatic {
            let settings = settings(&state).clone();
            if settings.notifications {
                notify::send_for(&events).await;
            }
            alerts::send_all(&settings.alerts, &events).await;
        }
    })?;
    Ok(())
}

/// When the next automatic scan is due, if they're on.
pub(super) fn next_scan_due(state: &AppState, cur: &Current, settings: &Settings) -> Option<DateTime<Utc>> {
    if settings.auto_scan_minutes == 0 {
        return None;
    }
    let last_scan = cur.inv.last_report.as_ref().map(|r| r.finished_at);
    let last_attempt = state.scan.locked().finished_at;
    let last = last_scan.max(last_attempt)?;
    Some(last + chrono::Duration::minutes(i64::from(settings.auto_scan_minutes)))
}

/// The network this computer is on right now, identified by its router's
/// hardware address. `None` when that isn't known (no connection, or the
/// router isn't in the neighbor table), rather than a guess.
pub(super) fn live_key(state: &AppState) -> Option<String> {
    let info = netinfo::detect(state.scan_opts.interface.as_deref(), None).ok()?;
    info.gateway_mac.as_ref()?;
    Some(state.workspace.key_for(Some(&info)))
}

/// Switches the dashboard to the network this computer moved to, so
/// devices, coverage, outages and speed results are those of where it is.
pub(super) fn follow_network(state: &AppState) {
    // The demo shows its made-up network, whatever network this computer is on.
    if state.demo {
        return;
    }
    let Some(key) = live_key(state) else { return };
    let mut cur = state.current.locked();
    if cur.key != key {
        // If it can't be read, keep showing the previous network rather than
        // an empty list.
        let Ok(inv) = Inventory::load(&state.workspace.dir(&key)) else { return };
        *cur = Current::new(&state.workspace, key, inv);
    }
}

/// Runs automatic scans on schedule for as long as the server is up.
pub(super) async fn auto_scan_loop(state: Shared) {
    loop {
        tokio::time::sleep(Duration::from_secs(20)).await;
        follow_network(&state);
        // Lists updated by the CLI (or the dashboard) take effect here.
        crate::oui::refresh();
        crate::flaws::refresh();
        let installed = tokio::task::spawn_blocking(crate::service::installed).await.unwrap_or(false);
        state.bg_installed.store(installed, std::sync::atomic::Ordering::Relaxed);
        // Picks up `nattowok phone` and address changes.
        sync_phone(&state).await;
        let settings = settings(&state).clone();
        #[cfg(feature = "tls")]
        if settings.update_check
            && crate::updates::due(crate::updates::load(state.workspace.root()).as_ref(), Utc::now())
        {
            let now = Utc::now();
            let mut attempt = state.update_attempt.locked();
            if attempt.is_none_or(|at| now - at >= chrono::Duration::hours(1)) {
                *attempt = Some(now);
                tokio::spawn(run_update_check(state.clone(), settings.notifications));
            }
        }
        if settings.auto_scan_minutes == 0 {
            continue;
        }
        let due = {
            let cur = current(&state);
            next_scan_due(&state, &cur, &settings).is_none_or(|at| at <= Utc::now())
        };
        if due {
            let _ = spawn_scan(state.clone(), true);
        }
    }
}

pub(super) async fn start_scan(State(state): State<Shared>) -> ApiResult<StatusCode> {
    spawn_scan(state, false)?;
    Ok(StatusCode::ACCEPTED)
}

pub(super) async fn start_doctor(State(state): State<Shared>) -> ApiResult<StatusCode> {
    let job = state.doctor.clone();
    start_job(&job, move |run| async move {
        let result = doctor::run(state.scan_opts.interface.as_deref(), progress_into(state.doctor.clone())).await;
        let error = match result {
            Ok(d) => {
                let key = current(&state).key.clone();
                *state.diagnosis.locked() = Some((key, d));
                None
            }
            Err(e) => Some(format!("{e:#}")),
        };
        run.done(error);
    })?;
    Ok(StatusCode::ACCEPTED)
}

/// Runs the outage monitor for as long as the server is up; it idles while
/// the setting is off.
pub(super) fn spawn_outage_monitor(state: Shared) {
    let root = state.workspace.root().to_path_buf();
    let interface = state.scan_opts.interface.clone();
    let (s1, s2, s3) = (state.clone(), state.clone(), state);
    tokio::spawn(crate::outages::monitor(
        root,
        interface,
        move || settings(&s1).outage_log,
        move |live| *s2.outage_live.locked() = live,
        move |update| {
            let crate::outages::Update::Ended { outage, .. } = update else { return };
            // Short blips aren't worth interrupting anyone for; they're in the log.
            if outage.duration(Utc::now()).num_seconds() < 60 || outage.cut_short {
                return;
            }
            let settings = settings(&s3).clone();
            tokio::spawn(async move {
                let (title, body) = crate::outages::ended_message(&outage, Utc::now());
                if settings.notifications {
                    let _ = notify::send(&title, &body).await;
                }
                for target in &settings.alerts {
                    if let Err(e) = alerts::send(target, &title, &body, &[]).await {
                        eprintln!("alert: {e:#}");
                    }
                }
            });
        },
    ));
}

#[derive(Deserialize)]
pub(super) struct ServiceRequest {
    /// "install" or "uninstall".
    action: String,
}

/// Turns the background service on or off from the dashboard.
pub(super) async fn background_service(
    State(state): State<Shared>,
    Json(req): Json<ServiceRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    use std::sync::atomic::Ordering;
    match req.action.as_str() {
        "install" => {
            let root = state.workspace.root().to_path_buf();
            let interface = state.scan_opts.interface.clone();
            // It takes over this address, so the page finds it again.
            let listen = state.addr.get().copied();
            let message =
                tokio::task::spawn_blocking(move || crate::service::install(&root, interface.as_deref(), listen))
                    .await
                    .map_err(anyhow::Error::from)?
                    .map_err(|e| ApiError(StatusCode::SERVICE_UNAVAILABLE, format!("{e:#}")))?;
            state.bg_installed.store(true, Ordering::Relaxed);
            // Watching in the background needs something to do.
            settings(&state).update(state.workspace.root(), |s| {
                if s.auto_scan_minutes == 0 {
                    s.auto_scan_minutes = 15;
                }
            })?;
            // This copy was opened by hand and holds the port, so the new
            // background copy couldn't start: stop here and start it.
            let handover = !state.service_mode;
            if handover {
                state.handover.store(true, Ordering::Relaxed);
                let s = state.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    s.shutdown.notify_one();
                });
            }
            Ok(Json(json!({ "message": message, "handover": handover })))
        }
        "uninstall" => {
            if state.service_mode {
                // Removing the service stops this very process, so answer first.
                tokio::spawn(async {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    let _ = tokio::task::spawn_blocking(crate::service::uninstall).await;
                });
                state.bg_installed.store(false, Ordering::Relaxed);
                return Ok(Json(json!({ "message": "Stopping the background service.", "closing": true })));
            }
            let message = tokio::task::spawn_blocking(crate::service::uninstall)
                .await
                .map_err(anyhow::Error::from)?
                .map_err(|e| ApiError(StatusCode::SERVICE_UNAVAILABLE, format!("{e:#}")))?;
            state.bg_installed.store(false, Ordering::Relaxed);
            Ok(Json(json!({ "message": message, "closing": false })))
        }
        _ => Err(ApiError(StatusCode::BAD_REQUEST, "action must be install or uninstall".into())),
    }
}

/// Downloads the latest manufacturer and security-flaw lists.
pub(super) async fn update_lists(State(state): State<Shared>) -> ApiResult<Json<serde_json::Value>> {
    #[cfg(feature = "tls")]
    {
        let _running = OneAtATime::start(&state.lists_updating, "A list update")?;
        let root = state.workspace.root();
        let (vendors, flaws) = tokio::join!(crate::oui::download(root), crate::flaws::download(root));
        let show = |r: anyhow::Result<String>| match r {
            Ok(m) => json!({ "ok": true, "message": m }),
            Err(e) => json!({ "ok": false, "message": format!("{e:#}") }),
        };
        Ok(Json(json!({ "vendors": show(vendors), "flaws": show(flaws) })))
    }
    #[cfg(not(feature = "tls"))]
    {
        let _ = state;
        Err(ApiError(StatusCode::NOT_IMPLEMENTED, "this build of NattoWok can't download updates".into()))
    }
}

/// Checks for a new version once at a time; tells the person once per
/// version, with a desktop notification if they have those on.
#[cfg(feature = "tls")]
async fn run_update_check(state: Shared, notify_desktop: bool) -> anyhow::Result<crate::updates::Status> {
    use std::sync::atomic::Ordering;
    if state.update_checking.swap(true, Ordering::SeqCst) {
        anyhow::bail!("already checking");
    }
    let root = state.workspace.root().to_path_buf();
    let result = crate::updates::check(&root).await;
    if let Ok(status) = &result
        && status.newer
        && status.notified != status.latest
    {
        if notify_desktop {
            let _ = notify::send(
                "A new version of NattoWok is out",
                &format!(
                    "Version {} is ready to download. Open NattoWok to see what's new.",
                    status.latest.as_deref().unwrap_or("")
                ),
            )
            .await;
        }
        let mut seen = status.clone();
        seen.notified = status.latest.clone();
        let _ = crate::updates::save(&root, &seen);
    }
    state.update_checking.store(false, Ordering::SeqCst);
    result
}

/// "Check now" in the dashboard.
pub(super) async fn check_update_now(State(state): State<Shared>) -> ApiResult<Json<serde_json::Value>> {
    #[cfg(feature = "tls")]
    {
        let notify_desktop = settings(&state).notifications;
        let status = run_update_check(state, notify_desktop).await?;
        Ok(Json(json!(status)))
    }
    #[cfg(not(feature = "tls"))]
    {
        let _ = state;
        Err(ApiError(StatusCode::NOT_IMPLEMENTED, "this build of NattoWok can't check online".into()))
    }
}

pub(super) async fn start_room_check(State(state): State<Shared>) -> ApiResult<StatusCode> {
    let job = state.room.clone();
    start_job(&job, move |run| async move {
        let keep_hours = state.settings.locked().room_keep_hours;
        let recent = state.room_check.locked().clone();
        let result = crate::room::run(
            &state.scan_opts,
            progress_into(state.room.clone()),
            state.workspace.root(),
            keep_hours,
            recent.as_ref(),
        )
        .await;
        let error = match result {
            Ok(check) => {
                *state.room_check.locked() = Some(check);
                None
            }
            Err(e) => Some(format!("{e:#}")),
        };
        run.done(error);
    })?;
    Ok(StatusCode::ACCEPTED)
}

/// Deletes every kept room check, on disk and on screen.
pub(super) async fn forget_room_checks(State(state): State<Shared>) -> ApiResult<StatusCode> {
    if state.room.locked().running {
        return Err(ApiError(StatusCode::CONFLICT, "a room check is running".into()));
    }
    crate::room::forget(state.workspace.root())?;
    *state.room_check.locked() = None;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(feature = "tls")]
pub(super) fn speed_history(state: &AppState, key: &str) -> Vec<speedtest::SpeedResult> {
    // Results from before networks were recorded are shown everywhere.
    let here = |r: &speedtest::SpeedResult| r.network.as_deref().is_none_or(|n| n == key);
    speedtest::load_history(state.workspace.root()).into_iter().rev().filter(here).take(10).collect()
}

#[cfg(not(feature = "tls"))]
pub(super) fn speed_history(_: &AppState, _: &str) -> Vec<()> {
    Vec::new()
}

#[cfg(feature = "tls")]
pub(super) fn spawn_speedtest(state: Shared, scheduled: bool) -> ApiResult<()> {
    let job = state.speed.clone();
    start_job(&job, move |run| async move {
        let result = speedtest::run(&speedtest::SpeedOptions::default(), progress_into(state.speed.clone())).await;
        let error = match result {
            Ok(mut r) => {
                r.scheduled = scheduled;
                r.network = Some(current(&state).key.clone());
                speedtest::save_result(state.workspace.root(), &r).err().map(|e| format!("{e:#}"))
            }
            // A failed scheduled test isn't worth a message on screen.
            Err(_) if scheduled => None,
            Err(e) => Some(format!("Speed test failed: {e:#}")),
        };
        run.done(error);
    })?;
    Ok(())
}

#[cfg(feature = "tls")]
pub(super) async fn start_speedtest(State(state): State<Shared>) -> ApiResult<StatusCode> {
    spawn_speedtest(state, false)?;
    Ok(StatusCode::ACCEPTED)
}

/// Speed results from this network (older ones didn't record it).
#[cfg(feature = "tls")]
pub(super) fn speed_results_here(state: &AppState, key: &str) -> Vec<speedtest::SpeedResult> {
    speedtest::load_history(state.workspace.root())
        .into_iter()
        .filter(|r| r.network.as_deref().is_none_or(|n| n == key))
        .collect()
}

/// Runs scheduled speed tests, spread over the day, on the network they
/// were turned on for.
#[cfg(feature = "tls")]
pub(super) async fn speed_schedule_loop(state: Shared) {
    // One attempt per time window: a test that fails partway isn't retried
    // every minute (each attempt can move hundreds of megabytes).
    let mut last_attempt: Option<DateTime<Utc>> = None;
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let s = settings(&state).clone();
        if s.speed_tests_per_day == 0 {
            continue;
        }
        // Checked against the router actually in use now, never a remembered
        // network, so a phone hotspot is never tested.
        let Some(key) = live_key(&state) else { continue };
        if s.speed_test_network.as_deref() != Some(key.as_str()) || state.outage_live.locked().down.is_some() {
            continue;
        }
        let now = Utc::now();
        if last_attempt.is_some_and(|t| crate::plan::same_window(t, now)) {
            continue;
        }
        if crate::plan::due(now, s.speed_tests_per_day, &speed_results_here(&state, &key))
            && spawn_speedtest(state.clone(), true).is_ok()
        {
            last_attempt = Some(now);
        }
    }
}

#[cfg(feature = "tls")]
pub(super) fn plan_view(state: &AppState, key: &str, s: &Settings) -> serde_json::Value {
    let Some(down) = s.plan_down_mbps else { return serde_json::Value::Null };
    let history = speed_results_here(state, key);
    let refs: Vec<&speedtest::SpeedResult> = history.iter().collect();
    json!(crate::plan::compare(&refs, down, s.plan_up_mbps, 30, Utc::now()))
}

#[cfg(not(feature = "tls"))]
pub(super) fn plan_view(_: &AppState, _: &str, _: &Settings) -> serde_json::Value {
    serde_json::Value::Null
}

pub(super) async fn start_speedtest_route(State(state): State<Shared>) -> ApiResult<StatusCode> {
    #[cfg(feature = "tls")]
    return start_speedtest(State(state)).await;
    #[cfg(not(feature = "tls"))]
    {
        let _ = state;
        Err(ApiError(StatusCode::NOT_IMPLEMENTED, "this build of NattoWok has no speed test".into()))
    }
}
