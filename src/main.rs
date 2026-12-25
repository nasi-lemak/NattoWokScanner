use std::io::{IsTerminal, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};

use nattowok::backup::Backup;
use nattowok::doctor::{self, Status};
use nattowok::model::{Device, ScanReport, Severity};
use nattowok::scan::{self, ScanOptions};
use nattowok::store::{DeviceUpdate, Event, Inventory, Workspace};
use nattowok::{netinfo, probe, report, room, web, wol};

mod cli;

use cli::args::*;
use cli::output::*;

#[tokio::main]
async fn main() {
    // Rust ignores SIGPIPE, so `nattowok devices | head` would panic when
    // head stops reading. Quietly stopping is what terminal tools do.
    #[cfg(unix)]
    // SAFETY: restoring the default handler before any other thread runs output.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let cli = Cli::parse();
    let json = cli.command.as_ref().is_some_and(Command::json);
    if let Err(e) = run(cli).await {
        if e.is::<ProblemFound>() {
            std::process::exit(3);
        }
        if json {
            println!("{}", serde_json::json!({ "error": format!("{e:#}") }));
        } else {
            eprintln!("error: {e:#}");
        }
        std::process::exit(1);
    }
}

/// The command worked, and what it found is bad: exit code 3, so scripts can
/// tell that from a command that failed (1) or was typed wrong (2). The
/// results have already been printed.
#[derive(Debug)]
struct ProblemFound;

impl std::fmt::Display for ProblemFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a problem was found")
    }
}

impl std::error::Error for ProblemFound {}

/// Notes to the person: on stderr when stdout is meant for a program.
#[cfg(feature = "tls")]
macro_rules! say {
    ($json:expr, $($arg:tt)*) => {
        if $json { eprintln!($($arg)*) } else { println!($($arg)*) }
    };
}

fn scan_options(cli_interface: &Option<String>, args: &ScanArgs) -> ScanOptions {
    ScanOptions {
        interface: cli_interface.clone(),
        target: args.target.clone(),
        ports: !args.no_ports,
        timeout: Duration::from_millis(args.timeout_ms.clamp(100, 10_000)),
        demo: false,
    }
}

fn terminal_progress() -> scan::Progress {
    if !std::io::stderr().is_terminal() {
        return scan::no_progress();
    }
    Arc::new(|phase: &str, p: f32| {
        let width = 24;
        let filled = ((p.clamp(0.0, 1.0) * width as f32) as usize).min(width);
        eprint!("\r\x1b[2K[{}{}] {phase}…", "█".repeat(filled), "·".repeat(width - filled));
        if p >= 1.0 {
            eprint!("\r\x1b[2K");
        }
        let _ = std::io::stderr().flush();
    })
}

async fn run(cli: Cli) -> Result<()> {
    let data_dir = cli.data_dir.clone().unwrap_or_else(nattowok::store::default_dir);
    nattowok::files::tighten(&data_dir);
    let workspace = Workspace::new(data_dir.clone());
    nattowok::oui::init(&data_dir);
    nattowok::flaws::init(&data_dir);
    let current = || workspace.load_current(cli.interface.as_deref());
    let paint = Paint::new();
    let command = cli.command.unwrap_or(Command::Ui {
        listen: "127.0.0.1:7878".parse()?,
        no_open: false,
        scan: false,
        service: false,
    });
    match command {
        Command::Ui { listen, no_open, scan, service } => {
            web::serve(web::ServeOptions {
                listen,
                open_browser: !no_open,
                scan_on_start: scan,
                service_mode: service,
                scan_opts: ScanOptions { interface: cli.interface.clone(), ..Default::default() },
                data_dir,
            })
            .await
        }
        Command::Demo { listen, no_open } => {
            // A fresh folder each time, so demo data never mixes with real data.
            let dir = std::env::temp_dir().join(format!("nattowok-demo-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            nattowok::demo::seed(&Workspace::new(dir.clone()))?;
            println!("Demo data: a made-up network. Nothing is scanned, and it's deleted when you stop.");
            let result = web::serve(web::ServeOptions {
                listen,
                open_browser: !no_open,
                scan_on_start: false,
                service_mode: false,
                scan_opts: ScanOptions { demo: true, ..Default::default() },
                data_dir: dir.clone(),
            })
            .await;
            let _ = std::fs::remove_dir_all(&dir);
            result
        }
        Command::Scan { scan: args, json, no_save, fail_on } => {
            let mut report = scan::run(&scan_options(&cli.interface, &args), terminal_progress()).await?;
            let mut unsaved = None;
            let events = if no_save && !report.scope.own_network {
                let mut scratch = nattowok::store::Inventory::default();
                scratch.apply_scan(&mut report);
                report.notes.push(nattowok::store::OTHER_NETWORK_NOTE.into());
                Vec::new()
            } else if no_save {
                // Still compare against what we know, just don't write it down.
                let (_, mut inv) = workspace.load_current(cli.interface.as_deref())?;
                inv.apply_scan_with(&mut report, nattowok::settings::Settings::load(&data_dir).presence_policy())
            } else {
                let policy = nattowok::settings::Settings::load(&data_dir).presence_policy();
                let fresh = report.clone();
                match workspace.record_scan_with(&mut report, policy) {
                    Ok((_, _, events)) => events,
                    // Still show what was found; a full disk isn't a reason to lose it.
                    Err(e) => {
                        unsaved = Some(e);
                        report = fresh;
                        let mut inv = workspace.load_current(cli.interface.as_deref()).map(|c| c.1).unwrap_or_default();
                        inv.apply_scan_with(&mut report, policy)
                    }
                }
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_report(&paint, &report, &events);
            }
            if let Some(e) = unsaved {
                return Err(e.context("the scan finished but couldn't be saved"));
            }
            let serious = |s: Severity| fail_on.is_some_and(|at| s >= at.severity());
            let found = report.findings.iter().chain(report.devices.iter().flat_map(|d| &d.findings));
            if found.into_iter().any(|f| !f.ignored && serious(f.severity)) {
                bail!(ProblemFound);
            }
            Ok(())
        }
        Command::Devices { json } => {
            let (_, inv) = current()?;
            let Some(view) = inv.current_view() else {
                if json {
                    println!("[]");
                } else {
                    println!("No devices yet. Run `nattowok scan` first.");
                }
                return Ok(());
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&view.devices)?);
            } else {
                print_devices(&paint, &view.devices, &view.findings);
            }
            Ok(())
        }
        Command::Doctor { json } => {
            let diag = doctor::run(cli.interface.as_deref(), terminal_progress()).await?;
            // Something is broken: say so in the exit code too.
            let verdict = if diag.status == Status::Fail { Err(ProblemFound.into()) } else { Ok(()) };
            if json {
                println!("{}", serde_json::to_string_pretty(&diag)?);
                return verdict;
            }
            let headline = match diag.status {
                Status::Pass | Status::Skip => paint.green(&diag.headline),
                Status::Warn => paint.yellow(&diag.headline),
                Status::Fail => paint.red(&diag.headline),
            };
            println!("\n  {}\n  {}\n", paint.bold(&headline), diag.summary);
            for c in &diag.checks {
                let mark = match c.status {
                    Status::Pass => paint.green("✓"),
                    Status::Skip => paint.dim("–"),
                    Status::Warn => paint.yellow("!"),
                    Status::Fail => paint.red("✗"),
                };
                println!("  {mark} {} {}", paint.bold(&c.title), paint.dim(&format!("({})", c.layer)));
                println!("    {}", c.detail);
                if let Some(a) = &c.advice {
                    println!("    {} {a}", paint.blue("→"));
                }
            }
            if !diag.dns.is_empty() {
                println!("\n  {}", paint.bold("DNS speed"));
                let mut dns = diag.dns.clone();
                dns.sort_by(|a, b| a.median_ms.unwrap_or(f64::MAX).total_cmp(&b.median_ms.unwrap_or(f64::MAX)));
                for d in dns {
                    let ms = d.median_ms.map_or("no answer".to_string(), |m| format!("{m} ms"));
                    let using = if d.configured { paint.blue(" (in use)") } else { String::new() };
                    println!("    {:<22} {:<16} {ms}{using}", d.label, d.server.to_string());
                }
            }
            println!();
            verdict
        }
        #[cfg(not(feature = "tls"))]
        Command::Plan { .. } => bail!("this build of NattoWok has no speed test (built without the `tls` feature)"),
        #[cfg(feature = "tls")]
        Command::Plan { speed, schedule, days, json } => {
            use nattowok::{plan, speedtest};
            let mut settings = nattowok::settings::Settings::load(&data_dir);
            let key = workspace.key_for(netinfo::detect(cli.interface.as_deref(), None).ok().as_ref());
            if let Some(speed) = &speed {
                if speed.eq_ignore_ascii_case("off") {
                    settings.plan_down_mbps = None;
                    settings.plan_up_mbps = None;
                } else {
                    let (down, up) = plan::parse_plan(speed)
                        .context("give your plan's speed in Mbps, like 500 or 500/50 (download/upload)")?;
                    settings.plan_down_mbps = Some(down);
                    settings.plan_up_mbps = up;
                }
            }
            if let Some(n) = &schedule {
                let n: u8 = n.parse()?;
                settings.speed_tests_per_day = n;
                settings.speed_test_network = (n > 0).then(|| key.clone());
                if n > 0 {
                    say!(
                        json,
                        "Speed tests will run {} a day, at varying times, while NattoWok runs on this network (up to ~{} MB a day).",
                        match n {
                            1 => "once".to_string(),
                            2 => "twice".to_string(),
                            n => format!("{n} times"),
                        },
                        450 * u32::from(n)
                    );
                    say!(
                        json,
                        "{}",
                        paint.dim(
                            "They need NattoWok running: `nattowok service install` keeps it going in the background."
                        )
                    );
                } else {
                    say!(json, "Scheduled speed tests are off.");
                }
            }
            if speed.is_some() || schedule.is_some() {
                let changed = settings.clone();
                nattowok::settings::Settings::update(&data_dir, |s| {
                    s.plan_down_mbps = changed.plan_down_mbps;
                    s.plan_up_mbps = changed.plan_up_mbps;
                    s.speed_tests_per_day = changed.speed_tests_per_day;
                    s.speed_test_network = changed.speed_test_network;
                })?;
            }
            let Some(down) = settings.plan_down_mbps else {
                if json {
                    let none = serde_json::json!({ "plan_down": null, "plan_up": null, "speed_tests_per_day": settings.speed_tests_per_day });
                    println!("{}", serde_json::to_string_pretty(&none)?);
                    return Ok(());
                }
                println!(
                    "Tell NattoWok your plan's speed first, e.g. `nattowok plan 500/50` (download/upload in Mbps)."
                );
                return Ok(());
            };
            let history: Vec<speedtest::SpeedResult> = speedtest::load_history(&data_dir)
                .into_iter()
                .filter(|r| r.network.as_deref().is_none_or(|n| n == key))
                .collect();
            let refs: Vec<&speedtest::SpeedResult> = history.iter().collect();
            let c = plan::compare(&refs, down, settings.plan_up_mbps, days, chrono::Utc::now());
            if json {
                println!("{}", serde_json::to_string_pretty(&c)?);
                return Ok(());
            }
            let plan_text = match c.plan_up {
                Some(up) => format!("{down}/{up} Mbps"),
                None => format!("{down} Mbps"),
            };
            println!("\n  {} {}", paint.bold(&c.headline), paint.dim(&format!("(plan {plan_text}, last {days} days)")));
            if !c.windows.is_empty() {
                println!();
                for w in &c.windows {
                    let n = (w.down_pct.min(100.0) / 5.0).round() as usize;
                    let bar = format!("{}{}", "█".repeat(n), "·".repeat(20 - n));
                    let bar = if w.down_pct >= 80.0 {
                        paint.green(&bar)
                    } else if w.down_pct >= 50.0 {
                        paint.yellow(&bar)
                    } else {
                        paint.red(&bar)
                    };
                    let up = w.up_pct.map(|p| format!(" · up {} Mbps ({p}%)", w.median_up)).unwrap_or_default();
                    println!(
                        "  {:<20} {bar} {:>4}%  {}",
                        w.label,
                        w.down_pct,
                        paint.dim(&format!(
                            "down {} Mbps{up} · {} test{}",
                            w.median_down,
                            w.tests,
                            if w.tests == 1 { "" } else { "s" }
                        ))
                    );
                }
            }
            for n in &c.notes {
                println!("\n  {} {n}", paint.blue("→"));
            }
            if settings.speed_tests_per_day == 0 {
                println!("\n  {}", paint.dim("Test at different times of day with `nattowok speed`, or let NattoWok do it: `nattowok plan --schedule 2`."));
            }
            println!();
            Ok(())
        }
        #[cfg(not(feature = "tls"))]
        Command::Speed { .. } => bail!("this build of NattoWok has no speed test (built without the `tls` feature)"),
        #[cfg(feature = "tls")]
        Command::Speed { json, history } => {
            use nattowok::speedtest;
            if history {
                let past = speedtest::load_history(&data_dir);
                if json {
                    println!("{}", serde_json::to_string_pretty(&past)?);
                } else if past.is_empty() {
                    println!("No speed tests yet. Run `nattowok speed`.");
                }
                for r in past.iter().filter(|_| !json) {
                    println!(
                        "  {}  ↓ {:>7.1} Mbps  ↑ {:>7.1} Mbps  idle {:>5.1} ms  busy {:>6.1} ms  grade {:?}",
                        r.at.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M"),
                        r.download_mbps,
                        r.upload_mbps,
                        r.idle_ms,
                        r.loaded_down_ms.max(r.loaded_up_ms),
                        r.grade
                    );
                }
                return Ok(());
            }
            if !json {
                eprintln!(
                    "Testing with Cloudflare's speed test. This takes about 15 seconds and uses up to about 450 MB of data (more on multi-gigabit lines)."
                );
            }
            let mut r = speedtest::run(&speedtest::SpeedOptions::default(), terminal_progress()).await?;
            r.network = Some(workspace.key_for(netinfo::detect(cli.interface.as_deref(), None).ok().as_ref()));
            speedtest::save_result(&data_dir, &r)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
                return Ok(());
            }
            let grade = format!("{:?}", r.grade);
            let grade = match r.grade {
                speedtest::Grade::A | speedtest::Grade::B => paint.green(&grade),
                speedtest::Grade::C => paint.yellow(&grade),
                _ => paint.red(&grade),
            };
            println!("\n  {}  {:.1} Mbps", paint.bold("Download"), r.download_mbps);
            println!("  {}    {:.1} Mbps", paint.bold("Upload"), r.upload_mbps);
            println!(
                "  {}   {:.1} ms idle, {:.1} ms while downloading, {:.1} ms while uploading",
                paint.bold("Latency"),
                r.idle_ms,
                r.loaded_down_ms,
                r.loaded_up_ms
            );
            println!("  {}  {grade} (how much lag grows when the line is busy)", paint.bold("Responsiveness"));
            println!("\n  {}", r.verdict);
            if let Some(a) = &r.advice {
                println!("  {} {a}", paint.blue("→"));
            }
            println!(
                "  {}\n",
                paint.dim(&format!(
                    "Used {:.0} MB{}",
                    r.data_used_mb,
                    r.location.as_deref().map(|l| format!(" · server: Cloudflare {l}")).unwrap_or_default()
                ))
            );
            Ok(())
        }
        Command::Outages { action, days, json } => {
            use nattowok::outages;
            let settings = nattowok::settings::Settings::load(&data_dir);
            let key = workspace.key_for(netinfo::detect(cli.interface.as_deref(), None).ok().as_ref());
            let label = outages::network_label(&workspace, &key);
            match action {
                Some(OutageAction::On) => {
                    nattowok::settings::Settings::update(&data_dir, |s| s.outage_log = true)?;
                    if json {
                        println!("{}", serde_json::json!({ "outage_log": true }));
                        return Ok(());
                    }
                    println!("The outage log is on. It checks the internet once a minute while NattoWok runs.");
                    println!(
                        "{}",
                        paint.dim("To keep it recording when the dashboard is closed: `nattowok service install`.")
                    );
                }
                Some(OutageAction::Off) => {
                    nattowok::settings::Settings::update(&data_dir, |s| s.outage_log = false)?;
                    if json {
                        println!("{}", serde_json::json!({ "outage_log": false }));
                    } else {
                        println!("The outage log is off. What it recorded is kept.");
                    }
                }
                Some(OutageAction::Report { .. } | OutageAction::Watch) if json => {
                    bail!("this has no JSON form; `nattowok outages --json` has the same facts")
                }
                Some(OutageAction::Report { days, output }) => {
                    let log = outages::Log::load(&workspace.dir(&key));
                    let text = outages::report(&outages::summarize(&log, days, chrono::Utc::now()), &label);
                    match output {
                        Some(path) => {
                            std::fs::write(&path, text)?;
                            println!("Saved the report to {}", path.display());
                        }
                        None => print!("{text}"),
                    }
                }
                Some(OutageAction::Watch) => {
                    if settings.outage_log {
                        bail!(
                            "the outage log is already on, so the dashboard or background service is recording. \
                             Run `nattowok outages off` first to watch here instead"
                        );
                    }
                    println!("Checking the internet once a minute. Press Ctrl+C to stop.\n");
                    let p = paint.clone();
                    outages::monitor(
                        data_dir.clone(),
                        cli.interface.clone(),
                        || true,
                        |_| {},
                        move |update| {
                            let now = chrono::Local::now().format("%H:%M");
                            match update {
                                outages::Update::Started { outage, .. } => {
                                    println!("  {now}  {} {}", p.red("Internet down."), outage.cause.explain())
                                }
                                outages::Update::Ended { outage, .. } => println!(
                                    "  {now}  {} after {}",
                                    p.green("Back up"),
                                    outages::human(outage.duration(chrono::Utc::now()).num_seconds())
                                ),
                            }
                        },
                    )
                    .await;
                }
                None => {
                    let log = outages::Log::load(&workspace.dir(&key));
                    let summary = outages::summarize(&log, days, chrono::Utc::now());
                    if json {
                        println!("{}", serde_json::to_string_pretty(&summary)?);
                        return Ok(());
                    }
                    print_outages(&paint, &summary, &label, settings.outage_log);
                }
            }
            Ok(())
        }
        Command::Coverage { action, json } => {
            use nattowok::coverage::{self, Survey};
            let key = workspace.key_for(netinfo::detect(cli.interface.as_deref(), None).ok().as_ref());
            let dir = workspace.dir(&key);
            let mut survey = Survey::load(&dir);
            match action {
                Some(CoverageAction::Here { room }) => {
                    let room = room.join(" ");
                    eprintln!("Measuring Wi-Fi in {room}…");
                    let spot = coverage::measure(&room, cli.interface.as_deref()).await?;
                    survey = Survey::update(&workspace, &key, |s| {
                        s.record(spot);
                        s.clone()
                    })?;
                }
                Some(CoverageAction::Remove { room }) => {
                    let room = room.join(" ");
                    survey = Survey::update(&workspace, &key, |s| s.remove(&room).map(|_| s.clone()))?
                        .with_context(|| format!("no reading for \"{room}\""))?;
                }
                Some(CoverageAction::Clear) => {
                    Survey::update(&workspace, &key, |s| *s = Survey::default())?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&Survey::default())?);
                        return Ok(());
                    }
                    println!("Cleared. Start next to the router: `nattowok coverage here \"Living room\"`.");
                    return Ok(());
                }
                None => {}
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&survey)?);
                return Ok(());
            }
            print_coverage(&paint, &survey);
            Ok(())
        }
        Command::RoomCheck { json, forget } => {
            if forget {
                room::forget(&data_dir)?;
                if json {
                    println!("{}", serde_json::json!({ "deleted": true }));
                } else {
                    println!("Deleted every kept room check.");
                }
                return Ok(());
            }
            let opts = ScanOptions { interface: cli.interface.clone(), ..Default::default() };
            let keep_hours = nattowok::settings::Settings::load(&data_dir).room_keep_hours;
            let check = room::run(&opts, terminal_progress(), &data_dir, keep_hours, None).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&check)?);
            } else {
                print_room_check(&paint, &check);
            }
            Ok(())
        }
        Command::Ports { device, json } => {
            let (_, inv) = current()?;
            let ip = match device.parse() {
                Ok(ip) => ip,
                Err(_) => resolve(&inv, &device)?.snapshot.ip,
            };
            eprintln!("Checking {} ports on {ip}…", probe::deep_ports().len());
            let limit = Arc::new(tokio::sync::Semaphore::new(256));
            let open = probe::scan_ports(ip, &probe::deep_ports(), Duration::from_millis(800), limit).await;
            let described = probe::describe_ports(ip, &open).await;
            if json {
                println!("{}", serde_json::to_string_pretty(&described)?);
            } else if described.is_empty() {
                println!("No open ports found on {ip}.");
            } else {
                for p in described {
                    let banner = p.banner.map(|b| paint.dim(&format!("  {b}"))).unwrap_or_default();
                    println!("  {:>5}  {}{banner}", p.port, p.service);
                }
            }
            Ok(())
        }
        Command::Why { device, json } => {
            let (_, inv) = current()?;
            let id = resolve(&inv, &device)?.id.clone();
            let view = inv.current_view().context("no scan yet: run `nattowok scan` first")?;
            let d = view.devices.iter().find(|d| d.id == id).context("that device isn't in the last scan")?;
            let info = netinfo::detect(cli.interface.as_deref(), None)?;
            eprintln!("Checking {}…", d.display_name());
            let help = nattowok::reach::diagnose(d, &inv, &info).await;
            let verdict = if help.status == Status::Fail { Err(ProblemFound.into()) } else { Ok(()) };
            if json {
                println!("{}", serde_json::to_string_pretty(&help)?);
                return verdict;
            }
            let headline = match help.status {
                Status::Pass | Status::Skip => paint.green(&help.headline),
                Status::Warn => paint.yellow(&help.headline),
                Status::Fail => paint.red(&help.headline),
            };
            println!("\n  {}\n", paint.bold(&headline));
            for c in &help.checks {
                let mark = match c.status {
                    Status::Pass => paint.green("✓"),
                    Status::Skip => paint.dim("–"),
                    Status::Warn => paint.yellow("!"),
                    Status::Fail => paint.red("✗"),
                };
                println!("  {mark} {}", paint.bold(&c.title));
                println!("    {}", c.detail);
                if let Some(a) = &c.advice {
                    println!("    {} {a}", paint.blue("→"));
                }
            }
            println!("\n  {}", paint.bold("On the phone or computer that can't connect"));
            for t in &help.tips {
                println!("  – {t}");
            }
            println!();
            verdict
        }
        Command::Wake { device } => {
            let (_, inv) = current()?;
            let mac = match nattowok::oui::normalize(&device) {
                Some(mac) => mac,
                None => {
                    resolve(&inv, &device)?.snapshot.mac.clone().context("that device's hardware address is unknown")?
                }
            };
            let broadcast = match netinfo::detect(cli.interface.as_deref(), None) {
                Ok(info) => netinfo::broadcast(&info),
                Err(_) => std::net::Ipv4Addr::BROADCAST,
            };
            wol::wake(&mac, broadcast).await?;
            println!("Sent a wake-up packet to {mac}. It may take a minute to boot.");
            Ok(())
        }
        Command::Label { device, name, trust, untrust, tags, note, kind } => {
            if let Some(k) = kind.as_deref().filter(|k| *k != "auto") {
                anyhow::ensure!(
                    nattowok::store::parse_kind(k).is_some(),
                    "{k:?} isn't a device type; see `nattowok label --help`"
                );
            }
            let (key, inv) = current()?;
            let id = resolve(&inv, &device)?.id.clone();
            let update = DeviceUpdate {
                custom_name: name,
                notes: note,
                tags: (!tags.is_empty()).then_some(tags),
                trusted: if trust {
                    Some(true)
                } else if untrust {
                    Some(false)
                } else {
                    None
                },
                kind,
            };
            let (_, saved) = workspace.update(&key, |inv| {
                inv.update(&id, update)
                    .map(|k| (k.custom_name.clone().unwrap_or_else(|| k.snapshot.name.clone()), k.trusted))
            })?;
            let (label, trusted) = saved.context("that device was just forgotten elsewhere")?;
            println!("Saved {label}{}.", if trusted { " (marked as yours)" } else { "" });
            Ok(())
        }
        Command::Merge { device, earlier, undo, confirm } => {
            let (key, inv) = current()?;
            let keep = resolve(&inv, &device)?.id.clone();
            if undo {
                let (_, names) = workspace.update(&key, |inv| inv.undo_merge(&keep))?;
                let (name, earlier) = names?;
                println!("Split. {name} and {earlier} are separate devices again, and won't be suggested as one.");
                return Ok(());
            }
            if confirm {
                let (_, name) = workspace.update(&key, |inv| inv.confirm_merge(&keep))?;
                println!("Confirmed: this is {}.", name?);
                return Ok(());
            }
            let earlier = earlier.context("say which earlier entry it should take over")?;
            let from = resolve(&inv, &earlier)?.id.clone();
            let (_, name) = workspace.update(&key, |inv| inv.merge(&keep, &from))?;
            let name = name?;
            println!(
                "Merged. {name} keeps its name and history. `nattowok merge \"{name}\" --undo` splits them again."
            );
            Ok(())
        }
        Command::Live { interval } => {
            let (_, inv) = current()?;
            let view = inv.current_view().context("no devices known yet; run `nattowok scan` first")?;
            let devices: Vec<Device> = view.devices.into_iter().filter(|d| !d.is_self).collect();
            let targets: Vec<_> = devices
                .iter()
                .map(|d| (d.id.clone(), d.ip, d.open_ports.iter().map(|p| p.port).collect::<Vec<u16>>()))
                .collect();
            let name_of = |id: &str| {
                devices
                    .iter()
                    .find(|d| d.id == id)
                    .map(|d| format!("{} ({})", d.display_name(), d.ip))
                    .unwrap_or_default()
            };
            println!(
                "Checking {} devices every {interval} s. Unplug or switch something off and watch which one stops answering. Ctrl+C to stop.\n",
                devices.len()
            );
            let mut last: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
            loop {
                let results = tokio::select! {
                    r = probe::check_many(targets.clone(), Duration::from_millis(900)) => r,
                    _ = tokio::signal::ctrl_c() => return Ok(()),
                };
                let stamp = chrono::Local::now().format("%H:%M:%S").to_string();
                if last.is_empty() {
                    let silent: Vec<String> =
                        results.iter().filter(|(_, r)| r.is_none()).map(|(id, _)| name_of(id)).collect();
                    let up = results.len() - silent.len();
                    println!("{} {up} answering now.", paint.dim(&stamp));
                    if !silent.is_empty() {
                        println!(
                            "{} Not answering (offline, or doesn't respond to quick checks): {}",
                            paint.dim(&stamp),
                            silent.join(", ")
                        );
                    }
                }
                for (id, rtt) in &results {
                    let up = rtt.is_some();
                    if let Some(&was) = last.get(id) {
                        if was && !up {
                            println!("{} {} {} stopped answering", paint.dim(&stamp), paint.red("●"), name_of(id));
                        } else if !was && up {
                            println!("{} {} {} is answering again", paint.dim(&stamp), paint.green("●"), name_of(id));
                        }
                    }
                    last.insert(id.clone(), up);
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(interval)) => {}
                    _ = tokio::signal::ctrl_c() => return Ok(()),
                }
            }
        }
        Command::Forget { unseen_for: Some(days), yes, .. } => {
            let (key, inv) = current()?;
            let now = chrono::Utc::now();
            let gone = inv.long_gone(days, now);
            if gone.is_empty() {
                println!("Nothing to forget: no unnamed device has been gone for {days} days.");
                return Ok(());
            }
            for k in &gone {
                let last = k.last_seen.with_timezone(&chrono::Local).format("%Y-%m-%d");
                println!("  {:<28} {:<16} last seen {last}", k.snapshot.display_name(), k.snapshot.ip.to_string());
            }
            let n = gone.len();
            let what = if n == 1 {
                "this device and its history".into()
            } else {
                format!("these {n} devices and their history")
            };
            if !yes && !confirm(&format!("Forget {what}?"))? {
                bail!("nothing was forgotten");
            }
            let (_, gone) = workspace.update(&key, |inv| inv.forget_long_gone(days, now).len())?;
            println!("Forgot {gone} device{}.", if gone == 1 { "" } else { "s" });
            Ok(())
        }
        Command::Forget { device, .. } => {
            let device = device.context("say which device to forget")?;
            let (key, inv) = current()?;
            let id = resolve(&inv, &device)?.id.clone();
            workspace.update(&key, |inv| inv.forget(&id).is_some())?;
            println!("Forgot {id}.");
            Ok(())
        }
        Command::Watch { scan: args, interval, on_new_device, on_event, notify } => {
            let opts = scan_options(&cli.interface, &args);
            println!("Watching the network every {interval} s. Press Ctrl+C to stop.");
            loop {
                // Ctrl+C works during a scan too; nothing half-done is saved.
                let result = tokio::select! {
                    r = scan::run(&opts, scan::no_progress()) => r,
                    _ = tokio::signal::ctrl_c() => return Ok(()),
                };
                match result {
                    Ok(mut report) => {
                        let policy = nattowok::settings::Settings::load(&data_dir).presence_policy();
                        // A full disk or a locked file shouldn't end a watcher
                        // that's meant to run for days: say so and try next time.
                        let events = match workspace.record_scan_with(&mut report, policy) {
                            Ok((_, _, events)) => events,
                            Err(e) => {
                                eprintln!("couldn't save this scan, will try again next time: {e:#}");
                                Vec::new()
                            }
                        };
                        let stamp = chrono::Local::now().format("%H:%M:%S");
                        if events.is_empty() {
                            println!(
                                "{} {} devices online, no changes",
                                paint.dim(&stamp.to_string()),
                                report.devices.len()
                            );
                        }
                        for e in &events {
                            println!("{} {}", paint.dim(&stamp.to_string()), e.message);
                            let device =
                                e.device_id.as_ref().and_then(|id| report.devices.iter().find(|d| &d.id == id));
                            if let Some(cmd) = &on_event {
                                run_hook(cmd, e, device).await;
                            }
                            if let (Some(cmd), nattowok::store::EventKind::NewDevice) = (&on_new_device, e.kind) {
                                run_hook(cmd, e, device).await;
                            }
                        }
                        if notify {
                            nattowok::notify::send_for(&events).await;
                        }
                        let targets = nattowok::settings::Settings::load(&data_dir).alerts;
                        nattowok::alerts::send_all(&targets, &events).await;
                    }
                    Err(e) => eprintln!("scan failed: {e:#}"),
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(interval)) => {}
                    _ = tokio::signal::ctrl_c() => return Ok(()),
                }
            }
        }
        Command::Backup { file } => {
            let backup = Backup::collect(&data_dir)?;
            if backup.is_empty() {
                bail!("there's nothing to back up yet");
            }
            let path = file.unwrap_or_else(|| {
                format!("nattowok-{}.nattowok-backup", chrono::Local::now().format("%Y-%m-%d")).into()
            });
            if path.exists() {
                bail!("{} already exists; choose another name", path.display());
            }
            nattowok::files::write_private(&path, &backup.to_bytes()?)?;
            println!("Backed up {} to {}.", describe_backup(&backup), path.display());
            println!("Keep it private: it lists your devices and holds the tokens for any phone alerts you set up.");
            println!("Phone pairings and room checks aren't in it.");
            Ok(())
        }
        Command::Restore { file, yes } => {
            let bytes = std::fs::read(&file).with_context(|| format!("couldn't read {}", file.display()))?;
            let backup = Backup::from_bytes(&bytes)?;
            println!(
                "Backup from {}: {}.",
                backup.made.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M"),
                describe_backup(&backup)
            );
            if !yes && !confirm("Replace everything NattoWok remembers now with this?")? {
                bail!("nothing was changed");
            }
            let saved = backup.restore(&data_dir)?;
            println!("Restored.");
            if let Some(path) = saved {
                println!("What was there before is in {}.", path.display());
            }
            Ok(())
        }
        Command::DeleteData { yes } => {
            println!(
                "This deletes every device, name, note, history, setting and phone pairing in {}.",
                data_dir.display()
            );
            println!("`nattowok backup` saves a copy first.");
            if !yes && !confirm("Delete everything? This can't be undone.")? {
                bail!("nothing was deleted");
            }
            let n = nattowok::backup::erase(&data_dir)?;
            println!("Deleted {n} file{}.", if n == 1 { "" } else { "s" });
            if nattowok::service::installed() {
                println!("The background service is still installed; `nattowok service uninstall` removes it.");
            }
            Ok(())
        }
        Command::Export { format, output } => {
            let (_, inv) = current()?;
            let view = inv.current_view().context("nothing to export yet; run `nattowok scan` first")?;
            let text = match format {
                ExportFormat::Csv => report::to_csv(&view),
                ExportFormat::Md => report::to_markdown(&view),
                ExportFormat::Json => serde_json::to_string_pretty(&view)?,
                ExportFormat::Anonymised => report::to_anonymised_json(&view),
            };
            match output {
                Some(path) => {
                    std::fs::write(&path, text).with_context(|| format!("couldn't write {}", path.display()))?;
                    println!("Wrote {}", path.display());
                }
                None => print!("{text}"),
            }
            Ok(())
        }
        Command::Phone { off, admin, unpair_all } => {
            use nattowok::pairing::{Pairing, Role};
            if off {
                nattowok::settings::Settings::update(&data_dir, |s| s.phone_access = false)?;
                println!("Phone access is off. A running NattoWok stops accepting phones within 20 seconds.");
                println!(
                    "{}",
                    paint.dim("Paired phones stay paired for next time; `nattowok paired --all` removes them.")
                );
                return Ok(());
            }
            let info = netinfo::detect(cli.interface.as_deref(), None)?;
            let here = workspace.key_for(Some(&info));
            nattowok::settings::Settings::update(&data_dir, |s| {
                s.phone_access = true;
                s.phone_network = Some(here);
            })?;
            let role = if admin { Role::Admin } else { Role::Viewer };
            let code = Pairing::update(&data_dir, |p| {
                if unpair_all {
                    p.revoke_all();
                }
                p.new_code(role, chrono::Utc::now())
            })?;
            let (port, _) = nattowok::service::dashboard_port(&data_dir).await;
            let address = format!("http://{}:{port}/pair", info.ip);
            print_pairing(&paint, &code, role, &address)?;
            println!("  {}", paint.dim("Your phone must be on the same Wi-Fi, and NattoWok must be running here (`nattowok` or the background service)."));
            println!("  {}", paint.dim("Phone access only works on this network and pauses elsewhere. `nattowok paired` lists paired phones; `--off` turns access off."));
            Ok(())
        }
        Command::Pair { admin } => {
            use nattowok::pairing::{Pairing, Role};
            let role = if admin { Role::Admin } else { Role::Viewer };
            let code = Pairing::update(&data_dir, |p| p.new_code(role, chrono::Utc::now()))?;
            let ip = netinfo::detect(cli.interface.as_deref(), None)
                .map(|i| i.ip.to_string())
                .unwrap_or_else(|_| "<this computer>".into());
            let (port, _) = nattowok::service::dashboard_port(&data_dir).await;
            print_pairing(&paint, &code, role, &format!("http://{ip}:{port}/pair"))?;
            Ok(())
        }
        Command::Paired { remove, all, json } => {
            use nattowok::pairing::Pairing;
            if all {
                let n = Pairing::update(&data_dir, |p| p.revoke_all())?;
                if json {
                    println!("{}", serde_json::json!({ "removed": n }));
                } else {
                    println!("Removed {n} paired device{}.", if n == 1 { "" } else { "s" });
                }
                return Ok(());
            }
            if let Some(id) = remove {
                anyhow::ensure!(
                    Pairing::update(&data_dir, |p| p.revoke(&id))?,
                    "no paired device {id}; see `nattowok paired`"
                );
                if json {
                    println!("{}", serde_json::json!({ "removed": 1 }));
                } else {
                    println!("Removed. That device must pair again to open the dashboard.");
                }
                return Ok(());
            }
            let mut pairing = Pairing::load(&data_dir);
            pairing.prune(chrono::Utc::now());
            if json {
                let list: Vec<_> = pairing
                    .sessions
                    .iter()
                    .map(|s| serde_json::json!({ "id": s.id, "name": s.name, "role": s.role, "created": s.created, "last_used": s.last_used, "last_ip": s.last_ip, "expires": s.expires() }))
                    .collect();
                println!("{}", serde_json::to_string_pretty(&list)?);
                return Ok(());
            }
            if pairing.sessions.is_empty() {
                println!("Nothing is paired. `nattowok phone` pairs a phone.");
            }
            for s in &pairing.sessions {
                println!(
                    "  {}  {:<24} {:<18} last used {}",
                    paint.dim(&s.id),
                    s.name,
                    s.role.label(),
                    s.last_used.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M")
                );
            }
            Ok(())
        }
        Command::Alerts { action } => {
            use nattowok::alerts::{self, AlertTarget};
            let mut settings = nattowok::settings::Settings::load(&data_dir);
            let target = match action {
                AlertAction::List => {
                    if settings.alerts.is_empty() {
                        println!("No phone alerts set up. Try `nattowok alerts ntfy` (free app, no account).");
                    }
                    for (i, t) in settings.alerts.iter().enumerate() {
                        println!("  {}. {}", i + 1, t.describe());
                    }
                    return Ok(());
                }
                AlertAction::Remove { number } => {
                    anyhow::ensure!(number >= 1 && number <= settings.alerts.len(), "there's no alert target {number}");
                    // Removed by identity, not position, in case the list changed meanwhile.
                    let removed = settings.alerts.remove(number - 1);
                    let id = removed.id();
                    nattowok::settings::Settings::update(&data_dir, |s| s.alerts.retain(|a| a.id() != id))?;
                    println!("Removed {}.", removed.describe());
                    return Ok(());
                }
                AlertAction::Test => {
                    anyhow::ensure!(!settings.alerts.is_empty(), "no alert targets yet");
                    for t in &settings.alerts {
                        match alerts::send(t, "NattoWok test", "Alerts from NattoWok will arrive here.", &[]).await {
                            Ok(()) => println!("  {} {}", paint.green("✓"), t.describe()),
                            Err(e) => println!("  {} {e:#}", paint.red("✗")),
                        }
                    }
                    return Ok(());
                }
                AlertAction::Ntfy { topic } => AlertTarget::Ntfy {
                    url: match topic {
                        None => alerts::random_ntfy_url(),
                        Some(t) if t.starts_with("http") => t,
                        Some(t) => format!("https://ntfy.sh/{t}"),
                    },
                },
                AlertAction::Telegram { token, chat } => AlertTarget::Telegram { bot_token: token, chat_id: chat },
                AlertAction::Discord { webhook_url } => AlertTarget::Discord { webhook_url },
                AlertAction::Webhook { url } => AlertTarget::Webhook { url },
            };
            target.validate()?;
            if let AlertTarget::Ntfy { url } = &target {
                println!(
                    "Install the ntfy app (or open {url} in a browser) and subscribe to this address:\n\n    {url}\n"
                );
                println!("Keep it private: anyone who knows the address can read the alerts.");
            }
            nattowok::settings::Settings::update(&data_dir, |s| s.alerts.push(target))?;
            println!(
                "Saved. Alerts are sent for new devices, new open ports and new security issues found by automatic scans (`nattowok service install`) or `nattowok watch`. Try `nattowok alerts test`."
            );
            Ok(())
        }
        Command::Service { action } => match action {
            ServiceAction::Install { every, no_notifications, listen } => {
                let what = nattowok::service::install(&data_dir, cli.interface.as_deref(), listen)?;
                nattowok::settings::Settings::update(&data_dir, |s| {
                    s.auto_scan_minutes = every;
                    s.notifications = !no_notifications;
                })?;
                println!("{what}.");
                println!(
                    "NattoWok now runs in the background and scans every {every} minutes{}.",
                    if no_notifications { "" } else { ", notifying you about new devices and security issues" }
                );
                match listen.map(|l| l.port()).filter(|p| *p != nattowok::service::DEFAULT_PORT) {
                    Some(port) => println!("Dashboard: http://localhost:{port}/"),
                    None => println!("Dashboard: http://localhost:7878/  (running `nattowok` opens it too)"),
                }
                if !no_notifications
                    && let Err(e) = nattowok::notify::send(
                        "NattoWok is watching your network",
                        "You'll get a notification when something new joins.",
                    )
                    .await
                {
                    println!("{} {e:#}", paint.yellow("Notifications may not work:"));
                }
                Ok(())
            }
            ServiceAction::Uninstall => {
                println!("{}", nattowok::service::uninstall()?);
                Ok(())
            }
            ServiceAction::Status => {
                let installed = nattowok::service::installed();
                let settings = nattowok::settings::Settings::load(&data_dir);
                let (port, running) = nattowok::service::dashboard_port(&data_dir).await;
                let yes_no = |b: bool| if b { paint.green("yes") } else { paint.dim("no") };
                println!("  Installed       {}", yes_no(installed));
                println!("  Dashboard up    {}", yes_no(running));
                if running {
                    println!("  Address         http://localhost:{port}/");
                }
                println!(
                    "  Auto-scan       {}",
                    if settings.auto_scan_minutes == 0 {
                        "off".to_string()
                    } else {
                        format!("every {} min", settings.auto_scan_minutes)
                    }
                );
                println!("  Notifications   {}", yes_no(settings.notifications));
                Ok(())
            }
            ServiceAction::TestNotification => {
                nattowok::notify::send("NattoWok test", "If you can see this, notifications work.").await?;
                println!("Sent. If nothing appeared, check your system's notification settings.");
                Ok(())
            }
        },
        Command::Router => {
            let (_, inv) = current()?;
            let view = inv.current_view().context("no devices known yet; run `nattowok scan` first")?;
            let g = view.router_guide.context("NattoWok hasn't found your router yet; run `nattowok scan`")?;
            println!("\n  {} {}", paint.bold("Router:"), g.brand);
            println!("  {} {}", paint.bold("Settings:"), g.admin_url);
            if let Some(app) = &g.app {
                println!("  {} {app}", paint.bold("App:"));
            }
            println!();
            use nattowok::model::FixTopic::*;
            for (topic, label) in [
                (Upnp, "Turn off UPnP"),
                (GuestNetwork, "Guest / IoT network"),
                (Sqm, "Smart queue (fix lag under load)"),
                (WifiSecurity, "Wi-Fi security"),
                (WifiChannel, "Wi-Fi channel"),
                (Firmware, "Update firmware"),
            ] {
                if let Some(step) = g.steps.get(&topic) {
                    println!("  {}\n    {step}", paint.bold(label));
                }
            }
            println!("\n  {}\n", paint.dim("Menu names vary between firmware versions."));
            Ok(())
        }
        Command::Home => {
            let (_, inv) = current()?;
            let view = inv.current_view().context("no devices known yet; run `nattowok scan` first")?;
            let people: Vec<&Device> = view
                .devices
                .iter()
                .filter(|d| {
                    use nattowok::model::DeviceKind::*;
                    matches!(d.kind, Phone | Tablet | Wearable) && (d.trusted || d.custom_name.is_some())
                })
                .collect();
            if people.is_empty() {
                println!(
                    "Name your household's phones (`nattowok label <phone> --name \"Kim\" --trust`) to see who's home."
                );
                return Ok(());
            }
            let local =
                |t: chrono::DateTime<chrono::Utc>| t.with_timezone(&chrono::Local).format("%a %H:%M").to_string();
            for d in people {
                let line = match (d.online, d.presence.last()) {
                    (true, Some(s)) => format!("{} home since {}", paint.green("●"), local(s.from)),
                    (true, None) => format!("{} home", paint.green("●")),
                    (false, _) => {
                        format!("{} away, last seen {}", paint.dim("○"), d.last_seen.map(local).unwrap_or_default())
                    }
                };
                println!("  {:<24} {line}", d.display_name());
            }
            println!("\n  {}", paint.dim(&format!("As of the last scan, {}.", local(view.finished_at))));
            Ok(())
        }
        Command::Networks { name, key: which } => {
            let (key, _) = current()?;
            if let Some(name) = name {
                let which = which.unwrap_or_else(|| key.clone());
                let inv = workspace.rename_network(&which, &name)?.with_context(|| {
                    format!("no network called {which}; `nattowok networks` lists them (scan first if it's empty)")
                })?;
                match (&inv.name, inv.network_name()) {
                    (Some(n), _) => println!("This network is now called {n}."),
                    (None, Some(n)) => println!("Back to its Wi-Fi name, {n}."),
                    (None, None) => println!("Name removed."),
                }
                return Ok(());
            }
            let networks = workspace.networks(&key);
            if networks.is_empty() {
                println!("No networks scanned yet. Run `nattowok scan`.");
            }
            for n in networks {
                let marker = if n.current { paint.green("● current") } else { String::new() };
                let when = n
                    .last_scan
                    .map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string())
                    .unwrap_or_default();
                println!(
                    "  {:<20} {:<20} {:<18} router {:<15} {:>3} devices  last scan {when} {marker}",
                    n.name.as_deref().unwrap_or("(no name)"),
                    n.key,
                    n.scan_range,
                    n.gateway.map(|g| g.to_string()).unwrap_or_default(),
                    n.devices
                );
            }
            Ok(())
        }
        Command::Licenses => {
            use std::io::Write;
            // Long, so often piped into a pager that's closed early.
            let _ = std::io::stdout().write_all(nattowok::licenses::text().as_bytes());
            Ok(())
        }
        #[cfg(not(feature = "tls"))]
        Command::UpdateVendors => {
            bail!("this build of NattoWok can't download updates (built without the `tls` feature)")
        }
        #[cfg(feature = "tls")]
        Command::UpdateVendors => {
            eprintln!("Downloading the IEEE manufacturer registry…");
            println!("Updated: {}.", nattowok::oui::download(&data_dir).await?);
            println!("{}", paint.dim("A dashboard or background service that's running picks it up within a minute."));
            Ok(())
        }
        #[cfg(not(feature = "tls"))]
        Command::UpdateFlaws => {
            bail!("this build of NattoWok can't download updates (built without the `tls` feature)")
        }
        #[cfg(feature = "tls")]
        Command::UpdateFlaws => {
            eprintln!("Downloading CISA's Known Exploited Vulnerabilities catalog…");
            println!("Updated: {}.", nattowok::flaws::download(&data_dir).await?);
            println!("{}", paint.dim("A dashboard or background service that's running picks it up within a minute."));
            Ok(())
        }
        Command::CheckUpdate { daily } => {
            if let Some(d) = daily {
                let (s, ()) = nattowok::settings::Settings::update(&data_dir, |s| s.update_check = d == "on")?;
                println!(
                    "{}",
                    if s.update_check {
                        "The dashboard and background service will check for a new version once a day."
                    } else {
                        "Daily checks for a new version are off."
                    }
                );
            }
            #[cfg(feature = "tls")]
            {
                let status = nattowok::updates::check(&data_dir).await?;
                println!("{}", nattowok::updates::describe(&status));
            }
            #[cfg(not(feature = "tls"))]
            println!("This build of NattoWok can't check online. See {}", nattowok::updates::RELEASES);
            Ok(())
        }
        Command::Info { json } => {
            let info = netinfo::detect(cli.interface.as_deref(), None)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&info)?);
                return Ok(());
            }
            let row = |k: &str, v: String| println!("  {:<14} {v}", paint.dim(k));
            row(
                "Interface",
                format!(
                    "{}{}",
                    info.interface,
                    info.interface_label.as_ref().map(|l| format!(" ({l})")).unwrap_or_default()
                ),
            );
            row("Address", format!("{}/{}", info.ip, info.prefix));
            row("Scan range", info.scan_range.clone());
            row("MAC", info.mac.clone().unwrap_or_else(|| "unknown".into()));
            row("Router", info.gateway.map_or("none".into(), |g| g.to_string()));
            row("DNS", info.dns_servers.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "));
            if let Some(s) = info.link_speed_mbps {
                row("Link speed", format!("{s} Mbps"));
            }
            if let Some(m) = info.mtu {
                row("MTU", m.to_string());
            }
            row("Data folder", data_dir.display().to_string());
            row("Vendor list", nattowok::oui::source());
            row("Network id", workspace.key_for(Some(&info)));
            Ok(())
        }
    }
}

fn resolve<'a>(inv: &'a Inventory, query: &str) -> Result<&'a nattowok::store::KnownDevice> {
    match inv.resolve(query) {
        Some(k) => Ok(k),
        None if inv.devices.is_empty() => bail!("no devices known yet; run `nattowok scan` first"),
        None => bail!("no device matches {query:?}; use a name, IP or MAC from `nattowok devices`"),
    }
}

async fn run_hook(cmd: &str, event: &Event, device: Option<&Device>) {
    let mut c = if cfg!(windows) {
        let mut c = tokio::process::Command::new("cmd");
        c.args(["/C", cmd]);
        c
    } else {
        let mut c = tokio::process::Command::new("sh");
        c.args(["-c", cmd]);
        c
    };
    c.env(
        "NATTOWOK_EVENT",
        serde_json::to_value(event.kind).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default(),
    )
    .env("NATTOWOK_MESSAGE", &event.message)
    .env("NATTOWOK_DEVICE_ID", event.device_id.clone().unwrap_or_default());
    if let Some(d) = device {
        c.env("NATTOWOK_DEVICE_NAME", d.display_name())
            .env("NATTOWOK_DEVICE_IP", d.ip.to_string())
            .env("NATTOWOK_DEVICE_MAC", d.mac.clone().unwrap_or_default())
            .env("NATTOWOK_DEVICE_VENDOR", d.vendor.clone().unwrap_or_default())
            .env("NATTOWOK_DEVICE_KIND", d.kind.label());
    }
    match c.status().await {
        Ok(s) if !s.success() => eprintln!("hook exited with {s}"),
        Err(e) => eprintln!("couldn't run hook: {e}"),
        _ => {}
    }
}
