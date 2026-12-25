//! Printing results in the terminal.

use crate::*;
use nattowok::model::Review;

#[derive(Clone)]
pub(crate) struct Paint {
    on: bool,
}

impl Paint {
    pub(crate) fn new() -> Self {
        Paint { on: std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() }
    }
    fn wrap(&self, code: &str, s: &str) -> String {
        if self.on { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
    }
    pub(crate) fn bold(&self, s: &str) -> String {
        self.wrap("1", s)
    }
    pub(crate) fn dim(&self, s: &str) -> String {
        self.wrap("2", s)
    }
    pub(crate) fn red(&self, s: &str) -> String {
        self.wrap("31", s)
    }
    pub(crate) fn green(&self, s: &str) -> String {
        self.wrap("32", s)
    }
    pub(crate) fn yellow(&self, s: &str) -> String {
        self.wrap("33", s)
    }
    pub(crate) fn blue(&self, s: &str) -> String {
        self.wrap("34", s)
    }
}

pub(crate) fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { format!("{}…", s.chars().take(n - 1).collect::<String>()) }
}

pub(crate) fn print_devices(paint: &Paint, devices: &[Device], network_findings: &[nattowok::model::Finding]) {
    // Pad before colouring, or the escape codes throw the columns off.
    println!(
        "  {}",
        paint.bold(&format!("{:<28} {:<24} {:<15} {:<24} {}", "Name", "Type", "IP", "Made by / model", "Status"))
    );
    for d in devices {
        let what = d
            .model
            .clone()
            .or_else(|| d.vendor.clone())
            .unwrap_or_else(|| if d.private_mac { "private address".into() } else { "?".into() });
        let mut status = Vec::new();
        if d.is_self {
            status.push(paint.green("this computer"));
        }
        if d.is_gateway {
            status.push(paint.blue("router"));
        }
        if d.is_new {
            status.push(paint.red("NEW"));
        }
        let issues = d
            .findings
            .iter()
            .chain(network_findings.iter().filter(|f| f.device_id.as_deref() == Some(d.id.as_str())))
            .filter(|f| !f.ignored && f.severity > Severity::Info)
            .count();
        if issues > 0 {
            status.push(paint.yellow(&format!("{issues} warning{}", if issues == 1 { "" } else { "s" })));
        }
        if !d.online {
            let label = d.status.map(|s| s.label().to_lowercase()).unwrap_or_else(|| "offline".into());
            status.push(paint.dim(&label));
        }
        match d.review() {
            Review::Unrecognised => status.push(paint.red("not recognised")),
            Review::ToReview => status.push(paint.dim("to review")),
            Review::Yours if d.online && !d.is_self && !d.is_gateway => status.push(paint.green("yours")),
            _ => {}
        }
        let kind = if d.confidence > 0 && d.confidence < 45 {
            format!("{}?", d.kind.label())
        } else {
            d.kind.label().to_string()
        };
        println!(
            "  {:<28} {:<24} {:<15} {:<24} {}",
            truncate(d.display_name(), 27),
            truncate(&kind, 23),
            d.ip,
            truncate(&what, 23),
            status.join(", ")
        );
    }
}

pub(crate) fn print_exposure(paint: &Paint, report: &ScanReport) {
    let Some(exp) = &report.exposure else {
        println!(
            "\n  {} {}",
            paint.bold("Open to the internet"),
            paint.dim("(router doesn't share its port-forwarding list; UPnP is probably off)")
        );
        return;
    };
    let mappings: Vec<_> = exp.mappings.iter().filter(|m| m.enabled).collect();
    let address = exp.external_ip.as_deref().map(|ip| format!(" via {ip}")).unwrap_or_default();
    if mappings.is_empty() {
        println!(
            "\n  {} {}{address}\n  {}",
            paint.bold("Open to the internet"),
            paint.green("no automatic (UPnP) openings"),
            paint.dim("Ports opened by hand in the router, and IPv6, aren't visible here.")
        );
        return;
    }
    println!(
        "\n  {} {} port{}{address}",
        paint.bold("Open to the internet"),
        mappings.len(),
        if mappings.len() == 1 { "" } else { "s" }
    );
    for m in mappings {
        let who = m
            .internal_ip
            .map(|ip| {
                report.devices.iter().find(|d| d.ip == ip).map_or(ip.to_string(), |d| d.display_name().to_string())
            })
            .unwrap_or_else(|| "?".into());
        let by = m.description.as_deref().map(|d| paint.dim(&format!("  opened by \"{d}\""))).unwrap_or_default();
        println!("    {:>5}/{:<3} → {who}:{}{by}", m.external_port, m.protocol, m.internal_port);
    }
    if exp.shared_address {
        println!(
            "    {}",
            paint.dim("Your provider shares your public address, so these probably aren't reachable from outside.")
        );
    }
}

pub(crate) fn print_report(paint: &Paint, report: &ScanReport, events: &[Event]) {
    let n = &report.network;
    println!(
        "\n  {} {} on {} {}\n",
        paint.bold("Found"),
        if report.devices.len() == 1 { "1 device".into() } else { format!("{} devices", report.devices.len()) },
        report.network_name.as_ref().map_or(n.scan_range.clone(), |name| format!("{name} ({})", n.scan_range)),
        paint.dim(&format!(
            "(took {:.1}s)",
            (report.finished_at - report.started_at).num_milliseconds() as f64 / 1000.0
        ))
    );
    print_devices(paint, &report.devices, &report.findings);
    print_exposure(paint, report);

    let mut findings: Vec<_> = report.all_findings().filter(|f| !f.ignored && f.severity > Severity::Info).collect();
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    let score = report.health_score;
    let score_text = format!("{score}/100");
    let score_text = if score >= 85 && !report.score_gaps.is_empty() {
        score_text
    } else if score >= 85 {
        paint.green(&score_text)
    } else if score >= 60 {
        paint.yellow(&score_text)
    } else {
        paint.red(&score_text)
    };
    println!("\n  {} {score_text}", paint.bold("Health score"));
    for gap in &report.score_gaps {
        println!("  {}", paint.dim(gap));
    }
    for l in &report.score_lines {
        let points = if l.points == 0 { "0".to_string() } else { format!("−{}", l.points) };
        println!("  {}", paint.dim(&format!("{points:>4}  {}", l.describe())));
    }
    println!("\n  {} {}", paint.bold("Still to do:"), report.outstanding.describe());
    for f in findings {
        let sev = match f.severity {
            Severity::High => paint.red("HIGH  "),
            Severity::Medium => paint.yellow("MEDIUM"),
            _ => paint.dim("LOW   "),
        };
        println!("  {sev} {}", f.title);
        println!("         {} {}", paint.blue("→"), f.fix);
        if let (Some(topic), Some(g)) = (f.topic, &report.router_guide)
            && let Some(step) = g.steps.get(&topic)
        {
            let on = if g.generic { "On your router".to_string() } else { format!("On your {}", g.brand) };
            println!("           {}", paint.dim(&format!("{on}: {step}")));
        }
    }
    for d in report.devices.iter().filter(|d| d.possible_match.is_some()) {
        let m = d.possible_match.as_ref().expect("filtered");
        println!(
            "\n  {} {} at {} looks like {} (offline): {}.",
            paint.blue("?"),
            d.display_name(),
            d.ip,
            paint.bold(&m.name),
            m.reasons.join(", ").to_lowercase()
        );
        println!("    If it is: nattowok merge {} {}", d.ip, m.id);
    }
    if !events.is_empty() {
        println!("\n  {}", paint.bold("Changes"));
        for e in events {
            println!("  • {}", e.message);
        }
    }
    for note in &report.notes {
        println!("\n  {} {note}", paint.dim("note:"));
    }
    let unreviewed = report.devices.iter().filter(|d| d.review() == Review::ToReview).count();
    if unreviewed > 0 {
        println!(
            "\n  {}",
            paint.dim(&format!("Tip: `nattowok label <name|ip> --trust --name \"…\"` marks a device as yours ({unreviewed} to review). Or run `nattowok` for the dashboard."))
        );
    }
    println!();
}

pub(crate) fn print_room_check(paint: &Paint, check: &room::RoomCheck) {
    use room::Verdict;
    let seen = check.devices.len();
    println!(
        "\n  {} {}",
        paint.bold(&format!("Room check on \"{}\"", check.network)),
        paint.dim(&format!("({seen} other device{} seen)", if seen == 1 { "" } else { "s" }))
    );
    let headline = &check.headline;
    let look = check.devices.iter().any(|d| d.verdict.needs_a_look());
    let headline = if room::alarming(check) > 0 {
        paint.red(headline)
    } else if look || !check.hotspots.is_empty() || check.assessment != room::Assessment::Assessed {
        paint.yellow(headline)
    } else {
        paint.bold(headline)
    };
    println!("  {}", paint.bold(&headline));
    println!("  {}\n", paint.dim(room::CAVEAT));
    for limit in &check.limits {
        println!("  {} {limit}", paint.yellow("!"));
    }
    if !check.limits.is_empty() {
        println!();
    }
    let section = |verdict: Verdict, mark: String| {
        let list: Vec<_> = check.devices.iter().filter(|d| d.verdict == verdict).collect();
        if list.is_empty() {
            return;
        }
        println!("  {}", paint.bold(verdict.label()));
        println!("  {}", paint.dim(verdict.advice()));
        for d in list {
            let vendor = d.vendor.as_deref().map(|v| format!("  {v}")).unwrap_or_default();
            println!("  {mark} {} {}{}", d.name, paint.dim(&format!("({})", d.ip)), paint.dim(&vendor));
            for r in &d.reasons {
                println!("      • {r}");
            }
        }
        println!();
    };
    section(Verdict::Camera, paint.red("✗"));
    section(Verdict::Probable, paint.red("✗"));
    section(Verdict::Possible, paint.yellow("!"));
    section(Verdict::Unidentified, paint.yellow("?"));
    if !check.hotspots.is_empty() {
        println!("  {}", paint.bold("Wi-Fi networks named like a camera's own hotspot"));
        for h in &check.hotspots {
            let signal = h.signal_percent.map(|s| format!("  signal {s}%")).unwrap_or_default();
            println!("  {} {}{}", paint.yellow("!"), h.ssid, paint.dim(&signal));
        }
        println!("      • Cameras broadcast one while being set up, or to stream without the host's Wi-Fi.");
        println!(
            "        A stronger signal usually means it's closer, but walls change it a lot: walk around and check again.\n"
        );
    }
    if !check.gone.is_empty() {
        println!("  {}", paint.bold("Gone since the last check (what you unplugged?)"));
        for d in &check.gone {
            println!("  {} {} {}", paint.blue("↓"), d.name, paint.dim(&format!("({})", d.ip)));
        }
        println!();
    }
    let quiet: Vec<&str> =
        check.devices.iter().filter(|d| d.verdict == Verdict::NoIndicators).map(|d| d.name.as_str()).collect();
    if !quiet.is_empty() {
        println!(
            "  {} {}\n",
            paint.bold(&format!("{} ({}):", Verdict::NoIndicators.label(), quiet.len())),
            quiet.join(", ")
        );
    }
    for n in &check.notes {
        println!("  {}", paint.dim(n));
    }
    println!("\n  {}", paint.bold("What this can't see"));
    for line in room::CANT_SEE {
        println!("  – {line}");
    }
    println!("\n  {}", paint.bold("Also check by hand"));
    for (i, (title, text)) in room::CHECKLIST.iter().enumerate() {
        println!("  {}. {}: {text}", i + 1, paint.bold(title));
    }
    println!("\n  {}", paint.dim("NattoWok only finds devices. It never logs in to them or opens their video."));
}

pub(crate) fn print_outages(paint: &Paint, s: &nattowok::outages::Summary, network: &str, enabled: bool) {
    use nattowok::outages::{self, Cause};
    let days = (s.period_secs + 3600) / 86400;
    println!("\n  {} {}", paint.bold(&format!("Outages on \"{network}\"")), paint.dim(&format!("(last {days} days)")));
    if !enabled {
        println!("  {}", paint.yellow("The outage log is off. Turn it on with `nattowok outages on`."));
    }
    if s.watched_secs == 0 {
        println!("\n  Nothing recorded yet.\n");
        return;
    }
    let coverage = 100.0 * s.watched_secs as f64 / s.period_secs.max(1) as f64;
    let uptime = s.uptime_pct.map(|p| format!("{p:.2}%")).unwrap_or_default();
    let headline = if s.outages.is_empty() {
        paint.green("No outages")
    } else {
        let n = s.outages.len();
        paint.yellow(&format!("{n} outage{}, {} in total", if n == 1 { "" } else { "s" }, outages::human(s.down_secs)))
    };
    println!("\n  {}  {}", paint.bold(&headline), paint.dim(&format!("internet worked {uptime} of the time checked")));
    println!("  {}", paint.dim(&format!("Checked {coverage:.0}% of the period (only while this computer was on).")));
    if !s.by_cause.is_empty() {
        println!();
        for (cause, (n, secs)) in &s.by_cause {
            println!("  {:<28} {n:>3} × {}", cause.label(), outages::human(*secs));
        }
    }
    if !s.outages.is_empty() {
        println!();
        for o in s.outages.iter().rev().take(20) {
            let when = o.started.with_timezone(&chrono::Local).format("%a %-d %b %H:%M");
            let mark = match o.cause {
                Cause::Provider | Cause::Dns => paint.red("●"),
                Cause::RouterOrProvider => paint.yellow("●"),
                Cause::Local | Cause::Router => paint.blue("●"),
            };
            let still = if o.ended.is_none() { " (still down)" } else { "" };
            println!(
                "  {mark} {when}  {:>9}  {}{still}",
                outages::human(o.duration(chrono::Utc::now()).num_seconds()),
                o.cause.label()
            );
        }
    }
    println!("\n  {}", paint.dim("`nattowok outages report -o report.md` makes a report for your internet provider."));
}

pub(crate) fn print_coverage(paint: &Paint, survey: &nattowok::coverage::Survey) {
    use nattowok::wifi::Quality;
    let (headline, advice) = nattowok::coverage::advise(survey);
    println!("\n  {}\n", paint.bold(&headline));
    if survey.spots.is_empty() {
        println!("  Carry this laptop to a room and run `nattowok coverage here Kitchen` (any name).");
        println!("  Start next to the router, then the rooms where Wi-Fi is a problem.\n");
        return;
    }
    let width = survey.spots.iter().map(|s| s.room.chars().count()).max().unwrap_or(4).max(4);
    for s in &survey.spots {
        let n = usize::from(s.strength().unwrap_or(0)) / 5;
        let bar = format!("{}{}", "█".repeat(n), "·".repeat(20 - n.min(20)));
        let label = s.quality.map(Quality::label).unwrap_or("?");
        let bar = match s.quality {
            Some(Quality::Weak) => paint.red(&bar),
            Some(Quality::Fair) => paint.yellow(&bar),
            _ => paint.green(&bar),
        };
        let router = match (s.router_ms, s.loss_pct) {
            (Some(ms), Some(l)) if l > 0.0 => format!("router {ms} ms, {l}% lost"),
            (Some(ms), _) => format!("router {ms} ms"),
            _ => String::new(),
        };
        let ap = s.bssid.as_deref().map(|b| format!("AP …{}", &b[b.len().saturating_sub(5)..])).unwrap_or_default();
        let details = [s.band.clone().unwrap_or_default(), router, ap]
            .into_iter()
            .filter(|x| !x.is_empty())
            .collect::<Vec<_>>()
            .join(" · ");
        println!("  {:<width$}  {bar}  {:>8}  {:<9}  {}", s.room, s.reading(), label, paint.dim(&details));
    }
    if !advice.is_empty() {
        println!();
        for a in &advice {
            println!("  {} {a}", paint.blue("→"));
        }
    }
    println!();
}

/// Shows a pairing code with its QR code.
pub(crate) fn print_pairing(
    paint: &Paint,
    code: &str,
    role: nattowok::pairing::Role,
    address: &str,
) -> anyhow::Result<()> {
    let qr = qrcode::QrCode::new(format!("{address}#code={code}").as_bytes())?
        .render::<qrcode::render::unicode::Dense1x2>()
        .dark_color(qrcode::render::unicode::Dense1x2::Light)
        .light_color(qrcode::render::unicode::Dense1x2::Dark)
        .build();
    println!("\n{qr}\n");
    println!("  Scan this with the phone's camera, or open {address}");
    println!(
        "  and enter the code {}  ({}; works once, for {} minutes)\n",
        paint.bold(&nattowok::pairing::display_code(code)),
        role.label().to_lowercase(),
        nattowok::pairing::CODE_MINUTES
    );
    println!(
        "  {}",
        paint.dim("The connection isn't encrypted: pair only on a network you trust, such as your home Wi-Fi.")
    );
    Ok(())
}

/// Asks a yes/no question on the terminal. Without one, the answer is no.
pub(crate) fn confirm(question: &str) -> Result<bool> {
    use std::io::{IsTerminal, Write};
    if !std::io::stdin().is_terminal() {
        anyhow::bail!("this needs a yes: add --yes when running without a terminal");
    }
    print!("{question} [y/N] ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(matches!(answer.trim().to_lowercase().as_str(), "y" | "yes"))
}

pub(crate) fn describe_backup(backup: &nattowok::backup::Backup) -> String {
    let c = backup.contents();
    let s = |n: usize| if n == 1 { "" } else { "s" };
    format!("{} device{} on {} network{}", c.devices, s(c.devices), c.networks, s(c.networks))
}
