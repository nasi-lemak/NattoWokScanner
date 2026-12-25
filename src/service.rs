//! Installs NattoWok as a per-user background service, so the dashboard and
//! automatic scans keep running after you close the terminal, and start again
//! when you log in. No administrator rights needed.
//!
//! - Linux: a systemd user unit
//! - macOS: a LaunchAgent
//! - Windows: a Task Scheduler task that runs at log-on

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

pub const LABEL: &str = "com.nattowok.agent";
pub const TASK_NAME: &str = "NattoWok";

/// Where the dashboard is unless `--listen` says otherwise.
pub const DEFAULT_PORT: u16 = 7878;

/// Remembers the port a dashboard opened on, so `nattowok phone` and the
/// other commands point at the right one.
const PORT_FILE: &str = "dashboard.json";

#[derive(serde::Serialize, serde::Deserialize)]
struct Dashboard {
    port: u16,
}

pub fn remember_port(data_dir: &Path, port: u16) -> Result<()> {
    if last_port(data_dir) == port {
        return Ok(());
    }
    crate::files::write_json(&data_dir.join(PORT_FILE), &Dashboard { port })
}

fn last_port(data_dir: &Path) -> u16 {
    std::fs::read(data_dir.join(PORT_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice::<Dashboard>(&b).ok())
        .map_or(DEFAULT_PORT, |d| d.port)
}

/// The port of the dashboard that's running, or the last one used, and
/// whether it answers now.
pub async fn dashboard_port(data_dir: &Path) -> (u16, bool) {
    let last = last_port(data_dir);
    for port in [last, DEFAULT_PORT] {
        if answers(SocketAddr::from(([127, 0, 0, 1], port))).await {
            return (port, true);
        }
    }
    (last, false)
}

/// Whether a NattoWok dashboard answers at this address.
pub async fn answers(addr: SocketAddr) -> bool {
    let addr = if addr.ip().is_unspecified() { SocketAddr::from(([127, 0, 0, 1], addr.port())) } else { addr };
    let host = format!("localhost:{}", addr.port());
    crate::http::get(addr, &host, "/manifest.webmanifest", std::time::Duration::from_secs(2))
        .await
        .is_ok_and(|r| r.body.contains("NattoWok"))
}

/// The command the service runs. `listen` is only needed when it isn't the
/// usual address.
pub fn service_args(data_dir: &Path, interface: Option<&str>, listen: Option<SocketAddr>) -> Vec<String> {
    let mut args = vec!["--data-dir".to_string(), data_dir.display().to_string()];
    if let Some(i) = interface {
        args.extend(["--interface".to_string(), i.to_string()]);
    }
    args.extend(["ui".into(), "--no-open".into(), "--service".into()]);
    if let Some(l) = listen.filter(|l| *l != SocketAddr::from(([127, 0, 0, 1], DEFAULT_PORT))) {
        args.extend(["--listen".to_string(), l.to_string()]);
    }
    args
}

fn home() -> Result<PathBuf> {
    dirs::home_dir().context("couldn't find your home folder")
}

fn systemd_unit_path() -> Result<PathBuf> {
    Ok(dirs::config_dir().context("couldn't find your config folder")?.join("systemd/user/nattowok.service"))
}

fn launch_agent_path() -> Result<PathBuf> {
    Ok(home()?.join("Library/LaunchAgents").join(format!("{LABEL}.plist")))
}

/// systemd splits ExecStart on spaces unless an argument is quoted, and
/// gives `%` and `$` a meaning of their own.
fn systemd_quote(arg: &str) -> String {
    let arg = arg.replace('%', "%%").replace('$', "$$");
    if arg.chars().any(|c| c.is_whitespace() || c == '"' || c == '\\') {
        format!("\"{}\"", arg.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        arg
    }
}

pub fn systemd_unit(exe: &Path, args: &[String]) -> String {
    let cmd: Vec<String> = std::iter::once(exe.display().to_string()).chain(args.iter().cloned()).collect();
    format!(
        "[Unit]\n\
         Description=NattoWok network watcher\n\
         After=network-online.target\n\
         \n\
         [Service]\n\
         ExecStart={}\n\
         Restart=on-failure\n\
         RestartSec=30\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n",
        cmd.iter().map(|a| systemd_quote(a)).collect::<Vec<_>>().join(" ")
    )
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

pub fn launch_agent(exe: &Path, args: &[String], log: &Path) -> String {
    let program: String = std::iter::once(exe.display().to_string())
        .chain(args.iter().cloned())
        .map(|a| format!("    <string>{}</string>\n", xml_escape(&a)))
        .collect();
    let log = xml_escape(&log.display().to_string());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array>
{program}  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>StandardOutPath</key>
  <string>{log}</string>
  <key>StandardErrorPath</key>
  <string>{log}</string>
</dict>
</plist>
"#
    )
}

/// Quotes an argument the way Windows programs split their command line: a
/// backslash only needs doubling in front of a quote, the closing one too.
fn windows_quote(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut slashes = 0;
    for c in arg.chars() {
        if c == '"' {
            out.push_str(&"\\".repeat(slashes + 1));
        }
        slashes = if c == '\\' { slashes + 1 } else { 0 };
        out.push(c);
    }
    out.push_str(&"\\".repeat(slashes));
    out.push('"');
    out
}

/// The log-on task, as Task Scheduler's XML. `schtasks` can only set most of
/// this through a file, and its defaults don't suit something that watches:
/// a task isn't started on battery power and is stopped after 72 hours.
///
/// `user` is the account it's for. Without administrator rights, Windows
/// only accepts a log-on trigger that names the person registering it.
pub fn windows_task(exe: &Path, args: &[String], user: &str) -> String {
    let command: Vec<String> = std::iter::once(exe.display().to_string()).chain(args.iter().cloned()).collect();
    let command = command.iter().map(|a| windows_quote(a)).collect::<Vec<_>>().join(" ");
    let (user, command) = (xml_escape(user), xml_escape(&command));
    // `conhost --headless` keeps a console window from popping up at log-on.
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Watches your network in the background. Turn it off in NattoWok's Settings.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>StopExisting</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>3</Count>
    </RestartOnFailure>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>conhost.exe</Command>
      <Arguments>--headless {command}</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

/// UTF-16 with a byte-order mark, which `schtasks` reads in any language.
fn utf16_file(text: &str) -> Vec<u8> {
    std::iter::once(0xFEFF).chain(text.encode_utf16()).flat_map(u16::to_le_bytes).collect()
}

/// The security ID (`S-1-5-21-…`) in what `whoami /user` prints. Unlike the
/// name it's plain ASCII, whatever the account is called.
fn windows_sid(whoami: &str) -> Option<String> {
    whoami
        .split(|c: char| c.is_whitespace() || c == ',' || c == '"')
        .find(|w| w.strip_prefix("S-1-").is_some_and(|r| r.chars().all(|c| c.is_ascii_digit() || c == '-')))
        .map(str::to_string)
}

fn windows_user() -> Result<String> {
    // By its full path: Git for Windows has a `whoami` of its own.
    let system = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let sid = Command::new(Path::new(&system).join("System32").join("whoami.exe"))
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .ok()
        .and_then(|o| windows_sid(&String::from_utf8_lossy(&o.stdout)));
    if let Some(sid) = sid {
        return Ok(sid);
    }
    let name = std::env::var("USERNAME").context("couldn't find out which account this is")?;
    Ok(std::env::var("USERDOMAIN").map_or(name.clone(), |d| format!(r"{d}\{name}")))
}

fn run(cmd: &mut Command) -> Result<String> {
    let shown = format!("{cmd:?}");
    let out = cmd.output().with_context(|| format!("couldn't run {shown}"))?;
    if !out.status.success() {
        bail!("{shown} failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(unix)]
fn uid() -> u32 {
    // SAFETY: getuid has no preconditions and cannot fail.
    unsafe { libc::getuid() }
}

pub fn install(data_dir: &Path, interface: Option<&str>, listen: Option<SocketAddr>) -> Result<String> {
    let exe = std::env::current_exe().context("couldn't find the nattowok program")?;
    let args = service_args(data_dir, interface, listen);
    if cfg!(target_os = "macos") {
        #[cfg(unix)]
        {
            let path = launch_agent_path()?;
            std::fs::create_dir_all(path.parent().expect("has parent"))?;
            std::fs::create_dir_all(data_dir)?;
            std::fs::write(&path, launch_agent(&exe, &args, &data_dir.join("service.log")))?;
            let domain = format!("gui/{}", uid());
            // Replace an older copy if one is loaded.
            let _ = Command::new("launchctl").args(["bootout", &domain]).arg(&path).output();
            run(Command::new("launchctl").args(["bootstrap", &domain]).arg(&path))?;
            return Ok(format!("Installed a LaunchAgent at {}", path.display()));
        }
    }
    if cfg!(windows) {
        let file = data_dir.join("service-task.xml");
        crate::files::write_private(&file, &utf16_file(&windows_task(&exe, &args, &windows_user()?)))?;
        let created = run(Command::new("schtasks").args(["/Create", "/F", "/TN", TASK_NAME, "/XML"]).arg(&file));
        let _ = std::fs::remove_file(&file);
        created?;
        // Replaces a copy that's still running, so an update takes effect.
        let _ = Command::new("schtasks").args(["/End", "/TN", TASK_NAME]).output();
        run(Command::new("schtasks").args(["/Run", "/TN", TASK_NAME]))?;
        return Ok(format!("Created the scheduled task \"{TASK_NAME}\" (runs when you log in)"));
    }
    let path = systemd_unit_path()?;
    std::fs::create_dir_all(path.parent().expect("has parent"))?;
    std::fs::write(&path, systemd_unit(&exe, &args))?;
    let started = run(Command::new("systemctl").args(["--user", "daemon-reload"]))
        .and_then(|_| run(Command::new("systemctl").args(["--user", "enable", "nattowok.service"])))
        // Not `enable --now`: that leaves a running copy alone, so after an
        // update the old version would carry on.
        .and_then(|_| run(Command::new("systemctl").args(["--user", "restart", "nattowok.service"])));
    if let Err(e) = started {
        let _ = std::fs::remove_file(&path);
        return Err(e.context(
            "systemd user services aren't available here; run `nattowok ui --no-open` from your desktop's autostart instead",
        ));
    }
    Ok(format!("Installed a systemd user service at {}", path.display()))
}

pub fn uninstall() -> Result<String> {
    if cfg!(target_os = "macos") {
        #[cfg(unix)]
        {
            let path = launch_agent_path()?;
            let _ = Command::new("launchctl").args(["bootout", &format!("gui/{}", uid())]).arg(&path).output();
            if path.exists() {
                std::fs::remove_file(&path)?;
            }
            return Ok("Removed the LaunchAgent.".into());
        }
    }
    if cfg!(windows) {
        let _ = Command::new("schtasks").args(["/End", "/TN", TASK_NAME]).output();
        run(Command::new("schtasks").args(["/Delete", "/F", "/TN", TASK_NAME]))?;
        return Ok("Removed the scheduled task.".into());
    }
    let path = systemd_unit_path()?;
    let _ = Command::new("systemctl").args(["--user", "disable", "--now", "nattowok.service"]).output();
    if path.exists() {
        std::fs::remove_file(&path)?;
    }
    let _ = Command::new("systemctl").args(["--user", "daemon-reload"]).output();
    Ok("Removed the systemd user service.".into())
}

/// Starts the installed service now. Used when a dashboard that was opened
/// by hand hands over to the background copy: that copy found the port
/// taken when it was installed, and exited.
pub fn start() -> Result<()> {
    if cfg!(target_os = "macos") {
        #[cfg(unix)]
        {
            run(Command::new("launchctl").args(["kickstart", "-k", &format!("gui/{}/{LABEL}", uid())]))?;
            return Ok(());
        }
    }
    if cfg!(windows) {
        run(Command::new("schtasks").args(["/Run", "/TN", TASK_NAME]))?;
        return Ok(());
    }
    run(Command::new("systemctl").args(["--user", "restart", "nattowok.service"]))?;
    Ok(())
}

/// Whether the service is installed, as far as the OS says.
pub fn installed() -> bool {
    if cfg!(target_os = "macos") {
        return launch_agent_path().is_ok_and(|p| p.exists());
    }
    if cfg!(windows) {
        return Command::new("schtasks").args(["/Query", "/TN", TASK_NAME]).output().is_ok_and(|o| o.status.success());
    }
    systemd_unit_path().is_ok_and(|p| p.exists())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_service_definitions() {
        let exe = Path::new("/opt/My Apps/nattowok");
        let args = service_args(Path::new("/home/kim/.local/share/nattowok"), Some("wlan0"), None);
        assert_eq!(args.last().map(String::as_str), Some("--service"));

        let at = |listen: &str| service_args(Path::new("/d"), None, Some(listen.parse().unwrap()));
        assert_eq!(at("127.0.0.1:7878").last().map(String::as_str), Some("--service"));
        assert!(at("127.0.0.1:9000").ends_with(&["--listen".into(), "127.0.0.1:9000".into()]));

        let unit = systemd_unit(exe, &args);
        assert!(unit.contains("ExecStart=\"/opt/My Apps/nattowok\" --data-dir /home/kim/.local/share/nattowok --interface wlan0 ui --no-open --service"));

        assert!(systemd_unit(Path::new("/a/100%/n$x"), &[]).contains("ExecStart=/a/100%%/n$$x\n"));

        let plist = launch_agent(exe, &args, Path::new("/tmp/a&b.log"));
        assert!(plist.contains("<string>/opt/My Apps/nattowok</string>"));
        assert!(plist.contains("<string>--service</string>"));
        assert!(plist.contains("/tmp/a&amp;b.log"));
    }

    #[test]
    fn the_windows_task_keeps_watching() {
        let exe = Path::new(r"C:\Program Files\NattoWok\nattowok.exe");
        let args = service_args(Path::new(r"C:\Users\Kim & Sam\nw\"), Some("Wi-Fi"), None);
        let xml = windows_task(exe, &args, "S-1-5-21-1-2-3-1001");
        for part in [
            // Not Windows' defaults, which would stop it.
            "<DisallowStartIfOnBatteries>false<",
            "<StopIfGoingOnBatteries>false<",
            "<ExecutionTimeLimit>PT0S<",
            "<RunLevel>LeastPrivilege<",
            // The closing quote isn't swallowed by the path's last backslash.
            r"--headless &quot;C:\Program Files\NattoWok\nattowok.exe&quot; --data-dir &quot;C:\Users\Kim &amp; Sam\nw\\&quot; --interface Wi-Fi ui",
        ] {
            assert!(xml.contains(part), "{part}\n{xml}");
        }
        // Both the trigger and the account: needed without administrator rights.
        assert_eq!(xml.matches("<UserId>S-1-5-21-1-2-3-1001</UserId>").count(), 2);
    }

    #[test]
    fn reads_and_writes_what_windows_expects() {
        assert_eq!(windows_quote("plain"), "plain");
        assert_eq!(windows_quote(""), r#""""#);
        assert_eq!(windows_quote(r#"a "b" c"#), r#""a \"b\" c""#);
        assert_eq!(windows_quote(r#"x\" y"#), r#""x\\\" y""#);
        assert_eq!(windows_sid("\"pc\\kim\",\"S-1-5-21-1-2-3-1001\"\r\n").as_deref(), Some("S-1-5-21-1-2-3-1001"));
        assert_eq!(windows_sid("User Name SID\n==== ====\npc\\kim S-1-5-21-9\n").as_deref(), Some("S-1-5-21-9"));
        assert_eq!(windows_sid("kim\n"), None, "another program called whoami");
        assert_eq!(utf16_file("aé"), [0xFF, 0xFE, b'a', 0, 0xE9, 0]);
    }
}
