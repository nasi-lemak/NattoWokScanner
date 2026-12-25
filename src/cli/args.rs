//! The commands and options `nattowok` accepts.

use crate::*;

/// See who's on your network, what they are, and whether anything needs fixing.
/// Runs entirely on this computer: no account, no cloud.
#[derive(Parser)]
#[command(name = "nattowok", version, about, long_about = None)]
#[command(
    after_help = "Exit codes: 0 fine, 1 the command failed, 2 it was typed wrong, 3 it worked and found a problem\n(`doctor` or `why` says something is broken, or `scan --fail-on` found a warning that serious).\nWith --json, stdout holds only JSON; a failure is {\"error\": \"...\"}."
)]
pub(crate) struct Cli {
    /// Where the device inventory is kept [default: your OS data folder, or $NATTOWOK_DATA]
    #[arg(long, global = true, value_name = "DIR")]
    pub(crate) data_dir: Option<PathBuf>,
    /// Network interface to use (e.g. en0, wlan0, "Wi-Fi")
    #[arg(long, short = 'i', global = true, value_name = "NAME")]
    pub(crate) interface: Option<String>,
    #[command(subcommand)]
    pub(crate) command: Option<Command>,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Open the dashboard in your browser (the default)
    Ui {
        /// Address to serve on. Anything other than localhost makes the dashboard reachable by others
        #[arg(long, default_value = "127.0.0.1:7878")]
        listen: SocketAddr,
        /// Don't open a browser
        #[arg(long)]
        no_open: bool,
        /// Start a scan right away
        #[arg(long)]
        scan: bool,
        /// Set by the background service
        #[arg(long, hide = true)]
        service: bool,
    },
    /// Try the dashboard on a made-up network (demo data; nothing is scanned or kept)
    Demo {
        /// Address to serve on
        #[arg(long, default_value = "127.0.0.1:7879")]
        listen: SocketAddr,
        /// Don't open a browser
        #[arg(long)]
        no_open: bool,
    },
    /// Scan the network and show what's on it
    Scan {
        #[command(flatten)]
        scan: ScanArgs,
        /// Print JSON instead of a table
        #[arg(long)]
        json: bool,
        /// Exit with code 3 when there's a warning at least this serious
        #[arg(long, value_name = "SEVERITY")]
        fail_on: Option<FailOn>,
        /// Don't remember the results
        #[arg(long)]
        no_save: bool,
    },
    /// List every device NattoWok knows about, online or not
    Devices {
        #[arg(long)]
        json: bool,
    },
    /// Find out why the internet is slow or broken
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Log internet outages and make a report for your provider. Shows the
    /// last week; `on` starts logging (it checks the internet once a minute)
    Outages {
        #[command(subcommand)]
        action: Option<OutageAction>,
        /// How many days to show
        #[arg(long, default_value_t = 7, value_parser = clap::value_parser!(i64).range(1..=90))]
        days: i64,
        #[arg(long, global = true)]
        json: bool,
    },
    /// Wi-Fi coverage walk: carry this laptop around and measure room by room
    Coverage {
        #[command(subcommand)]
        action: Option<CoverageAction>,
        #[arg(long, global = true)]
        json: bool,
    },
    /// Look for hidden cameras on the Wi-Fi of a rental or hotel room.
    /// Only finds devices: never logs in to them or opens their video.
    /// Not saved to your device list
    #[command(alias = "sweep")]
    RoomCheck {
        #[arg(long)]
        json: bool,
        /// Delete every kept room check instead of running one
        #[arg(long)]
        forget: bool,
    },
    /// Test download/upload speed and lag under load (uses Cloudflare's speed test)
    Speed {
        #[arg(long)]
        json: bool,
        /// Show past results instead of running a test
        #[arg(long)]
        history: bool,
    },
    /// Are you getting what you pay for? Set your plan (`nattowok plan 500/50`),
    /// optionally schedule tests, then run `nattowok plan` to compare
    Plan {
        /// Your plan's speed in Mbps: download, or download/upload (e.g. 500/50); `off` forgets it
        speed: Option<String>,
        /// Speed tests per day while NattoWok runs (0, 1, 2 or 4), on this network only. Each uses up to ~450 MB
        #[arg(long, value_parser = clap::builder::PossibleValuesParser::new(["0", "1", "2", "4"]))]
        schedule: Option<String>,
        /// How many days of results to compare
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(i64).range(1..=90))]
        days: i64,
        #[arg(long)]
        json: bool,
    },
    /// Check ~1,100 ports on one device
    Ports {
        /// Device name, IP or MAC
        device: String,
        #[arg(long)]
        json: bool,
    },
    /// "Why can't I print or cast to it?" Checks the usual reasons a device
    /// can't be reached and says which one it is
    Why {
        /// Device name, IP or MAC
        device: String,
        #[arg(long)]
        json: bool,
    },
    /// Wake a sleeping computer with Wake-on-LAN
    Wake {
        /// Device name, IP or MAC
        device: String,
    },
    /// Name, tag, annotate or trust a device
    Label {
        /// Device name, IP or MAC
        device: String,
        #[arg(long)]
        name: Option<String>,
        /// Mark as a device you recognise
        #[arg(long, conflicts_with = "untrust")]
        trust: bool,
        #[arg(long)]
        untrust: bool,
        /// Replace the tags (repeat for several)
        #[arg(long = "tag")]
        tags: Vec<String>,
        #[arg(long)]
        note: Option<String>,
        /// Correct the device type: router, computer, phone, tablet, wearable,
        /// tv, speaker, printer, camera, smart_home, game_console, nas, server,
        /// virtual_machine, unknown, or `auto` to go back to detection
        #[arg(long, value_name = "TYPE")]
        kind: Option<String>,
    },
    /// Remove a device and its history, or every device that's long gone
    Forget {
        /// Device name, IP or MAC
        #[arg(required_unless_present = "unseen_for")]
        device: Option<String>,
        /// Forget all devices not seen for this many days that you never
        /// named, tagged or wrote a note about
        #[arg(long, value_name = "DAYS", conflicts_with = "device", value_parser = clap::value_parser!(u32).range(30..=3650))]
        unseen_for: Option<u32>,
        /// Don't ask first
        #[arg(long, short, requires = "unseen_for")]
        yes: bool,
    },
    /// Say two entries are one device (e.g. a phone that changed its private
    /// address); the older entry's name, notes and history move to the first
    #[command(
        after_help = "Examples:\n  nattowok merge 192.168.1.88 \"Sam's phone\"   # they're one device\n  nattowok merge \"Sam's phone\" --undo        # they weren't: split them again\n  nattowok merge \"Sam's phone\" --confirm     # NattoWok recognised it correctly"
    )]
    Merge {
        /// The device as it is now (name, IP or MAC)
        device: String,
        /// The earlier entry it should take over
        #[arg(required_unless_present_any = ["undo", "confirm"])]
        earlier: Option<String>,
        /// Undo the device's latest merge (including one NattoWok made on its
        /// own) and remember that the two are different devices
        #[arg(long, conflicts_with_all = ["earlier", "confirm"])]
        undo: bool,
        /// Confirm a device NattoWok recognised on its own, so it gets back
        /// the "recognised" mark the earlier entry had
        #[arg(long, conflicts_with = "earlier")]
        confirm: bool,
    },
    /// Watch devices answer in real time. Unplug something and see which one
    /// stops answering: the easy way to work out what a mystery device is
    Live {
        /// Seconds between checks
        #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u64).range(1..))]
        interval: u64,
    },
    /// Scan repeatedly and report changes; optionally run a command for each
    Watch {
        #[command(flatten)]
        scan: ScanArgs,
        /// Seconds between scans
        #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(30..))]
        interval: u64,
        /// Command to run when a new device joins. Details are passed as
        /// NATTOWOK_* environment variables, never spliced into the command
        #[arg(long, value_name = "CMD")]
        on_new_device: Option<String>,
        /// Command to run for every change
        #[arg(long, value_name = "CMD")]
        on_event: Option<String>,
        /// Show a desktop notification for new devices and security issues
        #[arg(long)]
        notify: bool,
    },
    /// Use the dashboard from your phone: turns phone access on (for this
    /// network only) and shows a one-time pairing code and QR code
    Phone {
        /// Turn phone access off (paired phones stay paired for next time)
        #[arg(long, conflicts_with_all = ["admin", "unpair_all"])]
        off: bool,
        /// Let the phone make changes (scan, rename, accept warnings); otherwise it can only look
        #[arg(long)]
        admin: bool,
        /// Remove every paired phone first
        #[arg(long, alias = "new-link")]
        unpair_all: bool,
    },
    /// Make a one-time pairing code, e.g. for a dashboard started with
    /// `--listen 0.0.0.0:7878` on a computer without a screen
    Pair {
        /// Let the device make changes; otherwise it can only look
        #[arg(long)]
        admin: bool,
    },
    /// List paired phones and browsers, or remove them
    Paired {
        /// Remove the paired device with this id
        #[arg(long)]
        remove: Option<String>,
        /// Remove every paired device
        #[arg(long, conflicts_with = "remove")]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Get alerts on your phone (ntfy, Telegram, Discord or a webhook)
    Alerts {
        #[command(subcommand)]
        action: AlertAction,
    },
    /// Keep NattoWok running in the background (starts when you log in),
    /// scanning on a schedule and notifying you about changes
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Export the latest results
    Export {
        format: ExportFormat,
        /// Write to a file instead of the terminal
        #[arg(long, short)]
        output: Option<PathBuf>,
    },
    /// Save everything NattoWok remembers to one file: settings, devices, outages, coverage and speed tests.
    /// Leaves out phone pairings and room checks
    Backup {
        /// Where to write it (default: nattowok-<date>.nattowok-backup in this folder)
        file: Option<PathBuf>,
    },
    /// Replace everything NattoWok remembers with a backup. What's there now is saved first
    Restore {
        file: PathBuf,
        /// Don't ask first
        #[arg(long, short)]
        yes: bool,
    },
    /// Delete everything NattoWok remembers. This can't be undone
    DeleteData {
        /// Don't ask first
        #[arg(long, short)]
        yes: bool,
    },
    /// Where your router keeps the settings NattoWok suggests changing
    Router,
    /// Who's home, going by when their phones are on the network
    Home,
    /// List the networks NattoWok remembers (each has its own devices), or
    /// name the one you're on
    #[command(
        after_help = "Examples:\n  nattowok networks                              # list them\n  nattowok networks --name Home                  # name the current one\n  nattowok networks --name Office --key router-… # name another one\n  nattowok networks --name \"\"                    # back to the Wi-Fi name"
    )]
    Networks {
        /// What to call the network
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
        /// Which network to name: its key from the list (the current one if left out)
        #[arg(long, requires = "name")]
        key: Option<String>,
    },
    /// Download the latest manufacturer list from the IEEE (about 4 MB)
    UpdateVendors,
    /// Download the latest list of security flaws attackers are using
    /// (CISA's Known Exploited Vulnerabilities), for router and camera warnings
    UpdateFlaws,
    /// See whether a newer NattoWok is out (asks GitHub; nothing about your
    /// network is sent). `--daily on` lets the dashboard check once a day
    CheckUpdate {
        /// Turn the daily check in the dashboard and background service on or off
        #[arg(long, value_parser = ["on", "off"])]
        daily: Option<String>,
    },
    /// Show the licenses of NattoWok and the libraries built into it
    Licenses,
    /// Show this computer's network settings
    Info {
        #[arg(long)]
        json: bool,
    },
}

impl Command {
    /// Whether this command was asked for JSON. Then stdout holds JSON and
    /// nothing else, errors included.
    pub(crate) fn json(&self) -> bool {
        match self {
            Command::Scan { json, .. }
            | Command::Devices { json }
            | Command::Doctor { json }
            | Command::Outages { json, .. }
            | Command::Coverage { json, .. }
            | Command::RoomCheck { json, .. }
            | Command::Speed { json, .. }
            | Command::Plan { json, .. }
            | Command::Ports { json, .. }
            | Command::Why { json, .. }
            | Command::Paired { json, .. }
            | Command::Info { json } => *json,
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum FailOn {
    Low,
    Medium,
    High,
}

impl FailOn {
    pub(crate) fn severity(self) -> Severity {
        match self {
            FailOn::Low => Severity::Low,
            FailOn::Medium => Severity::Medium,
            FailOn::High => Severity::High,
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum AlertAction {
    /// Show where alerts go
    List,
    /// Send alerts to ntfy (free phone app). Without a topic, a private one is made for you
    Ntfy {
        /// A topic name or full address like https://ntfy.sh/my-topic
        topic: Option<String>,
    },
    /// Send alerts to a Telegram chat through your own bot (from @BotFather)
    Telegram {
        #[arg(long)]
        token: String,
        #[arg(long)]
        chat: String,
    },
    /// Send alerts to a Discord channel webhook
    Discord { webhook_url: String },
    /// POST alerts as JSON to any address (Home Assistant, Node-RED, your script)
    Webhook { url: String },
    /// Stop sending to the target with this number (from `alerts list`)
    Remove { number: usize },
    /// Send a test alert to every target
    Test,
}

#[derive(Subcommand)]
pub(crate) enum ServiceAction {
    /// Install and start the background service
    Install {
        /// Minutes between automatic scans
        #[arg(long, default_value_t = 15, value_parser = clap::value_parser!(u32).range(5..=1440))]
        every: u32,
        /// Don't show desktop notifications
        #[arg(long)]
        no_notifications: bool,
        /// Address for its dashboard [default: 127.0.0.1:7878]
        #[arg(long)]
        listen: Option<SocketAddr>,
    },
    /// Stop and remove the background service
    Uninstall,
    /// Show whether the service is installed and running
    Status,
    /// Show a test notification
    TestNotification,
}

#[derive(clap::Args, Clone)]
pub(crate) struct ScanArgs {
    /// Range to scan, e.g. 192.168.1.0/24 [default: your subnet]
    #[arg(long, short)]
    pub(crate) target: Option<String>,
    /// Skip checking for open ports (faster)
    #[arg(long)]
    pub(crate) no_ports: bool,
    /// How long to wait for each device, in milliseconds
    #[arg(long, default_value_t = 900)]
    pub(crate) timeout_ms: u64,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum ExportFormat {
    Csv,
    Md,
    Json,
    /// Scrubbed of names and addresses, for helping improve detection
    #[value(alias = "anonymized")]
    Anonymised,
}

#[derive(Subcommand)]
pub(crate) enum CoverageAction {
    /// Measure Wi-Fi where you are now, e.g. `nattowok coverage here Kitchen`
    Here {
        #[arg(required = true, num_args = 1..)]
        room: Vec<String>,
    },
    /// Remove a room's reading
    Remove {
        #[arg(required = true, num_args = 1..)]
        room: Vec<String>,
    },
    /// Start a new walk
    Clear,
}

#[derive(Subcommand)]
pub(crate) enum OutageAction {
    /// Start logging (while NattoWok runs; see `nattowok service install`)
    On,
    /// Stop logging (what's recorded is kept)
    Off,
    /// A report to send to your internet provider (Markdown)
    Report {
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(i64).range(1..=90))]
        days: i64,
        /// Write to a file instead of the terminal
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Log in this terminal until you press Ctrl+C, without the dashboard
    Watch,
}
