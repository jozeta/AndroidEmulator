//! App settings, stored as TOML at `AppPaths::settings_file`.

use crate::logquery::MAX_QUERY_CHARS;
use aemu_sdk::{Channel, UserError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

/// Default port setting of the private adb server: 0, a free port picked
/// whenever the app starts it.
pub const DEFAULT_ADB_PORT: u16 = 0;
/// The port earlier versions stored as the default; read as automatic (0).
const LEGACY_DEFAULT_ADB_PORT: u16 = 5137;
/// The user's normal adb server (Android Studio's); never ours.
const USER_ADB_PORT: u16 = 5037;
/// The developer panel's width (points) when nothing else was chosen.
pub const DEFAULT_PANEL_WIDTH: u16 = 440;
/// The least and the most the developer panel can be dragged to.
pub const MIN_PANEL_WIDTH: u16 = 320;
pub const MAX_PANEL_WIDTH: u16 = 1000;

/// The most saved log filters.
pub const MAX_SAVED_FILTERS: usize = 50;
/// The longest saved filter name, in characters.
const MAX_FILTER_NAME_CHARS: usize = 40;

/// The most per-device identity choices kept.
const MAX_DEVICE_IDENTITIES: usize = 1000;
/// The longest device id kept in `device_identities`.
const MAX_DEVICE_ID_CHARS: usize = 128;

/// The upstream proxy and QUIC settings (Settings → Proxy). Edited in the
/// settings dialog and applied through `UpdateSettings`; the core hands the
/// upstream to the proxy engine when it changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxySettings {
    /// Upstream HTTP proxy host (default none: connect directly). A name of
    /// `A-Z a-z 0-9 . -` (at most 253) or an IP address.
    pub upstream_host: Option<String>,
    /// Upstream proxy port (1 to 65535; set together with the host).
    pub upstream_port: Option<u16>,
    /// A PEM file of extra CA certificates trusted for servers (default
    /// none), at most 1 MiB; read when the settings are applied.
    pub upstream_ca: Option<PathBuf>,
    /// Accept any server certificate (default off).
    pub accept_invalid_upstream: bool,
    /// Block QUIC (UDP 443) on Research devices while their proxy is on
    /// (default on).
    pub block_quic: bool,
}

impl Default for ProxySettings {
    fn default() -> Self {
        ProxySettings {
            upstream_host: None,
            upstream_port: None,
            upstream_ca: None,
            accept_invalid_upstream: false,
            block_quic: true,
        }
    }
}

impl ProxySettings {
    /// Whether the upstream part (host, port, CA, accept invalid) differs.
    pub(crate) fn same_upstream(&self, other: &ProxySettings) -> bool {
        self.upstream_host == other.upstream_host
            && self.upstream_port == other.upstream_port
            && self.upstream_ca == other.upstream_ca
            && self.accept_invalid_upstream == other.accept_invalid_upstream
    }

    /// Why the upstream host and port can't be used, if they can't (no
    /// file is read).
    fn address_problem(&self) -> Option<String> {
        match (&self.upstream_host, self.upstream_port) {
            (None, None) => None,
            (Some(host), _) if !valid_upstream_host(host) => Some(format!(
                "The upstream proxy host {:?} isn't a host name or an IP address",
                aemu_adb::sanitize_line(host, false)
            )),
            (Some(_), None) => Some("Give the upstream proxy a port".into()),
            (None, Some(_)) => Some("Give the upstream proxy a host".into()),
            (Some(_), Some(0)) => Some("The upstream proxy port must be 1 to 65535".into()),
            (Some(_), Some(_)) => None,
        }
    }
}

/// An upstream proxy host: a name of `A-Z a-z 0-9 . -` (1 to 253
/// characters) or an IP address (IPv6 with or without brackets).
pub(crate) fn valid_upstream_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if bare.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    (1..=253).contains(&host.len())
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// Reads an upstream CA file: a regular file of at most 1 MiB holding PEM
/// certificates. The error is the reason for the user.
pub(crate) fn read_upstream_ca(path: &Path) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let limit = aemu_proxy::MAX_ROOTS_PEM;
    let shown = path.display();
    let file = std::fs::File::open(path)
        .map_err(|e| format!("The upstream CA file {shown} can't be read: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("The upstream CA file {shown} can't be read: {e}"))?;
    if !meta.is_file() {
        return Err(format!("The upstream CA file {shown} isn't a file"));
    }
    if meta.len() > limit as u64 {
        return Err("The upstream CA file is larger than 1 MiB".into());
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("The upstream CA file {shown} can't be read: {e}"))?;
    aemu_proxy::check_roots_pem(&bytes)?;
    Ok(bytes)
}

/// The most Traffic table columns kept in the settings.
pub const MAX_TRAFFIC_COLUMNS: usize = 32;
/// The longest column name kept.
const MAX_COLUMN_CHARS: usize = 24;

/// The Traffic tab's choices (`[traffic]`), the same for every device.
/// Changed from the tab, not in the settings dialog: saved quietly through
/// `Command::SetTrafficPrefs`, echoed as `Event::TrafficPrefs`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TrafficPrefs {
    /// The table's columns that are on, by name (the app knows the names;
    /// unknown ones are ignored there). `None` (the default): the app's
    /// default columns. Never empty; names are `a-z`, at most 24 long.
    pub columns: Option<Vec<String>>,
    /// The Filters panel is open (default closed).
    pub filters_open: bool,
}

/// A column name as stored: `a-z`, 1 to 24 characters.
fn valid_column(name: &str) -> bool {
    (1..=MAX_COLUMN_CHARS).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_lowercase())
}

impl TrafficPrefs {
    /// Why these can't be stored, if they can't.
    pub fn problem(&self) -> Option<String> {
        let cols = self.columns.as_ref()?;
        if cols.is_empty() {
            return Some("At least one Traffic column must stay on".into());
        }
        if cols.len() > MAX_TRAFFIC_COLUMNS || !cols.iter().all(|c| valid_column(c)) {
            return Some("The Traffic columns can't be stored".into());
        }
        None
    }

    /// The columns of a hand-edited file: bad names and repeats dropped
    /// (`warn` is told), at most [`MAX_TRAFFIC_COLUMNS`], none left means
    /// the default.
    fn cleaned(columns: Option<Vec<String>>, warn: &mut Vec<String>) -> Option<Vec<String>> {
        let given = columns?;
        let n = given.len();
        let mut kept: Vec<String> = Vec::new();
        for c in given {
            if valid_column(&c) && !kept.contains(&c) && kept.len() < MAX_TRAFFIC_COLUMNS {
                kept.push(c);
            }
        }
        if kept.len() != n {
            warn.push("ignored invalid Traffic columns".into());
        }
        (!kept.is_empty()).then_some(kept)
    }
}

/// The shortest and longest Intercept auto-forward, in seconds (the
/// proxy's `MIN_AUTO_FORWARD` and `MAX_AUTO_FORWARD`).
const MIN_AUTO_FORWARD_SECS: u16 = 60;
const MAX_AUTO_FORWARD_SECS: u16 = 240;
const _: () = assert!(
    MIN_AUTO_FORWARD_SECS as u64 == aemu_proxy::MIN_AUTO_FORWARD.as_secs()
        && MAX_AUTO_FORWARD_SECS as u64 == aemu_proxy::MAX_AUTO_FORWARD.as_secs()
        && aemu_proxy::DEFAULT_AUTO_FORWARD.as_secs() == 120
);
/// The most query errors a refusal names.
const MAX_NAMED_ERRORS: usize = 3;
/// The longest token a refusal quotes, in characters.
const MAX_NAMED_TOKEN_CHARS: usize = 40;

/// Intercept's settings (`[intercept]`), the same for every device.
/// Changed from the Traffic tab, not in the settings dialog: saved through
/// `InterceptCommand::SetSettings`, echoed as `Event::InterceptSettings`,
/// and kept from the live settings by `UpdateSettings`. Whether Intercept
/// is on is never stored: it starts off every run.
#[derive(Clone, PartialEq, Eq)]
pub struct InterceptSettings {
    /// Seconds until a held item is sent on unchanged (60 to 240, default
    /// 120).
    pub auto_forward_secs: u16,
    /// Pause responses (default off).
    pub responses: bool,
    /// Pause requests (default on).
    pub requests: bool,
    /// Never pause images, fonts, CSS, scripts and media, told by the
    /// path's extension (default on).
    pub skip_static: bool,
    /// Pause only what this traffic filter query matches (default empty:
    /// everything); at most 500 characters.
    pub pause_when: String,
}

impl Default for InterceptSettings {
    fn default() -> Self {
        InterceptSettings {
            auto_forward_secs: 120,
            responses: false,
            requests: true,
            skip_static: true,
            pause_when: String::new(),
        }
    }
}

/// The pause condition as its length (it may name what is being hunted
/// for), like the edits of `InterceptCommand`.
impl std::fmt::Debug for InterceptSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InterceptSettings")
            .field("auto_forward_secs", &self.auto_forward_secs)
            .field("responses", &self.responses)
            .field("requests", &self.requests)
            .field("skip_static", &self.skip_static)
            .field(
                "pause_when",
                &format_args!("<{} bytes>", self.pause_when.len()),
            )
            .finish()
    }
}

impl InterceptSettings {
    /// Why these can't be used, if they can't (the pause query's errors
    /// named).
    pub fn problem(&self) -> Option<String> {
        auto_forward_problem(self.auto_forward_secs).or_else(|| pause_problem(&self.pause_when))
    }
}

fn auto_forward_problem(secs: u16) -> Option<String> {
    (!(MIN_AUTO_FORWARD_SECS..=MAX_AUTO_FORWARD_SECS).contains(&secs)).then(|| {
        format!(
            "Auto-forward must be 1 to 4 minutes ({MIN_AUTO_FORWARD_SECS} to {MAX_AUTO_FORWARD_SECS} seconds), not {secs} seconds"
        )
    })
}

/// Why `query` can't be the pause condition, if it can't: too long, a
/// control character, or the tokens the traffic filter refuses (at most
/// three named, each made plain and cut).
fn pause_problem(query: &str) -> Option<String> {
    query_problem("The pause condition", query)
}

/// Why `query` can't be used as `what` (a traffic filter query, such as
/// "The pause condition"), if it can't: see [`pause_problem`].
pub(crate) fn query_problem(what: &str, query: &str) -> Option<String> {
    if query.chars().count() > MAX_QUERY_CHARS {
        return Some(format!(
            "{what} is longer than {MAX_QUERY_CHARS} characters"
        ));
    }
    if query.chars().any(char::is_control) {
        return Some(format!(
            "{what} can't hold line breaks or control characters"
        ));
    }
    let (_, errors) = crate::flowquery::FlowQuery::parse(query);
    if errors.is_empty() {
        return None;
    }
    let named: Vec<String> = errors
        .iter()
        .take(MAX_NAMED_ERRORS)
        .map(|e| {
            let token: String = e.token.chars().take(MAX_NAMED_TOKEN_CHARS).collect();
            format!("{}: {}", aemu_adb::sanitize_line(&token, false), e.reason)
        })
        .collect();
    let more = errors.len().saturating_sub(MAX_NAMED_ERRORS);
    let more = if more > 0 {
        format!(" (and {more} more)")
    } else {
        String::new()
    };
    Some(format!("{what} can't be used: {}{more}", named.join("; ")))
}

/// A named log query the user saved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedFilter {
    pub name: String,
    pub query: String,
}

/// `width` within the panel's limits.
pub fn clamp_panel_width(width: u16) -> u16 {
    width.clamp(MIN_PANEL_WIDTH, MAX_PANEL_WIDTH)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Preferred port of the private adb server (default 0: a free port is
    /// picked at every start; otherwise 1024 or higher, never 5037). A port
    /// that already answers is never used; another is picked.
    pub adb_port: u16,
    /// Newest release channel offered for components (default stable).
    pub channel: Channel,
    /// Whether quitting stops all running devices of this app, also those
    /// found running at startup (default true).
    pub stop_devices_on_quit: bool,
    /// The developer panel's width in points, the same for every device
    /// (default 440). Set by dragging the window's edge, not in the dialog.
    pub panel_width: u16,
    /// Named log queries (default none; at most 50). Edited from the log
    /// panel, not in the settings dialog, which must carry them through.
    pub saved_filters: Vec<SavedFilter>,
    /// Keep the adb and Shell tabs' command histories in files between runs
    /// (default off: they live in memory only). Lines that look like secrets
    /// are never written.
    pub remember_history: bool,
    /// The certificate identity devices use unless they have their own
    /// (default none; an identity id). Changed only through
    /// `CertCommand::SetDefault` (and kept from the live settings by
    /// `UpdateSettings`).
    pub default_identity: Option<String>,
    /// Per-device identity choices: AVD id to identity id (default none).
    /// Changed only through `CertCommand::AssignDevice`.
    pub device_identities: BTreeMap<String, String>,
    /// The upstream proxy and the QUIC block.
    pub proxy: ProxySettings,
    /// The Traffic tab's columns, CONNECT choice and Filters panel.
    pub traffic: TrafficPrefs,
    /// Intercept's auto-forward, sides, static files and pause condition.
    pub intercept: InterceptSettings,
    /// The Match & Replace rules (default none; at most 100).
    pub match_replace: crate::rules::MatchReplaceSettings,
    /// The highlight words (default none; at most 32). Edited from the
    /// Highlights tab, so the settings dialog carries them through. Words
    /// that look like secrets live in memory only.
    pub highlights: crate::HighlightSettings,
    /// The AI connection's kept choices (`[mcp]`): only its port. Whether it
    /// is on is never saved: it is off at every start (M7 D20.2). Changed
    /// only through `McpCommand::SetPort` and its first use (and kept from
    /// the live settings by `UpdateSettings`).
    pub mcp: McpSettings,
}

/// The AI connection's saved choices (Settings › AI connection). There is
/// no switch here, on purpose: the connection starts off every run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpSettings {
    /// The loopback port, chosen at random from [`MCP_PORT_RANGE`] the
    /// first time it is needed and then kept (default none yet); at least
    /// [`MIN_MCP_PORT`] when set.
    pub port: Option<u16>,
}

/// Where the AI connection's first port is picked (the dynamic ports).
pub const MCP_PORT_RANGE: std::ops::RangeInclusive<u16> = 49152..=65535;
/// The lowest port the AI connection may be given.
pub const MIN_MCP_PORT: u16 = 1024;

/// Why `port` can't be the AI connection's port, if it can't.
pub fn mcp_port_problem(port: u16) -> Option<String> {
    (port < MIN_MCP_PORT)
        .then(|| format!("The AI connection's port must be {MIN_MCP_PORT} or higher, not {port}."))
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            adb_port: DEFAULT_ADB_PORT,
            channel: Channel::Stable,
            stop_devices_on_quit: true,
            panel_width: DEFAULT_PANEL_WIDTH,
            saved_filters: vec![],
            remember_history: false,
            default_identity: None,
            device_identities: BTreeMap::new(),
            proxy: ProxySettings::default(),
            traffic: TrafficPrefs::default(),
            intercept: InterceptSettings::default(),
            match_replace: crate::rules::MatchReplaceSettings::default(),
            highlights: crate::HighlightSettings::default(),
            mcp: McpSettings::default(),
        }
    }
}

/// On-disk form. Every key is optional and unknown keys are ignored, so files
/// from older or newer versions still load.
#[derive(Serialize, Deserialize, Default)]
struct SettingsFile {
    adb_port: Option<u16>,
    channel: Option<String>,
    stop_devices_on_quit: Option<bool>,
    panel_width: Option<u16>,
    saved_filters: Option<Vec<SavedFilter>>,
    remember_history: Option<bool>,
    default_identity: Option<String>,
    device_identities: Option<BTreeMap<String, String>>,
    proxy: Option<ProxyFile>,
    traffic: Option<TrafficFile>,
    intercept: Option<InterceptFile>,
    match_replace: Option<MatchReplaceFile>,
    /// Read by `HighlightSettings::from_file`, which keeps a newer table.
    highlights: Option<toml::Value>,
    mcp: Option<McpFile>,
}

/// On-disk form of [`McpSettings`] (`[mcp]`). There is no key for on: the
/// AI connection starts off every run (D20.2).
#[derive(Serialize, Deserialize, Default)]
struct McpFile {
    port: Option<u16>,
}

/// On-disk form of [`MatchReplaceSettings`](crate::rules::MatchReplaceSettings)
/// (`[match_replace]`). Each rule is read on its own, so one that can't be
/// used is dropped, not the file. There is no key for on: the switch starts
/// off every run.
#[derive(Serialize, Deserialize, Default)]
struct MatchReplaceFile {
    rules: Option<Vec<toml::Value>>,
}

/// On-disk form of [`InterceptSettings`] (`[intercept]`); every key
/// optional. There is no key for on: Intercept starts off every run.
#[derive(Serialize, Deserialize, Default)]
struct InterceptFile {
    auto_forward_secs: Option<u16>,
    responses: Option<bool>,
    requests: Option<bool>,
    skip_static: Option<bool>,
    pause_when: Option<String>,
}

/// On-disk form of [`TrafficPrefs`] (`[traffic]`); every key optional.
/// Unknown keys are ignored, such as `show_connect` and `show_tunnels`
/// from earlier builds.
#[derive(Serialize, Deserialize, Default)]
struct TrafficFile {
    columns: Option<Vec<String>>,
    filters_open: Option<bool>,
}

/// On-disk form of [`ProxySettings`] (`[proxy]`); every key optional.
#[derive(Serialize, Deserialize, Default)]
struct ProxyFile {
    upstream_host: Option<String>,
    upstream_port: Option<u16>,
    upstream_ca: Option<PathBuf>,
    accept_invalid_upstream: Option<bool>,
    block_quic: Option<bool>,
}

fn channel_name(c: Channel) -> &'static str {
    match c {
        Channel::Stable => "stable",
        Channel::Beta => "beta",
        Channel::Dev => "dev",
        Channel::Canary => "canary",
    }
}

fn channel_from(name: &str) -> Option<Channel> {
    match name {
        "stable" => Some(Channel::Stable),
        "beta" => Some(Channel::Beta),
        "dev" => Some(Channel::Dev),
        "canary" => Some(Channel::Canary),
        _ => None,
    }
}

/// Why `port` can't be the private adb server's port, if it can't.
pub fn adb_port_problem(port: u16) -> Option<String> {
    if port == 0 {
        None
    } else if port == USER_ADB_PORT {
        Some(format!(
            "adb_port {port} is the normal adb server's port; use another"
        ))
    } else if port < 1024 {
        Some(format!(
            "adb_port {port} is a reserved port; use 1024 or higher"
        ))
    } else {
        None
    }
}

impl Settings {
    /// Whether these values may be saved. Reads the upstream CA file, if
    /// one is set (at most 1 MiB): call it off the UI's frame loop when one
    /// is.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(problem) = adb_port_problem(self.adb_port) {
            return Err(problem);
        }
        if let Some(problem) = self.proxy.address_problem() {
            return Err(problem);
        }
        if let Some(problem) = self.traffic.problem() {
            return Err(problem);
        }
        if let Some(problem) = self.intercept.problem() {
            return Err(problem);
        }
        if let Some(problem) = self.match_replace.problem() {
            return Err(problem);
        }
        if let Some(problem) = self.mcp.port.and_then(mcp_port_problem) {
            return Err(problem);
        }
        if let Some(path) = &self.proxy.upstream_ca {
            read_upstream_ca(path)?;
        }
        Ok(())
    }

    /// Adds a saved log filter. Name and query are trimmed; empty or
    /// duplicate (ignoring case) names, control characters, an overlong name
    /// or query and a 51st filter are refused.
    pub fn add_saved_filter(&mut self, name: &str, query: &str) -> Result<(), UserError> {
        let (name, query) = (name.trim(), query.trim());
        let refuse = |why: &str| UserError {
            title: "Can't save this filter".into(),
            next_step: why.into(),
            details: String::new(),
        };
        if name.is_empty() || query.is_empty() {
            return Err(refuse("Give the filter a name and a query."));
        }
        if name.chars().count() > MAX_FILTER_NAME_CHARS {
            return Err(refuse(&format!(
                "Use a name of at most {MAX_FILTER_NAME_CHARS} characters."
            )));
        }
        if query.chars().count() > MAX_QUERY_CHARS {
            return Err(refuse(&format!(
                "Use a query of at most {MAX_QUERY_CHARS} characters."
            )));
        }
        if name.chars().chain(query.chars()).any(char::is_control) {
            return Err(refuse("Remove line breaks and control characters."));
        }
        if self
            .saved_filters
            .iter()
            .any(|f| f.name.to_lowercase() == name.to_lowercase())
        {
            return Err(refuse("A filter with that name exists; pick another name."));
        }
        if self.saved_filters.len() >= MAX_SAVED_FILTERS {
            return Err(refuse(&format!(
                "At most {MAX_SAVED_FILTERS} filters can be saved; delete one first."
            )));
        }
        self.saved_filters.push(SavedFilter {
            name: name.into(),
            query: query.into(),
        });
        Ok(())
    }

    /// Removes the saved filter called `name` (ignoring case); whether there
    /// was one.
    pub fn remove_saved_filter(&mut self, name: &str) -> bool {
        let before = self.saved_filters.len();
        self.saved_filters
            .retain(|f| f.name.to_lowercase() != name.trim().to_lowercase());
        self.saved_filters.len() != before
    }

    /// Reads the settings. A missing file gives the defaults; an unreadable or
    /// invalid file gives the defaults plus a warning for the user.
    pub fn load(path: &Path) -> (Settings, Option<String>) {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return (Settings::default(), None),
            Err(e) => {
                return (
                    Settings::default(),
                    Some(format!("{}: {e}", path.display())),
                );
            }
        };
        let file: SettingsFile = match toml::from_str(&text) {
            Ok(f) => f,
            Err(e) => {
                return (
                    Settings::default(),
                    Some(format!("{}: {e}", path.display())),
                );
            }
        };
        let defaults = Settings::default();
        let mut warnings: Vec<String> = vec![];
        let channel = match file.channel.as_deref() {
            None => defaults.channel,
            Some(name) => channel_from(name).unwrap_or_else(|| {
                warnings.push(format!("unknown channel {name:?}; using stable"));
                defaults.channel
            }),
        };
        let adb_port = match file.adb_port {
            // The fixed default of earlier versions: now picked automatically.
            Some(LEGACY_DEFAULT_ADB_PORT) => defaults.adb_port,
            Some(p) => match adb_port_problem(p) {
                Some(problem) => {
                    warnings.push(format!("{problem}; using a free port"));
                    defaults.adb_port
                }
                None => p,
            },
            None => defaults.adb_port,
        };
        let mut settings = Settings {
            adb_port,
            channel,
            stop_devices_on_quit: file
                .stop_devices_on_quit
                .unwrap_or(defaults.stop_devices_on_quit),
            panel_width: file
                .panel_width
                .map_or(defaults.panel_width, clamp_panel_width),
            saved_filters: vec![],
            remember_history: file.remember_history.unwrap_or(defaults.remember_history),
            default_identity: None,
            device_identities: BTreeMap::new(),
            proxy: ProxySettings::default(),
            traffic: TrafficPrefs::default(),
            intercept: InterceptSettings::default(),
            match_replace: crate::rules::MatchReplaceSettings::default(),
            highlights: crate::HighlightSettings::default(),
            mcp: McpSettings::default(),
        };
        // A hand-edited port that can't be used is dropped: a new one is
        // picked the next time the connection is turned on.
        match file.mcp.and_then(|m| m.port) {
            Some(port) if mcp_port_problem(port).is_none() => settings.mcp.port = Some(port),
            Some(_) => warnings.push("ignored an invalid AI connection port".into()),
            None => {}
        }
        settings.highlights = crate::HighlightSettings::from_file(file.highlights, &mut warnings);
        if let Some(m) = file.match_replace {
            settings.match_replace.rules =
                crate::rules::loaded(m.rules.unwrap_or_default(), &mut warnings);
        }
        if let Some(i) = file.intercept {
            let d = InterceptSettings::default();
            // A hand-edited value that can't be used falls back to its
            // default, not a broken file.
            let auto_forward_secs = match i.auto_forward_secs {
                Some(secs) if auto_forward_problem(secs).is_none() => secs,
                Some(_) => {
                    warnings.push("ignored an invalid Intercept auto-forward".into());
                    d.auto_forward_secs
                }
                None => d.auto_forward_secs,
            };
            let pause_when = match i.pause_when {
                Some(q) if pause_problem(&q).is_none() => q,
                Some(_) => {
                    warnings.push("ignored an invalid Intercept pause condition".into());
                    d.pause_when.clone()
                }
                None => d.pause_when.clone(),
            };
            settings.intercept = InterceptSettings {
                auto_forward_secs,
                responses: i.responses.unwrap_or(d.responses),
                requests: i.requests.unwrap_or(d.requests),
                skip_static: i.skip_static.unwrap_or(d.skip_static),
                pause_when,
            };
        }
        if let Some(t) = file.traffic {
            settings.traffic = TrafficPrefs {
                columns: TrafficPrefs::cleaned(t.columns, &mut warnings),
                filters_open: t.filters_open.unwrap_or(false),
            };
        }
        if let Some(p) = file.proxy {
            let d = ProxySettings::default();
            let proxy = ProxySettings {
                upstream_host: p.upstream_host,
                upstream_port: p.upstream_port,
                upstream_ca: p.upstream_ca,
                accept_invalid_upstream: p
                    .accept_invalid_upstream
                    .unwrap_or(d.accept_invalid_upstream),
                block_quic: p.block_quic.unwrap_or(d.block_quic),
            };
            // A broken upstream address is dropped (direct connections);
            // the CA file is checked when the settings are applied.
            settings.proxy = match proxy.address_problem() {
                None => proxy,
                Some(problem) => {
                    warnings.push(format!("{problem}; no upstream proxy is used"));
                    ProxySettings {
                        upstream_host: None,
                        upstream_port: None,
                        ..proxy
                    }
                }
            };
        }
        // A damaged or hand-edited identity choice is dropped, not a broken
        // file: the device then uses the default (or none).
        match file.default_identity {
            Some(id) if valid_identity_id(&id) => settings.default_identity = Some(id),
            Some(_) => warnings.push("ignored an invalid default identity".into()),
            None => {}
        }
        for (device, id) in file.device_identities.unwrap_or_default() {
            if valid_device_id(&device)
                && valid_identity_id(&id)
                && settings.device_identities.len() < MAX_DEVICE_IDENTITIES
            {
                settings.device_identities.insert(device, id);
            } else {
                warnings.push("ignored an invalid device identity".into());
            }
        }
        for f in file.saved_filters.unwrap_or_default() {
            // A hand-edited or damaged entry is dropped, not a broken file.
            if settings.add_saved_filter(&f.name, &f.query).is_err() {
                warnings.push(format!("ignored saved filter {:?}", f.name));
            }
        }
        let warning = (!warnings.is_empty()).then(|| warnings.join("; "));
        (settings, warning)
    }

    /// Writes the settings atomically (temporary file, then rename),
    /// creating the parent folder.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let file = SettingsFile {
            adb_port: Some(self.adb_port),
            channel: Some(channel_name(self.channel).to_string()),
            stop_devices_on_quit: Some(self.stop_devices_on_quit),
            panel_width: Some(clamp_panel_width(self.panel_width)),
            saved_filters: Some(self.saved_filters.clone()),
            remember_history: Some(self.remember_history),
            default_identity: self.default_identity.clone(),
            device_identities: Some(self.device_identities.clone()),
            proxy: Some(ProxyFile {
                upstream_host: self.proxy.upstream_host.clone(),
                upstream_port: self.proxy.upstream_port,
                upstream_ca: self.proxy.upstream_ca.clone(),
                accept_invalid_upstream: Some(self.proxy.accept_invalid_upstream),
                block_quic: Some(self.proxy.block_quic),
            }),
            traffic: Some(TrafficFile {
                columns: self.traffic.columns.clone(),
                filters_open: Some(self.traffic.filters_open),
            }),
            intercept: Some(InterceptFile {
                auto_forward_secs: Some(self.intercept.auto_forward_secs),
                responses: Some(self.intercept.responses),
                requests: Some(self.intercept.requests),
                skip_static: Some(self.intercept.skip_static),
                pause_when: Some(self.intercept.pause_when.clone()),
            }),
            match_replace: Some(MatchReplaceFile {
                rules: Some(
                    self.match_replace
                        .rules
                        .iter()
                        .map(toml::Value::try_from)
                        .collect::<Result<_, _>>()
                        .map_err(io::Error::other)?,
                ),
            }),
            highlights: self.highlights.to_file().map_err(io::Error::other)?,
            mcp: Some(McpFile {
                port: self.mcp.port,
            }),
        };
        let text = toml::to_string(&file).map_err(io::Error::other)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = std::path::PathBuf::from(tmp);
        // A leftover (or a planted link) under the temporary name goes first:
        // the file is made anew, never written through a link.
        match std::fs::remove_file(&tmp) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        // Saved queries can hold what the user is hunting for: only the user
        // reads the file (owner-only before it gets its final name).
        write_private_new(&tmp, text.as_bytes())
            .and_then(|()| crate::tools::make_private(&tmp))
            .and_then(|()| std::fs::rename(&tmp, path))
            .inspect_err(|_| {
                let _ = std::fs::remove_file(&tmp);
            })
    }
}

/// An identity id as the certificate store makes them (16 lower-hex digits).
fn valid_identity_id(id: &str) -> bool {
    aemu_certs::IdentityId::parse(id).is_some()
}

/// A device id worth keeping: 1 to 128 characters, no control characters.
pub(crate) fn valid_device_id(id: &str) -> bool {
    !id.is_empty() && id.chars().count() <= MAX_DEVICE_ID_CHARS && !id.chars().any(char::is_control)
}

/// Creates `path`, which must not exist yet (a link or a file planted under
/// the name is an error, not followed), readable by the owner only from the
/// start (no window where it is world-readable), then writes `bytes`.
pub(crate) fn write_private_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `[mcp]` table holds the port and nothing else: there is no
    /// "Turn on when the app starts" key, and the switch is never written
    /// (M7 D20.2). A hand-edited `on` is ignored.
    #[test]
    fn no_start_with_app_option_exists() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let s = Settings {
            mcp: McpSettings { port: Some(50123) },
            ..Settings::default()
        };
        s.save(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let file: toml::Value = toml::from_str(&text).unwrap();
        let mcp = file
            .get("mcp")
            .and_then(toml::Value::as_table)
            .expect("an [mcp] table");
        assert_eq!(mcp.keys().collect::<Vec<_>>(), ["port"], "{text}");
        assert_eq!(mcp["port"].as_integer(), Some(50123));
        assert_eq!(Settings::load(&path).0, s);
        // A key for on, written by hand, changes nothing.
        std::fs::write(
            &path,
            "[mcp]\nport = 50123\non = true\nstart_with_app = true\n",
        )
        .unwrap();
        let (loaded, warning) = Settings::load(&path);
        assert_eq!(loaded.mcp, McpSettings { port: Some(50123) });
        assert_eq!(warning, None);
        // A port that can't be used is dropped with a warning.
        std::fs::write(&path, "[mcp]\nport = 80\n").unwrap();
        let (loaded, warning) = Settings::load(&path);
        assert_eq!(loaded.mcp.port, None);
        assert!(warning.unwrap().contains("AI connection port"));
        assert!(
            Settings {
                mcp: McpSettings { port: Some(80) },
                ..Settings::default()
            }
            .validate()
            .unwrap_err()
            .contains("80")
        );
    }

    /// A link (or a leftover file) under the temporary name is never written
    /// through: it is removed and the file made anew.
    #[cfg(unix)]
    #[test]
    fn save_never_writes_through_a_planted_temporary_link() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "keep").unwrap();
        std::os::unix::fs::symlink(&victim, dir.path().join("settings.toml.tmp")).unwrap();
        Settings::default().save(&path).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        assert_eq!(Settings::load(&path).0, Settings::default());
        // A leftover plain file is no obstacle either.
        std::fs::write(dir.path().join("settings.toml.tmp"), "old").unwrap();
        Settings::default().save(&path).unwrap();
        assert!(!dir.path().join("settings.toml.tmp").exists());
    }

    fn load_text(text: &str) -> (Settings, Option<String>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        std::fs::write(&path, text).unwrap();
        Settings::load(&path)
    }

    #[test]
    fn match_replace_rules_roundtrip_and_bad_ones_are_dropped() {
        assert!(load_text("").0.match_replace.rules.is_empty());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let mut rules = aemu_proxy::presets();
        rules[1].enabled = false;
        rules[0].scope = "host:api.example.com".into();
        rules[2].find = "line \"quoted\"\n$1 \\ tail".into();
        let s = Settings {
            match_replace: crate::rules::MatchReplaceSettings {
                rules: rules.clone(),
            },
            ..Settings::default()
        };
        s.save(&path).unwrap();
        assert_eq!(Settings::load(&path), (s, None));
        // Whether rules are on is never read; a rule that can't be read or
        // used is dropped alone.
        let text = "[match_replace]\non = true\n\
             [[match_replace.rules]]\nname = \"ok\"\nenabled = true\nside = \"request\"\n\
             target = \"add_header\"\nmode = \"literal\"\nfind = \"\"\nreplace = \"X-A: 1\"\n\
             [[match_replace.rules]]\nname = \"bad\"\nenabled = true\nside = \"request\"\n\
             target = \"header_line\"\nmode = \"regex\"\nfind = \"(\"\nreplace = \"\"\n\
             [[match_replace.rules]]\nname = \"odd\"\nside = \"sideways\"\n";
        let (s, warning) = load_text(text);
        assert_eq!(s.match_replace.rules.len(), 1);
        assert_eq!(s.match_replace.rules[0].name, "ok");
        assert!(warning.unwrap().contains("2 invalid Match & Replace rules"));
        // The dialog's validation names a refused rule.
        let mut bad = rules[0].clone();
        bad.find = "(".into();
        let settings = Settings {
            match_replace: crate::rules::MatchReplaceSettings {
                rules: vec![rules[0].clone(), bad],
            },
            ..Settings::default()
        };
        assert!(settings.validate().unwrap_err().contains("Rule 2:"));
    }

    #[test]
    fn intercept_settings_roundtrip_and_bad_values_fall_back() {
        let d = InterceptSettings::default();
        assert_eq!(
            (d.auto_forward_secs, d.responses, d.requests, d.skip_static),
            (120, false, true, true)
        );
        assert_eq!(d.pause_when, "");
        assert_eq!(load_text("").0.intercept, d);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let s = Settings {
            intercept: InterceptSettings {
                auto_forward_secs: 200,
                responses: true,
                requests: false,
                skip_static: false,
                pause_when: "host:api \"path:/a b\"".into(),
            },
            ..Settings::default()
        };
        s.save(&path).unwrap();
        assert_eq!(Settings::load(&path).0, s);
        // Whether Intercept is on is never read from the file.
        let (s, warning) = load_text("[intercept]\non = true\nresponses = true\n");
        assert!(s.intercept.responses);
        assert_eq!(warning, None);
        // A hand-edited value that can't be used falls back alone.
        let (s, warning) = load_text(
            "[intercept]\nauto_forward_secs = 10\npause_when = \"status:abc\"\nrequests = false\n",
        );
        assert_eq!(s.intercept.auto_forward_secs, 120);
        assert_eq!(s.intercept.pause_when, "");
        assert!(!s.intercept.requests);
        let warning = warning.unwrap();
        assert!(warning.contains("auto-forward") && warning.contains("pause condition"));
        // The dialog's validation names the Intercept problem too.
        let bad = Settings {
            intercept: InterceptSettings {
                auto_forward_secs: 241,
                ..InterceptSettings::default()
            },
            ..Settings::default()
        };
        assert!(bad.validate().unwrap_err().contains("1 to 4 minutes"));
    }

    #[test]
    fn remembering_history_is_off_by_default_and_roundtrips() {
        assert!(!Settings::default().remember_history);
        assert!(!load_text("").0.remember_history);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let s = Settings {
            remember_history: true,
            ..Settings::default()
        };
        s.save(&path).unwrap();
        assert!(Settings::load(&path).0.remember_history);
    }

    #[cfg(unix)]
    #[test]
    fn the_temporary_file_is_owner_only_from_creation() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.tmp");
        write_private_new(&path, b"a = 1\n").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn the_old_fixed_port_means_automatic() {
        // 5137 was the default before the port was picked at every start.
        let (s, warning) = load_text("adb_port = 5137\n");
        assert_eq!(s.adb_port, 0);
        assert_eq!(warning, None);
        // Any other chosen port is kept.
        assert_eq!(load_text("adb_port = 5138\n").0.adb_port, 5138);
        assert_eq!(load_text("adb_port = 0\n").0.adb_port, 0);
    }

    #[test]
    fn the_panel_width_is_saved_and_clamped_on_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        assert_eq!(Settings::load(&path).0.panel_width, 440);
        let s = Settings {
            panel_width: 612,
            ..Settings::default()
        };
        s.save(&path).unwrap();
        assert_eq!(Settings::load(&path).0.panel_width, 612);
        for (stored, want) in [
            (5, 320),
            (319, 320),
            (1001, 1000),
            (65_535, 1000),
            (320, 320),
        ] {
            std::fs::write(&path, format!("panel_width = {stored}\n")).unwrap();
            assert_eq!(Settings::load(&path).0.panel_width, want, "{stored}");
        }
        // A value out of range for the type is a broken file, not a crash.
        std::fs::write(&path, "panel_width = -3\n").unwrap();
        let (s, warning) = Settings::load(&path);
        assert_eq!(s.panel_width, 440);
        assert!(warning.is_some());
    }

    #[test]
    fn old_tunnel_choices_are_ignored() {
        // Earlier builds saved `show_connect` or `show_tunnels`: such files
        // still load, quietly, and the keys are never written again.
        for text in [
            "[traffic]\nshow_connect = false\n",
            "[traffic]\nshow_connect = true\nfilters_open = true\n",
            "[traffic]\nshow_tunnels = true\nshow_connect = false\n",
        ] {
            let (s, warning) = load_text(text);
            assert_eq!(warning, None, "{text}");
            assert_eq!(s.traffic.columns, None, "{text}");
        }
        assert!(
            load_text("[traffic]\nshow_connect = true\nfilters_open = true\n")
                .0
                .traffic
                .filters_open
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        Settings::default().save(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("show_"), "{text}");
    }

    #[test]
    fn traffic_prefs_default_roundtrip_and_bad_columns_are_dropped() {
        let d = Settings::default().traffic;
        assert_eq!(d.columns, None, "the app's default columns");
        assert!(!d.filters_open);
        assert_eq!(load_text("").0.traffic, d);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let s = Settings {
            traffic: TrafficPrefs {
                columns: Some(vec!["path".into(), "status".into(), "kind".into()]),
                filters_open: true,
            },
            ..Settings::default()
        };
        assert_eq!(s.validate(), Ok(()));
        s.save(&path).unwrap();
        assert_eq!(Settings::load(&path), (s, None));
        // Hand-edited columns: bad names and repeats are dropped with a
        // warning; none left means the default.
        let (s, warning) =
            load_text("[traffic]\ncolumns = [\"path\", \"PATH\", \"x y\", \"path\", \"status\"]\n");
        assert_eq!(
            s.traffic.columns,
            Some(vec!["path".to_string(), "status".to_string()])
        );
        assert!(warning.is_some());
        let (s, _) = load_text("[traffic]\ncolumns = [\"\"]\n");
        assert_eq!(s.traffic.columns, None);
        let long: Vec<String> = (0..100u8)
            .map(|i| format!("\"{}{}\"", (b'a' + i / 26) as char, (b'a' + i % 26) as char))
            .collect();
        let (s, _) = load_text(&format!("[traffic]\ncolumns = [{}]\n", long.join(",")));
        assert_eq!(
            s.traffic.columns.map(|c| c.len()),
            Some(MAX_TRAFFIC_COLUMNS)
        );
        // validate() refuses what load would drop.
        let bad = Settings {
            traffic: TrafficPrefs {
                columns: Some(vec!["no good".into()]),
                ..TrafficPrefs::default()
            },
            ..Settings::default()
        };
        assert!(bad.validate().is_err());
        let empty = Settings {
            traffic: TrafficPrefs {
                columns: Some(vec![]),
                ..TrafficPrefs::default()
            },
            ..Settings::default()
        };
        assert!(empty.validate().is_err());
    }

    #[test]
    fn saved_filters_are_validated_and_roundtrip_through_the_settings_file() {
        let mut s = Settings::default();
        assert!(s.saved_filters.is_empty());
        s.add_saved_filter("  Errors  ", "  level:error  ").unwrap();
        assert_eq!(
            s.saved_filters,
            vec![SavedFilter {
                name: "Errors".into(),
                query: "level:error".into()
            }]
        );
        assert!(s.add_saved_filter("", "x").is_err());
        assert!(s.add_saved_filter("   ", "x").is_err());
        assert!(s.add_saved_filter("errors", "x").is_err(), "duplicate");
        assert!(s.add_saved_filter("Long", &"a".repeat(501)).is_err());
        assert!(s.add_saved_filter(&"n".repeat(41), "x").is_err());
        assert!(s.add_saved_filter("Bad\nname", "x").is_err());
        assert!(s.add_saved_filter("Empty query", "  ").is_err());
        s.add_saved_filter(&"n".repeat(40), &"a".repeat(500))
            .unwrap();
        for i in 0..MAX_SAVED_FILTERS - 2 {
            s.add_saved_filter(&format!("f{i}"), "x").unwrap();
        }
        assert_eq!(s.saved_filters.len(), MAX_SAVED_FILTERS);
        assert!(s.add_saved_filter("one more", "x").is_err());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        s.save(&path).unwrap();
        let (back, warning) = Settings::load(&path);
        assert_eq!(warning, None);
        assert_eq!(back, s);

        // A damaged entry is dropped with a warning; the rest loads.
        std::fs::write(
            &path,
            "[[saved_filters]]\nname = \"\"\nquery = \"x\"\n[[saved_filters]]\nname = \"ok\"\nquery = \"y\"\n",
        )
        .unwrap();
        let (back, warning) = Settings::load(&path);
        assert_eq!(back.saved_filters.len(), 1);
        assert!(warning.is_some());
    }

    #[test]
    fn a_saved_filter_is_removed_by_name_ignoring_case() {
        let mut s = Settings::default();
        s.add_saved_filter("Errors", "level:error").unwrap();
        s.add_saved_filter("Crashes", "is:crash").unwrap();
        assert!(!s.remove_saved_filter("nothing"));
        assert!(s.remove_saved_filter("errors"));
        assert_eq!(s.saved_filters.len(), 1);
        assert_eq!(s.saved_filters[0].name, "Crashes");
    }

    #[test]
    fn settings_roundtrip_default_and_device_identities() {
        let defaults = Settings::default();
        assert_eq!(defaults.default_identity, None);
        assert!(defaults.device_identities.is_empty());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let mut s = Settings {
            default_identity: Some("0123456789abcdef".into()),
            ..Settings::default()
        };
        s.device_identities
            .insert("Pixel_9_API_36".into(), "fedcba9876543210".into());
        s.save(&path).unwrap();
        let (back, warning) = Settings::load(&path);
        assert_eq!(warning, None);
        assert_eq!(back, s);

        // Damaged entries are dropped with a warning; the rest loads.
        std::fs::write(
            &path,
            "default_identity = \"not-an-id\"\n[device_identities]\nok = \"fedcba9876543210\"\nbad = \"x\"\n",
        )
        .unwrap();
        let (back, warning) = Settings::load(&path);
        assert_eq!(back.default_identity, None);
        assert_eq!(
            back.device_identities.into_iter().collect::<Vec<_>>(),
            vec![("ok".to_owned(), "fedcba9876543210".to_owned())]
        );
        assert!(warning.is_some());
    }

    #[test]
    fn settings_roundtrip_proxy_section() {
        let d = Settings::default().proxy;
        assert_eq!(
            (d.upstream_host, d.upstream_port, d.upstream_ca),
            (None, None, None)
        );
        assert!(!d.accept_invalid_upstream);
        assert!(d.block_quic);
        assert_eq!(load_text("").0.proxy, ProxySettings::default());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let s = Settings {
            proxy: ProxySettings {
                upstream_host: Some("127.0.0.1".into()),
                upstream_port: Some(8080),
                upstream_ca: Some(dir.path().join("burp.pem")),
                accept_invalid_upstream: true,
                block_quic: false,
            },
            ..Settings::default()
        };
        s.save(&path).unwrap();
        let (back, warning) = Settings::load(&path);
        assert_eq!(warning, None);
        assert_eq!(back, s);
        // Only some keys: the rest are defaults.
        let (s, warning) = load_text("[proxy]\nblock_quic = false\n");
        assert_eq!(warning, None);
        assert!(!s.proxy.block_quic);
        assert_eq!(s.proxy.upstream_host, None);
        // A broken address is dropped with a warning.
        let (s, warning) = load_text("[proxy]\nupstream_host = \"a b\"\nupstream_port = 8080\n");
        assert_eq!((s.proxy.upstream_host, s.proxy.upstream_port), (None, None));
        assert!(warning.is_some());
    }

    fn with_proxy(change: impl FnOnce(&mut ProxySettings)) -> Settings {
        let mut s = Settings::default();
        change(&mut s.proxy);
        s
    }

    #[test]
    fn upstream_settings_validate_host_port_and_ca_file() {
        let up = |host: &str, port: u16| {
            with_proxy(|p| {
                p.upstream_host = Some(host.into());
                p.upstream_port = Some(port);
            })
            .validate()
        };
        for host in [
            "127.0.0.1",
            "proxy.example-lab.local",
            "::1",
            "[::1]",
            "BURP",
        ] {
            assert_eq!(up(host, 8080), Ok(()), "{host}");
        }
        for host in [
            "",
            "a b",
            "a/b",
            "a:b",
            "host;rm",
            &"a".repeat(254),
            "ex\u{0}ample",
        ] {
            assert!(up(host, 8080).is_err(), "{host:?}");
        }
        assert!(up("127.0.0.1", 0).unwrap_err().contains("1 to 65535"));
        let host_only = with_proxy(|p| p.upstream_host = Some("127.0.0.1".into()));
        assert!(host_only.validate().unwrap_err().contains("port"));
        let port_only = with_proxy(|p| p.upstream_port = Some(8080));
        assert!(port_only.validate().unwrap_err().contains("host"));

        let dir = tempfile::tempdir().unwrap();
        let ca = |bytes: &[u8]| {
            let path = dir.path().join(format!("ca-{}.pem", bytes.len()));
            std::fs::write(&path, bytes).unwrap();
            with_proxy(|p| p.upstream_ca = Some(path)).validate()
        };
        let big = ca(&vec![b'a'; 2 * 1024 * 1024]).unwrap_err();
        assert!(big.contains("larger than 1 MiB"), "{big}");
        let not_pem = ca(b"this is not a certificate").unwrap_err();
        assert!(not_pem.contains("no certificate"), "{not_pem}");
        let missing = with_proxy(|p| p.upstream_ca = Some(dir.path().join("missing.pem")))
            .validate()
            .unwrap_err();
        assert!(missing.contains("can't be read"), "{missing}");
        let folder = with_proxy(|p| p.upstream_ca = Some(dir.path().to_path_buf()))
            .validate()
            .unwrap_err();
        assert!(folder.contains("isn't a file"), "{folder}");
        let pem = rcgen::generate_simple_self_signed(vec!["burp.test".into()])
            .unwrap()
            .cert
            .pem();
        assert_eq!(ca(pem.as_bytes()), Ok(()));
    }

    #[cfg(unix)]
    #[test]
    fn the_settings_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let mut s = Settings::default();
        s.add_saved_filter("Tokens", "message:secret").unwrap();
        s.save(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // Saved again over the old file: still private.
        s.save(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[cfg(test)]
mod highlight_tests {
    use super::*;
    use crate::{HighlightColor, HighlightSettings, HighlightWord, PresetColor};

    fn word(pattern: &str) -> HighlightWord {
        HighlightWord {
            pattern: pattern.to_string(),
            regex: false,
            match_case: false,
            color: HighlightColor::Preset(PresetColor::Yellow),
            on: true,
            session_only: false,
        }
    }

    fn load_text(text: &str) -> (Settings, Option<String>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        std::fs::write(&path, text).unwrap();
        Settings::load(&path)
    }

    #[test]
    fn highlights_roundtrip_through_the_settings_file() {
        let mut regex_word = word("a.+b");
        regex_word.regex = true;
        regex_word.match_case = true;
        regex_word.color = HighlightColor::Custom([0x12, 0xab, 0xef]);
        regex_word.on = false;
        let mut orange = word("token");
        orange.color = HighlightColor::Preset(PresetColor::Orange);
        let s = Settings {
            highlights: HighlightSettings::with_words(vec![regex_word, orange]),
            ..Settings::default()
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        s.save(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("[highlights]"), "{text}");
        assert!(text.contains("version = 1"), "{text}");
        let (back, warning) = Settings::load(&path);
        assert_eq!(warning, None);
        assert_eq!(back, s);
        // No words, no table.
        let empty = dir.path().join("empty.toml");
        Settings::default().save(&empty).unwrap();
        assert!(
            !std::fs::read_to_string(&empty)
                .unwrap()
                .contains("highlights")
        );
    }

    #[test]
    fn session_only_word_is_never_written() {
        let mut secret = word("sk-live-unique-pattern");
        secret.session_only = true;
        let s = Settings {
            highlights: HighlightSettings::with_words(vec![secret.clone(), word("plain")]),
            ..Settings::default()
        };
        assert_eq!(s.highlights.words_to_save().len(), 1);
        assert_eq!(s.highlights.words.len(), 2, "the live list keeps it");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        s.save(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("sk-live-unique-pattern"), "{text}");
        assert!(text.contains("plain"), "{text}");
        let (back, _) = Settings::load(&path);
        assert_eq!(back.highlights.words, vec![word("plain")]);
    }

    #[test]
    fn secret_looking_word_in_a_hand_edited_file_is_dropped_with_warning() {
        // A hand edit can't sneak a secret in, even marked as a plain word.
        let (s, warning) = load_text(
            "[highlights]\nversion = 1\n[[highlights.words]]\npattern = \"AKIAABCDEFGHIJKLMNOP\"\nsession_only = false\n[[highlights.words]]\npattern = \"fine\"\n", // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
        );
        assert_eq!(s.highlights.words, vec![word("fine")]);
        let warning = warning.expect("a warning");
        assert!(warning.contains("secret"), "{warning}");
        assert!(!warning.contains("AKIA"), "{warning}");
    }

    #[test]
    fn load_caps_words_and_length_with_warning() {
        let mut text = String::from("[highlights]\nversion = 1\n");
        for i in 0..33 {
            text.push_str(&format!("[[highlights.words]]\npattern = \"w{i}\"\n"));
        }
        let (s, warning) = load_text(&text);
        assert_eq!(s.highlights.words.len(), crate::MAX_WORDS);
        assert!(warning.is_some());
        // An over-long one is dropped even when there is room.
        let (s, warning) = load_text(&format!(
            "[[highlights.words]]\npattern = \"{}\"\n[[highlights.words]]\npattern = \"ok\"\n",
            "x".repeat(501)
        ));
        assert_eq!(s.highlights.words, vec![word("ok")]);
        assert!(warning.is_some());
    }

    #[test]
    fn duplicate_words_on_load_are_dropped() {
        let (s, warning) = load_text(
            "[[highlights.words]]\npattern = \"a\"\n[[highlights.words]]\npattern = \"a\"\n[[highlights.words]]\npattern = \"a\"\ncase = true\n[[highlights.words]]\npattern = \"a\"\nregex = true\n",
        );
        assert_eq!(s.highlights.words.len(), 3, "case and regex make new words");
        assert!(warning.is_some());
    }

    #[test]
    fn bad_colour_falls_back_to_yellow_with_warning() {
        let (s, warning) = load_text(
            "[[highlights.words]]\npattern = \"a\"\ncolor = \"#12345\"\n[[highlights.words]]\npattern = \"b\"\ncolor = \"mauve\"\n[[highlights.words]]\npattern = \"c\"\ncolor = \"#00ff7f\"\n",
        );
        assert_eq!(s.highlights.words.len(), 3);
        let yellow = HighlightColor::Preset(PresetColor::Yellow);
        assert_eq!(s.highlights.words[0].color, yellow);
        assert_eq!(s.highlights.words[1].color, yellow);
        assert_eq!(
            s.highlights.words[2].color,
            HighlightColor::Custom([0, 0xff, 0x7f])
        );
        assert!(warning.is_some());
    }

    const NEWER: &str = "[highlights]\nversion = 2\nfuture = \"x\"\n[[highlights.words]]\npattern = \"newer-word\"\nshape = \"new\"\n";

    #[test]
    fn newer_version_table_is_kept_verbatim_and_not_shown() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        std::fs::write(&path, NEWER).unwrap();
        let (s, warning) = Settings::load(&path);
        assert_eq!(warning, None);
        assert!(s.highlights.words.is_empty());
        assert!(s.highlights.newer_version_kept());
        s.save(&path).unwrap();
        let written: toml::Value =
            toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let expected: toml::Value = toml::from_str(NEWER).unwrap();
        assert_eq!(written.get("highlights"), expected.get("highlights"));
    }

    #[test]
    fn newer_version_table_is_replaced_after_an_edit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        std::fs::write(&path, NEWER).unwrap();
        let (mut s, _) = Settings::load(&path);
        s.highlights = HighlightSettings::with_words(vec![word("mine")]);
        assert!(!s.highlights.newer_version_kept());
        s.save(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("newer-word"), "{text}");
        assert!(!text.contains("future"), "{text}");
        assert!(text.contains("version = 1"), "{text}");
        let (back, warning) = Settings::load(&path);
        assert_eq!(warning, None);
        assert_eq!(back.highlights.words, vec![word("mine")]);
    }
}
