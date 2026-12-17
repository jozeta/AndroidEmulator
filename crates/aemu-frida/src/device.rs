//! Device side of Frida: the fixed scripts, their arguments and the parsers
//! of what they print.
//!
//! House rule for device scripts (as in `aemu-certs`): the script text is a
//! constant; every value (version, port, token, run id, package, pid) goes in
//! as its own positional argument after the `$0` placeholder `sh`, and is
//! quoted by `aemu_adb`'s `device_argv` when the core sends the list as one
//! line. The scripts use no variables at all: no `$` other than `$1`..`$9`,
//! `$$` and `$!`, and no backticks (a test checks it). A pid read from a
//! file reaches an inner `sh -c` only as digits through `xargs`.
//!
//! Layout under [`DEVICE_ROOT`]: `<version>/aemu-fs` and `<version>/aemu-fi`
//! (pushed by the core, `chmod 700`), `run/` (root's 0700: `fs.pid`, and per
//! run `<id>.pid` and `<id>.js`) and `srv/` (frida-server's `-d` folder).
//!
//! Script output is untrusted: the parsers accept only the exact line forms
//! the scripts print, bounded in size, and never quote device text in the
//! reasons they return.

use aemu_sdk::FridaTool;
use std::fmt;
use std::net::Ipv6Addr;
use zeroize::Zeroize;

/// The app's folder on the device; every script works only under it.
pub const DEVICE_ROOT: &str = "/data/local/tmp/aemu-frida";

/// Starts `aemu-fs` (`$1` version, `$2` port; the token is the first line
/// of stdin); see [`parse_start`].
pub const SERVER_START_SH: &str = include_str!("../scripts/server_start.sh");
/// Stops our server, any version (no values); see [`parse_stop`].
pub const SERVER_STOP_SH: &str = include_str!("../scripts/server_stop.sh");
/// Reports on our server (`$1` version); see [`parse_health`].
pub const SERVER_HEALTH_SH: &str = include_str!("../scripts/server_health.sh");
/// Writes the run's pid file, then execs `aemu-fi` (`$1` version, `$2` run
/// id, `$3` `-f`/`-p`, `$4` package or pid).
pub const INJECT_RUN_SH: &str = include_str!("../scripts/inject_run.sh");
/// Stops one run (`$1` run id); see [`parse_stop`].
pub const RUN_STOP_SH: &str = include_str!("../scripts/run_stop.sh");
/// Prints `sha <sha256>` or `missing` for one binary (`$1` version, `$2`
/// file name); see [`parse_install_check`].
pub const INSTALL_CHECK_SH: &str = include_str!("../scripts/install_check.sh");
/// Makes [`DEVICE_ROOT`], `<version>`, `run/` and `srv/` (and the binaries
/// in `<version>`) root's own with mode 0700 and checks it (`$1` version);
/// see [`parse_secure`].
pub const SECURE_SH: &str = include_str!("../scripts/secure.sh");
/// Lists the run ids that left files in `run/` (no values); see
/// [`parse_run_list`].
pub const RUN_LIST_SH: &str = include_str!("../scripts/run_list.sh");
/// Makes a run's pushed script (`run/<id>.js`) root's own with mode 0600
/// and checks it (`$1` run id); see [`parse_run_file`].
pub const RUN_SECURE_SH: &str = include_str!("../scripts/run_secure.sh");
/// Removes a run's script file only (`$1` run id), for a run whose stop
/// found a foreign pid; see [`parse_run_file`].
pub const RUN_UNLINK_SH: &str = include_str!("../scripts/run_unlink.sh");

/// [`parse_health`]'s reason when the pid file names a process that has
/// ended (for a server just started: most likely its port was taken).
pub const SERVER_ENDED: &str = "The server process has ended";
/// Most ids [`parse_run_list`] accepts (the script prints at most 64).
const MAX_RUN_LIST: usize = 64;

/// `$0` of every script.
const PLACEHOLDER: &str = "sh";
/// Hex digits in a token (16 random bytes).
const TOKEN_HEX_LEN: usize = 32;
/// Most bytes of script output the parsers read.
const MAX_OUTPUT: usize = 1024 * 1024;
/// Most lines of script output the parsers read.
const MAX_OUTPUT_LINES: usize = 50_000;

/// Why a plan could not be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlanError {
    #[error("Not a valid package name")]
    InvalidPackage,
    #[error("Not a valid process id")]
    InvalidPid,
    #[error("The random number generator failed")]
    Random,
}

/// The folder of one Frida version on the device.
pub fn version_dir(version: &str) -> String {
    format!("{DEVICE_ROOT}/{version}")
}

/// Where the core pushes a run's script (the wrapper reads it there).
pub fn run_script_path(run: RunId) -> String {
    format!("{DEVICE_ROOT}/run/{}.js", run.0)
}

/// frida-server's `--token`: 32 lower-hex digits. A secret: anyone with it
/// and access to the device's loopback controls every app there. `Debug`
/// and `Display` print `[token]`; the text is wiped on drop.
#[derive(Clone)]
pub struct ServerToken(String);

impl ServerToken {
    /// A new token from `aws_lc_rs::rand` (the OS CSPRNG).
    pub fn new_random() -> Result<ServerToken, PlanError> {
        let mut bytes = [0u8; TOKEN_HEX_LEN / 2];
        aws_lc_rs::rand::fill(&mut bytes).map_err(|_| PlanError::Random)?;
        let token = ServerToken(hex::encode(bytes));
        bytes.zeroize();
        Ok(token)
    }

    /// The token itself, for the server's arguments and an explicit "Use
    /// with my tools".
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for ServerToken {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for ServerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[token]")
    }
}

impl fmt::Display for ServerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[token]")
    }
}

/// How the server is started: its loopback port and token.
#[derive(Debug, Clone)]
pub struct ServerPlan {
    pub port: u16,
    pub token: ServerToken,
}

/// `["sh", "-c", SCRIPT, "sh", values...]`.
fn script_args(script: &str, values: &[&str]) -> Vec<String> {
    let mut args: Vec<String> = ["sh", "-c", script, PLACEHOLDER]
        .into_iter()
        .map(str::to_owned)
        .collect();
    args.extend(values.iter().map(|v| (*v).to_owned()));
    args
}

/// The `adb shell` arguments that start the server:
/// `["sh", "-c", SERVER_START_SH, "sh", <version>, <port>]`. The token is
/// not among them: the core runs this with stdin piped (`spawn_lines(…,
/// true)`) and sends [`server_start_stdin`] as the first line, so the token
/// never appears in the host's `adb` command line (which other processes of
/// the user can read). On the device the token ends up on frida-server's own
/// command line (`--token`), which is unavoidable and accepted: apps can't
/// read other processes' `/proc/<pid>/cmdline` (hidepid), root and the shell
/// user can.
pub fn server_start_args(version: &str, plan: &ServerPlan) -> Vec<String> {
    let port = plan.port.to_string();
    script_args(SERVER_START_SH, &[version, &port])
}

/// The one line to write to [`SERVER_START_SH`]'s stdin: the token.
pub fn server_start_stdin(plan: &ServerPlan) -> &str {
    plan.token.expose()
}

/// Reads [`SERVER_START_SH`]'s output: the server's pid, or our own reason
/// (never device text) when it refused or printed something unexpected.
pub fn parse_start(out: &str) -> Result<u32, String> {
    let mut it = lines(out);
    let first = it.next().unwrap_or_default();
    let reason = match first {
        "error arguments" => "The start command's arguments were refused",
        "error root" => "The device doesn't give root to Frida",
        "error folder" => "Frida's folder on the device is unusable",
        "error missing" => "The Frida server isn't installed on the device",
        "error running" => "A Frida server of this app is already running",
        "error pid" => "The server's pid file could not be written; the server was stopped",
        _ => match first.strip_prefix("started ").and_then(number::<u32>) {
            Some(pid) if pid > 0 && it.next().is_none() => return Ok(pid),
            _ => "The start command printed something unexpected",
        },
    };
    Err(reason.to_owned())
}

/// What a start that [`parse_start`] refused may have left on the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartFailure {
    /// Refused before anything was launched (arguments, root, folder,
    /// missing binary).
    NothingStarted,
    /// A live server of ours (by its pid file) was already running.
    OursRunning,
    /// Anything else (the pid file, unexpected output): a server may run.
    Unknown,
}

/// Classifies the output of a start that [`parse_start`] refused.
pub fn start_failure(out: &str) -> StartFailure {
    match lines(out).next().unwrap_or_default() {
        "error arguments" | "error root" | "error folder" | "error missing" => {
            StartFailure::NothingStarted
        }
        "error running" => StartFailure::OursRunning,
        _ => StartFailure::Unknown,
    }
}

/// The `adb shell` arguments that stop our server.
pub fn server_stop_args() -> Vec<String> {
    script_args(SERVER_STOP_SH, &[])
}

/// The `adb shell` arguments of a health check.
pub fn server_health_args(version: &str) -> Vec<String> {
    script_args(SERVER_HEALTH_SH, &[version])
}

/// The `adb shell` arguments that check one installed binary.
pub fn install_check_args(version: &str, tool: FridaTool) -> Vec<String> {
    script_args(INSTALL_CHECK_SH, &[version, tool.file_name()])
}

/// The `adb shell` arguments that make Frida's folders root's own.
pub fn secure_args(version: &str) -> Vec<String> {
    script_args(SECURE_SH, &[version])
}

/// Reads [`SECURE_SH`]'s output: exactly `ok`, or our own reason (never
/// device text).
pub fn parse_secure(out: &str) -> Result<(), String> {
    let mut it = lines(out);
    let first = it.next().unwrap_or_default();
    let reason = match first {
        "ok" if it.next().is_none() => return Ok(()),
        "error arguments" => "The folder command's arguments were refused",
        "error root" => "The device doesn't give root to Frida",
        "error folder" => "Frida's folder on the device is unusable",
        "error file" => "A Frida binary on the device is not a plain file",
        "error owner" => "Frida's folder on the device isn't root's own",
        _ => "The folder command printed something unexpected",
    };
    Err(reason.to_owned())
}

/// The `adb shell` arguments that list leftover runs.
pub fn run_list_args() -> Vec<String> {
    script_args(RUN_LIST_SH, &[])
}

/// Reads [`RUN_LIST_SH`]'s output: `run <id>` lines (ids above 0, at most
/// 64), then `end`; `None` for anything else.
pub fn parse_run_list(out: &str) -> Option<Vec<RunId>> {
    let mut ids = Vec::new();
    for line in lines(out) {
        if line == "end" {
            return Some(ids);
        }
        let id = line.strip_prefix("run ").and_then(run_number)?;
        if id == 0 || ids.len() >= MAX_RUN_LIST {
            return None;
        }
        ids.push(RunId(id));
    }
    None
}

/// What [`INSTALL_CHECK_SH`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstalledFile {
    Missing,
    /// The file's SHA-256, 64 lower-hex digits.
    Sha256(String),
}

/// The non-empty lines of `out` (trailing `\r` removed), bounded.
fn lines(out: &str) -> impl Iterator<Item = &str> {
    crate::text::cut_bytes(out, MAX_OUTPUT)
        .lines()
        .take(MAX_OUTPUT_LINES)
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.is_empty())
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Reads [`INSTALL_CHECK_SH`]'s output: exactly one `missing` or
/// `sha <64 lower hex>` line; `None` for anything else.
pub fn parse_install_check(out: &str) -> Option<InstalledFile> {
    let mut it = lines(out);
    let first = it.next()?;
    if it.next().is_some() {
        return None;
    }
    if first == "missing" {
        return Some(InstalledFile::Missing);
    }
    let sha = first.strip_prefix("sha ")?;
    is_lower_hex(sha, 64).then(|| InstalledFile::Sha256(sha.to_owned()))
}

/// The state of our frida-server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerHealth {
    /// No pid file: not started, or stopped.
    Stopped,
    Running {
        pid: u32,
        port: u16,
    },
    /// A pid file whose process is gone, isn't ours or doesn't listen;
    /// the reason is our own text, never device output.
    Unhealthy(String),
}

fn unhealthy(reason: &str) -> ServerHealth {
    ServerHealth::Unhealthy(reason.to_owned())
}

/// A decimal number without sign or leading zero, as the scripts print it.
fn number<T: std::str::FromStr>(s: &str) -> Option<T> {
    let ok = !s.is_empty()
        && s.len() <= 10
        && s.bytes().all(|b| b.is_ascii_digit())
        && !(s.len() > 1 && s.starts_with('0'));
    if ok { s.parse().ok() } else { None }
}

/// A run id as the run list prints it: 1 to 19 digits, no leading zero.
fn run_number(s: &str) -> Option<u64> {
    let ok = !s.is_empty()
        && s.len() <= 19
        && s.bytes().all(|b| b.is_ascii_digit())
        && !s.starts_with('0');
    if ok { s.parse().ok() } else { None }
}

/// Reads [`SERVER_HEALTH_SH`]'s output. `expect_port` is the port the
/// server was started with, when the core knows it; without it, the port on
/// the server's command line is checked. Running means: the pid file names
/// a live process, its program is our `aemu-fs` of that version, it was
/// started on the expected port, and that port is in LISTEN state on
/// loopback.
pub fn parse_health(out: &str, expect_port: Option<u16>) -> ServerHealth {
    let mut pid: Option<u32> = None;
    let mut state: Option<&str> = None;
    let mut listen: Option<u16> = None;
    let mut tcp = String::new();
    let mut in_tcp = false;
    let mut ended = false;
    for line in lines(out) {
        if in_tcp {
            if line == "end" {
                ended = true;
                break;
            }
            tcp.push_str(line);
            tcp.push('\n');
            continue;
        }
        if line == "error root" {
            return unhealthy("The device doesn't give root to the health check");
        }
        if line.starts_with("error ") {
            return unhealthy("The device refused the health check");
        }
        if line == "pid none" {
            return ServerHealth::Stopped;
        }
        if let Some(p) = line.strip_prefix("pid ") {
            match number::<u32>(p) {
                Some(p) if p > 0 && pid.is_none() => pid = Some(p),
                _ => return unhealthy("The health check printed something unexpected"),
            }
        } else if let Some(s) = line.strip_prefix("state ") {
            state = Some(s);
        } else if let Some(addr) = line.strip_prefix("listen 127.0.0.1:") {
            listen = number::<u16>(addr).filter(|p| *p > 0);
            if listen.is_none() {
                return unhealthy("The server's address could not be read");
            }
        } else if line == "tcp" {
            in_tcp = true;
        } else {
            return unhealthy("The health check printed something unexpected");
        }
    }
    let Some(pid) = pid else {
        return unhealthy("The health check printed something unexpected");
    };
    if !ended {
        return unhealthy("The health check was cut short");
    }
    match state {
        Some("ours") => {}
        Some("dead") => return unhealthy(SERVER_ENDED),
        Some("foreign") => return unhealthy("The pid file names a process that isn't the server"),
        _ => return unhealthy("The health check printed something unexpected"),
    }
    let port = match (expect_port, listen) {
        (_, None) => return unhealthy("The server's address could not be read"),
        (Some(want), Some(got)) if want != got => {
            return ServerHealth::Unhealthy(format!(
                "The server was started on port {got}, not {want}"
            ));
        }
        (_, Some(got)) => got,
    };
    if listening_ports(&tcp, true).contains(&port) {
        ServerHealth::Running { pid, port }
    } else {
        ServerHealth::Unhealthy(format!("Nothing listens on 127.0.0.1:{port}"))
    }
}

/// The 4-byte words of a `/proc/net/tcp{,6}` address in hex (each printed
/// in the kernel's byte order, little-endian on emulators), as bytes.
fn address_bytes(hex: &str) -> Option<Vec<u8>> {
    if !(hex.len() == 8 || hex.len() == 32) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    let mut rest = hex;
    while !rest.is_empty() {
        let (word, tail) = rest.split_at_checked(8)?;
        let w = u32::from_str_radix(word, 16).ok()?;
        bytes.extend_from_slice(&w.to_le_bytes());
        rest = tail;
    }
    Some(bytes)
}

fn is_loopback(bytes: &[u8]) -> bool {
    match bytes.len() {
        4 => bytes.first() == Some(&127),
        16 => {
            let Ok(raw) = <[u8; 16]>::try_from(bytes) else {
                return false;
            };
            let ip = Ipv6Addr::from(raw);
            ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        _ => false,
    }
}

/// The ports in LISTEN state (`0A`) on a loopback address (127/8, `::1`,
/// `::ffff:127/104`) in `/proc/net/tcp` and `/proc/net/tcp6` text, sorted,
/// each once. Lines in any other form are skipped.
pub fn parse_listening_ports(proc_net_tcp: &str) -> Vec<u16> {
    listening_ports(proc_net_tcp, false)
}

/// [`parse_listening_ports`]; with `root_only`, only sockets owned by uid 0
/// (the `uid` column), so an app squatting the port doesn't count as our
/// server.
fn listening_ports(proc_net_tcp: &str, root_only: bool) -> Vec<u16> {
    let mut ports: Vec<u16> = lines(proc_net_tcp)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let slot = fields.next()?;
            if !slot.ends_with(':') {
                return None;
            }
            let local = fields.next()?;
            let _remote = fields.next()?;
            if fields.next()? != "0A" {
                return None;
            }
            if root_only {
                // tx_queue:rx_queue, tr:tm->when, retrnsmt, then uid.
                let uid = fields.nth(3)?;
                if uid != "0" {
                    return None;
                }
            }
            let (addr, port) = local.split_once(':')?;
            if port.len() != 4 {
                return None;
            }
            let port = u16::from_str_radix(port, 16).ok()?;
            is_loopback(&address_bytes(addr)?).then_some(port)
        })
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// One injection run on a device. The core numbers them from a random
/// 53-bit start per app run, so ids don't repeat across app runs and a
/// stale file on the device never names a new run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RunId(pub u64);

/// What `frida-inject` attaches to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InjectTarget {
    /// Spawn the app with this package name (`-f`).
    Spawn(String),
    /// Attach to a running process (`-p`).
    Pid(u32),
}

/// The `adb shell` arguments of a run:
/// `["sh", "-c", INJECT_RUN_SH, "sh", <version>, <run id>, "-f"|"-p", <package|pid>]`.
/// The wrapper writes `run/<id>.pid` and execs
/// `aemu-fi -f|-p <target> -s <root>/run/<id>.js -R qjs`; the script must
/// have been pushed to [`run_script_path`] first. A package must pass
/// `aemu_adb::valid_package_name`, a pid must not be 0.
pub fn inject_args(
    version: &str,
    run: RunId,
    target: &InjectTarget,
) -> Result<Vec<String>, PlanError> {
    let id = run.0.to_string();
    let (flag, value) = match target {
        InjectTarget::Spawn(package) => {
            if !aemu_adb::valid_package_name(package) {
                return Err(PlanError::InvalidPackage);
            }
            ("-f", package.clone())
        }
        InjectTarget::Pid(0) => return Err(PlanError::InvalidPid),
        InjectTarget::Pid(pid) => ("-p", pid.to_string()),
    };
    Ok(script_args(INJECT_RUN_SH, &[version, &id, flag, &value]))
}

/// The reason for one of [`INJECT_RUN_SH`]'s own refusals (the lines it
/// prints before it runs `aemu-fi`); `None` for any other line. Our own
/// text, never device text.
pub fn inject_refusal(line: &str) -> Option<&'static str> {
    match line.trim_end_matches('\r') {
        "error arguments" => Some("The run's arguments were refused"),
        "error root" => Some("The device doesn't give root to Frida"),
        "error script" => Some("The run's script isn't on the device"),
        "error missing" => Some("frida-inject isn't installed on the device"),
        "error pid" => Some("The run's pid file could not be written"),
        _ => None,
    }
}

/// The `adb shell` arguments that stop one run on the device.
pub fn run_stop_args(run: RunId) -> Vec<String> {
    let id = run.0.to_string();
    script_args(RUN_STOP_SH, &[&id])
}

/// The `adb shell` arguments that make a run's pushed script root's 0600.
pub fn run_secure_args(run: RunId) -> Vec<String> {
    let id = run.0.to_string();
    script_args(RUN_SECURE_SH, &[&id])
}

/// The `adb shell` arguments that remove a run's script file only.
pub fn run_unlink_args(run: RunId) -> Vec<String> {
    let id = run.0.to_string();
    script_args(RUN_UNLINK_SH, &[&id])
}

/// Reads [`RUN_SECURE_SH`]'s or [`RUN_UNLINK_SH`]'s output: exactly `ok`,
/// or our own reason (never device text).
pub fn parse_run_file(out: &str) -> Result<(), String> {
    let mut it = lines(out);
    let first = it.next().unwrap_or_default();
    let reason = match first {
        "ok" if it.next().is_none() => return Ok(()),
        "error arguments" => "The script command's arguments were refused",
        "error root" => "The device doesn't give root to Frida",
        "error folder" => "Frida's folder on the device is unusable",
        "error file" => "The run's script on the device is missing or not a plain file",
        "error owner" => "The run's script on the device isn't root's own",
        _ => "The script command printed something unexpected",
    };
    Err(reason.to_owned())
}

/// What [`SERVER_STOP_SH`] or [`RUN_STOP_SH`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopOutcome {
    /// No pid file, or its process had already ended.
    NotRunning,
    /// The pid file names another program: it was left alone, and so was
    /// the pid file (and a run's script). Nothing was stopped, so a later
    /// stop can retry. For a run, the wrapper shell before its `exec` and
    /// `aemu-fi` with this run's script both count as ours, so `Foreign`
    /// means the pid now belongs to someone else (the run ended and the pid
    /// was reused) or the pid file was tampered with.
    Foreign,
    /// Ended after `kill`.
    Stopped,
    /// Still running after 3 s: sent `kill -9`.
    Killed,
}

/// Reads a stop script's output: one outcome line, then `end`; `None` for
/// anything else (a refusal, a cut-short run).
pub fn parse_stop(out: &str) -> Option<StopOutcome> {
    let mut it = lines(out);
    let outcome = match it.next()? {
        "pid none" | "state dead" => StopOutcome::NotRunning,
        "state foreign" => StopOutcome::Foreign,
        "stopped" => StopOutcome::Stopped,
        "killed" => StopOutcome::Killed,
        _ => return None,
    };
    (it.next()? == "end" && it.next().is_none()).then_some(outcome)
}

#[cfg(test)]
#[path = "device_tests.rs"]
mod tests;
