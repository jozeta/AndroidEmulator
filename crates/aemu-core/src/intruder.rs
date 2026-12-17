//! Intruder-lite: a modest number of variations of one request, sent to a
//! server the user owns or may test, through the proxy engine's own sender
//! (`ProxyEngine::send`: the destination policy, the upstream proxy and the
//! engine-wide cap of 8 sends in flight). Results are not recorded as flows.
//!
//! Consent is checked here, not only in the UI: a run starts only when the
//! user confirmed ownership or permission and the confirmed host list is
//! exactly the target's `host:port` ([`check_plan`]). Nothing is kept
//! between runs. Only the Target field names the server
//! ([`parse_target`]); positions (`§…§`) are in the head and the body
//! only, so a payload can never change the destination. A payload placed
//! in the head that holds a line break (or a head that then doesn't parse
//! or validate) is never sent: its row says "invalid header".
//!
//! Rates (decision 13): a ticker at `rate` per second (default 2, at most
//! 10) and `concurrency` sends at once (default 1, at most 4); at most
//! [`MAX_REQUESTS`] requests per run, [`MAX_RUNS`] runs app-wide and one
//! per window; [`ERRORS_IN_A_ROW`] errors in a row stop a run. A window's
//! run ends when it closes, every run at quit.
//!
//! Plans, payloads and results hold the user's and the network's data:
//! their `Debug` shows lengths only, and they are never logged.

use crate::Event;
use crate::repeater::{head_problem, parse_target};
use crate::state::SharedCore;
use aemu_proxy::{
    MAX_EDIT_BODY, Origin, RequestHead, SendError, SendRequest, SendResult, SendTarget,
    parse_request_head, validate_headers,
};
use futures::FutureExt;
use futures::future::BoxFuture;
use std::collections::HashMap;
use std::fmt;
use std::io::Read;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;

/// The position marker: `§original§`.
pub const MARK: char = '§';
/// Positions per plan (head and body together) at most.
pub const MAX_POSITIONS: usize = 20;
/// Payloads per run at most.
pub const MAX_PAYLOADS: usize = 10_000;
/// Requests per run at most.
pub const MAX_REQUESTS: usize = 10_000;
/// The longest payload, in characters.
pub const MAX_PAYLOAD_CHARS: usize = 4096;
/// The largest payload file.
pub const PAYLOAD_FILE_MAX: u64 = 1024 * 1024;
/// Requests per second unless the plan says otherwise.
pub const DEFAULT_RATE: u32 = 2;
/// Requests per second at most.
pub const MAX_RATE: u32 = 10;
/// Sends at once unless the plan says otherwise.
pub const DEFAULT_CONCURRENCY: u32 = 1;
/// Sends at once at most.
pub const MAX_CONCURRENCY: u32 = 4;
/// Runs at once over the app at most.
pub const MAX_RUNS: usize = 2;
/// Errors in a row that stop a run.
pub const ERRORS_IN_A_ROW: u32 = 20;
/// Why a run stopped after [`ERRORS_IN_A_ROW`] errors in a row.
pub const TARGET_STOPPED: &str = "The target stopped answering";
/// Why a run stopped on the user's Stop.
pub const RUN_STOPPED: &str = "Stopped";
/// The first response body bytes a result keeps.
pub const PREVIEW_BYTES: usize = 4096;
/// Why a run stops when its payload file no longer gives the count the
/// user confirmed.
pub const FILE_CHANGED: &str = "The payload file changed; check the count and start again.";
/// Why a run is refused when its list or numbers don't give the count the
/// user confirmed.
pub const COUNT_CHANGED: &str = "The request count changed; check it and start again.";
/// One send's timeout.
const SEND_TIMEOUT: Duration = Duration::from_secs(15);
/// How often a run reports progress at most.
const PROGRESS_EVERY: Duration = Duration::from_millis(200);
/// How long a send waits when the engine's sends are all busy, and how
/// often it tries again before giving up.
const BUSY_WAIT: Duration = Duration::from_millis(250);
const BUSY_TRIES: u32 = 10;
/// How long quit waits for the runs to end.
const QUIT_WAIT: Duration = Duration::from_secs(3);

/// Where the payloads go: Sniper puts each payload in one position at a
/// time (the others keep their original text), Battering ram puts the
/// same payload in every position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Attack {
    #[default]
    Sniper,
    BatteringRam,
}

/// The payloads: a list (at most [`MAX_PAYLOADS`]), the numbers `from`,
/// `from + step`, … up to `to`, or a text file (at most
/// [`PAYLOAD_FILE_MAX`], one payload per line, blank lines skipped).
#[derive(Clone, PartialEq, Eq)]
pub enum Payloads {
    List(Vec<String>),
    Numbers { from: i64, to: i64, step: i64 },
    File(PathBuf),
}

/// Counts and lengths only.
impl fmt::Debug for Payloads {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Payloads::List(l) => write!(f, "List(<{} payloads>)", l.len()),
            Payloads::Numbers { from, to, step } => {
                write!(f, "Numbers({from}..={to} step {step})")
            }
            Payloads::File(p) => write!(f, "File(<{} bytes path>)", p.as_os_str().len()),
        }
    }
}

/// One run: the Target field (`http(s)://host[:port]`), the head and body
/// with their `§…§` positions, the attack, the payloads, the rate per
/// second and the sends at once (both clamped to their caps).
#[derive(Clone, PartialEq, Eq)]
pub struct IntruderPlan {
    pub target: String,
    pub head: String,
    pub body: String,
    pub attack: Attack,
    pub payloads: Payloads,
    pub rate: u32,
    pub concurrency: u32,
}

/// Lengths only.
impl fmt::Debug for IntruderPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntruderPlan")
            .field("target", &format_args!("<{} bytes>", self.target.len()))
            .field("head", &format_args!("<{} bytes>", self.head.len()))
            .field("body", &format_args!("<{} bytes>", self.body.len()))
            .field("attack", &self.attack)
            .field("payloads", &self.payloads)
            .field("rate", &self.rate)
            .field("concurrency", &self.concurrency)
            .finish()
    }
}

/// What the user confirmed for this run: the hosts named in the dialog
/// (`host:port`, an IPv6 address in brackets), the request count it named
/// (for a payload file, the count of [`count_payload_file`]) and the "I
/// own this system or have permission to test it" box.
#[derive(Clone, PartialEq, Eq)]
pub struct IntruderConsent {
    pub hosts: Vec<String>,
    pub owner_confirmed: bool,
    pub expected_requests: usize,
}

/// The number of hosts only.
impl fmt::Debug for IntruderConsent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntruderConsent")
            .field("hosts", &format_args!("<{} hosts>", self.hosts.len()))
            .field("owner_confirmed", &self.owner_confirmed)
            .field("expected_requests", &self.expected_requests)
            .finish()
    }
}

/// One request's result: its number in the run, the payload, the status,
/// the whole body's length, the time taken, an error (no status then), the
/// body's SHA-256 (when the whole body fit in the preview) and the first
/// [`PREVIEW_BYTES`] of the body. Network data, untrusted.
#[derive(Clone, PartialEq, Eq)]
pub struct ResultRow {
    pub n: usize,
    pub payload: String,
    pub status: Option<u16>,
    pub len: u64,
    pub ms: u64,
    pub error: Option<String>,
    pub sha256: Option<String>,
    pub preview: Vec<u8>,
}

/// Lengths only.
impl fmt::Debug for ResultRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResultRow")
            .field("n", &self.n)
            .field("payload", &format_args!("<{} bytes>", self.payload.len()))
            .field("status", &self.status)
            .field("len", &self.len)
            .field("ms", &self.ms)
            .field("error", &self.error.as_ref().map(String::len))
            .field("sha256", &self.sha256.is_some())
            .field("preview", &format_args!("<{} bytes>", self.preview.len()))
            .finish()
    }
}

/// A payload file's path. Its `Debug` shows the length only (a file name
/// can say what is tested).
#[derive(Clone, PartialEq, Eq)]
pub struct PayloadFile(pub PathBuf);

impl fmt::Debug for PayloadFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes path>", self.0.as_os_str().len())
    }
}

/// An Intruder command (`Command::Intruder`); `window` is the device
/// window's AVD id. A start is answered with `Event::IntruderProgress`
/// events (a refused one with a single `done` event of run 0 saying why);
/// a stop ends the window's run with a last event saying "Stopped"; a
/// count is answered with `Event::IntruderFileCounted`.
#[derive(Debug, Clone)]
pub enum IntruderCommand {
    Start {
        window: String,
        plan: IntruderPlan,
        consent: IntruderConsent,
    },
    Stop {
        window: String,
    },
    /// Counts the payloads of a file (the run's checks and line rules), so
    /// the consent dialog can name the exact request count.
    CountFile {
        window: String,
        path: PayloadFile,
    },
}

/// The content ranges (bytes, without the markers) of `text`'s `§…§`
/// positions, or why the markers don't pair up.
pub fn positions(text: &str) -> Result<Vec<Range<usize>>, String> {
    let marks: Vec<usize> = text.match_indices(MARK).map(|(i, _)| i).collect();
    if !marks.len().is_multiple_of(2) {
        return Err(format!(
            "A {MARK} has no partner: put one {MARK} before and one after each position"
        ));
    }
    if marks.len() / 2 > MAX_POSITIONS {
        return Err(format!("At most {MAX_POSITIONS} positions are allowed"));
    }
    let width = MARK.len_utf8();
    let (pairs, _) = marks.as_chunks::<2>();
    Ok(pairs
        .iter()
        .map(|[open, close]| open + width..*close)
        .collect())
}

/// The positions of the head and of the body (0 when they don't pair).
fn position_counts(head: &str, body: &str) -> (usize, usize) {
    let count = |t: &str| positions(t).map_or(0, |p| p.len());
    (count(head), count(body))
}

/// The requests a run of `plan` with `payload_count` payloads sends:
/// positions × payloads for Sniper, payloads for Battering ram.
pub fn request_count(plan: &IntruderPlan, payload_count: usize) -> usize {
    match plan.attack {
        Attack::Sniper => {
            let (h, b) = position_counts(&plan.head, &plan.body);
            (h + b).saturating_mul(payload_count)
        }
        Attack::BatteringRam => payload_count,
    }
}

/// The head and body with their markers removed: `payload` in position
/// `n` (counted over the head, then the body) for Sniper, in every
/// position for Battering ram; other positions keep their original text.
pub fn expand(head: &str, body: &str, attack: Attack, payload: &str, n: usize) -> (String, String) {
    let (in_head, _) = position_counts(head, body);
    (
        fill(head, attack, payload, n, 0),
        fill(body, attack, payload, n, in_head),
    )
}

/// `text` with its positions filled (`first`: the number of its first
/// position). Text whose markers don't pair is returned as it is.
fn fill(text: &str, attack: Attack, payload: &str, n: usize, first: usize) -> String {
    let Ok(ps) = positions(text) else {
        return text.to_owned();
    };
    let width = MARK.len_utf8();
    let mut out = String::with_capacity(text.len() + payload.len());
    let mut at = 0;
    for (i, r) in ps.iter().enumerate() {
        out.push_str(text.get(at..r.start - width).unwrap_or_default());
        let here = attack == Attack::BatteringRam || first + i == n;
        out.push_str(if here {
            payload
        } else {
            text.get(r.clone()).unwrap_or_default()
        });
        at = r.end + width;
    }
    out.push_str(text.get(at..).unwrap_or_default());
    out
}

/// The `host:port` a run is confirmed for (an IPv6 address in brackets).
pub fn host_port(t: &SendTarget) -> String {
    if t.host.contains(':') {
        format!("[{}]:{}", t.host, t.port)
    } else {
        format!("{}:{}", t.host, t.port)
    }
}

/// Requests per second, 1 to [`MAX_RATE`].
pub fn clamp_rate(rate: u32) -> u32 {
    rate.clamp(1, MAX_RATE)
}

/// Sends at once, 1 to [`MAX_CONCURRENCY`].
pub fn clamp_concurrency(concurrency: u32) -> u32 {
    concurrency.clamp(1, MAX_CONCURRENCY)
}

/// Checks a run before it starts: the target (no positions in it), the
/// user's consent (confirmed, for exactly the target's `host:port`), the
/// positions (1 to [`MAX_POSITIONS`]), the request with its original
/// values, and (for a list or numbers) the payloads and the request
/// count. A payload file is checked when the run reads it.
pub fn check_plan(plan: &IntruderPlan, consent: &IntruderConsent) -> Result<SendTarget, String> {
    if plan.target.contains(MARK) {
        return Err(format!(
            "Positions ({MARK}…{MARK}) go in the head or the body, never in the Target field"
        ));
    }
    let target = parse_target(&plan.target)?;
    let hp = host_port(&target);
    if !consent.owner_confirmed {
        return Err(format!(
            "Confirm that you own {hp} or have permission to test it"
        ));
    }
    let confirmed =
        matches!(consent.hosts.as_slice(), [only] if only.trim().eq_ignore_ascii_case(&hp));
    if !confirmed {
        return Err(format!(
            "The confirmed host isn't the target {hp}; start the run again and confirm it"
        ));
    }
    let in_head = positions(&plan.head)
        .map_err(|e| format!("Head: {e}"))?
        .len();
    let in_body = positions(&plan.body)
        .map_err(|e| format!("Body: {e}"))?
        .len();
    match in_head + in_body {
        0 => {
            return Err(format!(
                "Mark at least one position with {MARK}…{MARK} in the head or the body"
            ));
        }
        n if n > MAX_POSITIONS => {
            return Err(format!("At most {MAX_POSITIONS} positions are allowed"));
        }
        _ => {}
    }
    // The request with every position at its original text must be one
    // that can be sent.
    let (head, body) = expand(&plan.head, &plan.body, Attack::Sniper, "", usize::MAX);
    checked_head(&head).map_err(|e| format!("The request: {e}"))?;
    if body.len() > MAX_EDIT_BODY {
        return Err("The body is larger than 1 MiB".into());
    }
    let known = match &plan.payloads {
        Payloads::List(list) => Some(check_list(list)?),
        Payloads::Numbers { from, to, step } => Some(numbers_count(*from, *to, *step)?),
        Payloads::File(_) => None,
    };
    if let Some(count) = known
        && check_count(plan, count)? != consent.expected_requests
    {
        return Err(COUNT_CHANGED.into());
    }
    Ok(target)
}

/// The payloads in file `path`, read and checked as a run reads it
/// (blocking).
pub fn count_payload_file(path: &Path) -> Result<usize, String> {
    read_payload_file(path).map(|l| l.len())
}

/// The run's request count, or why it is too many.
fn check_count(plan: &IntruderPlan, payload_count: usize) -> Result<usize, String> {
    let n = request_count(plan, payload_count);
    if n > MAX_REQUESTS {
        return Err(format!(
            "The run would send {n} requests; at most 10 000 are allowed"
        ));
    }
    if n == 0 {
        return Err("The run would send no request".into());
    }
    Ok(n)
}

/// The number of payloads in `list`, or why it can't be used.
fn check_list(list: &[String]) -> Result<usize, String> {
    if list.is_empty() {
        return Err("Add at least one payload".into());
    }
    if list.len() > MAX_PAYLOADS {
        return Err(format!(
            "That's {} payloads; at most 10 000 are allowed",
            list.len()
        ));
    }
    if let Some(i) = list
        .iter()
        .position(|p| p.chars().count() > MAX_PAYLOAD_CHARS)
    {
        return Err(format!(
            "Payload {} is longer than {MAX_PAYLOAD_CHARS} characters",
            i + 1
        ));
    }
    Ok(list.len())
}

/// How many numbers `from` to `to` by `step` are, or why there are none
/// or too many.
fn numbers_count(from: i64, to: i64, step: i64) -> Result<usize, String> {
    if step == 0 {
        return Err("The step can't be 0".into());
    }
    let (f, t, s) = (i128::from(from), i128::from(to), i128::from(step));
    if (s > 0 && f > t) || (s < 0 && f < t) {
        return Err(format!("With step {step} the numbers never reach {to}"));
    }
    let count = (t - f) / s + 1;
    if count > MAX_PAYLOADS as i128 {
        return Err(format!(
            "That's {count} numbers; at most 10 000 payloads are allowed"
        ));
    }
    usize::try_from(count).map_err(|_| "Too many numbers".to_string())
}

/// The payloads of `payloads`, checked (blocking: a file is read).
pub fn load_payloads(payloads: &Payloads) -> Result<Vec<String>, String> {
    match payloads {
        Payloads::List(list) => {
            check_list(list)?;
            Ok(list.clone())
        }
        Payloads::Numbers { from, to, step } => {
            let count = numbers_count(*from, *to, *step)?;
            let (f, s) = (i128::from(*from), i128::from(*step));
            Ok((0..count)
                .map(|i| (f + i as i128 * s).to_string())
                .collect())
        }
        Payloads::File(path) => read_payload_file(path),
    }
}

/// A payload file: a regular file of at most [`PAYLOAD_FILE_MAX`] (checked
/// before reading, and the read is capped), lossy UTF-8, one payload per
/// line (`\n` or `\r\n`), blank lines skipped. A FIFO or device is
/// refused before it is opened (opening a FIFO would wait for a writer),
/// and on Unix the open doesn't block either; the handle is checked again.
fn read_payload_file(path: &Path) -> Result<Vec<String>, String> {
    let too_big = || "The payload file is larger than 1 MiB".to_string();
    let not_regular = || "The payload file isn't a regular file".to_string();
    let before =
        std::fs::metadata(path).map_err(|e| format!("Couldn't open the payload file: {e}"))?;
    if !before.is_file() {
        return Err(not_regular());
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|e| format!("Couldn't open the payload file: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Couldn't read the payload file: {e}"))?;
    if !meta.is_file() {
        return Err(not_regular());
    }
    if meta.len() > PAYLOAD_FILE_MAX {
        return Err(too_big());
    }
    let mut bytes = Vec::new();
    file.take(PAYLOAD_FILE_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Couldn't read the payload file: {e}"))?;
    if bytes.len() as u64 > PAYLOAD_FILE_MAX {
        return Err(too_big());
    }
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<String> = text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    if lines.is_empty() {
        return Err("The payload file has no payloads".into());
    }
    check_list(&lines)?;
    Ok(lines)
}

/// A head that can be sent from here: it parses (origin form only),
/// isn't CONNECT, and its headers validate.
fn checked_head(text: &str) -> Result<RequestHead, String> {
    let head = parse_request_head(text).map_err(|e| head_problem(&e))?;
    if head.method.eq_ignore_ascii_case("CONNECT") {
        return Err("Line 1: CONNECT can't be sent from here".into());
    }
    validate_headers(&head.headers).map_err(|e| e.to_string())?;
    Ok(head)
}

/// The anomaly score of each row (decision 14): a status unlike the most
/// common one +2, a length off the median by more than max(10 %, 64
/// bytes) +1, a time over 3× the median +1, an error +1. The most common
/// status and the medians are taken over the rows with a status.
pub fn anomaly_scores(rows: &[ResultRow]) -> Vec<u8> {
    let answered: Vec<&ResultRow> = rows.iter().filter(|r| r.status.is_some()).collect();
    let mut counts: HashMap<u16, usize> = HashMap::new();
    for r in &answered {
        if let Some(s) = r.status {
            *counts.entry(s).or_default() += 1;
        }
    }
    // Ties go to the lowest status, so scores don't depend on row order.
    let common = counts
        .iter()
        .max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0)))
        .map(|(s, _)| *s);
    let len_median = median(answered.iter().map(|r| r.len).collect());
    let ms_median = median(answered.iter().map(|r| r.ms).collect());
    rows.iter()
        .map(|r| {
            let mut score = 0u8;
            if let (Some(s), Some(c)) = (r.status, common)
                && s != c
            {
                score += 2;
            }
            if r.status.is_some() {
                if let Some(m) = len_median {
                    let allowed = (m / 10).max(64);
                    if r.len.abs_diff(m) > allowed {
                        score += 1;
                    }
                }
                if let Some(m) = ms_median
                    && r.ms > m.max(1).saturating_mul(3)
                {
                    score += 1;
                }
            }
            if r.error.is_some() {
                score += 1;
            }
            score
        })
        .collect()
}

/// The median (the mean of the middle two for an even count).
fn median(mut values: Vec<u64>) -> Option<u64> {
    values.sort_unstable();
    let mid = values.len() / 2;
    match values.len() {
        0 => None,
        n if n % 2 == 1 => values.get(mid).copied(),
        _ => {
            let a = values.get(mid - 1).copied()?;
            let b = values.get(mid).copied()?;
            Some(a / 2 + b / 2 + (a % 2 + b % 2) / 2)
        }
    }
}

// --- Runs ---

/// Sends one request (the engine's `send`; tests use fakes).
pub(crate) type SendFn =
    Arc<dyn Fn(SendRequest) -> BoxFuture<'static, Result<SendResult, SendError>> + Send + Sync>;
/// Gives an event to the UI.
pub(crate) type Emit = Arc<dyn Fn(Event) + Send + Sync>;

/// A row's kind for the errors-in-a-row count.
#[derive(Clone, PartialEq, Eq)]
enum Outcome {
    /// The server answered (any status).
    Answered,
    /// The destination policy refused the target: every later request
    /// would be refused too, so the run stops at once with this reason.
    Refused(String),
    /// The target failed (no connection, timeout).
    TargetError,
    /// Not the target's doing (busy, invalid).
    Other,
}

/// What a run does: the checked target and the plan.
struct Job {
    window: String,
    run: u64,
    target: SendTarget,
    plan: IntruderPlan,
    /// The request count the user confirmed.
    expected: usize,
    send: SendFn,
    emit: Emit,
    stop: CancellationToken,
}

impl Job {
    fn progress(
        &self,
        rows: Vec<ResultRow>,
        sent: usize,
        total: usize,
        done: bool,
        stopped: Option<String>,
    ) {
        (self.emit)(Event::IntruderProgress {
            window: self.window.clone(),
            run: self.run,
            rows,
            sent,
            total,
            done,
            stopped,
        });
    }

    /// Request `n` of the run, or its row when it can't be sent.
    fn request(
        &self,
        payloads: &[String],
        in_head: usize,
        n: usize,
    ) -> Result<(String, SendRequest), Box<ResultRow>> {
        let count = payloads.len().max(1);
        let (position, index) = match self.plan.attack {
            Attack::Sniper => (n / count, n % count),
            Attack::BatteringRam => (0, n),
        };
        let payload = payloads.get(index).cloned().unwrap_or_default();
        let not_sent = |why: String| {
            Box::new(ResultRow {
                n,
                payload: payload.clone(),
                status: None,
                len: 0,
                ms: 0,
                error: Some(why),
                sha256: None,
                preview: Vec::new(),
            })
        };
        let attack = self.plan.attack;
        let (head, body) = expand(&self.plan.head, &self.plan.body, attack, &payload, position);
        let payload_in_head = in_head > 0 && (attack == Attack::BatteringRam || position < in_head);
        if payload_in_head && payload.chars().any(char::is_control) {
            return Err(not_sent(
                "Not sent: invalid header (a payload in the head can't hold a line break, tab or other control character)"
                    .into(),
            ));
        }
        let head =
            checked_head(&head).map_err(|e| not_sent(format!("Not sent: invalid header ({e})")))?;
        if body.len() > MAX_EDIT_BODY {
            return Err(not_sent("Not sent: the body is larger than 1 MiB".into()));
        }
        let req = SendRequest {
            device: self.window.clone(),
            origin: Origin::Intruder,
            target: self.target.clone(),
            head,
            body: body.into_bytes(),
            update_length: true,
            timeout: SEND_TIMEOUT,
            record: false,
            keep_body: PREVIEW_BYTES,
        };
        Ok((payload, req))
    }

    /// Runs the plan; the last progress (rows not yet given, the count,
    /// why it stopped) for the caller to give after the run is forgotten.
    async fn run(&self) -> (Vec<ResultRow>, usize, usize, Option<String>) {
        // A list is used as it is (no copy); numbers and a file are made.
        let payloads: Result<std::borrow::Cow<'_, [String]>, String> = match &self.plan.payloads {
            Payloads::List(list) => check_list(list).map(|_| list.as_slice().into()),
            Payloads::File(_) => {
                let p = self.plan.payloads.clone();
                let load = tokio::task::spawn_blocking(move || load_payloads(&p));
                tokio::select! {
                    () = self.stop.cancelled() => return (Vec::new(), 0, 0, Some(RUN_STOPPED.into())),
                    r = load => r.unwrap_or_else(|e| Err(e.to_string())).map(Into::into),
                }
            }
            other => load_payloads(other).map(Into::into),
        };
        let payloads = match payloads {
            Ok(p) => p,
            Err(why) => return (Vec::new(), 0, 0, Some(why)),
        };
        let total = match check_count(&self.plan, payloads.len()) {
            Ok(n) => n,
            Err(why) => return (Vec::new(), 0, 0, Some(why)),
        };
        // A file read now must give what the dialog named.
        if total != self.expected {
            let why = match self.plan.payloads {
                Payloads::File(_) => FILE_CHANGED,
                _ => COUNT_CHANGED,
            };
            return (Vec::new(), 0, total, Some(why.into()));
        }
        let (in_head, _) = position_counts(&self.plan.head, &self.plan.body);
        let rate = clamp_rate(self.plan.rate);
        let concurrency = clamp_concurrency(self.plan.concurrency) as usize;
        let period = Duration::from_nanos(1_000_000_000_u64.div_ceil(u64::from(rate)));
        let mut ticker = tokio::time::interval(period);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut flush =
            tokio::time::interval_at(tokio::time::Instant::now() + PROGRESS_EVERY, PROGRESS_EVERY);
        flush.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let slots = Arc::new(Semaphore::new(concurrency));
        let mut tasks: JoinSet<(ResultRow, Outcome)> = JoinSet::new();
        let mut rows = Vec::new();
        let (mut sent, mut next, mut errors) = (0usize, 0usize, 0u32);
        let mut pending: Option<(usize, String, SendRequest)> = None;
        let mut stopped = None;
        self.progress(Vec::new(), 0, total, false, None);
        loop {
            // Requests that can't be sent are counted at once.
            while pending.is_none() && next < total {
                match self.request(&payloads, in_head, next) {
                    Ok((payload, req)) => pending = Some((next, payload, req)),
                    Err(row) => {
                        rows.push(*row);
                        sent += 1;
                    }
                }
                next += 1;
            }
            if pending.is_none() && tasks.is_empty() {
                break;
            }
            tokio::select! {
                biased;
                () = self.stop.cancelled() => {
                    stopped = Some(RUN_STOPPED.to_string());
                    break;
                }
                Some(joined) = tasks.join_next(), if !tasks.is_empty() => {
                    let Ok((row, outcome)) = joined else { continue };
                    sent += 1;
                    rows.push(row);
                    match outcome {
                        Outcome::Answered => errors = 0,
                        Outcome::TargetError => errors += 1,
                        Outcome::Other => {}
                        Outcome::Refused(why) => {
                            stopped = Some(why);
                            break;
                        }
                    }
                    if errors >= ERRORS_IN_A_ROW {
                        stopped = Some(TARGET_STOPPED.to_string());
                        break;
                    }
                }
                slot = async {
                    let slot = Arc::clone(&slots).acquire_owned().await;
                    ticker.tick().await;
                    slot
                }, if pending.is_some() => {
                    let Ok(slot) = slot else { break };
                    let Some((n, payload, req)) = pending.take() else { continue };
                    let send = Arc::clone(&self.send);
                    tasks.spawn(async move {
                        let _slot = slot;
                        send_one(&send, req, n, payload).await
                    });
                }
                _ = flush.tick() => {
                    if !rows.is_empty() {
                        self.progress(std::mem::take(&mut rows), sent, total, false, None);
                    }
                }
            }
        }
        // Sends still in flight end here (stopped runs).
        tasks.abort_all();
        (rows, sent, total, stopped)
    }
}

/// Sends `req` (trying again a few times while the engine is busy) and
/// makes its row.
async fn send_one(
    send: &SendFn,
    req: SendRequest,
    n: usize,
    payload: String,
) -> (ResultRow, Outcome) {
    let started = tokio::time::Instant::now();
    let mut tries = 0;
    let result = loop {
        match send(req.clone()).await {
            Err(SendError::Busy) if tries < BUSY_TRIES => {
                tries += 1;
                tokio::time::sleep(BUSY_WAIT).await;
            }
            r => break r,
        }
    };
    match result {
        Ok(r) => {
            let mut preview = r.body;
            preview.truncate(PREVIEW_BYTES);
            let row = ResultRow {
                n,
                payload,
                status: Some(r.status),
                len: r.body_len,
                ms: u64::try_from(r.elapsed.as_millis()).unwrap_or(u64::MAX),
                error: None,
                sha256: r.sha256,
                preview,
            };
            (row, Outcome::Answered)
        }
        Err(e) => {
            let outcome = match &e {
                SendError::Refused(why) => Outcome::Refused(why.clone()),
                SendError::Failed(_) | SendError::Timeout => Outcome::TargetError,
                SendError::Busy | SendError::Invalid(_) => Outcome::Other,
            };
            let row = ResultRow {
                n,
                payload,
                status: None,
                len: 0,
                ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                error: Some(e.to_string()),
                sha256: None,
                preview: Vec::new(),
            };
            (row, outcome)
        }
    }
}

/// A window's run.
struct Entry {
    run: u64,
    stop: CancellationToken,
    task: JoinHandle<()>,
}

/// Every window's run.
#[derive(Default)]
pub(crate) struct Intruders {
    map: Mutex<HashMap<String, Entry>>,
    /// Runs stopped or closed whose task may still be ending.
    retired: Mutex<Vec<JoinHandle<()>>>,
    runs: AtomicU64,
    running: Arc<AtomicUsize>,
    /// Quit has begun: no new run.
    closed: AtomicBool,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Counts a run task while it lives.
struct Running(Arc<AtomicUsize>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Intruders {
    /// Starts window `window`'s run of `plan` (checked with `consent`
    /// first; `send` sends, `emit` gets its progress), or says why it
    /// can't start. Returns the run's number. Needs a tokio runtime.
    pub(crate) fn start(
        self: &Arc<Self>,
        window: &str,
        plan: IntruderPlan,
        consent: &IntruderConsent,
        send: SendFn,
        emit: Emit,
    ) -> Result<u64, String> {
        let target = check_plan(&plan, consent)?;
        // Checked under the lock: quit drains the map under it after
        // setting `closed`, so no run starts after the drain.
        let mut map = lock(&self.map);
        if self.closed.load(Ordering::SeqCst) {
            return Err("The app is closing".into());
        }
        if map.contains_key(window) {
            return Err("An attack is running in this window already; stop it first".into());
        }
        if map.len() >= MAX_RUNS {
            return Err(format!(
                "At most {MAX_RUNS} attacks run at once; stop one first"
            ));
        }
        let run = self.runs.fetch_add(1, Ordering::SeqCst) + 1;
        let stop = CancellationToken::new();
        let job = Job {
            window: window.to_owned(),
            run,
            target,
            plan,
            expected: consent.expected_requests,
            send,
            emit,
            stop: stop.clone(),
        };
        let me = Arc::downgrade(self);
        self.running.fetch_add(1, Ordering::SeqCst);
        let running = Running(Arc::clone(&self.running));
        let task = tokio::spawn(async move {
            let _running = running;
            let (rows, sent, total, stopped) = job.run().await;
            // Forgotten first, so a new run may start once this one says
            // it is done.
            if let Some(me) = me.upgrade() {
                me.forget(&job.window, job.run);
            }
            job.progress(rows, sent, total, true, stopped);
        });
        map.insert(window.to_owned(), Entry { run, stop, task });
        Ok(run)
    }

    /// Run `run` of `window` ended by itself.
    fn forget(&self, window: &str, run: u64) {
        let mut map = lock(&self.map);
        if map.get(window).is_some_and(|e| e.run == run) {
            map.remove(window);
        }
    }

    fn retire(&self, task: JoinHandle<()>) {
        let mut retired = lock(&self.retired);
        retired.retain(|t| !t.is_finished());
        retired.push(task);
    }

    /// The user's Stop: the window's run ends, saying "Stopped".
    pub(crate) fn stop(&self, window: &str) {
        let entry = lock(&self.map).remove(window);
        if let Some(e) = entry {
            e.stop.cancel();
            self.retire(e.task);
        }
    }

    /// Window `window` closed: its run ends without a word.
    pub(crate) fn close(&self, window: &str) {
        let entry = lock(&self.map).remove(window);
        if let Some(e) = entry {
            e.stop.cancel();
            e.task.abort();
            self.retire(e.task);
        }
    }

    /// Quit: every run ends (waited for, at most [`QUIT_WAIT`]) and no new
    /// one starts.
    pub(crate) async fn quit(&self) {
        let entries: Vec<Entry> = {
            let mut map = lock(&self.map);
            self.closed.store(true, Ordering::SeqCst);
            map.drain().map(|(_, e)| e).collect()
        };
        let mut tasks: Vec<JoinHandle<()>> = std::mem::take(&mut *lock(&self.retired));
        for e in entries {
            e.stop.cancel();
            tasks.push(e.task);
        }
        for t in &tasks {
            t.abort();
        }
        if tokio::time::timeout(QUIT_WAIT, futures::future::join_all(tasks))
            .await
            .is_err()
        {
            tracing::warn!("an Intruder run took too long to end");
        }
    }

    /// Run tasks still running (also ones ending).
    #[cfg(test)]
    pub(crate) fn running(&self) -> usize {
        self.running.load(Ordering::SeqCst)
    }
}

/// Handles an Intruder command.
pub(crate) fn handle(core: &SharedCore, cmd: IntruderCommand) {
    match cmd {
        IntruderCommand::Start {
            window,
            plan,
            consent,
        } => {
            let weak = Arc::downgrade(core);
            let emit: Emit = Arc::new(move |event| {
                if let Some(core) = weak.upgrade() {
                    core.emit(event);
                }
            });
            let weak = Arc::downgrade(core);
            let send: SendFn = Arc::new(move |req| match weak.upgrade() {
                Some(core) => {
                    let fut = core.proxy.send(req);
                    drop(core);
                    fut.boxed()
                }
                None => futures::future::ready(Err(SendError::Failed("The app is closing".into())))
                    .boxed(),
            });
            let runs = Arc::clone(&core.proxy.intruders);
            if let Err(why) = runs.start(&window, plan, &consent, send, Arc::clone(&emit)) {
                emit(Event::IntruderProgress {
                    window,
                    run: 0,
                    rows: Vec::new(),
                    sent: 0,
                    total: 0,
                    done: true,
                    stopped: Some(why),
                });
            }
        }
        IntruderCommand::Stop { window } => core.proxy.intruders.stop(&window),
        IntruderCommand::CountFile { window, path } => {
            let weak = Arc::downgrade(core);
            tokio::spawn(async move {
                let p = path.0.clone();
                let result = tokio::task::spawn_blocking(move || count_payload_file(&p))
                    .await
                    .unwrap_or_else(|e| Err(e.to_string()));
                if let Some(core) = weak.upgrade() {
                    core.emit(Event::IntruderFileCounted {
                        window,
                        path,
                        result,
                    });
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Command;
    use aemu_proxy::{Protocol, ResponseHead};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    const TARGET: &str = "https://api.test:8443";
    const HOST_PORT: &str = "api.test:8443";

    fn plan(head: &str, body: &str, attack: Attack, payloads: Payloads) -> IntruderPlan {
        IntruderPlan {
            target: TARGET.into(),
            head: head.into(),
            body: body.into(),
            attack,
            payloads,
            rate: DEFAULT_RATE,
            concurrency: DEFAULT_CONCURRENCY,
        }
    }

    fn list(items: &[&str]) -> Payloads {
        Payloads::List(items.iter().map(|s| (*s).to_owned()).collect())
    }

    fn many(n: usize) -> Payloads {
        Payloads::List((0..n).map(|i| i.to_string()).collect())
    }

    fn consent(hosts: &[&str]) -> IntruderConsent {
        IntruderConsent {
            hosts: hosts.iter().map(|s| (*s).to_owned()).collect(),
            owner_confirmed: true,
            expected_requests: 0,
        }
    }

    /// The consent for `p` as the dialog would give it: the hosts and the
    /// request count the plan makes now (0 when it can't be made).
    fn consent_for(p: &IntruderPlan, hosts: &[&str]) -> IntruderConsent {
        let expected = load_payloads(&p.payloads).map_or(0, |l| request_count(p, l.len()));
        IntruderConsent {
            expected_requests: expected,
            ..consent(hosts)
        }
    }

    const HEAD: &str = "GET /§a§?x=§b§ HTTP/1.1\r\nHost: api.test\r\n";

    // --- Positions, counts and expansion ---

    #[test]
    fn positions_pair_markers_and_refuse_odd_counts() {
        let text = "a§b§c§§d";
        let ps = positions(text).expect("paired");
        assert_eq!(ps.len(), 2);
        assert_eq!(text.get(ps[0].clone()), Some("b"));
        assert_eq!(text.get(ps[1].clone()), Some(""));
        assert_eq!(positions("no markers").unwrap(), Vec::<Range<usize>>::new());
        let why = positions("a§b").unwrap_err();
        assert!(why.contains('§'), "{why}");
        assert!(positions("§a§§b").is_err());
        // At most MAX_POSITIONS.
        assert!(positions(&"§x§".repeat(MAX_POSITIONS)).is_ok());
        let why = positions(&"§x§".repeat(MAX_POSITIONS + 1)).unwrap_err();
        assert!(why.contains("20"), "{why}");
    }

    #[test]
    fn positions_in_the_target_are_impossible() {
        let mut p = plan(HEAD, "", Attack::Sniper, list(&["1"]));
        p.target = "https://§api.test§:8443".into();
        let why = check_plan(&p, &consent_for(&p, &[HOST_PORT])).unwrap_err();
        assert!(why.contains("Target"), "{why}");
        // A plan without any position is refused too.
        let p = plan("GET / HTTP/1.1\r\n", "", Attack::Sniper, list(&["1"]));
        let why = check_plan(&p, &consent_for(&p, &[HOST_PORT])).unwrap_err();
        assert!(why.contains("position"), "{why}");
        // Head and body positions together at most MAX_POSITIONS.
        let p = plan(
            &format!("GET /{} HTTP/1.1\r\n", "§x§".repeat(10)),
            &"§y§".repeat(11),
            Attack::Sniper,
            list(&["1"]),
        );
        assert!(check_plan(&p, &consent_for(&p, &[HOST_PORT])).is_err());
    }

    #[test]
    fn sniper_count_is_positions_times_payloads() {
        let p = plan(HEAD, "id=§c§", Attack::Sniper, list(&["1", "2", "3", "4"]));
        assert_eq!(request_count(&p, 4), 12);
        assert!(check_plan(&p, &consent_for(&p, &[HOST_PORT])).is_ok());
    }

    #[test]
    fn battering_ram_count_is_payloads() {
        let p = plan(
            HEAD,
            "id=§c§",
            Attack::BatteringRam,
            list(&["1", "2", "3", "4"]),
        );
        assert_eq!(request_count(&p, 4), 4);
    }

    #[test]
    fn expand_sniper_keeps_other_positions_original() {
        let body = "id=§c§";
        let (h, b) = expand(HEAD, body, Attack::Sniper, "P", 0);
        assert_eq!(h, "GET /P?x=b HTTP/1.1\r\nHost: api.test\r\n");
        assert_eq!(b, "id=c");
        let (h, b) = expand(HEAD, body, Attack::Sniper, "P", 1);
        assert_eq!(h, "GET /a?x=P HTTP/1.1\r\nHost: api.test\r\n");
        assert_eq!(b, "id=c");
        let (h, b) = expand(HEAD, body, Attack::Sniper, "P", 2);
        assert_eq!(h, "GET /a?x=b HTTP/1.1\r\nHost: api.test\r\n");
        assert_eq!(b, "id=P");
        let (h, b) = expand(HEAD, body, Attack::BatteringRam, "P", 0);
        assert_eq!(h, "GET /P?x=P HTTP/1.1\r\nHost: api.test\r\n");
        assert_eq!(b, "id=P");
        // Non-ASCII around the markers stays whole.
        let (h, _) = expand("GET /ä§ö§ü HTTP/1.1\r\n", "", Attack::Sniper, "é", 0);
        assert_eq!(h, "GET /äéü HTTP/1.1\r\n");
    }

    // --- Consent and plan checks ---

    #[test]
    fn plan_with_an_unconfirmed_host_is_refused() {
        let p = plan(HEAD, "", Attack::Sniper, list(&["1"]));
        for hosts in [
            &[][..],
            &["evil.test:8443"][..],
            &["api.test:443"][..],
            &["api.test"][..],
            &[HOST_PORT, "evil.test:1"][..],
            &[HOST_PORT, HOST_PORT][..],
        ] {
            let why = check_plan(&p, &consent_for(&p, hosts)).unwrap_err();
            assert!(why.contains(HOST_PORT), "{hosts:?}: {why}");
        }
        let t = check_plan(&p, &consent_for(&p, &[HOST_PORT])).expect("confirmed");
        assert_eq!(t.host, "api.test");
        assert_eq!(t.port, 8443);
        assert_eq!(host_port(&t), HOST_PORT);
        // IPv6 targets are named with brackets.
        let mut p6 = p.clone();
        p6.target = "http://[::1]:8080".into();
        assert!(check_plan(&p6, &consent_for(&p6, &["[::1]:8080"])).is_ok());
        assert!(check_plan(&p6, &consent_for(&p6, &["::1:8080"])).is_err());
        // The core refuses the run itself, before anything is sent.
        let reps: Arc<Intruders> = Arc::default();
        let (send, sends) = counting_sender(ok_answer);
        let (emit, _events) = collector();
        let why = reps
            .start(
                "w",
                p.clone(),
                &consent_for(&p, &["evil.test:8443"]),
                send,
                emit,
            )
            .unwrap_err();
        assert!(why.contains(HOST_PORT), "{why}");
        assert_eq!(sends.load(Ordering::SeqCst), 0);
        assert_eq!(reps.running(), 0);
    }

    #[test]
    fn plan_without_owner_confirmation_is_refused() {
        let p = plan(HEAD, "", Attack::Sniper, list(&["1"]));
        let c = IntruderConsent {
            hosts: vec![HOST_PORT.into()],
            owner_confirmed: false,
            expected_requests: 1,
        };
        let why = check_plan(&p, &c).unwrap_err();
        assert!(why.contains("permission"), "{why}");
    }

    #[test]
    fn numbers_with_zero_step_is_refused() {
        let p = plan(
            HEAD,
            "",
            Attack::Sniper,
            Payloads::Numbers {
                from: 1,
                to: 5,
                step: 0,
            },
        );
        let why = check_plan(&p, &consent_for(&p, &[HOST_PORT])).unwrap_err();
        assert!(why.contains("step"), "{why}");
        let nums = |from, to, step| load_payloads(&Payloads::Numbers { from, to, step });
        assert_eq!(nums(1, 5, 2).unwrap(), ["1", "3", "5"]);
        assert_eq!(nums(5, 1, -2).unwrap(), ["5", "3", "1"]);
        assert_eq!(nums(-1, -1, 1).unwrap(), ["-1"]);
        // A step away from `to` never gets there.
        assert!(nums(1, 5, -1).is_err());
        // No overflow at the ends of i64.
        assert_eq!(nums(i64::MAX - 1, i64::MAX, 1).unwrap().len(), 2);
        assert!(nums(i64::MIN, i64::MAX, 1).is_err());
    }

    #[test]
    fn over_10000_requests_is_refused() {
        let ok = plan(HEAD, "", Attack::Sniper, many(5000));
        assert!(check_plan(&ok, &consent_for(&ok, &[HOST_PORT])).is_ok());
        let p = plan(HEAD, "", Attack::Sniper, many(5001));
        let why = check_plan(&p, &consent_for(&p, &[HOST_PORT])).unwrap_err();
        assert!(why.contains("10 000") || why.contains("10000"), "{why}");
        let p = plan(HEAD, "", Attack::BatteringRam, many(MAX_PAYLOADS + 1));
        assert!(check_plan(&p, &consent_for(&p, &[HOST_PORT])).is_err());
        let p = plan(
            HEAD,
            "",
            Attack::BatteringRam,
            Payloads::Numbers {
                from: 0,
                to: 10_000,
                step: 1,
            },
        );
        assert!(check_plan(&p, &consent_for(&p, &[HOST_PORT])).is_err());
        // Empty lists and over-long payloads too.
        let p = plan(HEAD, "", Attack::Sniper, list(&[]));
        assert!(check_plan(&p, &consent_for(&p, &[HOST_PORT])).is_err());
        let long = "x".repeat(MAX_PAYLOAD_CHARS + 1);
        let p = plan(HEAD, "", Attack::Sniper, list(&[&long]));
        assert!(check_plan(&p, &consent_for(&p, &[HOST_PORT])).is_err());
    }

    #[test]
    fn payload_file_over_1_mib_is_refused() {
        use std::io::Write;
        let tmp = tempfile::tempdir().unwrap();
        let big = tmp.path().join("big.txt");
        let mut f = std::fs::File::create(&big).unwrap();
        f.write_all(&vec![b'a'; usize::try_from(PAYLOAD_FILE_MAX).unwrap() + 1])
            .unwrap();
        drop(f);
        let why = load_payloads(&Payloads::File(big)).unwrap_err();
        assert!(why.contains("1 MiB"), "{why}");
        // One per line, CRLF endings, blank lines skipped, lossy UTF-8.
        let ok = tmp.path().join("ok.txt");
        std::fs::write(&ok, b"admin\r\n\r\nroot\n\xff\n\n").unwrap();
        let got = load_payloads(&Payloads::File(ok)).unwrap();
        assert_eq!(got, ["admin", "root", "\u{fffd}"]);
        // A folder isn't a payload file.
        assert!(load_payloads(&Payloads::File(tmp.path().to_path_buf())).is_err());
        assert!(load_payloads(&Payloads::File(tmp.path().join("missing"))).is_err());
    }

    #[test]
    fn rate_and_concurrency_are_clamped() {
        assert_eq!(clamp_rate(0), 1);
        assert_eq!(clamp_rate(DEFAULT_RATE), 2);
        assert_eq!(clamp_rate(50), MAX_RATE);
        assert_eq!(clamp_concurrency(0), 1);
        assert_eq!(clamp_concurrency(9), MAX_CONCURRENCY);
        assert_eq!(
            (DEFAULT_RATE, DEFAULT_CONCURRENCY, MAX_RATE, MAX_CONCURRENCY),
            (2, 1, 10, 4)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn run_never_goes_over_four_at_once() {
        let reps: Arc<Intruders> = Arc::default();
        let now = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let (n, m) = (Arc::clone(&now), Arc::clone(&most));
        let send: SendFn = Arc::new(move |_req| {
            let (n, m) = (Arc::clone(&n), Arc::clone(&m));
            async move {
                let k = n.fetch_add(1, Ordering::SeqCst) + 1;
                m.fetch_max(k, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_secs(3)).await;
                n.fetch_sub(1, Ordering::SeqCst);
                Ok(ok_answer())
            }
            .boxed()
        });
        let (emit, events) = collector();
        let mut p = plan(HEAD, "", Attack::BatteringRam, many(12));
        p.rate = 50;
        p.concurrency = 9;
        reps.start("w", p.clone(), &consent_for(&p, &[HOST_PORT]), send, emit)
            .expect("started");
        let last = until_done(&events).await;
        assert_eq!(last.sent, 12);
        assert_eq!(most.load(Ordering::SeqCst), MAX_CONCURRENCY as usize);
    }

    // --- Runs (fake sends) ---

    fn ok_answer() -> SendResult {
        SendResult {
            flow: None,
            status: 200,
            head: ResponseHead {
                status: 200,
                reason: "OK".into(),
                headers: Vec::new(),
            },
            body: b"ok".to_vec(),
            body_len: 2,
            truncated: false,
            sha256: Some(crate::sha256_hex(b"ok")),
            elapsed: Duration::from_millis(5),
            protocol: Protocol::Http1,
        }
    }

    fn counting_sender(answer: fn() -> SendResult) -> (SendFn, Arc<AtomicUsize>) {
        let count = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&count);
        let send: SendFn = Arc::new(move |_req| {
            c.fetch_add(1, Ordering::SeqCst);
            futures::future::ready(Ok(answer())).boxed()
        });
        (send, count)
    }

    /// A progress event's fields.
    #[derive(Debug, Clone)]
    struct Seen {
        window: String,
        run: u64,
        rows: Vec<ResultRow>,
        sent: usize,
        total: usize,
        done: bool,
        stopped: Option<String>,
        at: tokio::time::Instant,
    }

    type Events = Arc<Mutex<Vec<Seen>>>;

    fn collector() -> (Emit, Events) {
        let events: Events = Arc::default();
        let e = Arc::clone(&events);
        let emit: Emit = Arc::new(move |ev: Event| {
            if let Event::IntruderProgress {
                window,
                run,
                rows,
                sent,
                total,
                done,
                stopped,
            } = ev
            {
                e.lock().unwrap().push(Seen {
                    window,
                    run,
                    rows,
                    sent,
                    total,
                    done,
                    stopped,
                    at: tokio::time::Instant::now(),
                });
            }
        });
        (emit, events)
    }

    async fn until(what: &str, ok: impl Fn() -> bool) {
        let end = tokio::time::Instant::now() + Duration::from_secs(120);
        while !ok() {
            assert!(
                tokio::time::Instant::now() < end,
                "timed out waiting for {what}"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Waits for the run's last event; checks that it is the only `done`
    /// one and that the rows add up.
    async fn until_done(events: &Events) -> Seen {
        until("the run to end", || {
            events.lock().unwrap().iter().any(|e| e.done)
        })
        .await;
        let all = events.lock().unwrap().clone();
        assert_eq!(all.iter().filter(|e| e.done).count(), 1);
        let last = all.last().unwrap().clone();
        assert!(last.done, "the done event is the last");
        let rows: usize = all.iter().map(|e| e.rows.len()).sum();
        assert_eq!(rows, last.sent);
        last
    }

    #[tokio::test(start_paused = true)]
    async fn run_respects_the_rate() {
        let reps: Arc<Intruders> = Arc::default();
        let times = Arc::new(Mutex::new(Vec::new()));
        let t = Arc::clone(&times);
        let send: SendFn = Arc::new(move |_req| {
            t.lock().unwrap().push(tokio::time::Instant::now());
            futures::future::ready(Ok(ok_answer())).boxed()
        });
        let (emit, events) = collector();
        let start = tokio::time::Instant::now();
        let p = plan(HEAD, "", Attack::BatteringRam, many(20));
        let run = reps
            .start("w", p.clone(), &consent_for(&p, &[HOST_PORT]), send, emit)
            .expect("started");
        let last = until_done(&events).await;
        assert_eq!(last.run, run);
        assert_eq!((last.sent, last.total), (20, 20));
        assert_eq!(last.stopped, None);
        let times = times.lock().unwrap().clone();
        assert_eq!(times.len(), 20);
        let span = *times.last().unwrap() - start;
        assert!(span >= Duration::from_millis(9500), "{span:?}");
        for w in times.windows(2) {
            assert!(
                w[1] - w[0] >= Duration::from_millis(499),
                "{:?}",
                w[1] - w[0]
            );
        }
        // Progress comes at most every 200 ms (the last one may be sooner).
        let all = events.lock().unwrap().clone();
        assert!(all.iter().all(|e| e.window == "w" && e.run == run));
        let before_last = &all[..all.len() - 1];
        for w in before_last.windows(2) {
            assert!(w[1].at - w[0].at >= Duration::from_millis(200));
        }
        // The rows are the answers, numbered in order.
        let rows: Vec<ResultRow> = all.iter().flat_map(|e| e.rows.clone()).collect();
        let mut ns: Vec<usize> = rows.iter().map(|r| r.n).collect();
        ns.sort_unstable();
        assert_eq!(ns, (0..20).collect::<Vec<_>>());
        let r = &rows[0];
        assert_eq!(r.status, Some(200));
        assert_eq!(r.len, 2);
        assert_eq!(r.ms, 5);
        assert_eq!(r.preview, b"ok");
        assert_eq!(r.sha256.as_deref(), Some(crate::sha256_hex(b"ok").as_str()));
        assert_eq!(reps.running(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn twenty_errors_in_a_row_stop_the_run() {
        let reps: Arc<Intruders> = Arc::default();
        let count = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&count);
        let send: SendFn = Arc::new(move |_req| {
            c.fetch_add(1, Ordering::SeqCst);
            futures::future::ready(Err(SendError::Failed("Connection refused".into()))).boxed()
        });
        let (emit, events) = collector();
        let mut p = plan(HEAD, "", Attack::BatteringRam, many(100));
        p.rate = MAX_RATE;
        reps.start("w", p.clone(), &consent_for(&p, &[HOST_PORT]), send, emit)
            .expect("started");
        let last = until_done(&events).await;
        assert_eq!(last.stopped.as_deref(), Some(TARGET_STOPPED));
        assert_eq!(TARGET_STOPPED, "The target stopped answering");
        assert_eq!(last.sent, ERRORS_IN_A_ROW as usize);
        assert_eq!(count.load(Ordering::SeqCst), 20);
        assert_eq!(reps.running(), 0);

        // An answer in between starts the count again.
        let k = Arc::new(AtomicUsize::new(0));
        let k2 = Arc::clone(&k);
        let send: SendFn = Arc::new(move |_req| {
            let i = k2.fetch_add(1, Ordering::SeqCst);
            let r = if i % 10 == 9 {
                Ok(ok_answer())
            } else {
                Err(SendError::Timeout)
            };
            futures::future::ready(r).boxed()
        });
        let (emit, events) = collector();
        let mut p = plan(HEAD, "", Attack::BatteringRam, many(40));
        p.rate = MAX_RATE;
        reps.start("w", p.clone(), &consent_for(&p, &[HOST_PORT]), send, emit)
            .expect("started");
        let last = until_done(&events).await;
        assert_eq!(last.stopped, None);
        assert_eq!(last.sent, 40);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_target_stops_the_run_at_once() {
        let reps: Arc<Intruders> = Arc::default();
        let (count, c) = {
            let c = Arc::new(AtomicUsize::new(0));
            (Arc::clone(&c), c)
        };
        let send: SendFn = Arc::new(move |_req| {
            c.fetch_add(1, Ordering::SeqCst);
            futures::future::ready(Err(SendError::Refused(
                "This host is on this computer".into(),
            )))
            .boxed()
        });
        let (emit, events) = collector();
        let mut p = plan(HEAD, "", Attack::BatteringRam, many(50));
        p.rate = MAX_RATE;
        reps.start("w", p.clone(), &consent_for(&p, &[HOST_PORT]), send, emit)
            .expect("started");
        let last = until_done(&events).await;
        assert_eq!(
            last.stopped.as_deref(),
            Some("This host is on this computer")
        );
        assert_eq!(last.sent, 1);
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_payload_file_is_refused_without_waiting() {
        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        let why = load_payloads(&Payloads::File(fifo)).unwrap_err();
        assert!(why.contains("regular file"), "{why}");
    }

    /// Sets its flag when dropped.
    struct Dropped(Arc<AtomicBool>);

    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// A send that never answers and says when it went away.
    fn held_sender() -> (SendFn, Arc<AtomicUsize>, Arc<AtomicBool>) {
        let started = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicBool::new(false));
        let (s, d) = (Arc::clone(&started), Arc::clone(&dropped));
        let send: SendFn = Arc::new(move |_req| {
            s.fetch_add(1, Ordering::SeqCst);
            let guard = Dropped(Arc::clone(&d));
            async move {
                let _guard = guard;
                std::future::pending::<Result<SendResult, SendError>>().await
            }
            .boxed()
        });
        (send, started, dropped)
    }

    #[tokio::test]
    async fn third_run_is_refused() {
        let reps: Arc<Intruders> = Arc::default();
        let p = plan(HEAD, "", Attack::BatteringRam, many(5));
        let (emit, _events) = collector();
        for w in ["a", "b"] {
            let (send, _, _) = held_sender();
            reps.start(
                w,
                p.clone(),
                &consent_for(&p, &[HOST_PORT]),
                send,
                Arc::clone(&emit),
            )
            .expect("started");
        }
        let (send, started, _) = held_sender();
        let why = reps
            .start(
                "c",
                p.clone(),
                &consent_for(&p, &[HOST_PORT]),
                send,
                Arc::clone(&emit),
            )
            .unwrap_err();
        assert!(why.contains("2"), "{why}");
        // One per window.
        let (send, _, _) = held_sender();
        let why = reps
            .start(
                "a",
                p.clone(),
                &consent_for(&p, &[HOST_PORT]),
                send,
                Arc::clone(&emit),
            )
            .unwrap_err();
        assert!(why.contains("window"), "{why}");
        assert_eq!(started.load(Ordering::SeqCst), 0);
        // A slot frees when a run stops.
        reps.stop("a");
        let (send, _, _) = held_sender();
        reps.start("c", p.clone(), &consent_for(&p, &[HOST_PORT]), send, emit)
            .expect("after a stop");
        reps.quit().await;
    }

    #[tokio::test]
    async fn stop_and_window_close_end_the_run() {
        let reps: Arc<Intruders> = Arc::default();
        let p = plan(HEAD, "", Attack::BatteringRam, many(5));
        // Stop: the send in flight ends and the run says it stopped.
        let (send, started, dropped) = held_sender();
        let (emit, events) = collector();
        reps.start("a", p.clone(), &consent_for(&p, &[HOST_PORT]), send, emit)
            .expect("started");
        until("the first send", || started.load(Ordering::SeqCst) == 1).await;
        reps.stop("a");
        let last = until_done(&events).await;
        assert_eq!(last.stopped.as_deref(), Some(RUN_STOPPED));
        assert_eq!(last.sent, 0);
        until("the send to end", || dropped.load(Ordering::SeqCst)).await;
        until("the run to end", || reps.running() == 0).await;
        assert_eq!(started.load(Ordering::SeqCst), 1);
        // Window close: the run ends without a word.
        let (send, started, dropped) = held_sender();
        let (emit, events) = collector();
        reps.start("b", p.clone(), &consent_for(&p, &[HOST_PORT]), send, emit)
            .expect("started");
        until("the first send", || started.load(Ordering::SeqCst) == 1).await;
        reps.close("b");
        until("the send to end", || dropped.load(Ordering::SeqCst)).await;
        until("the run to end", || reps.running() == 0).await;
        assert!(events.lock().unwrap().iter().all(|e| !e.done));
        // Stopping a window without a run is harmless.
        reps.stop("none");
        reps.close("none");
    }

    #[tokio::test]
    async fn quit_ends_every_run() {
        let reps: Arc<Intruders> = Arc::default();
        let p = plan(HEAD, "", Attack::BatteringRam, many(5));
        let (emit, _events) = collector();
        let mut flags = Vec::new();
        for w in ["a", "b"] {
            let (send, started, dropped) = held_sender();
            reps.start(
                w,
                p.clone(),
                &consent_for(&p, &[HOST_PORT]),
                send,
                Arc::clone(&emit),
            )
            .expect("started");
            until("the first send", || started.load(Ordering::SeqCst) == 1).await;
            flags.push(dropped);
        }
        reps.quit().await;
        assert_eq!(reps.running(), 0);
        assert!(flags.iter().all(|f| f.load(Ordering::SeqCst)));
        let (send, _, _) = held_sender();
        assert!(
            reps.start("c", p.clone(), &consent_for(&p, &[HOST_PORT]), send, emit)
                .is_err()
        );
    }

    #[tokio::test]
    async fn payload_file_is_read_by_the_run() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("p.txt");
        std::fs::write(&file, "a\nb\nc\n").unwrap();
        let reps: Arc<Intruders> = Arc::default();
        let (send, count) = counting_sender(ok_answer);
        let (emit, events) = collector();
        let mut p = plan(HEAD, "", Attack::BatteringRam, Payloads::File(file));
        p.rate = MAX_RATE;
        reps.start(
            "w",
            p.clone(),
            &consent_for(&p, &[HOST_PORT]),
            send,
            Arc::clone(&emit),
        )
        .expect("started");
        let last = until_done(&events).await;
        assert_eq!((last.sent, last.total), (3, 3));
        assert_eq!(count.load(Ordering::SeqCst), 3);
        // A file that is too big ends the run before any send.
        let big = tmp.path().join("big.txt");
        std::fs::write(&big, vec![b'a'; 2 * 1024 * 1024]).unwrap();
        p.payloads = Payloads::File(big);
        let (send, count) = counting_sender(ok_answer);
        let (emit, events) = collector();
        reps.start("w", p.clone(), &consent_for(&p, &[HOST_PORT]), send, emit)
            .expect("started");
        let last = until_done(&events).await;
        assert!(last.stopped.as_deref().unwrap().contains("1 MiB"));
        assert_eq!(count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn changed_payload_file_is_refused_at_start() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("p.txt");
        std::fs::write(&file, "a\nb\nc\n").unwrap();
        // The count the dialog named: 3 payloads, Battering ram.
        assert_eq!(count_payload_file(&file), Ok(3));
        let p = plan(HEAD, "", Attack::BatteringRam, Payloads::File(file.clone()));
        let c = consent_for(&p, &[HOST_PORT]);
        assert_eq!(c.expected_requests, 3);
        // The file changes before the run reads it.
        std::fs::write(&file, "a\nb\nc\nd\n").unwrap();
        let reps: Arc<Intruders> = Arc::default();
        let (send, count) = counting_sender(ok_answer);
        let (emit, events) = collector();
        reps.start("w", p, &c, send, emit).expect("started");
        let last = until_done(&events).await;
        assert_eq!(last.stopped.as_deref(), Some(FILE_CHANGED));
        assert_eq!(count.load(Ordering::SeqCst), 0);
        // A list whose count isn't the confirmed one is refused up front.
        let p = plan(HEAD, "", Attack::Sniper, list(&["1", "2"]));
        let mut c = consent_for(&p, &[HOST_PORT]);
        assert_eq!(c.expected_requests, 4);
        assert!(check_plan(&p, &c).is_ok());
        c.expected_requests = 3;
        assert_eq!(check_plan(&p, &c).unwrap_err(), COUNT_CHANGED);
        // Counting uses the run's rules: blank lines skipped, 1 MiB cap.
        std::fs::write(&file, "x\r\n\r\ny\n").unwrap();
        assert_eq!(count_payload_file(&file), Ok(2));
        let big = tmp.path().join("big.txt");
        std::fs::write(&big, vec![b'a'; 2 * 1024 * 1024]).unwrap();
        assert!(count_payload_file(&big).unwrap_err().contains("1 MiB"));
        assert!(count_payload_file(tmp.path()).is_err());
    }

    // --- A real run through the engine (a loopback test server) ---

    /// A server answering every request 200 with `hi`; the request heads
    /// it got, lower-cased.
    async fn server() -> (u16, Arc<Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let heads = Arc::new(Mutex::new(Vec::new()));
        let h = Arc::clone(&heads);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    return;
                };
                let h = Arc::clone(&h);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let Ok(n) = s.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    h.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf).to_ascii_lowercase());
                    let reply =
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi";
                    s.write_all(reply.as_bytes()).await.ok();
                    s.shutdown().await.ok();
                });
            }
        });
        (port, heads)
    }

    #[tokio::test]
    async fn payload_cannot_change_the_destination() {
        let (port, heads) = server().await;
        let tmp = tempfile::tempdir().unwrap();
        let proxy = Arc::new(crate::proxy::Proxy::new(
            tmp.path(),
            tmp.path().join("markers"),
        ));
        proxy.engine().set_allow_loopback(true);
        let px = Arc::clone(&proxy);
        let send: SendFn = Arc::new(move |req: SendRequest| {
            assert_eq!(req.origin, aemu_proxy::Origin::Intruder);
            assert!(!req.record);
            assert_eq!(req.keep_body, 4096);
            px.send(req).boxed()
        });
        let (emit, events) = collector();
        let p = IntruderPlan {
            target: format!("http://127.0.0.1:{port}"),
            head: "GET /x HTTP/1.1\r\nHost: §api.test§\r\n".into(),
            body: String::new(),
            attack: Attack::Sniper,
            payloads: list(&["evil.test", "a\r\nX-Evil: 1", "b\nc", "http://evil.test/"]),
            rate: MAX_RATE,
            concurrency: 1,
        };
        let hp = format!("127.0.0.1:{port}");
        let reps: Arc<Intruders> = Arc::default();
        reps.start("w", p.clone(), &consent_for(&p, &[&hp]), send, emit)
            .expect("started");
        let last = until_done(&events).await;
        assert_eq!((last.sent, last.total), (4, 4));
        let mut rows: Vec<ResultRow> = events
            .lock()
            .unwrap()
            .iter()
            .flat_map(|e| e.rows.clone())
            .collect();
        rows.sort_by_key(|r| r.n);
        // The Host payload went to the target, as written.
        assert_eq!(rows[0].status, Some(200), "{:?}", rows[0]);
        assert_eq!(rows[0].preview, b"hi");
        let got = heads.lock().unwrap().clone();
        assert!(got[0].contains("host: evil.test\r\n"), "{:?}", got[0]);
        assert!(got.iter().all(|h| !h.contains("x-evil")), "{got:?}");
        // Line breaks in the head are skipped and counted.
        for r in &rows[1..3] {
            assert_eq!(r.status, None);
            let e = r.error.as_deref().unwrap();
            assert!(e.contains("invalid header"), "{e}");
        }
        // A URL as the payload is only a (strange) Host value: it went to
        // the target like the others, never to evil.test.
        assert_eq!(rows[3].status, Some(200), "{:?}", rows[3]);
        assert!(
            got[1].contains("host: http://evil.test/\r\n"),
            "{:?}",
            got[1]
        );
        // Only the requests that were sent reached the server.
        assert_eq!(got.len(), 2);
        assert_eq!(rows.len(), 4);
    }

    #[tokio::test]
    async fn intruder_rows_have_the_sha256_of_long_bodies() {
        let reps: Arc<Intruders> = Arc::default();
        let long = vec![b'z'; 10_000];
        let sha = crate::sha256_hex(&long);
        let s2 = sha.clone();
        let send: SendFn = Arc::new(move |req: SendRequest| {
            let mut r = ok_answer();
            r.body = vec![b'z'; req.keep_body];
            r.body_len = 10_000;
            r.truncated = true;
            r.sha256 = Some(s2.clone());
            futures::future::ready(Ok(r)).boxed()
        });
        let (emit, events) = collector();
        let mut p = plan(HEAD, "", Attack::BatteringRam, many(1));
        p.rate = MAX_RATE;
        reps.start("w", p.clone(), &consent_for(&p, &[HOST_PORT]), send, emit)
            .expect("started");
        until_done(&events).await;
        let rows: Vec<ResultRow> = events
            .lock()
            .unwrap()
            .iter()
            .flat_map(|e| e.rows.clone())
            .collect();
        assert_eq!(rows[0].len, 10_000);
        assert_eq!(rows[0].preview.len(), PREVIEW_BYTES);
        assert_eq!(rows[0].sha256.as_deref(), Some(sha.as_str()));
    }

    // --- Anomalies and Debug ---

    fn row(n: usize, status: Option<u16>, len: u64, ms: u64, error: bool) -> ResultRow {
        ResultRow {
            n,
            payload: n.to_string(),
            status,
            len,
            ms,
            error: error.then(|| "failed".to_owned()),
            sha256: None,
            preview: Vec::new(),
        }
    }

    #[test]
    fn anomaly_scores_flag_status_length_time_and_errors() {
        let rows = vec![
            row(0, Some(200), 1000, 100, false),
            row(1, Some(200), 1000, 100, false),
            row(2, Some(200), 1000, 100, false),
            row(3, Some(200), 1000, 100, false),
            row(4, Some(500), 1000, 100, false), // status +2
            row(5, Some(200), 1101, 100, false), // length +1 (> 100 off)
            row(6, Some(200), 1090, 100, false), // within 10 %
            row(7, Some(200), 1000, 301, false), // time +1
            row(8, Some(200), 1000, 300, false), // exactly 3x: no
            row(9, None, 0, 0, true),            // error +1
            row(10, Some(404), 0, 500, false),   // +2 +1 +1
        ];
        assert_eq!(anomaly_scores(&rows), vec![0, 0, 0, 0, 2, 1, 0, 1, 0, 1, 4]);
        // Small bodies: 64 bytes is the least difference that counts.
        let rows = vec![
            row(0, Some(200), 10, 1, false),
            row(1, Some(200), 10, 1, false),
            row(2, Some(200), 10, 1, false),
            row(3, Some(200), 74, 1, false),
            row(4, Some(200), 75, 1, false),
        ];
        assert_eq!(anomaly_scores(&rows), vec![0, 0, 0, 0, 1]);
        assert!(anomaly_scores(&[]).is_empty());
    }

    #[test]
    fn intruder_command_debug_hides_the_plan() {
        let cmd = Command::Intruder(IntruderCommand::Start {
            window: "dev".into(),
            plan: IntruderPlan {
                target: "https://secret-host.test".into(),
                head: "GET /?token=hunter2 HTTP/1.1\r\nCookie: sid=§hunter2§\r\n".into(),
                body: "password=hunter2".into(),
                attack: Attack::Sniper,
                payloads: list(&["hunter2"]),
                rate: 2,
                concurrency: 1,
            },
            consent: consent(&["secret-host.test:443"]),
        });
        let text = format!("{cmd:?}");
        assert!(!text.contains("hunter2"), "{text}");
        assert!(!text.contains("secret-host"), "{text}");
        assert!(text.contains("dev"), "{text}");
        let file = IntruderCommand::Start {
            window: "dev".into(),
            plan: IntruderPlan {
                payloads: Payloads::File("/Users/me/hunter2.txt".into()),
                ..plan(HEAD, "", Attack::Sniper, list(&[]))
            },
            consent: consent(&[]),
        };
        assert!(!format!("{file:?}").contains("hunter2"));
        let count = IntruderCommand::CountFile {
            window: "dev".into(),
            path: PayloadFile("/Users/me/hunter2.txt".into()),
        };
        assert!(!format!("{count:?}").contains("hunter2"));
        let counted = crate::Event::IntruderFileCounted {
            window: "dev".into(),
            path: PayloadFile("/Users/me/hunter2.txt".into()),
            result: Ok(3),
        };
        assert!(!format!("{counted:?}").contains("hunter2"));
        let mut r = row(1, Some(200), 7, 3, false);
        r.payload = "hunter2".into();
        r.preview = b"hunter2".to_vec();
        r.error = Some("x".into());
        assert!(!format!("{r:?}").contains("hunter2"));
    }
}
