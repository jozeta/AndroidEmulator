//! Match & Replace rules: the pure engine. A [`RuleSet`] is compiled once
//! from the owner's rules and applied to a request or response before it
//! goes on (the proxy handler calls it; nothing here touches the network).
//!
//! Everything goes through the `regex` crate (finite automata, no
//! backtracking, so a hostile pattern or body can't take exponential time),
//! with fixed caps on the rule count, pattern, replacement, compiled size,
//! input body and output. A rule whose result is invalid or too large is
//! dropped (the message keeps its earlier value); it never half-applies.
//! Find/replace text and message content never go into `Debug` output.

use std::fmt;
use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant};

use regex::bytes::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::flow::{FlowSummary, Header};
use crate::raw::{
    HOP_BY_HOP, MAX_EDIT_BODY, fix_request_framing, fix_response_framing, parse_request_head,
    parse_response_head, validate_headers,
};

/// The most rules in one set.
pub const MAX_RULES: usize = 100;
/// The longest find pattern, in characters.
pub const MAX_PATTERN_CHARS: usize = 1000;
/// The longest replacement, in characters.
pub const MAX_REPLACEMENT_CHARS: usize = 4096;
/// The most bytes one rule may produce; beyond it that rule's change is dropped.
pub const MAX_RULE_OUTPUT: usize = 2 * 1024 * 1024;
/// The longest rule name, in characters.
pub const MAX_RULE_NAME: usize = 60;

/// Time one rule may spend on one message.
const RULE_BUDGET: Duration = Duration::from_millis(100);
/// Time all rules together may spend on one message.
const TOTAL_BUDGET: Duration = Duration::from_millis(250);

/// Compiled automaton size limit (also the lazy DFA's cache limit).
const REGEX_LIMIT: usize = 1 << 20;

/// Which message a rule applies to.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleSide {
    Request,
    Response,
}

/// What part of the message a rule edits.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleTarget {
    /// `GET /a HTTP/1.1` or `HTTP/1.1 200 OK`.
    StartLine,
    /// Each header as `Name: value`; an empty result removes the header.
    HeaderLine,
    /// Adds the header `replace` (`Name: value`); `find` is unused.
    AddHeader,
    /// The (decoded) body.
    Body,
}

/// How `find` is read.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchMode {
    /// Plain text; `replace` is inserted as is (no `$1`).
    Literal,
    /// A `regex` pattern; `replace` may use `$1` / `${name}`.
    Regex,
}

/// One Match & Replace rule, as the owner wrote it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub name: String,
    pub enabled: bool,
    pub side: RuleSide,
    pub target: RuleTarget,
    pub mode: MatchMode,
    pub find: String,
    pub replace: String,
    /// A flow query on metadata (e.g. `host:api.example.com`); blank = every
    /// flow. Parsed by the caller's [`ScopeFn`], not here.
    #[serde(default)]
    pub scope: String,
}

impl fmt::Debug for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rule")
            .field("name", &self.name)
            .field("enabled", &self.enabled)
            .field("side", &self.side)
            .field("target", &self.target)
            .field("mode", &self.mode)
            .field("find_len", &self.find.len())
            .field("replace_len", &self.replace.len())
            .field("scope_len", &self.scope.len())
            .finish()
    }
}

/// Why a rule was refused at compile time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    /// The rule's position in the list given to [`RuleSet::compile`].
    pub index: usize,
    pub reason: String,
}

/// Decides whether the rule at this index applies to the flow (the caller
/// compiles each rule's `scope` query). Called only for rules whose `scope`
/// is not blank.
pub type ScopeFn = Arc<dyn Fn(usize, &FlowSummary) -> bool + Send + Sync>;

/// A message in editable form.
#[derive(Clone)]
pub struct EditableMessage {
    /// `GET /a HTTP/1.1` or `HTTP/1.1 200 OK`.
    pub start_line: String,
    pub headers: Vec<Header>,
    /// `None` when the body isn't available to rules.
    pub body: Option<Vec<u8>>,
}

impl fmt::Debug for EditableMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EditableMessage")
            .field("headers", &self.headers.len())
            .field("body_len", &self.body.as_ref().map(Vec::len))
            .finish()
    }
}

enum Action {
    Replace {
        re: Regex,
        with: Vec<u8>,
        /// `$` groups in the replacement are expanded (regex mode only).
        expand: bool,
    },
    Add(Header),
}

struct Compiled {
    index: usize,
    side: RuleSide,
    target: RuleTarget,
    scoped: bool,
    action: Action,
}

/// Compiled, enabled rules.
pub struct RuleSet {
    rules: Vec<Compiled>,
    scope: ScopeFn,
    /// Every rule's name by index (disabled ones too).
    names: Vec<String>,
}

impl fmt::Debug for RuleSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleSet")
            .field("rules", &self.rules.len())
            .finish()
    }
}

/// Headers no rule may add, alter or remove: connection-level headers,
/// framing (`Content-Length`, `Transfer-Encoding`) and the destination
/// (`Host`).
fn is_protected(name: &str) -> bool {
    name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("host")
        || HOP_BY_HOP.iter().any(|h| name.eq_ignore_ascii_case(h))
}

fn trim_blanks(bytes: &[u8]) -> &[u8] {
    let blank = |b: &u8| *b == b' ' || *b == b'\t';
    let start = bytes.iter().position(|b| !blank(b)).unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !blank(b))
        .map_or(start, |i| i + 1);
    bytes.get(start..end).unwrap_or(&[])
}

/// Splits `Name: value` (value trimmed of spaces and tabs) into a checked
/// header: a valid name and value, and not a hop-by-hop header.
fn parse_header_line(line: &[u8]) -> Option<Header> {
    let colon = line.iter().position(|&b| b == b':')?;
    let name = std::str::from_utf8(line.get(..colon)?).ok()?;
    let value = trim_blanks(line.get(colon + 1..)?);
    if is_protected(name) {
        return None;
    }
    let h = Header {
        name: name.to_string(),
        value: value.to_vec(),
    };
    validate_headers(std::slice::from_ref(&h)).ok()?;
    Some(h)
}

fn compile_one(rule: &Rule) -> Result<Action, String> {
    if rule.name.chars().count() > MAX_RULE_NAME {
        return Err(format!(
            "the name is longer than {MAX_RULE_NAME} characters"
        ));
    }
    if rule.find.chars().count() > MAX_PATTERN_CHARS {
        return Err(format!(
            "the pattern is longer than {MAX_PATTERN_CHARS} characters"
        ));
    }
    if rule.replace.chars().count() > MAX_REPLACEMENT_CHARS {
        return Err(format!(
            "the replacement is longer than {MAX_REPLACEMENT_CHARS} characters"
        ));
    }
    if rule.target == RuleTarget::AddHeader {
        return parse_header_line(rule.replace.as_bytes())
            .map(Action::Add)
            .ok_or_else(|| {
                "the header must look like `Name: value` (a valid name and value; not \
                 Host, Content-Length, Transfer-Encoding or another connection-level header)"
                    .to_string()
            });
    }
    if rule.find.is_empty() {
        return Err("the pattern is empty".into());
    }
    let pattern = match rule.mode {
        MatchMode::Literal => regex::escape(&rule.find),
        MatchMode::Regex => rule.find.clone(),
    };
    let re = RegexBuilder::new(&pattern)
        .size_limit(REGEX_LIMIT)
        .dfa_size_limit(REGEX_LIMIT)
        .build()
        .map_err(|e| match e {
            regex::Error::CompiledTooBig(_) => "the pattern is too complex".to_string(),
            other => format!("the pattern isn't valid: {other}"),
        })?;
    Ok(Action::Replace {
        re,
        with: rule.replace.as_bytes().to_vec(),
        expand: rule.mode == MatchMode::Regex && rule.replace.contains('$'),
    })
}

impl RuleSet {
    /// Compiles every rule (disabled ones are checked too, then skipped when
    /// applying). All problems are returned, not just the first.
    pub fn compile(rules: &[Rule], scope: ScopeFn) -> Result<RuleSet, Vec<RuleError>> {
        if rules.len() > MAX_RULES {
            return Err(vec![RuleError {
                index: MAX_RULES,
                reason: format!("more than {MAX_RULES} rules"),
            }]);
        }
        let mut compiled = Vec::new();
        let mut errors = Vec::new();
        for (index, rule) in rules.iter().enumerate() {
            match compile_one(rule) {
                Ok(action) if rule.enabled => compiled.push(Compiled {
                    index,
                    side: rule.side,
                    target: rule.target,
                    scoped: !rule.scope.trim().is_empty(),
                    action,
                }),
                Ok(_) => {}
                Err(reason) => errors.push(RuleError { index, reason }),
            }
        }
        if errors.is_empty() {
            Ok(RuleSet {
                rules: compiled,
                scope,
                names: rules.iter().map(|r| r.name.clone()).collect(),
            })
        } else {
            Err(errors)
        }
    }

    /// Whether any enabled rule is for this side.
    pub fn applies_to(&self, side: RuleSide) -> bool {
        self.rules.iter().any(|r| r.side == side)
    }

    /// The name of the rule at `index` (as given to [`compile`]); a blank
    /// name is shown as `Rule N` (counted from 1).
    ///
    /// [`compile`]: RuleSet::compile
    pub fn name(&self, index: usize) -> String {
        match self.names.get(index).map(|n| n.trim()) {
            Some(n) if !n.is_empty() => n.to_string(),
            _ => format!("Rule {}", index.saturating_add(1)),
        }
    }

    /// Whether an enabled body rule for this side applies to `flow` (its
    /// scope, if any, matches): only then is a body read for the rules.
    pub fn needs_body_for(&self, side: RuleSide, flow: &FlowSummary) -> bool {
        self.rules.iter().any(|r| {
            r.side == side
                && r.target == RuleTarget::Body
                && (!r.scoped || (self.scope)(r.index, flow))
        })
    }

    /// Whether any enabled body rule is for this side (so the caller buffers
    /// the body for rules).
    pub fn needs_body(&self, side: RuleSide) -> bool {
        self.rules
            .iter()
            .any(|r| r.side == side && r.target == RuleTarget::Body)
    }

    /// Applies the enabled rules for `side`, in order, within a time budget
    /// (100 ms per rule, 250 ms in all). A rule over budget has its change
    /// dropped and the remaining rules are not run (`timed_out`). When
    /// anything changed and the body is known, framing is recomputed from
    /// the final body (rules never set it themselves).
    pub fn apply(
        &self,
        side: RuleSide,
        flow: &FlowSummary,
        msg: &mut EditableMessage,
    ) -> RuleOutcome {
        let mut out = RuleOutcome::default();
        let total = Instant::now() + TOTAL_BUDGET;
        for r in self.rules.iter().filter(|r| r.side == side) {
            if r.scoped && !(self.scope)(r.index, flow) {
                continue;
            }
            let now = Instant::now();
            if now >= total {
                out.timed_out = true;
                break;
            }
            let deadline = (now + RULE_BUDGET).min(total);
            let step = match (&r.action, r.target) {
                (Action::Add(h), _) => add_header(msg, h),
                (Action::Replace { re, with, expand }, RuleTarget::StartLine) => {
                    start_line(side, msg, re, with, *expand, deadline)
                }
                (Action::Replace { re, with, expand }, RuleTarget::HeaderLine) => {
                    header_lines(msg, re, with, *expand, deadline)
                }
                (Action::Replace { re, with, expand }, RuleTarget::Body) => {
                    body(msg, re, with, *expand, deadline)
                }
                (Action::Replace { .. }, RuleTarget::AddHeader) => Step::Same,
            };
            match step {
                Step::Same => {}
                Step::Skipped(why) => {
                    out.body_skipped.get_or_insert(why);
                }
                Step::Changed => out.changed.push(r.index),
                Step::TimedOut => {
                    out.timed_out = true;
                    break;
                }
            }
        }
        if !out.changed.is_empty() {
            refresh_framing(side, msg);
        }
        out
    }
}

/// What `apply` did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleOutcome {
    /// The rules (by index) that changed the message.
    pub changed: Vec<usize>,
    /// A rule went over its time budget: its change was dropped and the
    /// rules after it were not run.
    pub timed_out: bool,
    /// A body rule in scope couldn't read the body, and why (the first
    /// reason).
    pub body_skipped: Option<BodySkip>,
}

/// Body rules skipped: the body is over 1 MiB (as sent or decoded).
pub const BODY_RULES_SKIPPED_LARGE: &str = "Body rules skipped: body larger than 1 MiB";
/// Body rules skipped: a body with a length didn't come within 30 s.
pub const BODY_RULES_SKIPPED_SLOW: &str = "Body rules skipped: body took longer than 30 s";
/// Body rules skipped: a body without a length didn't end within 5 s.
pub const BODY_RULES_SKIPPED_SLOW_UNSIZED: &str = "Body rules skipped: body took longer than 5 s";
/// Body rules skipped: a stream (server-sent events, gRPC, a multipart
/// replace stream or an upgrade) is never held for them.
pub const BODY_RULES_SKIPPED_STREAMING: &str = "Body rules skipped: streaming response";
/// Body rules skipped: a streaming request body.
pub const BODY_RULES_SKIPPED_STREAMING_REQUEST: &str = "Body rules skipped: streaming request";
/// Body rules skipped: the device's buffer room is in use.
pub const BODY_RULES_SKIPPED_BUFFER: &str = "Body rules skipped: buffer full";
/// Body rules skipped: a `br`-encoded body.
pub const BODY_RULES_SKIPPED_BR: &str = "Body rules skipped: br-encoded body";
/// Body rules skipped: a `zstd`-encoded body.
pub const BODY_RULES_SKIPPED_ZSTD: &str = "Body rules skipped: zstd-encoded body";
/// Body rules skipped: another encoding, or several.
pub const BODY_RULES_SKIPPED_ENCODING: &str = "Body rules skipped: unsupported encoding";
/// Body rules skipped: a gzip or deflate body that doesn't decode.
pub const BODY_RULES_SKIPPED_BROKEN: &str = "Body rules skipped: body could not be decoded";

/// Why body rules in scope left a body alone; [`note`](Self::note) is what
/// the flow shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodySkip {
    Large,
    Slow,
    SlowUnsized,
    Streaming,
    StreamingRequest,
    BufferFull,
    Brotli,
    Zstd,
    Encoding,
    Broken,
}

impl BodySkip {
    /// Every reason, so a reader of `rules_applied` can tell notes from
    /// rule names (`every_skip_is_in_all` keeps it whole).
    pub const ALL: [BodySkip; 10] = [
        BodySkip::Large,
        BodySkip::Slow,
        BodySkip::SlowUnsized,
        BodySkip::Streaming,
        BodySkip::StreamingRequest,
        BodySkip::BufferFull,
        BodySkip::Brotli,
        BodySkip::Zstd,
        BodySkip::Encoding,
        BodySkip::Broken,
    ];

    /// The note the flow shows.
    pub fn note(self) -> &'static str {
        match self {
            BodySkip::Large => BODY_RULES_SKIPPED_LARGE,
            BodySkip::Slow => BODY_RULES_SKIPPED_SLOW,
            BodySkip::SlowUnsized => BODY_RULES_SKIPPED_SLOW_UNSIZED,
            BodySkip::Streaming => BODY_RULES_SKIPPED_STREAMING,
            BodySkip::StreamingRequest => BODY_RULES_SKIPPED_STREAMING_REQUEST,
            BodySkip::BufferFull => BODY_RULES_SKIPPED_BUFFER,
            BodySkip::Brotli => BODY_RULES_SKIPPED_BR,
            BodySkip::Zstd => BODY_RULES_SKIPPED_ZSTD,
            BodySkip::Encoding => BODY_RULES_SKIPPED_ENCODING,
            BodySkip::Broken => BODY_RULES_SKIPPED_BROKEN,
        }
    }
}

/// One rule's result on a message.
enum Step {
    Same,
    /// A body rule couldn't read the body.
    Skipped(BodySkip),
    Changed,
    TimedOut,
}

/// Why a replacement was abandoned.
enum Stop {
    /// The output would pass [`MAX_RULE_OUTPUT`].
    Cap,
    /// The deadline passed.
    Time,
}

/// Appends within [`MAX_RULE_OUTPUT`]; `false` when it would pass the cap.
fn push_capped(out: &mut Vec<u8>, bytes: &[u8]) -> bool {
    if out.len().saturating_add(bytes.len()) > MAX_RULE_OUTPUT {
        return false;
    }
    out.extend_from_slice(bytes);
    true
}

/// Replaces every match. `Ok(None)` when nothing matched. The output is
/// capped as it grows (an empty-matching pattern over a large body can't
/// allocate beyond the cap) and the clock is checked between matches: one
/// search is linear, but iterating all matches can be quadratic.
fn replace_all(
    re: &Regex,
    hay: &[u8],
    with: &[u8],
    expand: bool,
    deadline: Instant,
) -> Result<Option<Vec<u8>>, Stop> {
    let mut out: Vec<u8> = Vec::new();
    let mut last = 0usize;
    let mut any = false;
    let cap = |ok: bool| if ok { Ok(()) } else { Err(Stop::Cap) };
    let gap = |from: usize, to: usize| hay.get(from..to).ok_or(Stop::Cap);
    if expand {
        let mut piece = Vec::new();
        for caps in re.captures_iter(hay) {
            if Instant::now() >= deadline {
                return Err(Stop::Time);
            }
            let Some(m) = caps.get(0) else { continue };
            any = true;
            cap(push_capped(&mut out, gap(last, m.start())?))?;
            piece.clear();
            caps.expand(with, &mut piece);
            cap(push_capped(&mut out, &piece))?;
            last = m.end();
        }
    } else {
        for m in re.find_iter(hay) {
            if Instant::now() >= deadline {
                return Err(Stop::Time);
            }
            any = true;
            cap(push_capped(&mut out, gap(last, m.start())?))?;
            cap(push_capped(&mut out, with))?;
            last = m.end();
        }
    }
    if !any {
        return Ok(None);
    }
    cap(push_capped(&mut out, gap(last, hay.len())?))?;
    Ok(Some(out))
}

/// Maps an abandoned replacement to the rule's step (nothing applies).
fn stopped(stop: Stop) -> Step {
    match stop {
        Stop::Cap => Step::Same,
        Stop::Time => Step::TimedOut,
    }
}

fn add_header(msg: &mut EditableMessage, h: &Header) -> Step {
    let mut headers = msg.headers.clone();
    headers.push(h.clone());
    if validate_headers(&headers).is_err() {
        return Step::Same;
    }
    msg.headers = headers;
    Step::Changed
}

/// The method of a request line, or the status of a status line.
fn start_word(line: &str, index: usize) -> &str {
    line.split(' ').nth(index).unwrap_or("")
}

/// Methods whose responses carry no body, or that open a tunnel.
fn is_head_or_connect(method: &str) -> bool {
    method.eq_ignore_ascii_case("HEAD") || method.eq_ignore_ascii_case("CONNECT")
}

/// Statuses that never have a body.
fn is_bodyless_status(status: u16) -> bool {
    status < 200 || status == 204 || status == 304
}

fn start_line(
    side: RuleSide,
    msg: &mut EditableMessage,
    re: &Regex,
    with: &[u8],
    expand: bool,
    deadline: Instant,
) -> Step {
    let out = match replace_all(re, msg.start_line.as_bytes(), with, expand, deadline) {
        Ok(Some(out)) => out,
        Ok(None) => return Step::Same,
        Err(stop) => return stopped(stop),
    };
    let Ok(text) = String::from_utf8(out) else {
        return Step::Same;
    };
    // Exactly one line: no CR, LF, NUL or other control character, so a
    // result can't carry header lines.
    if text == msg.start_line || text.chars().any(char::is_control) {
        return Step::Same;
    }
    let head = format!("{text}\r\n\r\n");
    let valid = match side {
        RuleSide::Request => parse_request_head(&head).is_ok_and(|new| {
            // Origin-form only (the parser refuses absolute targets); never
            // turn a request into or out of HEAD or CONNECT.
            is_head_or_connect(&new.method) == is_head_or_connect(start_word(&msg.start_line, 0))
        }),
        RuleSide::Response => parse_response_head(&head).is_ok_and(|new| {
            let old: u16 = start_word(&msg.start_line, 1).parse().unwrap_or(200);
            is_bodyless_status(new.status) == is_bodyless_status(old)
        }),
    };
    if !valid {
        return Step::Same;
    }
    msg.start_line = text;
    Step::Changed
}

fn header_lines(
    msg: &mut EditableMessage,
    re: &Regex,
    with: &[u8],
    expand: bool,
    deadline: Instant,
) -> Step {
    let mut next = Vec::with_capacity(msg.headers.len());
    let mut changed = false;
    for h in &msg.headers {
        let mut line = Vec::with_capacity(h.name.len() + h.value.len() + 2);
        line.extend_from_slice(h.name.as_bytes());
        line.extend_from_slice(b": ");
        line.extend_from_slice(&h.value);
        match replace_all(re, &line, with, expand, deadline) {
            Ok(Some(out)) if out != line => {
                // Framing, the destination and connection headers are never
                // altered or removed by a rule.
                if is_protected(&h.name) {
                    return Step::Same;
                }
                changed = true;
                if out.is_empty() {
                    continue;
                }
                match parse_header_line(&out) {
                    Some(new) => next.push(new),
                    // One invalid result drops the whole rule's change.
                    None => return Step::Same,
                }
            }
            Ok(_) => next.push(h.clone()),
            Err(stop) => return stopped(stop),
        }
    }
    if !changed || validate_headers(&next).is_err() {
        return Step::Same;
    }
    msg.headers = next;
    Step::Changed
}

fn body(
    msg: &mut EditableMessage,
    re: &Regex,
    with: &[u8],
    expand: bool,
    deadline: Instant,
) -> Step {
    let Some(raw) = msg.body.as_deref() else {
        return Step::Same;
    };
    let mut encodings = msg
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("content-encoding"));
    let first = encodings.next();
    // Two Content-Encoding headers are ambiguous: leave the body alone.
    if encodings.next().is_some() {
        return Step::Skipped(BodySkip::Encoding);
    }
    // A header that isn't UTF-8 can't name a known encoding.
    let encoding = match first {
        Some(h) => match std::str::from_utf8(&h.value) {
            Ok(v) => Some(v),
            Err(_) => return Step::Skipped(BodySkip::Encoding),
        },
        None => None,
    };
    let text = match decode_body(encoding, raw) {
        Ok(text) => text,
        Err(why) => return Step::Skipped(why),
    };
    let out = match replace_all(re, &text, with, expand, deadline) {
        Ok(Some(out)) if out != text => out,
        Ok(_) => return Step::Same,
        Err(stop) => return stopped(stop),
    };
    // The changed body goes on identity-encoded (framing is refreshed once
    // all rules ran).
    msg.headers
        .retain(|h| !h.name.eq_ignore_ascii_case("content-encoding"));
    msg.body = Some(out);
    Step::Changed
}

/// Recomputes framing from the final body: one `Content-Length`, no
/// `Transfer-Encoding`. Without a buffered body framing stays as it was.
fn refresh_framing(side: RuleSide, msg: &mut EditableMessage) {
    let Some(len) = msg.body.as_ref().map(Vec::len) else {
        return;
    };
    match side {
        RuleSide::Response => {
            let status = start_word(&msg.start_line, 1).parse().unwrap_or(200);
            fix_response_framing(status, &mut msg.headers, len);
        }
        RuleSide::Request => {
            let method = start_word(&msg.start_line, 0).to_string();
            fix_request_framing(&method, &mut msg.headers, len);
        }
    }
}

/// The body as bytes for rules: identity, gzip or deflate, decoded to at
/// most [`MAX_EDIT_BODY`]. `None` for anything else (`br`, `zstd`, several
/// encodings, a broken stream, or a body over the cap).
pub fn rule_body(encoding: Option<&str>, raw: &[u8]) -> Option<Vec<u8>> {
    decode_body(encoding, raw).ok()
}

/// [`rule_body`] with the reason it gave nothing.
fn decode_body(encoding: Option<&str>, raw: &[u8]) -> Result<Vec<u8>, BodySkip> {
    let enc = encoding.map_or("", str::trim).to_ascii_lowercase();
    let cap = MAX_EDIT_BODY as u64 + 1;
    let out = match enc.as_str() {
        "" | "identity" => {
            if raw.len() > MAX_EDIT_BODY {
                return Err(BodySkip::Large);
            }
            raw.to_vec()
        }
        "gzip" | "x-gzip" => {
            read_capped(flate2::read::MultiGzDecoder::new(raw), cap).ok_or(BodySkip::Broken)?
        }
        "deflate" => {
            // HTTP deflate is zlib-wrapped; some servers send a raw stream.
            read_capped(flate2::read::ZlibDecoder::new(raw), cap)
                .or_else(|| read_capped(flate2::read::DeflateDecoder::new(raw), cap))
                .ok_or(BodySkip::Broken)?
        }
        "br" => return Err(BodySkip::Brotli),
        "zstd" => return Err(BodySkip::Zstd),
        _ => return Err(BodySkip::Encoding),
    };
    if out.len() > MAX_EDIT_BODY {
        return Err(BodySkip::Large);
    }
    Ok(out)
}

fn read_capped(reader: impl Read, cap: u64) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    reader.take(cap).read_to_end(&mut out).ok()?;
    Some(out)
}

/// Ready-made rules for the owner to add (all enabled, no scope).
pub fn presets() -> Vec<Rule> {
    let mk = |name: &str, side, target, find: &str, replace: &str| Rule {
        name: name.into(),
        enabled: true,
        side,
        target,
        mode: MatchMode::Regex,
        find: find.into(),
        replace: replace.into(),
        scope: String::new(),
    };
    vec![
        mk(
            "Remove cache validators",
            RuleSide::Request,
            RuleTarget::HeaderLine,
            "(?i)^(if-none-match|if-modified-since):.*$",
            "",
        ),
        mk(
            "Set the User-Agent",
            RuleSide::Request,
            RuleTarget::HeaderLine,
            "(?i)^user-agent:.*$",
            "User-Agent: AndroidEmulator-test",
        ),
        mk(
            "Ask for uncompressed responses",
            RuleSide::Request,
            RuleTarget::HeaderLine,
            "(?i)^accept-encoding:.*$",
            "Accept-Encoding: identity",
        ),
        mk(
            "Remove HSTS",
            RuleSide::Response,
            RuleTarget::HeaderLine,
            "(?i)^strict-transport-security:.*$",
            "",
        ),
        mk(
            "Turn flags on in JSON",
            RuleSide::Response,
            RuleTarget::Body,
            r#""(enabled|isPremium|debug)"\s*:\s*false"#,
            r#""$1": true"#,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::time::Instant;

    use time::OffsetDateTime;

    use super::*;
    use crate::flow::{EditMark, FlowId, FlowState, Origin, Transport};

    fn summary(host: &str) -> FlowSummary {
        FlowSummary {
            id: FlowId(1),
            seq: 1,
            conn: 1,
            started: OffsetDateTime::UNIX_EPOCH,
            device: "emulator-5554".into(),
            package: None,
            method: "GET".into(),
            scheme: "https".into(),
            host: host.into(),
            path: "/".into(),
            status: Some(200),
            content_type: None,
            req_size: 0,
            res_size: 0,
            duration_ms: None,
            state: FlowState::Complete,
            transport: Transport::Tcp,
            protocol: None,
            origin: Origin::Device,
            req_edit: EditMark::default(),
            res_edit: EditMark::default(),
            app_source: crate::flow::AppSource::Inferred,
            ws_messages: 0,
        }
    }

    fn rule(
        side: RuleSide,
        target: RuleTarget,
        mode: MatchMode,
        find: &str,
        replace: &str,
    ) -> Rule {
        Rule {
            name: "r".into(),
            enabled: true,
            side,
            target,
            mode,
            find: find.into(),
            replace: replace.into(),
            scope: String::new(),
        }
    }

    fn all() -> ScopeFn {
        Arc::new(|_, _| true)
    }

    fn compile(rules: &[Rule]) -> RuleSet {
        RuleSet::compile(rules, all()).expect("compiles")
    }

    fn h(name: &str, value: &str) -> Header {
        Header {
            name: name.into(),
            value: value.as_bytes().to_vec(),
        }
    }

    fn req(headers: Vec<Header>, body: Option<&[u8]>) -> EditableMessage {
        EditableMessage {
            start_line: "POST /a HTTP/1.1".into(),
            headers,
            body: body.map(<[u8]>::to_vec),
        }
    }

    fn res(headers: Vec<Header>, body: Option<&[u8]>) -> EditableMessage {
        EditableMessage {
            start_line: "HTTP/1.1 200 OK".into(),
            headers,
            body: body.map(<[u8]>::to_vec),
        }
    }

    fn gz(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn value<'a>(m: &'a EditableMessage, name: &str) -> Option<&'a [u8]> {
        m.headers
            .iter()
            .find(|x| x.name.eq_ignore_ascii_case(name))
            .map(|x| &x.value[..])
    }

    #[test]
    fn literal_rule_replaces_every_occurrence_without_expansion() {
        let set = compile(&[rule(
            RuleSide::Request,
            RuleTarget::Body,
            MatchMode::Literal,
            "a.c",
            "$1",
        )]);
        let mut m = req(vec![], Some(b"a.c abc a.c"));
        let changed = set.apply(RuleSide::Request, &summary("x"), &mut m).changed;
        assert_eq!(changed, vec![0]);
        assert_eq!(m.body.as_deref(), Some(&b"$1 abc $1"[..]));
    }

    #[test]
    fn regex_rule_expands_groups() {
        let set = compile(&[rule(
            RuleSide::Request,
            RuleTarget::Body,
            MatchMode::Regex,
            r"(\w+)=(\w+)",
            "$2=$1",
        )]);
        let mut m = req(vec![], Some(b"a=b c=d"));
        set.apply(RuleSide::Request, &summary("x"), &mut m);
        assert_eq!(m.body.as_deref(), Some(&b"b=a d=c"[..]));
    }

    #[test]
    fn empty_header_result_removes_the_header() {
        let set = compile(&[rule(
            RuleSide::Request,
            RuleTarget::HeaderLine,
            MatchMode::Regex,
            "(?i)^x-drop:.*$",
            "",
        )]);
        let mut m = req(vec![h("A", "1"), h("X-Drop", "yes"), h("B", "2")], None);
        let changed = set.apply(RuleSide::Request, &summary("x"), &mut m).changed;
        assert_eq!(changed, vec![0]);
        assert_eq!(m.headers, vec![h("A", "1"), h("B", "2")]);
    }

    #[test]
    fn add_header_adds_a_valid_line() {
        let set = compile(&[rule(
            RuleSide::Response,
            RuleTarget::AddHeader,
            MatchMode::Literal,
            "",
            "X-Test:  hello ",
        )]);
        let mut m = res(vec![h("A", "1")], None);
        let changed = set.apply(RuleSide::Response, &summary("x"), &mut m).changed;
        assert_eq!(changed, vec![0]);
        assert_eq!(value(&m, "x-test"), Some(&b"hello"[..]));
    }

    #[test]
    fn header_rule_producing_an_invalid_line_is_dropped() {
        for repl in ["no colon here", "X: a\u{0}b"] {
            let set = compile(&[rule(
                RuleSide::Request,
                RuleTarget::HeaderLine,
                MatchMode::Regex,
                "(?i)^a:.*$",
                repl,
            )]);
            let mut m = req(vec![h("A", "1")], None);
            let changed = set.apply(RuleSide::Request, &summary("x"), &mut m).changed;
            assert!(changed.is_empty(), "{repl:?}");
            assert_eq!(m.headers, vec![h("A", "1")]);
        }
    }

    #[test]
    fn start_line_rule_reparses() {
        let ok = compile(&[rule(
            RuleSide::Request,
            RuleTarget::StartLine,
            MatchMode::Literal,
            "POST",
            "PUT",
        )]);
        let mut m = req(vec![], None);
        assert_eq!(
            ok.apply(RuleSide::Request, &summary("x"), &mut m).changed,
            vec![0]
        );
        assert_eq!(m.start_line, "PUT /a HTTP/1.1");

        let bad = compile(&[rule(
            RuleSide::Request,
            RuleTarget::StartLine,
            MatchMode::Literal,
            "/a",
            "/a b",
        )]);
        let mut m = req(vec![], None);
        assert!(
            bad.apply(RuleSide::Request, &summary("x"), &mut m)
                .changed
                .is_empty()
        );
        assert_eq!(m.start_line, "POST /a HTTP/1.1");

        let status = compile(&[rule(
            RuleSide::Response,
            RuleTarget::StartLine,
            MatchMode::Literal,
            "200 OK",
            "404 Not Found",
        )]);
        let mut m = res(vec![], None);
        assert_eq!(
            status
                .apply(RuleSide::Response, &summary("x"), &mut m)
                .changed,
            vec![0]
        );
        assert_eq!(m.start_line, "HTTP/1.1 404 Not Found");
    }

    #[test]
    fn rule_for_hop_by_hop_header_is_refused_at_compile() {
        let err = RuleSet::compile(
            &[rule(
                RuleSide::Request,
                RuleTarget::AddHeader,
                MatchMode::Literal,
                "",
                "Transfer-Encoding: x",
            )],
            all(),
        )
        .expect_err("refused");
        assert_eq!(err[0].index, 0);
    }

    #[test]
    fn body_rule_on_gzip_works_on_decoded_text() {
        let set = compile(&[rule(
            RuleSide::Response,
            RuleTarget::Body,
            MatchMode::Literal,
            "secret",
            "public",
        )]);
        let mut m = res(
            vec![
                h("Content-Encoding", "gzip"),
                h("Content-Length", "1"),
                h("Content-Type", "text/plain"),
            ],
            Some(&gz(b"a secret here")),
        );
        let changed = set.apply(RuleSide::Response, &summary("x"), &mut m).changed;
        assert_eq!(changed, vec![0]);
        assert_eq!(m.body.as_deref(), Some(&b"a public here"[..]));
        assert!(value(&m, "content-encoding").is_none());
        assert_eq!(value(&m, "content-length"), Some(&b"13"[..]));
    }

    #[test]
    fn brotli_body_is_left_alone() {
        let set = compile(&[rule(
            RuleSide::Response,
            RuleTarget::Body,
            MatchMode::Regex,
            ".*",
            "x",
        )]);
        for enc in ["br", "zstd", "gzip, br"] {
            let mut m = res(vec![h("Content-Encoding", enc)], Some(b"abc"));
            let before = m.clone();
            assert!(
                set.apply(RuleSide::Response, &summary("x"), &mut m)
                    .changed
                    .is_empty()
            );
            assert_eq!(m.body, before.body);
            assert_eq!(m.headers, before.headers);
        }
    }

    #[test]
    fn every_skip_is_in_all() {
        // A new variant fails to build here until it is listed in `ALL`.
        let listed = |k: BodySkip| match k {
            BodySkip::Large
            | BodySkip::Slow
            | BodySkip::SlowUnsized
            | BodySkip::Streaming
            | BodySkip::StreamingRequest
            | BodySkip::BufferFull
            | BodySkip::Brotli
            | BodySkip::Zstd
            | BodySkip::Encoding
            | BodySkip::Broken => BodySkip::ALL.contains(&k),
        };
        assert!(BodySkip::ALL.into_iter().all(listed));
        let mut notes: Vec<&str> = BodySkip::ALL.iter().map(|k| k.note()).collect();
        notes.sort_unstable();
        notes.dedup();
        assert_eq!(notes.len(), BodySkip::ALL.len(), "each note is its own");
    }

    #[test]
    fn body_skip_says_why() {
        let set = compile(&[rule(
            RuleSide::Response,
            RuleTarget::Body,
            MatchMode::Regex,
            ".*",
            "x",
        )]);
        let big = vec![b'a'; MAX_EDIT_BODY + 1];
        let cases: [(Vec<Header>, &[u8], BodySkip); 6] = [
            (vec![h("Content-Encoding", "br")], b"abc", BodySkip::Brotli),
            (vec![h("Content-Encoding", "zstd")], b"abc", BodySkip::Zstd),
            (
                vec![h("Content-Encoding", "gzip, br")],
                b"abc",
                BodySkip::Encoding,
            ),
            (
                vec![h("Content-Encoding", "gzip"), h("Content-Encoding", "br")],
                b"abc",
                BodySkip::Encoding,
            ),
            (
                vec![h("Content-Encoding", "gzip")],
                b"abc",
                BodySkip::Broken,
            ),
            (vec![], &big, BodySkip::Large),
        ];
        for (headers, body, why) in cases {
            let mut m = res(headers, Some(body));
            let out = set.apply(RuleSide::Response, &summary("x"), &mut m);
            assert!(out.changed.is_empty());
            assert_eq!(out.body_skipped, Some(why));
        }
        assert_eq!(
            BodySkip::Brotli.note(),
            "Body rules skipped: br-encoded body"
        );
        // A body the rules could read has no skip.
        let mut m = res(vec![], Some(b"abc"));
        let out = set.apply(RuleSide::Response, &summary("x"), &mut m);
        assert_eq!(out.body_skipped, None);
    }

    #[test]
    fn nested_quantifier_runs_in_linear_time() {
        let set = compile(&[rule(
            RuleSide::Request,
            RuleTarget::Body,
            MatchMode::Regex,
            "(a+)+$",
            "x",
        )]);
        let mut body = vec![b'a'; MAX_BODY];
        body.push(b'!');
        let mut m = req(vec![], Some(&body));
        let t = Instant::now();
        set.apply(RuleSide::Request, &summary("x"), &mut m);
        assert!(t.elapsed().as_millis() < 200, "{:?}", t.elapsed());
    }

    const MAX_BODY: usize = 1024 * 1024 - 1;

    #[test]
    fn pattern_over_1000_chars_is_refused() {
        let long = "a".repeat(1001);
        let err = RuleSet::compile(
            &[rule(
                RuleSide::Request,
                RuleTarget::Body,
                MatchMode::Literal,
                &long,
                "b",
            )],
            all(),
        )
        .expect_err("refused");
        assert_eq!(err[0].index, 0);
        let ok = "a".repeat(1000);
        assert!(
            RuleSet::compile(
                &[rule(
                    RuleSide::Request,
                    RuleTarget::Body,
                    MatchMode::Literal,
                    &ok,
                    "b"
                )],
                all()
            )
            .is_ok()
        );
    }

    #[test]
    fn compiled_size_limit_refuses_a_huge_pattern() {
        let err = RuleSet::compile(
            &[rule(
                RuleSide::Request,
                RuleTarget::Body,
                MatchMode::Regex,
                r"\w{1000}{1000}",
                "b",
            )],
            all(),
        )
        .expect_err("refused");
        assert_eq!(err[0].index, 0);
    }

    #[test]
    fn output_over_cap_drops_the_change() {
        let set = compile(&[rule(
            RuleSide::Request,
            RuleTarget::Body,
            MatchMode::Literal,
            "a",
            &"b".repeat(4000),
        )]);
        let mut m = req(vec![], Some(&vec![b'a'; 600]));
        assert!(
            set.apply(RuleSide::Request, &summary("x"), &mut m)
                .changed
                .is_empty()
        );
        assert_eq!(m.body.as_deref(), Some(&vec![b'a'; 600][..]));
        // Empty matches over a large body can't blow up either.
        let set = compile(&[rule(
            RuleSide::Request,
            RuleTarget::Body,
            MatchMode::Regex,
            "x*",
            &"z".repeat(4000),
        )]);
        let mut m = req(vec![], Some(&vec![b'a'; 100_000]));
        assert!(
            set.apply(RuleSide::Request, &summary("x"), &mut m)
                .changed
                .is_empty()
        );
    }

    #[test]
    fn disabled_rules_do_nothing() {
        let mut r = rule(
            RuleSide::Request,
            RuleTarget::Body,
            MatchMode::Literal,
            "a",
            "b",
        );
        r.enabled = false;
        let set = compile(&[r]);
        assert!(!set.needs_body(RuleSide::Request));
        let mut m = req(vec![], Some(b"a"));
        assert!(
            set.apply(RuleSide::Request, &summary("x"), &mut m)
                .changed
                .is_empty()
        );
        assert_eq!(m.body.as_deref(), Some(&b"a"[..]));
    }

    #[test]
    fn scope_limits_a_rule() {
        let mut r = rule(
            RuleSide::Request,
            RuleTarget::Body,
            MatchMode::Literal,
            "a",
            "b",
        );
        r.scope = "host:api.example.com".into();
        let scope: ScopeFn = Arc::new(|_, f| f.host == "api.example.com");
        let set = RuleSet::compile(&[r], scope).expect("compiles");
        let mut m = req(vec![], Some(b"a"));
        assert!(
            set.apply(RuleSide::Request, &summary("other.com"), &mut m)
                .changed
                .is_empty()
        );
        assert_eq!(
            set.apply(RuleSide::Request, &summary("api.example.com"), &mut m)
                .changed,
            vec![0]
        );
        assert_eq!(m.body.as_deref(), Some(&b"b"[..]));
        assert!(set.needs_body(RuleSide::Request));
        assert!(!set.needs_body(RuleSide::Response));
    }

    #[test]
    fn rules_apply_in_order() {
        let set = compile(&[
            rule(
                RuleSide::Request,
                RuleTarget::Body,
                MatchMode::Literal,
                "a",
                "b",
            ),
            rule(
                RuleSide::Request,
                RuleTarget::Body,
                MatchMode::Literal,
                "b",
                "c",
            ),
            rule(
                RuleSide::Response,
                RuleTarget::Body,
                MatchMode::Literal,
                "c",
                "d",
            ),
        ]);
        let mut m = req(vec![], Some(b"a"));
        assert_eq!(
            set.apply(RuleSide::Request, &summary("x"), &mut m).changed,
            vec![0, 1]
        );
        assert_eq!(m.body.as_deref(), Some(&b"c"[..]));
    }

    #[test]
    fn rules_101_are_refused() {
        let rules: Vec<Rule> = (0..101)
            .map(|_| {
                rule(
                    RuleSide::Request,
                    RuleTarget::Body,
                    MatchMode::Literal,
                    "a",
                    "b",
                )
            })
            .collect();
        assert!(RuleSet::compile(&rules, all()).is_err());
        assert!(RuleSet::compile(&rules[..100], all()).is_ok());
    }

    #[test]
    fn presets_compile_and_do_what_their_names_say() {
        let p = presets();
        assert_eq!(p.len(), 5);
        let set = compile(&p);
        let f = summary("x");
        let mut m = req(
            vec![
                h("If-None-Match", "\"x\""),
                h("If-Modified-Since", "now"),
                h("User-Agent", "Real"),
                h("Accept-Encoding", "gzip, br"),
                h("Accept", "*/*"),
            ],
            None,
        );
        set.apply(RuleSide::Request, &f, &mut m);
        assert!(value(&m, "if-none-match").is_none());
        assert!(value(&m, "if-modified-since").is_none());
        assert_eq!(value(&m, "user-agent"), Some(&b"AndroidEmulator-test"[..]));
        assert_eq!(value(&m, "accept-encoding"), Some(&b"identity"[..]));
        assert_eq!(value(&m, "accept"), Some(&b"*/*"[..]));
        let mut m = res(
            vec![h("Strict-Transport-Security", "max-age=1"), h("A", "b")],
            Some(br#"{"enabled": false, "isPremium":false,"debug" :false,"other":false}"#),
        );
        set.apply(RuleSide::Response, &f, &mut m);
        assert!(value(&m, "strict-transport-security").is_none());
        assert_eq!(
            m.body.as_deref(),
            Some(&br#"{"enabled": true, "isPremium": true,"debug": true,"other":false}"#[..])
        );
    }

    #[test]
    fn rule_body_decodes_within_the_cap() {
        assert_eq!(rule_body(None, b"abc").as_deref(), Some(&b"abc"[..]));
        assert_eq!(
            rule_body(Some("identity"), b"abc").as_deref(),
            Some(&b"abc"[..])
        );
        assert_eq!(
            rule_body(Some("GZIP"), &gz(b"hi")).as_deref(),
            Some(&b"hi"[..])
        );
        assert_eq!(rule_body(Some("br"), b"abc"), None);
        assert_eq!(rule_body(Some("gzip"), b"not gzip"), None);
        let big = gz(&vec![0u8; 2 * 1024 * 1024]);
        assert_eq!(rule_body(Some("gzip"), &big), None);
    }

    #[test]
    fn debug_hides_find_and_replace_text() {
        let r = rule(
            RuleSide::Request,
            RuleTarget::Body,
            MatchMode::Literal,
            "FINDSECRET",
            "REPLSECRET",
        );
        let d = format!("{r:?}");
        assert!(!d.contains("SECRET"), "{d}");
        assert!(d.contains("10"), "{d}");
    }

    #[test]
    fn start_line_rule_cannot_inject_headers() {
        let set = compile(&[rule(
            RuleSide::Request,
            RuleTarget::StartLine,
            MatchMode::Literal,
            "POST /a HTTP/1.1",
            "GET / HTTP/1.1\r\nTransfer-Encoding: chunked",
        )]);
        let mut m = req(vec![], None);
        assert!(
            set.apply(RuleSide::Request, &summary("x"), &mut m)
                .changed
                .is_empty()
        );
        assert_eq!(m.start_line, "POST /a HTTP/1.1");
        for bad in ["200 OK\r\nContent-Length: 0", "200 OK\nX: y", "200 O\u{0}K"] {
            let set = compile(&[rule(
                RuleSide::Response,
                RuleTarget::StartLine,
                MatchMode::Literal,
                "200 OK",
                bad,
            )]);
            let mut m = res(vec![], None);
            assert!(
                set.apply(RuleSide::Response, &summary("x"), &mut m)
                    .changed
                    .is_empty()
            );
            assert_eq!(m.start_line, "HTTP/1.1 200 OK");
        }
    }

    #[test]
    fn header_rule_cannot_set_content_length_or_transfer_encoding() {
        for (find, repl) in [
            ("(?i)^content-length:.*$", "Content-Length: 5"),
            ("(?i)^x-a:.*$", "Content-Length: 5"),
            ("(?i)^x-a:.*$", "Transfer-Encoding: chunked"),
            ("(?i)^content-length:.*$", ""),
        ] {
            let set = compile(&[rule(
                RuleSide::Request,
                RuleTarget::HeaderLine,
                MatchMode::Regex,
                find,
                repl,
            )]);
            let mut m = req(vec![h("Content-Length", "3"), h("X-A", "1")], None);
            assert!(
                set.apply(RuleSide::Request, &summary("x"), &mut m)
                    .changed
                    .is_empty()
            );
            assert_eq!(m.headers, vec![h("Content-Length", "3"), h("X-A", "1")]);
        }
        for line in [
            "Content-Length: 5",
            "Transfer-Encoding: x",
            "Connection: close",
        ] {
            assert!(
                RuleSet::compile(
                    &[rule(
                        RuleSide::Request,
                        RuleTarget::AddHeader,
                        MatchMode::Literal,
                        "",
                        line
                    )],
                    all()
                )
                .is_err(),
                "{line}"
            );
        }
    }

    #[test]
    fn add_header_host_is_refused_at_compile() {
        let err = RuleSet::compile(
            &[rule(
                RuleSide::Request,
                RuleTarget::AddHeader,
                MatchMode::Literal,
                "",
                "host: evil.example",
            )],
            all(),
        )
        .expect_err("refused");
        assert_eq!(err[0].index, 0);
    }

    #[test]
    fn header_rule_cannot_remove_or_change_host() {
        for repl in ["", "Host: evil.example"] {
            let set = compile(&[rule(
                RuleSide::Request,
                RuleTarget::HeaderLine,
                MatchMode::Regex,
                "(?i)^host:.*$",
                repl,
            )]);
            let mut m = req(vec![h("Host", "a.example"), h("X", "1")], None);
            assert!(
                set.apply(RuleSide::Request, &summary("x"), &mut m)
                    .changed
                    .is_empty()
            );
            assert_eq!(m.headers, vec![h("Host", "a.example"), h("X", "1")]);
        }
    }

    #[test]
    fn framing_is_recomputed_after_a_header_change() {
        let set = compile(&[rule(
            RuleSide::Request,
            RuleTarget::HeaderLine,
            MatchMode::Regex,
            "(?i)^x:.*$",
            "X: 2",
        )]);
        let mut m = req(
            vec![
                h("Content-Length", "999"),
                h("Content-Length", "1"),
                h("Transfer-Encoding", "chunked"),
                h("X", "1"),
            ],
            Some(b"abc"),
        );
        assert_eq!(
            set.apply(RuleSide::Request, &summary("x"), &mut m).changed,
            vec![0]
        );
        let lengths: Vec<_> = m
            .headers
            .iter()
            .filter(|x| x.name.eq_ignore_ascii_case("content-length"))
            .collect();
        assert_eq!(lengths.len(), 1);
        assert_eq!(lengths[0].value, b"3");
        assert!(value(&m, "transfer-encoding").is_none());
        // Without a buffered body framing is left as it was.
        let mut m = req(vec![h("Content-Length", "9"), h("X", "1")], None);
        set.apply(RuleSide::Request, &summary("x"), &mut m);
        assert_eq!(value(&m, "content-length"), Some(&b"9"[..]));
    }

    #[test]
    fn start_line_rule_cannot_switch_to_head_or_304() {
        let set = compile(&[rule(
            RuleSide::Request,
            RuleTarget::StartLine,
            MatchMode::Literal,
            "POST",
            "HEAD",
        )]);
        let mut m = req(vec![], None);
        assert!(
            set.apply(RuleSide::Request, &summary("x"), &mut m)
                .changed
                .is_empty()
        );
        assert_eq!(m.start_line, "POST /a HTTP/1.1");
        let set = compile(&[rule(
            RuleSide::Request,
            RuleTarget::StartLine,
            MatchMode::Literal,
            "/a",
            "http://evil.example/a",
        )]);
        assert!(
            set.apply(RuleSide::Request, &summary("x"), &mut m)
                .changed
                .is_empty()
        );
        for repl in ["304 Not Modified", "204 No Content"] {
            let set = compile(&[rule(
                RuleSide::Response,
                RuleTarget::StartLine,
                MatchMode::Literal,
                "200 OK",
                repl,
            )]);
            let mut m = res(vec![], None);
            assert!(
                set.apply(RuleSide::Response, &summary("x"), &mut m)
                    .changed
                    .is_empty()
            );
            assert_eq!(m.start_line, "HTTP/1.1 200 OK");
        }
    }

    #[test]
    fn quadratic_pattern_is_stopped_by_the_time_budget() {
        let set = compile(&[rule(
            RuleSide::Request,
            RuleTarget::Body,
            MatchMode::Regex,
            "[a-z]*0|[a-z]",
            "x",
        )]);
        let body = vec![b'a'; 1024 * 1024];
        let mut m = req(vec![], Some(&body));
        let t = Instant::now();
        let out = set.apply(RuleSide::Request, &summary("x"), &mut m);
        assert!(t.elapsed().as_millis() < 1000, "{:?}", t.elapsed());
        assert!(out.timed_out);
        assert!(out.changed.is_empty());
        assert_eq!(m.body.as_deref(), Some(&body[..]));
    }

    #[test]
    fn two_content_encoding_headers_skip_body_rules() {
        let set = compile(&[rule(
            RuleSide::Response,
            RuleTarget::Body,
            MatchMode::Literal,
            "a",
            "b",
        )]);
        let mut m = res(
            vec![
                h("Content-Encoding", "identity"),
                h("Content-Encoding", "gzip"),
            ],
            Some(b"a"),
        );
        assert!(
            set.apply(RuleSide::Response, &summary("x"), &mut m)
                .changed
                .is_empty()
        );
    }

    #[test]
    fn multi_member_gzip_is_decoded_whole() {
        let mut two = gz(b"one ");
        two.extend(gz(b"two"));
        assert_eq!(
            rule_body(Some("gzip"), &two).as_deref(),
            Some(&b"one two"[..])
        );
    }
}
