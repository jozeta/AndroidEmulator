//! `frida-inject`'s output, one line at a time. `console.log` text comes
//! out as plain text; `send(x)` as one JSON line `{"type":"send","payload":x}`;
//! a script error as `{"type":"error","description":…,…}`.
//!
//! Only a send whose payload is an object with `"aemu": 1` and a known
//! `kind` is an event; everything else is a log line. A bare payload without
//! the send envelope is only text. But `frida-inject` prints a log
//! message's text raw, so a `console.log` of a whole envelope, or of text
//! with a newline before one, prints a line byte for byte the same as a
//! real send. Two rules keep app text from passing for our events:
//!
//! - Bypass and trace runs ([`parse_inject_line`]): our scripts never
//!   `console.log` anything (a test checks for `console.`); app values go
//!   only inside `send` fields, as escaped JSON.
//! - Custom script runs ([`parse_script_line`]): the runner sends every
//!   console line as our `log` event (escaped, one line), and every event
//!   of ours carries the run's [`RunNonce`]; an event-shaped line without
//!   it is console text.
//!
//! The target app shares its address space with the agent anyway: events
//! are untrusted display data, never commands. A line longer than
//! [`MAX_LINE`] is not parsed at all. Every string returned is made plain
//! (control and direction characters neutralised) and capped.

use crate::bundle::BypassPart;
use crate::script::RunNonce;
use crate::text::{plain_bytes, plain_chars};
use crate::trace::{Preset, TraceEvent};
use serde_json::{Map, Value};

/// Longest line parsed, in bytes; longer ones are log lines.
pub const MAX_LINE: usize = 64 * 1024;
/// Longest log line kept, in bytes.
pub const LOG_MAX_BYTES: usize = 4 * 1024;
/// Longest error description kept, in bytes.
pub const ERROR_MAX_BYTES: usize = 1024;
/// Most names in each list of a bypass part's report.
const LIST_MAX: usize = 64;
/// Longest name of a hook, in chars.
const NAME_MAX_CHARS: usize = 200;
/// Longest host name, in chars (DNS limit).
const HOST_MAX_CHARS: usize = 253;
/// Shown for a script error without a description.
const ERROR_WITHOUT_TEXT: &str = "The script failed";

/// One line of `frida-inject`'s output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InjectLine {
    Event(ScriptEvent),
    /// Plain text, at most [`LOG_MAX_BYTES`].
    Log(String),
    /// A script or Frida error, at most [`ERROR_MAX_BYTES`].
    Error(String),
}

/// What our scripts send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptEvent {
    /// One bypass part's hooks: placed and not found (once per part and
    /// run).
    HooksReady {
        part: BypassPart,
        hooked: Vec<String>,
        missing: Vec<String>,
    },
    /// A bypass hook did its work: a pinning check passed (with the host
    /// when the check named one), root or the secure flag was hidden.
    Hit {
        what: String,
        host: Option<String>,
    },
    Trace(TraceEvent),
    /// The trace script loaded and installed its presets (sent once, at
    /// load): Frida started it, so a later error is a hook's, not Frida's.
    Ready,
    /// The script dropped this many events over its rate.
    Dropped(u64),
}

/// Reads one output line (a trailing `\r` or `\n` is ignored). Never panics.
pub fn parse_inject_line(line: &str) -> InjectLine {
    let line = line.trim_end_matches(['\r', '\n']);
    let log = || InjectLine::Log(plain_bytes(line, LOG_MAX_BYTES));
    let Some(msg) = json_object(line) else {
        return log();
    };
    match msg.get("type").and_then(Value::as_str) {
        Some("send") => match msg.get("payload").and_then(event) {
            Some(e) => InjectLine::Event(e),
            None => log(),
        },
        Some("error") => {
            let text = msg
                .get("description")
                .and_then(Value::as_str)
                .filter(|d| !d.is_empty())
                .unwrap_or(ERROR_WITHOUT_TEXT);
            InjectLine::Error(plain_bytes(text, ERROR_MAX_BYTES))
        }
        _ => log(),
    }
}

/// Longest line of a custom script's output kept, in bytes.
pub const OUTPUT_MAX_BYTES: usize = 4 * 1024;

/// Where a line of a custom script's output came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputKind {
    /// `console.*` (and any line `frida-inject` prints as text).
    Console,
    /// `send(payload)`: a string payload as it is, anything else as
    /// compact JSON.
    Send,
    /// A script error: its description and first stack line.
    Error,
}

/// One line of `frida-inject`'s output in a custom script run (M6
/// decision 5). Only `ready`, `dropped`, the bypass parts' reports and
/// `hit` are events; anything else, a forged trace event included, is the
/// script's output text. Every text is plain and at most
/// [`OUTPUT_MAX_BYTES`]. `Debug` shows lengths only: a script's output can
/// hold anything the app holds.
#[derive(Clone, PartialEq, Eq)]
pub enum ScriptLine {
    Output {
        kind: OutputKind,
        text: String,
    },
    Ready,
    /// Lines the run dropped over its caps: the runner's count of the
    /// script's output and errors and `common.js`'s count of hook events,
    /// each reported once a second (the host adds them up).
    Dropped(u64),
    Hooks {
        part: BypassPart,
        hooked: Vec<String>,
        missing: Vec<String>,
    },
    Hit {
        what: String,
        host: Option<String>,
    },
}

impl std::fmt::Debug for ScriptLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let lens = |v: &[String]| v.iter().map(String::len).collect::<Vec<_>>();
        match self {
            ScriptLine::Output { kind, text } => f
                .debug_struct("Output")
                .field("kind", kind)
                .field("text_len", &text.len())
                .finish(),
            ScriptLine::Ready => f.write_str("Ready"),
            ScriptLine::Dropped(n) => f.debug_tuple("Dropped").field(n).finish(),
            ScriptLine::Hooks {
                part,
                hooked,
                missing,
            } => f
                .debug_struct("Hooks")
                .field("part", part)
                .field("hooked_lens", &lens(hooked))
                .field("missing_lens", &lens(missing))
                .finish(),
            ScriptLine::Hit { what, host } => f
                .debug_struct("Hit")
                .field("what_len", &what.len())
                .field("host_len", &host.as_ref().map(String::len))
                .finish(),
        }
    }
}

/// Our event kinds in a custom script run: each needs the run's nonce.
const NONCE_KINDS: [&str; 5] = ["ready", "dropped", "hooks", "hit", "log"];

/// Reads one output line of a custom script run whose events carry `nonce`
/// (a trailing `\r` or `\n` is ignored). A send whose payload has
/// `"aemu": 1` and one of our event kinds but not the run's nonce is
/// console text: whatever printed it, it isn't ours. Never panics.
pub fn parse_script_line(line: &str, nonce: &RunNonce) -> ScriptLine {
    let line = line.trim_end_matches(['\r', '\n']);
    let console = || ScriptLine::Output {
        kind: OutputKind::Console,
        text: plain_bytes(line, OUTPUT_MAX_BYTES),
    };
    let Some(msg) = json_object(line) else {
        return console();
    };
    match msg.get("type").and_then(Value::as_str) {
        Some("send") => {
            let payload = msg.get("payload").unwrap_or(&Value::Null);
            match stamp(payload, nonce) {
                Stamp::None => {}
                Stamp::Forged => return console(),
                Stamp::Ours if kind_of(payload) == Some("log") => {
                    return match payload.get("text").and_then(Value::as_str) {
                        Some(text) => ScriptLine::Output {
                            kind: OutputKind::Console,
                            text: plain_bytes(text, OUTPUT_MAX_BYTES),
                        },
                        None => ScriptLine::Output {
                            kind: OutputKind::Send,
                            text: payload_text(payload),
                        },
                    };
                }
                Stamp::Ours => {}
            }
            match event(payload) {
                Some(ScriptEvent::Ready) => ScriptLine::Ready,
                Some(ScriptEvent::Dropped(n)) => ScriptLine::Dropped(n),
                Some(ScriptEvent::HooksReady {
                    part,
                    hooked,
                    missing,
                }) => ScriptLine::Hooks {
                    part,
                    hooked,
                    missing,
                },
                Some(ScriptEvent::Hit { what, host }) => ScriptLine::Hit { what, host },
                // A script run has no trace: it is the script's text.
                Some(ScriptEvent::Trace(_)) | None => ScriptLine::Output {
                    kind: OutputKind::Send,
                    text: payload_text(payload),
                },
            }
        }
        Some("error") => ScriptLine::Output {
            kind: OutputKind::Error,
            text: error_text(&msg),
        },
        _ => console(),
    }
}

/// Whether a send payload is one of our events: not event-shaped, carrying
/// the run's nonce, or event-shaped without it.
enum Stamp {
    None,
    Ours,
    Forged,
}

/// The `kind` of a payload with `"aemu": 1`.
fn kind_of(payload: &Value) -> Option<&str> {
    let p = payload.as_object()?;
    if p.get("aemu").and_then(Value::as_u64) != Some(1) {
        return None;
    }
    p.get("kind")?.as_str()
}

fn stamp(payload: &Value, nonce: &RunNonce) -> Stamp {
    match kind_of(payload) {
        Some(kind) if NONCE_KINDS.contains(&kind) => {
            if payload.get("nonce").and_then(Value::as_str) == Some(nonce.expose()) {
                Stamp::Ours
            } else {
                Stamp::Forged
            }
        }
        _ => Stamp::None,
    }
}

/// `line` as a JSON object, if it is one within [`MAX_LINE`] (a lone
/// surrogate escape read as U+FFFD).
pub(crate) fn json_object(line: &str) -> Option<Map<String, Value>> {
    if line.len() > MAX_LINE || !line.starts_with('{') {
        return None;
    }
    // serde_json refuses nesting deeper than 128, so hostile input can't
    // exhaust the stack. A lone surrogate escape (an app string a script
    // didn't repair) makes serde_json refuse the whole line: it is read
    // again with U+FFFD.
    let parsed =
        serde_json::from_str::<Value>(line).or_else(|e| match repair_lone_surrogates(line) {
            Some(fixed) => serde_json::from_str::<Value>(&fixed),
            None => Err(e),
        });
    match parsed {
        Ok(Value::Object(msg)) => Some(msg),
        _ => None,
    }
}

/// A send payload as text: a string as it is, anything else as compact
/// JSON (strings inside stay escaped), plain and cut.
fn payload_text(payload: &Value) -> String {
    match payload {
        Value::String(s) => plain_bytes(s, OUTPUT_MAX_BYTES),
        other => plain_bytes(&other.to_string(), OUTPUT_MAX_BYTES),
    }
}

/// A Frida error message as one line: the description, then the first
/// stack frame (`at …`), else the file and line.
fn error_text(msg: &Map<String, Value>) -> String {
    let description = msg
        .get("description")
        .and_then(Value::as_str)
        .filter(|d| !d.is_empty())
        .unwrap_or(ERROR_WITHOUT_TEXT);
    let frame = msg
        .get("stack")
        .and_then(Value::as_str)
        .and_then(|s| {
            s.lines()
                .map(str::trim)
                .find(|l| l.starts_with("at "))
                .map(str::to_owned)
        })
        .or_else(|| {
            let file = msg.get("fileName")?.as_str()?;
            match msg.get("lineNumber").and_then(Value::as_u64) {
                Some(n) => Some(format!("at {file}:{n}")),
                None => Some(format!("at {file}")),
            }
        });
    // Each part is cut first so nothing large is copied.
    let description = crate::text::cut_bytes(description, OUTPUT_MAX_BYTES);
    let text = match frame {
        Some(f) => format!(
            "{description} {}",
            crate::text::cut_bytes(&f, OUTPUT_MAX_BYTES)
        ),
        None => description.to_owned(),
    };
    plain_bytes(&text, OUTPUT_MAX_BYTES)
}

/// The 4 hex digits of a `\uXXXX` escape starting at byte `at` of `s`.
fn escape_at(s: &str, at: usize) -> Option<u16> {
    let hex = s.get(at..)?.strip_prefix("\\u")?.get(..4)?;
    u16::from_str_radix(hex, 16).ok()
}

/// `line` with every unpaired `\uD800`–`\uDFFF` escape replaced by
/// `�`; `None` when there is none. Other escapes (including `\\`) are
/// copied as they are.
fn repair_lone_surrogates(line: &str) -> Option<String> {
    let mut out = String::with_capacity(line.len());
    let mut changed = false;
    let mut i = 0;
    while let Some(rest) = line.get(i..) {
        let Some(pos) = rest.find('\\') else {
            out.push_str(rest);
            break;
        };
        out.push_str(rest.get(..pos)?);
        i += pos;
        match escape_at(line, i) {
            Some(0xD800..=0xDBFF) => match escape_at(line, i + 6) {
                Some(0xDC00..=0xDFFF) => {
                    out.push_str(line.get(i..i + 12)?);
                    i += 12;
                }
                _ => {
                    out.push_str("\\uFFFD");
                    changed = true;
                    i += 6;
                }
            },
            Some(0xDC00..=0xDFFF) => {
                out.push_str("\\uFFFD");
                changed = true;
                i += 6;
            }
            _ => {
                // Any other escape: the backslash and the next char as they
                // are (so `\\u…` stays an escaped backslash).
                let next = line.get(i + 1..)?.chars().next().map_or(0, char::len_utf8);
                out.push_str(line.get(i..i + 1 + next)?);
                i += 1 + next;
            }
        }
    }
    changed.then_some(out)
}

/// A send payload as one of our events.
fn event(payload: &Value) -> Option<ScriptEvent> {
    let p = payload.as_object()?;
    if p.get("aemu").and_then(Value::as_u64) != Some(1) {
        return None;
    }
    match p.get("kind")?.as_str()? {
        "hooks" => Some(ScriptEvent::HooksReady {
            part: BypassPart::from_id(p.get("part")?.as_str()?)?,
            hooked: names(p.get("hooked")?)?,
            missing: names(p.get("missing")?)?,
        }),
        "hit" => Some(ScriptEvent::Hit {
            what: plain_chars(p.get("what")?.as_str()?, NAME_MAX_CHARS),
            host: match p.get("host") {
                None | Some(Value::Null) => None,
                Some(h) => Some(plain_chars(h.as_str()?, HOST_MAX_CHARS)),
            },
        }),
        "dropped" => Some(ScriptEvent::Dropped(p.get("n")?.as_u64()?)),
        "ready" => Some(ScriptEvent::Ready),
        "trace" => trace(p).map(ScriptEvent::Trace),
        _ => None,
    }
}

/// A list of strings, capped in count and length; `None` if it isn't one.
fn names(v: &Value) -> Option<Vec<String>> {
    let items = v.as_array()?;
    let mut out = Vec::with_capacity(items.len().min(LIST_MAX));
    for item in items {
        let s = item.as_str()?;
        if out.len() < LIST_MAX {
            out.push(plain_chars(s, NAME_MAX_CHARS));
        }
    }
    Some(out)
}

/// An argument or return value as text: strings as they are, anything else
/// as compact JSON; cut later by `TraceEvent::capped`.
fn value_text(v: &Value) -> String {
    match v {
        Value::String(s) => plain_chars(s, crate::trace::ARG_MAX_CHARS),
        other => plain_chars(&other.to_string(), crate::trace::ARG_MAX_CHARS),
    }
}

/// `{"kind":"trace","p":…,"api":…,"args":[…],"ret":…,"tid":…,"ts":…}`.
fn trace(p: &Map<String, Value>) -> Option<TraceEvent> {
    let preset = Preset::from_id(p.get("p")?.as_str()?)?;
    let api = p.get("api")?.as_str()?;
    let args = match p.get("args") {
        None | Some(Value::Null) => Vec::new(),
        Some(a) => a
            .as_array()?
            .iter()
            .take(crate::trace::MAX_ARGS)
            .map(value_text)
            .collect(),
    };
    let ret = match p.get("ret") {
        None | Some(Value::Null) => None,
        Some(r) => Some(value_text(r)),
    };
    let thread = p
        .get("tid")
        .and_then(Value::as_u64)
        .and_then(|t| u32::try_from(t).ok());
    let ts = p.get("ts")?;
    let at_ms = ts.as_i64().or_else(|| {
        ts.as_f64()
            .filter(|f| f.is_finite() && f.abs() < 9.0e15)
            // Checked above: within i64 and exact enough for ms.
            .map(|f| f as i64)
    })?;
    Some(
        TraceEvent {
            at_ms,
            preset,
            api: api.to_owned(),
            args,
            ret,
            thread,
        }
        .capped(),
    )
}

#[cfg(test)]
#[path = "output_tests.rs"]
mod tests;
