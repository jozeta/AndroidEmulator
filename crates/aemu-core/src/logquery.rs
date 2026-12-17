//! The log query language: one line of text that filters logcat lines.
//!
//! Tokens are separated by spaces and all must match (AND):
//!
//! - `word` matches the tag or the message, ignoring case; `-word` excludes.
//! - `tag:x`, `message:x` (substring, ignoring case); `tag~:regex`,
//!   `message~:regex` (regular expression, case-insensitive unless `(?-i)`).
//! - `level:warn` keeps that level and above (`v d i w e f` or the names).
//! - `age:5m` keeps lines at most that old relative to the newest line
//!   (`s`, `m`, `h`, `d`); `package:mine` or `package:name` keeps the lines
//!   of an app; `pid:123`, `tid:123`; `is:crash|anr|stacktrace|secret|marker`.
//! - `after:"MM-DD HH:MM:SS[.mmm]"` and `before:...` keep lines at or after,
//!   or at or before, a device time (a line whose time can't be read is kept).
//! - A leading `-` negates any keyed token; values may be quoted:
//!   `message:"slow query"`.
//!
//! A bad token becomes a [`QueryError`] and is skipped; the rest of the query
//! still applies. Regular expressions use the `regex` crate (no backtracking)
//! with size limits, so a hostile pattern cannot freeze the app.

use aemu_adb::{LogLevel, LogLine};
use regex::{Regex, RegexBuilder};

/// The longest query text accepted, in characters.
pub const MAX_QUERY_CHARS: usize = 500;
/// Compiled-size limit of one user-typed regular expression.
const REGEX_LIMIT: usize = 1 << 20;

/// What `is:` can ask about a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsKey {
    Crash,
    Anr,
    Stacktrace,
    Secret,
    Marker,
}

/// Facts about a line that the query cannot compute from the line alone.
pub trait LineFacts {
    fn kind_is(&self, which: IsKey) -> bool;
    fn has_secret(&self) -> bool;
    /// Whether the line's process belongs to the package `pkg`.
    fn pid_in_package(&self, pkg: &str) -> bool;
    /// The line's tag in lower case, when the caller keeps it (saves a copy
    /// per test). `None`: the query lower-cases the tag itself.
    fn lower_tag(&self) -> Option<&str> {
        None
    }
    /// Like [`lower_tag`](Self::lower_tag), for the message.
    fn lower_message(&self) -> Option<&str> {
        None
    }
}

/// A token that could not be used, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryError {
    pub token: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
enum Matcher {
    /// Lower-cased text; compared with the lower-cased field.
    Sub(String),
    Re(Regex),
}

impl Matcher {
    /// `lower` is `field` in lower case, when already known.
    fn is_match(&self, field: &str, lower: Option<&str>) -> bool {
        match (self, lower) {
            (Matcher::Sub(s), Some(l)) => l.contains(s.as_str()),
            (Matcher::Sub(s), None) => field.to_lowercase().contains(s.as_str()),
            (Matcher::Re(r), _) => r.is_match(field),
        }
    }
}

#[derive(Debug, Clone)]
enum Test {
    Tag(Matcher),
    Message(Matcher),
    /// Tag or message.
    Any(Matcher),
    Level(LogLevel),
    AgeMs(u64),
    /// At or after this time ([`parse_log_time_ms`]).
    After(u64),
    /// At or before this time.
    Before(u64),
    Package(String),
    Pid(u32),
    Tid(u32),
    Is(IsKey),
}

#[derive(Debug, Clone)]
struct Condition {
    negated: bool,
    test: Test,
}

/// A parsed query.
#[derive(Debug, Clone, Default)]
pub struct LogQuery {
    conditions: Vec<Condition>,
}

impl LogQuery {
    /// Parses `text`. `context` is the package `package:mine` means, if an
    /// app is selected.
    pub fn parse(text: &str, context: Option<&str>) -> (LogQuery, Vec<QueryError>) {
        let mut errors = vec![];
        if text.chars().count() > MAX_QUERY_CHARS {
            errors.push(QueryError {
                token: text.chars().take(20).collect::<String>() + "...",
                reason: format!("query is longer than {MAX_QUERY_CHARS} characters"),
            });
            return (LogQuery::default(), errors);
        }
        let mut conditions = vec![];
        for tok in tokenize(text) {
            if tok.unterminated {
                errors.push(QueryError {
                    token: tok.raw,
                    reason: "unbalanced quote".into(),
                });
                continue;
            }
            match parse_token(&tok, context) {
                Ok(Some(c)) => conditions.push(c),
                Ok(None) => {}
                Err(reason) => errors.push(QueryError {
                    token: tok.raw,
                    reason,
                }),
            }
        }
        (LogQuery { conditions }, errors)
    }

    /// Whether a condition measures the age of lines against the newest line:
    /// the result of a line then changes as new lines arrive.
    pub fn has_age(&self) -> bool {
        self.conditions
            .iter()
            .any(|c| matches!(c.test, Test::AgeMs(_)))
    }

    /// Whether the query asks for crashes or ANRs (`is:crash`, `is:anr`, not
    /// negated): the view then shows the whole group of such a line.
    pub fn selects_groups(&self) -> bool {
        self.conditions
            .iter()
            .any(|c| !c.negated && matches!(c.test, Test::Is(IsKey::Crash | IsKey::Anr)))
    }

    /// Whether the query has no usable condition (everything matches).
    pub fn is_empty(&self) -> bool {
        self.conditions.is_empty()
    }

    /// Whether `line` passes every condition. `newest_ms` is the time of the
    /// newest line ([`parse_log_time_ms`]); `age:` is measured against it.
    pub fn matches(&self, line: &LogLine, facts: &dyn LineFacts, newest_ms: u64) -> bool {
        self.conditions
            .iter()
            .all(|c| c.test.holds(line, facts, newest_ms) != c.negated)
    }
}

impl Test {
    fn holds(&self, line: &LogLine, facts: &dyn LineFacts, newest_ms: u64) -> bool {
        match self {
            Test::Tag(m) => m.is_match(&line.tag, facts.lower_tag()),
            Test::Message(m) => m.is_match(&line.message, facts.lower_message()),
            Test::Any(m) => {
                m.is_match(&line.tag, facts.lower_tag())
                    || m.is_match(&line.message, facts.lower_message())
            }
            Test::Level(min) => line.level >= *min,
            Test::AgeMs(max) => match parse_log_time_ms(&line.time) {
                Some(t) if t <= newest_ms => newest_ms - t <= *max,
                // Unknown time, or a wrap over New Year: keep the line.
                _ => true,
            },
            Test::After(from) => parse_log_time_ms(&line.time).is_none_or(|t| t >= *from),
            Test::Before(to) => parse_log_time_ms(&line.time).is_none_or(|t| t <= *to),
            Test::Package(p) => facts.pid_in_package(p),
            Test::Pid(p) => line.pid == *p,
            Test::Tid(t) => line.tid == *t,
            Test::Is(IsKey::Secret) => facts.has_secret(),
            Test::Is(k) => facts.kind_is(*k),
        }
    }
}

/// One space-separated token (shared with the traffic filter).
pub(crate) struct Token {
    /// The token as typed, for error messages.
    pub(crate) raw: String,
    /// The token without quotes.
    pub(crate) text: String,
    /// Byte index in `text` of the first unquoted `:`.
    pub(crate) colon: Option<usize>,
    pub(crate) unterminated: bool,
}

pub(crate) fn tokenize(input: &str) -> Vec<Token> {
    let mut out = vec![];
    let mut chars = input.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        let mut tok = Token {
            raw: String::new(),
            text: String::new(),
            colon: None,
            unterminated: false,
        };
        let mut in_quote = false;
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() && !in_quote {
                break;
            }
            chars.next();
            tok.raw.push(c);
            if c == '"' {
                in_quote = !in_quote;
            } else {
                if c == ':' && !in_quote && tok.colon.is_none() {
                    tok.colon = Some(tok.text.len());
                }
                tok.text.push(c);
            }
        }
        tok.unterminated = in_quote;
        out.push(tok);
    }
    out
}

/// The tokens of a query as typed (quotes kept), split the way
/// [`LogQuery::parse`] splits them: joined with spaces they are the same
/// query.
pub fn query_tokens(text: &str) -> Vec<String> {
    tokenize(text).into_iter().map(|t| t.raw).collect()
}

/// What one token of a query asks for, when it is a plain (not negated)
/// `level:` or `is:` token that parses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenMeaning {
    Level(LogLevel),
    Is(IsKey),
}

/// The meaning of `raw`, one token of [`query_tokens`], read the way the
/// parser reads it. `None` for any other token, negated or quoted ones too.
pub fn token_meaning(raw: &str) -> Option<TokenMeaning> {
    let [tok] = tokenize(raw).try_into().ok()?;
    if tok.unterminated {
        return None;
    }
    match parse_token(&tok, None) {
        Ok(Some(Condition {
            negated: false,
            test,
        })) => match test {
            Test::Level(level) => Some(TokenMeaning::Level(level)),
            Test::Is(key) => Some(TokenMeaning::Is(key)),
            _ => None,
        },
        _ => None,
    }
}

fn build_regex(pattern: &str) -> Result<Matcher, String> {
    RegexBuilder::new(pattern)
        .case_insensitive(true)
        .size_limit(REGEX_LIMIT)
        .dfa_size_limit(REGEX_LIMIT)
        .build()
        .map(Matcher::Re)
        .map_err(|e| {
            // The last line of the error is the plain description.
            let msg = e.to_string();
            let last = msg.lines().last().unwrap_or("invalid pattern").trim();
            format!("invalid regular expression: {last}")
        })
}

fn parse_level(v: &str) -> Option<LogLevel> {
    match v.to_ascii_lowercase().as_str() {
        "v" | "verbose" => Some(LogLevel::Verbose),
        "d" | "debug" => Some(LogLevel::Debug),
        "i" | "info" => Some(LogLevel::Info),
        "w" | "warn" | "warning" => Some(LogLevel::Warn),
        "e" | "error" => Some(LogLevel::Error),
        "f" | "fatal" => Some(LogLevel::Fatal),
        _ => None,
    }
}

const AGE_HELP: &str = "age needs a number and s, m, h or d (for example age:5m)";

fn parse_age_ms(v: &str) -> Result<u64, String> {
    let unit = v.chars().last().ok_or(AGE_HELP)?;
    let num = &v[..v.len() - unit.len_utf8()];
    let mult: u64 = match unit {
        's' => 1_000,
        'm' => 60_000,
        'h' => 3_600_000,
        'd' => 86_400_000,
        _ => return Err(AGE_HELP.into()),
    };
    let n: u64 = num.parse().map_err(|_| AGE_HELP.to_string())?;
    n.checked_mul(mult)
        .ok_or_else(|| "age is too large".to_string())
}

fn parse_is(v: &str) -> Option<IsKey> {
    match v.to_ascii_lowercase().as_str() {
        "crash" => Some(IsKey::Crash),
        "anr" => Some(IsKey::Anr),
        "stacktrace" => Some(IsKey::Stacktrace),
        "secret" => Some(IsKey::Secret),
        "marker" => Some(IsKey::Marker),
        _ => None,
    }
}

const KEYS: [&str; 10] = [
    "tag", "message", "level", "age", "after", "before", "package", "pid", "tid", "is",
];
/// The keys the query knows (for its help).
pub const LOG_QUERY_KEYS: [&str; 10] = KEYS;
/// What `is:` takes.
pub const LOG_IS_VALUES: [&str; 5] = ["crash", "anr", "stacktrace", "secret", "marker"];

/// The query's help, made from its keys: `(example, what it does)`, one
/// pair per key, then plain words, negation and quotes.
pub fn log_query_help() -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = KEYS
        .iter()
        .map(|&key| {
            let (example, what) = match key {
                "tag" => (
                    "tag:Foo  tag~:^Foo".to_string(),
                    "text in the tag; add ~ for a regular expression",
                ),
                "message" => (
                    "message:x  message~:x".into(),
                    "text in the message; add ~ for a regular expression",
                ),
                "level" => ("level:warn".into(), "that level and above (v d i w e f)"),
                "age" => (
                    "age:5m".into(),
                    "lines at most that old by the newest line (s, m, h, d)",
                ),
                "after" => (
                    "after:\"12-16 10:00:05\"".into(),
                    "lines at or after a device time, MM-DD HH:MM:SS with .mmm if you like (quote it)",
                ),
                "before" => (
                    "before:\"12-16 10:00:15.500\"".into(),
                    "lines at or before a device time, the same way",
                ),
                "package" => (
                    "package:name".into(),
                    "lines of an app; package:mine is the app context",
                ),
                "pid" => ("pid:123".into(), "one process"),
                "tid" => ("tid:123".into(), "one thread"),
                "is" => (
                    LOG_IS_VALUES
                        .iter()
                        .map(|v| format!("is:{v}"))
                        .collect::<Vec<_>>()
                        .join("  "),
                    "crashes and ANRs with their stack, stack lines, lines that look like secrets, process markers",
                ),
                other => (format!("{other}:"), "a key"),
            };
            (example, what.to_string())
        })
        .collect();
    out.push(("word".into(), "text in the tag or message".into()));
    out.push((
        "-tag:chatty".into(),
        "a leading - leaves matching lines out (any token)".into(),
    ));
    out.push((
        "message:\"slow query\"".into(),
        "quotes keep spaces in a value".into(),
    ));
    out
}

fn parse_token(tok: &Token, context: Option<&str>) -> Result<Option<Condition>, String> {
    let mut negated = false;
    let mut text = tok.text.as_str();
    let mut colon = tok.colon;
    if let Some(rest) = text.strip_prefix('-')
        && !rest.is_empty()
    {
        negated = true;
        text = rest;
        colon = colon.map(|c| c.saturating_sub(1));
    }
    // A keyed token has a known key before the first unquoted colon.
    if let Some(c) = colon
        && let (Some(key_part), Some(value)) = (text.get(..c), text.get(c + 1..))
    {
        let (key, regex) = match key_part.strip_suffix('~') {
            Some(k) => (k, true),
            None => (key_part, false),
        };
        let key = key.to_ascii_lowercase();
        if KEYS.contains(&key.as_str()) {
            if value.is_empty() {
                return Err(format!("{key}: needs a value"));
            }
            let test = keyed(&key, regex, value, context)?;
            return Ok(Some(Condition { negated, test }));
        }
    }
    if text.is_empty() {
        return Ok(None);
    }
    Ok(Some(Condition {
        negated,
        test: Test::Any(Matcher::Sub(text.to_lowercase())),
    }))
}

fn matcher(regex: bool, value: &str) -> Result<Matcher, String> {
    if regex {
        build_regex(value)
    } else {
        Ok(Matcher::Sub(value.to_lowercase()))
    }
}

fn keyed(key: &str, regex: bool, value: &str, context: Option<&str>) -> Result<Test, String> {
    if regex && !matches!(key, "tag" | "message") {
        return Err(format!("{key}~: is not supported; use {key}:"));
    }
    Ok(match key {
        "tag" => Test::Tag(matcher(regex, value)?),
        "message" => Test::Message(matcher(regex, value)?),
        "level" => Test::Level(
            parse_level(value).ok_or("level is one of verbose, debug, info, warn, error, fatal")?,
        ),
        "age" => Test::AgeMs(parse_age_ms(value)?),
        "after" => Test::After(parse_query_time_ms(value).ok_or(TIME_HELP)?),
        "before" => Test::Before(parse_query_time_ms(value).ok_or(TIME_HELP)?),
        "package" => {
            if value.eq_ignore_ascii_case("mine") {
                match context {
                    Some(p) => Test::Package(p.to_string()),
                    None => return Err("no app selected".into()),
                }
            } else {
                Test::Package(value.to_string())
            }
        }
        "pid" => Test::Pid(
            value
                .parse()
                .map_err(|_| "pid needs a number".to_string())?,
        ),
        "tid" => Test::Tid(
            value
                .parse()
                .map_err(|_| "tid needs a number".to_string())?,
        ),
        "is" => {
            Test::Is(parse_is(value).ok_or("is: is one of crash, anr, stacktrace, secret, marker")?)
        }
        _ => return Err("unknown key".into()),
    })
}

/// What `after:` and `before:` say about a bad time.
pub(crate) const TIME_HELP: &str =
    "a time is like \"12-16 10:00:05\" or \"12-16 10:00:05.250\" (month-day, quoted)";

/// The value of `after:` or `before:`: a logcat time with or without
/// milliseconds, as [`parse_log_time_ms`] counts them. `None` for anything
/// else.
pub(crate) fn parse_query_time_ms(value: &str) -> Option<u64> {
    if value.len() == 14 {
        parse_log_time_ms(&format!("{value}.000"))
    } else {
        parse_log_time_ms(value)
    }
}

/// Milliseconds since January 1 (of an arbitrary year) for a logcat time
/// `MM-DD HH:MM:SS.mmm`. Only differences are meaningful (February always
/// has 29 days here). `None` if the text is not in that form.
pub fn parse_log_time_ms(time: &str) -> Option<u64> {
    const DAYS: [u64; 12] = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let b = time.as_bytes();
    if b.len() != 18
        || b[2] != b'-'
        || b[5] != b' '
        || b[8] != b':'
        || b[11] != b':'
        || b[14] != b'.'
    {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<u64> {
        let s = time.get(r)?;
        if s.bytes().all(|c| c.is_ascii_digit()) {
            s.parse().ok()
        } else {
            None
        }
    };
    let (mo, d, h, mi, s, ms) = (
        num(0..2)?,
        num(3..5)?,
        num(6..8)?,
        num(9..11)?,
        num(12..14)?,
        num(15..18)?,
    );
    if !(1..=12).contains(&mo)
        || d < 1
        || d > DAYS[(mo - 1) as usize]
        || h > 23
        || mi > 59
        || s > 60
    {
        return None;
    }
    let days: u64 = DAYS[..(mo - 1) as usize].iter().sum::<u64>() + (d - 1);
    Some((((days * 24 + h) * 60 + mi) * 60 + s) * 1000 + ms)
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_log_is_value_parses() {
        for v in LOG_IS_VALUES {
            assert!(parse_is(v).is_some(), "is:{v}");
        }
    }

    #[test]
    fn help_names_every_key_and_is_value() {
        let help = log_query_help();
        let text: String = help.iter().map(|(k, w)| format!("{k} {w}\n")).collect();
        for key in LOG_QUERY_KEYS {
            assert!(text.contains(&format!("{key}:")), "{key} in {text}");
        }
        for v in LOG_IS_VALUES {
            assert!(text.contains(&format!("is:{v}")), "is:{v} in {text}");
        }
        assert!(help.iter().all(|(k, w)| !k.is_empty() && !w.is_empty()));
        assert!(text.contains("-"), "negation");
        assert!(text.contains('"'), "quotes");
    }

    #[test]
    fn help_lists_after_and_before() {
        let text: String = log_query_help()
            .iter()
            .map(|(k, w)| format!("{k} {w}\n"))
            .collect();
        assert!(
            text.contains("after:") && text.contains("before:"),
            "{text}"
        );
        assert!(LOG_QUERY_KEYS.contains(&"after") && LOG_QUERY_KEYS.contains(&"before"));
    }

    use super::*;
    use std::time::{Duration, Instant};

    #[derive(Default)]
    struct Facts {
        kinds: Vec<IsKey>,
        secret: bool,
        pkg: Option<&'static str>,
    }

    impl LineFacts for Facts {
        fn kind_is(&self, which: IsKey) -> bool {
            self.kinds.contains(&which)
        }
        fn has_secret(&self) -> bool {
            self.secret
        }
        fn pid_in_package(&self, pkg: &str) -> bool {
            self.pkg == Some(pkg)
        }
    }

    fn line(time: &str, level: LogLevel, tag: &str, message: &str) -> LogLine {
        LogLine {
            time: time.into(),
            pid: 100,
            tid: 200,
            level,
            tag: tag.into(),
            message: message.into(),
            process: None,
        }
    }

    fn l(tag: &str, message: &str) -> LogLine {
        line("01-01 10:00:00.000", LogLevel::Info, tag, message)
    }

    fn ok(q: &str, ln: &LogLine) -> bool {
        let (query, errors) = LogQuery::parse(q, None);
        assert!(errors.is_empty(), "{errors:?}");
        query.matches(ln, &Facts::default(), 0)
    }

    #[test]
    fn log_after_and_before_bound_lines() {
        let at = |t: &str| line(t, LogLevel::Info, "t", "m");
        let (q, e) = LogQuery::parse(
            "after:\"01-01 10:00:05\" before:\"01-01 10:00:10.500\"",
            None,
        );
        assert!(e.is_empty(), "{e:?}");
        let f = Facts::default();
        for (time, want) in [
            ("01-01 10:00:04.999", false),
            ("01-01 10:00:05.000", true),
            ("01-01 10:00:08.000", true),
            ("01-01 10:00:10.500", true),
            ("01-01 10:00:10.501", false),
            // A line without a time we can read is kept.
            ("garbage", true),
        ] {
            assert_eq!(q.matches(&at(time), &f, 0), want, "{time}");
        }
    }

    #[test]
    fn log_time_key_refuses_bad_times() {
        for bad in [
            "after:10:00:05",
            "after:\"13-01 10:00:00\"",
            "after:\"01-01 25:00:00\"",
            "before:\"01-01 10:00:00.5\"",
            "before:soon",
            "after:\"01-01 10:00:00.00é\"",
        ] {
            let (q, e) = LogQuery::parse(bad, None);
            assert_eq!(e.len(), 1, "{bad}");
            assert!(e[0].reason.contains("time"), "{}", e[0].reason);
            assert!(q.is_empty(), "{bad}");
        }
    }

    #[test]
    fn bare_word_matches_tag_or_message_case_insensitively() {
        assert!(ok("notes", &l("NotesApp", "x")));
        assert!(ok("SLOW", &l("t", "a slow query")));
        assert!(!ok("zzz", &l("t", "a slow query")));
        assert!(!ok("-slow", &l("t", "a slow query")));
    }

    #[test]
    fn key_values_and_negation() {
        let q = "tag:Notes -message:slow";
        assert!(ok(q, &l("NotesApp", "fast")));
        assert!(!ok(q, &l("NotesApp", "slow one")));
        assert!(!ok(q, &l("Other", "fast")));
    }

    #[test]
    fn quoted_values() {
        let q = "message:\"slow query\"";
        assert!(ok(q, &l("t", "a slow query here")));
        assert!(!ok(q, &l("t", "slow and query")));
        assert!(ok("\"slow query\"", &l("t", "a slow query here")));
        assert!(ok("message:\"a:b\"", &l("t", "xa:by")));
    }

    #[test]
    fn level_is_a_minimum() {
        let (q, e) = LogQuery::parse("level:warn", None);
        assert!(e.is_empty());
        let f = Facts::default();
        for (lv, want) in [
            (LogLevel::Info, false),
            (LogLevel::Warn, true),
            (LogLevel::Error, true),
            (LogLevel::Fatal, true),
        ] {
            let ln = line("01-01 10:00:00.000", lv, "t", "m");
            assert_eq!(q.matches(&ln, &f, 0), want);
        }
    }

    #[test]
    fn regex_tokens() {
        let q = "tag~:^Notes?App$";
        assert!(ok(q, &l("NoteApp", "x")));
        assert!(ok(q, &l("NotesApp", "x")));
        assert!(!ok(q, &l("MyNotesApp", "x")));
        assert!(!ok("-tag~:^Notes?App$", &l("NotesApp", "x")));
    }

    #[test]
    fn age_uses_the_newest_line_not_the_host_clock() {
        let (q, e) = LogQuery::parse("age:5m", None);
        assert!(e.is_empty());
        let newest = parse_log_time_ms("01-01 10:07:00.000").unwrap();
        let f = Facts::default();
        let old = line("01-01 10:00:00.000", LogLevel::Info, "t", "m");
        let new = line("01-01 10:07:00.000", LogLevel::Info, "t", "m");
        assert!(!q.matches(&old, &f, newest));
        assert!(q.matches(&new, &f, newest));
        // A wrap over New Year (line later than the newest) is unknown: kept.
        let wrapped = line("12-31 23:59:00.000", LogLevel::Info, "t", "m");
        assert!(q.matches(&wrapped, &f, newest));
        assert!(q.matches(&line("garbage", LogLevel::Info, "t", "m"), &f, newest));
    }

    #[test]
    fn age_errors() {
        for bad in [
            "age:",
            "age:5",
            "age:m",
            "age:5x",
            "age:-5m",
            "age:99999999999999999999d",
            "age:5é",
        ] {
            let (q, e) = LogQuery::parse(bad, None);
            assert_eq!(e.len(), 1, "{bad}");
            assert!(q.is_empty(), "{bad}");
        }
    }

    #[test]
    fn package_mine_uses_the_context() {
        let (q, e) = LogQuery::parse("package:mine level:error", None);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].reason, "no app selected");
        // The rest still applies.
        let f = Facts::default();
        assert!(!q.matches(&l("t", "m"), &f, 0));
        let (q, e) = LogQuery::parse("package:mine", Some("com.a"));
        assert!(e.is_empty());
        let mine = Facts {
            pkg: Some("com.a"),
            ..Facts::default()
        };
        assert!(q.matches(&l("t", "m"), &mine, 0));
        assert!(!q.matches(&l("t", "m"), &f, 0));
        let (q, _) = LogQuery::parse("package:com.b", None);
        assert!(!q.matches(&l("t", "m"), &mine, 0));
    }

    #[test]
    fn pid_and_tid_numbers() {
        assert!(ok("pid:100", &l("t", "m")));
        assert!(!ok("pid:101", &l("t", "m")));
        assert!(ok("tid:200", &l("t", "m")));
        assert!(!ok("-tid:200", &l("t", "m")));
        let (_, e) = LogQuery::parse("pid:abc tid:-1", None);
        assert_eq!(e.len(), 2);
    }

    #[test]
    fn is_keys_go_through_line_facts() {
        let ln = l("t", "m");
        let f = Facts {
            kinds: vec![IsKey::Crash],
            secret: true,
            ..Facts::default()
        };
        for (q, want) in [
            ("is:crash", true),
            ("is:anr", false),
            ("is:secret", true),
            ("-is:crash", false),
            ("is:stacktrace", false),
            ("is:marker", false),
        ] {
            let (query, e) = LogQuery::parse(q, None);
            assert!(e.is_empty(), "{q}");
            assert_eq!(query.matches(&ln, &f, 0), want, "{q}");
        }
        assert_eq!(LogQuery::parse("is:nonsense", None).1.len(), 1);
    }

    #[test]
    fn invalid_regex_reports_and_rest_applies() {
        let (q, e) = LogQuery::parse("tag~:( level:error", None);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].token, "tag~:(");
        assert!(e[0].reason.starts_with("invalid regular expression"));
        let f = Facts::default();
        assert!(!q.matches(&l("t", "m"), &f, 0));
        let err = line("01-01 10:00:00.000", LogLevel::Error, "t", "m");
        assert!(q.matches(&err, &f, 0));
    }

    #[test]
    fn oversize_regex_is_an_error() {
        let (q, e) = LogQuery::parse("message~:\\w{1000}{1000}", None);
        assert_eq!(e.len(), 1);
        assert!(q.is_empty());
    }

    #[test]
    fn pathological_regex_is_bounded() {
        let (q, e) = LogQuery::parse("message~:(a+)+$", None);
        assert!(e.is_empty(), "{e:?}");
        let ln = l("t", &"a".repeat(100_000));
        let start = Instant::now();
        assert!(q.matches(&ln, &Facts::default(), 0));
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn overlong_query_is_refused() {
        let (q, e) = LogQuery::parse(&"a ".repeat(251), None);
        assert_eq!(e.len(), 1);
        assert!(q.is_empty());
        let (q, e) = LogQuery::parse(&"a".repeat(500), None);
        assert!(e.is_empty());
        assert!(!q.is_empty());
    }

    #[test]
    fn unbalanced_quote_is_an_error_not_a_panic() {
        let (q, e) = LogQuery::parse("level:error message:\"slow query", None);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].reason, "unbalanced quote");
        assert!(!q.is_empty());
        for text in [
            "\"", "-", "-\"", ":", "~:", "tag:", "-tag~:", "\"\"", "tag:\"\"", "é:é", "-:", "-é:x",
        ] {
            let _ = LogQuery::parse(text, None);
        }
    }

    #[test]
    fn empty_and_odd_tokens() {
        let (q, e) = LogQuery::parse("   ", None);
        assert!(q.is_empty() && e.is_empty());
        let (_, e) = LogQuery::parse("tag:", None);
        assert_eq!(e.len(), 1);
        // Unknown keys are plain words (URLs, times).
        assert!(ok("http://x", &l("t", "see http://x now")));
        assert!(ok("12:30", &l("t", "at 12:30")));
        assert_eq!(LogQuery::parse("pid~:1", None).1.len(), 1);
    }

    #[test]
    fn log_time_parses() {
        assert_eq!(parse_log_time_ms("01-01 00:00:00.000"), Some(0));
        assert_eq!(parse_log_time_ms("01-01 00:00:01.500"), Some(1500));
        assert_eq!(parse_log_time_ms("01-02 00:00:00.000"), Some(86_400_000));
        assert_eq!(parse_log_time_ms("13-01 00:00:00.000"), None);
        assert_eq!(parse_log_time_ms("01-01 24:00:00.000"), None);
        assert_eq!(parse_log_time_ms("nope"), None);
        assert_eq!(parse_log_time_ms("01-01 00:00:00.00é"), None);
    }

    #[test]
    fn the_query_says_whether_it_needs_the_newest_time_or_whole_groups() {
        let q = |t: &str| LogQuery::parse(t, None).0;
        assert!(q("age:5m tag:x").has_age());
        assert!(!q("tag:x").has_age());
        assert!(q("is:crash").selects_groups());
        assert!(q("tag:x is:anr").selects_groups());
        assert!(!q("-is:crash").selects_groups());
        assert!(!q("is:stacktrace").selects_groups());
        assert!(!q("tag:x").selects_groups());
    }

    #[test]
    fn precomputed_lower_case_text_gives_the_same_answer() {
        struct Lowered(String, String);
        impl LineFacts for Lowered {
            fn kind_is(&self, _: IsKey) -> bool {
                false
            }
            fn has_secret(&self) -> bool {
                false
            }
            fn pid_in_package(&self, _: &str) -> bool {
                false
            }
            fn lower_tag(&self) -> Option<&str> {
                Some(&self.0)
            }
            fn lower_message(&self) -> Option<&str> {
                Some(&self.1)
            }
        }
        let ln = l("NotesApp", "A SLOW Query");
        let facts = Lowered("notesapp".into(), "a slow query".into());
        for (q, want) in [
            ("notesapp", true),
            ("tag:NOTES", true),
            ("message:slow", true),
            ("-slow", false),
            ("zzz", false),
        ] {
            let (query, _) = LogQuery::parse(q, None);
            assert_eq!(query.matches(&ln, &facts, 0), want, "{q}");
        }
    }

    #[test]
    fn query_tokens_split_like_the_parser_and_keep_quotes() {
        assert_eq!(
            query_tokens("  tag:a  message:\"slow  query\" -is:secret "),
            ["tag:a", "message:\"slow  query\"", "-is:secret"]
        );
        assert!(query_tokens("   ").is_empty());
        assert_eq!(query_tokens("message:\"open"), ["message:\"open"]);
    }

    #[test]
    fn token_meaning_reads_plain_level_and_is_tokens_only() {
        use TokenMeaning::{Is, Level};
        for (raw, want) in [
            ("level:error", Some(Level(LogLevel::Error))),
            ("level:e", Some(Level(LogLevel::Error))),
            ("LEVEL:Warning", Some(Level(LogLevel::Warn))),
            ("level:w", Some(Level(LogLevel::Warn))),
            ("is:secret", Some(Is(IsKey::Secret))),
            ("is:CRASH", Some(Is(IsKey::Crash))),
            ("-is:secret", None),
            ("-level:error", None),
            ("level:nope", None),
            ("message:\"is:secret\"", None),
            ("\"is:secret\"", None),
            ("is:secret", Some(Is(IsKey::Secret))),
            ("secret", None),
            ("tag:a b", None),
        ] {
            assert_eq!(token_meaning(raw), want, "{raw}");
        }
    }
}
