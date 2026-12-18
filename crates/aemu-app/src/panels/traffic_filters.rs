//! The Traffic tab's Filters panel: checkboxes, chips, search boxes and
//! dropdowns that edit the filter text.
//!
//! The query text stays the one filter. Every control here only adds,
//! replaces or removes its own tokens (split with core's `query_tokens`,
//! read with `flow_token`), and reads its state back from the query, so
//! typing and clicking always agree. Tokens a control can't show (a bad
//! value, a bare word, a `size:>` instead of `size:>=`) stay as typed; the
//! ones that filter what a Methods, Kind or Status row is about are named
//! under it ([`typed_tokens`]). Every meaning and reason shows as small
//! text, never only on hover.

use aemu_core::{FlowToken, flow_token, query_tokens};

/// The method checkboxes: label and the `method:` value. Unchecking one
/// adds `-method:<value>`.
pub const METHODS: [(&str, &str); 9] = [
    ("GET", "get"),
    ("POST", "post"),
    ("PUT", "put"),
    ("PATCH", "patch"),
    ("DELETE", "delete"),
    ("HEAD", "head"),
    ("OPTIONS", "options"),
    ("CONNECT", "connect"),
    ("Other", "other"),
];

/// The kind chips (besides All): label and the `kind:` values it stands for.
pub const KIND_CHIPS: [(&str, &[&str]); 9] = [
    ("HTML", &["html"]),
    ("Scripts", &["script"]),
    ("CSS", &["css"]),
    ("Images", &["image"]),
    ("Fonts", &["font"]),
    ("Media", &["media"]),
    ("JSON", &["json"]),
    ("XML", &["xml"]),
    ("Other", &["doc", "binary", "other"]),
];

/// The status checkboxes: label and the `status:` value. Unchecking one
/// adds `-status:<value>`.
pub const STATUSES: [(&str, &str); 6] = [
    ("1xx", "1xx"),
    ("2xx", "2xx"),
    ("3xx", "3xx"),
    ("4xx", "4xx"),
    ("5xx", "5xx"),
    ("No response", "none"),
];

/// The protocol dropdown: label and the `proto:` value (`None`: any).
pub const PROTOCOLS: [(&str, Option<&str>); 3] = [
    ("Any", None),
    ("HTTP/1.1", Some("h1")),
    ("HTTP/2", Some("h2")),
];

/// The scheme dropdown: label and the `scheme:` value (`None`: any).
pub const SCHEMES: [(&str, Option<&str>); 4] = [
    ("Any", None),
    ("http", Some("http")),
    ("https", Some("https")),
    ("tunnel", Some("tunnel")),
];

/// The query a tab starts with, and Reset filters goes back to: every
/// flow but the CONNECT rows. The Methods row's CONNECT is unchecked by
/// default, and like every method box it hides all of its rows, failed
/// and TLS-rejected ones too (owner decision 2026-12-18; the TLS
/// rejections view isn't narrowed by this filter, so pinning failures stay
/// there). It counts as no filter: no banner, no count.
pub const DEFAULT_QUERY: &str = "-method:connect";

/// The default token of 1.3.0 builds before the owner decision, which a
/// saved filter may still hold ([`migrate_query`]).
const OLD_DEFAULT_TOKEN: &str = "-tunnel:plain";

/// The CONNECT checkbox's hover (its meaning also shows as text).
pub const CONNECT_HOVER: &str =
    "Show CONNECT rows (tunnels), failed and TLS-rejected ones included";

/// Under the Methods row while CONNECT is unchecked.
pub const CONNECT_OFF_NOTE: &str = "CONNECT is unchecked, so every CONNECT row is hidden, failed and TLS-rejected ones too. The TLS rejections view still lists pinning failures.";

/// Under the Methods row, always.
pub const METHODS_NOTE: &str = "Unchecked methods are hidden. Other: any method not listed here.";
/// Under the Kind row.
pub const KIND_NOTE: &str = "All shows every kind; pick kinds to show only those.";
/// Under the Status row.
pub const STATUS_NOTE: &str = "Unchecked statuses are hidden (No response also hides requests still waiting). Errors only: failed in the proxy or upstream. TLS rejected: the app refused the proxy's certificate.";
/// Beside Reset filters while there is nothing to reset.
pub const RESET_IDLE_NOTE: &str = "Nothing to reset: this is the filter a new tab starts with.";
/// Beside Reset filters otherwise.
pub const RESET_NOTE: &str =
    "Back to the filter a new tab starts with: every flow but CONNECT rows.";

/// Under the Quick row; `idle` while Clear filter has nothing to clear.
pub fn quick_note(idle: bool) -> String {
    let clear = if idle {
        "Clear filter goes back to the default (nothing is filtered now)."
    } else {
        "Clear filter goes back to the default."
    };
    format!(
        "Errors and TLS rejected are the Status row's filters. {clear} All devices shows every device's traffic, not only this one's."
    )
}

/// The line naming typed tokens a row's controls can't show.
pub fn typed_note(tokens: &[String]) -> String {
    format!("Also filtered by the filter text: {}", tokens.join("  "))
}

/// The line naming tokens that can't match while CONNECT is unchecked.
pub fn conflict_note(tokens: &[String]) -> String {
    format!(
        "CONNECT is unchecked, so {} can't show any row. Check CONNECT to see them.",
        tokens.join(" and ")
    )
}

/// `query` as saved by an earlier build: its bare `-tunnel:plain` (the old
/// default, which the CONNECT box wrote) becomes `-method:connect`, unless
/// CONNECT is unchecked already, or simply goes when another token names
/// only CONNECT rows (`is:tls-rejected`, which the Quick chip added to the
/// old default), so those rows stay in sight. Everything else stays as
/// typed, and a typed `tunnel:plain` keeps working.
pub fn migrate_query(query: &str) -> String {
    let tokens = query_tokens(query);
    if !tokens
        .iter()
        .any(|t| t.eq_ignore_ascii_case(OLD_DEFAULT_TOKEN))
    {
        return query.to_string();
    }
    let mut connect_off =
        read(query).methods_off.contains(&"connect") || !connect_only_tokens(query).is_empty();
    let mut out = Vec::with_capacity(tokens.len());
    for t in tokens {
        if t.eq_ignore_ascii_case(OLD_DEFAULT_TOKEN) {
            if !connect_off {
                out.push(DEFAULT_QUERY.to_string());
                connect_off = true;
            }
        } else {
            out.push(t);
        }
    }
    out.join(" ")
}

/// Sets a dropdown's plain `key:` token (`None`: any). Picking the scheme
/// `tunnel` checks CONNECT too: every tunnel row is a CONNECT, so it
/// would show nothing otherwise.
pub fn set_choice(query: &str, key: &str, value: Option<&str>) -> String {
    let q = set_text(query, key, value.unwrap_or(""));
    if key == "scheme" && value == Some("tunnel") {
        set_method(&q, "connect", true)
    } else {
        q
    }
}

/// Sets the Device dropdown's token to the whole name `device` (the exact
/// form `device:=<name>`); empty removes it. Every plain `device:` token
/// goes, typed ones too.
pub fn set_device(query: &str, device: &str) -> String {
    let device = device.replace('"', "");
    let value = if device.trim().is_empty() {
        String::new()
    } else {
        format!("={}", device.trim())
    };
    set_text(query, "device", &value)
}

/// A row of the Filters panel whose controls can't show every token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Row {
    Methods,
    Kind,
    Status,
}

/// The tokens (as typed) that filter what `row` is about but that its
/// controls don't show: a plain `method:` or `status:`, a negated value
/// with no box (`-method:trace`, `-status:404`), `tunnel:`, a negated
/// `kind:`, a second plain `kind:`, a negated `is:error` or
/// `is:tls-rejected`.
pub fn typed_tokens(query: &str, row: Row) -> Vec<String> {
    let mut first_kind = true;
    read_tokens(query)
        .into_iter()
        .filter(|(_, t)| {
            let Some(t) = t else { return false };
            let boxed = |values: &[&str]| items(&t.value).all(|v| values.contains(&v.as_str()));
            match (row, t.key.as_str()) {
                (Row::Methods, "method") => !t.negated || !boxed(&METHODS.map(|(_, v)| v)),
                (Row::Methods, "tunnel") => true,
                (Row::Status, "status") => !t.negated || !boxed(&STATUSES.map(|(_, v)| v)),
                (Row::Status, "is") => t.negated && boxed(&["error", "tls-rejected"]),
                (Row::Kind, "kind") => {
                    let shown = !t.negated && first_kind;
                    if !t.negated {
                        first_kind = false;
                    }
                    !shown
                }
                _ => false,
            }
        })
        .map(|(raw, _)| raw)
        .collect()
}

/// The plain tokens (as typed) every one of whose rows is a CONNECT:
/// `is:tunnel`, `is:tls-rejected` (only CONNECT rows are TLS-rejected),
/// `scheme:tunnel`, `tunnel:plain`, `method:connect`. A list naming
/// anything else as well (`method:connect,get`) can still show rows.
fn connect_only_tokens(query: &str) -> Vec<String> {
    read_tokens(query)
        .into_iter()
        .filter(|(_, t)| {
            t.as_ref().is_some_and(|t| {
                let only = |values: &[&str]| items(&t.value).all(|x| values.contains(&x.as_str()));
                !t.negated
                    && match t.key.as_str() {
                        "is" => only(&["tunnel", "tls-rejected"]),
                        "scheme" => only(&["tunnel"]),
                        "tunnel" => only(&["plain"]),
                        "method" => only(&["connect"]),
                        _ => false,
                    }
            })
        })
        .map(|(raw, _)| raw)
        .collect()
}

/// While CONNECT is unchecked: the plain tokens (as typed) that name only
/// CONNECT rows ([`connect_only_tokens`]), which then show nothing.
pub fn connect_conflicts(query: &str) -> Vec<String> {
    if !read(query).methods_off.contains(&"connect") {
        return Vec::new();
    }
    connect_only_tokens(query)
}

/// Whether CONNECT is checked only because a control that shows only
/// CONNECT rows (TLS rejected, Scheme tunnel) checked it. Turning the last
/// such control off then unchecks it again, so the default comes back
/// instead of every CONNECT row. CONNECT the user checked stays checked.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ConnectAuto(bool);

/// Whether the CONNECT box is unchecked in `query`.
fn connect_unchecked(query: &str) -> bool {
    read(query).methods_off.contains(&"connect")
}

impl ConnectAuto {
    /// For a query the app put in place (Show flows, a restored filter):
    /// CONNECT checked beside a CONNECT-only token counts as checked by that
    /// token's control, so turning it off gives back the default.
    pub fn installed(query: &str) -> ConnectAuto {
        ConnectAuto(!connect_unchecked(query) && !connect_only_tokens(query).is_empty())
    }

    /// A typed edit from `before` to `after`: only noted, never rewritten
    /// (the text is being typed). CONNECT checked in it together with a new
    /// CONNECT-only token counts as that token's doing.
    pub fn typed(&mut self, before: &str, after: &str) {
        if connect_unchecked(after) {
            self.0 = false;
        } else if connect_unchecked(before) {
            let had = connect_only_tokens(before);
            self.0 = connect_only_tokens(after).iter().any(|t| !had.contains(t));
        }
    }

    /// The query after one edit of the panel from `before` to `after`.
    pub fn follow(&mut self, before: &str, after: &str) -> String {
        let unchecked = connect_unchecked;
        if unchecked(after) {
            self.0 = false;
            return after.to_string();
        }
        let had = connect_only_tokens(before);
        let has = connect_only_tokens(after);
        if unchecked(before) {
            // Checked in this edit: by a control when it brought a
            // CONNECT-only token with it, else by the user.
            self.0 = has.iter().any(|t| !had.contains(t));
            return after.to_string();
        }
        if self.0 && !had.is_empty() && has.is_empty() {
            self.0 = false;
            return set_method(after, "connect", false);
        }
        after.to_string()
    }
}

/// Whether the Quick row's Clear filter has anything to do: any query but
/// the default (CONNECT checked counts as a filter here).
pub fn can_clear(query: &str) -> bool {
    !is_default(query)
}

/// The Quick row's Errors or TLS rejected chip clicked: `is:<value>` off
/// when the panel reads it as on (any case), else on. Other tokens keep
/// their text, quoted spaces included.
pub fn toggle_is(query: &str, value: &str) -> String {
    let on = read_tokens(query).iter().any(|(_, t)| {
        is(t, false, "is")
            && t.as_ref()
                .is_some_and(|t| t.value.eq_ignore_ascii_case(value))
    });
    set_is(query, value, !on)
}

/// The unit of a size field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Unit {
    #[default]
    B,
    Kb,
    Mb,
}

impl Unit {
    pub const ALL: [Unit; 3] = [Unit::B, Unit::Kb, Unit::Mb];

    pub fn label(self) -> &'static str {
        match self {
            Unit::B => "B",
            Unit::Kb => "KB",
            Unit::Mb => "MB",
        }
    }

    /// The suffix written into the query.
    fn suffix(self) -> &'static str {
        match self {
            Unit::B => "",
            Unit::Kb => "k",
            Unit::Mb => "m",
        }
    }

    fn of_suffix(s: &str) -> Option<Unit> {
        match s.to_ascii_lowercase().as_str() {
            "" | "b" => Some(Unit::B),
            "k" | "kb" => Some(Unit::Kb),
            "m" | "mb" => Some(Unit::Mb),
            _ => None,
        }
    }
}

/// A size bound as a field shows it: whole number and unit.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Bound {
    pub number: String,
    pub unit: Unit,
}

/// Which end of a range: `>=` (min) or `<=` (max).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    Min,
    Max,
}

impl End {
    fn op(self) -> &'static str {
        match self {
            End::Min => ">=",
            End::Max => "<=",
        }
    }
}

/// What the panel shows, read from the query.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Filters {
    /// Method values whose checkbox is off.
    pub methods_off: Vec<&'static str>,
    /// Kind values of the first plain `kind:` token (empty: All).
    pub kinds: Vec<String>,
    /// Status values whose checkbox is off.
    pub status_off: Vec<&'static str>,
    pub errors: bool,
    pub tls_rejected: bool,
    pub host: String,
    pub path: String,
    /// The first plain `device:` token's name, and whether it is the
    /// exact form (`device:=<name>`, what the Device dropdown writes).
    pub device: String,
    pub device_exact: bool,
    /// The first plain `body:` token's text.
    pub body: String,
    /// `[min, max]` of the response size, request size and duration (ms).
    pub size: [Option<Bound>; 2],
    pub reqsize: [Option<Bound>; 2],
    pub duration: [Option<String>; 2],
    pub proto: Option<String>,
    pub scheme: Option<String>,
}

/// The tokens of `query` with how each reads (`None`: not a keyed token
/// that parses).
fn read_tokens(query: &str) -> Vec<(String, Option<FlowToken>)> {
    query_tokens(query)
        .into_iter()
        .map(|raw| {
            let t = flow_token(&raw);
            (raw, t)
        })
        .collect()
}

fn is(t: &Option<FlowToken>, negated: bool, key: &str) -> bool {
    t.as_ref()
        .is_some_and(|t| t.negated == negated && t.key == key)
}

fn items(value: &str) -> impl Iterator<Item = String> + '_ {
    value.split(',').map(str::to_ascii_lowercase)
}

/// A range end's value (`>=100k`), when this end and readable as `(digits,
/// unit suffix)`.
fn bound_parts(value: &str, end: End) -> Option<(&str, &str)> {
    let rest = value.strip_prefix(end.op())?;
    let split = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    let (n, unit) = rest.split_at(split);
    (!n.is_empty()).then_some((n, unit))
}

/// A size range end as a field shows it, when it can (whole number, known
/// unit).
fn size_bound(value: &str, end: End) -> Option<Bound> {
    let (n, unit) = bound_parts(value, end)?;
    Some(Bound {
        number: n.to_string(),
        unit: Unit::of_suffix(unit)?,
    })
}

/// A duration range end in whole ms, when the field can show it.
fn duration_ms(value: &str, end: End) -> Option<String> {
    let (n, unit) = bound_parts(value, end)?;
    match unit.to_ascii_lowercase().as_str() {
        "" | "ms" => Some(n.to_string()),
        "s" => n
            .parse::<u64>()
            .ok()?
            .checked_mul(1000)
            .map(|v| v.to_string()),
        _ => None,
    }
}

/// Reads the panel's state from `query`.
pub fn read(query: &str) -> Filters {
    let tokens = read_tokens(query);
    let mut f = Filters::default();
    let first = |negated: bool, key: &str| {
        tokens
            .iter()
            .find(|(_, t)| is(t, negated, key))
            .and_then(|(_, t)| t.as_ref())
            .map(|t| t.value.clone())
    };
    let listed = |negated: bool, key: &str, value: &str| {
        tokens
            .iter()
            .filter(|(_, t)| is(t, negated, key))
            .filter_map(|(_, t)| t.as_ref())
            .any(|t| items(&t.value).any(|v| v == value))
    };
    f.methods_off = METHODS
        .iter()
        .map(|(_, v)| *v)
        .filter(|v| listed(true, "method", v))
        .collect();
    f.status_off = STATUSES
        .iter()
        .map(|(_, v)| *v)
        .filter(|v| listed(true, "status", v))
        .collect();
    f.kinds = first(false, "kind")
        .map(|v| items(&v).collect())
        .unwrap_or_default();
    f.errors = listed(false, "is", "error");
    f.tls_rejected = listed(false, "is", "tls-rejected");
    f.host = first(false, "host").unwrap_or_default();
    f.path = first(false, "path").unwrap_or_default();
    let device = first(false, "device").unwrap_or_default();
    match device.strip_prefix('=') {
        Some(name) => {
            f.device = name.to_string();
            f.device_exact = true;
        }
        None => f.device = device,
    }
    f.body = first(false, "body").unwrap_or_default();
    let bound = |key: &str, end: End| {
        tokens
            .iter()
            .filter(|(_, t)| is(t, false, key))
            .filter_map(|(_, t)| t.as_ref())
            .find_map(|t| size_bound(&t.value, end))
    };
    f.size = [bound("size", End::Min), bound("size", End::Max)];
    f.reqsize = [bound("reqsize", End::Min), bound("reqsize", End::Max)];
    let ms = |end: End| {
        tokens
            .iter()
            .filter(|(_, t)| is(t, false, "duration"))
            .filter_map(|(_, t)| t.as_ref())
            .find_map(|t| duration_ms(&t.value, end))
    };
    f.duration = [ms(End::Min), ms(End::Max)];
    f.proto = first(false, "proto").map(|v| v.to_ascii_lowercase());
    f.scheme = first(false, "scheme").map(|v| v.to_ascii_lowercase());
    f
}

/// `key:value`, the value quoted when it holds spaces (quotes taken out).
pub fn token(negated: bool, key: &str, value: &str) -> String {
    let value = value.replace('"', "");
    let neg = if negated { "-" } else { "" };
    if value.chars().any(char::is_whitespace) {
        format!("{neg}{key}:\"{value}\"")
    } else {
        format!("{neg}{key}:{value}")
    }
}

/// The exact app filter `package:=<app>` (quoted when it holds spaces), as
/// the App picker and the views' "Show flows" jumps write it.
pub fn package_token(app: &str) -> String {
    token(false, "package", &format!("={}", app.replace('"', "")))
}

/// Puts `value` into (or takes it out of) the comma lists of the plain or
/// negated (`negated`) `key:` tokens. Taken out: from every such list (a
/// list left empty goes). Put in: negated ones as a token of their own,
/// plain ones into the first plain list (or a new token).
pub fn set_listed(query: &str, key: &str, negated: bool, value: &str, present: bool) -> String {
    let value = value.to_ascii_lowercase();
    let tokens = read_tokens(query);
    let mut out: Vec<String> = Vec::with_capacity(tokens.len() + 1);
    let mut found = false;
    let mut first_list: Option<usize> = None;
    for (raw, t) in tokens {
        let Some(t) = t.filter(|t| t.negated == negated && t.key == key) else {
            out.push(raw);
            continue;
        };
        let list: Vec<String> = items(&t.value).collect();
        let has = list.contains(&value);
        found |= has;
        if present || !has {
            if first_list.is_none() {
                first_list = Some(out.len());
            }
            out.push(raw);
            continue;
        }
        let rest: Vec<String> = list.into_iter().filter(|v| *v != value).collect();
        if !rest.is_empty() {
            out.push(token(negated, key, &rest.join(",")));
        }
    }
    if present && !found {
        match (negated, first_list) {
            (false, Some(i)) => {
                let t = flow_token(&out[i]).map(|t| t.value).unwrap_or_default();
                out[i] = token(false, key, &format!("{t},{value}"));
            }
            _ => out.push(token(negated, key, &value)),
        }
    }
    out.join(" ")
}

/// Takes every plain `key:` token out.
pub fn clear_key(query: &str, key: &str) -> String {
    read_tokens(query)
        .into_iter()
        .filter(|(_, t)| !is(t, false, key))
        .map(|(raw, _)| raw)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Replaces the plain `key:` tokens (that `which` picks) by one for
/// `value`, where the first of them was; an empty value only removes.
fn replace(query: &str, key: &str, value: &str, which: impl Fn(&FlowToken) -> bool) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut at: Option<usize> = None;
    for (raw, t) in read_tokens(query) {
        match &t {
            Some(tok) if is(&t, false, key) && which(tok) => {
                at.get_or_insert(out.len());
            }
            _ => out.push(raw),
        }
    }
    let value = value.replace('"', "");
    if !value.trim().is_empty() {
        let new = token(false, key, value.trim());
        match at {
            Some(i) => out.insert(i, new),
            None => out.push(new),
        }
    }
    out.join(" ")
}

/// Sets the text of the plain `key:` token (`host:`, `path:`, `device:`,
/// `proto:`, `scheme:`); empty removes it.
pub fn set_text(query: &str, key: &str, value: &str) -> String {
    replace(query, key, value, |_| true)
}

/// Sets the text of the first plain `body:` token (the "Body contains"
/// box), where it is, or adds one; empty removes it. Other `body:` tokens
/// (negated, or a second one typed) stay as they are.
pub fn set_body(query: &str, value: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut at: Option<usize> = None;
    for (raw, t) in read_tokens(query) {
        if at.is_none() && is(&t, false, "body") {
            at = Some(out.len());
        } else {
            out.push(raw);
        }
    }
    let value = value.replace('"', "");
    let value = value.trim();
    if !value.is_empty() {
        let new = token(false, "body", value);
        match at {
            Some(i) => out.insert(i, new),
            None => out.push(new),
        }
    }
    out.join(" ")
}

/// Sets one end of a size range (`size:>=100k`); `None` or an empty
/// number removes it.
pub fn set_size(query: &str, key: &str, end: End, bound: Option<&Bound>) -> String {
    let value = bound
        .filter(|b| !b.number.is_empty())
        .map(|b| format!("{}{}{}", end.op(), b.number, b.unit.suffix()))
        .unwrap_or_default();
    // Only the form the field shows; `size:>=1.5m` stays as typed.
    replace(query, key, &value, |t| size_bound(&t.value, end).is_some())
}

/// Sets one end of the duration range in ms; empty removes it.
pub fn set_duration(query: &str, end: End, ms: &str) -> String {
    let value = if ms.is_empty() {
        String::new()
    } else {
        format!("{}{ms}", end.op())
    };
    replace(query, "duration", &value, |t| {
        duration_ms(&t.value, end).is_some()
    })
}

/// Turns the `is:<value>` token on or off.
pub fn set_is(query: &str, value: &str, on: bool) -> String {
    // `is:` takes one value: a token of its own, never a list.
    if !on {
        return set_listed(query, "is", false, value, false);
    }
    // Every TLS-rejected row is a CONNECT: turning it on checks CONNECT,
    // or it could show nothing (as Scheme tunnel does in `set_choice`).
    let checked;
    let query = if value.eq_ignore_ascii_case("tls-rejected") {
        checked = set_method(query, "connect", true);
        checked.as_str()
    } else {
        query
    };
    let mut tokens = query_tokens(query);
    let present = tokens.iter().any(|raw| {
        flow_token(raw)
            .is_some_and(|t| !t.negated && t.key == "is" && t.value.eq_ignore_ascii_case(value))
    });
    if !present {
        tokens.push(token(false, "is", value));
    }
    tokens.join(" ")
}

/// Turns a method checkbox on (no `-method:` for it) or off: an unchecked
/// method hides all of its rows (CONNECT too, failed and TLS-rejected
/// ones included). Checking CONNECT also takes out a `-tunnel:plain`, the
/// box's token in earlier builds.
pub fn set_method(query: &str, value: &str, on: bool) -> String {
    let q = set_listed(query, "method", true, value, !on);
    if value == "connect" && on {
        set_listed(&q, "tunnel", true, "plain", false)
    } else {
        q
    }
}

/// Turns a status checkbox on or off.
pub fn set_status(query: &str, value: &str, on: bool) -> String {
    set_listed(query, "status", true, value, !on)
}

/// Turns a kind chip (all of its values) on or off.
pub fn set_kind_chip(query: &str, values: &[&str], on: bool) -> String {
    values.iter().fold(query.to_string(), |q, v| {
        set_listed(&q, "kind", false, v, on)
    })
}

/// Whether a kind chip is on in `f`.
pub fn kind_chip_on(f: &Filters, values: &[&str]) -> bool {
    values.iter().any(|v| f.kinds.iter().any(|k| k == v))
}

/// Whether `query` is the one a tab starts with (Reset filters has
/// nothing to do).
pub fn is_default(query: &str) -> bool {
    let mut have = lowered_tokens(query);
    let mut want = lowered_tokens(DEFAULT_QUERY);
    have.sort();
    have.dedup();
    want.sort();
    have == want
}

/// The number of filter tokens beyond the default's (the default itself
/// counts as no filter).
pub fn active_count(query: &str) -> usize {
    let default = lowered_tokens(DEFAULT_QUERY);
    lowered_tokens(query)
        .iter()
        .filter(|t| !default.contains(t))
        .count()
}

/// The query's tokens, lower-cased (`-method:CONNECT` is the default too).
fn lowered_tokens(query: &str) -> Vec<String> {
    query_tokens(query)
        .into_iter()
        .map(|t| t.to_ascii_lowercase())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn methods_uncheck_adds_and_check_removes_only_their_token() {
        let q = "host:a -method:connect status:4xx";
        let q2 = set_method(q, "get", false);
        assert_eq!(q2, "host:a -method:connect status:4xx -method:get");
        assert_eq!(read(&q2).methods_off, ["get", "connect"]);
        let q3 = set_method(&q2, "connect", true);
        assert_eq!(q3, "host:a status:4xx -method:get");
        assert_eq!(set_method(&q3, "get", true), "host:a status:4xx");
        // Already off: nothing doubles.
        assert_eq!(set_method(&q3, "get", false), q3);
        // A typed list is edited in place.
        let typed = "-method:GET,head x";
        assert_eq!(read(typed).methods_off, ["get", "head"]);
        assert_eq!(set_method(typed, "get", true), "-method:head x");
        assert_eq!(set_method("-method:get", "get", true), "");
        // Plain method: tokens are not the checkboxes'.
        assert_eq!(set_method("method:post", "get", true), "method:post");
        assert!(read("method:post").methods_off.is_empty());
        // Other.
        assert_eq!(set_method("", "other", false), "-method:other");
    }

    #[test]
    fn kind_chips_share_one_list_and_all_clears_it() {
        let q = set_kind_chip("host:a", &["html"], true);
        assert_eq!(q, "host:a kind:html");
        let q = set_kind_chip(&q, &["css"], true);
        assert_eq!(q, "host:a kind:html,css");
        let f = read(&q);
        assert_eq!(f.kinds, ["html", "css"]);
        assert!(kind_chip_on(&f, &["css"]));
        assert!(!kind_chip_on(&f, &["image"]));
        let q = set_kind_chip(&q, &["doc", "binary", "other"], true);
        assert_eq!(q, "host:a kind:html,css,doc,binary,other");
        let q = set_kind_chip(&q, &["doc", "binary", "other"], false);
        assert_eq!(q, "host:a kind:html,css");
        let q = set_kind_chip(&q, &["html"], false);
        assert_eq!(q, "host:a kind:css");
        assert_eq!(set_kind_chip(&q, &["css"], false), "host:a");
        assert_eq!(
            clear_key("kind:css host:a kind:json -kind:xml", "kind"),
            "host:a -kind:xml"
        );
        // A bad kind token is left as typed.
        assert_eq!(
            set_kind_chip("kind:nope", &["css"], true),
            "kind:nope kind:css"
        );
    }

    #[test]
    fn status_checkboxes_and_flags() {
        let q = set_status("is:error", "3xx", false);
        assert_eq!(q, "is:error -status:3xx");
        let q = set_status(&q, "none", false);
        let f = read(&q);
        assert_eq!(f.status_off, ["3xx", "none"]);
        assert!(f.errors && !f.tls_rejected);
        assert_eq!(set_status(&q, "3xx", true), "is:error -status:none");
        let q = set_is(&q, "tls-rejected", true);
        assert!(read(&q).tls_rejected);
        assert_eq!(
            set_is(&q, "error", false),
            "-status:3xx -status:none is:tls-rejected"
        );
        // A negated is: token is not the checkbox's.
        assert!(!read("-is:error").errors);
        assert!(read("IS:ERROR").errors);
    }

    #[test]
    fn text_fields_replace_their_token_in_place() {
        let q = set_text("a host:old b", "host", "api.test");
        assert_eq!(q, "a host:api.test b");
        assert_eq!(read(&q).host, "api.test");
        assert_eq!(set_text(&q, "host", ""), "a b");
        assert_eq!(set_text("a", "path", "/v1 x"), "a path:\"/v1 x\"");
        assert_eq!(read("path:\"/v1 x\"").path, "/v1 x");
        assert_eq!(
            set_text("-host:x", "host", "y"),
            "-host:x host:y",
            "negated kept"
        );
        assert_eq!(set_text("", "device", "Pixel \"7\""), "device:\"Pixel 7\"");
        assert_eq!(set_text("proto:h1 x", "proto", "h2"), "proto:h2 x");
        assert_eq!(set_text("proto:h1 x", "proto", ""), "x");
        assert_eq!(read("proto:H2 scheme:HTTP").proto.as_deref(), Some("h2"));
        assert_eq!(read("scheme:HTTP").scheme.as_deref(), Some("http"));
    }

    #[test]
    fn size_and_duration_fields_write_their_end_only() {
        let b = |n: &str, unit| Bound {
            number: n.into(),
            unit,
        };
        let q = set_size("x", "size", End::Min, Some(&b("100", Unit::Kb)));
        assert_eq!(q, "x size:>=100k");
        let q = set_size(&q, "size", End::Max, Some(&b("2", Unit::Mb)));
        assert_eq!(q, "x size:>=100k size:<=2m");
        let f = read(&q);
        assert_eq!(f.size, [Some(b("100", Unit::Kb)), Some(b("2", Unit::Mb))]);
        assert_eq!(f.reqsize, [None, None]);
        let q = set_size(&q, "size", End::Min, Some(&b("5", Unit::B)));
        assert_eq!(q, "x size:>=5 size:<=2m");
        assert_eq!(set_size(&q, "size", End::Max, None), "x size:>=5");
        assert_eq!(
            set_size(&q, "size", End::Min, Some(&b("", Unit::Kb))),
            "x size:<=2m"
        );
        let q = set_size("", "reqsize", End::Min, Some(&b("1", Unit::Mb)));
        assert_eq!(read(&q).reqsize[0], Some(b("1", Unit::Mb)));
        assert_eq!(read("size:>=3KB").size[0], Some(b("3", Unit::Kb)));
        // Forms the fields can't show stay as typed.
        assert_eq!(read("size:>100k").size, [None, None]);
        assert_eq!(
            set_size("size:>100k", "size", End::Min, Some(&b("1", Unit::B))),
            "size:>100k size:>=1"
        );
        let q = set_duration("a", End::Min, "250");
        assert_eq!(q, "a duration:>=250");
        let q = set_duration(&q, End::Max, "2000");
        assert_eq!(read(&q).duration, [Some("250".into()), Some("2000".into())]);
        assert_eq!(set_duration(&q, End::Min, ""), "a duration:<=2000");
        assert_eq!(read("duration:<=2s").duration[1].as_deref(), Some("2000"));
    }

    #[test]
    fn unparsed_tokens_stay_untouched() {
        let q = "\"unterminated host:a status:abc word";
        assert_eq!(set_method(q, "get", false), format!("{q} -method:get"));
        assert_eq!(set_text("status:abc", "status", ""), "status:abc");
    }

    #[test]
    fn connect_checkbox_writes_method_connect() {
        // Owner decision 2026-12-18: an unchecked method hides all of its
        // rows, so CONNECT hides every CONNECT row (failed and TLS-rejected
        // ones too).
        assert_eq!(
            set_method("host:a", "connect", false),
            "host:a -method:connect"
        );
        assert_eq!(read("host:a -method:connect").methods_off, ["connect"]);
        assert_eq!(
            set_method("host:a -method:connect", "connect", true),
            "host:a"
        );
        assert_eq!(
            set_method("-method:connect,get", "connect", true),
            "-method:get"
        );
        // A typed -tunnel:plain is not the box's: CONNECT shows checked,
        // and checking it again takes the leftover out.
        assert!(read("-tunnel:plain").methods_off.is_empty());
        assert_eq!(
            set_method("host:a -tunnel:plain", "connect", true),
            "host:a"
        );
        assert_eq!(
            set_method(DEFAULT_QUERY, "get", false),
            "-method:connect -method:get"
        );
        assert!(CONNECT_HOVER.contains("failed and TLS-rejected"));
        assert!(CONNECT_OFF_NOTE.contains("every CONNECT row is hidden"));
    }

    #[test]
    fn the_default_is_empty_and_every_token_counts() {
        // CONNECT starts unchecked, and that counts as no filter.
        assert_eq!(DEFAULT_QUERY, "-method:connect");
        assert_eq!(read(DEFAULT_QUERY).methods_off, ["connect"]);
        assert!(is_default(DEFAULT_QUERY));
        assert!(is_default("  -method:CONNECT "));
        assert_eq!(active_count(DEFAULT_QUERY), 0);
        assert_eq!(active_count(""), 0);
        assert_eq!(active_count("-method:connect host:a"), 1);
        assert_eq!(active_count("-tunnel:plain"), 1, "no longer the default");
        assert_eq!(active_count("-is:tunnel host:a kind:css"), 3);
        // Showing CONNECT too is a change from the default (Reset filters
        // has something to do), though nothing is filtered.
        assert!(!is_default("  "));
        assert!(!is_default("-method:connect host:a"));
        assert!(!is_default("-tunnel:plain"));
        assert!(read("").methods_off.is_empty());
        assert_eq!(set_method(DEFAULT_QUERY, "connect", true), "");
        assert_eq!(set_method("", "connect", false), "-method:connect");
        // Every TLS-rejected row is a CONNECT: turning it on checks CONNECT.
        assert_eq!(
            set_is(DEFAULT_QUERY, "tls-rejected", true),
            "is:tls-rejected"
        );
        assert_eq!(
            set_is(DEFAULT_QUERY, "error", true),
            "-method:connect is:error"
        );
        assert_eq!(set_is("is:tls-rejected", "tls-rejected", false), "");
        assert_eq!(set_is("-is:tunnel is:error", "error", false), "-is:tunnel");
    }

    #[test]
    fn saved_tunnel_plain_becomes_method_connect() {
        assert_eq!(migrate_query("-tunnel:plain"), "-method:connect");
        assert_eq!(
            migrate_query("host:a -TUNNEL:Plain b"),
            "host:a -method:connect b"
        );
        // Not doubled when CONNECT is unchecked already.
        assert_eq!(
            migrate_query("-tunnel:plain -method:connect"),
            "-method:connect"
        );
        assert_eq!(
            migrate_query("-method:get,connect -tunnel:plain"),
            "-method:get,connect"
        );
        // Other tunnel: tokens stay as typed, and so does the rest.
        assert_eq!(migrate_query("tunnel:plain x"), "tunnel:plain x");
        assert_eq!(migrate_query("body:\"a  b\""), "body:\"a  b\"");
        assert_eq!(migrate_query(""), "");
        // A filter that names only CONNECT rows keeps them in sight: the old
        // default goes instead of becoming -method:connect.
        assert_eq!(
            migrate_query("-tunnel:plain is:tls-rejected"),
            "is:tls-rejected"
        );
        assert_eq!(
            migrate_query("method:connect -tunnel:plain"),
            "method:connect"
        );
        assert_eq!(
            migrate_query("-tunnel:plain is:error"),
            "-method:connect is:error"
        );
    }

    #[test]
    fn picking_scheme_tunnel_shows_connect() {
        assert_eq!(
            set_choice(DEFAULT_QUERY, "scheme", Some("tunnel")),
            "scheme:tunnel"
        );
        assert_eq!(
            set_choice("-method:connect,get", "scheme", Some("tunnel")),
            "-method:get scheme:tunnel"
        );
        assert_eq!(
            set_choice(DEFAULT_QUERY, "scheme", Some("https")),
            "-method:connect scheme:https"
        );
        assert_eq!(set_choice("scheme:http", "scheme", None), "");
        assert_eq!(set_choice("", "proto", Some("h2")), "proto:h2");
    }

    #[test]
    fn device_reads_the_exact_form() {
        let f = read("device:=Pixel");
        assert_eq!(f.device, "Pixel");
        assert!(f.device_exact);
        let f = read("device:\"=Pixel 7\"");
        assert_eq!(f.device, "Pixel 7");
        assert!(f.device_exact);
        let f = read("device:Pix");
        assert_eq!(f.device, "Pix");
        assert!(!f.device_exact);
        assert_eq!(set_device("", "Pixel 7"), "device:\"=Pixel 7\"");
        assert_eq!(set_device("device:Pix x", "a"), "device:=a x");
        assert_eq!(set_device("device:=a x", ""), "x");
    }

    #[test]
    fn typed_tokens_the_rows_cant_show_are_named() {
        assert_eq!(
            typed_tokens("method:post host:a", Row::Methods),
            ["method:post"]
        );
        assert_eq!(
            typed_tokens("-method:trace -method:get -tunnel:plain", Row::Methods),
            ["-method:trace", "-tunnel:plain"]
        );
        assert!(typed_tokens(DEFAULT_QUERY, Row::Methods).is_empty());
        assert_eq!(
            typed_tokens("status:2xx -status:404 -status:4xx -is:error", Row::Status),
            ["status:2xx", "-status:404", "-is:error"]
        );
        assert!(typed_tokens("is:error -status:none", Row::Status).is_empty());
        assert_eq!(
            typed_tokens("kind:css -kind:image kind:json", Row::Kind),
            ["-kind:image", "kind:json"]
        );
        // CONNECT unchecked hides every row these name.
        assert_eq!(
            connect_conflicts(
                "-method:connect is:tunnel scheme:TUNNEL method:connect is:tls-rejected tunnel:plain"
            ),
            [
                "is:tunnel",
                "scheme:TUNNEL",
                "method:connect",
                "is:tls-rejected",
                "tunnel:plain"
            ]
        );
        // A list naming more than CONNECT still shows its other rows.
        assert!(
            connect_conflicts("-method:connect method:connect,get scheme:tunnel,https is:error")
                .is_empty()
        );
        assert!(connect_conflicts("is:tunnel scheme:tunnel").is_empty());
        assert!(connect_conflicts("-method:connect scheme:https").is_empty());
    }

    /// One edit of a control, followed as the panel follows it.
    fn edit(auto: &mut ConnectAuto, q: &str, f: impl Fn(&str) -> String) -> String {
        auto.follow(q, &f(q))
    }

    #[test]
    fn a_control_that_checked_connect_unchecks_it_when_turned_off() {
        // TLS rejected on, then off: back to the default.
        let mut auto = ConnectAuto::default();
        let q = edit(&mut auto, DEFAULT_QUERY, |q| {
            set_is(q, "tls-rejected", true)
        });
        assert_eq!(q, "is:tls-rejected");
        let q = edit(&mut auto, &q, |q| set_is(q, "tls-rejected", false));
        assert_eq!(q, DEFAULT_QUERY);
        // The same through the Quick chip, on top of another filter.
        let mut auto = ConnectAuto::default();
        let q = edit(&mut auto, "host:a -method:connect", |q| {
            toggle_is(q, "tls-rejected")
        });
        let q = edit(&mut auto, &q, |q| toggle_is(q, "tls-rejected"));
        assert_eq!(q, "host:a -method:connect");
        // Scheme tunnel, then Any.
        let mut auto = ConnectAuto::default();
        let q = edit(&mut auto, DEFAULT_QUERY, |q| {
            set_choice(q, "scheme", Some("tunnel"))
        });
        assert_eq!(q, "scheme:tunnel");
        let q = edit(&mut auto, &q, |q| set_choice(q, "scheme", None));
        assert_eq!(q, DEFAULT_QUERY);
        // Scheme tunnel, then https: no CONNECT-only token is left.
        let mut auto = ConnectAuto::default();
        let q = edit(&mut auto, DEFAULT_QUERY, |q| {
            set_choice(q, "scheme", Some("tunnel"))
        });
        let q = edit(&mut auto, &q, |q| set_choice(q, "scheme", Some("https")));
        assert_eq!(q, "scheme:https -method:connect");
        // While another CONNECT-only control is still on, CONNECT stays.
        let mut auto = ConnectAuto::default();
        let q = edit(&mut auto, DEFAULT_QUERY, |q| {
            set_is(q, "tls-rejected", true)
        });
        let q = edit(&mut auto, &q, |q| set_choice(q, "scheme", Some("tunnel")));
        let q = edit(&mut auto, &q, |q| set_is(q, "tls-rejected", false));
        assert_eq!(q, "scheme:tunnel");
        let q = edit(&mut auto, &q, |q| set_choice(q, "scheme", None));
        assert_eq!(q, DEFAULT_QUERY);
    }

    #[test]
    fn connect_checked_by_the_user_stays_checked() {
        // Checked by hand before TLS rejected went on.
        let mut auto = ConnectAuto::default();
        let q = edit(&mut auto, DEFAULT_QUERY, |q| set_method(q, "connect", true));
        assert_eq!(q, "");
        let q = edit(&mut auto, &q, |q| set_is(q, "tls-rejected", true));
        let q = edit(&mut auto, &q, |q| set_is(q, "tls-rejected", false));
        assert_eq!(q, "");
        // Checked by hand while a typed CONNECT-only token showed nothing.
        let mut auto = ConnectAuto::default();
        let q = edit(&mut auto, "-method:connect is:tunnel", |q| {
            set_method(q, "connect", true)
        });
        assert_eq!(q, "is:tunnel");
        let q = edit(&mut auto, &q, |q| set_text(q, "is", ""));
        assert_eq!(q, "");
        // Unchecked by hand while TLS rejected is on: nothing to give back.
        let mut auto = ConnectAuto::default();
        let q = edit(&mut auto, DEFAULT_QUERY, |q| {
            set_is(q, "tls-rejected", true)
        });
        let q = edit(&mut auto, &q, |q| set_method(q, "connect", false));
        let q = edit(&mut auto, &q, |q| set_method(q, "connect", true));
        let q = edit(&mut auto, &q, |q| set_is(q, "tls-rejected", false));
        assert_eq!(q, "");
    }

    #[test]
    fn clear_filter_is_offered_away_from_the_default() {
        assert!(!can_clear(DEFAULT_QUERY));
        assert!(!can_clear("-METHOD:CONNECT"));
        assert!(can_clear(""));
        assert!(can_clear("-method:connect host:a"));
    }

    #[test]
    fn toggle_is_keeps_quoted_text_and_ignores_case() {
        assert_eq!(toggle_is("IS:ERROR", "error"), "");
        assert_eq!(
            toggle_is("body:\"a  b\"", "error"),
            "body:\"a  b\" is:error"
        );
        assert_eq!(toggle_is("is:error x", "error"), "x");
        assert_eq!(toggle_is(DEFAULT_QUERY, "tls-rejected"), "is:tls-rejected");
    }

    #[test]
    fn range_fields_leave_forms_they_cant_show() {
        let b = Bound {
            number: "2".into(),
            unit: Unit::Kb,
        };
        assert_eq!(
            set_size("size:>=1.5m", "size", End::Min, Some(&b)),
            "size:>=1.5m size:>=2k"
        );
        assert_eq!(
            set_size("size:>=1.5m", "size", End::Min, None),
            "size:>=1.5m"
        );
        assert_eq!(
            set_duration("duration:>=2.5s", End::Min, "9"),
            "duration:>=2.5s duration:>=9"
        );
        assert_eq!(
            set_duration("duration:>=2s x", End::Min, "9"),
            "duration:>=9 x"
        );
    }

    #[test]
    fn body_box_edits_one_body_token() {
        assert_eq!(set_body("host:a", "token"), "host:a body:token");
        assert_eq!(
            set_body("body:old host:a body:two", "new"),
            "body:new host:a body:two",
            "only the first plain one"
        );
        assert_eq!(set_body("body:old host:a", ""), "host:a");
        assert_eq!(set_body("body:old host:a", "  "), "host:a");
        assert_eq!(set_body("-body:x", "y"), "-body:x body:y", "negated kept");
        assert_eq!(set_body("res:x", "y"), "res:x body:y");
        assert_eq!(set_body("", "two words"), "body:\"two words\"");
        assert_eq!(read("x body:\"a b\" body:c").body, "a b");
        assert_eq!(read("-body:x").body, "");
        assert_eq!(read(&set_body("", "Secret")).body, "Secret");
    }
}
