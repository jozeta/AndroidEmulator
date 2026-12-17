//! The Traffic tab's Filters panel: checkboxes, chips, search boxes and
//! dropdowns that edit the filter text.
//!
//! The query text stays the one filter. Every control here only adds,
//! replaces or removes its own tokens (split with core's `query_tokens`,
//! read with `flow_token`), and reads its state back from the query, so
//! typing and clicking always agree. Tokens a control can't show (a bad
//! value, a bare word, a `size:>` instead of `size:>=`) stay as typed.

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
/// flow but the plain CONNECT tunnels (owner decision: the Methods row's
/// CONNECT is unchecked by default, and it stands for `tunnel:plain`, so
/// TLS-rejected, failed and refused CONNECT rows always stay visible). It
/// counts as no filter: no banner, no count.
pub const DEFAULT_QUERY: &str = "-tunnel:plain";

/// The CONNECT checkbox's hover.
pub const CONNECT_HOVER: &str =
    "Hide plain CONNECT tunnels (rejected and failed ones stay visible)";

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
    pub device: String,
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
    // CONNECT is off for `-tunnel:plain` (what the box writes) and for a
    // typed `-method:connect`.
    f.methods_off = METHODS
        .iter()
        .map(|(_, v)| *v)
        .filter(|v| {
            listed(true, "method", v) || (*v == "connect" && listed(true, "tunnel", "plain"))
        })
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
    f.device = first(false, "device").unwrap_or_default();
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

/// Turns a method checkbox on (no `-method:` for it) or off.
///
/// CONNECT stands for the plain tunnels: unchecking it adds
/// `-tunnel:plain` (rejected and failed CONNECT rows stay), checking it
/// takes that out and any typed `-method:connect` too.
pub fn set_method(query: &str, value: &str, on: bool) -> String {
    if value == "connect" {
        let q = set_listed(query, "tunnel", true, "plain", !on);
        return if on {
            set_listed(&q, "method", true, value, false)
        } else {
            q
        };
    }
    set_listed(query, "method", true, value, !on)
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
    fn connect_checkbox_maps_to_plain_tunnels() {
        // Unchecking hides the plain tunnels only.
        assert_eq!(
            set_method("host:a", "connect", false),
            "host:a -tunnel:plain"
        );
        assert_eq!(read("host:a -tunnel:plain").methods_off, ["connect"]);
        // Checking takes it out, and a typed -method:connect too.
        assert_eq!(
            set_method("host:a -tunnel:plain", "connect", true),
            "host:a"
        );
        assert_eq!(
            set_method("-method:connect,get -tunnel:plain", "connect", true),
            "-method:get"
        );
        // A typed -method:connect shows as unchecked too.
        assert_eq!(read("-method:connect").methods_off, ["connect"]);
        // The other methods are unchanged.
        assert_eq!(
            set_method(DEFAULT_QUERY, "get", false),
            "-tunnel:plain -method:get"
        );
        assert!(CONNECT_HOVER.contains("rejected and failed ones stay visible"));
    }

    #[test]
    fn the_default_is_empty_and_every_token_counts() {
        // CONNECT starts unchecked, and that counts as no filter.
        assert_eq!(DEFAULT_QUERY, "-tunnel:plain");
        assert_eq!(read(DEFAULT_QUERY).methods_off, ["connect"]);
        assert!(is_default(DEFAULT_QUERY));
        assert!(is_default("  -tunnel:PLAIN "));
        assert_eq!(active_count(DEFAULT_QUERY), 0);
        assert_eq!(active_count(""), 0);
        assert_eq!(active_count("-tunnel:plain host:a"), 1);
        assert_eq!(active_count("-is:tunnel host:a kind:css"), 3);
        // Showing CONNECT too is a change from the default (Reset filters
        // has something to do), though nothing is filtered.
        assert!(!is_default("  "));
        assert!(!is_default("-tunnel:plain host:a"));
        // An is: token the panel has no box for stays as typed.
        assert!(read("").methods_off.is_empty());
        assert_eq!(set_method(DEFAULT_QUERY, "connect", true), "");
        assert_eq!(set_method("", "connect", false), "-tunnel:plain");
        // Errors and TLS rejected need nothing more: their rows show.
        assert_eq!(
            set_is(DEFAULT_QUERY, "tls-rejected", true),
            "-tunnel:plain is:tls-rejected"
        );
        assert_eq!(
            set_is("-is:tunnel", "tls-rejected", true),
            "-is:tunnel is:tls-rejected"
        );
        assert_eq!(set_is("-is:tunnel is:error", "error", false), "-is:tunnel");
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
