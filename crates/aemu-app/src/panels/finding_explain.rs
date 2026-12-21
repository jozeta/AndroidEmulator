//! Why a flow is marked as a finding: for each finding on it, its title and
//! severity, why that kind matters, and what was seen (names only, never a
//! value). The Findings column's hover (on its mark) and the inspector's
//! Overview show the same explanations.
//!
//! Highlight words mark and list only what came from the traffic (a
//! parameter, header, cookie or field name, a technology's version), never
//! the app's own wording around it.

use super::highlights::clock_now;
use super::marks::{TextKey, TextMarks, marked_job, text_key};
use crate::widgets::truncate;
use aemu_core::{
    Finding, FindingKind, FindingsSnapshot, FlowId, FlowStore, HighlightSource, Highlighter,
    JumpTarget, MAX_KEPT, MAX_WORDS, MatchEntry, MatchList, REDACTED, Side, Where, WordKey,
    sanitize_line,
};
use egui::{Label, RichText, Ui};
use std::collections::{BTreeMap, HashSet};
use std::ops::Range;
use std::sync::Arc;

/// Why each kind of finding matters: the risk, in one plain sentence (the
/// kind's advice says what to do). By kind id, so a kind added later is
/// caught by `finding_hover_says_why_for_each_kind` rather than a match.
const WHY: [(&str, &str); 28] = [
    (
        "secret",
        "A key or credential in the traffic can be copied by anyone who reads it and used to act as the app or its user.",
    ),
    (
        "cleartext",
        "Plain HTTP can be read and changed by anyone on the same network.",
    ),
    (
        "token-in-url",
        "Tokens in URLs are written to server logs, proxies and history, where others can pick them up.",
    ),
    (
        "credentials-in-url",
        "Passwords in URLs are written to server logs, proxies and history, where others can pick them up.",
    ),
    (
        "basic-auth",
        "Basic authentication sends a reusable user name and password with every request, so one capture gives lasting access.",
    ),
    (
        "location-sent",
        "The device's precise location leaves it, which is personal data the user may not expect to share.",
    ),
    (
        "jwt-alg-none",
        "An unsigned token can be forged by anyone if the server accepts it.",
    ),
    (
        "jwt-no-expiry",
        "A token without an expiry stays valid until the signing key changes, so a stolen copy keeps working.",
    ),
    (
        "jwt-long-lived",
        "A token valid for more than 30 days gives a thief a long window to use it.",
    ),
    (
        "verbose-error",
        "Stack traces and database errors tell an attacker about the code, its libraries and its queries.",
    ),
    (
        "server-version",
        "A named software version lets an attacker look up the known vulnerabilities of that exact version.",
    ),
    (
        "internal-ip-disclosure",
        "Private network addresses map the server's internal network for an attacker.",
    ),
    (
        "bucket-listing",
        "A storage bucket that lists its files lets anyone find and download them.",
    ),
    (
        "firebase-open-database",
        "A database that answers without authentication can be read by anyone who knows its address.",
    ),
    (
        "cookie-no-secure",
        "A cookie without Secure can also travel over plain HTTP, where the network can read it.",
    ),
    (
        "cookie-no-httponly",
        "A cookie without HttpOnly can be read by scripts, so an injected script can steal the session.",
    ),
    (
        "cookie-samesite-none-insecure",
        "A cross-site cookie without Secure is rejected by browsers or sent where the network can read it.",
    ),
    (
        "sensitive-response-cacheable",
        "A signed-in response that may be cached can be kept on disk or shown to another user.",
    ),
    (
        "cors-any-with-credentials",
        "Allowing any origin together with credentials is a misconfiguration that shows the cross-origin rules are not thought through.",
    ),
    (
        "cors-reflected-with-credentials",
        "Echoing any site's origin with credentials lets that site read the user's signed-in responses.",
    ),
    (
        "cors-null-origin",
        "The null origin can be claimed by sandboxed pages and local files, so they may read the response.",
    ),
    (
        "open-redirect-candidate",
        "A redirect to any site named in the URL lets attackers send users to a page of their choice under this site's name.",
    ),
    (
        "missing-hsts",
        "Without HSTS a first visit can be downgraded to plain HTTP by someone on the network.",
    ),
    (
        "html-missing-security-headers",
        "Without a content policy or framing protection a page is easier to attack with injected scripts or clickjacking.",
    ),
    (
        "mixed-content",
        "Parts of an HTTPS page loaded over plain HTTP can be read or changed by the network.",
    ),
    (
        "graphql-introspection",
        "An answered introspection query hands an attacker the whole API schema.",
    ),
    (
        "graphql-field-suggestions",
        "Field suggestions reveal the API schema piece by piece, even with introspection off.",
    ),
    (
        "technology",
        "Knowing the server, framework or SDK in use helps match known vulnerabilities and shows what the app shares data with.",
    ),
];

/// Why a finding of `kind` matters (empty for a kind without a text).
pub fn why(kind: FindingKind) -> &'static str {
    WHY.iter()
        .find(|(id, _)| *id == kind.id())
        .map_or("", |(_, why)| why)
}

/// At most this many findings are explained per flow; the rest are counted.
pub const MAX_EXPLAINED: usize = 5;

/// The most characters of a name (header, cookie, parameter, field) shown.
const NAME_CHARS: usize = 64;

/// One finding explained: its title and severity, why it matters and what
/// was seen on the flow (names only, never a value; plain text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Explained {
    /// "Cookie without Secure · Medium" (the app's words: never marked).
    pub title: String,
    pub why: &'static str,
    /// "Seen in the response cookie sid".
    pub seen: String,
    /// The part of `seen` that came from the traffic (a name, or a
    /// technology's version), the only part the highlight words mark or
    /// list; `None` when all of it is the app's wording.
    pub from_traffic: Option<Range<usize>>,
}

impl Explained {
    /// The text of `seen` that came from the traffic, if any.
    pub fn traffic_text(&self) -> Option<&str> {
        self.seen.get(self.from_traffic.clone()?)
    }
}

/// A name as shown: cut to [`NAME_CHARS`] and made plain.
fn shown_name(n: &str) -> String {
    sanitize_line(&truncate(n, NAME_CHARS), false)
}

/// `prefix`, the traffic name `name` (as shown) and `suffix` as one text,
/// with the range of what came from the traffic: none for an empty name or
/// core's `[redacted]` stand-in, and never the `…` the cut adds.
fn around(prefix: &str, name: &str, suffix: &str) -> (String, Option<Range<usize>>) {
    let shown = shown_name(name);
    let cut = name.chars().nth(NAME_CHARS).is_some();
    let len = if cut {
        shown.len().saturating_sub('…'.len_utf8())
    } else {
        shown.len()
    };
    let start = prefix.len();
    let part = (len > 0 && name != REDACTED).then(|| start..start + len);
    (format!("{prefix}{shown}{suffix}"), part)
}

/// The range of a technology's version in `shown`, its detail as drawn
/// ("nginx 1.25.3 · Web server · Server header", made plain and maybe
/// cut): after the name, as much of the plain version as is there.
fn version_range(shown: &str, rule: &str, version: &str) -> Option<Range<usize>> {
    let start = format!("{rule} ").len();
    if !shown.starts_with(&format!("{rule} ")) {
        return None;
    }
    let plain = sanitize_line(version, false);
    let rest = shown.get(start..)?;
    let len: usize = rest
        .chars()
        .zip(plain.chars())
        .take_while(|(a, b)| a == b)
        .map(|(a, _)| a.len_utf8())
        .sum();
    (len > 0).then(|| start..start + len)
}

/// What finding `f` saw, in plain words: where (a name, never a value) and,
/// for a secret, the rule that matched; with the range of the words that
/// came from the traffic (the name, or a technology's version).
pub fn seen(f: &Finding) -> (String, Option<Range<usize>>) {
    let side = match f.side {
        Side::Request => "request",
        Side::Response => "response",
    };
    let name = shown_name;
    let (text, part) = match &f.at {
        Where::Url => ("Seen in the URL".to_owned(), None),
        Where::Query(n) => around("Seen in the query parameter ", n, ""),
        Where::Header(n) => around(&format!("Seen in the {side} header "), n, ""),
        Where::Cookie(n) => around(&format!("Seen in the {side} cookie "), n, ""),
        Where::Body => (format!("Seen in the {side} body"), None),
        // A missing header's name is our own fixed name: never the phone's.
        Where::Missing(n) => (format!("The {side} has no {} header", name(n)), None),
        Where::Field(n) => around(&format!("Seen in the {side} body field "), n, ""),
        Where::Tech { version, .. } => {
            // A technology: its name, version, category and what showed
            // it; only the version came from the traffic.
            let prefix = format!("Seen in the {side}: ");
            let shown = name(&f.detail().unwrap_or_default());
            let part = version
                .as_deref()
                .and_then(|v| version_range(&shown, f.rule, v))
                .map(|r| r.start + prefix.len()..r.end + prefix.len());
            (format!("{prefix}{shown}"), part)
        }
    };
    if f.kind == FindingKind::Secret {
        (format!("{text} (rule {})", name(f.rule)), part)
    } else {
        (text, part)
    }
}

/// The findings of a flow explained, the most severe first, at most
/// [`MAX_EXPLAINED`]; and how many more there are.
pub fn explain(list: &[Finding]) -> (Vec<Explained>, usize) {
    let mut sorted: Vec<&Finding> = list.iter().collect();
    sorted.sort_by_key(|f| std::cmp::Reverse(f.severity()));
    let shown = sorted
        .iter()
        .take(MAX_EXPLAINED)
        .map(|f| {
            let (seen, from_traffic) = seen(f);
            Explained {
                title: format!("{} · {}", f.kind.title(), f.severity().label()),
                why: why(f.kind),
                seen,
                from_traffic,
            }
        })
        .collect();
    (shown, list.len().saturating_sub(MAX_EXPLAINED))
}

/// The line after the explained findings when some were left out.
pub fn more_line(more: usize) -> String {
    format!("… {more} more (see the Findings view)")
}

/// The explanations appended to `job` for a tooltip: each title (in
/// `strong`), then why and what was seen (in `text`), then the "more" line.
pub fn append_explained(
    job: &mut egui::text::LayoutJob,
    shown: &[Explained],
    more: usize,
    font: egui::FontId,
    strong: egui::Color32,
    text: egui::Color32,
) {
    let plain = egui::TextFormat::simple(font.clone(), text);
    let bold = egui::TextFormat::simple(font, strong);
    for (i, e) in shown.iter().enumerate() {
        if i > 0 {
            job.append("\n\n", 0.0, plain.clone());
        }
        job.append(&e.title, 0.0, bold.clone());
        job.append(&format!("\n{}\n{}", e.why, e.seen), 0.0, plain.clone());
    }
    if more > 0 {
        job.append(&format!("\n\n{}", more_line(more)), 0.0, plain);
    }
}

/// A flow's findings as one text for the highlight words: only what came
/// from the traffic, as the Overview marks it (each explained finding's
/// name, each technology's version), never the app's own wording (titles,
/// severities, the why, "Seen in the …", rule ids, technology names and
/// categories). Empty when no finding has any.
pub fn flow_text(findings: &[Finding], technologies: &[Finding]) -> String {
    let (shown, _) = explain(findings);
    let mut lines: Vec<String> = shown
        .iter()
        .filter_map(|e| e.traffic_text().map(str::to_owned))
        .collect();
    for t in technologies {
        let (text, part) = seen(t);
        lines.extend(part.and_then(|r| text.get(r)).map(str::to_owned));
    }
    lines.join("\n")
}

/// The explanations drawn in `ui` (the inspector): each title strong, why
/// and what was seen wrapped under it; only what came from the traffic
/// (in what was seen) has its highlight words marked.
pub fn show_explained(
    ui: &mut Ui,
    shown: &[Explained],
    more: usize,
    (hl, marks): (&Highlighter, &mut TextMarks),
) {
    let p = crate::theme::palette_of(ui);
    for e in shown {
        ui.add_space(4.0);
        ui.label(RichText::new(&e.title).strong());
        ui.add(Label::new(e.why).wrap());
        let parts: &[Range<usize>] = e.from_traffic.as_slice();
        let found = marks.of_parts(hl, &e.seen, parts);
        let seen: egui::WidgetText = if found.is_empty() {
            RichText::new(&e.seen).color(p.muted).into()
        } else {
            let font = egui::TextStyle::Body.resolve(ui.style());
            marked_job(&e.seen, &found, hl, &font, p.muted).into()
        };
        ui.add(Label::new(seen).wrap());
    }
    if more > 0 {
        ui.add_space(4.0);
        ui.add(Label::new(RichText::new(more_line(more)).color(p.muted)).wrap());
    }
}

/// Flows whose findings one frame lists (the UI thread matches in frame
/// budgets, as Logcat and the Shell do).
pub const FINDINGS_PER_FRAME: usize = 200;
/// Entries kept from earlier passes so an unchanged flow isn't matched
/// again: at most what the words' lists can hold. Over it, the oldest
/// flows' entries go, and those flows are matched again in their turn.
const MAX_CACHED_ENTRIES: usize = MAX_KEPT * MAX_WORDS;

/// A flow's text as last matched (its [`TextKey`]) and the entries it gave.
struct Cached {
    text: TextKey,
    entries: Vec<MatchEntry>,
}

/// One walk over a device's flows with findings, a frame's share at a time;
/// its list replaces the last one when it ends.
struct Pass {
    snap: Arc<FindingsSnapshot>,
    /// The word generation it lists for.
    generation: u64,
    flows: Vec<FlowId>,
    next: usize,
    fresh: MatchList,
}

/// Lists one device's Findings for the highlight words: a pass starts when
/// the findings or the words change (a running pass ends first, so a busy
/// capture can't starve it), walks the flows with findings in id order a
/// frame's share at a time, and matches only a flow whose text changed
/// since it was last matched with the same words.
#[derive(Default)]
pub struct FindingsMatcher {
    /// (store epoch, findings version, word generation) of the last pass.
    started: Option<(u64, u64, u64)>,
    /// The store epoch and the words the cache was matched with.
    cache_of: Option<(u64, Vec<WordKey>)>,
    cache: BTreeMap<FlowId, Cached>,
    pass: Option<Pass>,
    progress: (usize, usize),
    /// Flows matched (not taken from the cache), for the tests.
    pub matched: usize,
}

impl std::fmt::Debug for FindingsMatcher {
    /// Counts only: entries hold untrusted text.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FindingsMatcher")
            .field("cached", &self.cache.len())
            .field("progress", &self.progress)
            .finish()
    }
}

impl FindingsMatcher {
    /// Whether a pass is part way.
    pub fn busy(&self) -> bool {
        self.pass.is_some()
    }

    /// Flows checked and to check in the running (or last) pass.
    pub fn progress(&self) -> (usize, usize) {
        self.progress
    }

    /// One frame's share: `snap` and `store` (with its epoch) are what the
    /// Traffic tab shows. Gives the finished pass's list when one ends.
    pub fn step(
        &mut self,
        snap: Option<Arc<FindingsSnapshot>>,
        store: Option<(&FlowStore, u64)>,
        device: &str,
        hl: &Highlighter,
    ) -> Option<MatchList> {
        // Another store or other words: the running pass is of no use.
        if let Some(p) = &self.pass
            && (p.generation != hl.generation()
                || snap.as_ref().is_none_or(|s| s.epoch != p.snap.epoch))
        {
            self.pass = None;
        }
        if self.pass.is_none() {
            let snap = snap?;
            let (store, epoch) = store.filter(|(_, e)| *e == snap.epoch)?;
            let made = (snap.epoch, snap.version, hl.generation());
            if self.started == Some(made) {
                return None;
            }
            self.started = Some(made);
            let words = (epoch, hl.keys());
            if self.cache_of.as_ref() != Some(&words) {
                self.cache.clear();
                self.cache_of = Some(words);
            }
            let flows: Vec<FlowId> = if hl.is_empty() {
                Vec::new()
            } else {
                store
                    .ids_of_device(device)
                    .into_iter()
                    .filter(|f| snap.by_flow.contains_key(f) || snap.tech.contains_key(f))
                    .collect()
            };
            self.progress = (0, flows.len());
            self.pass = Some(Pass {
                snap,
                generation: hl.generation(),
                flows,
                next: 0,
                fresh: MatchList::default(),
            });
        }
        let pass = self.pass.as_mut()?;
        let epoch = pass.snap.epoch;
        let keys = hl.keys();
        let time = clock_now();
        let end = pass
            .flows
            .len()
            .min(pass.next.saturating_add(FINDINGS_PER_FRAME));
        for &flow in pass.flows.get(pass.next..end).unwrap_or_default() {
            let findings = pass.snap.by_flow.get(&flow).map_or(&[][..], Vec::as_slice);
            let tech = pass.snap.tech.get(&flow).map_or(&[][..], Vec::as_slice);
            let text = flow_text(findings, tech);
            let key = text_key(&text);
            let entries = match self.cache.get(&flow).filter(|c| c.text == key) {
                Some(c) => c.entries.clone(),
                None => {
                    self.matched = self.matched.saturating_add(1);
                    let mut one = MatchList::default();
                    one.add_text(hl, HighlightSource::Findings, &time, &text, || {
                        JumpTarget::Finding { epoch, flow }
                    });
                    let entries: Vec<MatchEntry> = keys
                        .iter()
                        .filter_map(|k| one.bucket(*k, HighlightSource::Findings))
                        .flat_map(|b| b.entries.iter().cloned())
                        .collect();
                    self.cache.insert(
                        flow,
                        Cached {
                            text: key,
                            entries: entries.clone(),
                        },
                    );
                    entries
                }
            };
            for e in entries {
                pass.fresh.push(e);
            }
        }
        pass.next = end;
        self.progress = (end, pass.flows.len());
        if end < pass.flows.len() {
            return None;
        }
        let pass = self.pass.take()?;
        let listed: HashSet<FlowId> = pass.flows.iter().copied().collect();
        self.cache.retain(|f, _| listed.contains(f));
        let mut kept: usize = self.cache.values().map(|c| c.entries.len()).sum();
        while kept > MAX_CACHED_ENTRIES {
            let Some((_, c)) = self.cache.pop_first() else {
                break;
            };
            kept = kept.saturating_sub(c.entries.len());
        }
        Some(pass.fresh)
    }
}
