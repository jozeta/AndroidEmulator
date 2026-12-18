//! Why a flow is marked as a finding: for each finding on it, its title and
//! severity, why that kind matters, and what was seen (names only, never a
//! value). The Findings column's hover (on its mark) and the inspector's
//! Overview show the same explanations.

use super::marks::{TextMarks, marked_job};
use crate::widgets::truncate;
use aemu_core::{Finding, FindingKind, Highlighter, Side, Where, sanitize_line};
use egui::{Label, RichText, Ui};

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
    /// "Cookie without Secure · Medium".
    pub title: String,
    pub why: &'static str,
    /// "Seen in the response cookie sid".
    pub seen: String,
}

/// What finding `f` saw, in plain words: where (a name, never a value) and,
/// for a secret, the rule that matched.
pub fn seen(f: &Finding) -> String {
    let side = match f.side {
        Side::Request => "request",
        Side::Response => "response",
    };
    let name = |n: &str| sanitize_line(&truncate(n, NAME_CHARS), false);
    let text = if let Where::Url = &f.at {
        "Seen in the URL".to_owned()
    } else if let Where::Query(n) = &f.at {
        format!("Seen in the query parameter {}", name(n))
    } else if let Where::Header(n) = &f.at {
        format!("Seen in the {side} header {}", name(n))
    } else if let Where::Cookie(n) = &f.at {
        format!("Seen in the {side} cookie {}", name(n))
    } else if let Where::Body = &f.at {
        format!("Seen in the {side} body")
    } else if let Where::Missing(n) = &f.at {
        format!("The {side} has no {} header", name(n))
    } else if let Where::Field(n) = &f.at {
        format!("Seen in the {side} body field {}", name(n))
    } else if let Some(detail) = f.detail() {
        // A technology: its name, version, category and what showed it.
        format!("Seen in the {side}: {}", name(&detail))
    } else {
        format!("Seen in the {side}")
    };
    if f.kind == FindingKind::Secret {
        format!("{text} (rule {})", name(f.rule))
    } else {
        text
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
        .map(|f| Explained {
            title: format!("{} · {}", f.kind.title(), f.severity().label()),
            why: why(f.kind),
            seen: seen(f),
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

/// A flow's findings as one text for the highlight words: each explained
/// finding's title and what was seen (as the Overview shows them), then
/// each technology's detail.
pub fn flow_text(findings: &[Finding], technologies: &[Finding]) -> String {
    let (shown, _) = explain(findings);
    let mut lines: Vec<String> = Vec::new();
    for e in shown {
        lines.push(e.title);
        lines.push(e.seen);
    }
    for t in technologies {
        if let Some(detail) = t.detail() {
            lines.push(sanitize_line(&truncate(&detail, NAME_CHARS * 4), false));
        }
    }
    lines.join("\n")
}

/// The explanations drawn in `ui` (the inspector): each title strong, why
/// and what was seen wrapped under it; titles and what was seen with their
/// highlight words marked.
pub fn show_explained(
    ui: &mut Ui,
    shown: &[Explained],
    more: usize,
    (hl, marks): (&Highlighter, &mut TextMarks),
) {
    let p = crate::theme::palette_of(ui);
    for e in shown {
        ui.add_space(4.0);
        let found = marks.of(hl, &e.title);
        if found.is_empty() {
            ui.label(RichText::new(&e.title).strong());
        } else {
            let font = egui::TextStyle::Body.resolve(ui.style());
            ui.label(marked_job(&e.title, &found, hl, &font, p.text));
        }
        ui.add(Label::new(e.why).wrap());
        let found = marks.of(hl, &e.seen);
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
