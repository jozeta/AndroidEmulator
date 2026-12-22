//! The deep-link catalogue and App Links state (F17, spec D17).
//!
//! The catalogue lists every browsable VIEW filter of the app's exported
//! activities as scheme × host × port × path rows (as `IntentFilter`
//! combines a filter's lists), at most [`MAX_DEEP_LINKS`]. "Try" prefills
//! the launcher's Open link with [`try_link`]. The rows are the APK's text
//! as written: untrusted, shown and sent only through the sanitizers and the
//! launcher's own checks.
//!
//! "Check verification" runs `pm get-app-links <pkg>` (Android 12 and
//! later); "Re-verify" runs `pm verify-app-links --re-verify <pkg>` first,
//! after the note [`D17_REVERIFY_NOTE`]: that is the device's own request,
//! made on the user's click; the app itself requests nothing.

use std::time::Duration;

use aemu_adb::{
    AppLinkState, get_app_links_argv, has_app_links_header, parse_app_links, reverify_argv,
    sanitize_line,
};
use aemu_apk::{AppReport, ComponentKind, PathKind, PathSpec};

use crate::state::SharedCore;
use crate::tools::ToolUpdate;

/// Rows the catalogue keeps.
pub const MAX_DEEP_LINKS: usize = 2_000;
/// Why App Links can't be checked on an older image.
pub const NEEDS_ANDROID_12: &str = "Needs Android 12";
/// Shown before Re-verify runs.
pub const D17_REVERIFY_NOTE: &str =
    "The device contacts each domain's /.well-known/assetlinks.json.";
/// Shown with a link whose path (or host) is a pattern.
pub const PATTERN_NOTE: &str = "Pattern: edit before Run";
/// The first API level with `pm get-app-links` (Android 12).
const APP_LINKS_API: u32 = 31;
/// How long one device command may take.
const DEVICE_TIMEOUT: Duration = Duration::from_secs(20);
/// Bytes of a device refusal shown.
const REFUSAL_LIMIT: usize = 300;

/// One catalogue row: an activity's link form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepLinkRow {
    /// The activity's class name.
    pub activity: String,
    pub scheme: String,
    /// `None`: the filter names no host (any host matches).
    pub host: Option<String>,
    pub port: Option<String>,
    /// `None`: the filter names no path (any path matches).
    pub path: Option<PathSpec>,
    /// The filter has `android:autoVerify="true"` (an App Link).
    pub auto_verify: bool,
}

/// The catalogue of `report`: each exported activity's browsable VIEW
/// filters as rows, in manifest order, without repeats inside a filter;
/// and whether [`MAX_DEEP_LINKS`] cut it.
///
/// Only exported activities and aliases are listed: another app (or a
/// browser) can't open any other. A filter without a scheme gives no row.
pub fn catalogue(report: &AppReport) -> (Vec<DeepLinkRow>, bool) {
    let mut rows: Vec<DeepLinkRow> = Vec::new();
    for c in report.exported.iter().map(|e| &e.component) {
        if !matches!(
            c.kind,
            ComponentKind::Activity | ComponentKind::ActivityAlias
        ) || !c.exported.is_exported()
        {
            continue;
        }
        for f in c.filters.iter().filter(|f| f.is_browsable_view()) {
            let mut schemes: Vec<&str> = Vec::new();
            let mut authorities: Vec<(&str, Option<&str>)> = Vec::new();
            let mut paths: Vec<&PathSpec> = Vec::new();
            for d in &f.data {
                if let Some(s) = d.scheme.as_deref().filter(|s| !s.is_empty())
                    && !schemes.contains(&s)
                {
                    schemes.push(s);
                }
                if let Some(h) = d.host.as_deref() {
                    let a = (h, d.port.as_deref());
                    if !authorities.contains(&a) {
                        authorities.push(a);
                    }
                }
                if let Some(p) = &d.path
                    && !paths.contains(&p)
                {
                    paths.push(p);
                }
            }
            // `None` stands for "any" where a list is empty.
            let hosts: Vec<Option<(&str, Option<&str>)>> = if authorities.is_empty() {
                vec![None]
            } else {
                authorities.into_iter().map(Some).collect()
            };
            // Paths count only with an authority (`IntentFilter.matchData`).
            let path_forms: Vec<Option<&PathSpec>> = if paths.is_empty() {
                vec![None]
            } else {
                paths.into_iter().map(Some).collect()
            };
            for scheme in &schemes {
                for host in &hosts {
                    let forms: &[Option<&PathSpec>] =
                        if host.is_some() { &path_forms } else { &[None] };
                    for path in forms {
                        if rows.len() >= MAX_DEEP_LINKS {
                            return (rows, true);
                        }
                        rows.push(DeepLinkRow {
                            activity: c.name.clone(),
                            scheme: (*scheme).to_owned(),
                            host: host.map(|(h, _)| h.to_owned()),
                            port: host.and_then(|(_, p)| p.map(str::to_owned)),
                            path: path.cloned(),
                            auto_verify: f.auto_verify,
                        });
                    }
                }
            }
        }
    }
    (rows, false)
}

/// Whether every exported activity's filters were read whole: when false,
/// a filter left out (or a value left out of one) may be another deep link.
pub fn catalogue_complete(report: &AppReport) -> bool {
    report
        .exported
        .iter()
        .map(|e| &e.component)
        .filter(|c| {
            matches!(
                c.kind,
                ComponentKind::Activity | ComponentKind::ActivityAlias
            )
        })
        .all(|c| {
            c.filters_complete
                && c.filters
                    .iter()
                    .filter(|f| f.is_browsable_view())
                    .all(|f| f.complete)
        })
}

/// The link "Try" prefills: `scheme://host[:port]` plus the literal path
/// of an exact or prefix path. A pattern, advanced pattern or suffix path,
/// or a wildcard host, is put in as written with [`PATTERN_NOTE`]: the user
/// edits it before Run. The text is the APK's, raw: make it plain before
/// showing it.
pub fn try_link(row: &DeepLinkRow) -> (String, Option<&'static str>) {
    let mut link = format!("{}://", row.scheme);
    let mut note = None;
    if let Some(host) = &row.host {
        if host.starts_with('*') {
            note = Some(PATTERN_NOTE);
        }
        link.push_str(host);
        if let Some(port) = &row.port {
            link.push(':');
            link.push_str(port);
        }
    }
    if let Some(p) = &row.path {
        if !matches!(p.kind, PathKind::Exact | PathKind::Prefix) {
            note = Some(PATTERN_NOTE);
        }
        if !p.value.is_empty() && !p.value.starts_with('/') {
            link.push('/');
        }
        link.push_str(&p.value);
    }
    (link, note)
}

/// The path form's attribute name, for display.
pub fn path_kind_name(kind: PathKind) -> &'static str {
    match kind {
        PathKind::Exact => "path",
        PathKind::Prefix => "pathPrefix",
        PathKind::Pattern => "pathPattern",
        PathKind::AdvancedPattern => "pathAdvancedPattern",
        PathKind::Suffix => "pathSuffix",
    }
}

/// Whether an image of API level `api_level` (the device's `target`, such
/// as `36` or `36.1`) has `pm get-app-links`. A level that isn't a number
/// (a preview's code name) is newer: it is tried.
pub fn app_links_supported(api_level: &str) -> bool {
    let major = api_level.trim().split('.').next().unwrap_or("");
    match major.parse::<u32>() {
        Ok(n) if major.bytes().all(|b| b.is_ascii_digit()) => n >= APP_LINKS_API,
        _ => true,
    }
}

/// The answer of `pm get-app-links`: the domains and states, or, when the
/// output has no "Domain verification state:" and isn't empty, its first
/// line as the reason (plain, capped).
pub fn app_links_answer(out: &str) -> Result<Vec<(String, AppLinkState)>, String> {
    if has_app_links_header(out) || out.trim().is_empty() {
        return Ok(parse_app_links(out));
    }
    let first = out
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    Err(format!("The device said: {}", capped(first)))
}

fn capped(text: &str) -> String {
    let mut plain = sanitize_line(text.trim(), false);
    let mut end = plain.len().min(REFUSAL_LIMIT);
    while !plain.is_char_boundary(end) {
        end -= 1;
    }
    plain.truncate(end);
    plain
}

/// `ToolCommand::AppLinks` (`reverify` false) or `ReverifyAppLinks`:
/// answered by one `ToolUpdate::AppLinks` naming the package.
pub(crate) async fn run(core: &SharedCore, id: &str, package: &str, reverify: bool) -> ToolUpdate {
    ToolUpdate::AppLinks {
        package: package.to_owned(),
        result: run_inner(core, id, package, reverify).await,
    }
}

async fn run_inner(
    core: &SharedCore,
    id: &str,
    package: &str,
    reverify: bool,
) -> Result<Vec<(String, AppLinkState)>, String> {
    let (Some(read), Some(again)) = (get_app_links_argv(package), reverify_argv(package)) else {
        return Err("That isn't a package name.".to_owned());
    };
    let avd = crate::devices::find_avd(core, id).map_err(|e| e.title)?;
    if !app_links_supported(&avd.api_level()) {
        return Err(NEEDS_ANDROID_12.to_owned());
    }
    let (adb, serial, _) = crate::tools::plain_target(core, id)
        .await
        .map_err(|e| e.title)?;
    let shell = |argv: Vec<String>| {
        let adb = adb.clone();
        let serial = serial.clone();
        async move {
            let words: Vec<&str> = argv.iter().map(String::as_str).collect();
            match tokio::time::timeout(DEVICE_TIMEOUT, adb.shell(&serial, &words)).await {
                Err(_) => Err(format!(
                    "The device didn't answer in {} s.",
                    DEVICE_TIMEOUT.as_secs()
                )),
                Ok(Err(e)) => Err(format!(
                    "The device refused the command: {}",
                    capped(&e.to_string())
                )),
                Ok(Ok(out)) => Ok(out),
            }
        }
    };
    if reverify {
        shell(again).await?;
    }
    app_links_answer(&shell(read).await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launcher::tests::{component, report_of};
    use aemu_apk::{DataSpec, IntentFilterInfo};

    const VIEW: &str = "android.intent.action.VIEW";
    const BROWSABLE: &str = "android.intent.category.BROWSABLE";

    fn data(scheme: Option<&str>, host: Option<&str>, port: Option<&str>) -> DataSpec {
        DataSpec {
            scheme: scheme.map(str::to_owned),
            host: host.map(str::to_owned),
            port: port.map(str::to_owned),
            path: None,
            mime_type: None,
        }
    }

    fn path(kind: PathKind, value: &str) -> DataSpec {
        DataSpec {
            scheme: None,
            host: None,
            port: None,
            path: Some(PathSpec {
                kind,
                value: value.to_owned(),
            }),
            mime_type: None,
        }
    }

    fn link_filter(data: Vec<DataSpec>, auto_verify: bool) -> IntentFilterInfo {
        IntentFilterInfo {
            actions: vec![VIEW.to_owned()],
            categories: vec![BROWSABLE.to_owned()],
            data,
            complete: true,
            auto_verify,
        }
    }

    fn activity(name: &str, filters: Vec<IntentFilterInfo>) -> aemu_apk::Component {
        let mut c = component(ComponentKind::Activity, name, true);
        c.filters = filters;
        c
    }

    fn row(
        scheme: &str,
        host: Option<&str>,
        port: Option<&str>,
        p: Option<(PathKind, &str)>,
    ) -> DeepLinkRow {
        DeepLinkRow {
            activity: "A".to_owned(),
            scheme: scheme.to_owned(),
            host: host.map(str::to_owned),
            port: port.map(str::to_owned),
            path: p.map(|(kind, v)| PathSpec {
                kind,
                value: v.to_owned(),
            }),
            auto_verify: false,
        }
    }

    #[test]
    fn allsafe_like_filter_gives_try_link() {
        // scheme allsafe, host infosecadventures, pathPrefix /congrats
        let row = row(
            "allsafe",
            Some("infosecadventures"),
            None,
            Some((PathKind::Prefix, "/congrats")),
        );
        assert_eq!(try_link(&row).0, "allsafe://infosecadventures/congrats");
        assert_eq!(try_link(&row).1, None);
        // And from a report, through the catalogue.
        let mut d = data(Some("allsafe"), Some("infosecadventures"), None);
        d.path = Some(PathSpec {
            kind: PathKind::Prefix,
            value: "/congrats".to_owned(),
        });
        let r = report_of(vec![activity(
            "infosecadventures.allsafe.challenges.DeepLinkTask",
            vec![link_filter(vec![d], false)],
        )]);
        let (rows, cut) = catalogue(&r);
        assert!(!cut);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].activity,
            "infosecadventures.allsafe.challenges.DeepLinkTask"
        );
        assert_eq!(try_link(&rows[0]).0, "allsafe://infosecadventures/congrats");
    }

    #[test]
    fn catalogue_cross_product_schemes_hosts_ports_paths() {
        let f = link_filter(
            vec![
                data(Some("https"), Some("a.example"), None),
                data(Some("http"), Some("b.example"), Some("8080")),
                path(PathKind::Exact, "/x"),
                path(PathKind::Pattern, "/y/.*"),
                // Repeats inside a filter count once.
                data(Some("https"), Some("a.example"), None),
            ],
            true,
        );
        // A filter that isn't browsable gives nothing; one with no scheme
        // gives nothing; a scheme alone gives one row with no host or path.
        let mut plain = link_filter(vec![data(Some("x"), Some("h"), None)], false);
        plain.categories.clear();
        let no_scheme = link_filter(vec![data(None, Some("h"), None)], false);
        let scheme_only = link_filter(
            vec![data(Some("app"), None, None), path(PathKind::Exact, "/z")],
            false,
        );
        let r = report_of(vec![
            activity("A", vec![f, plain, no_scheme]),
            activity("B", vec![scheme_only]),
            // Not exported: not listed.
            {
                let mut c = component(ComponentKind::Activity, "H", false);
                c.filters = vec![link_filter(vec![data(Some("h"), None, None)], false)];
                c
            },
        ]);
        let (rows, cut) = catalogue(&r);
        assert!(!cut);
        let links: Vec<String> = rows.iter().map(|r| try_link(r).0).collect();
        assert_eq!(
            links,
            vec![
                "https://a.example/x",
                "https://a.example/y/.*",
                "https://b.example:8080/x",
                "https://b.example:8080/y/.*",
                "http://a.example/x",
                "http://a.example/y/.*",
                "http://b.example:8080/x",
                "http://b.example:8080/y/.*",
                "app://",
            ]
        );
        assert!(rows[..8].iter().all(|r| r.activity == "A" && r.auto_verify));
        assert_eq!(rows[2].port.as_deref(), Some("8080"));
        assert_eq!(rows[8].activity, "B");
        assert!(!rows[8].auto_verify);
        assert_eq!(rows[8].host, None);
        assert_eq!(rows[8].path, None);
        assert!(catalogue_complete(&r));
    }

    #[test]
    fn pattern_rows_note_edit_before_run() {
        for kind in [
            PathKind::Pattern,
            PathKind::AdvancedPattern,
            PathKind::Suffix,
        ] {
            let (link, note) = try_link(&row("app", Some("h"), None, Some((kind, "/a.*"))));
            assert_eq!(link, "app://h/a.*");
            assert_eq!(note, Some("Pattern: edit before Run"));
        }
        for kind in [PathKind::Exact, PathKind::Prefix] {
            assert_eq!(
                try_link(&row("app", Some("h"), None, Some((kind, "/a")))).1,
                None
            );
        }
        // A wildcard host is a pattern too.
        let (link, note) = try_link(&row("https", Some("*.example.com"), None, None));
        assert_eq!(link, "https://*.example.com");
        assert_eq!(note, Some(PATTERN_NOTE));
        // A path without its slash gets one; an empty prefix adds nothing.
        assert_eq!(
            try_link(&row(
                "app",
                Some("h"),
                Some("1"),
                Some((PathKind::Exact, "a"))
            ))
            .0,
            "app://h:1/a"
        );
        assert_eq!(
            try_link(&row("app", Some("h"), None, Some((PathKind::Prefix, "")))).0,
            "app://h"
        );
        assert_eq!(
            path_kind_name(PathKind::AdvancedPattern),
            "pathAdvancedPattern"
        );
    }

    #[test]
    fn catalogue_capped_at_2000() {
        // 3 activities × (30 hosts × 30 paths) = 2 700 forms.
        let mut filters_data = Vec::new();
        for i in 0..30 {
            filters_data.push(data(Some("app"), Some(&format!("h{i}")), None));
            filters_data.push(path(PathKind::Exact, &format!("/p{i}")));
        }
        let r = report_of(
            (0..3)
                .map(|i| {
                    activity(
                        &format!("A{i}"),
                        vec![link_filter(filters_data.clone(), false)],
                    )
                })
                .collect(),
        );
        let (rows, cut) = catalogue(&r);
        assert_eq!(rows.len(), MAX_DEEP_LINKS);
        assert!(cut);
        // Under the cap: not cut.
        let r = report_of(vec![activity("A", vec![link_filter(filters_data, false)])]);
        let (rows, cut) = catalogue(&r);
        assert_eq!(rows.len(), 900);
        assert!(!cut);
        // An incomplete filter makes the catalogue incomplete.
        let mut f = link_filter(vec![data(Some("app"), None, None)], false);
        f.complete = false;
        assert!(!catalogue_complete(&report_of(vec![activity(
            "A",
            vec![f]
        )])));
    }

    #[test]
    fn below_api_31_answers_needs_android_12() {
        assert_eq!(NEEDS_ANDROID_12, "Needs Android 12");
        for old in ["30", "29", "23", "30.0", " 30 "] {
            assert!(!app_links_supported(old), "{old:?}");
        }
        for new in ["31", "36", "36.1", "Baklava", ""] {
            assert!(app_links_supported(new), "{new:?}");
        }
    }

    #[test]
    fn answer_reads_states_or_names_the_refusal() {
        let ok = "  com.a:\n    Domain verification state:\n      a.example: verified\n";
        assert_eq!(
            app_links_answer(ok),
            Ok(vec![("a.example".to_owned(), AppLinkState::Verified)])
        );
        // No domains at all is an empty answer, not an error.
        assert_eq!(app_links_answer(""), Ok(vec![]));
        assert_eq!(
            app_links_answer("  com.a:\n    ID: 1\n    Domain verification state:\n"),
            Ok(vec![])
        );
        let refused = app_links_answer("\nUnable to find package: com.b\u{1b}[31m\n").unwrap_err();
        assert_eq!(
            refused,
            "The device said: Unable to find package: com.b\u{241b}[31m"
        );
        let long = app_links_answer(&"x".repeat(10_000)).unwrap_err();
        assert!(long.len() <= "The device said: ".len() + REFUSAL_LIMIT);
    }

    #[test]
    fn reverify_note_text_exact() {
        assert_eq!(
            D17_REVERIFY_NOTE,
            "The device contacts each domain's /.well-known/assetlinks.json."
        );
    }
}
