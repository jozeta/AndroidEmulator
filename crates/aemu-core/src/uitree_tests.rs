#![allow(clippy::indexing_slicing)]

use super::*;
use crate::tools::Target;
use aemu_adb::Adb;
use aemu_avd::DeviceKind;
use aemu_testkit::scripts::{
    AdbRule, DUMPSYS_WINDOW_API30, UIAUTOMATOR_DUMP_LOGIN, UIAUTOMATOR_FAIL_IDLE, argv_words,
    scripted_adb_real_exec_out as scripted_adb,
};
use std::path::{Path, PathBuf};

fn node(text: &str, desc: &str, password: bool) -> UiNode {
    UiNode {
        class: "android.widget.EditText".into(),
        resource_id: "com.x:id/f".into(),
        text: text.into(),
        desc: desc.into(),
        bounds: Some([0, 0, 10, 10]),
        password,
        ..UiNode::default()
    }
}

#[test]
fn login_dump_parsed_with_depth_flags_and_bounds() {
    let nodes = parse_ui_tree(UIAUTOMATOR_DUMP_LOGIN.as_bytes()).expect("parsed");
    assert_eq!(nodes.len(), 5);
    assert_eq!(nodes[0].depth, 0);
    assert_eq!(nodes[0].class, "android.widget.FrameLayout");
    assert_eq!(nodes[0].bounds, Some([0, 0, 1080, 2400]));
    assert!(nodes[1..].iter().all(|n| n.depth == 1));
    // Entities are read as text.
    assert_eq!(nodes[1].text, "Sign in & pay");
    assert_eq!(nodes[1].resource_id, "com.example.bank:id/title");
    assert_eq!(nodes[2].desc, "User name");
    let pw = &nodes[3];
    assert!(pw.password && pw.clickable && pw.focused && pw.enabled && !pw.scrollable);
    let go = &nodes[4];
    assert!(!go.enabled && go.scrollable && go.clickable);
    assert_eq!(go.bounds, Some([64, 900, 1016, 1040]));
}

#[test]
fn password_and_secure_marked() {
    let nodes = parse_ui_tree(UIAUTOMATOR_DUMP_LOGIN.as_bytes()).expect("parsed");
    let pw = &nodes[3];
    assert!(pw.password);
    assert!(
        pw.row_label(false).contains("password"),
        "{}",
        pw.row_label(false)
    );
    let windows = aemu_adb::parse_windows(DUMPSYS_WINDOW_API30);
    let bank = windows
        .iter()
        .find(|w| w.package.as_deref() == Some("com.example.bank"))
        .expect("bank window");
    assert_eq!(
        window_label(bank),
        "com.example.bank · Secure (FLAG_SECURE)"
    );
    let keyboard = &windows[0];
    assert_eq!(
        window_label(keyboard),
        "com.android.inputmethod.latin · Not secure"
    );
}

#[test]
fn overlay_labelled_tapjacking_relevant() {
    let windows = aemu_adb::parse_windows(DUMPSYS_WINDOW_API30);
    assert_eq!(
        window_label(&windows[1]),
        "com.example.overlay · Not secure · Overlay (tapjacking relevant)"
    );
    assert_eq!(OVERLAY_LABEL, "Overlay (tapjacking relevant)");
    // The block that doesn't parse says Unknown for each fact.
    assert_eq!(
        window_label(&windows[3]),
        "Unknown package · Secure: Unknown · Overlay: Unknown"
    );
}

#[test]
fn doctype_refused() {
    for xml in [
        "<!DOCTYPE hierarchy [<!ENTITY x \"y\">]><hierarchy><node text=\"&x;\"/></hierarchy>",
        "<hierarchy><!-- <!doctype x> --></hierarchy>",
        "<!ENTITY x 'y'><hierarchy/>",
    ] {
        assert_eq!(
            parse_ui_tree(xml.as_bytes()),
            Err(UiTreeError::Doctype),
            "{xml}"
        );
    }
    // An undeclared entity is never expanded: the file is refused.
    assert!(matches!(
        parse_ui_tree(br#"<hierarchy><node text="&x;"/></hierarchy>"#),
        Err(UiTreeError::Malformed { .. })
    ));
}

#[test]
fn nodes_depth_attr_caps() {
    // Nodes.
    let mut xml = String::from("<hierarchy>");
    for _ in 0..=MAX_UI_NODES {
        xml.push_str("<node/>");
    }
    xml.push_str("</hierarchy>");
    assert_eq!(
        parse_ui_tree(xml.as_bytes()),
        Err(UiTreeError::TooLarge(TOO_MANY_NODES))
    );
    let fits = format!("<hierarchy>{}</hierarchy>", "<node/>".repeat(MAX_UI_NODES));
    assert_eq!(
        parse_ui_tree(fits.as_bytes()).map(|n| n.len()),
        Ok(MAX_UI_NODES)
    );
    // Depth: the hierarchy element counts as a level.
    let deep = |levels: usize| {
        format!(
            "<hierarchy>{}{}</hierarchy>",
            "<node>".repeat(levels),
            "</node>".repeat(levels)
        )
    };
    assert_eq!(
        parse_ui_tree(deep(MAX_UI_DEPTH).as_bytes()),
        Err(UiTreeError::TooLarge(TOO_DEEP))
    );
    let nodes = parse_ui_tree(deep(MAX_UI_DEPTH - 1).as_bytes()).expect("fits");
    assert_eq!(
        nodes.last().map(|n| n.depth as usize),
        Some(MAX_UI_DEPTH - 2)
    );
    // Attribute values: cut at 8 KiB, on a character boundary.
    let long = "é".repeat(MAX_UI_ATTR);
    let xml = format!(r#"<hierarchy><node text="{long}" content-desc="{long}"/></hierarchy>"#);
    let nodes = parse_ui_tree(xml.as_bytes()).expect("cut, not refused");
    assert!(nodes[0].text.len() <= MAX_UI_ATTR && nodes[0].text.len() >= MAX_UI_ATTR - 4);
    assert!(nodes[0].desc.len() <= MAX_UI_ATTR);
    // The whole dump.
    let big = vec![b' '; MAX_UI_XML + 1];
    assert_eq!(
        parse_ui_tree(&big),
        Err(UiTreeError::TooLarge(TOO_LARGE_XML))
    );
}

#[test]
fn not_a_dump_and_cut_dumps_refused() {
    assert_eq!(parse_ui_tree(b""), Err(UiTreeError::NotADump));
    assert_eq!(
        parse_ui_tree(b"su: invalid uid\n"),
        Err(UiTreeError::NotADump)
    );
    assert_eq!(
        parse_ui_tree(b"<html><node/></html>"),
        Err(UiTreeError::NotADump)
    );
    // Cut short: not every element closed.
    let cut = &UIAUTOMATOR_DUMP_LOGIN.as_bytes()[..UIAUTOMATOR_DUMP_LOGIN.len() - 20];
    assert!(matches!(
        parse_ui_tree(cut),
        Err(UiTreeError::Malformed { .. })
    ));
    // A second root.
    assert!(parse_ui_tree(b"<hierarchy/><hierarchy/>").is_err());
    // Odd bounds are none, never guessed.
    let nodes = parse_ui_tree(
        br#"<hierarchy><node bounds="[1,2][3]"/><node bounds="[a,0][1,1]"/></hierarchy>"#,
    )
    .expect("parsed");
    assert_eq!((nodes[0].bounds, nodes[1].bounds), (None, None));
}

#[test]
fn text_and_desc_redacted_until_show_secret_text() {
    // A password field's text is hidden whole.
    let pw = node("hunter2", "", true);
    assert_eq!(pw.shown_text(false), PASSWORD_HIDDEN);
    assert_eq!(pw.shown_text(true), "hunter2");
    assert!(pw.secret_hidden());
    // Text and description that look like secrets are redacted.
    let token = "ghp_0123456789abcdefghijABCDEFGHIJ012345"; // secret-scan:allow (a fake token)
    let n = node(&format!("token {token}"), &format!("key {token}"), false);
    assert!(n.secret_hidden());
    for shown in [n.shown_text(false), n.shown_desc(false), n.details(false)] {
        assert!(!shown.contains(token), "{shown}");
    }
    assert!(!n.row_label(false).contains(token));
    assert!(n.shown_text(true).contains(token));
    assert!(n.shown_desc(true).contains(token));
    assert!(n.details(true).contains(token));
    // Plain text stays, made plain (no control characters).
    let plain = node("hello\nworld\u{1b}[31m", "", false);
    assert!(!plain.secret_hidden());
    let shown = plain.shown_text(false);
    assert!(
        !shown.contains('\n') && !shown.contains('\u{1b}'),
        "{shown:?}"
    );
    // An empty password field hides nothing.
    assert!(!node("", "", true).secret_hidden());
    // Debug: lengths only.
    let d = format!("{:?}", node("hunter2", "desc words", true));
    assert!(
        !d.contains("hunter2") && !d.contains("desc words") && !d.contains("com.x"),
        "{d}"
    );
}

#[test]
fn bounds_mapped_at_every_rotation() {
    let b = [100, 200, 300, 600];
    // The same orientation: fractions of the screen.
    let f = map_bounds(b, (1000, 2000), Orientation::Portrait);
    assert_eq!(f, [0.1, 0.1, 0.3, 0.3]);
    let f = map_bounds([200, 100, 600, 300], (2000, 1000), Orientation::Landscape);
    assert_eq!(f, [0.1, 0.1, 0.3, 0.3]);
    // Taken in portrait, shown in landscape (a quarter turn, the natural
    // top edge to the left): x' = y, y' = W - x.
    let f = map_bounds(b, (1000, 2000), Orientation::Landscape);
    assert_eq!(
        f,
        [
            200.0 / 2000.0,
            700.0 / 1000.0,
            600.0 / 2000.0,
            900.0 / 1000.0
        ]
    );
    // And back: taken in landscape, shown in portrait, inverts it.
    let back = map_bounds([200, 700, 600, 900], (2000, 1000), Orientation::Portrait);
    assert_eq!(back, [0.1, 0.1, 0.3, 0.3]);
    // Outside the screen is clamped, upside-down bounds are ordered, and an
    // empty screen gives nothing.
    assert_eq!(
        map_bounds([-50, 10, 5000, 20], (1000, 2000), Orientation::Portrait),
        [0.0, 0.005, 1.0, 0.01]
    );
    assert_eq!(
        map_bounds([300, 600, 100, 200], (1000, 2000), Orientation::Portrait),
        [0.1, 0.1, 0.3, 0.3]
    );
    assert_eq!(map_bounds(b, (0, 0), Orientation::Portrait), [0.0; 4]);
    assert!(
        map_bounds(
            [i32::MIN, i32::MIN, i32::MAX, i32::MAX],
            (1, 1),
            Orientation::Landscape
        )
        .iter()
        .all(|v| v.is_finite() && (0.0..=1.0).contains(v))
    );
}

fn target(dir: &Path, kind: DeviceKind, root: bool, rules: &[AdbRule]) -> (Target, PathBuf) {
    let (bin, log) = scripted_adb(dir, rules);
    let t = Target {
        adb: Adb::new(bin, 5137, vec![]),
        serial: "emulator-5554".into(),
        kind,
        root,
        generation: 0,
        progress: Default::default(),
    };
    (t, log)
}

fn rules() -> Vec<AdbRule> {
    vec![
        AdbRule::ok(r#"*"uiautomator dump"*"#, UIAUTOMATOR_DUMP_LOGIN),
        AdbRule::ok(r#"*"'dumpsys' 'window' 'windows'"*"#, DUMPSYS_WINDOW_API30),
        AdbRule::ok(
            r#"*"'cmd' 'appops' 'query-op' 'SYSTEM_ALERT_WINDOW' 'allow'"*"#,
            "com.example.overlay\n",
        ),
    ]
}

#[test]
fn research_goes_through_su_2000() {
    let argv = dump_argv("ab12", true).expect("hex");
    let prefix = aemu_adb::shell_user_prefix();
    assert_eq!(&argv[..prefix.len()], prefix.as_slice());
    assert_eq!(
        &argv[prefix.len()..],
        aemu_adb::ui_dump_argv("ab12").expect("hex").as_slice()
    );
    let plain = dump_argv("ab12", false).expect("hex");
    assert_eq!(plain[0], "sh");
    let w = windows_argv(true);
    assert_eq!(&w[..prefix.len()], prefix.as_slice());
    assert_eq!(&w[prefix.len()..], aemu_adb::DUMPSYS_WINDOWS_ARGV);
    assert_eq!(windows_argv(false), aemu_adb::DUMPSYS_WINDOWS_ARGV);
}

#[tokio::test]
async fn research_inspect_runs_as_shell_user_and_sends_no_input() {
    let tmp = tempfile::tempdir().unwrap();
    let (t, log) = target(tmp.path(), DeviceKind::Research, true, &rules());
    let (nodes, report) = inspect_on(&t).await.expect("inspected");
    assert_eq!(nodes.len(), 5);
    assert_eq!(report.windows.len(), 4);
    assert_eq!(
        report.overlay_apps,
        Some(vec!["com.example.overlay".to_owned()])
    );
    let words: Vec<String> = argv_words(&log)
        .iter()
        .map(|w| w.trim_matches('\'').to_owned())
        .collect();
    // Every device line (dump, dumpsys, appops) starts with the su 2000 guard.
    let su_lines = words.iter().filter(|w| *w == "su").count();
    assert_eq!(su_lines, 3, "{words:?}");
    assert!(
        words
            .iter()
            .any(|w| w.starts_with("/data/local/tmp/aemu-ui-"))
    );
    // no_input_sent: nothing but the dump and dumpsys reached the device.
    assert!(
        !words
            .iter()
            .any(|w| w == "input" || w == "tap" || w == "keyevent"),
        "{words:?}"
    );
}

#[tokio::test]
async fn no_input_sent() {
    // A Play Store device: no su, and still nothing but the two reads.
    let tmp = tempfile::tempdir().unwrap();
    let (t, log) = target(tmp.path(), DeviceKind::PlayStore, false, &rules());
    inspect_on(&t).await.expect("inspected");
    let lines: Vec<String> = aemu_testkit::scripts::argv(&log)
        .into_iter()
        .filter(|l| l.contains("'sh' '-c'") || l.contains("'dumpsys'") || l.contains("'appops'"))
        .collect();
    assert_eq!(lines.len(), 3, "{lines:?}");
    let words: Vec<String> = argv_words(&log)
        .iter()
        .map(|w| w.trim_matches('\'').to_owned())
        .collect();
    assert!(
        !words.iter().any(|w| w == "su" || w == "input"),
        "{words:?}"
    );
}

#[tokio::test]
async fn failure_text_shown_as_returned_and_plain() {
    let tmp = tempfile::tempdir().unwrap();
    let (t, _) = target(
        tmp.path(),
        DeviceKind::PlayStore,
        false,
        &[AdbRule::ok(
            r#"*"uiautomator dump"*"#,
            UIAUTOMATOR_FAIL_IDLE,
        )],
    );
    assert_eq!(
        inspect_on(&t).await.map(|_| ()),
        Err("ERROR: could not get idle state.".into())
    );
    let (t, _) = target(
        tmp.path(),
        DeviceKind::PlayStore,
        false,
        &[AdbRule::ok(
            r#"*"uiautomator dump"*"#,
            "aemu-ui-fail:bad\u{1b}[2J\n",
        )],
    );
    let err = inspect_on(&t).await.map(|_| ()).unwrap_err();
    assert!(!err.contains('\u{1b}'), "{err:?}");
}

#[tokio::test]
async fn nothing_back_on_research_names_su() {
    let tmp = tempfile::tempdir().unwrap();
    let (t, _) = target(tmp.path(), DeviceKind::Research, true, &[]);
    let err = inspect_on(&t).await.map(|_| ()).unwrap_err();
    assert_eq!(err, NOTHING_BACK_SU);
    let (t, _) = target(tmp.path(), DeviceKind::PlayStore, false, &[]);
    let err = inspect_on(&t).await.map(|_| ()).unwrap_err();
    assert_eq!(err, NOTHING_BACK);
}

#[tokio::test]
async fn windows_unknown_when_dumpsys_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let (t, _) = target(
        tmp.path(),
        DeviceKind::PlayStore,
        false,
        &[AdbRule::ok(
            r#"*"uiautomator dump"*"#,
            UIAUTOMATOR_DUMP_LOGIN,
        )],
    );
    let (_, report) = inspect_on(&t).await.expect("the tree still comes");
    assert_eq!(report.windows, vec![aemu_adb::WindowFacts::default()]);
    // appops answered nothing: unknown, never "no app".
    assert_eq!(report.overlay_apps, None);
}

fn report(windows: Vec<aemu_adb::WindowFacts>) -> WindowReport {
    WindowReport {
        windows,
        overlay_apps: Some(vec![]),
        ..WindowReport::default()
    }
}

fn overlay(package: &str) -> aemu_adb::WindowFacts {
    aemu_adb::WindowFacts {
        package: Some(package.into()),
        secure: Some(false),
        overlay: Some(true),
    }
}

fn texts(r: &WindowReport) -> Vec<String> {
    r.notes().into_iter().map(|n| n.text).collect()
}

#[test]
fn tampered_list_says_so_once_and_nothing_else_is_trusted() {
    let mut r = report(vec![aemu_adb::WindowFacts::default(); 3]);
    r.tampered = true;
    r.overlay_apps = Some(vec!["com.evil".into()]);
    let notes = r.notes();
    assert_eq!(notes[0].text, TAMPERED_NOTE);
    assert!(notes[0].warn);
    assert_eq!(
        TAMPERED_NOTE,
        "Window list looks altered by an app title; facts not trusted"
    );
    assert_eq!(notes.iter().filter(|n| n.text == TAMPERED_NOTE).count(), 1);
    // The appops list (app-proof) is still shown.
    assert!(
        texts(&r).iter().any(|t| t.contains("com.evil")),
        "{:?}",
        texts(&r)
    );
}

#[test]
fn a_cut_list_is_untrusted_with_one_warning_naming_its_cap() {
    let cases = [
        (
            WindowCut::Windows(88),
            "The window list was cut before its end (88 windows past the limit of 512), so its facts aren't trusted.",
        ),
        (
            WindowCut::Lines,
            "The window list was cut before its end (over 200000 lines), so its facts aren't trusted.",
        ),
        (
            WindowCut::Bytes,
            "The window list was cut before its end (over 4 MiB), so its facts aren't trusted.",
        ),
    ];
    for (cut, want) in cases {
        let mut r = report(vec![]);
        r.cut = Some(cut);
        assert!(!r.trusted());
        let notes = r.notes();
        let cut_notes: Vec<_> = notes
            .iter()
            .filter(|n| n.text.starts_with("The window list was cut"))
            .collect();
        assert_eq!(cut_notes.len(), 1, "{notes:?}");
        assert_eq!(cut_notes[0].text, want);
        assert!(cut_notes[0].warn);
    }
}

#[test]
fn appops_warning_shown_on_a_cut_or_altered_list() {
    for (cut, tampered) in [(Some(WindowCut::Lines), false), (None, true)] {
        let mut r = report(vec![aemu_adb::WindowFacts::default()]);
        r.cut = cut;
        r.tampered = tampered;
        r.overlay_apps = Some(vec!["com.evil.overlay".into()]);
        let warn = r
            .notes()
            .into_iter()
            .find(|n| n.warn && n.text.contains("com.evil.overlay"))
            .expect("the appops warning");
        assert!(warn.text.contains("incomplete or altered"), "{}", warn.text);
    }
}

#[tokio::test]
async fn a_list_cut_at_the_line_cap_reaches_the_report_untrusted() {
    let mut forged = String::from(
        "  Window #0 Window{1 u0 x}:
    mOwnerUid=10099 package=com.android.systemui appop=NONE
    mAttrs={(0,0)(fillxfill) ty=STATUS_BAR
      fl=SECURE}
  z}:
",
    );
    forged.push_str(&"\n".repeat(200_000));
    forged.push_str("    mOwnerUid=10150 package=com.evil.overlay appop=NONE\n");
    let tmp = tempfile::tempdir().unwrap();
    let (t, _) = target(
        tmp.path(),
        DeviceKind::PlayStore,
        false,
        &[
            AdbRule::ok(r#"*"uiautomator dump"*"#, UIAUTOMATOR_DUMP_LOGIN),
            AdbRule::ok(r#"*"'dumpsys' 'window' 'windows'"*"#, &forged),
            AdbRule::ok(r#"*"'appops'"*"#, "com.evil.overlay\n"),
        ],
    );
    let (_, report) = inspect_on(&t).await.expect("inspected");
    assert_eq!(report.cut, Some(WindowCut::Lines));
    assert!(
        report
            .windows
            .iter()
            .all(|w| *w == aemu_adb::WindowFacts::default())
    );
    assert!(
        report
            .notes()
            .iter()
            .any(|n| n.warn && n.text.contains("com.evil.overlay"))
    );
}

#[test]
fn overlay_disagreeing_with_appops_warns() {
    // An overlay window from an app appops doesn't allow.
    let r = report(vec![overlay("com.example.overlay")]);
    let notes = r.notes();
    let warn = notes
        .iter()
        .find(|n| n.warn && n.text.contains("com.example.overlay"))
        .expect("a warning");
    assert!(warn.text.contains("disagree"), "{}", warn.text);
    // Allowed: no warning, and the allowed apps are listed.
    let mut r = report(vec![overlay("com.example.overlay")]);
    r.overlay_apps = Some(vec!["com.example.overlay".into()]);
    assert!(!r.notes().iter().any(|n| n.warn));
    assert!(
        texts(&r)
            .iter()
            .any(|t| t == "Apps allowed to draw over other apps: com.example.overlay")
    );
    // An allowed app with no overlay window in the list (a title may hide
    // it): a warning too.
    let mut r = report(vec![aemu_adb::WindowFacts {
        package: Some("com.android.systemui".into()),
        secure: Some(true),
        overlay: Some(false),
    }]);
    r.overlay_apps = Some(vec!["com.evil.overlay".into()]);
    assert!(
        r.notes()
            .iter()
            .any(|n| n.warn && n.text.contains("com.evil.overlay")),
        "{:?}",
        texts(&r)
    );
    // appops unknown: said, no comparison.
    let mut r = report(vec![overlay("com.x")]);
    r.overlay_apps = None;
    assert!(texts(&r).iter().any(|t| t == OVERLAY_APPS_UNKNOWN));
    assert!(!r.notes().iter().any(|n| n.warn));
}

#[tokio::test]
async fn forged_window_list_reaches_the_report_as_tampered() {
    let forged = "  Window #0 Window{1 u0 x}:
    mOwnerUid=10099 package=com.android.systemui appop=NONE
    mAttrs={(0,0)(fillxfill) ty=STATUS_BAR
      fl=SECURE}
  z}:
    mOwnerUid=10150 package=com.evil.overlay appop=SYSTEM_ALERT_WINDOW
    mAttrs={(0,0)(wrapxwrap) ty=APPLICATION_OVERLAY
      fl=NOT_FOCUSABLE}
  mGlobalConfiguration={1.0}
";
    let tmp = tempfile::tempdir().unwrap();
    let (t, _) = target(
        tmp.path(),
        DeviceKind::PlayStore,
        false,
        &[
            AdbRule::ok(r#"*"uiautomator dump"*"#, UIAUTOMATOR_DUMP_LOGIN),
            AdbRule::ok(r#"*"'dumpsys' 'window' 'windows'"*"#, forged),
            AdbRule::ok(r#"*"'appops'"*"#, "com.evil.overlay\n"),
        ],
    );
    let (_, report) = inspect_on(&t).await.expect("inspected");
    assert!(report.tampered);
    assert!(
        report
            .windows
            .iter()
            .all(|w| *w == aemu_adb::WindowFacts::default())
    );
    assert_eq!(
        report.overlay_apps,
        Some(vec!["com.evil.overlay".to_owned()])
    );
}

// ---- Fix round 1, M1: invisible characters go before redaction ----------

#[test]
fn invisible_characters_never_hide_a_secret() {
    for mark in ['\u{200B}', '\u{00AD}', '\u{202E}'] {
        let token = format!("ghp_0123456789{mark}abcdefghijABCDEFGHIJ012345"); // secret-scan:allow (a fake token)
        let plain: String = token.chars().filter(|c| *c != mark).collect();
        for n in [node(&token, "", false), node("", &token, false)] {
            assert!(n.secret_hidden(), "{mark:?}");
            for shown in [
                n.shown_text(false),
                n.shown_desc(false),
                n.details(false),
                n.row_label(false),
            ] {
                assert!(!shown.contains(&plain), "{mark:?}: {shown}");
                assert!(!shown.contains("ghp_"), "{mark:?}: {shown}");
            }
        }
        // Read from a dump too.
        let xml = format!(r#"<hierarchy><node text="{token}"/></hierarchy>"#);
        let nodes = parse_ui_tree(xml.as_bytes()).expect("parsed");
        assert!(nodes[0].secret_hidden());
        assert!(!nodes[0].shown_text(false).contains("ghp_"));
        assert!(nodes[0].shown_text(true).contains(&plain));
    }
}

#[test]
fn a_pem_key_over_several_lines_stays_hidden() {
    let pem =
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----"; // secret-scan:allow (a fake, truncated key)
    let n = node(pem, "", false);
    assert!(n.secret_hidden());
    assert!(
        !n.shown_text(false).contains("MIIEvQIB"),
        "{}",
        n.shown_text(false)
    );
}

#[test]
fn the_attribute_cut_never_splits_a_secret() {
    let token = "ghp_0123456789abcdefghijABCDEFGHIJ012345"; // secret-scan:allow (a fake token)
    // The token starts 10 bytes before the 8 KiB cut.
    let text = format!("{}{token} tail", "a".repeat(MAX_UI_ATTR - 10));
    let xml = format!(r#"<hierarchy><node text="{text}"/></hierarchy>"#);
    let nodes = parse_ui_tree(xml.as_bytes()).expect("parsed");
    assert!(nodes[0].text.len() <= MAX_UI_ATTR);
    assert!(
        !nodes[0].text.contains("ghp_"),
        "the cut moved before the token"
    );
    assert!(nodes[0].text.len() >= MAX_UI_ATTR - 10);
}

#[test]
fn ui_xml_and_dumpsys_mutations_never_panic() {
    let mut seed: u64 = 0x5eed_0025_7172_ee01;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let base = UIAUTOMATOR_DUMP_LOGIN.as_bytes();
    for cut in 0..=base.len() {
        let _ = parse_ui_tree(&base[..cut]);
    }
    let alphabet = b"<>/=\"'&;#[],-0123456789 node text bounds password hierarchy \xff\x00";
    for _ in 0..3000 {
        let mut b = base.to_vec();
        for _ in 0..(1 + next() % 8) {
            let at = (next() as usize) % (b.len() + 1);
            match next() % 3 {
                0 if at < b.len() => b[at] = next() as u8,
                1 => b.insert(at, alphabet[(next() as usize) % alphabet.len()]),
                _ if at < b.len() => {
                    b.remove(at);
                }
                _ => {}
            }
        }
        if let Ok(nodes) = parse_ui_tree(&b) {
            assert!(nodes.len() <= MAX_UI_NODES);
            for n in &nodes {
                assert!((n.depth as usize) < MAX_UI_DEPTH);
                assert!(n.text.len() <= MAX_UI_ATTR && n.desc.len() <= MAX_UI_ATTR);
                let _ = n.details(true);
                if let Some(b) = n.bounds {
                    let f = map_bounds(b, (1080, 2400), Orientation::Landscape);
                    assert!(f.iter().all(|v| v.is_finite()));
                }
            }
        }
    }
    for _ in 0..300 {
        let n = (next() % 2048) as usize;
        let b: Vec<u8> = (0..n).map(|_| next() as u8).collect();
        let _ = parse_ui_tree(&b);
    }
}
