//! App Links state (F17, D17.2) through the core against a scripted adb:
//! the exact device lines, the canned outputs of API 31 and 36, Re-verify's
//! order and the Android 12 gate.
#![cfg(unix)]

mod common;

use aemu_core::*;
use aemu_testkit::scripts::{AdbRule, PM_GET_APP_LINKS_API31, PM_GET_APP_LINKS_API36, argv};
use common::Attached;

const PKG: &str = "com.example.links";

/// Sends `cmd` and waits for its `AppLinks` answer.
fn answer(
    a: &mut Attached,
    cmd: ToolCommand,
) -> (String, Result<Vec<(String, AppLinkState)>, String>) {
    a.h.send(Command::Tool {
        id: a.id.clone(),
        cmd,
    });
    let id = a.id.clone();
    match a
        .h
        .wait_tool(&id, |u| matches!(u, ToolUpdate::AppLinks { .. }))
    {
        ToolUpdate::AppLinks { package, result } => (package, result),
        _ => unreachable!(),
    }
}

/// The device command lines adb got that start with `pm`.
fn pm_lines(a: &Attached) -> Vec<String> {
    argv(&a.h.adb_log)
        .into_iter()
        .filter(|l| l.starts_with("'pm'"))
        .collect()
}

#[test]
fn reads_states_on_api_36() {
    let mut a = Attached::new(&[AdbRule::ok(
        "*\"'pm' 'get-app-links' 'com.example.links'\"*",
        PM_GET_APP_LINKS_API36,
    )]);
    let (package, result) = answer(&mut a, ToolCommand::AppLinks(PKG.into()));
    assert_eq!(package, PKG);
    assert_eq!(
        result,
        Ok(vec![
            ("links.example.com".to_owned(), AppLinkState::Verified),
            ("old.example.com".to_owned(), AppLinkState::LegacyFailure),
            ("new.example.com".to_owned(), AppLinkState::None),
        ])
    );
    assert_eq!(pm_lines(&a), ["'pm' 'get-app-links' 'com.example.links'"]);
    a.end();
}

#[test]
fn reverify_runs_first_then_reads_api_31_output() {
    let mut a = Attached::new(&[
        AdbRule::ok(
            "*\"'pm' 'verify-app-links' '--re-verify' 'com.example.links'\"*",
            "",
        ),
        AdbRule::ok(
            "*\"'pm' 'get-app-links' 'com.example.links'\"*",
            PM_GET_APP_LINKS_API31,
        ),
    ]);
    let (_, result) = answer(&mut a, ToolCommand::ReverifyAppLinks(PKG.into()));
    assert_eq!(
        result,
        Ok(vec![
            ("links.example.com".to_owned(), AppLinkState::Verified),
            ("www.links.example.com".to_owned(), AppLinkState::Code(1024)),
        ])
    );
    assert_eq!(
        pm_lines(&a),
        [
            "'pm' 'verify-app-links' '--re-verify' 'com.example.links'",
            "'pm' 'get-app-links' 'com.example.links'",
        ]
    );
    a.end();
}

#[test]
fn bad_package_and_refusals_run_nothing_more() {
    let mut a =
        Attached::new(&[
            AdbRule::ok("*\"'pm' 'verify-app-links' '--re-verify' 'com.gone'\"*", "").exit(1),
        ]);
    // Not a package name: nothing reaches the device.
    let (package, result) = answer(&mut a, ToolCommand::AppLinks("com.a;reboot".into()));
    assert_eq!(package, "com.a;reboot");
    assert!(result.is_err());
    assert!(pm_lines(&a).is_empty());
    // A failed re-verify doesn't go on to read.
    let (_, result) = answer(&mut a, ToolCommand::ReverifyAppLinks("com.gone".into()));
    assert!(result.unwrap_err().starts_with("The device refused"));
    assert_eq!(
        pm_lines(&a),
        ["'pm' 'verify-app-links' '--re-verify' 'com.gone'"]
    );
    a.end();
}

#[test]
fn api_30_image_answers_needs_android_12() {
    let mut a = Attached::prepared(&[], 0.0, |h, id| {
        let config = h
            .paths
            .avd_home
            .join(format!("{id}.avd"))
            .join("config.ini");
        let text = std::fs::read_to_string(&config).unwrap();
        assert!(text.contains("android-36"));
        std::fs::write(&config, text.replace("android-36", "android-30")).unwrap();
    });
    let (_, result) = answer(&mut a, ToolCommand::AppLinks(PKG.into()));
    assert_eq!(result, Err(NEEDS_ANDROID_12.to_owned()));
    let (_, result) = answer(&mut a, ToolCommand::ReverifyAppLinks(PKG.into()));
    assert_eq!(result, Err(NEEDS_ANDROID_12.to_owned()));
    assert!(pm_lines(&a).is_empty());
    a.end();
}
