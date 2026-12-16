//! The device clipboard through the core against the fake gRPC emulator.
//! There is no adb fallback: `cmd clipboard` has no shell implementation on
//! current images, so adb is never asked.
#![cfg(unix)]

mod common;

use aemu_core::*;
use common::Attached;
use std::sync::atomic::Ordering;

fn tool(a: &Attached, cmd: ToolCommand) {
    a.h.send(Command::Tool {
        id: a.id.clone(),
        cmd,
    });
}

fn clip(a: &mut Attached) -> ClipboardState {
    let u =
        a.h.wait_tool(&a.id.clone(), |u| matches!(u, ToolUpdate::Clipboard(_)));
    let ToolUpdate::Clipboard(s) = u else {
        unreachable!()
    };
    s
}

#[test]
fn set_then_get_roundtrips_and_a_set_says_so() {
    let mut a = Attached::new(&[]);
    tool(&a, ToolCommand::ClipboardGet);
    assert_eq!(clip(&mut a), ClipboardState::Empty);
    let text = "it's \"quoted\"\nline two; $(nothing)";
    tool(&a, ToolCommand::ClipboardSet(text.into()));
    assert_eq!(clip(&mut a), ClipboardState::Text(text.into()));
    a.h.wait_tool(
        &a.id.clone(),
        |u| matches!(u, ToolUpdate::Done(m) if m == "Set the device clipboard"),
    );
    tool(&a, ToolCommand::ClipboardGet);
    assert_eq!(clip(&mut a), ClipboardState::Text(text.into()));
    a.end();
}

#[test]
fn nothing_is_read_or_set_until_asked() {
    let a = Attached::new(&[]);
    std::thread::sleep(std::time::Duration::from_millis(300));
    let calls = a.fake.calls();
    assert!(
        calls.iter().all(|c| !c.contains("clipboard")),
        "no clipboard traffic without a command: {calls:?}"
    );
    a.end();
}

#[test]
fn no_clipboard_service_gives_the_unavailable_state_and_adb_is_never_asked() {
    let mut a = Attached::new(&[]);
    a.fake.fail_clipboard.store(true, Ordering::SeqCst);
    for cmd in [
        ToolCommand::ClipboardGet,
        ToolCommand::ClipboardSet("x".into()),
    ] {
        tool(&a, cmd);
        assert_eq!(
            clip(&mut a),
            ClipboardState::Unavailable(CLIPBOARD_UNAVAILABLE.into())
        );
    }
    let log = aemu_testkit::scripts::argv_words(&a.h.adb_log).join(" ");
    assert!(!log.contains("clipboard"), "{log}");
    a.end();
}

#[test]
fn a_transient_error_is_a_failure_with_the_code_not_unavailable() {
    let mut a = Attached::new(&[]);
    a.fake
        .transient_clipboard_error
        .store(true, Ordering::SeqCst);
    for (cmd, title) in [
        (
            ToolCommand::ClipboardGet,
            "Couldn't read the clipboard: Unavailable",
        ),
        (
            ToolCommand::ClipboardSet("x".into()),
            "Couldn't set the clipboard: Unavailable",
        ),
    ] {
        tool(&a, cmd);
        let u = a.h.wait_tool(&a.id.clone(), |u| {
            matches!(u, ToolUpdate::Failed(_) | ToolUpdate::Clipboard(_))
        });
        let ToolUpdate::Failed(e) = u else {
            panic!("expected a failure, got {u:?}");
        };
        assert_eq!(e.title, title);
    }
    // Once it works again, a read answers.
    a.fake
        .transient_clipboard_error
        .store(false, Ordering::SeqCst);
    tool(&a, ToolCommand::ClipboardGet);
    assert_eq!(clip(&mut a), ClipboardState::Empty);
    a.end();
}

#[test]
fn a_set_the_device_does_not_keep_is_not_confirmed_and_shows_what_came_back() {
    let mut a = Attached::new(&[]);
    *a.fake.clipboard.lock().unwrap() = "old\x1b[0m".into();
    a.fake.drop_clipboard_sets.store(true, Ordering::SeqCst);
    tool(&a, ToolCommand::ClipboardSet("hello".into()));
    assert_eq!(
        clip(&mut a),
        ClipboardState::NotConfirmed("old\u{241b}[0m".into())
    );
    a.end();
}

#[test]
fn a_clipboard_over_1_mib_is_too_large() {
    let mut a = Attached::new(&[]);
    *a.fake.clipboard.lock().unwrap() = "a".repeat(2 * 1024 * 1024);
    tool(&a, ToolCommand::ClipboardGet);
    assert_eq!(
        clip(&mut a),
        ClipboardState::TooLarge(CLIPBOARD_TOO_LARGE.into())
    );
    a.end();
}

#[test]
fn a_command_prints_no_text() {
    let s = format!("{:?}", ToolCommand::ClipboardSet("hunter2-secret".into()));
    assert!(!s.contains("hunter2"), "{s}");
}

#[test]
fn set_text_over_4_kib_is_refused_before_the_emulator_hears_of_it() {
    let mut a = Attached::new(&[]);
    tool(&a, ToolCommand::ClipboardSet("a".repeat(4097).into()));
    let u =
        a.h.wait_tool(&a.id.clone(), |u| matches!(u, ToolUpdate::Failed(_)));
    let ToolUpdate::Failed(e) = u else {
        unreachable!()
    };
    assert!(e.title.contains("too long"), "{e:?}");
    assert!(a.fake.calls().iter().all(|c| !c.contains("set_clipboard")));
    tool(&a, ToolCommand::ClipboardSet("a\0b".into()));
    a.h.wait_tool(&a.id.clone(), |u| matches!(u, ToolUpdate::Failed(_)));
    assert!(a.fake.calls().iter().all(|c| !c.contains("set_clipboard")));
    a.end();
}

#[test]
fn hostile_device_text_arrives_plain_and_capped() {
    let mut a = Attached::new(&[]);
    *a.fake.clipboard.lock().unwrap() = format!("a\u{1b}[2Jb\u{202e}c{}", "z".repeat(60_000));
    tool(&a, ToolCommand::ClipboardGet);
    let ClipboardState::Text(t) = clip(&mut a) else {
        panic!("expected text");
    };
    assert!(t.starts_with("a\u{241b}[2Jbc"), "{t:?}");
    assert!(!t.contains('\u{1b}') && !t.contains('\u{202e}'));
    assert!(t.len() <= MAX_CLIPBOARD_SHOWN + 4, "{}", t.len());
    a.end();
}
