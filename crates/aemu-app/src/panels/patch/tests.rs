//! The patch UI (M7 T37).
#![allow(clippy::indexing_slicing, clippy::unwrap_used)]

use super::*;
use crate::panels::workspace::PromptChoice;
use crate::workbench::{WorkbenchWindows, open_workbench};
use aemu_core::{
    APP_CHANGED, Command, InstalledBuild, NOT_LOCAL_KEY, ReplaceSummary, UNINSTALLED_NOTE,
    WorkbenchCommand, WorkbenchSource, WorkbenchUpdate, install_confirm,
};

const CLASS: &str = "Lcom/a/B;";
/// The class as the core prints it for the editor: real names only.
const REAL: &str = ".class public Lcom/a/B;\n.super Ljava/lang/Object;\n\n.method public check(I)Z\n    .registers 2\n    const/4 v0, 0x1\n    return v0\n.end method\n";

fn uerr(title: &str, next: &str) -> UserError {
    UserError {
        title: title.into(),
        next_step: next.into(),
        details: String::new(),
    }
}

fn source() -> EditSource {
    EditSource {
        class: CLASS.into(),
        smali: REAL.into(),
        package: "com.a".into(),
        version_code: 7,
        folder: PathBuf::from("/d/patched"),
    }
}

fn texts_in(shapes: &[egui::epaint::ClippedShape]) -> Vec<String> {
    shapes
        .iter()
        .filter_map(|s| match &s.shape {
            egui::Shape::Text(t) => Some(t.galley.text().to_string()),
            _ => None,
        })
        .collect()
}

/// Draws `f` twice (the second pass is laid out) and gives its texts.
fn draw(mut f: impl FnMut(&mut Ui)) -> Vec<String> {
    let ctx = egui::Context::default();
    let input = || egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1400.0, 3000.0),
        )),
        ..Default::default()
    };
    let mut shown = vec![];
    for _ in 0..2 {
        let mut o = ctx.run_ui(input(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| f(ui));
        });
        o.textures_delta.clear();
        shown = texts_in(&o.shapes);
    }
    shown
}

fn has(shown: &[String], needle: &str) -> bool {
    shown.iter().any(|t| t.contains(needle))
}

fn draw_pane(pane: &mut PatchPane, shared: &mut PatchShared) -> Vec<String> {
    draw(|ui| {
        pane.ui(ui, shared, Id::unique("patch-test"));
    })
}

fn request_of(cmds: &[PatchCommand]) -> u64 {
    match cmds.last() {
        Some(
            PatchCommand::Source { request, .. }
            | PatchCommand::Build { request, .. }
            | PatchCommand::Create { request, .. },
        ) => *request,
        other => panic!("no request: {other:?}"),
    }
}

/// A pane open on [`REAL`].
fn loaded() -> PatchPane {
    let mut pane = PatchPane::default();
    pane.open(WorkbenchId(3), CLASS.into());
    let r = request_of(&pane.take_commands());
    pane.answer(r, PatchUpdate::Source(source())).unwrap();
    pane
}

fn preview() -> BuildPreview {
    let new = REAL.replace("0x1", "0x0");
    let diff = match aemu_core::line_diff(REAL, &new) {
        aemu_core::Diff::Lines(l) => l,
        other => panic!("{other:?}"),
    };
    BuildPreview {
        diff,
        summary: ReplaceSummary {
            changed: vec!["check(I)Z".into()],
            added: vec![],
            removed: vec!["gone()V".into()],
            ids_added: [1, 0, 0, 0, 0],
            dropped_annotations: vec!["gone()V".into()],
            size_before: 2048,
            size_after: 2100,
        },
        old: REAL.into(),
        new,
        too_different: false,
    }
}

/// A pane whose build of the text as it is succeeded.
fn built() -> PatchPane {
    let mut pane = loaded();
    pane.build();
    let r = request_of(&pane.take_commands());
    pane.answer(r, PatchUpdate::Built(Ok(preview()))).unwrap();
    pane
}

fn opened(set: &mut WorkbenchWindows, id: u64) -> u64 {
    let cmd = open_workbench(set, WorkbenchSource::File("/x/app.apk".into()));
    let request = match cmd {
        Command::Workbench(WorkbenchCommand::Open { request, .. }) => request,
        other => panic!("{other:?}"),
    };
    let mut out = vec![];
    set.route(
        WorkbenchId(id),
        request,
        WorkbenchUpdate::Opened {
            title: "com.a 1.0".into(),
            apks: vec!["base.apk".into()],
            entries: 3,
            dex_magic: vec![],
            left_out: 0,
        },
        &mut out,
    );
    request
}

fn patch_commands(cmds: &[Command]) -> Vec<&PatchCommand> {
    cmds.iter()
        .filter_map(|c| match c {
            Command::Patch(p) => Some(p),
            _ => None,
        })
        .collect()
}

#[test]
fn editor_opens_with_real_names_even_with_renames() {
    let mut set = WorkbenchWindows::default();
    opened(&mut set, 3);
    set.sync();
    // The Code tab shows the class renamed (M7 F13); "Edit smali…" asks the
    // core for the plain print, never the renamed one.
    set.with(0, |w| w.edit_smali(CLASS));
    let out = set.sync();
    let sent = patch_commands(&out);
    let request = match sent.as_slice() {
        [PatchCommand::Source { id, class, request }] => {
            assert_eq!((*id, class.as_str()), (WorkbenchId(3), CLASS));
            *request
        }
        other => panic!("{other:?}"),
    };
    assert!(
        !out.iter().any(|c| matches!(
            c,
            Command::Workbench(WorkbenchCommand::ClassView { notes: true, .. })
        )),
        "{out:?}"
    );
    set.route_patch(request, PatchUpdate::Source(source()));
    let text = set.with(0, |w| w.patch().text().map(str::to_owned));
    assert_eq!(text.as_deref(), Some(REAL));
    assert!(!REAL.contains("# was"));
    // The whole class: the core prints every method (whole_class_smali),
    // so nothing is left out of the text Build compares.
    assert!(set.with(0, |w| w.patch().is_open()));
}

#[test]
fn errors_listed_with_line_numbers() {
    let mut pane = loaded();
    let mut shared = PatchShared::default();
    pane.build();
    let r = request_of(&pane.take_commands());
    let errs = vec![
        SmaliError {
            line: 6,
            message: "Unknown instruction “const/9” (column 5)".into(),
        },
        SmaliError {
            line: 12,
            message: "A register past v1".into(),
        },
    ];
    pane.answer(r, PatchUpdate::Built(Err(errs))).unwrap();
    let shown = draw_pane(&mut pane, &mut shared);
    assert!(has(&shown, "2 errors: nothing was built."), "{shown:?}");
    assert!(
        has(&shown, "Line 6: Unknown instruction “const/9” (column 5)"),
        "{shown:?}"
    );
    assert!(has(&shown, "Line 12: A register past v1"), "{shown:?}");
    assert_eq!(
        error_column("Unknown instruction “const/9” (column 5)"),
        Some(5)
    );
    assert_eq!(error_column("A register past v1"), None);
    pane.go_to_error(0);
    // A refusal of the DEX writer: its text and the writer's limits.
    pane.build();
    let r = request_of(&pane.take_commands());
    pane.answer(
        r,
        PatchUpdate::Failed(uerr(
            "Couldn't build the patched class: Too large to edit",
            "Nothing was changed.",
        )),
    )
    .unwrap();
    let shown = draw_pane(&mut pane, &mut shared);
    assert!(
        has(
            &shown,
            "Couldn't build the patched class: Too large to edit"
        ),
        "{shown:?}"
    );
    for limit in [
        "255 parameters",
        "65 536 call sites",
        "65 535 method handles",
    ] {
        assert!(has(&shown, limit), "{limit}: {shown:?}");
    }
}

#[test]
fn create_disabled_until_build_ok() {
    let mut shared = PatchShared::default();
    let mut pane = PatchPane::default();
    pane.open(WorkbenchId(3), CLASS.into());
    let r = request_of(&pane.take_commands());
    assert_eq!(pane.create_problem(), Some(LOADING));
    pane.answer(r, PatchUpdate::Source(source())).unwrap();
    assert_eq!(pane.create_problem(), Some(BUILD_FIRST_REASON));
    let shown = draw_pane(&mut pane, &mut shared);
    assert!(has(&shown, BUILD_FIRST_REASON), "the reason is shown");
    assert!(has(&shown, DEBUG_INFO_NOTE), "{shown:?}");
    assert!(has(&shown, ANNOTATIONS_NOTE), "{shown:?}");
    // Asking anyway does nothing.
    pane.ask_create(OffsetDateTime::UNIX_EPOCH);
    assert_eq!(pane.create_confirm_shown(), None);
    pane.build();
    let r = request_of(&pane.take_commands());
    assert_eq!(pane.create_problem(), Some(BUILDING));
    pane.answer(
        r,
        PatchUpdate::Built(Err(vec![SmaliError {
            line: 1,
            message: "x".into(),
        }])),
    )
    .unwrap();
    assert_eq!(pane.create_problem(), Some(FIX_ERRORS));
    pane.build();
    let r = request_of(&pane.take_commands());
    pane.answer(r, PatchUpdate::Built(Ok(preview()))).unwrap();
    assert_eq!(pane.create_problem(), None);
    assert_eq!(pane.build_problem(), Some(BUILT_ALREADY));
    let shown = draw_pane(&mut pane, &mut shared);
    assert!(has(&shown, "Methods changed (1): check(I)Z"), "{shown:?}");
    assert!(has(&shown, "Methods removed (1): gone()V"), "{shown:?}");
    assert!(
        has(
            &shown,
            "Annotations dropped with removed members (1): gone()V"
        ),
        "{shown:?}"
    );
    assert!(
        has(&shown, "DEX size: 2.0 KB before, 2.1 KB after"),
        "{shown:?}"
    );
    assert!(has(&shown, "+ "), "the diff is drawn: {shown:?}");
    // A change after the build: Create waits for a new build.
    pane.set_text("changed");
    assert_eq!(pane.create_problem(), Some(BUILD_AGAIN));
    assert_eq!(pane.build_problem(), None);
}

#[test]
fn confirm_texts_exact() {
    // Create (D19.1): the app and the file, named as the core names it.
    let now = OffsetDateTime::from_unix_timestamp(1_798_535_107).unwrap();
    let want = "Write a patched copy of `com.a` signed with your local debug key to `/d/patched/com.a-7-20261229T090507.apk`? The original is kept.";
    assert_eq!(create_confirm_text(&source(), now), want);
    let mut pane = built();
    pane.ask_create(now);
    assert_eq!(pane.create_confirm_shown(), Some(want));
    let mut shared = PatchShared::default();
    let shown = draw_pane(&mut pane, &mut shared);
    assert!(has(&shown, want), "{shown:?}");
    // No key yet: the key confirm, word for word.
    pane.confirm_create();
    let r = request_of(&pane.take_commands());
    pane.answer(r, PatchUpdate::Failed(uerr(NO_KEY, CREATE_KEY_CONFIRM)))
        .unwrap();
    assert!(pane.key_confirm_shown());
    let shown = draw_pane(&mut pane, &mut shared);
    assert!(shown.iter().any(|t| t == CREATE_KEY_CONFIRM), "{shown:?}");
    // Replace signing key…: its warning, word for word.
    shared.ask_replace_key();
    let shown = draw(|ui| shared.ui(ui));
    assert!(shown.iter().any(|t| t == REPLACE_KEY_CONFIRM), "{shown:?}");
    // Install (D19.8): the confirm the core made, shown as it is; it says
    // the app is uninstalled and its data removed.
    let (text, _) = install_confirm("com.a", "Pixel 9", Some(7), 7);
    assert!(text.contains("Uninstall `com.a` from `Pixel 9`"));
    assert!(text.contains("The app's data on the device is removed."));
    let mut shared = installing(Some(7), 7);
    assert_eq!(
        shared.install_confirm_text().as_deref(),
        Some(text.as_str())
    );
    let shown = draw(|ui| shared.ui(ui));
    assert!(shown.iter().any(|t| t == &text), "{shown:?}");
    // A failed install says what the core said: the app changed, not our
    // key, or the app is gone after the uninstall.
    for (title, next) in [
        (APP_CHANGED, ""),
        (
            NOT_LOCAL_KEY,
            "Create it again with this app, or install it another way.",
        ),
        (
            "The app couldn't be installed",
            &*format!("{UNINSTALLED_NOTE} Try again."),
        ),
    ] {
        let mut shared = installing(Some(7), 7);
        shared.confirm_install();
        shared.take_commands();
        shared.answer(PatchUpdate::Failed(uerr(title, next)));
        let shown = draw(|ui| shared.ui(ui));
        assert!(has(&shown, title), "{title}: {shown:?}");
        if !next.is_empty() {
            assert!(has(&shown, next), "{next}: {shown:?}");
        }
    }
}

/// The shared part with the install confirm of `installed` over a patched
/// `patched` shown for device `pixel`.
fn installing(installed: Option<u64>, patched: u64) -> PatchShared {
    let mut shared = PatchShared::default();
    listed(&mut shared, vec![], 0);
    shared.set_devices(vec![PatchDevice {
        id: "pixel".into(),
        name: "Pixel 9".into(),
        api_level: "36".into(),
    }]);
    let apk = PathBuf::from("/d/patched/com.a-7-20261229T090507.apk");
    shared.start_install(apk.clone());
    assert_eq!(shared.install_problem(), Some(CHOOSE_DEVICE));
    shared.choose_device("pixel".into());
    let sent = shared.take_commands();
    assert!(
        matches!(sent.as_slice(), [PatchCommand::InstallFacts { device, apk: a }] if device == "pixel" && *a == apk),
        "{sent:?}"
    );
    let (confirm, needs_tick) = install_confirm("com.a", "Pixel 9", installed, patched);
    shared.answer(PatchUpdate::InstallFacts(InstallFacts {
        device: "pixel".into(),
        apk,
        package: "com.a".into(),
        patched,
        splits: 0,
        installed: installed.map(|v| InstalledBuild {
            version_code: v,
            signers: vec![],
        }),
        confirm,
        needs_tick,
    }));
    shared
}

#[test]
fn older_install_needs_tick() {
    let mut shared = installing(Some(9), 7);
    let tick = "Tick “Install the older patched build” first";
    assert_eq!(shared.install_problem(), Some(tick));
    let shown = draw(|ui| shared.ui(ui));
    assert!(has(&shown, tick), "the reason is shown: {shown:?}");
    assert!(has(&shown, OLDER_TICK), "{shown:?}");
    assert!(
        has(&shown, "The installed version is newer (9 > 7)"),
        "{shown:?}"
    );
    shared.confirm_install();
    assert!(
        shared.take_commands().is_empty(),
        "nothing without the tick"
    );
    shared.set_tick(true);
    assert_eq!(shared.install_problem(), None);
    shared.confirm_install();
    match shared.take_commands().as_slice() {
        [
            PatchCommand::Install {
                device,
                confirmed_installed,
                accept_older,
                ..
            },
        ] => {
            assert_eq!(device, "pixel");
            assert_eq!(
                confirmed_installed.as_ref().map(|i| i.version_code),
                Some(9)
            );
            assert!(*accept_older);
        }
        other => panic!("{other:?}"),
    }
    shared.answer(PatchUpdate::Installed);
    let shown = draw(|ui| shared.ui(ui));
    assert!(has(&shown, "Installed on Pixel 9"), "{shown:?}");
    // Not installed: no tick, and the confirm named no uninstall.
    let mut shared = installing(None, 7);
    assert_eq!(shared.install_problem(), None);
    shared.confirm_install();
    match shared.take_commands().as_slice() {
        [
            PatchCommand::Install {
                confirmed_installed,
                accept_older,
                ..
            },
        ] => {
            assert_eq!(*confirmed_installed, None);
            assert!(!*accept_older);
        }
        other => panic!("{other:?}"),
    }
    // A device below Android 7.0 can't be chosen, and says why.
    let mut shared = PatchShared::default();
    shared.set_devices(vec![PatchDevice {
        id: "old".into(),
        name: "Old".into(),
        api_level: "23".into(),
    }]);
    shared.start_install(PathBuf::from("/d/patched/a.apk"));
    let shown = draw(|ui| shared.ui(ui));
    assert!(has(&shown, NEEDS_ANDROID_7), "{shown:?}");
}

fn listed(shared: &mut PatchShared, files: Vec<(PathBuf, u64)>, total: u64) {
    shared.refresh();
    assert!(matches!(
        shared.take_commands().as_slice(),
        [PatchCommand::List]
    ));
    shared.answer(PatchUpdate::List { files, total });
}

#[test]
fn delete_confirm_names_file() {
    let d = PathBuf::from("/d/patched");
    let base = d.join("com.a-7-20261229T090507.apk");
    let mut shared = PatchShared::default();
    listed(
        &mut shared,
        vec![
            (base.clone(), 10),
            (d.join("com.a-7-20261229T090507-split1.apk"), 5),
            (d.join("other.apk"), 1),
        ],
        16,
    );
    shared.ask_delete(base.clone());
    let want = "Delete “com.a-7-20261229T090507.apk” and its split from the patched folder? This can't be undone.";
    assert_eq!(shared.delete_confirm_text().as_deref(), Some(want));
    let shown = draw(|ui| shared.ui(ui));
    assert!(shown.iter().any(|t| t == want), "{shown:?}");
    assert!(
        shared.take_commands().is_empty(),
        "nothing before the confirm"
    );
    shared.confirm_delete();
    assert!(matches!(shared.take_commands().as_slice(), [PatchCommand::Delete(p)] if *p == base));
    assert_eq!(
        delete_confirm_text(&d.join("other.apk"), 0),
        "Delete “other.apk” from the patched folder? This can't be undone."
    );
    // A hostile name is drawn plain.
    assert_eq!(
        delete_confirm_text(&d.join("a\u{202e}b.apk"), 0),
        "Delete “ab.apk” from the patched folder? This can't be undone."
    );
}

#[test]
fn total_size_shown() {
    let d = PathBuf::from("/d/patched");
    let mut shared = PatchShared::default();
    listed(
        &mut shared,
        vec![(d.join("a.apk"), 1024), (d.join("b.apk"), 512)],
        1536,
    );
    let shown = draw(|ui| shared.ui(ui));
    assert!(has(&shown, "2 files · 1.5 KB in total"), "{shown:?}");
    assert!(has(&shown, "a.apk · 1.0 KB"), "{shown:?}");
    assert_eq!(total_text(1, 10), "1 file · 10 B in total");
    let mut empty = PatchShared::default();
    listed(&mut empty, vec![], 0);
    let shown = draw(|ui| empty.ui(ui));
    assert!(has(&shown, NO_PATCHED), "{shown:?}");
}

#[test]
fn second_patch_opens_new_session() {
    let mut set = WorkbenchWindows::default();
    opened(&mut set, 3);
    set.sync();
    set.with(0, |w| w.edit_smali(CLASS));
    let r = match patch_commands(&set.sync()).as_slice() {
        [PatchCommand::Source { request, .. }] => *request,
        other => panic!("{other:?}"),
    };
    set.route_patch(r, PatchUpdate::Source(source()));
    set.with(0, |w| w.patch().build());
    let r = match patch_commands(&set.sync()).as_slice() {
        [PatchCommand::Build { request, .. }] => *request,
        other => panic!("{other:?}"),
    };
    set.route_patch(r, PatchUpdate::Built(Ok(preview())));
    set.with(0, |w| {
        w.patch().ask_create(OffsetDateTime::UNIX_EPOCH);
        w.patch().confirm_create();
    });
    let r = match patch_commands(&set.sync()).as_slice() {
        [PatchCommand::Create { id, request }] => {
            assert_eq!(*id, WorkbenchId(3));
            *request
        }
        other => panic!("{other:?}"),
    };
    let path = PathBuf::from("/d/patched/com.a-7-19700101T000000.apk");
    set.route_patch(r, PatchUpdate::Created(path.clone()));
    // The folder is listed again for the Patched APKs list.
    let out = set.sync();
    assert!(
        patch_commands(&out)
            .iter()
            .any(|c| matches!(c, PatchCommand::List)),
        "{out:?}"
    );
    // "Open patched APK": a new window on the patched file, its own session.
    set.with(0, |w| w.patch().open_created());
    let out = set.sync();
    let opens: Vec<_> = out
        .iter()
        .filter_map(|c| match c {
            Command::Workbench(WorkbenchCommand::Open { source, .. }) => Some(source.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(opens, [WorkbenchSource::File(path)]);
    assert_eq!(set.len(), 2);
}

#[test]
fn create_goes_on_once_the_key_is_made() {
    let mut set = WorkbenchWindows::default();
    opened(&mut set, 3);
    set.sync();
    set.with(0, |w| w.edit_smali(CLASS));
    let r = match patch_commands(&set.sync()).as_slice() {
        [PatchCommand::Source { request, .. }] => *request,
        other => panic!("{other:?}"),
    };
    set.route_patch(r, PatchUpdate::Source(source()));
    set.with(0, |w| w.patch().build());
    let r = match patch_commands(&set.sync()).as_slice() {
        [PatchCommand::Build { request, .. }] => *request,
        other => panic!("{other:?}"),
    };
    set.route_patch(r, PatchUpdate::Built(Ok(preview())));
    set.with(0, |w| {
        w.patch().ask_create(OffsetDateTime::UNIX_EPOCH);
        w.patch().confirm_create();
    });
    let r = match patch_commands(&set.sync()).as_slice() {
        [PatchCommand::Create { request, .. }] => *request,
        other => panic!("{other:?}"),
    };
    set.route_patch(r, PatchUpdate::Failed(uerr(NO_KEY, CREATE_KEY_CONFIRM)));
    set.with(0, |w| w.create_key());
    assert!(matches!(
        patch_commands(&set.sync()).as_slice(),
        [PatchCommand::CreateKey]
    ));
    set.route_patch(0, PatchUpdate::Key { present: true });
    assert!(matches!(
        patch_commands(&set.sync()).as_slice(),
        [PatchCommand::Create { .. }]
    ));
}

#[test]
fn debug_shows_lengths_only() {
    let mut pane = built();
    pane.set_text("const-string v0, \"hunter2\"");
    let shown = format!("{pane:?}");
    assert!(
        !shown.contains("hunter2") && !shown.contains("com/a"),
        "{shown}"
    );
    let mut shared = installing(Some(7), 7);
    shared.set_tick(true);
    let shown = format!("{shared:?}");
    assert!(
        !shown.contains("pixel") && !shown.contains("com.a"),
        "{shown}"
    );
    let d = PatchDevice {
        id: "pixel".into(),
        name: "Pixel 9".into(),
        api_level: "36".into(),
    };
    assert!(!format!("{d:?}").contains("Pixel"));
}

#[test]
fn back_to_the_code_asks_before_dropping_edits() {
    // Unedited: closes at once.
    let mut pane = loaded();
    pane.ask_close();
    assert!(!pane.is_open());
    // Edited and not written: asks, naming the class.
    let mut pane = loaded();
    pane.set_text("const/4 v0, 0x2");
    pane.ask_close();
    assert!(pane.is_open());
    assert_eq!(
        pane.discard_confirm_text().as_deref(),
        Some("Discard your edits to Lcom/a/B;? They aren't in a patched APK.")
    );
    let mut shared = PatchShared::default();
    let shown = draw_pane(&mut pane, &mut shared);
    assert!(has(&shown, "Discard edits") && has(&shown, "Keep editing"));
    pane.close();
    assert!(!pane.is_open());
}

fn uerr_d(title: &str, next: &str, details: &str) -> UserError {
    UserError {
        title: title.into(),
        next_step: next.into(),
        details: details.into(),
    }
}

/// Fix round 1, Important 1: a failed step shows the error's details (the
/// device's answer, the system's error), plain and capped.
#[test]
fn failed_steps_show_the_devices_answer() {
    // A failed install after the uninstall, as the core makes it.
    let mut shared = installing(Some(7), 7);
    shared.confirm_install();
    shared.take_commands();
    let e = aemu_core::install_failure(
        "com.a-7-20261229T090507.apk",
        "INSTALL_FAILED_VERIFICATION_FAILURE: bad\u{202e} sig",
        true,
    );
    assert_eq!(
        e.next_step,
        format!("{UNINSTALLED_NOTE} See Details for the device's answer.")
    );
    shared.answer(PatchUpdate::Failed(e));
    let shown = draw(|ui| shared.ui(ui));
    assert!(has(&shown, UNINSTALLED_NOTE), "{shown:?}");
    assert!(
        has(&shown, "INSTALL_FAILED_VERIFICATION_FAILURE: bad sig"),
        "the device's answer, plain: {shown:?}"
    );
    // Save a copy, Delete and Export: the system's error.
    let os = "Permission denied (os error 13)";
    let d = PathBuf::from("/d/patched");
    let save = |s: &mut PatchShared| s.save_copy(d.join("a.apk"), PathBuf::from("/x/a.apk"));
    let delete = |s: &mut PatchShared| {
        s.ask_delete(d.join("a.apk"));
        s.confirm_delete();
    };
    let export = |s: &mut PatchShared| s.export_certificate(PathBuf::from("/x/c.der"));
    let steps: [&dyn Fn(&mut PatchShared); 3] = [&save, &delete, &export];
    for step in steps {
        let mut shared = PatchShared::default();
        listed(&mut shared, vec![(d.join("a.apk"), 3)], 3);
        step(&mut shared);
        assert_eq!(shared.take_commands().len(), 1);
        shared.answer(PatchUpdate::Failed(uerr_d(
            "Couldn't do it",
            "Choose another place.",
            os,
        )));
        let shown = draw(|ui| shared.ui(ui));
        assert!(
            has(&shown, "Couldn't do it. Choose another place."),
            "{shown:?}"
        );
        assert!(has(&shown, os), "{shown:?}");
    }
    // A long answer is capped.
    let long = "x".repeat(10_000);
    let f = Failure::of(&uerr_d("T", "", &long));
    assert!(f.detail.as_ref().unwrap().chars().count() <= DETAIL_LIMIT + 1);
}

#[test]
fn error_text_has_no_double_period() {
    assert_eq!(
        error_text(&uerr(APP_CHANGED, "Nothing was uninstalled or installed.")),
        "The app changed on the device. Check again. Nothing was uninstalled or installed."
    );
    assert_eq!(error_text(&uerr("A", "B")), "A. B");
    assert_eq!(error_text(&uerr("A.", "")), "A.");
}

#[test]
fn writer_limits_shown_only_for_a_limit() {
    let mut shared = PatchShared::default();
    let build = |e: aemu_core::WriteError| format!("Couldn't build the patched class: {e}");
    for (title, limit) in [
        (build(aemu_core::WriteError::TooLarge), true),
        (build(aemu_core::WriteError::Full), true),
        ("The build took too long".to_owned(), false),
        ("The workbench was closed".to_owned(), false),
    ] {
        let mut pane = loaded();
        pane.build();
        let r = request_of(&pane.take_commands());
        pane.answer(r, PatchUpdate::Failed(uerr(&title, "Nothing was changed.")))
            .unwrap();
        let shown = draw_pane(&mut pane, &mut shared);
        assert!(has(&shown, &title), "{shown:?}");
        assert_eq!(has(&shown, "255 parameters"), limit, "{title}");
    }
}

#[test]
fn install_confirm_kept_whole() {
    let mut shared = installing(Some(7), 7);
    let long_device = "D".repeat(900);
    let (text, _) = install_confirm("com.a", &long_device, Some(9), 7);
    shared.set_confirm_for_test(text);
    let shown = shared.install_confirm_text().unwrap();
    assert!(shown.contains("The app's data on the device is removed."));
    assert!(shown.contains(OLDER_TICK));
}

/// Fix round 1, Minor 3: unsaved smali edits are asked about before the
/// window closes or the app quits; the text after a Create is saved until
/// it is edited again.
#[test]
fn unsaved_smali_asks_before_close_and_quit() {
    let mut set = WorkbenchWindows::default();
    opened(&mut set, 3);
    set.sync();
    set.with(0, |w| w.edit_smali(CLASS));
    let r = match patch_commands(&set.sync()).as_slice() {
        [PatchCommand::Source { request, .. }] => *request,
        other => panic!("{other:?}"),
    };
    set.route_patch(r, PatchUpdate::Source(source()));
    assert!(set.unsaved_smali().is_empty());
    set.with(0, |w| w.patch().set_text("const/4 v0, 0x2"));
    assert_eq!(set.unsaved_smali(), ["Lcom/a/B; in Workbench: com.a 1.0"]);
    // The window's close asks; Cancel keeps it, Discard closes it.
    set.with(0, |w| w.ask_close_window());
    assert!(set.with(0, |w| w.close_prompt_shown()));
    set.with(0, |w| w.close_prompt_choice(PromptChoice::Cancel));
    assert!(!set.with(0, |w| w.close_prompt_shown()));
    set.sync();
    assert_eq!(set.len(), 1);
    let shown = draw(|ui| {
        smali_prompt_body(
            ui,
            &["Lcom/a/B; in Workbench: com.a 1.0".to_owned()],
            "Close",
        );
    });
    assert!(has(&shown, "Discard your smali edits?"), "{shown:?}");
    assert!(
        has(&shown, "Lcom/a/B; in Workbench: com.a 1.0"),
        "{shown:?}"
    );
    assert!(has(&shown, SMALI_PROMPT_NOTE), "{shown:?}");
    // Final review item 17: the literal words, naming the real buttons.
    assert_eq!(
        SMALI_PROMPT_NOTE,
        "These edits aren't in a patched APK. Use Build, then Create patched APK…, to keep \
         them in a patched copy; closing drops them."
    );
    assert!(!SMALI_PROMPT_NOTE.contains("  "));
    // Built and written: nothing unsaved, until the text changes again.
    set.with(0, |w| w.patch().build());
    let r = match patch_commands(&set.sync()).as_slice() {
        [PatchCommand::Build { request, .. }] => *request,
        other => panic!("{other:?}"),
    };
    set.route_patch(r, PatchUpdate::Built(Ok(preview())));
    set.with(0, |w| {
        w.patch().ask_create(OffsetDateTime::UNIX_EPOCH);
        w.patch().confirm_create();
    });
    let r = match patch_commands(&set.sync()).as_slice() {
        [PatchCommand::Create { request, .. }] => *request,
        other => panic!("{other:?}"),
    };
    set.route_patch(r, PatchUpdate::Created(PathBuf::from("/d/patched/x.apk")));
    assert!(set.unsaved_smali().is_empty());
    set.with(0, |w| w.patch().set_text("const/4 v0, 0x3"));
    assert_eq!(set.unsaved_smali().len(), 1);
    set.with(0, |w| w.ask_close_window());
    set.with(0, |w| w.close_prompt_choice(PromptChoice::Discard));
    set.sync();
    assert_eq!(set.len(), 0);
}
