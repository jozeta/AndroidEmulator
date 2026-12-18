//! Reopening a workspace against a fake emulator and a fake adb.
#![cfg(unix)]

use aemu_core::*;

mod common;
use common::*;

fn workspace_id(h: &mut Harness) -> String {
    match h.wait_for(
        "the new workspace",
        |e| matches!(e, Event::Workspaces(l) if !l.is_empty()),
    ) {
        Event::Workspaces(list) => list[0].id.clone(),
        _ => unreachable!(),
    }
}

#[test]
fn reopen_starts_the_stopped_device_and_links_it() {
    let mut h = Harness::new();
    let dev = h.create_kind("Phone", DeviceKind::Research);
    h.start(h.options(RUN_FOREVER));
    h.send(Command::Workspace(WorkspaceCommand::Create {
        name: "Bank app".into(),
        device: Some(dev.clone()),
        snapshot: None,
        open: false,
    }));
    let id = workspace_id(&mut h);
    h.send(Command::Workspace(WorkspaceCommand::Plan {
        id: id.clone(),
        target: None,
        seq: 1,
    }));
    let plan = match h.wait_for("the plan", |e| matches!(e, Event::WorkspacePlan { .. })) {
        Event::WorkspacePlan { plan, .. } => plan.expect("a plan"),
        _ => unreachable!(),
    };
    let boot = StepKind::Boot { snapshot: None };
    let choices: Vec<StepKind> = plan
        .steps
        .iter()
        .filter(|s| s.checked)
        .map(|s| s.kind.clone())
        .collect();
    assert!(choices.contains(&boot), "{plan:?}");
    h.send(Command::Workspace(WorkspaceCommand::Reopen {
        id: id.clone(),
        target: None,
        choices,
    }));
    h.wait_for(
        "the link",
        |e| matches!(e, Event::WorkspaceOpened { device, id: w, .. } if *device == dev && *w == id),
    );
    h.wait_for(
        "the boot",
        |e| matches!(e, Event::WorkspaceStep { step, state: StepState::Done, .. } if *step == boot),
    );
    h.wait_state(&dev, |s| *s == RunState::Running);
    // The library shows where it is open.
    h.send(Command::Workspace(WorkspaceCommand::List));
    h.wait_for("the list", |e| {
        matches!(e, Event::Workspaces(l) if l.iter().any(|w| w.id == id && w.open_on.as_deref() == Some(dev.as_str())))
    });
    // The device's window closes: the link ends, the workspace stays.
    h.send(Command::CloseStream(dev.clone()));
    h.wait_for(
        "the link's end",
        |e| matches!(e, Event::WorkspaceClosed { device } if *device == dev),
    );
    h.wait_for("the list", |e| {
        matches!(e, Event::Workspaces(l) if l.iter().any(|w| w.id == id && w.open_on.is_none()))
    });
}

#[test]
fn quit_right_after_a_reopen_starts_no_emulator() {
    let mut h = Harness::new();
    let dev = h.create_kind("Phone", DeviceKind::Research);
    h.start(h.options_logging_argv());
    h.send(Command::Workspace(WorkspaceCommand::Create {
        name: "Bank app".into(),
        device: Some(dev.clone()),
        snapshot: None,
        open: false,
    }));
    let id = workspace_id(&mut h);
    // The Reopen is still making its plan, or about to boot, when Quit
    // arrives: through the app's own quit path, nothing may start.
    h.send(Command::Workspace(WorkspaceCommand::Reopen {
        id,
        target: None,
        choices: vec![StepKind::Boot { snapshot: None }],
    }));
    h.send(Command::Quit);
    h.wait_for("QuitReady", |e| matches!(e, Event::QuitReady));
    h.handle.take().unwrap().join();
    assert!(
        h.emulator_launches().is_empty(),
        "{:?}",
        h.emulator_launches()
    );
    assert!(
        !h.seen.iter().any(|e| matches!(
            e,
            Event::WorkspaceStep {
                state: StepState::Done,
                ..
            }
        )),
        "{:?}",
        h.seen
    );
}
