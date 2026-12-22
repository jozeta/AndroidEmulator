//! Inspection runs (M7 §9): the short `Inspect` runs (classes, memory,
//! keystore) and the long Watch and DEX dump runs, through the same run
//! machinery as M4 and M6 (`runs.rs`: reserve, push, `aemu-fi`, the
//! [`Pump`](super::runs) and every exit hook).
//!
//! Each run has its own [`RunNonce`], kept only in the packed script and the
//! run's [`InspectMode`]; `aemu-frida`'s `parse_inspect_line` takes an
//! event only with it. Payloads go to the kind's handler here
//! ([`InspectMode::on_payload`]); they are the app's data, so they are
//! never logged, saved or put in a workspace, and [`InspectUpdate`]'s
//! `Debug` shows lengths only. A short run ends itself after its script
//! sends `done`.

use super::runs::{AttachFor, Packed, RunKind, app_pid, check_package, start_run};
use super::supported;
use crate::state::{SharedCore, uerr};
use aemu_frida::{InjectTarget, InspectKind, RunId, RunNonce};
use aemu_sdk::UserError;
use serde_json::Value;

/// What a short inspection run reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Inspect {
    /// Loaded classes and their methods (D8.1).
    Classes,
    /// A pattern in one process's memory (D9.3).
    Memory,
    /// The app's Android Keystore entries (D11.1).
    Keystore,
}

impl Inspect {
    /// The script that does it.
    pub fn kind(self) -> InspectKind {
        match self {
            Inspect::Classes => InspectKind::Classes,
            Inspect::Memory => InspectKind::Memory,
            Inspect::Keystore => InspectKind::Keystore,
        }
    }
}

/// What an inspection run reported (`RunUpdate::Inspect`). Each feature
/// adds its own variants; they carry counts, and values are pulled from
/// the core's memory-only stores. `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq)]
pub enum InspectUpdate {}

impl std::fmt::Debug for InspectUpdate {
    fn fmt(&self, _f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {}
    }
}

/// What the consent of a run names besides its app: the process and pid a
/// memory search reads (D9.5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConsentFacts {
    /// The process's name (the package when `None`).
    pub process: Option<String>,
    pub pid: Option<u32>,
}

/// Longest package or process name in a consent, in chars.
const CONSENT_NAME_CHARS: usize = 255;

/// A name in a consent: plain and cut.
fn shown(name: &str) -> String {
    let cut: String = name.chars().take(CONSENT_NAME_CHARS).collect();
    aemu_adb::sanitize_line(&cut, false)
}

/// The question the consent dialog of a `kind` run in `package` asks
/// (every run, no "don't ask again"; M7 §9, D6, D8.6, D9.5, D11).
pub fn consent_text(kind: &RunKind, package: &str, extra: &ConsentFacts) -> String {
    let pkg = shown(package);
    match kind {
        RunKind::Bypass(_) => format!("Restart `{pkg}` with Frida's bypass hooks as root?"),
        RunKind::Trace(_) => format!("Record API calls of `{pkg}` as root?"),
        RunKind::Script { name, .. } => format!(
            "Run “{}” in `{pkg}` as root? The script runs inside the app with root rights.",
            shown(name)
        ),
        RunKind::Watch { methods, .. } => {
            let n = methods.len();
            let noun = if n == 1 { "method" } else { "methods" };
            format!(
                "Watch {n} {noun} in `{pkg}` as root? Arguments and return values are shown in \
                 full on screen and kept in memory only."
            )
        }
        RunKind::DexDump { .. } => format!(
            "Record code that `{pkg}` loads at runtime as root? Loaded files are copied to this \
             computer."
        ),
        RunKind::Inspect(Inspect::Classes) => format!(
            "List the classes loaded in `{pkg}` as root? Class and method names are shown on \
             screen and kept in memory only."
        ),
        RunKind::Inspect(Inspect::Memory) => {
            let process = extra.process.as_deref().map_or(pkg.clone(), shown);
            let pid = extra.pid.map(|p| format!(" (pid {p})")).unwrap_or_default();
            format!(
                "Search the memory of `{process}`{pid} as root? Hits are shown on screen and kept \
                 in memory only."
            )
        }
        RunKind::Inspect(Inspect::Keystore) => format!(
            "Read the Android Keystore entries of `{pkg}` as root? Key attributes are shown on \
             screen and kept in memory only; key material is never read."
        ),
    }
}

/// How a Watch, DEX dump or Inspect run's output is read: with its nonce,
/// its payloads handed to its kind's handler. The nonce is never shown,
/// logged or put into an event.
pub(super) struct InspectMode {
    pub(super) nonce: RunNonce,
    pub(super) kind: InspectKind,
    /// The run ends after its script's `done`.
    pub(super) short: bool,
}

impl InspectMode {
    /// The mode of a `kind` run with `nonce`; `None` for the kinds that
    /// aren't inspection runs.
    pub(super) fn for_run(kind: &RunKind, nonce: RunNonce) -> Option<InspectMode> {
        let inspect = match kind {
            RunKind::Watch { .. } => InspectKind::Watch,
            RunKind::DexDump { .. } => InspectKind::DexDump,
            RunKind::Inspect(i) => i.kind(),
            RunKind::Bypass(_) | RunKind::Trace(_) | RunKind::Script { .. } => return None,
        };
        Some(InspectMode {
            nonce,
            kind: inspect,
            short: kind.is_short(),
        })
    }

    /// One payload of the run: its kind's handler keeps what it needs and
    /// says what changed. The value is the app's: never logged.
    pub(super) fn on_payload(&mut self, value: Value) -> Option<InspectUpdate> {
        // Each feature's handler reads its own payloads.
        drop(value);
        match self.kind {
            InspectKind::Classes
            | InspectKind::Watch
            | InspectKind::DexDump
            | InspectKind::Memory
            | InspectKind::Keystore => None,
        }
    }
}

/// Starts a short `inspect` run in `package`'s running process (attach
/// only) on the Research device `device`, with the settings `config_json`
/// (one JSON object) and a nonce of its own.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the inspection features start their runs here")
)]
pub(crate) async fn start_inspect(
    core: &SharedCore,
    device: &str,
    package: String,
    inspect: Inspect,
    config_json: &str,
) -> Result<RunId, UserError> {
    supported(core, device)?;
    check_package(&package)?;
    // One nonce per run: a failure refuses the run, never runs without one.
    let nonce = RunNonce::new_random()
        .map_err(|_| uerr("Couldn't prepare the inspection", "Try again.", ""))?;
    let kind = RunKind::Inspect(inspect);
    let js = aemu_frida::inspect_bundle(inspect.kind(), config_json, &[], &nonce)
        .map_err(|e| uerr("Couldn't prepare the inspection", e.to_string(), ""))?;
    let mode = InspectMode::for_run(&kind, nonce)
        .ok_or_else(|| uerr("Couldn't prepare the inspection", "Try again.", ""))?;
    let t = crate::tools::target(core, device).await?;
    let pid = app_pid(&t, &package, AttachFor::Inspect).await?;
    start_run(
        core,
        device,
        package,
        InjectTarget::Pid(pid),
        Packed::inspect(js, mode),
        kind,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FRIDA_NEEDS_ROOT;
    use aemu_frida::BypassPart;
    use aemu_platform::{AppPaths, ensure_private_dir};

    #[test]
    fn consent_texts_exact() {
        assert_eq!(
            consent_text(
                &RunKind::DexDump { also: vec![] },
                "com.a",
                &ConsentFacts::default()
            ),
            "Record code that `com.a` loads at runtime as root? Loaded files are copied to this computer."
        );
        assert_eq!(
            consent_text(
                &RunKind::Watch {
                    methods: vec!["a".into(), "b".into(), "c".into()],
                    also: vec![BypassPart::Unpin],
                },
                "com.a",
                &ConsentFacts::default()
            ),
            "Watch 3 methods in `com.a` as root? Arguments and return values are shown in full \
             on screen and kept in memory only."
        );
        assert!(
            consent_text(
                &RunKind::Watch {
                    methods: vec!["a".into()],
                    also: vec![],
                },
                "com.a",
                &ConsentFacts::default()
            )
            .starts_with("Watch 1 method in `com.a` as root?")
        );
        assert_eq!(
            consent_text(
                &RunKind::Inspect(Inspect::Memory),
                "com.a",
                &ConsentFacts {
                    process: Some("com.a:remote".into()),
                    pid: Some(4242),
                }
            ),
            "Search the memory of `com.a:remote` (pid 4242) as root? Hits are shown on screen \
             and kept in memory only."
        );
        // Without facts the package is the process, and no pid is claimed.
        assert!(
            consent_text(
                &RunKind::Inspect(Inspect::Memory),
                "com.a",
                &ConsentFacts::default()
            )
            .starts_with("Search the memory of `com.a` as root?")
        );
        for i in [Inspect::Classes, Inspect::Keystore] {
            let t = consent_text(&RunKind::Inspect(i), "com.a", &ConsentFacts::default());
            assert!(t.contains("`com.a`") && t.contains("as root?"), "{t}");
            assert!(t.contains("kept in memory only"), "{t}");
        }
        // Names are made plain: a newline or direction override can't
        // reshape the question.
        let t = consent_text(
            &RunKind::Inspect(Inspect::Memory),
            "com.a",
            &ConsentFacts {
                process: Some("x\n\u{202e}y".into()),
                pid: None,
            },
        );
        assert!(!t.contains('\n') && !t.contains('\u{202e}'), "{t:?}");
    }

    #[test]
    fn inspect_kinds_map_to_their_scripts() {
        assert_eq!(Inspect::Classes.kind(), InspectKind::Classes);
        assert_eq!(Inspect::Memory.kind(), InspectKind::Memory);
        assert_eq!(Inspect::Keystore.kind(), InspectKind::Keystore);
        let n = RunNonce::new_random().unwrap();
        let m = InspectMode::for_run(
            &RunKind::Watch {
                methods: vec![],
                also: vec![],
            },
            n.clone(),
        )
        .unwrap();
        assert_eq!((m.kind, m.short), (InspectKind::Watch, false));
        let m = InspectMode::for_run(&RunKind::Inspect(Inspect::Keystore), n).unwrap();
        assert_eq!((m.kind, m.short), (InspectKind::Keystore, true));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn inspect_attach_refuses_ambiguous_process() {
        // Review Focus 3: an attach-only Inspect on an app with two
        // processes of its name says so, and attaches to neither.
        let dir = tempfile::tempdir().unwrap();
        let (bin, _) = aemu_testkit::scripts::fake_adb(dir.path(), "echo '4242 4343'");
        let t = crate::tools::Target {
            adb: aemu_adb::Adb::new(bin, 5137, vec![]),
            serial: "emulator-5554".into(),
            kind: aemu_avd::DeviceKind::Research,
            root: true,
            generation: 0,
            progress: Default::default(),
        };
        let Err(e) = app_pid(&t, "com.example.app", AttachFor::Inspect).await else {
            panic!("an ambiguous process was attached")
        };
        assert_eq!(
            e.title,
            "The app runs in more than one process of that name"
        );
        assert_eq!(
            e.next_step,
            "An inspection attaches to one process. Close the app's other processes, then try again."
        );
        // One process: its pid.
        let dir = tempfile::tempdir().unwrap();
        let (bin, _) = aemu_testkit::scripts::fake_adb(dir.path(), "echo 4242");
        let t = crate::tools::Target {
            adb: aemu_adb::Adb::new(bin, 5137, vec![]),
            ..t
        };
        assert_eq!(
            app_pid(&t, "com.example.app", AttachFor::Inspect)
                .await
                .unwrap(),
            4242
        );
        // None running: an inspection only attaches.
        let dir = tempfile::tempdir().unwrap();
        let (bin, _) = aemu_testkit::scripts::fake_adb(dir.path(), "exit 1");
        let t = crate::tools::Target {
            adb: aemu_adb::Adb::new(bin, 5137, vec![]),
            ..t
        };
        let Err(e) = app_pid(&t, "com.example.app", AttachFor::Inspect).await else {
            panic!("no process, but a pid")
        };
        assert_eq!(e.title, "The app isn't running");
        assert_eq!(e.next_step, "Open the app first, then try again.");
    }

    #[tokio::test]
    async fn play_store_device_refused_needs_research() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path().join("data"));
        ensure_private_dir(&paths.tmp).unwrap();
        let avd = paths.avd_home.join("play_1.avd");
        std::fs::create_dir_all(&avd).unwrap();
        std::fs::write(paths.avd_home.join("play_1.ini"), "path=x\n").unwrap();
        std::fs::write(
            avd.join("config.ini"),
            "tag.id=google_apis_playstore\nabi.type=arm64-v8a\n",
        )
        .unwrap();
        let (core, _events) = crate::test_core(paths);
        for inspect in [Inspect::Classes, Inspect::Memory, Inspect::Keystore] {
            let Err(e) =
                start_inspect(&core, "play_1", "com.example.app".into(), inspect, "{}").await
            else {
                panic!("an inspection started on a Play Store device")
            };
            assert_eq!(e.title, "Frida isn't available on this device");
            assert_eq!(e.next_step, FRIDA_NEEDS_ROOT);
        }
        assert!(FRIDA_NEEDS_ROOT.contains("Use a Research device"));
        // Nothing was reserved.
        assert!(
            core.frida
                .devices()
                .get("play_1")
                .is_none_or(|d| d.runs.is_empty())
        );
    }
}
