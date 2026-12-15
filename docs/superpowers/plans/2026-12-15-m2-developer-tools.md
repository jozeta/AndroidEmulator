# M2 Developer Tools Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the M2 developer tools to the device window: APK install (drop onto the screen or toolbar button), app launch/restart/stop, Logcat (live, filters, pause, save), process viewer, file browser (pull/push; root paths on Research devices), root shell (Research devices), and export of APKs and app data. Also fix the M1 backlog.

**Architecture:** `aemu-adb` gets parsers for device output, device operations and line streams (logcat, shell session), all still shelling out to the downloaded `adb` on the private port. `aemu-core` gets a `tools` module behind one new command (`Command::Tool { id, cmd: ToolCommand }`) and one new event (`Event::Tool { id, update: ToolUpdate }`); it resolves the device's serial, gets root once per boot on Research devices, and runs streams as tasks owned by the device's `Live` entry. `aemu-app` adds one collapsible developer panel per device window (tabs: Apps, Logcat, Processes, Files, Shell; one visible at a time), whose view models are egui-free and unit-tested.

**Tech Stack:** As M1 (Rust 1.100, edition 2024, eframe/egui 0.38, tokio 1.54). New: `rfd = "0.18"` (native file pickers, aemu-app only). Existing workspace crates newly used by `aemu-platform`: `libc` (unix) and `windows-sys` (feature `Win32_System_Time` added to the workspace list).

**Spec:** `docs/superpowers/specs/2026-12-14-androidemulator-design.md` (§6 "M2 Developer tools (panels)", §2, §7, §8). Earlier plan for format and names: `docs/superpowers/plans/2026-12-14-m1-emulator-manager.md`.

## Decisions

- **Logcat via the adb CLI, no crate:** `adb -P <port> -s <serial> logcat -v threadtime -T 2000` read line by line from the child's stdout. No new dependency, one adb code path, and the real tool's behaviour (the `adb_client` crate would duplicate the server protocol). CLAUDE.md's "revisit for M2" is closed with this decision.
- **One developer panel per window, on the right:** a resizable side panel between the screen and the toolbar, with a tab row (Apps · Logcat · Processes · Files · Shell). The toolbar's Developer tools button toggles it, and the window grows by the panel's width so the screen keeps its size. Only one tab shows at a time. The window stays minimal while the panel is closed.
- **Two new toolbar buttons:** "Install APK" opens a native picker (rfd, `.apk` filter, several files allowed); "Developer tools" toggles the panel. rfd is the only new crate. Native dialogs are in the spec (§5, "native menus and dialogs"); the dialog runs on the UI thread after the window's lock is released.
- **Drag and drop (egui `RawInput::dropped_files`):** with the Files tab showing, every dropped file is pushed into the folder on show. Otherwise `.apk` files are installed one after another, and anything else is refused with the reason. `hovered_files` shows a "Drop to install" (or "Drop to copy to <folder>") overlay.
- **Install:** `adb install -r -t <file>`. Only regular `.apk` files that start with the zip magic `PK\x03\x04`; split bundles (`.apks`, `.xapk`, `.aab`) are refused with a reason. Known `INSTALL_FAILED_*` codes get plain-words next steps.
- **Launch/stop/restart:** launch = `monkey -p <pkg> -c android.intent.category.LAUNCHER 1`; stop = `am force-stop <pkg>`; restart = stop, then launch.
- **Root on Research devices:** before the first tool command after each boot the core runs `adb root`, then `adb wait-for-device` (30 s), then checks that `id -u` prints `0`. The result is cached in `Live` (`rooted`) until the device stops. It runs before any stream starts, so restarting adbd never cuts a running logcat. Play Store devices never get `adb root`: root features are disabled in the UI with "Play Store devices can't run as root. Use a Research device." (the M1 pattern), and the core refuses them with the same text.
- **Root shell:** Research devices only. It is line-based, not a terminal emulator: one persistent `adb shell -T` session (no PTY) per window, an input line plus scrolling output, `cd` persists, and Restart shell kills and reopens the session (there's no Ctrl-C without a PTY). Play Store devices get the tab disabled with the reason; "Use with my tools" remains for a plain shell.
- **Files on Play Store devices:** the browser starts at `/sdcard` and works as adb's `shell` user. System folders may answer "Permission denied", which the panel shows as text. Research devices start at `/` with root.
- **App data export:** Research = `exec-out tar -cf - -C /data/data <pkg>` as root. Play Store = `exec-out run-as <pkg> tar -cf - .`, which works only for debuggable apps; otherwise "Only debuggable apps can be exported on Play Store devices". The output is streamed to a `.tar` file and checked for the `ustar` magic at offset 257, so an error message is never saved as data.
- **APK export:** `pm path <pkg>`, then `adb pull` of every listed APK: one APK becomes `<pkg>-<ts>.apk`; split APKs go to a folder `<pkg>-<ts>/`.
- **Where outputs go:** `<Downloads>/AndroidEmulator/` (`CoreOptions::exports_dir` overrides it in tests). Files are never overwritten (`free_path`). Names taken from the device are sanitised to `[A-Za-z0-9._-]`, at most 100 characters, with no leading `.`.
- **Bounded buffers:** device line cap 4 KiB (`MAX_LINE_BYTES`); logcat batches at most 500 lines or 100 ms per event; UI logcat ring buffer 20 000 lines (a held buffer of the same cap while paused); shell output 2 000 lines; shell input 4 096 characters, one line; directory listing 5 000 entries; process list 5 000; app list 5 000; app data export 2 GiB; `AccelStatus::Unknown { raw }` 4 KiB.
- **Tool errors go to the window:** tool commands answer with `ToolUpdate::Failed(UserError)` / `ToolUpdate::Saved { .. }` / `ToolUpdate::Installed { .. }` and not `Event::Error`/`Event::Saved`, so the user sees them in the device window. If that window isn't open, the app turns them into library banners.
- **Local time for "Last used":** `aemu_platform::local_offset_secs(unix)` (unix `localtime_r` `tm_gmtoff`; Windows `SystemTimeToTzSpecificLocalTime`). Platform code stays in `aemu-platform` and no time crate is added.

## Global Constraints

- Platforms: macOS arm64 and Windows x64. Platform-specific code only in `aemu-platform`.
- adb is always our downloaded binary with `-P <adb_port>`, `ROUTING_VARS` cleared, never `-a`. Serials pass `validate_serial`. Device-shell arguments are single-quoted by `device_quote` (existing). Remote paths given to `pull`/`push` must be absolute, non-empty, without NUL/CR/LF, and at most 4 096 bytes.
- Device output (logcat, ps, ls, pm, shell, install messages, file names) is untrusted: lossy UTF-8, size-limited (see Decisions), shown only as plain `egui` labels and never parsed as markup or run on the host. Host file names built from device data are sanitised.
- Package names must match `^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$` and be at most 255 bytes before any command uses them.
- Local services stay on `127.0.0.1`. No telemetry. No network requests other than Google's SDK host. The only new crate is `rfd 0.18` in `aemu-app`.
- UI (spec §2): minimal window, advanced features in the expandable panel, unavailable actions disabled with the reason as hover text. Button and error copy uses sentence case and plain words.
- Every crate keeps `#![cfg_attr(not(test), deny(clippy::unwrap_used))]`. No `unwrap`/`expect` on external data.
- Tests that need a real emulator are `#[ignore]`d. The fake adb is a shell script (unix tests are `#[cfg(unix)]`, as in M1).
- Every command is run with `PATH="/opt/homebrew/opt/rustup/bin:/opt/homebrew/bin:$PATH"`. Before every commit: `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`; `cargo deny check` in tasks that change dependencies.
- User-visible changes get a line under "Unreleased" in `CHANGELOG.md` and a README how-to in the task that adds them. Commit messages carry no AI attribution. Stage only the files the task touched.

## Review Focus

1. **Logcat floods** (thousands of lines per second, or one multi-megabyte line): the UI must stay responsive and memory must stay bounded. → Task 6 `long_lines_are_capped`, Task 9 `logcat_batches_are_bounded`, Task 11 `buffer_keeps_the_newest_lines_while_paused`.
2. **Hostile or odd device file names** (spaces, `->`, `;`, leading `.`/`-`, `..`): listing, pull and push must neither break nor write outside the exports folder. → Task 4 `ls_handles_spaces_symlinks_and_devices`, Task 8 `pull_saves_hostile_names_inside_the_exports_dir`.
3. **adbd restarts or the device stops while a stream or transfer runs** (after `adb root`, or a reboot): the panel must say so and never hang. → Task 7 `root_is_requested_once_before_the_first_tool_command`, Task 9 `logcat_end_is_reported_when_adb_exits`, Task 9 `stopping_the_device_ends_its_streams`.
4. **Wrong things dropped or picked** (a `.txt`, a renamed non-zip, a folder, an `.apks` bundle): the user gets a refusal with the reason, and adb is never called. → Task 7 `install_refuses_non_apk_files`, Task 10 `drop_plan_cases`.
5. **Play Store devices:** the core must never attempt root features (no `adb root`), and the UI must disable them with the reason. → Task 7 `play_store_device_never_runs_adb_root`, Task 10 `panel_availability_by_kind`.

---

### Task 1: M1 backlog in platform and app: local "Last used", wizard copy, accel cap, SECURITY.md

**Files:** Create `crates/aemu-platform/src/time.rs`. Modify `crates/aemu-platform/{Cargo.toml,src/lib.rs,src/accel.rs}`, `Cargo.toml` (add `"Win32_System_Time"` to the workspace `windows-sys` features), `crates/aemu-app/src/{model.rs,library.rs,wizard.rs}`, `SECURITY.md`, `README.md` (drop the Known-limits bullet "'Last used' shows UTC"), `CHANGELOG.md`.

**Interfaces:**
- Produces: `pub fn local_offset_secs(unix: i64) -> i32` (re-exported from `aemu_platform`); `pub fn format_last_used(last_used: Option<&str>, now_unix: i64, offset: impl Fn(i64) -> i32) -> String` in `crates/aemu-app/src/model.rs` (signature change: day boundaries and `HH:MM` are local; the offset is taken at each timestamp separately, so DST is handled); `pub const ACCEL_RAW_CAP: usize = 4096` in `accel.rs`.
- Copy: `KIND_PLAY_STORE = "Play Store: For normal app testing. Has the Play Store. No root, so HTTPS decryption and Frida are limited."`, `KIND_RESEARCH = "Research: For security testing. Root, system certificates and Frida. No Play Store app."`
- SECURITY.md: replace the template threat model with real content. Assets: the user's devices and app data, the adb key in `android-user-home`. Untrusted input: device output, APKs, repository XML, downloads. Trust boundaries: device ↔ app, Google's host ↔ app. Add this line verbatim: "The private adb server listens on 127.0.0.1 only, but on a shared computer other local users can connect to it, the same as with the standard adb server on port 5037."

- [ ] Step 1: Write failing tests. `local_offset_is_plausible` (for `now` and `now - 180 days`: `|offset| <= 14 * 3600` and `offset % 900 == 0`). `format_last_used_uses_local_time` (`"2026-12-14T23:30:00Z"`, now `2026-12-15T08:00:00Z`, offset `+3600` → `"today 00:30"`; offset `0` → `"yesterday"`; offset `-18000`, ts `2026-12-15T03:00:00Z`, now `2026-12-15T20:00:00Z` → `"yesterday"`). Update `format_last_used_cases` to pass `|_| 0`. `unknown_accel_output_is_capped` (`"x".repeat(8000)` → `Unknown { raw }` with `raw.len() <= ACCEL_RAW_CAP + "…".len()` and `raw.ends_with('…')`; 10 bytes of text stay unchanged). Update `copy_is_pinned` to the new copy.
- [ ] Step 2: `cargo test -p aemu-platform -p aemu-app` → fails (missing items, old copy).
- [ ] Step 3: Implement. Unix: `libc::localtime_r` → `tm_gmtoff`. Windows: UTC `SYSTEMTIME` from the unix time → `SystemTimeToTzSpecificLocalTime(null, ..)` → difference in seconds via `SystemTimeToFileTime`. On any failure return 0. Truncate the accel `raw` on a char boundary. `library.rs` passes `aemu_platform::local_offset_secs`.
- [ ] Step 4: All checks pass.
- [ ] Step 5: CHANGELOG Unreleased: "'Last used' in the library shows local time." Commit `Show local time for last used, cap odd accel output, fill in the threat model`.

### Task 2: M1 backlog in core: recording double finish, console liveness before auth

**Files:** Modify `crates/aemu-core/src/{media.rs,supervisor.rs}`, `crates/aemu-testkit/src/fake_console.rs`, `crates/aemu-core/tests/core.rs`, `CHANGELOG.md`.

**Interfaces:**
- Produces: `FakeConsole::auth_attempts(&self) -> usize` (counts received `auth …` lines, right or wrong). `pub(crate) fn verify_console(core: &Core, id: &str, port: u16) -> Result<(), UserError>` in `media.rs`: `Ok` only if `scan_running(&core.discovery_dirs(), &core.paths.avd_home)` holds an entry with `avd_id == Some(id)` and `console_port == Some(port)` (that scan already drops dead pids and untrusted files). Otherwise it returns the UserError "Can't reach the emulator console" / "The device may have stopped. Wait a moment and try again." with details "no live emulator of this device on console port <port>". `media::console(core, id, port)` (new `id` parameter) and `supervisor::stop_attached` call it immediately before `ConsoleClient::connect_with_home`.
- Changes: `finish_recording` returns `Ok(())` when the recording is already gone from `Live`, both before the console call and after it. If `stop_recording` fails and `Live` no longer holds the recording, that also counts as `Ok(())` (another path saved it).

- [ ] Step 1: Write failing tests in `tests/core.rs`. `a_concurrent_stop_and_stop_recording_save_once_without_error` (`recording_device(false)`; send `StopRecording(id)` and `StopDevice(id)` back to back; wait for `Stopped`; exactly one `Event::Saved { what: "Recording", .. }` in `h.seen`, and no `Event::Error` whose title contains "couldn't be saved" or "Not recording"). `console_token_is_not_sent_when_the_emulator_is_gone` (running device with a fake console as in `recording_device` but not recording; delete every `pid_*.ini` in `h.run`; send `StartRecording(id)` → `wait_error("console")`, title `"Can't reach the emulator console"`, and `console.auth_attempts() == 0`). The existing `stopping_a_recording_device_saves_the_recording` and `a_recording_that_cant_be_saved_on_stop_is_reported` stay green.
- [ ] Step 2: `cargo test -p aemu-core --test core` → the two new tests fail.
- [ ] Step 3: Implement as in Interfaces.
- [ ] Step 4: All checks pass.
- [ ] Step 5: CHANGELOG: "Stopping a recording while its device stops no longer reports a lost recording." Commit `Treat a concurrently saved recording as saved and recheck the emulator before console auth`.

### Task 3: M1 backlog in app: apply window events in event order

**Files:** Modify `crates/aemu-app/src/{view_state.rs,app.rs,device_window.rs}`.

**Interfaces:**
- Produces: `pub enum WindowEvent { Frame(String), StreamEnded(String) }` in `view_state.rs` (Task 10 adds a `Tool` variant). `ViewState::window_events: Vec<WindowEvent>` replaces `pending_frames` and `ended_streams`, and `apply` pushes in arrival order. `pub fn hand_off_window_events(source: &impl FrameSource, events: &mut Vec<WindowEvent>, windows: &BTreeMap<String, DeviceWindow>) -> Vec<ViewportId>` replaces `hand_off_frames`. It still reads the frame of every `Frame(id)`, open window or not. `WindowState::new_frame` becomes `Option<(Arc<Frame>, bool /* clears the wait overlay */)>`. `push_frame` sets `true`, and `DeviceWindow::stream_ended` flips a pending frame's flag to `false`, so a frame that arrived before the end never hides the "Waiting for the screen…" overlay.

- [ ] Step 1: Write failing tests. `frame_then_end_in_one_batch_keeps_the_overlay` (running window; events `[Frame("d"), StreamEnded("d")]` through `hand_off_window_events` with a fake `FrameSource`; one `pass` → `w.is_waiting()`). `end_then_frame_in_one_batch_shows_the_screen` (reverse order → `!w.is_waiting()`). Update `ended_streams_are_kept_for_the_windows` → `window_events_keep_arrival_order` (`apply_batch([FrameReady a, StreamEnded a, FrameReady b])` → `window_events == [Frame(a), StreamEnded(a), Frame(b)]`). `every_announced_frame_is_read_and_open_windows_get_it` stays green with the new function.
- [ ] Step 2: `cargo test -p aemu-app` → fails.
- [ ] Step 3: Implement. `App::sync_windows` drains `window_events` once, in order.
- [ ] Step 4: All checks pass.
- [ ] Step 5: Commit `Apply screen events in the order they arrived`.

### Task 4: Device output parsers, fixtures and a scripted fake adb

**Files:** Create `crates/aemu-adb/src/parse.rs`, `crates/aemu-testkit/src/fixtures.rs`. Modify `crates/aemu-adb/src/lib.rs` (`mod parse; pub use parse::*;`), `crates/aemu-testkit/src/{lib.rs,scripts.rs}`, `crates/aemu-adb/Cargo.toml` (nothing new).

**Interfaces:**
- Produces in `aemu_adb` (all `Debug, Clone, PartialEq, Eq`):
  - `pub const MAX_LINE_BYTES: usize = 4096`
  - `pub fn valid_package_name(s: &str) -> bool` (Global Constraints regex, done by hand without a regex crate)
  - `pub struct PackageInfo { pub package: String, pub apk_path: String }`; `pub fn parse_package_list(out: &str) -> Vec<PackageInfo>` (lines `package:<path>=<pkg>`, split at the **last** `=`, invalid names skipped, sorted by package)
  - `pub fn parse_apk_paths(out: &str) -> Vec<String>` (`package:<abs path>` lines)
  - `pub struct ProcessInfo { pub pid: u32, pub ppid: u32, pub user: String, pub name: String }`; `pub fn parse_ps(out: &str) -> Vec<ProcessInfo>` (output of `ps -A -o PID,PPID,USER,NAME`; header and malformed rows skipped; name = rest of the line, trimmed)
  - `pub enum FileKind { Dir, File, Symlink, Other }`; `pub struct FileEntry { pub name: String, pub kind: FileKind, pub size: Option<u64>, pub mode: String, pub owner: String, pub group: String, pub modified: String, pub link_target: Option<String> }`; `pub fn parse_ls_la(out: &str) -> Vec<FileEntry>`. Toybox `ls -la`: skip `total N`, `.` and `..`. Fields are mode, links, owner, group, size (a device's `major,` plus minor take two fields → `size: None`), date, time, then the rest as the name; `l` entries split at the first ` -> `. Dirs first, then by name.
  - `pub enum LogLevel { Verbose, Debug, Info, Warn, Error, Fatal }` (`Ord` in that order, `from_char('V'..'F')`, `as_char()`); `pub struct LogLine { pub time: String, pub pid: u32, pub tid: u32, pub level: LogLevel, pub tag: String, pub message: String, pub process: Option<String> }`; `pub fn parse_threadtime(line: &str) -> Option<LogLine>` (`MM-DD HH:MM:SS.mmm  PID  TID L TAG: message`; tag trimmed; `process` is `None` here); `pub fn format_threadtime(l: &LogLine) -> String` (round-trips the fixture lines)
  - `pub fn install_failure_reason(text: &str) -> String` (the `INSTALL_…` code inside `Failure [ … ]`, or the trimmed last non-empty line, capped at 200 chars)
- Produces in `aemu_testkit`:
  - `fixtures::{PM_LIST_PACKAGES_F, PM_PATH_SPLIT, PS_A, LS_LA_SDCARD, LOGCAT_THREADTIME, INSTALL_SUCCESS, INSTALL_NO_ABIS}` (`&str`, exactly as below)
  - `scripts::AdbRule { pub when: String, pub stdout: String, pub exit: i32, pub then: String }` with `AdbRule::ok(when, stdout)`, `.exit(code)`, `.then(shell)`. `pub fn scripted_adb(dir: &Path, rules: &[AdbRule]) -> (PathBuf, PathBuf)`: logs argv like `fake_adb`, then a `case "$*" in` whose patterns are the `when` globs (first match wins). Each match `cat`s its stdout from a file `rule-<n>.out` (no quoting problems), runs `then`, and exits with `exit`. No match: exit 0 with no output. Device-shell args arrive single-quoted, so a glob looks like `*"'pm' 'list' 'packages'"*`.

Fixtures (verbatim):

```text
PM_LIST_PACKAGES_F:
package:/data/app/~~Qm9vYmFy0Xk3Tz1hZw==/com.example.notes-8mX3d2bQ9yT0lEJx3pF0nA==/base.apk=com.example.notes
package:/system/priv-app/Settings/Settings.apk=com.android.settings
package:/data/app/~~aGVsbG8=/org.example.weird=name-1/base.apk=org.example.weird

PM_PATH_SPLIT:
package:/data/app/~~Qm9v==/com.example.notes-8mX3==/base.apk
package:/data/app/~~Qm9v==/com.example.notes-8mX3==/split_config.arm64_v8a.apk

PS_A:
  PID  PPID USER           NAME
    1     0 root           init
  412     1 root           zygote64
 1830   412 system         system_server
 4021   412 u0_a190        com.example.notes
 4100   412 u0_a190        com.example.notes:sync
 4377     1 shell          adbd

LS_LA_SDCARD:
total 52
drwxrws--- 10 u0_a181 media_rw  3452 2026-12-15 10:02 .
drwx--x--x  4 root    root      4096 2026-12-15 09:58 ..
drwxrws---  2 u0_a181 media_rw  3452 2026-12-15 09:59 Alarms
drwxrws---  5 u0_a181 media_rw  3452 2026-12-15 09:59 Android
drwxrws---  2 u0_a181 media_rw  3452 2026-12-15 10:01 My Documents
-rw-rw----  1 u0_a181 media_rw 18234 2026-12-15 10:02 notes.txt
lrwxrwxrwx  1 root    root        21 2026-12-15 09:58 sdcard -> /storage/self/primary
crw-rw-rw-  1 root    root      1,   3 2026-12-15 09:58 null

LOGCAT_THREADTIME:
--------- beginning of main
12-15 10:23:45.678  1830  1851 I ActivityManager: Start proc 4021:com.example.notes/u0a190 for pre-top-activity {com.example.notes/com.example.notes.MainActivity}
12-15 10:23:45.912  4021  4021 D NotesApp: onCreate savedInstanceState=null
12-15 10:23:46.001  4021  4033 W NotesApp: slow query took 812ms
12-15 10:23:46.120  4021  4021 E AndroidRuntime: FATAL EXCEPTION: main
12-15 10:23:46.121  1830  2101 F libc    : Fatal signal 6 (SIGABRT)

INSTALL_SUCCESS:
Performing Streamed Install
Success

INSTALL_NO_ABIS:
Performing Streamed Install
adb: failed to install /tmp/app.apk: Failure [INSTALL_FAILED_NO_MATCHING_ABIS: Failed to extract native libraries, res=-113]
```

- [ ] Step 1: Write failing tests in `parse.rs`. `packages_split_at_the_last_equals` (3 entries; `org.example.weird` has `apk_path == "/data/app/~~aGVsbG8=/org.example.weird=name-1/base.apk"`). `package_names_are_validated` (ok: `com.example.notes`, `a.b_c`, `A1.b`; bad: `""`, `com`, `com.x;rm`, `-x.y`, `.a.b`, `a..b`, `a.b `, 256 × `a` + `.b`). `apk_paths_parse` (2 paths, ending `base.apk` and `split_config.arm64_v8a.apk`). `ps_parses_rows_and_skips_header` (6 rows; `pid 4021, ppid 412, user "u0_a190", name "com.example.notes"`; `"garbage\n"` → empty). `ls_handles_spaces_symlinks_and_devices` (6 entries; first three are dirs `Alarms`, `Android`, `My Documents`; `notes.txt` is `File` with size `Some(18234)` and modified `"2026-12-15 10:02"`; `sdcard` is `Symlink` with `link_target == Some("/storage/self/primary")`; `null` is `Other` with size `None`). `logcat_threadtime_lines_parse` (line 2 → time `"12-15 10:23:45.678"`, pid 1830, tid 1851, `Info`, tag `"ActivityManager"`, message starts `"Start proc 4021"`; the `libc    ` tag → `"libc"`, `Fatal`; `"--------- beginning of main"` → `None`; `Verbose < Debug < Info < Warn < Error < Fatal`; `format_threadtime(parse(l)) == l` for the `NotesApp` lines). `install_failure_reason_is_extracted` (`INSTALL_NO_ABIS` → `"INSTALL_FAILED_NO_MATCHING_ABIS"`; `"boom\n"` → `"boom"`). In testkit: `scripted_adb_answers_by_argv` (rule `*"'pm' 'list'"*` answers the fixture; another argv gives empty output with exit 0; `.exit(3)` → status 3; argv log has one line per argument).
- [ ] Step 2: `cargo test -p aemu-adb -p aemu-testkit` → fails.
- [ ] Step 3: Implement. These are pure functions over `&str`; every parsed string is capped at `MAX_LINE_BYTES` on a char boundary.
- [ ] Step 4: All checks pass.
- [ ] Step 5: Commit `Parse packages, processes, directory listings and logcat lines`.

### Task 5: Device operations in `aemu-adb`

**Files:** Create `crates/aemu-adb/src/ops.rs`. Modify `crates/aemu-adb/src/lib.rs` (make `exec`, `validate_serial`, `trim_to` `pub(crate)`; new error variants).

**Interfaces:**
- Consumes: Task 4 parsers, existing `Adb::{exec, shell, root}`.
- Produces (`impl Adb`, all validate the serial first):
  - New `AdbError` variants: `DeviceRefused { reason: String }` ("the device refused: {reason}"), `InvalidPath`, `InvalidPackage`, `TooLarge { limit: u64 }`, `Io(#[from] std::io::Error)`
  - `pub fn validate_remote_path(p: &str) -> Result<(), AdbError>` (Global Constraints)
  - `install_apk(&self, serial, apk: &Path) -> Result<(), AdbError>`: argv `-s <serial> install -r -t <apk>`, timeout 300 s. `Ok` iff the output contains a line `Success`, else `DeviceRefused { reason: install_failure_reason(stdout + stderr) }`
  - `list_packages(&self, serial, include_system: bool) -> Result<Vec<PackageInfo>, AdbError>` (`pm list packages -f`, plus `-3` unless `include_system`; capped at 5 000)
  - `launch_app(&self, serial, pkg)` (`monkey -p <pkg> -c android.intent.category.LAUNCHER 1`; output containing `No activities found` → `DeviceRefused { reason: "no launcher activity" }`), `force_stop(&self, serial, pkg)` (`am force-stop <pkg>`), `apk_paths(&self, serial, pkg) -> Result<Vec<String>, AdbError>` (`pm path <pkg>`). Every package passes `valid_package_name`, else `InvalidPackage` before spawning
  - `pull(&self, serial, remote: &str, local: &Path)` (argv `-s <serial> pull <remote> <local>`; `remote` is one raw argv entry, not device-quoted, because `adb pull` doesn't go through `sh`), `push(&self, serial, local: &Path, remote_dir: &str)` (argv `push <local> <remote_dir>`); timeout 600 s each
  - `pub struct DirListing { pub entries: Vec<FileEntry>, pub truncated: bool }`; `list_dir(&self, serial, path: &str) -> Result<DirListing, AdbError>` (`ls -la <path>`, with `/` appended unless already there; exit ≠ 0 with parsed entries → `Ok` (partly unreadable); exit ≠ 0 without entries → `DeviceRefused { reason: <first stderr line> }`; more than 5 000 entries → first 5 000, `truncated: true`)
  - `processes(&self, serial) -> Result<Vec<ProcessInfo>, AdbError>` (`ps -A -o PID,PPID,USER,NAME`, capped at 5 000); `kill_process(&self, serial, pid: u32)` (`kill <pid>`)
  - `ensure_root(&self, serial) -> Result<bool, AdbError>`: `root()`; `false` → `Ok(false)` without further calls; `true` → argv `-s <serial> wait-for-device` (timeout 30 s), then `shell id -u` must print `0`, else `DeviceRefused { reason: "adbd is not running as root" }`
  - `exec_out_to_file(&self, serial, args: &[&str], dest: &Path, limit: u64) -> Result<u64, AdbError>`: argv `-s <serial> exec-out <device-quoted args>`; streams stdout into `dest` (opened `create_new`); timeout 600 s; more than `limit` bytes → kill, delete `dest`, `TooLarge`; returns the bytes written. Any error deletes `dest`
  - `pub fn is_tar(path: &Path) -> bool` (`ustar` at offset 257); `pub fn first_line(path: &Path) -> String` (at most 200 bytes, lossy)

- [ ] Step 1: Write failing tests (unit, `scripted_adb`). `install_apk_argv_and_success` (argv `-P 5137 -s emulator-5554 install -r -t <path>`). `install_apk_failure_is_device_refused` (`INSTALL_NO_ABIS`, exit 1 → `DeviceRefused { reason: "INSTALL_FAILED_NO_MATCHING_ABIS" }`). `list_packages_third_party_flag` (argv ends `'pm' 'list' 'packages' '-f' '-3'`; with system: no `'-3'`). `launch_without_launcher_activity_is_refused` (`"** No activities found to run, monkey aborted."`). `invalid_package_never_spawns` (`"com.x; reboot"` → `InvalidPackage`, argv log empty). `pull_and_push_argv` (remote `/sdcard/My Documents/a b.txt` arrives as one argv entry, unquoted). `remote_path_validation` (`""`, `"sdcard"`, `"/a\nb"`, `"/a\0b"`, 4 097 bytes → `InvalidPath`, never spawns). `list_dir_appends_slash_and_keeps_partial_output` (argv ends `'ls' '-la' '/sdcard/'`; stdout `LS_LA_SDCARD` + stderr `ls: /sdcard/x: Permission denied`, exit 1 → 6 entries; only stderr, exit 1 → `DeviceRefused` whose reason contains `Permission denied`). `list_dir_caps_entries` (6 000 generated `-rw-r--r-- 1 root root 1 2026-12-15 10:00 f<n>` lines → 5 000, `truncated`). `ensure_root_waits_and_verifies` (argv order `root`, `wait-for-device`, `shell 'id' '-u'`; → `true`); `ensure_root_on_production_build_stops_early` (no `wait-for-device` in the log; → `false`). `exec_out_to_file_streams_and_caps` (fake writes 3 MB with `head -c`; limit 1 MB → `TooLarge`, `dest` gone; limit 4 MB → `Ok(3_000_000)`, file length equal). `is_tar_detects_real_tars` (a tar made by `tar -cf` in the test → `true`; a text file → `false`).
- [ ] Step 2: `cargo test -p aemu-adb` → fails.
- [ ] Step 3: Implement in `ops.rs` on top of `exec`. `exec_out_to_file` copies the child's stdout through a counting writer, with the existing stderr `Capture`.
- [ ] Step 4: All checks pass.
- [ ] Step 5: Commit `Add adb device operations: install, apps, files, processes, root, exec-out`.

### Task 6: Line streams in `aemu-adb` (logcat, shell session)

**Files:** Create `crates/aemu-adb/src/stream.rs`. Modify `crates/aemu-adb/src/lib.rs`, `CLAUDE.md` (decision line: "M2 keeps the adb CLI: logcat and the root shell are streamed from `adb` child processes (`aemu-adb` `stream.rs`); no `adb_client` crate.").

**Interfaces:**
- Produces:
  - `pub struct LineStream` with `async fn next_line(&mut self) -> Option<String>` (stdout and stderr lines merged in arrival order; `None` once both pipes are closed), `async fn send_line(&mut self, line: &str) -> Result<(), AdbError>` (only for a stream opened with stdin; writes `line + "\n"`), `async fn kill(&mut self)` (kills the process tree with `kill_on_drop` semantics and waits), `fn pid(&self) -> Option<u32>`
  - `Adb::spawn_lines(&self, args: Vec<OsString>, with_stdin: bool) -> Result<LineStream, AdbError>` (same command setup as `command()`; a reader task per pipe feeds a bounded `tokio::sync::mpsc` channel of capacity 1 024; each line is capped at `MAX_LINE_BYTES` with `"…"` appended when cut; the rest of an over-long line is discarded up to the next `\n`; lossy UTF-8; `\r` stripped)
  - `Adb::logcat(&self, serial) -> Result<LineStream, AdbError>`: argv `-s <serial> logcat -v threadtime -T 2000`
  - `Adb::shell_session(&self, serial) -> Result<LineStream, AdbError>`: argv `-s <serial> shell -T`, stdin piped

- [ ] Step 1: Write failing tests. `spawn_lines_yields_stdout_and_stderr_lines` (fake prints `a` to stdout and `b` to stderr → both are received, then `None`). `long_lines_are_capped` (one 100 000-byte line, then `next` → first line `len() <= MAX_LINE_BYTES + 3` ending `…`, second line `"next"`). `invalid_utf8_is_replaced` (`printf '\377ok\n'` → contains `"ok"` and `'\u{FFFD}'`). `logcat_argv` (`-P 5137 -s emulator-5554 logcat -v threadtime -T 2000`). `shell_session_round_trip` (fake body `while read -r l; do echo "out:$l"; done`; `send_line("echo hi")` → `"out:echo hi"`; argv contains `shell` then `-T`). `kill_ends_the_stream` (fake `exec sleep 600`; `kill()` returns within 2 s and `next_line()` is then `None`).
- [ ] Step 2: `cargo test -p aemu-adb` → fails.
- [ ] Step 3: Implement the capped line reader as `read_capped_line(reader, buf, max) -> io::Result<Option<String>>` (`fill_buf`/`consume` on a `BufReader`, so memory never exceeds `max` + one buffer).
- [ ] Step 4: All checks pass.
- [ ] Step 5: Commit `Stream adb output line by line for logcat and shell sessions`.

### Task 7: Core tools: command and event, device target and root, APK install, apps

**Files:** Create `crates/aemu-core/src/tools/{mod.rs,apps.rs}`, `crates/aemu-core/tests/common/mod.rs` (the M1 `Harness` moved out of `tests/core.rs` unchanged, plus the additions below), `crates/aemu-core/tests/tools.rs`. Modify `crates/aemu-core/src/{lib.rs,commands.rs,state.rs,media.rs}`, `crates/aemu-core/tests/core.rs` (use `mod common;`).

**Interfaces:**
- Consumes: Tasks 4–6, `Core::ensure_adb`, `devices::find_avd`, `media::{timestamp, free_path}`.
- Produces:
  - `Command::Tool { id: String, cmd: ToolCommand }`; `Event::Tool { id: String, update: ToolUpdate }`
  - `pub enum ToolCommand { InstallApk(PathBuf), ListApps { include_system: bool }, App { package: String, action: AppAction }, ExportApk(String), ExportAppData(String), ListFiles(String), Pull(String), Push { local: Vec<PathBuf>, remote_dir: String }, ListProcesses, KillProcess(u32), StartLogcat, StopLogcat, OpenShell, ShellLine(String), CloseShell, SaveLog(String), CloseAll }` (Tasks 8–9 add the handlers; until then, an unhandled variant answers `ToolUpdate::Failed` with "Not available yet")
  - `pub enum AppAction { Launch, Stop, Restart }`
  - `pub enum ToolUpdate { Installed { file_name: String }, Apps(Vec<PackageInfo>), Files { path: String, listing: DirListing }, Processes(Vec<ProcessInfo>), Logcat(Vec<LogLine>), LogcatEnded, Shell(Vec<String>), ShellEnded, Saved { what: String, path: PathBuf }, Done(String), Failed(UserError) }`
  - Re-exports from `aemu_core`: `PackageInfo, ProcessInfo, FileEntry, FileKind, DirListing, LogLine, LogLevel, valid_package_name, format_threadtime, NO_ROOT` (the app depends only on `aemu-core`)
  - `CoreOptions::exports_dir: Option<PathBuf>` (`Knobs` too); `pub(crate) fn exports_dir(core: &Core) -> PathBuf` (`directories::UserDirs::download_dir()`, else `<home>/Downloads`, plus `AndroidEmulator`); `pub(crate) fn safe_file_name(name: &str) -> String` in `media.rs`; `free_path` becomes `pub(crate)`
  - `Live` gains `rooted: bool` (`false` on creation)
  - `pub(crate) struct Target { pub adb: Adb, pub serial: String, pub kind: DeviceKind, pub root: bool }`; `pub(crate) async fn target(core: &SharedCore, id: &str) -> Result<Target, UserError>`: the device must be `Running` with a console port (else `not_running`). A Research device that isn't `rooted` yet calls `ensure_root` under `Core::root_lock: tokio::sync::Mutex<()>` (new field) and sets `rooted`, or fails with "Couldn't get root on <name>" / "Restart the device and try again.". Play Store → `root: false`, and adb `root` is never called
  - `pub const NO_ROOT: &str = "Play Store devices can't run as root. Use a Research device."` (re-exported from `aemu_core`; the app uses it for disabled root actions)
  - `pub(crate) fn handle(core: &SharedCore, id: String, cmd: ToolCommand)`: spawns per command; every error is answered as `Event::Tool { id, update: Failed(e) }`
  - `pub(crate) fn install_error(file_name: &str, reason: &str) -> UserError`: title `"Couldn't install {file_name}"`; next step for `INSTALL_FAILED_NO_MATCHING_ABIS`: "The app has no code for this device's CPU (arm64 on Apple Silicon Macs, x86_64 on Windows)."; `INSTALL_FAILED_OLDER_SDK`: "The app needs a newer Android version. Create a device with a newer version."; `INSTALL_FAILED_UPDATE_INCOMPATIBLE`: "A version of this app with another signature is installed. Uninstall it on the device first (Settings > Apps)."; `INSTALL_FAILED_VERSION_DOWNGRADE`: "A newer version of this app is installed. Uninstall it on the device first (Settings > Apps)."; `INSTALL_FAILED_INSUFFICIENT_STORAGE`: "The device is out of storage. Give it more storage in Edit, or delete apps."; other: "See Details for the device's answer."; details = `reason`
  - Install checks before adb: the path is a regular file (following links), the extension is `apk` (case-insensitive), and the first 4 bytes are `PK\x03\x04`. Else the UserError "That file isn't an APK" / "Choose an .apk file. Split bundles (.apks, .xapk, .aab) aren't supported yet."
- Harness additions (`tests/common`): `Harness::create_kind(&self, name, kind: DeviceKind) -> String`; `Harness::with_adb(&self, rules: &[AdbRule])` (rewrites `bin/adb` with `scripted_adb` before `start`); `Harness::exports(&self) -> PathBuf` (set in `options()`); `Harness::wait_tool(&mut self, id, pred: impl Fn(&ToolUpdate) -> bool) -> ToolUpdate`; `Harness::running(&mut self, kind) -> String` (create, start with `RUN_FOREVER`, wait for `Running`). `with_adb` prepends the rules a Research device needs for root: `*" root"*` → `restarting adbd as root`, `*"'id' '-u'"*` → `0`.

- [ ] Step 1: Write failing tests in `tests/tools.rs` (`#[cfg(unix)]`). `install_apk_runs_adb_install_with_the_file` (temp `app.apk` = `PK\x03\x04` + 100 bytes; rule `*" install "*` → `INSTALL_SUCCESS` → `Installed { file_name: "app.apk" }`; argv contains the sequence `-s`, `emulator-<console>`, `install`, `-r`, `-t`, `<path>`). `install_failure_reason_reaches_the_window` (`INSTALL_NO_ABIS`, exit 1 → `Failed(e)` with title `"Couldn't install app.apk"`, `next_step` containing `"CPU"`, and no `Event::Error` for it in `h.seen`). `install_refuses_non_apk_files` (`notes.txt`, `fake.apk` containing `hello`, a directory `dir.apk`, `bundle.apks` → each `Failed` titled `"That file isn't an APK"`; no `install` in the argv log). `apps_are_listed` (→ `Apps` with 3 entries; argv has `'-3'`; with `include_system: true` it doesn't). `launch_stop_restart_send_the_right_commands` (argv lines joined contain `'monkey' '-p' 'com.example.notes' '-c' 'android.intent.category.LAUNCHER' '1'` and `'am' 'force-stop' 'com.example.notes'`; for `Restart` the force-stop comes before the monkey; each answers `Done(_)`). `invalid_package_names_never_reach_adb` (`"com.x; reboot"` → `Failed`; no `force-stop` in the log). `root_is_requested_once_before_the_first_tool_command` (Research; two `ListApps` → exactly one `root` argv entry, and its index is before the first `'pm'`; `wait-for-device` appears once). `play_store_device_never_runs_adb_root` (Play Store; `ListApps` → `Apps`; no argv entry `root`). `tool_commands_need_a_running_device` (stopped device → `Failed` whose title contains "isn't running").
- [ ] Step 2: `cargo test -p aemu-core --test tools` → fails.
- [ ] Step 3: Implement. `commands::dispatch` routes `Command::Tool` to `tools::handle`. `Live::disconnect` resets `rooted`.
- [ ] Step 4: All checks pass (including `tests/core.rs` with the moved harness).
- [ ] Step 5: Commit `Add core developer tools: APK install and app control, with root on Research devices`.

### Task 8: Core exports and file browser

**Files:** Create `crates/aemu-core/src/tools/files.rs`. Modify `crates/aemu-core/src/tools/{mod.rs,apps.rs}`, `crates/aemu-core/tests/tools.rs`.

**Interfaces:**
- Consumes: Task 5 `pull`, `push`, `list_dir`, `apk_paths`, `exec_out_to_file`, `is_tar`, `first_line`; Task 7 `target`, `exports_dir`, `safe_file_name`, `free_path`.
- Produces handlers:
  - `ExportApk(pkg)`: `apk_paths` (empty → Failed "That app isn't installed"). One path → pull to `free_path(exports, "<pkg>-<ts>", "apk")`. Several → a fresh folder `<exports>/<pkg>-<ts>/` (made unique like `free_path`), each pulled as `safe_file_name(basename)`. Answer `Saved { what: "APK", path }`
  - `ExportAppData(pkg)`: Research → `exec_out_to_file(["tar","-cf","-","-C","/data/data",pkg])`; Play Store → `exec_out_to_file(["run-as",pkg,"tar","-cf","-","."])`; limit 2 GiB; to `free_path(exports, "<pkg>-data-<ts>", "tar")`. If `!is_tar`: read `first_line`, delete the file, and fail with "Couldn't export the app's data" / (Play Store and the line contains `not debuggable`: "Only debuggable apps can be exported on Play Store devices. Use a Research device for other apps."; else "See Details for the device's answer.") / details = first line. Else `Saved { what: "App data", path }`
  - `ListFiles(path)`: `validate_remote_path`; → `Files { path, listing }`; `DeviceRefused` → Failed "Couldn't open <path>" / Play Store: "Play Store devices can't read system folders. Use a Research device."; Research: "See Details."
  - `Pull(remote)`: target `free_path`-style unique `<exports>/<safe_file_name(last segment)>` (the extension is kept as part of the name) → `Saved { what: "File", path }`
  - `Push { local, remote_dir }`: each local path must exist (file or folder) → `push` each → `Done("Copied N item(s) to <dir>")`, then a fresh `Files` for `remote_dir`

- [ ] Step 1: Write failing tests. `export_apk_pulls_every_split` (rules: `pm path` → `PM_PATH_SPLIT`; `*" pull "*` with `.then(r#"for last; do :; done; printf 'PK\003\004' > "$last""#)` → `Saved { what: "APK", path }` where `path` is a folder in `h.exports()` holding `base.apk` and `split_config.arm64_v8a.apk`; a single-path rule → a `.apk` file). `export_app_data_on_research_streams_a_tar` (rule `*exec-out*` with `.then("tar -cf - -C <fixture dir> .")` → `Saved { what: "App data" }`, file ends `.tar`, `is_tar`; argv contains `exec-out` and `'tar' '-cf' '-' '-C' '/data/data' 'com.example.notes'`). `export_app_data_of_non_debuggable_app_on_play_store_explains_why` (Play Store; exec-out prints `run-as: package not debuggable: com.example.notes` → Failed with `next_step` containing "debuggable"; `h.exports()` has no `.tar`). `files_are_listed` (`ls` rule → `Files { path: "/sdcard", listing }` with 6 entries incl. `My Documents`). `pull_saves_hostile_names_inside_the_exports_dir` (`Pull("/sdcard/.hidden;rm -rf")` → saved path's parent is `h.exports()` and its file name is `hidden_rm_-rf`; `Pull("/sdcard/a/..")` → saved under `h.exports()` with name `file`). `push_copies_files_into_the_folder_and_relists` (argv contains `push`, the local path, `/sdcard/`; then `Done` and `Files` for `/sdcard/`). `remote_paths_must_be_absolute_and_single_line` (`ListFiles("sdcard")`, `Pull("/a\nb")` → Failed; argv log has no `ls`/`pull`).
- [ ] Step 2: run → fail. Step 3: implement. Step 4: all checks pass.
- [ ] Step 5: Commit `Export APKs and app data, browse, pull and push device files`.

### Task 9: Core processes, logcat stream, shell session, save log

**Files:** Create `crates/aemu-core/src/tools/{processes.rs,logcat.rs,shell.rs}`. Modify `crates/aemu-core/src/{state.rs,supervisor.rs}`, `crates/aemu-core/src/tools/mod.rs`, `crates/aemu-core/tests/tools.rs`.

**Interfaces:**
- Consumes: Task 6 `LineStream`, `Adb::{logcat, shell_session}`; Task 5 `processes`, `kill_process`; Task 4 `parse_threadtime`.
- Produces:
  - `Live` gains `logcat: Option<AbortHandle>` and `shell: Option<ShellHandle>` (`pub(crate) struct ShellHandle { pub lines: UnboundedSender<String>, pub task: AbortHandle }`). `Live::disconnect` aborts both. The tasks' `kill_on_drop` children die with them
  - `ListProcesses` → `Processes(list)`. `KillProcess(pid)`: Play Store → Failed `NO_ROOT`; pid ≤ 1 → Failed "That process can't be stopped". Else → `kill_process` → `Done("Stopped process <pid>")`, then a fresh `Processes`
  - `StartLogcat` (a running logcat is replaced) → task: `adb.logcat`, plus a pid→name map refreshed by `processes()` every 2 s. Each parsed line gets `process` from the map; unparsable lines are dropped. Lines are sent as `Logcat(batch)` when 500 lines are pending or 100 ms have passed since the first pending line. On end → `LogcatEnded`. `StopLogcat` aborts the task without `LogcatEnded`
  - `pub(crate) const LOG_BATCH_MAX: usize = 500`; `LOG_BATCH_WAIT: Duration = 100 ms`
  - `OpenShell`: Play Store → Failed with "The root shell needs a Research device. Play Store devices can't run as root.". Else (a running session is replaced) → `shell_session`; output is batched like logcat (at most 200 lines or 50 ms) → `Shell(lines)`; on end → `ShellEnded`. `ShellLine(line)`: no session → Failed "The shell isn't open"; a line with `\n`/`\r`/`\0`, or more than 4 096 chars → Failed "Enter one line of at most 4096 characters"; else it is sent. `CloseShell` aborts it
  - `SaveLog(text)` (at most 64 MiB, else Failed) → `free_path(exports, "<id>-logcat-<ts>", "txt")` → `Saved { what: "Logcat", path }`. Works whether or not the device runs
  - `CloseAll` aborts logcat and shell, no answer

- [ ] Step 1: Write failing tests. `processes_are_listed` (`PS_A` → `Processes` of 6; pid 4021 named `com.example.notes`). `kill_process_needs_a_research_device` (Play Store → Failed whose `next_step` or title contains "Play Store"; Research → argv contains `'kill' '4021'`, then `Done`). `logcat_lines_arrive_parsed_and_tagged_with_process` (logcat rule prints `LOGCAT_THREADTIME` then `.then("exec sleep 600")`; ps rule → `PS_A`; the collected `Logcat` lines include tag `NotesApp`, `process == Some("com.example.notes")`, and no `beginning of` line). `logcat_batches_are_bounded` (logcat rule `.then("i=0; while [ $i -lt 3000 ]; do echo \"12-15 10:00:00.000  4021  4021 I T: m$i\"; i=$((i+1)); done; exec sleep 600")` → every batch `len() <= 500`, total 3 000 in order). `logcat_end_is_reported_when_adb_exits` (fixture, then exit 0 → `LogcatEnded`). `stopping_the_device_ends_its_streams` (logcat and shell running; `StopDevice` → the fake adb children's pids (written by the rules' `then` into files) are dead within 5 s). `shell_session_runs_lines_and_streams_output` (rule `*"shell -T"*` with `.then(r#"while read -r l; do echo "out:$l"; done"#)`; `OpenShell`, `ShellLine("id")` → `Shell` contains `"out:id"`). `shell_needs_a_research_device` (Play Store `OpenShell` → Failed containing "Research device"). `shell_lines_are_single_line_and_capped` (`"a\nb"` and 4 097 × `a` → Failed; nothing reaches the fake). `save_log_writes_a_text_file` (`SaveLog("a\nb\n")` → `Saved { what: "Logcat" }`, file content equal, parent `h.exports()`).
- [ ] Step 2: run → fail. Step 3: implement. Step 4: all checks pass.
- [ ] Step 5: Commit `Add process list, live logcat and a root shell session to the core`.

### Task 10: Developer panel, toolbar buttons, drag-and-drop install, Apps tab

**Files:** Create `crates/aemu-app/src/panels/{mod.rs,apps.rs}`, `crates/aemu-app/src/pickers.rs`. Modify `crates/aemu-app/Cargo.toml` (`rfd = { workspace = true }`), `Cargo.toml` (`rfd = "0.18"`), `crates/aemu-app/src/{main.rs,toolbar.rs,device_window.rs,view_state.rs,app.rs}`, `README.md`, `CHANGELOG.md`.

**Interfaces:**
- Consumes: `Command::Tool`, `Event::Tool`, `ToolCommand`, `ToolUpdate`, `PackageInfo`, `DeviceKind` (Task 7); `WindowEvent` (Task 3); `widgets::{Message, banner, truncate, muted}`.
- Produces:
  - `toolbar.rs`: `Tool::InstallApk` (tooltip "Install APK (or drop an .apk on the screen)", group 3) and `Tool::Tools` (tooltip "Developer tools", group 4); `ToolAction::PickApks` and `ToolAction::TogglePanel`; icons drawn with the painter (InstallApk: a down arrow into a tray; Tools: a rectangle with a filled right-hand column)
  - `panels/mod.rs`: `pub enum PanelKind { Apps, Logcat, Processes, Files, Shell }` (tab order; labels "Apps", "Logcat", "Processes", "Files", "Shell"); `pub fn panel_availability(kind: PanelKind, device: DeviceKind) -> Result<(), &'static str>` (Shell on Play Store → `Err("The root shell needs a Research device. Play Store devices can't run as root.")`, all else `Ok`); `pub const PANEL_WIDTH: f32 = 440.0`, `PANEL_MIN_WIDTH: f32 = 320.0`; `pub fn window_size_with_panel(current: Vec2, opening: bool, monitor: Option<Vec2>) -> Vec2` (± `PANEL_WIDTH`, capped at 90 % of the monitor width, never below the current minimum); `pub struct Tools { pub panel: Option<PanelKind>, pub notice: Option<Message>, pub notice_at: f64, pub apps: AppsView }` (later tasks add `logcat`, `processes`, `files`, `shell`) with `pub fn apply(&mut self, update: ToolUpdate, now: f64)` (Failed → error notice that stays until dismissed; Saved/Installed/Done → info notice, hidden after 6 s; Installed also marks the apps list stale) and `pub fn ui(&mut self, ui: &mut Ui, id: &str, device: DeviceKind, now: f64, out: &mut Vec<Command>, pick: &mut Option<Pick>)`
  - `pub enum DropPlan { Install(Vec<PathBuf>), Push(Vec<PathBuf>) }`; `pub fn plan_drop(paths: Vec<PathBuf>, files_tab_showing: bool) -> (Option<DropPlan>, Option<&'static str>)` (Files tab showing → `Push(all)`; else `.apk` (case-insensitive) → `Install`; anything else → the message "Only .apk files can be installed. To copy other files, open Files and drop them there.")
  - `panels/apps.rs`: `pub struct AppsView { pub apps: Vec<PackageInfo>, pub include_system: bool, pub filter: String, pub loaded: bool, pub stale: bool }`; `pub fn visible(&self) -> Vec<&PackageInfo>` (case-insensitive substring on package). Row = package (truncated to 80 chars) with buttons Launch, Stop, Restart, and a "⋯" menu with Export APK and Export data (Play Store hover text: "Works only for debuggable apps on Play Store devices"). Header: filter field, "Show system apps" checkbox, Refresh. Opening the tab while not `loaded` (or `stale`) sends `ListApps`
  - `pickers.rs`: `pub enum Pick { Apks, Push { remote_dir: String } }`; `pub fn run_pick(pick: &Pick) -> Vec<PathBuf>` (rfd `FileDialog`: `.apk` filter + `pick_files` for `Apks`; `pick_files` for `Push`). It is called in `DeviceWindow::show` after the window lock is released. Not unit-tested (native dialog); covered by the manual check in Task 14
  - `WindowState` gains `tools: Tools`, `pending_pick: Option<Pick>`, `drop_hover: bool`. `DeviceWindow::apply_tool(&self, update: ToolUpdate)`. `DeviceWindow::open_panel(&self, kind: PanelKind)` (also used by tests). The panel is drawn as `Panel::right("dev-panel")`, declared after the toolbar panel (so it sits left of the toolbar), resizable, `default_size(PANEL_WIDTH)`, `min_size(PANEL_MIN_WIDTH)`, only while `tools.panel.is_some()` and the device runs. The tab row uses `selectable_label`s; a disabled tab shows its reason on hover
  - Drag and drop in `draw`: `ctx.input(|i| i.raw.hovered_files.is_empty())` drives the overlay text ("Drop to install" / "Drop to copy to <dir>"); `i.raw.dropped_files` paths → `plan_drop` → `ToolCommand::InstallApk` per file, or one `Push`; a message from `plan_drop` → error notice
  - `WindowEvent::Tool(String, ToolUpdate)`. `hand_off_window_events` returns `(Vec<ViewportId>, Vec<ToolUpdate>)`: the second part holds updates for windows that aren't open, which `App::sync_windows` turns into library banners (`Failed` → `Message::error`, `Saved` → "<what> saved to <path>", `Installed` → "Installed <file>", others dropped)
  - When a window closes, the app sends `Command::Tool { id, cmd: ToolCommand::CloseAll }` next to `CloseStream`

- [ ] Step 1: Write failing tests. `toolbar_buttons_have_tooltips` (now `TOOLBAR.len() == 14`). `install_and_tools_buttons_map_to_their_actions` (`InstallApk` → `PickApks`, `Tools` → `TogglePanel`; both `needs_running`). `panel_availability_by_kind` (Shell on PlayStore is `Err` containing "Research device"; every kind on Research is `Ok`; Logcat/Files/Apps/Processes on PlayStore are `Ok`). `drop_plan_cases` (`[a.apk, B.APK]`, closed → `Install` of both, no message; `[a.apk, b.txt]` → `Install([a.apk])` plus the message; `[b.txt]` → `None` plus the message; Files showing → `Push(all)` with no message). `panel_widens_window_and_stays_on_monitor` (`(444,800)` opening → `(884,800)`; monitor `(800,900)` → width `720`; closing `(884,800)` → `(444,800)`). `apps_view_filters` (fixture apps; filter `"NOTES"` → 1). `opening_the_apps_panel_lists_apps_once` (running window, `open_panel(Apps)`; two `pass`es → exactly one `Command::Tool { cmd: ToolCommand::ListApps { include_system: false }, .. }`). `dropping_an_apk_on_the_screen_installs_it` (a `pass_raw` helper with `RawInput::dropped_files = [DroppedFile { path: Some("x.apk") .. }]` → `ToolCommand::InstallApk("x.apk")`). `tool_updates_without_a_window_become_banners` (`hand_off_window_events` with no windows and `Tool("d", Failed(e))` → returned updates contain it; `App` logic tested through a pure `fn banner_for(update: &ToolUpdate) -> Option<Message>` with Failed → error and Logcat → `None`). `a_failed_tool_update_shows_a_notice_until_dismissed` (`Tools::apply(Failed, 0.0)` → `notice` is an error; still there at `now = 100`; an info notice is gone after 6 s).
- [ ] Step 2: run → fail. Step 3: implement. Step 4: all checks pass, plus `cargo deny check` (rfd's licenses).
- [ ] Step 5: README "How to": **Install an app** (drop `.apk` files on the screen, or click Install APK; only `.apk`, no split bundles) and **Developer tools** (the toolbar button opens a side panel with one tab at a time; tabs unavailable on Play Store devices show why) plus **Apps** (filter, show system apps, launch, stop, restart, export APK and data, and where exports go: `Downloads/AndroidEmulator`). Configuration section: the exports folder. CHANGELOG: "Developer tools panel with Apps tab; install APKs by drag and drop or from the toolbar; export APKs and app data." Commit `Add the developer panel, APK install by drop or picker, and the Apps tab`.

### Task 11: Logcat tab

**Files:** Create `crates/aemu-app/src/panels/logcat.rs`. Modify `crates/aemu-app/src/panels/mod.rs`, `README.md`, `CHANGELOG.md`.

**Interfaces:**
- Consumes: `LogLine`, `LogLevel`, `format_threadtime`, `ToolCommand::{StartLogcat, StopLogcat, SaveLog}`, `ToolUpdate::{Logcat, LogcatEnded}`.
- Produces:
  - `pub const LOG_MAX_LINES: usize = 20_000`
  - `pub struct LogFilter { pub min_level: LogLevel, pub package: String, pub tag: String, pub text: String }` (`Default`: `Verbose` and empty strings); `fn matches(&self, l: &LogLine) -> bool`: level ≥ `min_level`; `package` empty, or `process` equal to it or starting with `package + ":"`; `tag` empty or a case-insensitive substring of the tag; `text` empty or a case-insensitive substring of the message or tag
  - `pub struct LogBuffer` with `push(&mut self, lines: Vec<LogLine>)` (both the live and the held queue keep the newest `LOG_MAX_LINES`, counting dropped lines in `dropped: u64`), `set_paused(&mut self, paused: bool)` (resuming appends the held lines), `paused(&self) -> bool`, `len(&self) -> usize`, `filtered(&mut self, f: &LogFilter) -> &[usize]` (indices into the live queue, cached until the next push or filter change), `export_text(&self, f: &LogFilter) -> String` (matching lines via `format_threadtime`, `\n`-joined, trailing `\n`), `clear(&mut self)`
  - `pub struct LogcatView { pub buffer: LogBuffer, pub filter: LogFilter, pub running: bool, pub ended: bool }`. UI: a toolbar row (level `ComboBox` V/D/I/W/E/F, package / tag / text fields, Pause/Resume, Clear, Save), then a `ScrollArea::vertical().stick_to_bottom(true).show_rows` over `filtered`, monospace, one `Label` per line (E/F in the danger colour, W in the warning colour). If `ended` while the device runs: "Logcat stopped." plus a Restart button. Opening the tab when not `running` sends `StartLogcat`. Save sends `SaveLog(export_text)`. While paused, the header shows "Paused · N new lines"

- [ ] Step 1: Write failing tests. `filter_by_level_package_tag_and_text` (fixture lines with `process` set as the core does: `min_level: Warn` → 3 lines; package `com.example.notes` matches `com.example.notes:sync` and not `com.example.notesapp`; tag `notes` → 2; text `sigabrt` → 1). `buffer_keeps_the_newest_lines_while_paused` (push 25 000 → `len() == 20_000`, the first kept line is #5 000, `dropped == 5_000`; pause, push 3 → `filtered` unchanged; resume → `len() == 20_000` and the last line is the newest). `filtered_cache_follows_pushes` (push 2, `filtered` len 2; push 1 → 3). `export_text_round_trips` (the `NotesApp` fixture lines → identical text). `opening_logcat_starts_the_stream_once` (window test: `open_panel(Logcat)`, two passes → one `StartLogcat`).
- [ ] Step 2: run → fail. Step 3: implement. Step 4: all checks pass.
- [ ] Step 5: README how-to **Logcat** (level, package, tag and text filters; pause keeps collecting; Save writes the filtered lines to `Downloads/AndroidEmulator`; the newest 20 000 lines are kept). CHANGELOG line. Commit `Add the Logcat tab with filters, pause and save`.

### Task 12: Processes and Files tabs

**Files:** Create `crates/aemu-app/src/panels/{processes.rs,files.rs}`. Modify `crates/aemu-app/src/panels/mod.rs`, `README.md`, `CHANGELOG.md`.

**Interfaces:**
- Consumes: `ProcessInfo`, `FileEntry`, `FileKind`, `DirListing`, `valid_package_name`, `ToolCommand::{ListProcesses, KillProcess, App, ListFiles, Pull, Push}`.
- Produces:
  - `processes.rs`: `pub const PROCESS_REFRESH: f64 = 3.0`; `pub struct ProcessesView { pub list: Vec<ProcessInfo>, pub filter: String, pub sort: ProcSort, pub last_request: Option<f64> }`; `pub enum ProcSort { Pid, Name, User }`; `fn visible(&self) -> Vec<&ProcessInfo>` (case-insensitive filter on name or user, or an exact pid match; sorted); `fn due(&self, now: f64) -> bool` (never requested, or ≥ `PROCESS_REFRESH` ago; only while the tab is showing). The table has columns PID, User, Name and actions "Stop app" (only when `app_package(&name)` is `Some`; sends `App { action: Stop }`) and "Kill" (Research only; on Play Store disabled with `aemu_core::NO_ROOT` as hover text). `pub fn app_package(name: &str) -> Option<&str>` (part before `:` if `valid_package_name`)
  - `files.rs`: `pub struct FilesView { pub path: String, pub listing: Option<DirListing>, pub loading: bool }` with `pub fn start_path(kind: DeviceKind) -> &'static str` (`"/"` Research, `"/sdcard"` Play Store), `pub fn join(dir: &str, name: &str) -> String`, `pub fn parent(path: &str) -> String` (`"/"` stays `"/"`). The UI has a path field (Enter → `ListFiles`), Up and Refresh buttons, a "Push files…" button (sets `Pick::Push { remote_dir }`), and rows with name (`/` suffix for dirs, `→ target` for links), size via `format_bytes`, modified, and per row Open (dirs and links) and Pull. "Showing the first 5000 entries" appears when `truncated`. Play Store note under the header: "No root on Play Store devices: some folders can't be read."
  - `Tools::apply` routes `Processes` and `Files` (a `Files` update for another path than the one on show is ignored)

- [ ] Step 1: Write failing tests. `processes_filter_sort_and_refresh` (fixture: filter `"u0_a190"` → 2; `"4021"` → 1; `sort Name` puts `adbd` first; `due(0.0)` with no request is true; after a request at 10.0, `due(12.0)` is false and `due(13.0)` is true). `app_package_of_process_names` (`"com.example.notes:sync"` → `Some("com.example.notes")`; `"system_server"` → `None`; `"zygote64"` → `None`). `paths_join_and_parent` (`join("/", "sdcard")` = `"/sdcard"`, `join("/sdcard", "My Documents")` = `"/sdcard/My Documents"`, `parent("/sdcard/a")` = `"/sdcard"`, `parent("/sdcard")` = `"/"`, `parent("/")` = `"/"`). `start_path_by_kind`. `stale_listing_is_ignored` (path `/sdcard`; `apply(Files { path: "/data" })` → listing unchanged). `kill_is_disabled_on_play_store` (pure `pub fn kill_availability(kind: DeviceKind) -> Result<(), &'static str>`: PlayStore → `Err(NO_ROOT)`, Research → `Ok`).
- [ ] Step 2: run → fail. Step 3: implement. Step 4: all checks pass.
- [ ] Step 5: README how-tos **Processes** (auto refresh every 3 s while showing, Stop app, Kill on Research devices) and **Files** (browse, pull to `Downloads/AndroidEmulator`, push by button or by dropping files while Files shows; Research devices start at `/` with root, Play Store devices at `/sdcard`). CHANGELOG lines. Commit `Add the Processes and Files tabs`.

### Task 13: Shell tab (root shell on Research devices)

**Files:** Create `crates/aemu-app/src/panels/shell.rs`. Modify `crates/aemu-app/src/panels/mod.rs`, `README.md`, `CHANGELOG.md`.

**Interfaces:**
- Consumes: `ToolCommand::{OpenShell, ShellLine, CloseShell}`, `ToolUpdate::{Shell, ShellEnded}`.
- Produces: `pub const SHELL_MAX_LINES: usize = 2_000`, `SHELL_HISTORY: usize = 100`, `SHELL_INPUT_MAX: usize = 4_096`; `pub struct ShellView { pub output: VecDeque<String>, pub input: String, pub history: Vec<String>, pub history_pos: Option<usize>, pub open: bool, pub ended: bool }` with `fn submit(&mut self) -> Option<String>` (trims trailing whitespace; empty → `None`; echoes `"# <line>"` into output; adds the line to history unless it repeats the last entry; clears the input), `fn push_output(&mut self, lines: Vec<String>)` (keeps the newest `SHELL_MAX_LINES`), and `fn history_up(&mut self)` / `fn history_down(&mut self)`. UI: a monospace output `ScrollArea` with `stick_to_bottom`, a single-line `TextEdit` with `char_limit(SHELL_INPUT_MAX)` (Enter submits; ArrowUp/Down walk the history while it has focus), and buttons "Restart shell" (`CloseShell` + `OpenShell`) and "Clear". Hint text: "Root shell. Each line runs in one session; there's no Ctrl-C, so use Restart shell to stop a command that keeps running." Opening the tab when not `open` sends `OpenShell`. While the shell tab has focus, keys never reach the device (the existing `keys_to_device` check covers a focused `TextEdit`).

- [ ] Step 1: Write failing tests. `submit_echoes_and_records_history` (`"ls /data "` → `Some("ls /data")`; output ends `"# ls /data"`; history `["ls /data"]`; submitting the same line again keeps the history length 1; `""` → `None`). `history_walks_up_and_down` (history `[a, b]`: up → input `b`, up → `a`, up → `a`, down → `b`, down → `""`). `output_is_capped` (push 2 500 lines → 2 000, the first kept is #500). `typing_in_the_shell_does_not_reach_the_device` (window test: Research running window, `open_panel(Shell)`; focus the input via `ctx.memory_mut(|m| m.request_focus(..))` with the field's id exposed as `SHELL_INPUT_ID`, then a `Text("x")` event → no `Command::Text` in the output).
- [ ] Step 2: run → fail. Step 3: implement. Step 4: all checks pass.
- [ ] Step 5: README how-to **Root shell** (Research devices; line-based; `cd` persists; Restart shell; Play Store users can use "Use with my tools" for a normal shell). CHANGELOG line. Commit `Add the root shell tab for Research devices`.

### Task 14: Live check, version 0.2.0, docs and screenshots

**Files:** Create `crates/aemu-adb/tests/live_adb.rs`. Modify `VERSION`, `Cargo.toml` (`[workspace.package] version`), `crates/aemu-app/Cargo.toml` (`[package.metadata.packager] version`), `Cargo.lock`, `README.md`, `CHANGELOG.md`, `CLAUDE.md`, `docs/screenshots/` (new images).

**Interfaces:**
- Consumes: everything above; the existing `versions_agree` test in `crates/aemu-app/src/main.rs`.

- [ ] Step 1: Write `#[ignore] live_developer_tools` in `crates/aemu-adb/tests/live_adb.rs`. It reads `AEMU_LIVE_ADB` (adb path), `AEMU_LIVE_ADB_PORT` and `AEMU_LIVE_SERIAL` (a running Research device of the app) and asserts: `ensure_root` → `true`; `list_packages(true)` contains `com.android.settings`; `processes()` contains `system_server`; `list_dir("/sdcard")` is `Ok`; `logcat()` yields at least one line that `parse_threadtime` accepts within 10 s; a `shell_session` answers `id -u` with `0`.
- [ ] Step 2: Live run on macOS, in a scratch data folder (`AEMU_DATA_DIR`) with a Research API 36 device and a Play Store device. Run `cargo test -p aemu-adb --test live_adb -- --ignored` with the env vars set (→ pass). Then by hand in the app: install an APK by drop and by button; launch, stop and restart it; export its APK and data; follow logcat with each filter, pause, save; refresh processes and kill one (Research); browse `/data` (Research) and `/sdcard` (Play Store), pull a file, push a file by drop; run `id` and `cd /data && ls` in the shell. On the Play Store device, check that Shell and Kill are disabled with the reason. Record the results in CLAUDE.md's status paragraph. Save `docs/screenshots/{panel-apps,panel-logcat,panel-files,panel-shell}.png`. If the live run can't be done, say so in the report and leave the README cells with their paths (placeholders).
- [ ] Step 3: Bump to 0.2.0 (minor: new features) in `VERSION`, the workspace version, the packager version and README `**Version:** 0.2.0`. CHANGELOG: rename "Unreleased" to "## 0.2.0 (<date>) — milestone M2", move the M1 entries into the existing "## 0.1.0" section (README already calls M1 "0.1.0"), and leave a new empty "## Unreleased". README "What's new": a 0.2.0 section listing the M2 features and the M1 fixes, with older versions linked to CHANGELOG. Screenshot grid: add a row (two cells per row) for Apps, Logcat, Files and Shell, each with a caption. CLAUDE.md: status (M2 done, live run result), layout (`aemu-core` `tools/`, `aemu-app` `panels/`, `pickers.rs`), the version line.
- [ ] Step 4: `cargo test --workspace` (`versions_agree` passes at 0.2.0), clippy, fmt, `cargo deny check` → pass. `cd crates/aemu-app && cargo packager --release --formats app` → builds.
- [ ] Step 5: Commit `Release 0.2.0: developer tools (M2)`.

---

## Later milestones

M3a (traffic and certificates, completes v1.0) gets its own plan after M2 lands. It builds on `Target`/`rooted` from Task 7 for certificate injection and on the developer panel for the traffic list.
