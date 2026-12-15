# Owner Feedback (first hands-on test) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Act on the owner's feedback from testing M1: speed, trackpad scrolling, rotation that keeps the window size, a screen-off state, a reorganised toolbar with a bottom navigation bar and keyboard shortcuts for every button, and library fixes (tools link feedback, shortcuts list, no Medium Phone, disk use always shown).

**Architecture:** Same crates as M1. Input gains a wheel event (gRPC `injectWheel`) and touch-move coalescing in the core's ordered input task. The core polls each running device's screen state over the private adb and reports changes. The app's toolbar becomes a table with groups and shortcuts that also drives a shortcuts window.

**Tech Stack:** As M1 (Rust 2024, eframe/egui 0.38, tokio, tonic). No new crates.

**Spec:** `docs/superpowers/specs/2026-12-14-androidemulator-design.md` (§2 principles, §6 M1). The owner's feedback (2026-12-15) is binding where it is specific; it is quoted per task.

**Runs on branch `m2-developer-tools` between M2 Task 4 and M2 Task 5.** M2 Task 10's two new toolbar buttons (Install APK, Developer tools) go into this plan's top group, under Library.

## Decisions

- **Shortcuts** use ⌘ on macOS and Ctrl on Windows (egui `Modifiers::COMMAND`); they never reach the device as typing. Table (also shown in the Shortcuts window and in each button's tooltip): Power ⌘P · Volume up ⌘↑ · Volume down ⌘↓ · Rotate ⌘R · Back ⌘⌫ · Home ⌘⇧H · Recents ⌘O · Screenshot ⌘S · Record / stop recording ⌘⇧R · Snapshots ⌘⇧S · Android settings ⌘⇧A · Library ⌘L · Shortcuts ⌘/ (the last two work in every window).
- **Toolbar (right side), owner's order bottom-up:** Power at the very bottom; Android settings above it; gap; Snapshots; gap; Screenshot, Record; gap; Rotate. This stack sits at the bottom of the toolbar. Library stays alone at the top (the owner didn't mention it; it is the way back to the main window). Volume up/down have no buttons, only shortcuts.
- **Bottom bar:** a new 40 pt bar under the screen with Back, Home, Recents centred (Android's order), same icons as before.
- **Rotation keeps the window size:** the window is never resized on rotate; the rotated screen is letterboxed in the same area and the stream is re-requested at the fitted size.
- **Screen off:** pressing Power turns the screen off as on a real phone; the device keeps running. The core polls `dumpsys power` (`mWakefulness=`) over the private adb every 2 s while a device is Running and emits `Event::ScreenOn { id, on }` on change. The window shows an overlay "Screen off" with "Click to wake it, or press ⌘P." (a click sends Power); the library card shows "Running · Screen off".
- **Speed:** dependencies are compiled optimised in dev builds (`[profile.dev.package."*"] opt-level = 3`, own crates `opt-level = 1`); consecutive queued touch moves are coalesced to the newest one (press and release are never dropped or reordered); README tells testers to use `cargo run --release`.
- **"Use with my tools"** shows a small popup with the copied line, a one-sentence how-to ("Paste it in a terminal, then adb, Frida and other tools see this app's devices.") and a Copy again button, so the click visibly does something.
- **Medium Phone** is removed from the profiles (Pixel 9 covers it); Medium Tablet stays. Existing devices made from it keep working (profiles are only used at creation).
- **Disk use** is always shown on device cards; the "Show/Hide disk use" menu item and its setting go away (an old settings file with the key still loads).

## Global Constraints

- Platform code only in `aemu-platform`; the UI never blocks on I/O (commands and events, as in M1).
- adb is our downloaded binary with `-P <adb_port>`; device output is untrusted (lossy UTF-8, size-limited).
- No new crates. No `unwrap`/`expect` on external data. Unix-only fakes are `#[cfg(unix)]`.
- Before every commit: `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`. Commands prefixed with `PATH="/opt/homebrew/opt/rustup/bin:/opt/homebrew/bin:$PATH"`.
- User-visible changes get a line under "Unreleased" in CHANGELOG.md and README updates in the same task. No AI attribution. Stage only touched files.

## Review Focus

1. **Shortcut keys leaking to the device** (⌘S typing "s" into an Android text field): every shortcut is consumed. → Task 3 `shortcuts_never_reach_the_device`.
2. **Touch coalescing reordering a press/release** (a tap becomes a drag or is lost): → Task 1 `coalescing_keeps_press_and_release`.
3. **Screen-state polling on a device whose adb isn't ready** (just booted, adbd restarting): no error banner, no spam; it retries quietly. → Task 4 `screen_poll_failures_are_quiet`.
4. **Trackpad momentum flooding the emulator** (hundreds of tiny scroll deltas): deltas are accumulated and sent at most every 16 ms. → Task 2 `wheel_deltas_are_accumulated`.
5. **Rotation in a narrow window** (portrait window, landscape screen): letterboxed, touch mapping still exact. → Task 3 `rotated_screen_letterboxes_without_resizing`.

---

### Task 1: Speed: optimised dev dependencies, touch-move coalescing

**Files:** Modify `Cargo.toml` (profiles), `crates/aemu-core/src/supervisor.rs` (`input_task`), `crates/aemu-core/tests/core.rs`, `README.md` (Development: use `--release` when testing by hand), `CHANGELOG.md`.

**Interfaces:**
- `input_task`: after receiving an `Input::Touch { pressed: true, .. }` that is a move (the previous touch was also pressed), drain every immediately available input with `try_recv`; while the next items are pressed touches, keep only the newest; any other input (release, key, text, rotate) is sent in order after it. Releases and the first press are never dropped.
- `Cargo.toml`: `[profile.dev] opt-level = 1` and `[profile.dev.package."*"] opt-level = 3`.

- [ ] Step 1: Failing tests in `tests/core.rs` with the fake gRPC server recording touches: `coalescing_keeps_press_and_release` (queue press, 200 moves, release quickly → the fake sees the press first, the release last, the last move's coordinates right before the release, and fewer than 200 touches in total); `a_tap_is_never_coalesced` (press + release → exactly 2 touches).
- [ ] Step 2: run → fail. Step 3: implement. Step 4: all checks pass; note in the report how long `cargo build -p aemu-app` takes before/after the profile change.
- [ ] Step 5: CHANGELOG "Smoother touch input; faster development builds." Commit `Coalesce queued touch moves and optimise dependencies in dev builds`.

### Task 2: Trackpad and mouse-wheel scrolling

**Files:** Modify `crates/aemu-emulator/src/grpc.rs`, `crates/aemu-testkit/src/fake_grpc.rs`, `crates/aemu-core/src/{commands.rs,supervisor.rs,lib.rs}`, `crates/aemu-app/src/device_window.rs`, tests, `README.md`, `CHANGELOG.md`.

**Interfaces:**
- `EmulatorClient::send_wheel(&self, dx: i32, dy: i32) -> Result<(), EmuError>`: one `injectWheel` client stream with one `WheelEvent { dx, dy, display: 0 }` (120 = one notch; positive dy = content moves down, i.e. scroll up, per the proto comment — check it and map egui's sign accordingly).
- `Command::Scroll { id: String, dx: i32, dy: i32 }`; `Input::Wheel { dx, dy }` through the same ordered `input_task`.
- App: while the pointer is over the screen, `i.smooth_scroll_delta` (points) is accumulated; every ≥ 16 ms a non-zero total becomes one `Command::Scroll` with `dx/dy = round(points * 4)` capped at ±1200 per event. `pub fn wheel_units(points: Vec2) -> (i32, i32)` is the pure mapping.
- FakeGrpc records wheel events.

- [ ] Step 1: Failing tests: `send_wheel_reaches_the_server` (grpc test); `scroll_command_becomes_a_wheel_event` (core); `wheel_deltas_are_accumulated` (app pure test: 10 deltas of 0.5 pt inside 16 ms → one command with the sum; `wheel_units` caps at ±1200 and keeps sign).
- [ ] Step 2–4: fail, implement, all checks pass.
- [ ] Step 5: README: two-finger scroll and the mouse wheel scroll the device. CHANGELOG line. Commit `Scroll the device with the trackpad or mouse wheel`.

### Task 3: Toolbar, bottom navigation bar, shortcuts, rotation without resize

**Files:** Modify `crates/aemu-app/src/{toolbar.rs,device_window.rs}`, create `crates/aemu-app/src/shortcuts.rs`, `README.md` (toolbar section and a shortcuts table), `CHANGELOG.md`.

**Interfaces:**
- `shortcuts.rs`: `pub struct Shortcut { pub action: ShortcutAction, pub key: egui::Key, pub shift: bool, pub label: &'static str /* "Power" */ }`; `pub enum ShortcutAction { Tool(Tool), VolumeUp, VolumeDown, ShowShortcuts }`; `pub const SHORTCUTS: &[Shortcut]` (the Decisions table, in that order); `pub fn shortcut_text(s: &Shortcut) -> String` (macOS `"⌘⇧R"`, Windows `"Ctrl+Shift+R"`; Backspace shows `⌫` / `Backspace`); `pub fn shortcut_for(tool: Tool) -> Option<&'static Shortcut>`; `pub fn matched(input: &egui::InputState) -> Option<ShortcutAction>` (COMMAND held, exact shift state).
- `toolbar.rs`: `Tool::VolumeUp/VolumeDown` stay as actions but are removed from `TOOLBAR`; `TOOLBAR` lists the right-side buttons with `pub enum Slot { Top, Bottom }` and groups, so Library is `Top` and the rest are `Bottom` in this order top-to-bottom: Rotate | Screenshot, Record | Snapshots | Settings, Power (`|` = gap). `pub const NAV_BAR: &[ToolButton]` = Back, Home, Recents. Tooltips end with the shortcut text in parentheses.
- `device_window.rs`: the right panel draws `Top` buttons from the top and `Bottom` buttons bottom-aligned; a `Panel::bottom("nav")` of 40 pt draws `NAV_BAR` centred. Shortcuts are read in `keyboard_input` before any key reaches the device; a matched shortcut's key event is consumed (`ctx.input_mut(|i| i.consume_key(..))`). `window_size_for` accounts for the bottom bar. On rotation the window is no longer resized: `upload_frame` stops sending `ViewportCommand::InnerSize`; the screen area letterboxes the rotated frame and the stream is reopened at the fitted size (existing resize path).
- The Snapshots shortcut opens the snapshots popup; ⌘/ opens the Shortcuts window (Task 5 adds it; until then the action is ignored).

- [ ] Step 1: Failing tests: `toolbar_order_matches_the_owner_layout` (right-side buttons top-to-bottom, with groups, exactly as Decisions; no volume buttons; `NAV_BAR` = Back, Home, Recents); `every_button_has_a_shortcut` (every tool in `TOOLBAR` and `NAV_BAR`, plus VolumeUp/VolumeDown, has `shortcut_for` / a `SHORTCUTS` entry; no two shortcuts share key+shift); `shortcut_text_per_platform`; `shortcuts_never_reach_the_device` (window test: ⌘S → a `Command::Screenshot` and no `Command::Text`/`Key` for "s"; ⌘↑ → `Key VolumeUp`); `rotated_screen_letterboxes_without_resizing` (window test: a landscape frame in a portrait window → no `InnerSize` viewport command; `map_view_to_device` of the letterboxed rect's centre is the device centre); update `toolbar_buttons_have_tooltips`.
- [ ] Step 2–4: fail, implement, all checks pass.
- [ ] Step 5: README: new toolbar description, bottom bar, rotation, shortcuts table. CHANGELOG lines. Commit `Reorganise the toolbar, add a navigation bar and shortcuts, keep the window size on rotate`.

### Task 4: Screen-off state

**Files:** Modify `crates/aemu-adb/src/lib.rs` (or `ops.rs` if M2 Task 5 is in), `crates/aemu-core/src/{lib.rs,supervisor.rs,state.rs,devices.rs}`, `crates/aemu-app/src/{device_window.rs,library.rs,view_state.rs,model.rs}`, tests, `README.md`, `CHANGELOG.md`.

**Interfaces:**
- `Adb::screen_on(&self, serial: &str) -> Result<bool, AdbError>`: `shell dumpsys power`, finds `mWakefulness=` (Awake → true; Asleep, Dozing, Dreaming → false); missing → error.
- Core: a per-device poll task started when a device becomes Running (spawned and attached), every 2 s, owned by `Live` and aborted on disconnect; emits `Event::ScreenOn { id: String, on: bool }` only on change (first result always). Failures are logged at DEBUG and retried; never an `Event::Error`. `DeviceSummary` gains `screen_on: Option<bool>`.
- App: overlay "Screen off" / "Click to wake it, or press ⌘P." over the screen while `screen_on == Some(false)`; a click sends `Key Power`. Library card state text "Running · Screen off".

- [ ] Step 1: Failing tests: `screen_on_parses_wakefulness` (aemu-adb, fixture lines `  mWakefulness=Asleep` / `=Awake` / `=Dozing`); `screen_state_changes_are_reported_once` (core with scripted adb answering Awake, Awake, Asleep → events on, off only); `screen_poll_failures_are_quiet` (adb exits 1 → no `Event::Error` within 5 s); `screen_off_overlay_and_click_wakes` (window test); `library_shows_screen_off`.
- [ ] Step 2–4: fail, implement, all checks pass.
- [ ] Step 5: README: Power turns the screen off; the window says so. CHANGELOG. Commit `Show when a device's screen is off and wake it with a click`.

### Task 5: Library: tools link feedback, Shortcuts window, Medium Phone, disk use

**Files:** Modify `crates/aemu-app/src/{app.rs,library.rs,view_state.rs,dialogs.rs}`, `crates/aemu-avd/src/profiles.toml` (+ its tests), `crates/aemu-core/src/settings.rs` (drop the disk-use setting, keep loading old files), tests, `README.md`, `CHANGELOG.md`.

**Interfaces:**
- "Use with my tools": first find out why the click seemed to do nothing (log, ensure_adb failure, clipboard in the root viewport) and fix the cause; then show the popup from Decisions anchored to the link, holding the line from `Event::Clipboard` (a failure shows the error instead).
- A "Shortcuts" link beside it opens a small window listing `SHORTCUTS` (label and `shortcut_text`), also on ⌘/ in any window.
- Remove the `medium_phone` profile; device cards always show "Disk use: …"; remove the menu item and the setting field (serde ignores the old key).

- [ ] Step 1: Failing tests: `tools_link_shows_the_copied_line` (view-state: `Event::Clipboard("ADB_SERVER_SOCKET=…")` → a popup model holding the line); `shortcuts_window_lists_every_shortcut`; `profiles_have_no_medium_phone`; `disk_use_is_always_shown` (card text contains "Disk use"); `old_settings_with_disk_flag_still_load`.
- [ ] Step 2–4: fail, implement, all checks pass.
- [ ] Step 5: README (Use with my tools how-to, Shortcuts, profiles list, card description). CHANGELOG. Commit `Show the tools line when copied, list shortcuts, drop Medium Phone, always show disk use`.
