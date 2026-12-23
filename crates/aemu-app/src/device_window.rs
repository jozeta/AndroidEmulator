//! One window per open device: the screen, a narrow toolbar on the right,
//! the developer tools panel beside it when open, mouse/keyboard input and
//! files dropped on the window.
//!
//! Each window is a deferred egui viewport. Its draw callback runs on its
//! own schedule, so everything it needs lives in a [`WindowState`] behind a
//! mutex; the app (root viewport) feeds it the device's summary and new
//! frames, and drops the window once it is closed. Commands are collected
//! while the lock is held and sent after it is released.

use crate::model::{format_bytes, is_active, valid_snapshot_name};
use crate::panels::viewer::save::{self as viewer_save, AfterEdits, DeviceAction, EditSave};
use crate::panels::workspace::{
    self, ClosePrompt, PromptChoice, PromptStep, TabRequest, WorkspaceLink,
};
use crate::panels::{
    self, DEFAULT_PANEL_WIDTH, MAX_PANEL_WIDTH, MIN_PANEL_WIDTH, Tools, drop_commands, plan_drop,
    window_size_with_panel,
};
use crate::pickers::{self, Pick};
use crate::shortcuts::{self, ShortcutAction};
use crate::theme::{self, Palette};
use crate::toolbar::{
    self, BUTTON_SIZE, NAV_BAR, NAV_BAR_HEIGHT, TOOLBAR_WIDTH, Tool, ToolAction, ToolButton,
};
use crate::view_state::{DeviceTraffic, WindowEvent};
use crate::widgets::{muted, primary_button, state_color, truncate};
use aemu_core::{
    Command, DeviceSummary, Event, Frame, KeyPress, RunState, ToolUpdate, map_view_to_device,
};
use egui::{
    Button, CentralPanel, Color32, Context, Id, Modal, Panel, Pos2, Rect, RectAlign, RichText,
    Role, ScrollArea, Sense, TextEdit, TextureHandle, TextureOptions, Ui, Vec2, ViewportBuilder,
    ViewportCommand, ViewportId, WidgetInfo, vec2,
};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// Seconds the window size must stay the same before the stream is
/// re-requested at the new size.
pub const RESIZE_SETTLE: f64 = 0.3;
/// Seconds after a wake click during which more clicks on the "Screen off"
/// overlay are ignored (the screen state catches up within a poll).
const WAKE_COOLDOWN: f64 = 2.5;
/// The panel counts as having its width when the window is at most this many
/// points short of it (the system rounds window sizes).
const PANEL_SLACK: f32 = 1.5;
/// How long the panel's contents take to slide out or in when the window
/// can't animate itself.
const PANEL_SLIDE_SECONDS: f64 = 0.18;
/// How long a native (AppKit) window animation may take before the window is
/// taken to have its final size anyway.
const NATIVE_ANIMATION_LIMIT: f64 = 0.6;
/// How long a window gets to reach the panel's width before it is asked
/// once more, and the panel then shows in whatever room there is.
const PANEL_WAIT: f64 = 1.0;
/// The least room (points) the panel is shown in while the window is
/// narrower than asked.
const PANEL_MIN_ROOM: f32 = 120.0;
/// A window that has not changed width for this long after the panel closed
/// has finished narrowing, whatever its width.
const PANEL_CLOSE_SETTLE: f64 = 0.3;
/// Share of the monitor height the screen gets when a window opens.
const SCREEN_SHARE: f32 = 0.75;
/// Share of the monitor width a window may take.
const MAX_WIDTH_SHARE: f32 = 0.9;
/// Share of the monitor height a turned window may take.
const MAX_HEIGHT_SHARE: f32 = 0.9;
/// Screen height when the monitor size is unknown.
const FALLBACK_SCREEN_HEIGHT: f32 = 900.0;
const MIN_SCREEN_WIDTH: f32 = 160.0;
const NAME_LIMIT: usize = 60;
const NAME_RULE: &str = "Use 1 to 40 letters, digits, - or _";
const WAIT: &str = "Wait until the device has started";

/// The `KeyPress` for a key that doesn't type text (letters and digits
/// arrive as text instead).
pub fn key_for_egui(key: egui::Key) -> Option<KeyPress> {
    use egui::Key as K;
    let name = match key {
        K::Backspace => "Backspace",
        K::Enter => "Enter",
        K::Tab => "Tab",
        K::Escape => "Escape",
        K::Delete => "Delete",
        K::ArrowUp => "ArrowUp",
        K::ArrowDown => "ArrowDown",
        K::ArrowLeft => "ArrowLeft",
        K::ArrowRight => "ArrowRight",
        K::Home => "Home",
        K::End => "End",
        K::PageUp => "PageUp",
        K::PageDown => "PageDown",
        _ => return None,
    };
    Some(KeyPress::Named(name.into()))
}

/// The largest rectangle with `content`'s aspect ratio, centred in `area`
/// (letterboxed).
pub fn fit_rect(area: Rect, content: (u32, u32)) -> Rect {
    let (cw, ch) = (content.0.max(1) as f32, content.1.max(1) as f32);
    let scale = (area.width() / cw).min(area.height() / ch).max(0.0);
    Rect::from_center_size(area.center(), vec2(cw * scale, ch * scale))
}

/// Window inner size for a display of `display` pixels (in its current
/// orientation): the screen at 75% of the monitor height, not wider than 90%
/// of the monitor, plus the toolbar and the navigation bar.
pub fn window_size_for(display: (u32, u32), monitor: Option<Vec2>) -> Vec2 {
    let aspect = display.0.max(1) as f32 / display.1.max(1) as f32;
    let (mut h, max_w) = match monitor {
        Some(m) if m.x > 0.0 && m.y > 0.0 => (m.y * SCREEN_SHARE, m.x * MAX_WIDTH_SHARE),
        _ => (FALLBACK_SCREEN_HEIGHT, f32::INFINITY),
    };
    let mut w = h * aspect;
    if w + TOOLBAR_WIDTH > max_w {
        w = (max_w - TOOLBAR_WIDTH).max(MIN_SCREEN_WIDTH);
        h = w / aspect;
    }
    // Never lower than the toolbar: a taller screen rather than bars.
    let least = toolbar::min_toolbar_height() - NAV_BAR_HEIGHT;
    if h < least {
        h = least;
        w = h * aspect;
    }
    vec2(
        w.max(MIN_SCREEN_WIDTH).round() + TOOLBAR_WIDTH,
        (h.round() + NAV_BAR_HEIGHT).max(toolbar::min_toolbar_height()),
    )
}

/// Window inner size for a device screen of `screen` points plus `chrome`
/// (the bars around it): if it doesn't fit 90% of the monitor, the screen
/// shrinks just enough, keeping its aspect. A screen too low for the
/// toolbar (a landscape phone on a small monitor) grows to its height, so
/// there are never bars beside it.
pub fn fit_window(screen: Vec2, chrome: Vec2, monitor: Option<Vec2>) -> Vec2 {
    let least = toolbar::min_toolbar_height();
    let mut scale = 1.0f32;
    if let Some(m) = monitor.filter(|m| m.x > 0.0 && m.y > 0.0)
        && screen.x > 0.0
        && screen.y > 0.0
    {
        let room = vec2(m.x * MAX_WIDTH_SHARE, m.y * MAX_HEIGHT_SHARE) - chrome;
        scale = scale.min(room.x / screen.x).min(room.y / screen.y).max(0.0);
    }
    if screen.y > 0.0 && screen.y * scale + chrome.y < least {
        scale = (least - chrome.y) / screen.y;
    }
    let screen = screen * scale;
    vec2(
        (screen.x.round() + chrome.x).max(chrome.x + MIN_SCREEN_WIDTH),
        (screen.y.round() + chrome.y).max(least),
    )
}

/// The display size in pixels with the device turned to `landscape` or not.
pub fn turned_to(resolution: (u32, u32), landscape: bool) -> (u32, u32) {
    if (resolution.0 > resolution.1) == landscape || resolution.0 == resolution.1 {
        resolution
    } else {
        (resolution.1, resolution.0)
    }
}

/// Frame size to stream for an on-screen area of `px` physical pixels:
/// never larger than the display. `None` while the area is empty.
pub fn stream_size(px: Vec2, display: (u32, u32)) -> Option<(u32, u32)> {
    if !(px.x.is_finite() && px.y.is_finite()) || px.x < 1.0 || px.y < 1.0 {
        return None;
    }
    let w = (px.x.round() as u32).clamp(1, display.0.max(1));
    let h = (px.y.round() as u32).clamp(1, display.1.max(1));
    Some((w, h))
}

/// When to (re)open the screen stream: the first size at once, a new size
/// only after it has stayed the same for [`RESIZE_SETTLE`] seconds.
#[derive(Debug, Default)]
pub struct StreamSizer {
    requested: Option<(u32, u32)>,
    candidate: Option<((u32, u32), f64)>,
}

impl StreamSizer {
    /// The wanted size at time `now`; returns the size to open the stream
    /// at, if it must be (re)opened now.
    pub fn update(&mut self, wanted: (u32, u32), now: f64) -> Option<(u32, u32)> {
        if self.requested.is_none() || self.requested == Some(wanted) {
            self.candidate = None;
            let open = self.requested.is_none();
            self.requested = Some(wanted);
            return open.then_some(wanted);
        }
        match self.candidate {
            Some((size, since)) if size == wanted => {
                if now - since >= RESIZE_SETTLE {
                    self.candidate = None;
                    self.requested = Some(wanted);
                    Some(wanted)
                } else {
                    None
                }
            }
            _ => {
                self.candidate = Some((wanted, now));
                None
            }
        }
    }

    /// Asks for `size` now, without waiting for it to settle (the window
    /// turned: the new size is known). True if the stream must be opened.
    pub fn request_now(&mut self, size: (u32, u32)) -> bool {
        self.candidate = None;
        self.requested.replace(size) != Some(size)
    }

    /// A new size is waiting to settle.
    pub fn settling(&self) -> bool {
        self.candidate.is_some()
    }

    /// The stream is gone (the device stopped).
    pub fn reset(&mut self) {
        *self = StreamSizer::default();
    }
}

/// Wheel units one scrolled point is worth (120 units are one notch).
const WHEEL_PER_POINT: f32 = 4.0;
/// Largest wheel value in one event.
const WHEEL_CAP: i32 = 1200;
/// Scroll deltas are collected for this long (seconds) before one event is sent.
const WHEEL_WINDOW: f64 = 0.016;

/// Maps scrolled points (egui: positive y moves the content down, as the
/// emulator's positive `dy` does) to wheel units, capped per event.
pub fn wheel_units(points: Vec2) -> (i32, i32) {
    let unit = |p: f32| ((p * WHEEL_PER_POINT).round() as i32).clamp(-WHEEL_CAP, WHEEL_CAP);
    (unit(points.x), unit(points.y))
}

/// Collects scroll deltas and releases them as one wheel event per window.
/// What a window leaves unsent (a fraction of a unit, or the part above the
/// cap) stays collected, so slow scrolling and bursts lose nothing.
#[derive(Default)]
pub struct WheelAccumulator {
    sum: Vec2,
    since: Option<f64>,
}

impl WheelAccumulator {
    /// Adds this pass's delta; returns the wheel units once the window is over.
    pub fn add(&mut self, delta: Vec2, now: f64) -> Option<(i32, i32)> {
        if delta != Vec2::ZERO {
            self.sum += delta;
            self.since.get_or_insert(now);
        }
        let since = self.since?;
        if now - since < WHEEL_WINDOW {
            return None;
        }
        let units = wheel_units(self.sum);
        // Keep what was not sent (the fraction of a unit and anything above
        // the cap) for the next window.
        self.sum -= vec2(
            units.0 as f32 / WHEEL_PER_POINT,
            units.1 as f32 / WHEEL_PER_POINT,
        );
        self.since = (wheel_units(self.sum) != (0, 0)).then_some(now);
        (units != (0, 0)).then_some(units)
    }

    /// Something is collected and waiting for its window to end.
    pub fn is_pending(&self) -> bool {
        self.since.is_some()
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

/// A touch to send, in device pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Touch {
    pub x: i32,
    pub y: i32,
    pub pressed: bool,
}

impl Touch {
    fn command(self, id: &str) -> Command {
        Command::Touch {
            id: id.to_string(),
            x: self.x,
            y: self.y,
            pressed: self.pressed,
        }
    }
}

/// Turns press, drag and release into touches without repeats.
#[derive(Debug, Default)]
pub struct TouchTracker {
    down: Option<(i32, i32)>,
}

impl TouchTracker {
    pub fn press(&mut self, at: (i32, i32)) -> Touch {
        self.down = Some(at);
        Touch {
            x: at.0,
            y: at.1,
            pressed: true,
        }
    }

    /// The pointer moved while pressed; only a new point is sent.
    pub fn drag(&mut self, at: (i32, i32)) -> Option<Touch> {
        match self.down {
            Some(prev) if prev != at => Some(self.press(at)),
            _ => None,
        }
    }

    /// Releases at the last point, if a touch is down.
    pub fn release(&mut self) -> Option<Touch> {
        self.down.take().map(|(x, y)| Touch {
            x,
            y,
            pressed: false,
        })
    }

    pub fn is_down(&self) -> bool {
        self.down.is_some()
    }
}

/// The buttons of "Stop this device?".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseChoice {
    Stop,
    KeepRunning,
    Cancel,
}

/// What a choice does: the command to send, and whether the window closes.
pub fn close_outcome(choice: CloseChoice, id: &str) -> (Option<Command>, bool) {
    match choice {
        CloseChoice::Stop => (Some(Command::StopDevice(id.to_string())), true),
        CloseChoice::KeepRunning => (None, true),
        CloseChoice::Cancel => (None, false),
    }
}

/// Closing the window asks first only while the device is starting or
/// running; a stopped, failed or stopping device's window just closes.
pub fn close_needs_confirmation(state: &RunState) -> bool {
    is_active(state) && *state != RunState::Stopping
}

/// The centred status shown instead of the screen.
pub fn status_text(state: &RunState) -> Option<&'static str> {
    match state {
        RunState::Starting => Some("Starting…"),
        RunState::Booting => Some("Booting Android…"),
        RunState::Stopping => Some("Stopping…"),
        RunState::Stopped => Some("This device is stopped"),
        RunState::Failed(_) => Some("The device stopped with an error"),
        RunState::Running => None,
    }
}

/// Whether to show "Waiting for the screen…". The emulator sends a frame
/// only when the screen changes, so time without frames means nothing; the
/// window waits only before the first frame of a stream and after the core
/// said the stream ended, until the next frame.
#[derive(Debug, Default)]
pub struct ScreenWait {
    waiting: bool,
}

impl ScreenWait {
    pub fn stream_opened(&mut self) {
        self.waiting = true;
    }

    pub fn stream_ended(&mut self) {
        self.waiting = true;
    }

    pub fn frame(&mut self) {
        self.waiting = false;
    }

    /// The device is not running.
    pub fn reset(&mut self) {
        self.waiting = false;
    }

    pub fn waiting(&self) -> bool {
        self.waiting
    }
}

/// Devices started from the library whose window opens once they run.
#[derive(Debug, Default)]
pub struct PendingOpens {
    /// Device id, and whether it has been seen starting.
    ids: std::collections::BTreeMap<String, bool>,
}

impl PendingOpens {
    pub fn insert(&mut self, id: String) {
        self.ids.insert(id, false);
    }

    /// The devices that are running now (their windows should open). A
    /// device that stopped or failed after starting, or was deleted, is
    /// forgotten.
    pub fn take_ready(&mut self, devices: &[DeviceSummary]) -> Vec<String> {
        let mut ready = vec![];
        self.ids.retain(|id, seen_active| {
            let Some(d) = devices.iter().find(|d| d.id == *id) else {
                return false;
            };
            match d.state {
                RunState::Running => {
                    ready.push(id.clone());
                    false
                }
                // Until the start shows up, the list may still say stopped.
                RunState::Stopped | RunState::Failed(_) => !*seen_active,
                _ => {
                    *seen_active = true;
                    true
                }
            }
        });
        ready
    }
}

/// Where the newest frame of a device comes from (the core's frame store).
pub trait FrameSource {
    /// The newest frame, marking it read.
    fn latest_frame(&self, id: &str) -> Option<Arc<Frame>>;
}

impl FrameSource for aemu_core::FrameStore {
    fn latest_frame(&self, id: &str) -> Option<Arc<Frame>> {
        self.latest(id).map(|(_, frame)| frame)
    }
}

/// Applies the screen and tool events to the open windows in the order they
/// arrived. Reads the frame of every announced device (the frame store's
/// contract: otherwise no further `FrameReady` comes for it), whether or
/// not its window is open. Returns the windows to repaint and the tool
/// updates of devices without an open window.
pub fn hand_off_window_events(
    source: &impl FrameSource,
    events: &mut Vec<WindowEvent>,
    windows: &BTreeMap<String, DeviceWindow>,
) -> (Vec<ViewportId>, Vec<ToolUpdate>) {
    let mut repaint = vec![];
    let mut orphans = vec![];
    for event in std::mem::take(events) {
        match event {
            WindowEvent::Frame(id) => {
                if let Some(frame) = source.latest_frame(&id)
                    && let Some(w) = windows.get(&id)
                {
                    w.push_frame(frame);
                    repaint.push(w.viewport());
                }
            }
            WindowEvent::StreamEnded(id) => {
                if let Some(w) = windows.get(&id) {
                    w.stream_ended();
                    repaint.push(w.viewport());
                }
            }
            WindowEvent::Traffic(event) => {
                for (id, w) in windows.iter().filter(|(_, w)| !w.is_closed()) {
                    w.traffic_event(id, &event);
                    repaint.push(w.viewport());
                }
            }
            WindowEvent::Workspace(event) => {
                for w in windows.values().filter(|w| !w.is_closed()) {
                    w.workspace_event(&event);
                    repaint.push(w.viewport());
                }
            }
            WindowEvent::Scripts(event) => {
                for w in windows.values().filter(|w| !w.is_closed()) {
                    w.scripts_event(&event);
                    repaint.push(w.viewport());
                }
            }
            WindowEvent::Frida(id, update) => {
                if let Some(w) = windows.get(&id).filter(|w| !w.is_closed()) {
                    w.frida_event(update);
                    repaint.push(w.viewport());
                }
            }
            WindowEvent::Tool(id, update) => match windows.get(&id) {
                // A window that is closing is dropped on the app's next pass.
                Some(w) if !w.is_closed() => {
                    w.apply_tool(update);
                    repaint.push(w.viewport());
                }
                _ => orphans.push(update),
            },
        }
    }
    (repaint, orphans)
}

/// Hands the highlight words (one list for every window) to the windows
/// that don't have them yet, and the core's Traffic matches (`traffic`,
/// pulled at most once) to those told they changed or just opened.
/// Returns the windows to repaint.
pub fn hand_off_highlights(
    state: Option<&aemu_core::HighlightsState>,
    windows: &BTreeMap<String, DeviceWindow>,
    traffic: impl Fn() -> Arc<aemu_core::TrafficHighlights>,
) -> Vec<ViewportId> {
    let mut repaint = vec![];
    let mut snap = None;
    for w in windows.values() {
        let mut changed = state.is_some_and(|s| w.set_highlights(s));
        if w.take_highlights_stale() {
            w.set_traffic_highlights(Arc::clone(snap.get_or_insert_with(&traffic)));
            changed = true;
        }
        if changed {
            repaint.push(w.viewport());
        }
    }
    repaint
}

/// The window events, then the highlights ([`hand_off_window_events`],
/// [`hand_off_highlights`]): the windows to repaint and the orphaned tool
/// updates.
pub fn hand_off_events_and_highlights(
    source: &impl FrameSource,
    events: &mut Vec<WindowEvent>,
    windows: &BTreeMap<String, DeviceWindow>,
    highlights: Option<&aemu_core::HighlightsState>,
    traffic: impl Fn() -> Arc<aemu_core::TrafficHighlights>,
) -> (Vec<ViewportId>, Vec<ToolUpdate>) {
    // Events first: a `HighlightsChanged` among them is pulled in this
    // pass, not when some later event wakes the app.
    let (mut repaint, orphans) = hand_off_window_events(source, events, windows);
    repaint.extend(hand_off_highlights(highlights, windows, traffic));
    (repaint, orphans)
}

/// What became of one workbench action: the workbench (its open request)
/// and what it says, the text to copy when the device's window isn't open,
/// and the device window to bring forward when it took the action.
#[derive(PartialEq, Eq)]
pub struct HookHandOff {
    pub request: u64,
    pub note: &'static str,
    pub copy: Option<String>,
    pub focus: Option<ViewportId>,
}

impl std::fmt::Debug for HookHandOff {
    // Lengths only: the copy holds the app's names.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "HookHandOff(request: {}, note: {} bytes, copy: {:?} bytes, focus: {:?})",
            self.request,
            self.note.len(),
            self.copy.as_ref().map(String::len),
            self.focus
        )
    }
}

/// Hands each workbench action (from `WorkbenchWindows::take_actions`) to
/// its device's window; a device whose window isn't open gets nothing, and
/// the template is copied instead.
pub fn hand_off_workbench_actions(
    windows: &BTreeMap<String, DeviceWindow>,
    actions: Vec<(u64, String, crate::workbench::WorkbenchAction)>,
) -> Vec<HookHandOff> {
    use crate::workbench::{TEMPLATE_COPIED_NO_WINDOW, TEMPLATE_SENT, WorkbenchAction};
    actions
        .into_iter()
        .map(|(request, device, action)| match windows.get(&device) {
            Some(w) => {
                w.open_hook_template(action);
                HookHandOff {
                    request,
                    note: TEMPLATE_SENT,
                    copy: None,
                    focus: Some(w.viewport()),
                }
            }
            None => {
                let WorkbenchAction::HookTemplate { text, .. } = action;
                HookHandOff {
                    request,
                    note: TEMPLATE_COPIED_NO_WINDOW,
                    copy: Some(text),
                    focus: None,
                }
            }
        })
        .collect()
}

/// What one device window shows and remembers between passes.
pub struct WindowState {
    device: DeviceSummary,
    /// Technical details of the error that made the device fail.
    failure_details: Option<String>,
    /// A frame read from the core, not uploaded yet, and whether showing it
    /// clears the "Waiting for the screen…" overlay (not if the stream
    /// ended after the frame arrived).
    new_frame: Option<(Arc<Frame>, bool)>,
    /// The last frame taken (from the store or the main window), so the
    /// same one isn't uploaded twice.
    taken: Option<Arc<Frame>>,
    texture: Option<TextureHandle>,
    frame_size: Option<(u32, u32)>,
    wait: ScreenWait,
    sizer: StreamSizer,
    touch: TouchTracker,
    wheel: WheelAccumulator,
    asking_close: bool,
    /// When the screen-off overlay last sent Power (window time).
    wake_sent_at: Option<f64>,
    snapshot_name: String,
    /// The Snapshots shortcut was pressed: toggle the popup when the button
    /// is drawn.
    toggle_snapshots: bool,
    /// ⌘/ was pressed: the app opens the Shortcuts window.
    shortcuts_requested: bool,
    /// Library (⌘L) showed the library window (the app clears its hidden
    /// flag).
    library_shown: bool,
    /// The orientation the window is shaped for (true: landscape). It
    /// follows the frames' shape.
    landscape: bool,
    /// The last turn of the window, to undo it exactly on the way back.
    turned: Option<Turn>,
    /// Points per device pixel, taken at the first turn: both orientations
    /// are sized from it, so turning never drifts or shrinks the phone.
    scale: Option<f32>,
    /// The screen area of the last pass.
    screen_area: Option<Rect>,
    /// Where a press on the blank part of the nav bar began. It becomes a
    /// touch at the screen's bottom edge only once the pointer moves; a click
    /// without movement sends nothing.
    nav_press: Option<Pos2>,
    monitor: Option<Vec2>,
    /// The window should go away; the app drops it on its next pass.
    closed: bool,
    /// The developer tools panel and its tabs.
    tools: Tools,
    /// The last `DeviceTraffic::proxy_seq` taken.
    proxy_seq: u64,
    /// The last `DeviceTraffic::cert_seq` and identity list taken.
    cert_seq: u64,
    identities_seq: u64,
    /// A file picker to show once the window's lock is released.
    pending_pick: Option<Pick>,
    /// A native window animation (the width change in points) to run once
    /// the window's lock is released: it runs a nested event loop, during
    /// which a pass of this window must not find its state locked.
    pending_animation: Option<f64>,
    /// Whether the system can animate this window itself (see
    /// `aemu_platform::window::can_animate`); tests set it.
    native_ok: bool,
    /// The window is sized for the developer panel (it shows while the panel
    /// is open and the device runs).
    panel_shown: bool,
    /// The last widening for the panel, to undo it exactly on closing.
    widened: Option<Turn>,
    /// The width of the screen and the toolbar while the window is sized
    /// for the panel or narrowing after it: whatever is wider is the panel's
    /// room on the right (blank until the window is wide enough for the
    /// panel), so the screen never moves while the window resizes.
    panel_left: Option<f32>,
    /// The panel was drawn in the last pass.
    panel_visible: bool,
    /// The panel's width was asked for (window time) and the size asked for;
    /// cleared when the window has it.
    panel_asked: Option<(f64, Vec2)>,
    /// The window was asked again and still hasn't the full width: the
    /// panel shows in the room there is.
    panel_partial: bool,
    /// The panel's contents are sliding in (the window is already as wide as
    /// it gets); see [`panel_offset`].
    content_slide: Option<ContentSlide>,
    /// The panel is closing: its contents slide out (or the system narrows
    /// the window) before the window gets its closed size.
    closing: Option<Closing>,
    /// How long a slide takes (0: the window jumps to its size at once).
    slide_seconds: f64,
    /// The window's title, to find it among the system's windows.
    title: String,
    /// How far left of its place the panel's contents were drawn in the last
    /// pass (0 when still).
    panel_offset: f32,
    /// After the panel closed: the window's width in the last pass and since
    /// when it has been the same (window time).
    narrowing: Option<(f32, f64)>,
    /// The pointer went down on the notice's close button: no touch until
    /// it is released.
    notice_press: bool,
    /// A panel text field had the keyboard at the end of the last pass.
    text_was_focused: bool,
    /// The panel's width in points: what the window has beyond the screen
    /// and the toolbar. Taken from `shared_width` when the panel opens and
    /// followed while the window is resized.
    panel_width: f32,
    /// The width shared by every window (and saved); `None` in tests.
    shared_width: Option<Arc<AtomicU16>>,
    /// The window is resizable in width (the panel is settled).
    resize_locked: bool,
    /// The width changed (window time) and isn't saved yet.
    panel_dirty: Option<f64>,
    /// A drag of the grip on the panel's edge: where the pointer was and
    /// how wide the panel was when it began.
    grip: Option<(f32, f32)>,
    /// Saves the device's view settings a second after they change, and
    /// at once when the window closes; `None` in tests without a store.
    ui_saver: Option<aemu_core::UiStateSaver>,
    /// Counts the device's unsaved flows now (the close prompt); `None`
    /// in tests that don't set one.
    unsaved_probe: Option<UnsavedProbe>,
    /// The close waits for the workspace's Save, or for the user's choice
    /// about its unsaved flows (`asking_close` is set meanwhile).
    close_prompt: Option<ClosePrompt>,
    /// The workspace's Save of a "Save and close" ended: the close goes on
    /// in the next pass.
    close_after_workspace: bool,
    /// The Save before Close workspace ended clean: the link ends in the
    /// next pass (the window stays).
    unlink_after_save: bool,
    /// The Workspace tab asked for the New workspace dialog for this
    /// device (the app opens it).
    new_workspace_requested: bool,
}

/// Counts a device's unsaved flows, traces and captures now (the core's
/// `UnsavedProbe` in the app).
pub type UnsavedProbe = Arc<dyn Fn(&str) -> Option<aemu_core::UnsavedCounts> + Send + Sync>;

/// The panel's contents sliding in from behind the toolbar.
#[derive(Debug, Clone, Copy)]
struct ContentSlide {
    start: f64,
}

/// The panel is closing.
#[derive(Debug, Clone, Copy)]
struct Closing {
    start: f64,
    /// The system animates the window's narrowing (macOS); else the contents
    /// slide out here.
    native: bool,
    /// The window's size when the panel was open, for the way back.
    open: Vec2,
    /// The closed size.
    target: Vec2,
}

/// A window size change made by a rotation or the panel.
#[derive(Debug, Clone, Copy)]
struct Turn {
    from: Vec2,
    to: Vec2,
}

/// The app's handle to one device window.
pub struct DeviceWindow {
    id: String,
    viewport: ViewportId,
    initial_size: Vec2,
    state: Arc<Mutex<WindowState>>,
    /// Where the window fetches its frames in its own pass (the core's
    /// frame store), so they don't wait for the main window.
    frames: Option<Arc<dyn FrameSource + Send + Sync>>,
}

/// The viewport of device `id`'s window (the core's wake-up for a new frame
/// of `id` repaints it).
pub fn viewport_for(id: &str) -> ViewportId {
    ViewportId::from_hash_of(id)
}

fn lock(state: &Mutex<WindowState>) -> MutexGuard<'_, WindowState> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

impl DeviceWindow {
    pub fn new(device: DeviceSummary, monitor: Option<Vec2>) -> DeviceWindow {
        let id = device.id.clone();
        let initial_size = window_size_for(device.resolution, monitor);
        let landscape = device.resolution.0 > device.resolution.1;
        DeviceWindow {
            viewport: viewport_for(&id),
            id,
            initial_size,
            frames: None,
            state: Arc::new(Mutex::new(WindowState {
                device,
                failure_details: None,
                new_frame: None,
                taken: None,
                texture: None,
                frame_size: None,
                wait: ScreenWait::default(),
                sizer: StreamSizer::default(),
                touch: TouchTracker::default(),
                wheel: WheelAccumulator::default(),
                asking_close: false,
                wake_sent_at: None,
                snapshot_name: String::new(),
                toggle_snapshots: false,
                shortcuts_requested: false,
                library_shown: false,
                landscape,
                turned: None,
                scale: None,
                screen_area: None,
                nav_press: None,
                monitor,
                closed: false,
                tools: Tools::default(),
                proxy_seq: 0,
                cert_seq: 0,
                identities_seq: 0,
                pending_pick: None,
                pending_animation: None,
                native_ok: false,
                panel_shown: false,
                widened: None,
                panel_left: None,
                panel_visible: false,
                panel_asked: None,
                panel_partial: false,
                content_slide: None,
                closing: None,
                slide_seconds: if cfg!(test) { 0.0 } else { PANEL_SLIDE_SECONDS },
                title: String::new(),
                panel_offset: 0.0,
                narrowing: None,
                notice_press: false,
                text_was_focused: false,
                panel_width: DEFAULT_PANEL_WIDTH,
                shared_width: None,
                resize_locked: false,
                panel_dirty: None,
                grip: None,
                ui_saver: None,
                unsaved_probe: None,
                close_prompt: None,
                close_after_workspace: false,
                unlink_after_save: false,
                new_workspace_requested: false,
            })),
        }
    }

    pub fn viewport(&self) -> ViewportId {
        self.viewport
    }

    /// Hands over a frame read from the core's frame store.
    pub fn push_frame(&self, frame: Arc<Frame>) {
        accept_frame(&mut lock(&self.state), frame);
    }

    /// Shares the panel width with the other windows: the panel opens at the
    /// value in `cell` and a width chosen here is stored in it.
    pub fn with_panel_width(self, cell: Arc<AtomicU16>) -> Self {
        {
            let mut st = lock(&self.state);
            st.panel_width = f32::from(aemu_core::clamp_panel_width(cell.load(Ordering::Relaxed)));
            st.shared_width = Some(cell);
        }
        self
    }

    /// Counts the device's unsaved flows with `probe` when the window is
    /// closed (never the last `WorkspaceUnsaved`, which may be stale).
    pub fn with_unsaved_probe(self, probe: UnsavedProbe) -> Self {
        lock(&self.state).unsaved_probe = Some(probe);
        self
    }

    /// The workspace open on the device now; true if the window must
    /// redraw.
    pub fn set_workspace_link(&self, link: Option<WorkspaceLink>) -> bool {
        let mut st = lock(&self.state);
        if st.tools.workspace.link == link {
            return false;
        }
        st.tools.workspace.set_link(link);
        true
    }

    /// The suppressions of the workspace open on the device (M7 F10), as
    /// the app last heard them; true if the window must redraw.
    pub fn set_suppressions(
        &self,
        list: Option<std::sync::Arc<Vec<aemu_core::Suppression>>>,
    ) -> bool {
        lock(&self.state).tools.set_suppressions(list)
    }

    /// A workspace event for the Workspace tab and the close prompt.
    pub fn workspace_event(&self, event: &aemu_core::Event) {
        let mut st = lock(&self.state);
        st.tools.workspace.on_event(event);
        let id = st.device.id.clone();
        if let Some(p) = &mut st.close_prompt {
            match p.on_event(&id, event) {
                PromptStep::Proceed if p.workspace_only => {
                    st.close_prompt = None;
                    st.asking_close = false;
                    st.unlink_after_save = true;
                }
                PromptStep::Proceed => {
                    st.close_prompt = None;
                    st.close_after_workspace = true;
                }
                PromptStep::Stay | PromptStep::Cancelled => {}
            }
        }
    }

    /// Whether the Workspace tab asked for the New workspace dialog for
    /// this device since the last call.
    pub fn take_new_workspace_request(&self) -> bool {
        std::mem::take(&mut lock(&self.state).new_workspace_requested)
    }

    /// The notes' waiting change, as a command to send now (the window
    /// goes away, the app quits).
    pub fn flush_notes(&self) -> Vec<Command> {
        lock(&self.state).tools.workspace.flush_notes()
    }

    /// The lab of the workspace open on the device (M7 F18); true if the
    /// window must redraw.
    pub fn set_lab(&self, view: Option<std::sync::Arc<aemu_core::LabView>>) -> bool {
        lock(&self.state).tools.set_lab(view)
    }

    /// Reads the Frida traces from `source` (the core's trace store).
    pub fn with_traces(
        self,
        source: Arc<dyn crate::panels::traces::TraceSource + Send + Sync>,
    ) -> Self {
        lock(&self.state).tools.traces = Some(crate::panels::traces::SharedTraces(source));
        self
    }

    /// The workbench windows this window's reports asked for, and the
    /// workbench commands they left to send (the app does both).
    pub fn take_workbench(&self) -> (Vec<aemu_core::WorkbenchSource>, Vec<Command>) {
        let mut st = lock(&self.state);
        let (mut opens, commands) = st.tools.apps.take_workbench();
        // The Frida tab's "Open in workbench" of a dumped DEX file.
        opens.extend(st.tools.frida.take_workbench_opens());
        (opens, commands)
    }

    /// The window closes: its reports' summary sessions to close now, and
    /// the opens whose id hasn't come yet (for `WorkbenchWindows`' orphans).
    pub fn abandon_workbench(&self) -> (Vec<Command>, Vec<u64>) {
        lock(&self.state).tools.apps.abandon_workbench()
    }

    /// A workbench answer no workbench window took: one of this window's
    /// reports may own it; given back when none does.
    pub fn workbench_update(
        &self,
        id: aemu_core::WorkbenchId,
        request: u64,
        update: aemu_core::WorkbenchUpdate,
    ) -> Result<(), aemu_core::WorkbenchUpdate> {
        lock(&self.state)
            .tools
            .apps
            .workbench_update(id, request, update)
    }

    /// The apps with a workbench session open on this device (for the
    /// trace view's JNI rows); whether that changed.
    pub fn set_workbench_apps(&self, apps: Vec<String>) -> bool {
        lock(&self.state)
            .tools
            .frida
            .traces
            .set_workbench_apps(apps)
    }

    /// The trace view's "Open in workbench" clicks, for the app to send to
    /// the app's workbench window.
    pub fn take_native_jumps(&self) -> Vec<crate::panels::traces::NativeJump> {
        lock(&self.state).tools.frida.traces.take_jumps()
    }

    /// A hook template from a workbench of this device's app: the Frida tab
    /// opens with it as a new unsaved script in the Scripts editor (a
    /// native hook keeps its library's ABI for the mismatch note).
    pub fn open_hook_template(&self, action: crate::workbench::WorkbenchAction) {
        let mut st = lock(&self.state);
        match action {
            crate::workbench::WorkbenchAction::HookTemplate {
                name_hint,
                text,
                abi,
            } => st.tools.frida.open_hook_template(name_hint, text, abi),
        }
        st.tools.open(crate::panels::PanelKind::Frida);
    }

    /// The script store's answers (a list, a script's text, a new name):
    /// the Frida tab's Scripts takes what is its own.
    pub fn scripts_event(&self, event: &Event) {
        lock(&self.state).tools.frida.scripts.on_event(event);
    }

    /// Reads custom script runs' output from `source` (the core's).
    pub fn with_output(
        self,
        source: Arc<dyn crate::panels::traces::OutputSource + Send + Sync>,
    ) -> Self {
        lock(&self.state).tools.output = Some(crate::panels::traces::SharedOutput(source));
        self
    }

    /// Reads class listings and watched calls from `source` (the core's).
    pub fn with_inspect(
        self,
        source: Arc<dyn crate::panels::watch::InspectSource + Send + Sync>,
    ) -> Self {
        lock(&self.state).tools.inspect = Some(crate::panels::watch::SharedInspect(source));
        self
    }

    /// What the core said about Frida on this device. An inspection run's
    /// news is pulled at once (the core drops a watch's calls when its run
    /// ends, so the view keeps what it pulled).
    pub fn frida_event(&self, update: crate::view_state::FridaUpdate) {
        let mut st = lock(&self.state);
        match update {
            crate::view_state::FridaUpdate::View(view) => st.tools.frida.on_view(view),
            crate::view_state::FridaUpdate::Run(run, update) => {
                let inspect = matches!(update, aemu_core::RunUpdate::Inspect(_));
                let memory = matches!(
                    update,
                    aemu_core::RunUpdate::Inspect(aemu_core::InspectUpdate::Memory { .. })
                );
                let keystore = matches!(
                    update,
                    aemu_core::RunUpdate::Inspect(aemu_core::InspectUpdate::Keystore { .. })
                );
                st.tools.frida.on_run(run, update);
                if inspect && let Some(source) = st.tools.inspect.clone() {
                    st.tools.frida.pull_inspect(&self.id, &*source.0);
                    // A memory search's hits go to its window (memory only).
                    if memory {
                        let result = source.0.memory_hits(&self.id, run);
                        st.tools.memsearch.result_ready(run, result);
                    }
                    // A keystore read's result goes to the app's detail
                    // view (memory only).
                    if keystore {
                        let result = source.0.keystore(&self.id, run);
                        st.tools.apps.keystore_ready(run, result);
                    }
                }
            }
        }
    }

    /// The Frida download's progress and how many Frida installs ended;
    /// true if the window must redraw.
    pub fn set_frida_install(&self, progress: Option<(u64, u64)>, ended: u64) -> bool {
        lock(&self.state).tools.frida.set_install(progress, ended)
    }

    /// Fetches frames from `source` in the window's own passes.
    pub fn with_frames(mut self, source: Arc<dyn FrameSource + Send + Sync>) -> Self {
        self.frames = Some(source);
        self
    }

    /// The device's latest summary and failure details; true if the window
    /// must redraw.
    pub fn update_device(&self, device: &DeviceSummary, failure: Option<&String>) -> bool {
        let mut st = lock(&self.state);
        let failure = failure.cloned();
        if st.device == *device && st.failure_details == failure {
            return false;
        }
        st.device = device.clone();
        st.failure_details = failure;
        true
    }

    /// Whether Library (⌘L) showed the library since the last call.
    pub fn take_library_shown(&self) -> bool {
        std::mem::take(&mut lock(&self.state).library_shown)
    }

    /// Whether ⌘/ was pressed since the last call.
    pub fn take_shortcuts_request(&self) -> bool {
        std::mem::take(&mut lock(&self.state).shortcuts_requested)
    }

    pub fn is_closed(&self) -> bool {
        lock(&self.state).closed
    }

    /// The name of the file the viewer has unsaved edits of.
    #[cfg(test)]
    pub fn unsaved_edit(&self) -> Option<String> {
        lock(&self.state).tools.unsaved_edit()
    }

    /// The device's name and the full path of the file the viewer has
    /// unsaved edits of (the quit prompt names both).
    pub fn unsaved_edit_at(&self) -> Option<(String, String)> {
        let st = lock(&self.state);
        st.tools.unsaved_edit()?;
        let path = st.tools.files.viewer.as_ref()?.path().to_owned();
        Some((st.device.display_name.clone(), path))
    }

    /// The device's name and the full path of the database the viewer is
    /// saving or restoring now (the quit waits for it).
    pub fn db_write_at(&self) -> Option<(String, String)> {
        let st = lock(&self.state);
        let v = st.tools.files.viewer.as_ref()?;
        v.db_writing()
            .then(|| (st.device.display_name.clone(), v.path().to_owned()))
    }

    /// The library's Stop, Restart or Delete of this device (`cmd`) while
    /// the viewer has unsaved edits: the window asks first (Save, Discard,
    /// Cancel) and sends `cmd` after. Returns whether it was held.
    pub fn hold_for_edits(&self, cmd: &Command) -> bool {
        let Some((id, action)) = DeviceAction::of(cmd) else {
            return false;
        };
        if id != self.id {
            return false;
        }
        lock(&self.state)
            .tools
            .files
            .ask_edits(AfterEdits::Device(action))
    }

    /// The quit's "Save" of `path`, the file its prompt named on this
    /// window's device: the commands to send. `None` when the open file
    /// with edits is no longer `path`: nothing is written then.
    pub fn save_edit_now(&self, path: &str) -> Option<Vec<Command>> {
        let mut out = vec![];
        let mut st = lock(&self.state);
        let files = &mut st.tools.files;
        let named = |p: &str| p == path;
        if files.unsaved_edit().is_none()
            || !files.viewer.as_ref().is_some_and(|v| named(v.path()))
            || files.edits_prompt.as_ref().is_some_and(|p| !named(&p.path))
        {
            return None;
        }
        // A prompt already asking (a close or Stop waiting) is saved too.
        if files.edits_prompt.is_some() || files.ask_edits(AfterEdits::Nothing) {
            files.edits_choice(&self.id, PromptChoice::Save, &mut out);
        }
        Some(out)
    }

    /// How the viewer's edits stand (the quit waits for a save).
    pub fn edit_save(&self) -> EditSave {
        lock(&self.state)
            .tools
            .files
            .viewer
            .as_ref()
            .map_or(EditSave::Clean, crate::panels::viewer::Viewer::edit_save)
    }

    /// Restores the device's saved view settings from `store` and saves
    /// them there as they change.
    pub fn with_ui_store(self, store: aemu_core::UiStateStore) -> Self {
        {
            let mut st = lock(&self.state);
            let (mut saver, saved) = aemu_core::UiStateSaver::open(store, &self.id);
            let kind = st.device.kind;
            st.tools.restore_ui(&saved, kind);
            // Restored is the starting point: only later changes are saved.
            saver.start(&st.tools.ui_state());
            st.ui_saver = Some(saver);
        }
        self
    }

    /// Writes a waiting change of the view settings now (the window goes
    /// away, the app quits).
    pub fn flush_ui_state(&self) {
        flush_ui(&mut lock(&self.state));
    }

    /// Drops the view settings' saver without writing (the device was
    /// deleted).
    pub fn discard_ui_state(&self) {
        lock(&self.state).ui_saver = None;
    }

    /// The saved log queries, for the Logcat tab's menu.
    pub fn set_saved_filters(&self, filters: &[aemu_core::SavedFilter]) {
        lock(&self.state).tools.set_saved_filters(filters);
    }

    /// The Traffic tab's choices from the settings (taken in when they
    /// change).
    pub fn set_traffic_prefs(&self, prefs: &aemu_core::TrafficPrefs) {
        lock(&self.state).tools.traffic.set_prefs(prefs);
    }

    /// A developer tool's answer for this device.
    pub fn apply_tool(&self, update: ToolUpdate) {
        lock(&self.state).tools.apply(update);
    }

    /// The highlight words, their problems and the matcher (from the core,
    /// for every window); true if they are new and the window must redraw.
    pub fn set_highlights(&self, state: &aemu_core::HighlightsState) -> bool {
        let mut st = lock(&self.state);
        if Arc::ptr_eq(&st.tools.highlighter, &state.matcher) {
            return false;
        }
        st.tools.set_highlights(state);
        true
    }

    /// Whether the Traffic matches are to be pulled again (once per
    /// `Event::HighlightsChanged`, and once when the window opens).
    pub fn take_highlights_stale(&self) -> bool {
        lock(&self.state).tools.take_highlights_stale()
    }

    /// The core's Traffic matches of the store shown; the window keeps its
    /// device's.
    pub fn set_traffic_highlights(&self, snap: Arc<aemu_core::TrafficHighlights>) {
        let mut st = lock(&self.state);
        let st = &mut *st;
        st.tools.set_traffic_highlights(&st.device.id, snap);
    }

    /// A traffic or capture event for the Traffic tab.
    pub fn traffic_event(&self, id: &str, event: &aemu_core::Event) {
        let mut state = lock(&self.state);
        if let aemu_core::Event::HighlightsChanged = event {
            state.tools.highlights_changed();
            return;
        }
        if let aemu_core::Event::DeviceClock { device, clock } = event {
            // Only this device's clock.
            if device == id {
                state.tools.set_clock(clock.clone());
            }
            return;
        }
        if let aemu_core::Event::TimelineMarkers { device, markers } = event {
            // Only this device's actions.
            if device == id {
                state.tools.set_markers(markers.clone());
            }
            return;
        }
        state.tools.traffic.on_event(id, event);
    }

    /// The Intercept settings from the live settings.
    pub fn set_intercept_settings(&self, s: &aemu_core::InterceptSettings) {
        lock(&self.state).tools.traffic.set_intercept_settings(s);
    }

    /// The saved Match & Replace rules from the live settings.
    pub fn set_rules_settings(&self, s: &aemu_core::MatchReplaceSettings) {
        lock(&self.state).tools.traffic.set_rules_settings(s);
    }

    /// What of the device's held Intercept items to pull now (after a
    /// change: the list while the Intercept view shows, else the count).
    pub fn held_pull(&self, now: std::time::Instant) -> crate::panels::traffic::HeldPull {
        lock(&self.state).tools.traffic.held_pull(now)
    }

    /// The device's held Intercept items (light views), pulled at `now`.
    pub fn set_held(&self, held: Vec<aemu_core::HeldView>, now: std::time::Instant) {
        lock(&self.state).tools.traffic.set_held(held, now);
    }

    /// How many Intercept items the device holds.
    pub fn set_held_count(&self, n: usize) {
        lock(&self.state).tools.traffic.set_held_count(n);
    }

    /// The open Intercept item whose body text to fetch (once).
    pub fn take_body_wanted(&self) -> Option<aemu_core::HeldId> {
        lock(&self.state).tools.traffic.take_body_wanted()
    }

    /// The fetched Intercept item with its body (`None`: gone).
    pub fn set_held_body(&self, id: aemu_core::HeldId, full: Option<aemu_core::HeldView>) {
        lock(&self.state).tools.traffic.set_held_body(id, full);
    }

    /// Whether the Traffic tab's body search is to be pulled again (once
    /// per `Event::SearchProgress`).
    pub fn take_search_stale(&self) -> bool {
        lock(&self.state).tools.traffic.take_search_stale()
    }

    /// Whether the Traffic tab's findings are to be pulled again (once per
    /// `Event::FindingsChanged`).
    pub fn take_findings_stale(&self) -> bool {
        lock(&self.state).tools.traffic.take_findings_stale()
    }

    /// The core's passive findings of the store shown.
    pub fn set_findings(&self, snap: Arc<aemu_core::FindingsSnapshot>) {
        lock(&self.state).tools.traffic.set_findings(snap);
    }

    /// The core's body search for this window (`None`: it has none).
    pub fn set_search(&self, snap: Option<aemu_core::SearchSnapshot>) {
        lock(&self.state).tools.traffic.set_search(snap);
    }

    /// The flows to show (and their store's epoch) and what the core said
    /// about this device's proxy; takes a waiting proxy notice. True if the
    /// window must redraw.
    pub fn update_traffic(
        &self,
        flows: (Arc<aemu_core::FlowStore>, u64),
        info: Option<&mut DeviceTraffic>,
    ) -> bool {
        let mut st = lock(&self.state);
        let st = &mut *st;
        let t = &mut st.tools.traffic;
        t.set_source(flows.0, flows.1);
        let Some(info) = info else {
            return false;
        };
        let mut changed = false;
        if st.proxy_seq != info.proxy_seq {
            st.proxy_seq = info.proxy_seq;
            t.set_proxy(info.proxy.clone());
            changed = true;
        }
        if t.isolation != info.isolation {
            t.isolation.clone_from(&info.isolation);
            changed = true;
        }
        if st.tools.set_redirects(&info.redirects) {
            changed = true;
        }
        let t = &mut st.tools.traffic;
        if t.system_trusted != info.system_trusted {
            t.system_trusted = info.system_trusted;
            changed = true;
        }
        if let Some(notice) = info.notice.take() {
            t.notice = Some(notice);
            changed = true;
        }
        if st.cert_seq != info.cert_seq {
            st.cert_seq = info.cert_seq;
            if let Some(cert) = &info.cert {
                t.cert.set_status(cert.clone());
            }
            changed = true;
        }
        if let Some(error) = info.cert_error.take() {
            t.cert.failed(error);
            changed = true;
        }
        changed
    }

    /// The certificate identities (for the Certificate section's choice);
    /// true if the window must redraw.
    pub fn set_identities(&self, seq: u64, identities: &[aemu_core::IdentityView]) -> bool {
        let mut st = lock(&self.state);
        if st.identities_seq == seq {
            return false;
        }
        st.identities_seq = seq;
        st.tools.traffic.cert.identities = identities.to_vec();
        true
    }

    /// Makes the panel slide (tests run without it unless they ask).
    #[cfg(test)]
    pub fn slide_panel(&self) {
        lock(&self.state).slide_seconds = PANEL_SLIDE_SECONDS;
    }

    /// Opens the developer panel on `kind` (the window widens on its next pass).
    #[cfg(test)]
    pub fn open_panel(&self, kind: crate::panels::PanelKind) {
        lock(&self.state).tools.open(kind);
    }

    /// The core said the screen stream ended (it reopens it).
    pub fn stream_ended(&self) {
        let mut st = lock(&self.state);
        if let Some((_, clears_wait)) = &mut st.new_frame {
            // A frame that arrived before the end is from the old stream.
            *clears_wait = false;
        }
        st.wait.stream_ended();
    }

    /// "Waiting for the screen…" is shown.
    #[cfg(test)]
    pub fn is_waiting(&self) -> bool {
        lock(&self.state).wait.waiting()
    }

    /// The window has the phone's size and can't be resized by hand (no bars
    /// beside the screen); the app turns it on rotation.
    fn viewport_builder(&self) -> ViewportBuilder {
        crate::icon::with_app_icon(ViewportBuilder::default())
            .with_inner_size(self.initial_size)
            .with_resizable(false)
            .with_maximize_button(false)
            .with_drag_and_drop(true)
    }

    /// Shows the window; call every pass of the root viewport while open.
    pub fn show(&self, ctx: &Context, commands: Sender<Command>) {
        let name = truncate(&lock(&self.state).device.display_name, NAME_LIMIT);
        let title = format!("{name} — AndroidEmulator");
        lock(&self.state).title.clone_from(&title);
        let builder = self.viewport_builder().with_title(title);
        let state = self.state.clone();
        let id = self.id.clone();
        let frames = self.frames.clone();
        ctx.show_viewport_deferred(self.viewport, builder, move |ui, _class| {
            let mut out = vec![];
            let pick = window_ui(ui, &id, &state, frames.as_deref(), &mut out);
            // The native picker is modal: it blocks the main thread, and with
            // it every window's event loop, until the user chooses. The lock
            // is released first, so nothing waits on this window's state.
            if let Some(pick) = pick {
                let paths = pickers::run_pick(&pick);
                let refused = pickers::refusal(&pick, &paths);
                if let Some((tab, path)) = pickers::payload_file(&pick, &paths) {
                    lock(&state)
                        .tools
                        .traffic
                        .repeater
                        .payload_file_chosen(tab, path);
                }
                if let Some(path) = pickers::db_cell_file(&pick, &paths) {
                    lock(&state).tools.files.db_cell_file(path);
                }
                if let Some(path) = pickers::route_file(&pick, &paths) {
                    // Read here, outside the window's lock: at most 8 MiB.
                    let tracks = aemu_core::open_route(&path);
                    let name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    lock(&state)
                        .tools
                        .device
                        .location
                        .route_opened(&name, tracks);
                }
                if let Some(path) = pickers::analyze_apk(&pick, &paths) {
                    lock(&state)
                        .tools
                        .apps
                        .open_file_report(&id, path, &mut out);
                }
                if paths.is_empty() {
                    lock(&state).tools.workspace.lab.pick_cancelled(&pick);
                }
                if pick.is_traffic() {
                    lock(&state)
                        .tools
                        .traffic
                        .after_pick(&pick, !paths.is_empty(), refused);
                }
                if refused.is_none() {
                    out.extend(pickers::commands_for(&id, &pick, paths));
                }
            }
            for command in out {
                // A gone core is reported by the main window.
                let _ = commands.send(command);
            }
        });
    }
}

impl Drop for DeviceWindow {
    /// The last change of the view settings is written however the window
    /// goes (closed, the app quitting); a deleted device's is dropped
    /// unwritten first ([`DeviceWindow::discard_ui_state`]).
    fn drop(&mut self) {
        self.flush_ui_state();
    }
}

/// Takes `frame` for the next upload unless it is the one taken last.
fn accept_frame(st: &mut WindowState, frame: Arc<Frame>) {
    if st.taken.as_ref().is_some_and(|t| Arc::ptr_eq(t, &frame)) {
        return;
    }
    st.taken = Some(frame.clone());
    st.new_frame = Some((frame, true));
}

/// One pass of a device window: fetches the newest frame from `frames`,
/// draws, and returns a file picker to show once the lock is released.
fn window_ui(
    ui: &mut Ui,
    id: &str,
    state: &Mutex<WindowState>,
    frames: Option<&(dyn FrameSource + Send + Sync)>,
    out: &mut Vec<Command>,
) -> Option<Pick> {
    let frame = frames.and_then(|f| f.latest_frame(id));
    let mut st = lock(state);
    if let Some(frame) = frame {
        accept_frame(&mut st, frame);
    }
    st.native_ok = aemu_platform::window::can_animate(&st.title);
    draw(ui, id, &mut st, out);
    save_ui(ui.ctx(), &mut st);
    let pick = st.pending_pick.take().or_else(|| st.tools.pick.take());
    let animation = st.pending_animation.take();
    let title = st.title.clone();
    // Unlocked first: the animation blocks while AppKit runs it, and that
    // loop can run a pass of this window.
    drop(st);
    if let Some(delta) = animation {
        aemu_platform::window::animate_window_width(&title, delta);
    }
    pick
}

/// Hands the view settings to the saver; the window wakes up when a
/// waiting change is due.
fn save_ui(ctx: &Context, st: &mut WindowState) {
    if st.ui_saver.is_none() || st.closed {
        return;
    }
    let reset = st.tools.traffic.take_reset_view();
    let state = st.tools.ui_state();
    let Some(saver) = &mut st.ui_saver else {
        return;
    };
    if reset {
        // "Reset this device's view": its kept choices go now.
        saver.reset(&state);
    } else if let Some(due) = saver.update(&state, std::time::Instant::now()) {
        ctx.request_repaint_after(due);
    }
}

/// Writes the view settings as they are now, if they changed.
fn flush_ui(st: &mut WindowState) {
    let state = st.tools.ui_state();
    if let Some(saver) = &mut st.ui_saver {
        saver.update(&state, std::time::Instant::now());
        saver.flush();
    }
}

fn close_window(ctx: &Context, st: &mut WindowState) {
    flush_ui(st);
    // The notes' waiting changes (the lab's too) are sent at the end of
    // this pass.
    st.tools.workspace.saver.flush();
    st.tools.workspace.lab.flush_pending();
    // A flag typed and never checked leaves no field state (undo history).
    st.tools.workspace.lab.forget_fields(ctx);
    st.closed = true;
    ctx.request_repaint_of(ViewportId::ROOT);
}

fn draw(ui: &mut Ui, id: &str, st: &mut WindowState, out: &mut Vec<Command>) {
    let ctx = ui.ctx().clone();
    let now = ctx.input(|i| i.time);
    let p = theme::palette_of(ui);
    if let Some(m) = ctx.input(|i| i.viewport().monitor_size) {
        st.monitor = Some(m);
    }
    if std::mem::take(&mut st.close_after_workspace) {
        continue_close(&ctx, st);
    }
    if std::mem::take(&mut st.unlink_after_save) {
        end_workspace_link(id, out);
    }
    if st.tools.files.device_name != st.device.display_name {
        st.tools.files.device_name = st.device.display_name.clone();
    }
    // The unsaved-edit prompt's Save ended clean: what waited goes on.
    if let Some(then) = st.tools.take_edits_done(id, out) {
        run_after_edits(&ctx, id, st, then, out);
    }
    if ctx.input(|i| i.viewport().close_requested()) {
        if st.asking_close || st.tools.files.edits_prompt.is_some() {
            // A prompt shows already.
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
        } else if st.tools.files.ask_edits(AfterEdits::CloseWindow) {
            // Unsaved edits first, then the workspace's unsaved items.
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
        } else {
            if !begin_close(&ctx, id, st) {
                ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            }
        }
    }
    // A prompt about unsaved edits holds the keys like the close prompts.
    let asking = st.asking_close || st.tools.files.edits_prompt.is_some();
    st.tools.workspace.device = id.to_owned();
    // The flag fields of a lab gone (another workspace) leave no state.
    st.tools.workspace.lab.forget_stale(&ctx);
    if let Some(due) = st.tools.workspace.poll(std::time::Instant::now(), out) {
        ctx.request_repaint_after(due);
    }
    // Shortcuts first, so their keys reach neither a widget nor the device.
    // A focused text field keeps its own ⌘ keys.
    let shortcut = if asking {
        None
    } else if terminal_focused(&ctx, id) {
        // The terminal keeps every Ctrl+letter where Ctrl is the command key.
        ctx.input_mut(shortcuts::take_in_terminal)
    } else if ctx.text_edit_focused() {
        // App commands work in a text field too; its own ⌘ keys stay its,
        // and so do the ones the focused widget claims (the editor's ⌘L).
        let owned = shortcuts::claimed_keys(&ctx);
        ctx.input_mut(|i| shortcuts::take_in_text(i, owned))
    } else if st.tools.viewer_has_keys() {
        // The file viewer's hex view has the keyboard: ⌘L is its Go to
        // while it has it (Library again once it lets go), and its editing
        // keys stay with it.
        ctx.input_mut(|i| shortcuts::take_in_text(i, &[egui::Key::L, egui::Key::S]))
    } else if st.panel_visible && st.tools.files_browser_shows() {
        // The Files list shows: ⌘L edits its path and ⌘R reads the folder
        // again (plan decision 6); Library and Rotate stay on the toolbar.
        // While the list has the keyboard, ⌘⌫ asks to delete (not Back).
        let owned = crate::panels::files::owned_keys(st.tools.files.nav.focused);
        ctx.input_mut(|i| shortcuts::take_except(i, owned))
    } else {
        ctx.input_mut(shortcuts::take)
    };
    // Decided before any widget runs: Enter in the snapshot name field must
    // not also reach the device when the field loses focus this pass.
    let popup_open = egui::Popup::is_any_open(&ctx);
    // A list gives the keyboard up to a text field that has it (Enter,
    // Escape, Home and End are the field's), and when its panel isn't shown.
    if !st.panel_visible || ctx.text_edit_focused() {
        st.tools.release_keys();
    }
    // A press outside the panel gives a list's keyboard back to the screen.
    if st.panel_visible
        && ctx.input(|i| i.pointer.primary_pressed())
        && let Some(pos) = ctx.input(|i| i.pointer.interact_pos())
        && pos.x < st.panel_left.unwrap_or(0.0)
    {
        st.tools.release_keys();
    }
    // Escape already took the focus off the field when this pass began: it
    // only leaves the field and must not also reach the device as Back.
    let escape_left_field = st.text_was_focused && ctx.input(|i| i.key_pressed(egui::Key::Escape));
    let text_focused = ctx.text_edit_focused() || terminal_focused(&ctx, id) || escape_left_field;
    let keys_to_device = !text_focused && !popup_open && !asking && !st.tools.has_list_keys();
    let running = st.device.state == RunState::Running;
    if running && !popup_open && !asking {
        keep_keyboard_on_screen(&ctx, id, text_focused);
    }
    // A touch can't stay down while the pointer is elsewhere.
    let pointer_blocked = popup_open || asking || notice_close_press(&ctx, st);
    upload_frame(&ctx, id, st, out);

    st.tools.traffic.running = running;
    st.tools.traffic.api = st.device.api_level.parse().unwrap_or(0);
    if !running {
        st.sizer.reset();
        st.wait.reset();
        // After a restart, don't show the previous run's last frame.
        st.frame_size = None;
        st.touch.release();
        st.tools.device_stopped();
    } else {
        // A file whose edits were kept through a stop can be saved again.
        st.tools.files.device_running();
    }
    match shortcut {
        Some(ShortcutAction::Tool(tool)) if running || !toolbar::needs_running(tool) => {
            run_tool(&ctx, id, st, tool, true, out);
        }
        Some(ShortcutAction::ShowShortcuts) => {
            st.shortcuts_requested = true;
            ctx.request_repaint_of(ViewportId::ROOT);
        }
        _ => {}
    }
    out.extend(handle_drop(&ctx, id, st, running));
    let drop_hint = (running && ctx.input(|i| !i.raw.hovered_files.is_empty())).then(|| {
        match st
            .tools
            .drop_folder_at(ctx.input(|i| i.pointer.latest_pos()))
        {
            Some(folder) => (
                format!("Drop to copy to {}", truncate(&folder, 80)),
                "The files are copied to the device.",
            ),
            None => (
                "Drop to install".to_string(),
                "Only .apk files are installed.",
            ),
        }
    });

    let panel_was_shown = st.panel_shown;
    sync_panel(&ctx, st, running, now);
    // Declared first: the panel's room is the window's right edge, right of
    // the toolbar. The panel shows only once the window is wide enough for
    // it (or, if it stays narrower, after being asked twice); until then
    // (and while it narrows) the room is blank.
    let room = panel_room(&ctx, st, now);
    adopt_panel_width(&ctx, st, room, now, out);
    st.panel_visible = st.panel_shown && room >= 1.0;
    let squeeze = st.panel_shown && panel_fits(&ctx, st, room, now);
    let offset = panel_offset(&ctx, st, now);
    st.panel_offset = offset;
    if room >= 1.0 {
        let kind = st.device.kind;
        let (visible, contents) = (st.panel_visible, st.panel_shown);
        // The panel is laid out at its full width at a fixed place right of
        // the toolbar and clipped to the room: it slides out as the window
        // grows. Only a window that stays narrower than asked squeezes it.
        let full = !squeeze;
        // The panel only reserves its room (and fills it): the contents are
        // drawn after it, so their layout never changes the room.
        let panel_rect = Panel::right("dev-panel")
            .exact_size(room)
            .resizable(false)
            .show_separator_line(false)
            .frame(egui::Frame::new().fill(p.bg))
            .show(ui, |ui| ui.set_min_size(ui.max_rect().size()))
            .response
            .rect;
        if visible && contents && panel_settled(st) {
            panel_grip(&ctx, ui, st, panel_rect);
        }
        if visible && contents {
            let width = if full {
                st.panel_width - 20.0
            } else {
                panel_rect.width() - 20.0
            };
            let inner = Rect::from_min_size(
                panel_rect.min + vec2(10.0 + offset, 10.0),
                vec2(width, panel_rect.height() - 20.0),
            );
            let mut child = ui.new_child(egui::UiBuilder::new().max_rect(inner));
            child.set_clip_rect(panel_rect.intersect(ui.clip_rect()));
            // While the panel closes its tab is still shown.
            let showing = st.closing.is_some() && st.tools.panel.is_none();
            if showing {
                st.tools.panel = Some(st.tools.last);
            }
            st.tools.ui(&mut child, id, kind, now, out);
            if showing {
                st.tools.panel = None;
            }
        }
    }
    Panel::right("toolbar")
        .exact_size(TOOLBAR_WIDTH)
        .resizable(false)
        .show_separator_line(false)
        .frame(egui::Frame::new().fill(p.sidebar))
        .show(ui, |ui| toolbar_ui(ui, id, st, out));
    // Again after the toolbar, whose Developer tools button may have
    // toggled it.
    sync_panel(&ctx, st, running, now);
    sync_resizable(&ctx, st);
    if panel_was_shown && !st.panel_shown {
        st.tools.panel_closed(id, out);
    }
    Panel::bottom("nav")
        .exact_size(NAV_BAR_HEIGHT)
        .resizable(false)
        .show_separator_line(false)
        .frame(egui::Frame::new().fill(p.sidebar))
        .show(ui, |ui| nav_bar_ui(ui, id, st, out));
    let fill = if running { Color32::BLACK } else { p.bg };
    CentralPanel::default()
        .frame(egui::Frame::new().fill(fill))
        .show(ui, |ui| {
            if running {
                screen_ui(ui, id, st, now, keys_to_device, pointer_blocked, out);
                if let (Some((title, hint)), Some(area)) = (&drop_hint, st.screen_area) {
                    veil(ui, area, title, hint);
                }
            } else {
                status_ui(ui, id, st, &p, out);
            }
        });
    st.text_was_focused = ctx.text_edit_focused() || terminal_focused(&ctx, id);
    if !st.panel_visible {
        floating_notice(&ctx, id, st, now, &p);
    }
    if st.asking_close {
        close_dialog(&ctx, id, st, out);
    }
    edits_dialog(&ctx, id, st, out);
    for request in st.tools.take_window_requests() {
        match request {
            TabRequest::NewFromDevice => {
                st.new_workspace_requested = true;
                show_library(&ctx, st);
            }
            TabRequest::OpenLibrary => show_library(&ctx, st),
            TabRequest::CloseWorkspace => close_workspace(id, st, out),
            _ => {}
        }
    }
    out.extend(st.tools.workspace.saver.take_commands());
}

/// Close workspace (the Workspace tab): ends the link, after asking about
/// unsaved items as closing the window does.
fn close_workspace(id: &str, st: &mut WindowState, out: &mut Vec<Command>) {
    if st.asking_close {
        return;
    }
    match workspace_close_prompt(id, st) {
        Some(mut prompt) => {
            prompt.workspace_only = true;
            st.close_prompt = Some(prompt);
            st.asking_close = true;
        }
        None => end_workspace_link(id, out),
    }
}

fn end_workspace_link(id: &str, out: &mut Vec<Command>) {
    out.push(Command::Workspace(aemu_core::WorkspaceCommand::Close {
        device: id.to_owned(),
    }));
}

/// The prompt a close needs when the workspace open on the device would
/// lose flows (counted now, never from the last `WorkspaceUnsaved`).
fn workspace_close_prompt(id: &str, st: &WindowState) -> Option<ClosePrompt> {
    let link = st.tools.workspace.link.as_ref()?;
    let counts = st.unsaved_probe.as_ref().and_then(|probe| probe(id));
    ClosePrompt::for_counts(Some(link), counts)
}

/// The Close button of a stopped or failed device: unsaved edits, then
/// the workspace's unsaved flows, are asked about first.
fn close_stopped(ctx: &Context, id: &str, st: &mut WindowState) {
    if st.tools.files.ask_edits(AfterEdits::CloseWindow) {
        return;
    }
    begin_close(ctx, id, st);
}

/// The window's close after unsaved edits: the workspace's unsaved items
/// are asked about (counted now), then a running device's question.
/// Returns whether the window closed now.
fn begin_close(ctx: &Context, id: &str, st: &mut WindowState) -> bool {
    if let Some(prompt) = workspace_close_prompt(id, st) {
        // Counted now: unsaved flows are never lost without asking.
        st.close_prompt = Some(prompt);
        st.asking_close = true;
        false
    } else if close_needs_confirmation(&st.device.state) {
        st.asking_close = true;
        false
    } else {
        close_window(ctx, st);
        true
    }
}

/// The unsaved-edit prompt, when one waits; handles its choice.
fn edits_dialog(ctx: &Context, id: &str, st: &mut WindowState, out: &mut Vec<Command>) {
    let Some(prompt) = &st.tools.files.edits_prompt else {
        return;
    };
    if let Some(choice) = viewer_save::edits_prompt_ui(ctx, id, prompt) {
        edits_chosen(ctx, id, st, choice, out);
    }
}

/// A choice in the unsaved-edit prompt: Save writes the file first (what
/// waits goes on once it is saved), Discard goes on now, Cancel calls it
/// off.
fn edits_chosen(
    ctx: &Context,
    id: &str,
    st: &mut WindowState,
    choice: PromptChoice,
    out: &mut Vec<Command>,
) {
    if let Some(then) = st.tools.edits_choice(id, choice, out) {
        run_after_edits(ctx, id, st, then, out);
    }
}

/// What waited for the unsaved edits.
fn run_after_edits(
    ctx: &Context,
    id: &str,
    st: &mut WindowState,
    then: AfterEdits,
    out: &mut Vec<Command>,
) {
    match then {
        AfterEdits::CloseWindow => {
            begin_close(ctx, id, st);
        }
        AfterEdits::Device(action) => out.push(action.command(id)),
        // Done by the Files tab, or nothing left to do.
        AfterEdits::CloseFile
        | AfterEdits::Open(_)
        | AfterEdits::LeaveTab(_)
        | AfterEdits::Nothing => {}
    }
}

/// The close goes on after the workspace prompt: the device's question
/// while it runs, else the window closes.
fn continue_close(ctx: &Context, st: &mut WindowState) {
    if close_needs_confirmation(&st.device.state) {
        st.asking_close = true;
    } else {
        st.asking_close = false;
        close_window(ctx, st);
    }
}

/// Shows the library (closing it may have hidden it).
fn show_library(ctx: &Context, st: &mut WindowState) {
    ctx.send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Visible(true));
    ctx.send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Minimized(false));
    ctx.send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Focus);
    st.library_shown = true;
    ctx.request_repaint_of(ViewportId::ROOT);
}

/// Uploads a new frame into the window's texture. The window's shape
/// follows the frames: one in the other orientation turns the window,
/// whatever turned the device (Rotate, the console, an app).
fn upload_frame(ctx: &Context, id: &str, st: &mut WindowState, out: &mut Vec<Command>) {
    let Some((frame, clears_wait)) = st.new_frame.take() else {
        return;
    };
    let (w, h) = (frame.width as usize, frame.height as usize);
    if w == 0 || h == 0 || frame.rgb.len() != w * h * 3 {
        return;
    }
    let image = egui::ColorImage::from_rgb([w, h], &frame.rgb);
    match &mut st.texture {
        Some(t) => t.set(image, TextureOptions::LINEAR),
        None => {
            st.texture = Some(ctx.load_texture(
                format!("screen-{}", st.device.id),
                image,
                TextureOptions::LINEAR,
            ))
        }
    }
    st.frame_size = Some((frame.width, frame.height));
    if clears_wait {
        st.wait.frame();
    }
    if frame.width != frame.height && (frame.width > frame.height) != st.landscape {
        turn_to_frames(ctx, id, st, frame.width > frame.height, out);
    }
}

/// The display size the window is shaped for.
fn layout_display(st: &WindowState) -> (u32, u32) {
    turned_to(st.device.resolution, st.landscape)
}

/// Resizes the window for the device turned to `landscape`, keeping the
/// device's on-screen size; turning back restores the previous size
/// exactly. Returns the new size.
fn turn_window(ctx: &Context, st: &mut WindowState, landscape: bool) -> Vec2 {
    // The locked height would hold the turned window back.
    release_resize(ctx, st);
    let chrome = panels::chrome(shown_width(st));
    let window = ctx.content_rect().size();
    let size = match st.turned.take() {
        Some(t) if (window - t.to).length() < 1.0 => t.from,
        _ => {
            let scale = *st.scale.get_or_insert_with(|| {
                let old = turned_to(st.device.resolution, !landscape);
                let area = st.screen_area.map_or(window - chrome, |a| a.size());
                let screen = fit_rect(Rect::from_min_size(Pos2::ZERO, area), old);
                screen.width() / old.0.max(1) as f32
            });
            let (w, h) = turned_to(st.device.resolution, landscape);
            let size = fit_window(vec2(w as f32, h as f32) * scale, chrome, st.monitor);
            st.turned = Some(Turn {
                from: window,
                to: size,
            });
            size
        }
    };
    st.landscape = landscape;
    if st.panel_left.is_some() {
        st.panel_left = Some(left_of(size, shown_width(st)));
    }
    if st.panel_shown {
        // The window has to reach its new width: wait for it again.
        st.panel_asked = Some((ctx.input(|i| i.time), size));
        st.panel_partial = false;
    }
    ctx.send_viewport_cmd(ViewportCommand::InnerSize(size));
    size
}

/// The frames turned: turn the window and ask for the stream at the turned
/// size at once instead of after the resize settles.
fn turn_to_frames(
    ctx: &Context,
    id: &str,
    st: &mut WindowState,
    landscape: bool,
    out: &mut Vec<Command>,
) {
    let size = turn_window(ctx, st, landscape);
    let display = layout_display(st);
    let area = Rect::from_min_size(Pos2::ZERO, size - panels::chrome(shown_width(st)));
    let px = fit_rect(area, display).size() * ctx.pixels_per_point();
    if let Some((width, height)) = stream_size(px, display)
        && st.sizer.request_now((width, height))
    {
        out.push(Command::OpenStream {
            id: id.to_string(),
            width,
            height,
        });
        st.wait.stream_opened();
    }
}

/// Does what a click on `tool` (or its shortcut, `from_key`) does.
fn run_tool(
    ctx: &Context,
    id: &str,
    st: &mut WindowState,
    tool: Tool,
    from_key: bool,
    out: &mut Vec<Command>,
) {
    let state = toolbar::ToolState {
        recording: st.device.recording,
        proxy_on: st.tools.traffic.proxy.on,
    };
    match toolbar::action_for(tool, id, state) {
        // One switch at a time; the tab's switch shows it running.
        ToolAction::Send(command) if tool == Tool::Proxy => {
            if st.tools.traffic.begin_switch() {
                out.push(*command);
            }
        }
        ToolAction::Send(command) => out.push(*command),
        ToolAction::ShowLibrary => show_library(ctx, st),
        // A click toggles the popup itself (it is the popup's button).
        ToolAction::ToggleSnapshots => st.toggle_snapshots |= from_key,
        // The picker opens once the window's lock is released (`show`).
        ToolAction::PickApks => st.pending_pick = Some(Pick::Apks),
        ToolAction::TogglePanel => st.tools.toggle(),
    }
}

/// The device screen at the phone's own scale (points per device pixel,
/// taken once from the screen on display and kept, as rotation does), so
/// opening and closing the panel never drifts or shrinks the phone.
fn natural_screen(ctx: &Context, st: &mut WindowState) -> Vec2 {
    let display = layout_display(st);
    let scale = match st.scale {
        Some(scale) => scale,
        None => {
            let window = ctx.content_rect().size();
            let area = st
                .screen_area
                .map_or(window - panels::chrome(shown_width(st)), |a| a.size());
            let screen = fit_rect(Rect::from_min_size(Pos2::ZERO, area), display);
            let scale = screen.width() / display.0.max(1) as f32;
            st.scale = Some(scale);
            scale
        }
    };
    vec2(display.0 as f32, display.1 as f32) * scale
}

/// Widens the window when the panel opens and narrows it when it closes
/// (it shows only while the device runs), keeping the screen's size; the
/// window can't be resized by hand. Closing undoes the opening exactly.
///
/// The change is animated without asking the window for a new size every
/// frame (that jitters): on macOS the system animates the window itself; else
/// the window gets its final size once and the panel's contents slide in
/// (or, closing, slide out first and then the window gets its closed size).
fn sync_panel(ctx: &Context, st: &mut WindowState, running: bool, now: f64) {
    let want = running && st.tools.panel.is_some();
    let mut finishing = false;
    if let Some(closing) = st.closing {
        if want {
            // Opened again while closing: back to the open size.
            st.closing = None;
            ctx.send_viewport_cmd(ViewportCommand::InnerSize(closing.open));
            return;
        }
        let window = ctx.content_rect().size();
        let done = if closing.native {
            window.x <= closing.target.x + 1.0 || now - closing.start >= NATIVE_ANIMATION_LIMIT
        } else {
            now - closing.start >= st.slide_seconds
        };
        if !done {
            ctx.request_repaint();
            return;
        }
        st.closing = None;
        finishing = true;
    }
    if want == st.panel_shown {
        return;
    }
    let window = ctx.content_rect().size();
    let animated = st.slide_seconds > 0.0 && ctx.global_style().animation_time > 0.0;
    // The window is about to be sized: no longer held to one height.
    release_resize(ctx, st);
    if want && let Some(cell) = &st.shared_width {
        st.panel_width = f32::from(aemu_core::clamp_panel_width(cell.load(Ordering::Relaxed)));
    }
    let size = match st.widened.take() {
        Some(t) if !want && (finishing || (window - t.to).length() < 1.0) => t.from,
        _ => {
            let panel = if want { st.panel_width } else { 0.0 };
            window_size_with_panel(natural_screen(ctx, st), panel, st.monitor)
        }
    };
    if !want && running && animated && !finishing {
        // Start closing: the window keeps its size (and `widened` its way
        // back) until the contents are out.
        let native = st.native_ok;
        if native {
            st.pending_animation = Some(f64::from(size.x - window.x));
        }
        st.widened = Some(Turn {
            from: size,
            to: window,
        });
        st.closing = Some(Closing {
            start: now,
            native,
            open: window,
            target: size,
        });
        ctx.request_repaint();
        return;
    }
    if want {
        st.widened = Some(Turn {
            from: window,
            to: size,
        });
    }
    st.panel_shown = want;
    st.panel_left = Some(left_of(size, if want { st.panel_width } else { 0.0 }));
    st.panel_partial = false;
    st.narrowing = (!want).then_some((window.x, now));
    st.panel_asked = want.then_some((now, size));
    // Only the size: the window keeps its left and top edges, so it grows
    // and shrinks on the right.
    if want && animated {
        let native = st.native_ok;
        if native {
            st.pending_animation = Some(f64::from(size.x - window.x));
        } else {
            st.content_slide = Some(ContentSlide { start: now });
            ctx.send_viewport_cmd(ViewportCommand::InnerSize(size));
        }
    } else {
        ctx.send_viewport_cmd(ViewportCommand::InnerSize(size));
    }
}

/// Eased progress (0 to 1, ease-out) of a slide that began at `start`.
fn slide_progress(now: f64, start: f64, seconds: f64) -> f32 {
    let t = ((now - start) / seconds.max(f64::EPSILON)).clamp(0.0, 1.0) as f32;
    1.0 - (1.0 - t).powi(3)
}

/// How far left of its place the panel's contents are drawn: they come out
/// from behind the toolbar when the panel opens (clipped to the panel's room)
/// and go back behind it when it closes. 0 when still. Repaints until done.
fn panel_offset(ctx: &Context, st: &mut WindowState, now: f64) -> f32 {
    let width = st.panel_width;
    if let Some(closing) = st.closing {
        // A native narrowing is the window's own: the contents stay put.
        if closing.native {
            return 0.0;
        }
        ctx.request_repaint();
        return -width * slide_progress(now, closing.start, st.slide_seconds);
    }
    if let Some(slide) = st.content_slide {
        if now - slide.start >= st.slide_seconds {
            st.content_slide = None;
            return 0.0;
        }
        ctx.request_repaint();
        return -width * (1.0 - slide_progress(now, slide.start, st.slide_seconds));
    }
    0.0
}

/// The width of the screen and the toolbar in a window of `size` with a
/// panel `panel` points wide.
fn left_of(size: Vec2, panel: f32) -> f32 {
    size.x - panel
}

/// The panel's width while it is open, else 0.
fn shown_width(st: &WindowState) -> f32 {
    if st.panel_shown { st.panel_width } else { 0.0 }
}

/// The panel is open and the window has its width (not sliding, waiting for
/// the system, or squeezed): the width can be changed by hand.
fn panel_settled(st: &WindowState) -> bool {
    st.panel_shown
        && st.closing.is_none()
        && st.content_slide.is_none()
        && st.panel_asked.is_none()
        && !st.panel_partial
        && st.panel_left.is_some()
}

/// The widest the panel can be made: the limit, or what fits the monitor.
fn widest_panel(st: &WindowState, left: f32) -> f32 {
    let fits = st
        .monitor
        .filter(|m| m.x > 0.0)
        .map_or(MAX_PANEL_WIDTH, |m| m.x * MAX_WIDTH_SHARE - left);
    MAX_PANEL_WIDTH.min(fits).max(MIN_PANEL_WIDTH)
}

/// Height cap that lifts the lock again.
const NO_LIMIT: f32 = 16_384.0;

/// Lets the window be resized in width only while the panel is settled:
/// the height is held and the width kept between the least and the widest
/// panel. Sent once per change.
fn sync_resizable(ctx: &Context, st: &mut WindowState) {
    let settled = panel_settled(st);
    if settled && !st.resize_locked {
        let (left, height) = (st.panel_left.unwrap_or(0.0), ctx.content_rect().height());
        ctx.send_viewport_cmd(ViewportCommand::Resizable(true));
        ctx.send_viewport_cmd(ViewportCommand::MinInnerSize(vec2(
            left + MIN_PANEL_WIDTH,
            height,
        )));
        ctx.send_viewport_cmd(ViewportCommand::MaxInnerSize(vec2(
            left + widest_panel(st, left),
            height,
        )));
        st.resize_locked = true;
    } else if !settled {
        release_resize(ctx, st);
    }
}

/// Back to a window that can't be resized by hand and has no size limits
/// (a program-made size change follows).
fn release_resize(ctx: &Context, st: &mut WindowState) {
    if st.resize_locked {
        ctx.send_viewport_cmd(ViewportCommand::Resizable(false));
        ctx.send_viewport_cmd(ViewportCommand::MinInnerSize(Vec2::ZERO));
        ctx.send_viewport_cmd(ViewportCommand::MaxInnerSize(Vec2::splat(NO_LIMIT)));
        st.resize_locked = false;
    }
}

/// Follows the window's width while the panel is settled: the panel is
/// whatever the window has beyond the screen and the toolbar (within its
/// limits). The width is shared with the other windows at once and saved
/// once it has stayed the same for a moment.
fn adopt_panel_width(
    ctx: &Context,
    st: &mut WindowState,
    room: f32,
    now: f64,
    out: &mut Vec<Command>,
) {
    if !panel_settled(st) {
        return;
    }
    let left = st.panel_left.unwrap_or(0.0);
    let width = room.clamp(MIN_PANEL_WIDTH, widest_panel(st, left)).round();
    if (width - st.panel_width).abs() >= 0.5 {
        st.panel_width = width;
        st.panel_dirty = Some(now);
        if let Some(cell) = &st.shared_width {
            cell.store(width as u16, Ordering::Relaxed);
        }
        // Closing puts the window back to the size it had before opening:
        // what it is now is the size to recognise when it comes to that.
        let window = ctx.content_rect().size();
        if let Some(turn) = &mut st.widened {
            turn.to = window;
        }
    }
    if let Some(at) = st.panel_dirty
        && st.grip.is_none()
    {
        if now - at >= RESIZE_SETTLE {
            out.push(Command::SetPanelWidth(st.panel_width as u16));
            st.panel_dirty = None;
        } else {
            ctx.request_repaint_after(Duration::from_secs_f64(RESIZE_SETTLE));
        }
    }
}

/// The thin grip on the panel's left edge: dragging it right or left makes
/// the window (and so the panel) wider or narrower, as dragging the window's
/// edge does.
fn panel_grip(ctx: &Context, ui: &mut Ui, st: &mut WindowState, panel: Rect) {
    const GRIP_WIDTH: f32 = 6.0;
    let rect = Rect::from_min_max(panel.min, egui::pos2(panel.min.x + GRIP_WIDTH, panel.max.y));
    let response = ui.interact(rect, ui.scope_id().with("panel-grip"), Sense::drag());
    if response.hovered() || response.dragged() {
        ctx.set_cursor_icon(egui::CursorIcon::ResizeHorizontal);
    }
    if response.is_pointer_button_down_on() {
        let pointer = ctx.input(|i| (i.pointer.press_origin(), i.pointer.interact_pos()));
        if st.grip.is_none() {
            st.grip = pointer.0.map(|p| (p.x, st.panel_width));
        }
        if let (Some((x0, w0)), Some(at)) = (st.grip, pointer.1) {
            let left = st.panel_left.unwrap_or(0.0);
            let target = (w0 + at.x - x0)
                .clamp(MIN_PANEL_WIDTH, widest_panel(st, left))
                .round();
            let window = ctx.content_rect().size();
            if (left + target - window.x).abs() >= 0.5 {
                ctx.send_viewport_cmd(ViewportCommand::InnerSize(vec2(left + target, window.y)));
            }
        }
    } else {
        st.grip = None;
    }
}

/// The width right of the toolbar kept for the panel: the window's width
/// beyond the screen and the toolbar. Forgotten once the window has
/// narrowed back after closing.
fn panel_room(ctx: &Context, st: &mut WindowState, now: f64) -> f32 {
    let Some(left) = st.panel_left else {
        return 0.0;
    };
    let width = ctx.content_rect().width();
    let room = width - left;
    if !st.panel_shown {
        // Narrowing after closing: done once the window has the screen's
        // width, or once it has stopped changing (the system may round the
        // size and stop short).
        let (last, since) = st.narrowing.get_or_insert((width, now));
        if (width - *last).abs() > 0.01 {
            *last = width;
            *since = now;
        }
        if room < 1.0 || now - *since >= PANEL_CLOSE_SETTLE {
            st.panel_left = None;
            st.narrowing = None;
        } else {
            ctx.request_repaint_after(std::time::Duration::from_secs_f64(PANEL_CLOSE_SETTLE));
        }
    }
    room.max(0.0)
}

/// Whether the panel is squeezed into `room` points instead of being laid
/// out at its full width and clipped: only for a window that stayed narrower
/// than the panel's width after being asked a second time (a second after
/// the first), and only if there is room enough to use. The window is asked
/// again here. Never over the screen: the room is right of the toolbar.
fn panel_fits(ctx: &Context, st: &mut WindowState, room: f32, now: f64) -> bool {
    if room >= st.panel_width - PANEL_SLACK {
        st.panel_asked = None;
        st.panel_partial = false;
        return false;
    }
    if let Some((at, size)) = st.panel_asked {
        if now - at >= PANEL_WAIT {
            st.panel_asked = None;
            st.panel_partial = true;
            ctx.send_viewport_cmd(ViewportCommand::InnerSize(size));
        } else {
            ctx.request_repaint_after(std::time::Duration::from_secs_f64(at + PANEL_WAIT - now));
        }
    }
    st.panel_partial && room >= PANEL_MIN_ROOM
}

/// Files dropped on the window: APKs are installed (or, while the Files tab
/// shows, everything is copied to its folder); the rest gets a notice.
fn handle_drop(ctx: &Context, id: &str, st: &mut WindowState, running: bool) -> Vec<Command> {
    let (dropped, pos) = ctx.input(|i| {
        (
            crate::panels::files::dnd::dropped_paths(&i.raw.dropped_files),
            i.pointer.latest_pos(),
        )
    });
    let dropped: Vec<PathBuf> = match dropped {
        Ok(paths) if paths.is_empty() || st.asking_close => return vec![],
        Err(_) if st.asking_close => return vec![],
        Ok(paths) => paths,
        Err(message) => {
            st.tools.error(message);
            return vec![];
        }
    };
    if !running {
        st.tools.error(WAIT);
        return vec![];
    }
    // Over the Files list: the folder row under the pointer, if known.
    let folder = st.tools.drop_folder_at(pos);
    let (plan, message) = plan_drop(dropped, folder.is_some());
    if let Some(message) = message {
        st.tools.error(message);
    }
    plan.map_or_else(Vec::new, |plan| drop_commands(id, plan, folder))
}

/// The toolbar: the `Top` buttons from the top, the `Bottom` stack at the
/// bottom, smaller in a short window so every button fits.
fn toolbar_ui(ui: &mut Ui, id: &str, st: &mut WindowState, out: &mut Vec<Command>) {
    for (b, rect) in toolbar::toolbar_layout(ui.max_rect()) {
        ui.scope_builder(egui::UiBuilder::new().max_rect(rect), |ui| {
            tool_button(ui, id, st, b, rect.width(), out);
        });
    }
}

/// Space between the nav bar's buttons.
const NAV_GAP: f32 = 24.0;

/// The rects of Back, Home and Recents, centred in the nav bar `bar`.
fn nav_button_rects(bar: Rect) -> Vec<Rect> {
    let n = NAV_BAR.len() as f32;
    let width = n * BUTTON_SIZE + (n - 1.0).max(0.0) * NAV_GAP;
    let left = bar.center().x - width / 2.0;
    let top = bar.center().y - BUTTON_SIZE / 2.0;
    (0..NAV_BAR.len())
        .map(|i| {
            let x = left + i as f32 * (BUTTON_SIZE + NAV_GAP);
            Rect::from_min_size(Pos2::new(x, top), Vec2::splat(BUTTON_SIZE))
        })
        .collect()
}

/// Back, Home and Recents, centred under the screen. A press on the blank
/// rest of the bar is remembered: a swipe-up gesture can start there (see
/// `nav_gesture_input`).
fn nav_bar_ui(ui: &mut Ui, id: &str, st: &mut WindowState, out: &mut Vec<Command>) {
    let bar = ui.max_rect();
    let (pressed, origin) = ui.ctx().input(|i| {
        (
            i.pointer.primary_pressed(),
            i.pointer.press_origin().or(i.pointer.interact_pos()),
        )
    });
    let buttons = nav_button_rects(bar);
    if let Some(at) = origin.filter(|_| pressed)
        && st.device.state == RunState::Running
        && bar.contains(at)
        && !buttons.iter().any(|r| r.contains(at))
    {
        st.nav_press = Some(at);
    }
    let rect = buttons
        .first()
        .zip(buttons.last())
        .map_or(bar, |(a, b)| a.union(*b));
    ui.scope_builder(
        egui::UiBuilder::new()
            .max_rect(rect)
            .layout(egui::Layout::left_to_right(egui::Align::Center)),
        |ui| {
            ui.spacing_mut().item_spacing.x = NAV_GAP;
            for b in NAV_BAR {
                tool_button(ui, id, st, b, BUTTON_SIZE, out);
            }
        },
    );
}

fn tool_button(
    ui: &mut Ui,
    id: &str,
    st: &mut WindowState,
    b: &ToolButton,
    size: f32,
    out: &mut Vec<Command>,
) {
    let p = theme::palette_of(ui);
    let running = st.device.state == RunState::Running;
    let enabled = running || !toolbar::needs_running(b.tool);
    let recording = b.tool == Tool::Record && st.device.recording;
    let proxy_on = b.tool == Tool::Proxy && st.tools.traffic.proxy.on;
    let research = st.device.kind == aemu_core::DeviceKind::Research;
    let tooltip = toolbar::tooltip(b.tool, &toolbar::tooltip_text(b, recording, research));
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), Sense::CLICK);
    response.widget_info(|| WidgetInfo::labeled(Role::Button, enabled, &tooltip));
    if enabled && (response.hovered() || response.has_focus()) {
        let fill = ui.style().interact(&response).bg_fill;
        ui.painter().rect_filled(rect, 8.0, fill);
    }
    let color = if enabled { p.text } else { p.muted };
    toolbar::paint_icon(
        ui.painter(),
        rect.shrink(size * 8.0 / BUTTON_SIZE),
        b.tool,
        color,
        recording || proxy_on,
    );
    let response = if enabled {
        response.on_hover_text(tooltip)
    } else {
        response.on_hover_text(format!("{tooltip} · {WAIT}"))
    };
    if !enabled {
        return;
    }
    if response.clicked() {
        run_tool(ui.ctx(), id, st, b.tool, false, out);
    }
    if b.tool == Tool::Snapshot {
        if std::mem::take(&mut st.toggle_snapshots) {
            egui::Popup::toggle_id(ui.ctx(), egui::Popup::default_response_id(&response));
        }
        egui::Popup::menu(&response)
            .align(RectAlign::LEFT_START)
            .close_behavior(crate::widgets::TEXT_POPUP_CLOSE)
            .show(|ui| snapshot_popup(ui, id, st, out));
    }
}

fn snapshot_popup(ui: &mut Ui, id: &str, st: &mut WindowState, out: &mut Vec<Command>) {
    ui.set_min_width(280.0);
    ui.label(RichText::new("Snapshots").strong());
    let valid = valid_snapshot_name(&st.snapshot_name);
    ui.horizontal(|ui| {
        let edit = ui.add(
            TextEdit::singleline(&mut st.snapshot_name)
                .hint_text("Snapshot name")
                .char_limit(40)
                .desired_width(170.0),
        );
        let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let save = ui
            .add_enabled(valid, Button::new("Save"))
            .on_disabled_hover_text(NAME_RULE);
        if valid && (save.clicked() || enter) {
            out.push(Command::SaveSnapshot {
                id: id.to_string(),
                name: std::mem::take(&mut st.snapshot_name),
            });
            ui.close();
        }
    });
    if !valid && !st.snapshot_name.is_empty() {
        muted(ui, NAME_RULE);
    }
    ui.separator();
    if st.device.snapshots.is_empty() {
        muted(ui, "No snapshots yet");
    }
    ScrollArea::vertical().max_height(240.0).show(ui, |ui| {
        for s in &st.device.snapshots {
            ui.horizontal(|ui| {
                ui.label(truncate(&s.name, 40));
                muted(ui, format_bytes(s.size));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Restore").clicked() {
                        out.push(Command::LoadSnapshot {
                            id: id.to_string(),
                            name: s.name.clone(),
                        });
                        ui.close();
                    }
                });
            });
        }
    });
}

fn screen_ui(
    ui: &mut Ui,
    id: &str,
    st: &mut WindowState,
    now: f64,
    keys_to_device: bool,
    pointer_blocked: bool,
    out: &mut Vec<Command>,
) {
    let ctx = ui.ctx().clone();
    let area = ui.max_rect();
    // Owns the keyboard (see `keep_keyboard_on_screen`); a press on it takes
    // the keyboard back from a text field in the panel.
    let response = ui.interact(
        area,
        screen_id(id),
        Sense::CLICK | Sense::DRAG | Sense::FOCUSABLE,
    );
    if ctx.input(|i| i.pointer.primary_pressed()) && response.hovered() {
        ctx.memory_mut(|m| m.request_focus(screen_id(id)));
    }
    let display = layout_display(st);
    st.screen_area = Some(area);

    // Stream at the screen's size in physical pixels, re-requested once a
    // size change settles (a turn asks at once, see `turn_to_frames`).
    let fitted = fit_rect(area, display).size();
    if let Some(wanted) = stream_size(fitted * ctx.pixels_per_point(), display)
        && let Some((width, height)) = st.sizer.update(wanted, now)
    {
        out.push(Command::OpenStream {
            id: id.to_string(),
            width,
            height,
        });
        st.wait.stream_opened();
    }
    if st.sizer.settling() {
        ctx.request_repaint_after(Duration::from_secs_f64(RESIZE_SETTLE));
    }

    // The emulator sends frames already turned with the device; each is
    // drawn as it is.
    if let (Some(texture), Some(size)) = (&st.texture, st.frame_size) {
        paint_screen(ui.painter(), texture.id(), fit_rect(area, size));
    }
    // The Screen group's selected node (F14): outlined, mapped through the
    // current rotation. Drawing only: nothing goes to the device.
    st.tools.device.screen.display = display;
    if let (Some(size), Some(f)) = (st.frame_size, st.tools.device.screen.outline(display)) {
        paint_outline(ui, fit_rect(area, size), f);
    }

    let screen_off = st.device.state == RunState::Running && st.device.screen_on == Some(false);
    if pointer_blocked || screen_off {
        // A popup or the close dialog has the pointer, or the screen is off
        // and a click only wakes it: end any touch.
        if let Some(t) = st.touch.release() {
            out.push(t.command(id));
        }
        st.nav_press = None;
        // The screen state lags the key by up to a poll: a second click in
        // that time would turn the screen off again.
        let settled = st.wake_sent_at.is_none_or(|t| now - t >= WAKE_COOLDOWN);
        // A pointer click only: Enter on the focused screen goes to the device.
        if screen_off
            && !pointer_blocked
            && settled
            && response.clicked_by(egui::PointerButton::Primary)
        {
            st.wake_sent_at = Some(now);
            out.push(Command::Key {
                id: id.to_string(),
                key: KeyPress::Power,
            });
        }
    } else {
        nav_gesture_input(&ctx, area, display, id, st, out);
        pointer_input(&ctx, &response, area, display, id, st, out);
    }
    scroll_input(
        &ctx,
        &response,
        pointer_blocked || screen_off,
        now,
        id,
        st,
        out,
    );
    if keys_to_device {
        keyboard_input(&ctx, id, out);
    }

    if screen_off {
        veil(ui, area, "Screen off", &screen_off_hint());
    } else if st.wait.waiting() {
        status_pill(ui, area, "Waiting for the screen…");
    }
}

/// The outline of a selected UI node: `f` is `[left, top, right, bottom]`
/// as fractions of `picture` (the screen as drawn).
fn paint_outline(ui: &Ui, picture: Rect, f: [f32; 4]) {
    let at = |x: f32, y: f32| picture.min + vec2(x * picture.width(), y * picture.height());
    let [left, top, right, bottom] = f;
    let rect = Rect::from_min_max(at(left, top), at(right, bottom));
    let accent = crate::theme::palette_of(ui).accent;
    ui.painter().rect_stroke(
        rect,
        0.0,
        egui::Stroke::new(2.0, accent),
        egui::StrokeKind::Outside,
    );
}

/// Draws the screen texture into `rect`, unturned.
fn paint_screen(painter: &egui::Painter, texture: egui::TextureId, rect: Rect) {
    let corners = [
        rect.left_top(),
        rect.right_top(),
        rect.right_bottom(),
        rect.left_bottom(),
    ];
    let uvs = [
        Pos2::new(0.0, 0.0),
        Pos2::new(1.0, 0.0),
        Pos2::new(1.0, 1.0),
        Pos2::new(0.0, 1.0),
    ];
    let mut mesh = egui::Mesh::with_texture(texture);
    for (pos, uv) in corners.into_iter().zip(uvs) {
        mesh.vertices.push(egui::epaint::Vertex {
            pos,
            uv,
            color: Color32::WHITE,
        });
    }
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(0, 2, 3);
    painter.add(egui::Shape::mesh(mesh));
}

fn pointer_input(
    ctx: &Context,
    response: &egui::Response,
    area: Rect,
    display: (u32, u32),
    id: &str,
    st: &mut WindowState,
    out: &mut Vec<Command>,
) {
    let (pressed, down, pos, lost) = ctx.input(|i| {
        let lost = i.viewport().focused == Some(false)
            || i.events
                .iter()
                .any(|e| matches!(e, egui::Event::PointerGone));
        (
            i.pointer.primary_pressed(),
            i.pointer.primary_down(),
            i.pointer.interact_pos(),
            lost,
        )
    });
    // The release may never reach this window (focus moved away, the
    // pointer left): end the touch now.
    if lost {
        if let Some(t) = st.touch.release() {
            out.push(t.command(id));
        }
        return;
    }
    let to_device =
        |pos: Pos2| map_view_to_device((pos - area.min).into(), area.size().into(), display);
    // At most one touch per pass: the press, or the drag to the newest position.
    if pressed && response.hovered() {
        if let (Some(p), Some(at)) = (pos, pos.and_then(to_device)) {
            let at = snap_to_edge(at, p, fit_rect(area, display), display);
            out.push(st.touch.press(at).command(id));
        }
    } else if down && st.touch.is_down() {
        // Keep dragging along the edge when the pointer leaves the screen.
        let screen = fit_rect(area, display).shrink(0.5);
        if let Some(at) = pos.map(|p| screen.clamp(p)).and_then(to_device)
            && let Some(t) = st.touch.drag(at)
        {
            out.push(t.command(id));
        }
    }
    if !down && let Some(t) = st.touch.release() {
        out.push(t.command(id));
    }
}

/// A press this close (in points) to the screen's top or bottom edge starts
/// the touch at the exact edge row, so a swipe from the status bar or the
/// gesture area starts where Android expects it.
const EDGE_ZONE: f32 = 12.0;

/// `at` (device pixels of a press at `pos`), moved to the first or last row
/// when `pos` lies within [`EDGE_ZONE`] of the picture's top or bottom edge.
fn snap_to_edge(at: (i32, i32), pos: Pos2, picture: Rect, display: (u32, u32)) -> (i32, i32) {
    if pos.y - picture.top() < EDGE_ZONE {
        (at.0, 0)
    } else if picture.bottom() - pos.y < EDGE_ZONE {
        (at.0, display.1 as i32 - 1)
    } else {
        at
    }
}

/// A press that began on the blank part of the nav bar becomes a touch at the
/// bottom edge of the screen (below the pointer's column) once the pointer
/// moves up into the screen (sideways movement on the bar sends nothing); the drag then continues as any other. Released
/// without movement it is just a click: nothing is sent.
fn nav_gesture_input(
    ctx: &Context,
    area: Rect,
    display: (u32, u32),
    id: &str,
    st: &mut WindowState,
    out: &mut Vec<Command>,
) {
    let Some(start) = st.nav_press else {
        return;
    };
    let (down, pos) = ctx.input(|i| (i.pointer.primary_down(), i.pointer.interact_pos()));
    if !down {
        st.nav_press = None;
        return;
    }
    let picture = fit_rect(area, display);
    let moved = pos.is_some_and(|p| p.y < area.bottom());
    if st.touch.is_down() || !moved {
        return;
    }
    st.nav_press = None;
    let column = Pos2::new(
        start.x.clamp(picture.left(), picture.right() - 0.5),
        picture.bottom() - 0.5,
    );
    let to_device =
        |pos: Pos2| map_view_to_device((pos - area.min).into(), area.size().into(), display);
    if let Some(at) = to_device(column) {
        let at = (at.0, display.1 as i32 - 1);
        out.push(st.touch.press(at).command(id));
    }
}

/// Two-finger scrolling and the mouse wheel over the screen scroll the device.
fn scroll_input(
    ctx: &Context,
    response: &egui::Response,
    pointer_blocked: bool,
    now: f64,
    id: &str,
    st: &mut WindowState,
    out: &mut Vec<Command>,
) {
    if pointer_blocked || !response.hovered() {
        st.wheel.clear();
        return;
    }
    let delta = ctx.input(|i| i.smooth_scroll_delta);
    if let Some((dx, dy)) = st.wheel.add(delta, now) {
        out.push(Command::Scroll {
            id: id.to_string(),
            dx,
            dy,
        });
    }
    if st.wheel.is_pending() {
        // Flush the collected scroll even if no other event follows.
        ctx.request_repaint_after(Duration::from_secs_f64(WHEEL_WINDOW));
    }
}

fn keyboard_input(ctx: &Context, id: &str, out: &mut Vec<Command>) {
    let events = ctx.input(|i| i.events.clone());
    for event in events {
        match event {
            egui::Event::Text(text) | egui::Event::Paste(text) if !text.is_empty() => {
                out.push(Command::Text {
                    id: id.to_string(),
                    text,
                });
            }
            egui::Event::Key {
                key,
                pressed: true,
                modifiers,
                ..
            } if !modifiers.command && !modifiers.ctrl => {
                if let Some(key) = key_for_egui(key) {
                    out.push(Command::Key {
                        id: id.to_string(),
                        key,
                    });
                }
            }
            _ => {}
        }
    }
}

/// The second line of the "Screen off" overlay.
pub fn screen_off_hint() -> String {
    let key = shortcuts::shortcut_for(Tool::Power)
        .map(shortcuts::shortcut_text)
        .unwrap_or_default();
    format!("Click to wake it, or press {key}.")
}

/// Dims the screen with a title and a hint over it ("Screen off", "Drop to
/// install"). A click on the screen is handled with the screen's input.
fn veil(ui: &mut Ui, area: Rect, title: &str, hint: &str) {
    // Light text on a dark veil, whatever the theme.
    let (strong, soft) = (Color32::WHITE, Color32::from_gray(210));
    let painter = ui.painter();
    painter.rect_filled(area, 0.0, Color32::BLACK.gamma_multiply(0.6));
    let title = painter.layout_no_wrap(title.into(), egui::FontId::proportional(20.0), strong);
    let hint = painter.layout(
        hint.to_string(),
        egui::FontId::proportional(13.0),
        soft,
        (area.width() - 32.0).max(40.0),
    );
    let gap = 6.0;
    let top = area.center().y - (title.size().y + gap + hint.size().y) / 2.0;
    let title_pos = Pos2::new(area.center().x - title.size().x / 2.0, top);
    let hint_pos = Pos2::new(
        area.center().x - hint.size().x / 2.0,
        top + title.size().y + gap,
    );
    painter.galley(title_pos, title, strong);
    painter.galley(hint_pos, hint, soft);
}

/// Whether the Shell tab's terminal has the keyboard: like a text field, it
/// keeps keys from the device screen, and Escape, Tab and the arrows are its.
fn terminal_focused(ctx: &Context, id: &str) -> bool {
    ctx.memory(|m| m.has_focus(crate::panels::shell::terminal_id(id)))
}

/// The id of the device screen, which owns the keyboard.
pub fn screen_id(device: &str) -> Id {
    Id::unique(("screen", device))
}

/// Height of the notice strip over the screen.
const STRIP_HEIGHT: f32 = 26.0;

/// The notice strip over the top of the screen `area`, and its close button.
pub fn notice_strip(area: Rect) -> (Rect, Rect) {
    let strip = Rect::from_min_size(area.left_top(), vec2(area.width(), STRIP_HEIGHT));
    let close = Rect::from_min_max(
        Pos2::new(strip.right() - STRIP_HEIGHT, strip.top()),
        strip.right_bottom(),
    );
    (strip, close)
}

/// Where the notice strip goes while the panel is closed: over the top of
/// the device picture.
fn strip_area(ctx: &Context, st: &WindowState) -> Rect {
    st.screen_area
        .map_or_else(|| ctx.content_rect(), |a| fit_rect(a, layout_display(st)))
}

/// The keyboard belongs to the device screen: egui doesn't move the focus
/// with Tab, the arrows or Escape (those keys go to the device), and only a
/// text field the user clicked keeps it; a clicked button gives it back, so
/// Enter and Space never press a panel button as well as reaching the device.
fn keep_keyboard_on_screen(ctx: &Context, id: &str, text_focused: bool) {
    ctx.memory_mut(|m| {
        m.move_focus(egui::FocusDirection::None);
        if !text_focused {
            m.request_focus(screen_id(id));
        }
    });
}

/// A press on the notice strip's close button dismisses the notice; it and
/// its release touch nothing. True while that press lasts.
fn notice_close_press(ctx: &Context, st: &mut WindowState) -> bool {
    let (pressed, down, pos, now) = ctx.input(|i| {
        (
            i.pointer.primary_pressed(),
            i.pointer.primary_down(),
            i.pointer.interact_pos(),
            i.time,
        )
    });
    if pressed
        && !st.panel_visible
        && st.tools.notice(now).is_some()
        && pos.is_some_and(|p| notice_strip(strip_area(ctx, st)).1.contains(p))
    {
        st.tools.dismiss_notice();
        st.notice_press = true;
    }
    let blocked = st.notice_press;
    if !down && !pressed {
        st.notice_press = false;
    }
    blocked
}

/// The developer tools' notice while the panel is closed (an install by drop
/// or from the toolbar reports here): a slim strip painted over the top of
/// the screen. It takes no input, so touches reach the device; only its
/// close button (see `notice_close_press`) is not the device.
fn floating_notice(ctx: &Context, id: &str, st: &mut WindowState, now: f64, p: &Palette) {
    let Some(message) = st.tools.notice(now).cloned() else {
        return;
    };
    st.tools.repaint_for_notice(ctx, now);
    let (strip, close) = notice_strip(strip_area(ctx, st));
    let painter = ctx.layer_painter(egui::LayerId::new(
        egui::Order::Foreground,
        Id::unique(("tool-notice", id)),
    ));
    painter.rect_filled(strip, 0.0, p.elevated.gamma_multiply(0.94));
    let color = match message.kind {
        crate::widgets::MessageKind::Error => p.bad_text,
        crate::widgets::MessageKind::Info => p.text,
    };
    let text = if message.next_step.is_empty() {
        message.title.clone()
    } else {
        format!("{} {}", message.title, message.next_step)
    };
    let galley = painter.layout_no_wrap(
        truncate(&text, 200),
        egui::FontId::proportional(12.5),
        color,
    );
    let text_clip = Rect::from_min_max(strip.min, Pos2::new(close.left(), strip.bottom()));
    painter.with_clip_rect(text_clip).galley(
        Pos2::new(strip.left() + 8.0, strip.center().y - galley.size().y / 2.0),
        galley,
        color,
    );
    let c = close.center();
    let arm = 4.5;
    let stroke = egui::Stroke::new(1.5, p.text);
    painter.line_segment([c + vec2(-arm, -arm), c + vec2(arm, arm)], stroke);
    painter.line_segment([c + vec2(-arm, arm), c + vec2(arm, -arm)], stroke);
}

/// A short status ("Waiting for the screen…") at the top of the screen.
fn status_pill(ui: &mut Ui, area: Rect, text: &str) {
    let p = theme::palette_of(ui);
    let galley = ui
        .painter()
        .layout_no_wrap(text.into(), egui::FontId::proportional(13.0), p.text);
    let pill = Rect::from_center_size(
        Pos2::new(area.center().x, area.top() + 28.0),
        galley.size() + vec2(24.0, 12.0),
    );
    ui.painter()
        .rect_filled(pill, pill.height() / 2.0, p.elevated.gamma_multiply(0.92));
    ui.painter()
        .galley(pill.center() - galley.size() / 2.0, galley, p.text);
}

fn status_ui(ui: &mut Ui, id: &str, st: &mut WindowState, p: &Palette, out: &mut Vec<Command>) {
    let ctx = ui.ctx().clone();
    let state = st.device.state.clone();
    ui.add_space((ui.available_height() * 0.35).max(24.0));
    ui.vertical_centered(|ui| {
        ui.set_max_width((ui.available_width() - 32.0).max(120.0));
        let text = status_text(&state).unwrap_or_default();
        match &state {
            RunState::Starting | RunState::Booting | RunState::Stopping => {
                ui.spinner();
                ui.add_space(8.0);
                ui.label(RichText::new(text).color(state_color(p, &state)).size(15.0));
            }
            RunState::Stopped => {
                ui.label(RichText::new(text).size(15.0));
                ui.add_space(8.0);
                if primary_button(ui, true, "Start").clicked() {
                    out.push(crate::library::start_command(id, false));
                }
                if ui
                    .button(crate::library::START_WITH_CAPTURE)
                    .on_hover_text(
                        "Records the device's raw network traffic from boot into a .pcap file.",
                    )
                    .clicked()
                {
                    out.push(crate::library::start_command(id, true));
                }
                if ui.button("Close").clicked() {
                    close_stopped(&ctx, id, st);
                }
            }
            RunState::Failed(reason) => {
                ui.label(RichText::new(text).color(p.bad_text).size(15.0));
                ui.label(truncate(reason, 300));
                if let Some(details) = st.failure_details.as_deref().filter(|d| !d.is_empty()) {
                    egui::CollapsingHeader::new("Show details")
                        .id_salt("failure-details")
                        .show(ui, |ui| {
                            ScrollArea::vertical().max_height(200.0).show(ui, |ui| {
                                ui.label(
                                    RichText::new(truncate(details, 4000)).monospace().small(),
                                );
                            });
                        });
                }
                ui.add_space(8.0);
                if ui.button("Close").clicked() {
                    close_stopped(&ctx, id, st);
                }
            }
            RunState::Running => {}
        }
    });
}

fn close_dialog(ctx: &Context, id: &str, st: &mut WindowState, out: &mut Vec<Command>) {
    if let Some(prompt) = &mut st.close_prompt {
        let Some(choice) = workspace::close_prompt_ui(ctx, id, prompt) else {
            return;
        };
        let workspace_only = prompt.workspace_only;
        match prompt.choose(choice, id, out) {
            PromptStep::Stay => {}
            PromptStep::Proceed if workspace_only => {
                st.close_prompt = None;
                st.asking_close = false;
                end_workspace_link(id, out);
            }
            PromptStep::Proceed => {
                st.close_prompt = None;
                continue_close(ctx, st);
            }
            PromptStep::Cancelled => {
                st.close_prompt = None;
                st.asking_close = false;
            }
        }
        return;
    }
    let mut choice = None;
    let modal = Modal::new(Id::unique(("stop-device", id))).show(ctx, |ui| {
        ui.set_max_width(360.0);
        ui.heading("Stop this device?");
        muted(
            ui,
            "It can keep running in the background; open it again from the library.",
        );
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if primary_button(ui, true, "Stop").clicked() {
                choice = Some(CloseChoice::Stop);
            }
            if ui.button("Keep running in background").clicked() {
                choice = Some(CloseChoice::KeepRunning);
            }
            if ui.button("Cancel").clicked() {
                choice = Some(CloseChoice::Cancel);
            }
        });
    });
    if choice.is_none() && modal.should_close() {
        choice = Some(CloseChoice::Cancel);
    }
    let Some(choice) = choice else {
        return;
    };
    st.asking_close = false;
    let (command, close) = close_outcome(choice, id);
    out.extend(command);
    if close {
        close_window(ctx, st);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::PanelKind;
    use aemu_core::{DeviceKind, FormFactor, ToolCommand, WorkspaceCommand};

    #[test]
    fn key_mapping_basics() {
        let named = |s: &str| Some(KeyPress::Named(s.into()));
        assert_eq!(key_for_egui(egui::Key::Backspace), named("Backspace"));
        assert_eq!(key_for_egui(egui::Key::Enter), named("Enter"));
        assert_eq!(key_for_egui(egui::Key::ArrowUp), named("ArrowUp"));
        assert_eq!(key_for_egui(egui::Key::ArrowLeft), named("ArrowLeft"));
        // Letters arrive as text, not as keys.
        assert_eq!(key_for_egui(egui::Key::A), None);
        assert_eq!(key_for_egui(egui::Key::Space), None);
    }

    #[test]
    fn turning_swaps_the_display_size() {
        assert_eq!(turned_to((1080, 2400), false), (1080, 2400));
        assert_eq!(turned_to((1080, 2400), true), (2400, 1080));
        // A tablet that is landscape by default, shown in portrait.
        assert_eq!(turned_to((2560, 1600), false), (1600, 2560));
        assert_eq!(turned_to((2560, 1600), true), (2560, 1600));
        assert_eq!(turned_to((500, 500), true), (500, 500));
    }

    #[test]
    fn touches_map_to_device_pixels_in_both_orientations() {
        // Portrait: a 500x1000 view shows a 1080x2400 device scaled down
        // (the frame itself may be smaller still; touches use device pixels).
        let area = Rect::from_min_size(Pos2::new(0.0, 0.0), vec2(500.0, 1000.0));
        let display = turned_to((1080, 2400), false);
        let centre = area.center() - area.min;
        assert_eq!(
            map_view_to_device(centre.into(), area.size().into(), display),
            Some((540, 1200))
        );
        // Rotated: the frame is landscape, the same view is letterboxed
        // top and bottom and the far right edge is x = 2399.
        let wide = Rect::from_min_size(Pos2::ZERO, vec2(1000.0, 1000.0));
        let display = turned_to((1080, 2400), true);
        assert_eq!(display, (2400, 1080));
        let screen = fit_rect(wide, display);
        assert!((screen.height() - 450.0).abs() < 0.01);
        let (x, y) =
            map_view_to_device((999.9, 500.0), wide.size().into(), display).expect("inside");
        assert_eq!((x, y), (2399, 540));
        assert_eq!(
            map_view_to_device((500.0, 100.0), wide.size().into(), display),
            None,
            "the bar above the screen is not the device"
        );
    }

    #[test]
    fn fit_rect_letterboxes() {
        let area = Rect::from_min_size(Pos2::new(10.0, 0.0), vec2(500.0, 1000.0));
        let r = fit_rect(area, (1080, 2400));
        assert!((r.width() - 450.0).abs() < 0.01 && (r.height() - 1000.0).abs() < 0.01);
        assert!((r.left() - 35.0).abs() < 0.01);
    }

    #[test]
    fn window_size_fits_the_monitor() {
        // Portrait phone: 75% of a 1000-point-high monitor, plus the toolbar
        // and the navigation bar.
        let s = window_size_for((1080, 2400), Some(vec2(1600.0, 1000.0)));
        assert_eq!(
            s,
            vec2(
                (750.0f32 * 0.45).round() + TOOLBAR_WIDTH,
                750.0 + NAV_BAR_HEIGHT
            )
        );
        // Landscape would be 1687 wide: capped at 90% of the width.
        let s = window_size_for((2400, 1080), Some(vec2(1600.0, 1000.0)));
        assert_eq!(s.x, 1440.0);
        assert_eq!(
            s.y,
            toolbar::min_toolbar_height()
                .max(((1440.0 - TOOLBAR_WIDTH) / 2400.0 * 1080.0).round() + NAV_BAR_HEIGHT)
        );
        // Unknown monitor: a 900-point-high screen.
        assert_eq!(
            window_size_for((1080, 2400), None).y,
            900.0 + NAV_BAR_HEIGHT
        );
    }

    #[test]
    fn stream_size_is_capped_at_the_display() {
        assert_eq!(
            stream_size(vec2(800.0, 1600.0), (1080, 2400)),
            Some((800, 1600))
        );
        assert_eq!(
            stream_size(vec2(1600.0, 3000.0), (1080, 2400)),
            Some((1080, 2400))
        );
        assert_eq!(stream_size(vec2(0.0, 100.0), (1080, 2400)), None);
        assert_eq!(stream_size(vec2(f32::NAN, 100.0), (1080, 2400)), None);
    }

    #[test]
    fn fit_window_adds_the_bars_and_shrinks_only_to_fit() {
        let chrome = vec2(TOOLBAR_WIDTH, NAV_BAR_HEIGHT);
        let s = fit_window(vec2(889.0, 400.0), chrome, None);
        assert_eq!(s, vec2(889.0 + TOOLBAR_WIDTH, 400.0 + NAV_BAR_HEIGHT));
        let big = Some(vec2(2560.0, 1440.0));
        assert_eq!(fit_window(vec2(889.0, 400.0), chrome, big), s);
        // Too wide for an 800-point monitor (90% = 720): shrunk just enough.
        let s = fit_window(vec2(889.0, 400.0), chrome, Some(vec2(800.0, 1000.0)));
        assert_eq!(s.x, 720.0);
        // Too high for an 800-point monitor (90% = 720), aspect kept.
        let s = fit_window(vec2(400.0, 889.0), chrome, Some(vec2(1600.0, 800.0)));
        assert_eq!(s.y, 720.0);
        let screen = s - chrome;
        assert!(
            (screen.x / screen.y - 400.0 / 889.0).abs() < 0.01,
            "{screen:?}"
        );
    }

    #[test]
    fn stream_is_re_requested_only_after_the_size_settles() {
        let mut s = StreamSizer::default();
        assert_eq!(s.update((400, 800), 0.0), Some((400, 800)), "first at once");
        assert_eq!(s.update((400, 800), 0.1), None);
        // Resizing: sizes keep changing, nothing is sent.
        assert_eq!(s.update((410, 820), 0.2), None);
        assert_eq!(s.update((420, 840), 0.3), None);
        assert!(s.settling());
        assert_eq!(s.update((420, 840), 0.55), None, "only 0.25 s stable");
        assert_eq!(s.update((420, 840), 0.61), Some((420, 840)));
        assert!(!s.settling());
        // Back to the requested size before it settles: nothing to do.
        assert_eq!(s.update((500, 900), 1.0), None);
        assert_eq!(s.update((420, 840), 1.1), None);
        assert_eq!(s.update((420, 840), 2.0), None);
        // After the device stopped, the next stream opens at once.
        s.reset();
        assert_eq!(s.update((420, 840), 3.0), Some((420, 840)));
    }

    #[test]
    fn touch_tracker_sends_press_drag_release_without_repeats() {
        let mut t = TouchTracker::default();
        assert_eq!(t.release(), None, "no release without a press");
        assert_eq!(t.drag((1, 1)), None, "no drag without a press");
        assert_eq!(
            t.press((10, 20)),
            Touch {
                x: 10,
                y: 20,
                pressed: true
            }
        );
        assert_eq!(t.drag((10, 20)), None, "same point");
        assert_eq!(
            t.drag((12, 25)),
            Some(Touch {
                x: 12,
                y: 25,
                pressed: true
            })
        );
        assert_eq!(
            t.release(),
            Some(Touch {
                x: 12,
                y: 25,
                pressed: false
            })
        );
        assert!(!t.is_down());
    }

    #[test]
    fn wheel_deltas_are_accumulated() {
        let mut w = WheelAccumulator::default();
        for i in 0..10 {
            assert_eq!(w.add(vec2(0.0, 0.5), 1.0 + f64::from(i) * 0.001), None);
        }
        assert!(w.is_pending());
        // Once 16 ms have passed, one event carries the sum (5 points = 20 units).
        assert_eq!(w.add(Vec2::ZERO, 1.016), Some((0, 20)));
        assert!(!w.is_pending());
        assert_eq!(w.add(Vec2::ZERO, 1.1), None);
        // The next window starts with the next non-zero delta.
        assert_eq!(w.add(vec2(-1.0, 0.0), 2.0), None);
        assert_eq!(w.add(Vec2::ZERO, 2.02), Some((-4, 0)));
    }

    #[test]
    fn scrolling_over_the_screen_sends_scroll_commands() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        let centre = Pos2::new(200.0, 400.0);
        let run = |events: Vec<egui::Event>, time: f64| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(444.0, 800.0))),
                time: Some(time),
                events,
                ..Default::default()
            };
            let mut out = vec![];
            let mut output = ctx.run_ui(input, |ui| draw(ui, &w.id, &mut lock(&w.state), &mut out));
            output.textures_delta.clear();
            out
        };
        run(vec![egui::Event::PointerMoved(centre)], 1.0);
        let wheel = egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta: vec2(0.0, 40.0),
            phase: egui::TouchPhase::Move,
            source: egui::MouseWheelSource::Trackpad,
            modifiers: egui::Modifiers::NONE,
        };
        let mut sent = vec![];
        sent.extend(run(vec![wheel], 1.0));
        for step in 1..=20 {
            sent.extend(run(vec![], 1.0 + f64::from(step) * 0.05));
        }
        let total: i32 = sent
            .iter()
            .map(|c| match c {
                Command::Scroll { dx: 0, dy, .. } => *dy,
                other => panic!("unexpected {other:?}"),
            })
            .sum();
        // 40 points up the screen = 160 units, positive (content moves down).
        assert!((total - 160).abs() <= 1, "{total} {sent:?}");
    }

    /// Runs the accumulator over `steps` passes of 8 ms; returns the sent units.
    fn drain(w: &mut WheelAccumulator, mut ms: u32, steps: u32) -> Vec<(i32, i32)> {
        let mut sent = vec![];
        for _ in 0..steps {
            ms += 8;
            sent.extend(w.add(Vec2::ZERO, f64::from(ms) / 1000.0));
        }
        sent
    }

    #[test]
    fn gentle_scrolling_is_not_lost() {
        let mut w = WheelAccumulator::default();
        let mut sent = vec![];
        // 200 passes of 0.1 pt, 8 ms apart: 20 points, i.e. 80 units.
        for i in 0..200u32 {
            sent.extend(w.add(vec2(0.0, 0.1), f64::from(1000 + i * 8) / 1000.0));
        }
        sent.extend(drain(&mut w, 1000 + 200 * 8, 10));
        let total: i32 = sent.iter().map(|u| u.1).sum();
        assert!((total - 80).abs() <= 1, "{total} {sent:?}");
    }

    #[test]
    fn a_burst_above_the_cap_is_sent_in_several_events() {
        let mut w = WheelAccumulator::default();
        let mut sent = vec![];
        sent.extend(w.add(vec2(0.0, 400.0), 1.0));
        sent.extend(drain(&mut w, 1000, 20));
        assert!(sent.iter().all(|u| u.1 <= 1200), "{sent:?}");
        assert!(sent.len() >= 2, "{sent:?}");
        let total: i32 = sent.iter().map(|u| u.1).sum();
        assert!((total - 1600).abs() <= 1, "{total}");
        assert!(!w.is_pending());
    }

    #[test]
    fn a_cleared_accumulator_sends_nothing() {
        let mut w = WheelAccumulator::default();
        w.add(vec2(0.0, 3.0), 1.0);
        w.clear();
        assert!(!w.is_pending());
        assert_eq!(w.add(Vec2::ZERO, 2.0), None);
    }

    #[test]
    fn wheel_units_cap_and_keep_the_sign() {
        assert_eq!(wheel_units(vec2(0.5, -0.5)), (2, -2));
        assert_eq!(wheel_units(vec2(10_000.0, -10_000.0)), (1200, -1200));
        assert_eq!(wheel_units(Vec2::ZERO), (0, 0));
        assert_eq!(wheel_units(vec2(0.1, -0.1)), (0, 0));
    }

    /// A window of device `d` (stopped) with workspace "Bank app" open
    /// and `flows` unsaved, counted by its probe (which counts the calls).
    fn linked_window(flows: usize) -> (DeviceWindow, Arc<Mutex<usize>>) {
        linked_window_counting(Some(flows))
    }

    /// [`linked_window`] whose probe answers `flows` (`None`: the count
    /// failed).
    fn linked_window_counting(flows: Option<usize>) -> (DeviceWindow, Arc<Mutex<usize>>) {
        let calls = Arc::new(Mutex::new(0));
        let counted = calls.clone();
        let probe: UnsavedProbe = Arc::new(move |device: &str| {
            assert_eq!(device, "d");
            *counted.lock().unwrap() += 1;
            flows.map(|flows| aemu_core::UnsavedCounts {
                flows,
                ..Default::default()
            })
        });
        let w = DeviceWindow::new(device("d", RunState::Stopped), None).with_unsaved_probe(probe);
        assert!(w.set_workspace_link(Some(WorkspaceLink {
            id: "0123456789abcdef".into(),
            name: "Bank app".into(),
        })));
        (w, calls)
    }

    /// One pass in which the system asks to close the window.
    fn close_pass(ctx: &Context, w: &DeviceWindow) -> (Vec<Command>, egui::FullOutput) {
        let mut input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(444.0, 800.0))),
            ..Default::default()
        };
        let vp = input.viewports.entry(ViewportId::ROOT).or_default();
        vp.focused = Some(true);
        vp.events.push(egui::ViewportEvent::Close);
        let mut out = vec![];
        let mut output = ctx.run_ui(input, |ui| draw(ui, &w.id, &mut lock(&w.state), &mut out));
        output.textures_delta.clear();
        (out, output)
    }

    fn cancels_close(output: &egui::FullOutput) -> bool {
        output
            .viewport_output
            .values()
            .any(|v| v.commands.contains(&ViewportCommand::CancelClose))
    }

    #[test]
    fn close_with_unsaved_asks() {
        let ctx = Context::default();
        let (w, calls) = linked_window(3);
        // A stale count in the tab says nothing: the probe is asked.
        w.workspace_event(&aemu_core::Event::WorkspaceUnsaved {
            device: "d".into(),
            counts: aemu_core::UnsavedCounts::default(),
        });
        let (out, output) = close_pass(&ctx, &w);
        assert!(cancels_close(&output));
        assert_eq!(*calls.lock().unwrap(), 1);
        assert!(!w.is_closed());
        {
            let st = lock(&w.state);
            assert!(st.asking_close);
            assert_eq!(
                st.close_prompt
                    .as_ref()
                    .and_then(|p| p.counts)
                    .map(|c| c.flows),
                Some(3)
            );
        }
        assert!(
            !out.iter()
                .any(|c| matches!(c, Command::Workspace(WorkspaceCommand::Save { .. })))
        );
        // Nothing unsaved: a stopped device's window just closes.
        let ctx = Context::default();
        let (w, _) = linked_window(0);
        let (_, output) = close_pass(&ctx, &w);
        assert!(!cancels_close(&output));
        assert!(w.is_closed());
        // Close without saving: the window goes.
        let ctx = Context::default();
        let (w, _) = linked_window(3);
        close_pass(&ctx, &w);
        crate::workspaces::testing::click(&ctx, workspace::CLOSE_WITHOUT_SAVING, |ui| {
            draw(ui, "d", &mut lock(&w.state), &mut vec![]);
        });
        assert!(w.is_closed());
        // Cancel: it stays, and asks again next time.
        let ctx = Context::default();
        let (w, calls) = linked_window(3);
        close_pass(&ctx, &w);
        crate::workspaces::testing::click(&ctx, workspace::CANCEL, |ui| {
            draw(ui, "d", &mut lock(&w.state), &mut vec![]);
        });
        assert!(!w.is_closed());
        assert!(lock(&w.state).close_prompt.is_none());
        close_pass(&ctx, &w);
        assert_eq!(*calls.lock().unwrap(), 2);
    }

    fn close_workspace_sent(out: &[Command]) -> bool {
        out.iter().any(
            |c| matches!(c, Command::Workspace(WorkspaceCommand::Close { device }) if device == "d"),
        )
    }

    #[test]
    fn close_workspace_asks_about_unsaved_and_keeps_the_window() {
        // Nothing unsaved: it closes at once.
        let (w, _) = linked_window(0);
        let mut out = vec![];
        close_workspace("d", &mut lock(&w.state), &mut out);
        assert!(close_workspace_sent(&out));
        assert!(lock(&w.state).close_prompt.is_none());
        // Unsaved flows: asked first, nothing sent yet.
        let ctx = Context::default();
        let (w, _) = linked_window(3);
        let mut out = vec![];
        close_workspace("d", &mut lock(&w.state), &mut out);
        assert!(out.is_empty());
        assert!(lock(&w.state).close_prompt.is_some());
        pass(&ctx, &w, vec![]);
        let t = crate::workspaces::testing::texts(&ctx, |ui| {
            draw(ui, "d", &mut lock(&w.state), &mut vec![]);
        });
        assert!(
            t.iter()
                .any(|s| s.contains("Closing the workspace ends its link")),
            "{t:?}"
        );
        // Close without saving: the link ends, the window stays.
        let mut sent = vec![];
        crate::workspaces::testing::click(&ctx, workspace::CLOSE_WITHOUT_SAVING, |ui| {
            draw(ui, "d", &mut lock(&w.state), &mut sent);
        });
        assert!(close_workspace_sent(&sent), "{sent:?}");
        assert!(!w.is_closed());
        assert!(!lock(&w.state).asking_close);
        // Save and close workspace: the link ends once the Save is clean.
        let ctx = Context::default();
        let (w, _) = linked_window(3);
        close_workspace("d", &mut lock(&w.state), &mut vec![]);
        let mut sent = vec![];
        crate::workspaces::testing::click(&ctx, workspace::SAVE_AND_CLOSE, |ui| {
            draw(ui, "d", &mut lock(&w.state), &mut sent);
        });
        assert!(!close_workspace_sent(&sent));
        w.workspace_event(&aemu_core::Event::WorkspaceSaved {
            device: "d".into(),
            report: aemu_core::SaveReport::default(),
        });
        let sent = pass(&ctx, &w, vec![]);
        assert!(close_workspace_sent(&sent), "{sent:?}");
        assert!(!w.is_closed());
    }

    #[test]
    fn save_and_close_waits_for_saved() {
        let ctx = Context::default();
        let (w, _) = linked_window(3);
        close_pass(&ctx, &w);
        let mut sent = vec![];
        crate::workspaces::testing::click(&ctx, workspace::SAVE_AND_CLOSE, |ui| {
            draw(ui, "d", &mut lock(&w.state), &mut sent);
        });
        assert!(
            sent.iter().any(
                |c| matches!(c, Command::Workspace(WorkspaceCommand::Save { device }) if device == "d")
            ),
            "{sent:?}"
        );
        pass(&ctx, &w, vec![]);
        assert!(!w.is_closed(), "waits for the Save");
        // A failed Save keeps the window, with the error.
        w.workspace_event(&aemu_core::Event::WorkspaceSaveFailed {
            device: "d".into(),
            error: aemu_core::UserError {
                title: "Couldn't save to the workspace".into(),
                next_step: "Not enough free space".into(),
                details: String::new(),
            },
        });
        pass(&ctx, &w, vec![]);
        assert!(!w.is_closed());
        assert!(
            lock(&w.state)
                .close_prompt
                .as_ref()
                .and_then(|p| p.error.clone())
                .is_some()
        );
        // Saved: the window closes.
        crate::workspaces::testing::click(&ctx, workspace::SAVE_AND_CLOSE, |ui| {
            draw(ui, "d", &mut lock(&w.state), &mut vec![]);
        });
        w.workspace_event(&aemu_core::Event::WorkspaceSaved {
            device: "other".into(),
            report: aemu_core::SaveReport::default(),
        });
        pass(&ctx, &w, vec![]);
        assert!(!w.is_closed(), "another device's Save");
        w.workspace_event(&aemu_core::Event::WorkspaceSaved {
            device: "d".into(),
            report: aemu_core::SaveReport::default(),
        });
        pass(&ctx, &w, vec![]);
        assert!(w.is_closed());
    }

    #[test]
    fn save_and_close_stays_when_flows_are_still_streaming() {
        let ctx = Context::default();
        let (w, _) = linked_window(3);
        close_pass(&ctx, &w);
        crate::workspaces::testing::click(&ctx, workspace::SAVE_AND_CLOSE, |ui| {
            draw(ui, "d", &mut lock(&w.state), &mut vec![]);
        });
        w.workspace_event(&aemu_core::Event::WorkspaceSaved {
            device: "d".into(),
            report: aemu_core::SaveReport {
                part: Some("t-20261217-110000".into()),
                flows: 2,
                flows_streaming: 1,
                ..Default::default()
            },
        });
        pass(&ctx, &w, vec![]);
        assert!(!w.is_closed(), "a streaming flow would be lost");
        let t = crate::workspaces::testing::texts(&ctx, |ui| {
            draw(ui, "d", &mut lock(&w.state), &mut vec![]);
        });
        assert!(
            t.iter()
                .any(|s| s == "1 flow still streaming stays unsaved"),
            "{t:?}"
        );
        // Close anyway: the window goes.
        crate::workspaces::testing::click(&ctx, workspace::CLOSE_ANYWAY, |ui| {
            draw(ui, "d", &mut lock(&w.state), &mut vec![]);
        });
        assert!(w.is_closed());
        // Cancel instead: it stays, and asks again next time.
        let ctx = Context::default();
        let (w, calls) = linked_window(3);
        close_pass(&ctx, &w);
        crate::workspaces::testing::click(&ctx, workspace::SAVE_AND_CLOSE, |ui| {
            draw(ui, "d", &mut lock(&w.state), &mut vec![]);
        });
        w.workspace_event(&aemu_core::Event::WorkspaceSaved {
            device: "d".into(),
            report: aemu_core::SaveReport {
                traces_recording: 1,
                ..Default::default()
            },
        });
        pass(&ctx, &w, vec![]);
        crate::workspaces::testing::click(&ctx, workspace::CANCEL, |ui| {
            draw(ui, "d", &mut lock(&w.state), &mut vec![]);
        });
        assert!(!w.is_closed());
        assert!(lock(&w.state).close_prompt.is_none());
        close_pass(&ctx, &w);
        assert_eq!(*calls.lock().unwrap(), 2);
    }

    #[test]
    fn close_asks_when_the_count_fails() {
        let ctx = Context::default();
        let (w, _) = linked_window_counting(None);
        let (_, output) = close_pass(&ctx, &w);
        assert!(cancels_close(&output));
        assert!(!w.is_closed(), "fails closed");
        let t = crate::workspaces::testing::texts(&ctx, |ui| {
            draw(ui, "d", &mut lock(&w.state), &mut vec![]);
        });
        assert!(
            t.iter()
                .any(|s| s.starts_with(&format!("Bank app: {}", workspace::COULDNT_COUNT))),
            "{t:?}"
        );
    }

    #[test]
    fn notes_flush_when_the_window_closes() {
        let ctx = Context::default();
        let (w, _) = linked_window(0);
        w.workspace_event(&aemu_core::Event::WorkspaceDetails {
            id: "0123456789abcdef".into(),
            details: Box::new(crate::panels::workspace::tests::details()),
        });
        lock(&w.state).tools.workspace.notes.push_str(" typed");
        let out = pass(&ctx, &w, vec![]);
        assert!(
            !out.iter()
                .any(|c| matches!(c, Command::Workspace(WorkspaceCommand::SetNotes { .. }))),
            "waits a second"
        );
        let (out, _) = close_pass(&ctx, &w);
        assert!(w.is_closed());
        assert!(
            out.iter().any(|c| matches!(
                c,
                Command::Workspace(WorkspaceCommand::SetNotes { text, .. }) if text == "first line typed"
            )),
            "{out:?}"
        );
    }

    #[test]
    fn close_dialog_choices() {
        let (cmd, close) = close_outcome(CloseChoice::Stop, "d");
        assert!(matches!(cmd, Some(Command::StopDevice(id)) if id == "d"));
        assert!(close);
        assert!(matches!(
            close_outcome(CloseChoice::KeepRunning, "d"),
            (None, true)
        ));
        assert!(matches!(
            close_outcome(CloseChoice::Cancel, "d"),
            (None, false)
        ));
        assert!(close_needs_confirmation(&RunState::Running));
        assert!(close_needs_confirmation(&RunState::Booting));
        assert!(!close_needs_confirmation(&RunState::Stopped));
        assert!(!close_needs_confirmation(&RunState::Stopping));
        assert!(!close_needs_confirmation(&RunState::Failed("x".into())));
    }

    #[test]
    fn status_texts() {
        assert_eq!(status_text(&RunState::Starting), Some("Starting…"));
        assert_eq!(status_text(&RunState::Booting), Some("Booting Android…"));
        assert_eq!(status_text(&RunState::Running), None);
    }

    #[test]
    fn waiting_shows_before_the_first_frame_and_after_a_stream_ended() {
        let mut w = ScreenWait::default();
        assert!(!w.waiting(), "no stream, nothing to wait for");
        w.stream_opened();
        assert!(w.waiting(), "no first frame yet");
        w.frame();
        // A still screen sends no frames: that is not a reason to wait.
        assert!(!w.waiting());
        w.stream_ended();
        assert!(w.waiting());
        w.frame();
        assert!(!w.waiting());
        w.stream_ended();
        w.reset();
        assert!(!w.waiting(), "a stopped device waits for nothing");
    }

    #[test]
    fn highlights_reach_the_window_and_traffic_matches_are_pulled_once_per_change() {
        let w = DeviceWindow::new(device("d", RunState::Running), None);
        // A new window pulls the Traffic matches once.
        assert!(w.take_highlights_stale());
        assert!(!w.take_highlights_stale());
        w.traffic_event("d", &aemu_core::Event::HighlightsChanged);
        assert!(w.take_highlights_stale());
        assert!(!w.take_highlights_stale());
        let words = vec![aemu_core::HighlightWord {
            pattern: "abc".into(),
            regex: false,
            match_case: false,
            color: aemu_core::HighlightColor::Preset(aemu_core::PresetColor::Teal),
            on: true,
            session_only: false,
        }];
        let (matcher, problems) = aemu_core::Highlighter::compile(&words, 5);
        let state = aemu_core::HighlightsState {
            words,
            problems,
            matcher: Arc::new(matcher),
            warning: None,
        };
        assert!(w.set_highlights(&state), "new words: redraw");
        assert!(!w.set_highlights(&state), "the same state: nothing to do");
        let st = lock(&w.state);
        assert_eq!(st.tools.highlighter.generation(), 5);
        assert_eq!(st.tools.highlights.words.len(), 1);
        drop(st);
        let mut list = aemu_core::MatchList::default();
        list.push(aemu_core::MatchEntry {
            word: state.words[0].key(),
            source: aemu_core::HighlightSource::Traffic,
            time: String::new(),
            snippet: aemu_core::Snippet::of("abc", 0..3),
            hits: 1,
            capped: false,
            target: aemu_core::JumpTarget::Shell,
        });
        let dir = tempfile::tempdir().expect("dir");
        let store =
            aemu_core::FlowStore::new(dir.path().join("spill"), aemu_core::StoreLimits::default());
        w.update_traffic((Arc::new(store), 4), None);
        w.set_traffic_highlights(Arc::new(aemu_core::TrafficHighlights {
            epoch: 4,
            by_device: [("d".to_string(), Arc::new(list))].into_iter().collect(),
            ..Default::default()
        }));
        assert_eq!(
            lock(&w.state).tools.highlights_count("d"),
            1,
            "this window's device's matches count"
        );
    }

    #[test]
    fn highlights_are_handed_to_every_window_and_traffic_pulled_once() {
        let mut windows = BTreeMap::new();
        for id in ["a", "b"] {
            windows.insert(
                id.to_string(),
                DeviceWindow::new(device(id, RunState::Running), None),
            );
        }
        let words = vec![aemu_core::HighlightWord {
            pattern: "abc".into(),
            regex: false,
            match_case: false,
            color: aemu_core::HighlightColor::Preset(aemu_core::PresetColor::Teal),
            on: true,
            session_only: false,
        }];
        let (matcher, problems) = aemu_core::Highlighter::compile(&words, 7);
        let state = aemu_core::HighlightsState {
            words,
            problems,
            matcher: Arc::new(matcher),
            warning: None,
        };
        let pulls = std::cell::Cell::new(0);
        let pull = || {
            pulls.set(pulls.get() + 1);
            Arc::new(aemu_core::TrafficHighlights::default())
        };
        // New windows: the state and one pull for all.
        let repaint = hand_off_highlights(Some(&state), &windows, pull);
        assert_eq!(repaint.len(), 2);
        assert_eq!(pulls.get(), 1);
        for w in windows.values() {
            assert_eq!(lock(&w.state).tools.highlighter.generation(), 7);
        }
        // Nothing new: nothing to do.
        assert!(hand_off_highlights(Some(&state), &windows, pull).is_empty());
        assert_eq!(pulls.get(), 1);
        // A change pulls again, for the windows told.
        windows["a"].traffic_event("a", &aemu_core::Event::HighlightsChanged);
        let repaint = hand_off_highlights(Some(&state), &windows, pull);
        assert_eq!(repaint, vec![windows["a"].viewport()]);
        assert_eq!(pulls.get(), 2);
        // No state yet: the pull still happens.
        windows["b"].traffic_event("b", &aemu_core::Event::HighlightsChanged);
        assert_eq!(hand_off_highlights(None, &windows, pull).len(), 1);
        assert_eq!(pulls.get(), 3);
    }

    #[test]
    fn a_highlights_change_handed_off_is_pulled_in_the_same_pass() {
        let mut windows = BTreeMap::new();
        windows.insert(
            "a".to_string(),
            DeviceWindow::new(device("a", RunState::Running), None),
        );
        let pulls = std::cell::Cell::new(0);
        let pull = || {
            pulls.set(pulls.get() + 1);
            Arc::new(aemu_core::TrafficHighlights::default())
        };
        let mut events = vec![];
        // The new window's first pull.
        hand_off_events_and_highlights(&FakeFrames::default(), &mut events, &windows, None, pull);
        assert_eq!(pulls.get(), 1);
        // The worker's last change arrives with no other event after it:
        // the same pass pulls it and repaints the window.
        events.push(WindowEvent::Traffic(aemu_core::Event::HighlightsChanged));
        let (repaint, _) = hand_off_events_and_highlights(
            &FakeFrames::default(),
            &mut events,
            &windows,
            None,
            pull,
        );
        assert_eq!(pulls.get(), 2, "pulled in the pass that handed it off");
        assert!(repaint.contains(&windows["a"].viewport()));
        assert!(!windows["a"].take_highlights_stale());
    }

    #[test]
    fn an_ended_stream_shows_the_overlay_until_the_next_frame() {
        let ctx = Context::default();
        let w = DeviceWindow::new(device("d", RunState::Running), None);
        pass(&ctx, &w, vec![]);
        assert!(w.is_waiting());
        let frame = || Arc::new(Frame::validated(4, 8, 1, vec![0; 4 * 8 * 3]).expect("frame"));
        w.push_frame(frame());
        pass(&ctx, &w, vec![]);
        assert!(!w.is_waiting());
        w.stream_ended();
        assert!(w.is_waiting());
        w.push_frame(frame());
        pass(&ctx, &w, vec![]);
        assert!(!w.is_waiting());
    }

    fn device(id: &str, state: RunState) -> DeviceSummary {
        DeviceSummary {
            id: id.into(),
            display_name: id.into(),
            kind: DeviceKind::Research,
            form_factor: FormFactor::Phone,
            android_version: "16".into(),
            api_level: "36".into(),
            abi: "arm64-v8a".into(),
            resolution: (1080, 2400),
            state,
            last_used: None,
            disk_bytes: 0,
            snapshots: vec![],
            recording: false,
            ram_mb: None,
            cores: None,
            storage_gb: None,
            screen_on: None,
            chrome_fix: false,
        }
    }

    #[test]
    fn started_devices_open_when_running() {
        let mut p = PendingOpens::default();
        p.insert("a".into());
        p.insert("b".into());
        // The list may not show the start yet.
        assert!(
            p.take_ready(&[
                device("a", RunState::Stopped),
                device("b", RunState::Stopped)
            ])
            .is_empty()
        );
        assert!(
            p.take_ready(&[
                device("a", RunState::Booting),
                device("b", RunState::Starting)
            ])
            .is_empty()
        );
        // a runs; b failed while starting and is forgotten.
        assert_eq!(
            p.take_ready(&[
                device("a", RunState::Running),
                device("b", RunState::Failed("x".into()))
            ]),
            vec!["a".to_string()]
        );
        assert!(
            p.take_ready(&[
                device("a", RunState::Running),
                device("b", RunState::Running)
            ])
            .is_empty()
        );
        // A deleted device is forgotten too.
        p.insert("c".into());
        assert!(p.take_ready(&[]).is_empty());
        assert!(p.take_ready(&[device("c", RunState::Running)]).is_empty());
    }

    /// Runs one pass of the window's drawing code headless.
    fn pass(ctx: &Context, w: &DeviceWindow, events: Vec<egui::Event>) -> Vec<Command> {
        pass_with(ctx, w, events, true)
    }

    fn pass_with(
        ctx: &Context,
        w: &DeviceWindow,
        events: Vec<egui::Event>,
        focused: bool,
    ) -> Vec<Command> {
        let mut input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(444.0, 800.0))),
            events,
            ..Default::default()
        };
        input.viewports.entry(ViewportId::ROOT).or_default().focused = Some(focused);
        let mut out = vec![];
        let mut output = ctx.run_ui(input, |ui| draw(ui, &w.id, &mut lock(&w.state), &mut out));
        // No renderer here to apply the font and screen textures.
        output.textures_delta.clear();
        out
    }

    /// One pass at `time` seconds; returns the commands and the window's
    /// viewport commands.
    fn pass_at(
        ctx: &Context,
        w: &DeviceWindow,
        events: Vec<egui::Event>,
        time: f64,
    ) -> (Vec<Command>, Vec<ViewportCommand>) {
        pass_in(ctx, w, events, time, vec2(444.0, 800.0), None)
    }

    /// One pass in a window of `size` points on a monitor of `monitor`.
    fn pass_in(
        ctx: &Context,
        w: &DeviceWindow,
        events: Vec<egui::Event>,
        time: f64,
        size: Vec2,
        monitor: Option<Vec2>,
    ) -> (Vec<Command>, Vec<ViewportCommand>) {
        let (out, mut output) = run_pass(ctx, w, events, time, size, monitor);
        let viewport = output
            .viewport_output
            .remove(&ViewportId::ROOT)
            .map(|v| v.commands)
            .unwrap_or_default();
        (out, viewport)
    }

    /// [`pass_in`], returning egui's whole output.
    fn run_pass(
        ctx: &Context,
        w: &DeviceWindow,
        events: Vec<egui::Event>,
        time: f64,
        size: Vec2,
        monitor: Option<Vec2>,
    ) -> (Vec<Command>, egui::FullOutput) {
        let mut input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
            time: Some(time),
            events,
            ..Default::default()
        };
        let info = input.viewports.entry(ViewportId::ROOT).or_default();
        info.focused = Some(true);
        info.monitor_size = monitor;
        let mut out = vec![];
        let mut output = ctx.run_ui(input, |ui| draw(ui, &w.id, &mut lock(&w.state), &mut out));
        output.textures_delta.clear();
        (out, output)
    }

    /// Presses and releases `key` with ⌘ (Ctrl on Windows), and Shift if
    /// `shift` (without the release egui would call the next press a repeat).
    fn command_key(key: egui::Key, shift: bool) -> Vec<egui::Event> {
        let mut modifiers = egui::Modifiers::COMMAND;
        modifiers.shift = shift;
        let event = |pressed| egui::Event::Key {
            key,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers,
        };
        vec![event(true), event(false)]
    }

    #[test]
    fn shortcuts_never_reach_the_device() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        let out = pass(&ctx, &w, command_key(egui::Key::S, false));
        assert!(
            matches!(out.as_slice(), [Command::Screenshot(id)] if id == "d"),
            "{out:?}"
        );
        let out = pass(&ctx, &w, command_key(egui::Key::ArrowUp, false));
        assert!(
            matches!(
                out.as_slice(),
                [Command::Key {
                    key: KeyPress::VolumeUp,
                    ..
                }]
            ),
            "{out:?}"
        );
        let out = pass(&ctx, &w, command_key(egui::Key::Backspace, false));
        assert!(
            matches!(
                out.as_slice(),
                [Command::Key {
                    key: KeyPress::Back,
                    ..
                }]
            ),
            "{out:?}"
        );
        // Plain typing still reaches the device.
        let out = pass(
            &ctx,
            &w,
            vec![egui::Event::Text("s".into()), key(egui::Key::Backspace)],
        );
        assert!(
            matches!(out.as_slice(), [Command::Text { text, .. }, Command::Key { key: KeyPress::Named(k), .. }] if text == "s" && k == "Backspace"),
            "{out:?}"
        );
        // ⌘⇧S opens the snapshots popup, sends nothing.
        assert!(pass(&ctx, &w, command_key(egui::Key::S, true)).is_empty());
        pass(&ctx, &w, vec![]);
        assert!(egui::Popup::is_any_open(&ctx), "snapshots popup is open");
    }

    #[test]
    fn home_is_in_the_nav_bar_and_power_at_the_bottom_of_the_toolbar() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        let click_at = |pos: Pos2| {
            pass(&ctx, &w, vec![egui::Event::PointerMoved(pos)]);
            pass(&ctx, &w, vec![click(pos, true)]);
            pass(&ctx, &w, vec![click(pos, false)])
        };
        // The nav bar is the 40 points under the 400-point-wide screen.
        let out = click_at(Pos2::new(200.0, 800.0 - NAV_BAR_HEIGHT / 2.0));
        assert!(
            matches!(
                out.as_slice(),
                [Command::Key {
                    key: KeyPress::Home,
                    ..
                }]
            ),
            "{out:?}"
        );
        // Power is the lowest toolbar button (6-point margin, 36-point button).
        let out = click_at(Pos2::new(400.0 + TOOLBAR_WIDTH / 2.0, 800.0 - 6.0 - 18.0));
        assert!(
            matches!(
                out.as_slice(),
                [Command::Key {
                    key: KeyPress::Power,
                    ..
                }]
            ),
            "{out:?}"
        );
    }

    #[test]
    fn a_widget_holding_focus_blocks_neither_shortcuts_nor_typing() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        // A pass in which a focusable non-text widget (as a clicked button
        // can be) holds the focus before the window is drawn.
        let focused_pass = |events: Vec<egui::Event>| {
            let mut input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(444.0, 800.0))),
                time: Some(1.0),
                events,
                ..Default::default()
            };
            input.viewports.entry(ViewportId::ROOT).or_default().focused = Some(true);
            let mut out = vec![];
            let mut output = ctx.run_ui(input, |ui| {
                ui.allocate_response(vec2(1.0, 1.0), egui::Sense::click())
                    .request_focus();
                draw(ui, &w.id, &mut lock(&w.state), &mut out);
            });
            output.textures_delta.clear();
            out
        };
        focused_pass(vec![]);
        assert!(ctx.memory(|m| m.focused()).is_some());
        assert!(!ctx.text_edit_focused());
        let out = focused_pass(command_key(egui::Key::S, false));
        assert!(
            out.iter().any(|c| matches!(c, Command::Screenshot(_))),
            "{out:?}"
        );
        let out = focused_pass(vec![egui::Event::Text("a".into())]);
        assert!(
            matches!(out.as_slice(), [Command::Text { text, .. }] if text == "a"),
            "{out:?}"
        );
    }

    #[test]
    fn device_shortcuts_wait_for_a_running_device_but_library_works() {
        let ctx = Context::default();
        let w = DeviceWindow::new(device("d", RunState::Stopped), None);
        let (out, _) = pass_at(&ctx, &w, command_key(egui::Key::P, false), 1.0);
        assert!(out.is_empty(), "{out:?}");
        let (out, viewport) = pass_at(&ctx, &w, command_key(egui::Key::L, false), 1.1);
        assert!(out.is_empty(), "{out:?}");
        assert!(
            viewport.iter().any(|c| matches!(c, ViewportCommand::Focus)),
            "{viewport:?}"
        );
        assert!(
            w.take_library_shown(),
            "the app learns the library is shown"
        );
        // It also shows the library after closing it hid it.
        assert!(
            viewport
                .iter()
                .any(|c| matches!(c, ViewportCommand::Visible(true))),
            "{viewport:?}"
        );
    }

    /// The Files tab of a running window viewing a file of `bytes`, drawn
    /// a few times (the viewer in the window).
    fn viewing(ctx: &Context, bytes: &[u8]) -> (DeviceWindow, Vec2) {
        let (w, wide) = settled_panel(ctx, PanelKind::Files);
        lock(&w.state)
            .tools
            .files
            .open_found("d", "/sdcard/a.bin", &mut vec![]);
        w.apply_tool(ToolUpdate::FileContent {
            path: "/sdcard/a.bin".into(),
            facts: aemu_core::FileFacts::default(),
            bytes: bytes.to_vec().into(),
            truncated: false,
            sha256: Some(aemu_core::sha256_hex(bytes)),
        });
        lock(&w.state)
            .tools
            .files
            .viewer
            .as_mut()
            .expect("viewer")
            .settle();
        for i in 0..2 {
            pass_in(ctx, &w, vec![], 1.1 + f64::from(i) * 0.01, wide, None);
        }
        (w, wide)
    }

    /// The viewer's text editor, drawn in the window, with the keyboard.
    fn focused_editor(ctx: &Context) -> (DeviceWindow, Vec2, egui::Id) {
        let (w, wide) = viewing(ctx, b"abc");
        let edit = crate::panels::editor::edit_id(crate::panels::viewer::editor_id("d"));
        ctx.memory_mut(|m| m.request_focus(edit));
        pass_in(ctx, &w, vec![], 1.2, wide, None);
        pass_in(ctx, &w, vec![], 1.21, wide, None);
        assert!(ctx.text_edit_focused());
        (w, wide, edit)
    }

    /// The viewer's hex view, drawn in the window, with the keyboard.
    fn hex_with_the_keys(ctx: &Context) -> (DeviceWindow, Vec2) {
        let (w, wide) = viewing(ctx, &[0, 1, 2, 0xff]);
        {
            let mut st = lock(&w.state);
            let v = st.tools.files.viewer.as_mut().expect("viewer");
            v.give_hex_keys();
            assert!(v.has_keys());
        }
        assert!(lock(&w.state).tools.has_list_keys());
        (w, wide)
    }

    fn typing_and_clipboard() -> Vec<egui::Event> {
        vec![
            egui::Event::Text("x".into()),
            key(egui::Key::ArrowDown),
            key(egui::Key::Backspace),
            key(egui::Key::Enter),
            key(egui::Key::Tab),
            egui::Event::Paste("pasted".into()),
            egui::Event::Cut,
            key(egui::Key::Escape),
        ]
    }

    fn reaches_device(out: &[Command]) -> bool {
        out.iter()
            .any(|c| matches!(c, Command::Key { .. } | Command::Text { .. }))
    }

    #[test]
    fn editor_keys_never_reach_device() {
        let ctx = Context::default();
        let (w, wide, _) = focused_editor(&ctx);
        // Escape leaves the editor before the pass begins: it doesn't reach
        // the device as Back either.
        let (out, _) = pass_in(&ctx, &w, typing_and_clipboard(), 1.3, wide, None);
        assert!(!reaches_device(&out), "{out:?}");
    }

    #[test]
    fn hex_keys_never_reach_device() {
        let ctx = Context::default();
        let (w, wide) = hex_with_the_keys(&ctx);
        let (out, _) = pass_in(&ctx, &w, typing_and_clipboard(), 1.3, wide, None);
        assert!(!reaches_device(&out), "{out:?}");
        // Escape gave the keyboard back: the device has it again.
        assert!(!lock(&w.state).tools.has_list_keys());
        let (out, _) = pass_in(&ctx, &w, vec![key(egui::Key::ArrowDown)], 1.4, wide, None);
        assert!(reaches_device(&out), "{out:?}");
    }

    /// The Files tab of a running window showing `/sdcard` with two files.
    fn files_listed(ctx: &Context) -> (DeviceWindow, Vec2) {
        let (w, wide) = settled_panel(ctx, PanelKind::Files);
        let file = |name: &str| aemu_core::FileEntry {
            name: name.into(),
            display_name: name.into(),
            kind: aemu_core::FileKind::File,
            size: Some(10),
            mode: "-rw-r--r--".into(),
            owner: "root".into(),
            group: "root".into(),
            context: None,
            modified: "2026-12-15 10:02".into(),
            link_target: None,
            exact: true,
        };
        w.apply_tool(ToolUpdate::Files {
            path: "/sdcard".into(),
            listing: aemu_core::DirListing {
                entries: vec![file("a.txt"), file("b.txt")],
                truncated: false,
                hidden: 0,
            },
        });
        for i in 0..2 {
            pass_in(ctx, &w, vec![], 1.1 + f64::from(i) * 0.01, wide, None);
        }
        (w, wide)
    }

    fn files_listed_in(out: &[Command]) -> Vec<String> {
        out.iter()
            .filter_map(|c| match c {
                Command::Tool {
                    cmd: ToolCommand::ListFiles(p),
                    ..
                } => Some(p.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn list_keys_never_reach_device() {
        let ctx = Context::default();
        let (w, wide) = files_listed(&ctx);
        // A row was clicked: the list has the keyboard.
        lock(&w.state)
            .tools
            .files
            .nav
            .click(0, egui::Modifiers::NONE);
        let alt_left = egui::Event::Key {
            key: egui::Key::ArrowLeft,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::ALT,
        };
        let events = vec![
            key(egui::Key::ArrowDown),
            key(egui::Key::ArrowUp),
            egui::Event::Text("a".into()),
            alt_left,
            key(egui::Key::F5),
            key(egui::Key::Delete),
            key(egui::Key::Home),
        ];
        let (out, _) = pass_in(&ctx, &w, events, 1.3, wide, None);
        assert!(!reaches_device(&out), "{out:?}");
        // The Menu key and Shift+F10 open the row's menu, never the device.
        let shift_f10 = egui::Event::Key {
            key: egui::Key::F10,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::SHIFT,
        };
        let (out, _) = pass_in(&ctx, &w, vec![key(egui::Key::Menu)], 1.31, wide, None);
        assert!(!reaches_device(&out), "{out:?}");
        pass_in(&ctx, &w, vec![key(egui::Key::Escape)], 1.32, wide, None);
        let (out, _) = pass_in(&ctx, &w, vec![shift_f10], 1.33, wide, None);
        assert!(!reaches_device(&out), "{out:?}");
        pass_in(&ctx, &w, vec![key(egui::Key::Escape)], 1.34, wide, None);
        // ⌘L: the path field takes the keyboard; typing in it stays there.
        pass_in(&ctx, &w, command_key(egui::Key::L, false), 1.4, wide, None);
        assert!(!w.take_library_shown(), "⌘L edits the path here");
        assert!(lock(&w.state).tools.files.path_editing());
        pass_in(&ctx, &w, vec![], 1.45, wide, None);
        assert!(ctx.text_edit_focused());
        let typing = vec![
            egui::Event::Text("/data".into()),
            key(egui::Key::ArrowLeft),
            key(egui::Key::ArrowRight),
            key(egui::Key::Backspace),
        ];
        let (out, _) = pass_in(&ctx, &w, typing, 1.5, wide, None);
        assert!(!reaches_device(&out), "{out:?}");
        let (out, _) = pass_in(&ctx, &w, vec![key(egui::Key::Enter)], 1.6, wide, None);
        assert!(!reaches_device(&out), "{out:?}");
        assert_eq!(files_listed_in(&out), ["/dat"]);
    }

    /// ⌘⌫ is the window's Back, except while the Files list has the
    /// keyboard: there it asks to delete the selected items (plan decision 6).
    #[test]
    fn cmd_backspace_in_the_files_list_asks_to_delete_not_back() {
        let ctx = Context::default();
        let (w, wide) = files_listed(&ctx);
        // Row 1 is a.txt (".." is row 0).
        lock(&w.state)
            .tools
            .files
            .nav
            .click(1, egui::Modifiers::NONE);
        let events = command_key(egui::Key::Backspace, false);
        let (out, _) = pass_in(&ctx, &w, events, 1.3, wide, None);
        assert!(!reaches_device(&out), "not Back: {out:?}");
        let asked = lock(&w.state).tools.files.confirm_delete.clone();
        assert_eq!(
            asked,
            Some(vec![("a.txt".to_owned(), aemu_core::FileKind::File)])
        );
        // Without the list's keyboard it is Back again.
        lock(&w.state).tools.files.nav.release();
        let events = command_key(egui::Key::Backspace, false);
        let (out, _) = pass_in(&ctx, &w, events, 1.4, wide, None);
        assert!(reaches_device(&out), "Back: {out:?}");
    }

    /// ⌘C and ⌘V in the Files list mark and paste device files; neither
    /// the keys nor the host clipboard's text reach the device.
    #[test]
    fn cmd_c_and_cmd_v_in_the_files_list_never_reach_the_device() {
        let ctx = Context::default();
        let (w, wide) = files_listed(&ctx);
        lock(&w.state)
            .tools
            .files
            .nav
            .click(1, egui::Modifiers::NONE);
        let mut events = command_key(egui::Key::C, false);
        events.push(egui::Event::Copy);
        let (out, _) = pass_in(&ctx, &w, events, 1.3, wide, None);
        assert!(!reaches_device(&out), "{out:?}");
        let events = vec![egui::Event::Paste("from the Mac".into())];
        let (out, _) = pass_in(&ctx, &w, events, 1.4, wide, None);
        assert!(!reaches_device(&out), "{out:?}");
        assert!(
            out.iter().any(|c| matches!(
                c,
                Command::Tool { cmd: ToolCommand::PastePlan { dest, items, .. }, .. }
                    if dest == "/sdcard" && items == &["/sdcard/a.txt".to_owned()]
            )),
            "{out:?}"
        );
    }

    /// ⌘X marks for a move (its paths on the host clipboard, so the ⌘V
    /// that follows arrives as a Paste); the ⌘V asks to move, and nothing
    /// reaches the device.
    #[test]
    fn cmd_x_then_cmd_v_in_the_files_list_asks_to_move() {
        let ctx = Context::default();
        let (w, wide) = files_listed(&ctx);
        lock(&w.state)
            .tools
            .files
            .nav
            .click(2, egui::Modifiers::NONE);
        let (out, _) = pass_in(&ctx, &w, vec![egui::Event::Cut], 1.3, wide, None);
        assert!(!reaches_device(&out), "{out:?}");
        let events = vec![egui::Event::Paste("/sdcard/b.txt".into())];
        let (out, _) = pass_in(&ctx, &w, events, 1.4, wide, None);
        assert!(!reaches_device(&out), "{out:?}");
        assert!(
            out.iter().any(|c| matches!(
                c,
                Command::Tool {
                    cmd: ToolCommand::PastePlan { dest, items, mode: aemu_core::PasteMode::Move },
                    ..
                } if dest == "/sdcard" && items == &["/sdcard/b.txt".to_owned()]
            )),
            "{out:?}"
        );
    }

    #[test]
    fn files_dropped_without_paths_say_so() {
        let ctx = Context::default();
        let (w, _) = files_listed(&ctx);
        let out = pass_raw(&ctx, &w, &[""]);
        assert!(out.is_empty(), "{out:?}");
        let notice = lock(&w.state).tools.notice.clone().expect("a notice");
        assert_eq!(notice.title, crate::panels::files::dnd::NO_PATHS);
    }

    #[test]
    fn cmd_r_and_cmd_l_are_the_files_lists_else_rotate_and_library() {
        let ctx = Context::default();
        let (w, wide) = files_listed(&ctx);
        let (out, _) = pass_in(&ctx, &w, command_key(egui::Key::R, false), 1.3, wide, None);
        assert_eq!(files_listed_in(&out), ["/sdcard"], "⌘R reads the folder");
        assert!(
            !out.iter().any(|c| matches!(c, Command::Rotate(_))),
            "{out:?}"
        );
        // With the viewer on show they are Rotate and Library again.
        lock(&w.state)
            .tools
            .files
            .open_found("d", "/sdcard/a.txt", &mut vec![]);
        pass_in(&ctx, &w, vec![], 1.4, wide, None);
        let (out, _) = pass_in(&ctx, &w, command_key(egui::Key::R, false), 1.5, wide, None);
        assert!(
            out.iter().any(|c| matches!(c, Command::Rotate(_))),
            "{out:?}"
        );
        pass_in(&ctx, &w, command_key(egui::Key::L, false), 1.6, wide, None);
        assert!(w.take_library_shown());
    }

    #[test]
    fn cmd_l_is_the_focused_editors_else_the_library() {
        let ctx = Context::default();
        let (w, wide, edit) = focused_editor(&ctx);
        pass_in(&ctx, &w, command_key(egui::Key::L, false), 1.3, wide, None);
        assert!(!w.take_library_shown(), "⌘L is the editor's Go to line");
        pass_in(&ctx, &w, vec![], 1.35, wide, None);
        // Go to line's field has the keyboard now (part of the editor):
        // nothing of the editor keeps it once it is given up.
        ctx.memory_mut(|m| {
            m.surrender_focus(edit);
            if let Some(f) = m.focused() {
                m.surrender_focus(f);
            }
        });
        pass_in(&ctx, &w, vec![], 1.4, wide, None);
        assert!(!ctx.text_edit_focused());
        pass_in(&ctx, &w, command_key(egui::Key::L, false), 1.5, wide, None);
        assert!(w.take_library_shown(), "without the editor ⌘L is Library");
    }

    #[test]
    fn cmd_l_is_the_hex_views_while_it_has_the_keys_else_the_library() {
        let ctx = Context::default();
        let (w, wide) = hex_with_the_keys(&ctx);
        pass_in(&ctx, &w, command_key(egui::Key::L, false), 1.3, wide, None);
        assert!(!w.take_library_shown(), "⌘L is the hex view's Go to");
        lock(&w.state).tools.release_keys();
        // (Go to's field took the keyboard: give it back first.)
        ctx.memory_mut(|m| {
            if let Some(f) = m.focused() {
                m.surrender_focus(f);
            }
        });
        pass_in(&ctx, &w, vec![], 1.4, wide, None);
        pass_in(&ctx, &w, command_key(egui::Key::L, false), 1.5, wide, None);
        assert!(w.take_library_shown(), "without the keys ⌘L is Library");
    }

    fn screenshot_sent(out: &[Command]) -> bool {
        out.iter().any(|c| matches!(c, Command::Screenshot(_)))
    }

    fn asking_save(w: &DeviceWindow) -> bool {
        lock(&w.state)
            .tools
            .files
            .viewer
            .as_ref()
            .is_some_and(crate::panels::viewer::Viewer::is_asking_save)
    }

    #[test]
    fn cmd_s_in_a_focused_editor_opens_the_save_confirm() {
        let ctx = Context::default();
        let (w, wide, _) = focused_editor(&ctx);
        let (out, _) = pass_in(&ctx, &w, command_key(egui::Key::S, false), 1.3, wide, None);
        assert!(!screenshot_sent(&out), "{out:?}");
        assert!(asking_save(&w), "⌘S is the editor's Save");
        let (_, output) = run_pass(&ctx, &w, vec![], 1.35, wide, None);
        assert!(text_rect(&output, "Save a.bin on d?").is_some());
        // The hex view with the keyboard too.
        let ctx = Context::default();
        let (w, wide) = hex_with_the_keys(&ctx);
        let (out, _) = pass_in(&ctx, &w, command_key(egui::Key::S, false), 1.3, wide, None);
        assert!(!screenshot_sent(&out), "{out:?}");
        assert!(asking_save(&w), "⌘S is the hex view's Save");
    }

    /// A running window viewing `/sdcard/a.bin` with its text edited,
    /// linked to workspace "Bank app" with 3 unsaved flows; the probe
    /// counts its calls.
    fn edited_linked_window(ctx: &Context) -> (DeviceWindow, Vec2, Arc<Mutex<usize>>) {
        let (w, wide) = viewing(ctx, b"abc");
        set_viewer_text(&w, "abcd");
        let calls = Arc::new(Mutex::new(0));
        let counted = calls.clone();
        let probe: UnsavedProbe = Arc::new(move |_: &str| {
            *counted.lock().unwrap() += 1;
            Some(aemu_core::UnsavedCounts {
                flows: 3,
                ..Default::default()
            })
        });
        lock(&w.state).unsaved_probe = Some(probe);
        assert!(w.set_workspace_link(Some(WorkspaceLink {
            id: "0123456789abcdef".into(),
            name: "Bank app".into(),
        })));
        (w, wide, calls)
    }

    fn set_viewer_text(w: &DeviceWindow, text: &str) {
        lock(&w.state)
            .tools
            .files
            .viewer
            .as_mut()
            .expect("viewer")
            .set_text(text);
    }

    fn edits_then(w: &DeviceWindow) -> Option<AfterEdits> {
        lock(&w.state)
            .tools
            .files
            .edits_prompt
            .as_ref()
            .map(|p| p.then.clone())
    }

    #[test]
    fn window_close_asks_before_workspace_prompt() {
        let ctx = Context::default();
        let (w, wide, calls) = edited_linked_window(&ctx);
        let mut input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, wide)),
            time: Some(1.3),
            ..Default::default()
        };
        let vp = input.viewports.entry(ViewportId::ROOT).or_default();
        vp.focused = Some(true);
        vp.events.push(egui::ViewportEvent::Close);
        let mut output = ctx.run_ui(input, |ui| {
            draw(ui, &w.id, &mut lock(&w.state), &mut vec![]);
        });
        output.textures_delta.clear();
        assert!(cancels_close(&output));
        assert_eq!(edits_then(&w), Some(AfterEdits::CloseWindow));
        assert!(lock(&w.state).close_prompt.is_none(), "edits first");
        assert_eq!(*calls.lock().unwrap(), 0, "the workspace isn't asked yet");
        let (_, output) = run_pass(&ctx, &w, vec![], 1.31, wide, None);
        assert!(text_rect(&output, "Save your edits to a.bin?").is_some());
        // Discard: the workspace prompt comes next.
        let mut out = vec![];
        edits_chosen(
            &ctx,
            "d",
            &mut lock(&w.state),
            PromptChoice::Discard,
            &mut out,
        );
        assert!(out.is_empty(), "{out:?}");
        assert!(lock(&w.state).tools.files.viewer.is_none());
        assert!(lock(&w.state).close_prompt.is_some(), "then the workspace");
        assert_eq!(*calls.lock().unwrap(), 1);
        assert!(!w.is_closed());
        // Cancel at the edits: nothing else is asked.
        let ctx = Context::default();
        let (w, wide, calls) = edited_linked_window(&ctx);
        assert!(
            lock(&w.state)
                .tools
                .files
                .ask_edits(AfterEdits::CloseWindow)
        );
        let mut out = vec![];
        edits_chosen(
            &ctx,
            "d",
            &mut lock(&w.state),
            PromptChoice::Cancel,
            &mut out,
        );
        run_pass(&ctx, &w, vec![], 1.4, wide, None);
        assert!(lock(&w.state).close_prompt.is_none());
        assert_eq!(*calls.lock().unwrap(), 0);
        assert!(!w.is_closed());
        assert!(w.unsaved_edit().is_some());
    }

    /// Fix round 1, I-2: Close workspace only ends the workspace's link; the
    /// open file and its unsaved edits (a Database view's changes too) stay
    /// as they are, so nothing is dropped there and nothing needs asking.
    #[test]
    fn close_workspace_keeps_the_open_file_and_its_edits() {
        let ctx = Context::default();
        let (w, _, _) = edited_linked_window(&ctx);
        let mut out = vec![];
        close_workspace("d", &mut lock(&w.state), &mut out);
        let st = lock(&w.state);
        assert!(st.tools.files.viewer.is_some(), "the file stays open");
        assert!(st.tools.files.unsaved_edit().is_some(), "its edits stay");
        assert!(st.tools.files.edits_prompt.is_none());
    }

    #[test]
    fn quit_save_also_saves_a_prompt_already_asking() {
        let ctx = Context::default();
        let (w, _) = viewing(&ctx, b"abc");
        set_viewer_text(&w, "abcd");
        assert!(w.hold_for_edits(&Command::StopDevice("d".into())));
        // Another file than the quit prompt named: nothing is written.
        assert!(w.save_edit_now("/sdcard/other.bin").is_none());
        assert_eq!(w.edit_save(), EditSave::Failed, "still unsaved");
        let out = w.save_edit_now("/sdcard/a.bin").expect("the named file");
        assert!(
            out.iter().any(|c| matches!(
                c,
                Command::Tool {
                    cmd: aemu_core::ToolCommand::SaveFile(_),
                    ..
                }
            )),
            "{out:?}"
        );
        assert_eq!(w.edit_save(), EditSave::Saving);
    }

    #[test]
    fn stop_and_delete_ask() {
        // No edits: nothing is held.
        let ctx = Context::default();
        let (w, wide) = viewing(&ctx, b"abc");
        assert_eq!(w.unsaved_edit(), None);
        assert!(!w.hold_for_edits(&Command::StopDevice("d".into())));
        // Stop with edits: asked; Discard sends the Stop.
        set_viewer_text(&w, "abcd");
        assert_eq!(w.unsaved_edit().as_deref(), Some("a.bin"));
        assert!(w.hold_for_edits(&Command::StopDevice("d".into())));
        assert_eq!(edits_then(&w), Some(AfterEdits::Device(DeviceAction::Stop)));
        run_pass(&ctx, &w, vec![], 1.29, wide, None);
        let (_, output) = run_pass(&ctx, &w, vec![], 1.3, wide, None);
        assert!(text_rect(&output, "Save your edits to a.bin?").is_some());
        let mut out = vec![];
        edits_chosen(
            &ctx,
            "d",
            &mut lock(&w.state),
            PromptChoice::Discard,
            &mut out,
        );
        assert!(
            matches!(out.as_slice(), [Command::StopDevice(id)] if id == "d"),
            "{out:?}"
        );
        // Delete with Save: the file is saved first, then the Delete goes.
        let ctx = Context::default();
        let (w, wide) = viewing(&ctx, b"abc");
        set_viewer_text(&w, "abcd");
        assert!(w.hold_for_edits(&Command::DeleteDevice("d".into())));
        let mut out = vec![];
        edits_chosen(&ctx, "d", &mut lock(&w.state), PromptChoice::Save, &mut out);
        let request = out
            .iter()
            .find_map(|c| match c {
                Command::Tool {
                    cmd: ToolCommand::SaveFile(r),
                    ..
                } => Some(r.request),
                _ => None,
            })
            .expect("saved first");
        assert!(!out.iter().any(|c| matches!(c, Command::DeleteDevice(_))));
        w.apply_tool(ToolUpdate::FileSaved {
            path: "/sdcard/a.bin".into(),
            request,
            sha256: aemu_core::sha256_hex(b"abcd"),
            backup: None,
            pruned: 0,
        });
        let (out, _) = pass_in(&ctx, &w, vec![], 1.4, wide, None);
        assert!(
            out.iter()
                .any(|c| matches!(c, Command::DeleteDevice(id) if id == "d")),
            "{out:?}"
        );
        assert_eq!(edits_then(&w), None);
    }

    fn inner_sizes(viewport: &[ViewportCommand]) -> Vec<Vec2> {
        viewport
            .iter()
            .filter_map(|c| match c {
                ViewportCommand::InnerSize(s) => Some(*s),
                _ => None,
            })
            .collect()
    }

    fn push(w: &DeviceWindow, width: u32, height: u32) {
        let frame = Frame::validated(width, height, 1, vec![0; (width * height * 3) as usize])
            .expect("frame");
        w.push_frame(Arc::new(frame));
    }

    fn is_stream(c: &Command, w: u32, h: u32) -> bool {
        matches!(c, Command::OpenStream { width, height, .. } if (*width, *height) == (w, h))
    }

    #[test]
    fn the_window_cannot_be_resized() {
        let w = DeviceWindow::new(device("d", RunState::Running), None);
        let b = w.viewport_builder();
        assert_eq!(b.resizable, Some(false));
        assert_eq!(b.maximize_button, Some(false));
        assert_eq!(b.min_inner_size, None, "rotation may make it lower");
    }

    #[test]
    fn the_screen_has_the_device_aspect_in_both_orientations() {
        let ctx = Context::default();
        let monitor = Some(vec2(1600.0, 1000.0));
        let w = DeviceWindow::new(device("d", RunState::Running), monitor);
        let portrait = w.initial_size;
        let aspect = |w: &DeviceWindow| {
            let a = lock(&w.state).screen_area.expect("screen drawn");
            a.width() / a.height()
        };
        push(&w, 338, 750);
        pass_in(&ctx, &w, vec![], 1.0, portrait, monitor);
        assert!(
            (aspect(&w) - 1080.0 / 2400.0).abs() < 0.005,
            "{}",
            aspect(&w)
        );
        push(&w, 750, 338);
        let (_, viewport) = pass_in(&ctx, &w, vec![], 1.1, portrait, monitor);
        let landscape = inner_sizes(&viewport)[0];
        pass_in(&ctx, &w, vec![], 1.2, landscape, monitor);
        assert!(
            (aspect(&w) - 2400.0 / 1080.0).abs() < 0.005,
            "{}",
            aspect(&w)
        );
        // The same scale: the long side stays 750 points.
        let a = lock(&w.state).screen_area.expect("screen drawn");
        assert!((a.width() - 750.0).abs() < 0.6, "{a:?}");
    }

    #[test]
    fn turning_back_never_shrinks_the_phone_even_if_landscape_had_to() {
        let ctx = Context::default();
        // 800 points wide: the landscape screen must shrink to fit.
        let monitor = Some(vec2(800.0, 1000.0));
        let w = DeviceWindow::new(device("d", RunState::Running), monitor);
        let portrait = w.initial_size;
        push(&w, 338, 750);
        pass_in(&ctx, &w, vec![], 1.0, portrait, monitor);
        push(&w, 750, 338);
        let (_, viewport) = pass_in(&ctx, &w, vec![], 1.1, portrait, monitor);
        let landscape = inner_sizes(&viewport)[0];
        assert!(landscape.x <= 720.5, "{landscape:?}");
        // The system made the window a point wider than asked, so the turn
        // can't simply be undone; the phone still gets its old size back.
        let given = landscape + vec2(1.0, 0.0);
        pass_in(&ctx, &w, vec![], 1.2, given, monitor);
        push(&w, 338, 750);
        let (_, viewport) = pass_in(&ctx, &w, vec![], 2.0, given, monitor);
        let back = inner_sizes(&viewport)[0];
        assert!((back - portrait).length() < 1.0, "{back:?} vs {portrait:?}");
    }

    #[test]
    fn rotate_only_asks_the_device_and_its_frames_turn_the_window() {
        let ctx = Context::default();
        // 444 x 800: the portrait screen is 342 x 760 points.
        let w = running_window(&ctx);
        let portrait = vec2(444.0, 800.0);
        let landscape = vec2(760.0 + TOOLBAR_WIDTH, 342.0 + NAV_BAR_HEIGHT);
        // Rotate leaves the window alone until the device's frames turn.
        let (out, viewport) = pass_in(
            &ctx,
            &w,
            command_key(egui::Key::R, false),
            1.0,
            portrait,
            None,
        );
        assert!(
            matches!(out.as_slice(), [Command::Rotate(id)] if id == "d"),
            "{out:?}"
        );
        assert!(inner_sizes(&viewport).is_empty(), "{viewport:?}");
        // A portrait frame changes nothing.
        push(&w, 342, 760);
        let (out, viewport) = pass_in(&ctx, &w, vec![], 1.1, portrait, None);
        assert!(out.is_empty() && inner_sizes(&viewport).is_empty());
        // The first landscape frame (still at the portrait stream's size)
        // turns the window at the device's scale and asks for the stream at
        // the turned size at once.
        push(&w, 342, 154);
        let (out, viewport) = pass_in(&ctx, &w, vec![], 1.2, portrait, None);
        assert_eq!(inner_sizes(&viewport), [landscape]);
        assert!(
            matches!(out.as_slice(), [s] if is_stream(s, 760, 342)),
            "{out:?}"
        );
        // Landscape frames in the turned window: nothing more to do.
        push(&w, 760, 342);
        let (out, viewport) = pass_in(&ctx, &w, vec![], 1.3, landscape, None);
        assert!(
            out.is_empty() && inner_sizes(&viewport).is_empty(),
            "{out:?} {viewport:?}"
        );
        // A portrait frame turns it back to exactly the old size.
        push(&w, 154, 342);
        let (out, viewport) = pass_in(&ctx, &w, vec![], 2.0, landscape, None);
        assert_eq!(inner_sizes(&viewport), [portrait]);
        assert!(
            matches!(out.as_slice(), [s] if is_stream(s, 342, 760)),
            "{out:?}"
        );
        push(&w, 342, 760);
        let (out, viewport) = pass_in(&ctx, &w, vec![], 2.1, portrait, None);
        assert!(
            out.is_empty() && inner_sizes(&viewport).is_empty(),
            "{out:?} {viewport:?}"
        );
    }

    /// F14: the Screen group's selected node is outlined on the screen as
    /// drawn, and drawing it sends nothing to the device.
    #[test]
    fn selected_ui_node_outlined_and_no_input_sent() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        let xml = br#"<hierarchy><node class="a.B" bounds="[108,240][540,1200]"/></hierarchy>"#;
        let nodes = aemu_core::parse_ui_tree(xml).expect("parsed");
        {
            let mut st = lock(&w.state);
            st.tools.device.screen.answered((1080, 2400), nodes, vec![]);
            st.tools.device.screen.select(0);
        }
        let (out, output) = run_pass(&ctx, &w, vec![], 1.0, vec2(444.0, 800.0), None);
        assert!(
            !out.iter().any(|c| matches!(
                c,
                Command::Touch { .. } | Command::Key { .. } | Command::Scroll { .. }
            )),
            "{out:?}"
        );
        assert_eq!(lock(&w.state).tools.device.screen.display, (1080, 2400));
        let mesh = screen_mesh(&w, &output).expect("the screen is drawn");
        let picture = mesh.calc_bounds();
        let outline = output
            .shapes
            .iter()
            .find_map(|c| match &c.shape {
                egui::Shape::Rect(r) if r.stroke.width == 2.0 => Some(r.rect),
                _ => None,
            })
            .expect("an outline");
        let near = |a: f32, b: f32| (a - b).abs() < 1.0;
        assert!(
            near(outline.left(), picture.left() + 0.1 * picture.width())
                && near(outline.top(), picture.top() + 0.1 * picture.height())
                && near(outline.right(), picture.left() + 0.5 * picture.width())
                && near(outline.bottom(), picture.top() + 0.5 * picture.height()),
            "{outline:?} in {picture:?}"
        );
    }

    #[test]
    fn landscape_frames_are_drawn_unturned_and_touches_reach_the_corners() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        // The emulator sends the landscape image already turned.
        push(&w, 760, 342);
        let (_, viewport) = pass_in(&ctx, &w, vec![], 1.0, vec2(444.0, 800.0), None);
        let landscape = inner_sizes(&viewport)[0];
        let (_, output) = run_pass(&ctx, &w, vec![], 1.1, landscape, None);
        let screen = Rect::from_min_size(Pos2::ZERO, vec2(760.0, 342.0));
        let mesh = screen_mesh(&w, &output).expect("the screen is drawn");
        assert_unturned(&mesh, screen);
        // The bottom-right corner of the screen is the device's bottom-right.
        let corner = screen.right_bottom() - vec2(0.2, 0.2);
        run_pass(
            &ctx,
            &w,
            vec![egui::Event::PointerMoved(corner)],
            1.2,
            landscape,
            None,
        );
        let (out, _) = run_pass(&ctx, &w, vec![click(corner, true)], 1.3, landscape, None);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Touch {
                    x: 2398..=2399,
                    y: 1078..=1079,
                    pressed: true,
                    ..
                }]
            ),
            "{out:?}"
        );
    }

    /// The screen mesh of the pass, if drawn.
    fn screen_mesh(w: &DeviceWindow, output: &egui::FullOutput) -> Option<egui::Mesh> {
        let texture = lock(&w.state).texture.as_ref()?.id();
        output.shapes.iter().find_map(|c| match &c.shape {
            egui::Shape::Mesh(m) if m.texture_id == texture => Some((**m).clone()),
            _ => None,
        })
    }

    fn shows_text(output: &egui::FullOutput, text: &str) -> bool {
        output.shapes.iter().any(|c| match &c.shape {
            egui::Shape::Text(t) => t.galley.text() == text,
            _ => false,
        })
    }

    /// Checks that `mesh` draws the image unturned into `rect`.
    fn assert_unturned(mesh: &egui::Mesh, rect: Rect) {
        let at = |corner: Pos2| {
            mesh.vertices
                .iter()
                .find(|v| v.pos.distance(corner) < 0.6)
                .map(|v| v.uv)
        };
        assert_eq!(at(rect.left_top()), Some(Pos2::new(0.0, 0.0)), "{mesh:?}");
        assert_eq!(
            at(rect.right_bottom()),
            Some(Pos2::new(1.0, 1.0)),
            "{mesh:?}"
        );
    }

    #[test]
    fn turning_on_a_small_monitor_shrinks_just_enough() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        let monitor = Some(vec2(800.0, 1000.0));
        let portrait = vec2(444.0, 800.0);
        pass_in(&ctx, &w, vec![], 1.0, portrait, monitor);
        push(&w, 342, 154);
        let (out, viewport) = pass_in(&ctx, &w, vec![], 1.1, portrait, monitor);
        // 90% of 800 = 720 wide: the 760-point screen shrinks to 676 points.
        let landscape = vec2(720.0, 304.0 + NAV_BAR_HEIGHT);
        assert_eq!(inner_sizes(&viewport), [landscape]);
        assert!(
            matches!(out.as_slice(), [s] if is_stream(s, 676, 304)),
            "{out:?}"
        );
        push(&w, 676, 304);
        let (out, viewport) = pass_in(&ctx, &w, vec![], 1.2, landscape, monitor);
        assert!(
            out.is_empty() && inner_sizes(&viewport).is_empty(),
            "{out:?} {viewport:?}"
        );
    }

    #[test]
    fn a_running_window_streams_and_turns_clicks_and_typing_into_input() {
        let ctx = Context::default();
        let w = DeviceWindow::new(device("d", RunState::Booting), None);
        assert!(pass(&ctx, &w, vec![]).is_empty(), "no stream while booting");
        w.update_device(&device("d", RunState::Running), None);
        let out = pass(&ctx, &w, vec![]);
        assert!(
            matches!(
                out.as_slice(),
                [Command::OpenStream {
                    width: 342,
                    height: 760,
                    ..
                }]
            ),
            "{out:?}"
        );
        let frame = Frame::validated(342, 760, 1, vec![0; 342 * 760 * 3]).expect("frame");
        w.push_frame(Arc::new(frame));
        // The screen area is 400 x 760 (window minus toolbar and nav bar).
        let centre = Pos2::new(200.0, 380.0);
        let button = |pressed| egui::Event::PointerButton {
            pos: centre,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        pass(&ctx, &w, vec![egui::Event::PointerMoved(centre)]);
        let out = pass(&ctx, &w, vec![button(true)]);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Touch {
                    x: 540,
                    y: 1200,
                    pressed: true,
                    ..
                }]
            ),
            "{out:?}"
        );
        let out = pass(&ctx, &w, vec![button(false)]);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Touch {
                    x: 540,
                    y: 1200,
                    pressed: false,
                    ..
                }]
            ),
            "{out:?}"
        );
        let out = pass(
            &ctx,
            &w,
            vec![
                egui::Event::Text("hi".into()),
                egui::Event::Key {
                    key: egui::Key::Backspace,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
        assert!(
            matches!(out.as_slice(), [Command::Text { text, .. }, Command::Key { key: KeyPress::Named(k), .. }] if text == "hi" && k == "Backspace"),
            "{out:?}"
        );
    }

    #[test]
    fn stopped_and_failed_windows_draw_their_status() {
        let ctx = Context::default();
        let w = DeviceWindow::new(device("d", RunState::Failed("Couldn't start".into())), None);
        let details = "exit code Some(1)".to_string();
        assert!(w.update_device(
            &device("d", RunState::Failed("Couldn't start".into())),
            Some(&details)
        ));
        assert!(pass(&ctx, &w, vec![]).is_empty());
        w.update_device(&device("d", RunState::Stopped), None);
        assert!(pass(&ctx, &w, vec![]).is_empty());
        assert!(!w.is_closed());
    }

    fn key(key: egui::Key) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }
    }

    fn click(pos: Pos2, pressed: bool) -> egui::Event {
        egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        }
    }

    /// A running window with one frame shown.
    fn running_window(ctx: &Context) -> DeviceWindow {
        let w = DeviceWindow::new(device("d", RunState::Running), None);
        let frame = Frame::validated(360, 800, 1, vec![0; 360 * 800 * 3]).expect("frame");
        w.push_frame(Arc::new(frame));
        pass(ctx, &w, vec![]);
        w
    }

    /// A running window of device `d` that keeps its view settings in
    /// `store`.
    fn stored_window(ctx: &Context, store: aemu_core::UiStateStore) -> DeviceWindow {
        let w = DeviceWindow::new(device("d", RunState::Running), None).with_ui_store(store);
        let frame = Frame::validated(360, 800, 1, vec![0; 360 * 800 * 3]).expect("frame");
        w.push_frame(Arc::new(frame));
        pass(ctx, &w, vec![]);
        w
    }

    #[test]
    fn traffic_query_and_columns_restore_on_reopen() {
        use crate::panels::traffic::{COLUMN_NAMES, TrafficMode};
        let dir = tempfile::tempdir().expect("dir");
        let store = aemu_core::UiStateStore::new(dir.path());
        let file = store.path_for("d").expect("name");
        let device_col = COLUMN_NAMES
            .iter()
            .position(|n| *n == "device")
            .expect("col");
        {
            let ctx = Context::default();
            let w = stored_window(&ctx, store.clone());
            w.open_panel(PanelKind::Traffic);
            pass(&ctx, &w, vec![]);
            {
                let mut st = lock(&w.state);
                let t = &mut st.tools.traffic;
                t.set_query("host:a.test");
                t.set_column(device_col, false, &mut vec![]);
                t.set_mode(TrafficMode::Findings);
                // Switched on in this run: never saved.
                t.intercept.on = true;
                t.rules.on = true;
            }
            save_ui(&ctx, &mut lock(&w.state));
            assert!(lock(&w.state).ui_saver.as_ref().unwrap().is_pending());
            assert!(!file.exists(), "a change waits a second");
            // The window goes: the change is written at once.
        }
        assert!(file.exists());
        let text = std::fs::read_to_string(&file).expect("file");
        assert!(
            !text.contains("intercept") && !text.contains("rules"),
            "{text}"
        );
        let ctx = Context::default();
        let w = stored_window(&ctx, store.clone());
        {
            let st = lock(&w.state);
            assert_eq!(st.tools.last, PanelKind::Traffic);
            let t = &st.tools.traffic;
            assert_eq!(t.query_text(), "host:a.test");
            assert!(!t.columns_on().contains(&device_col));
            assert_eq!(t.columns_on().len(), COLUMN_NAMES.len() - 1);
            assert_eq!(t.mode(), TrafficMode::Findings);
            assert!(!t.intercept.on, "Intercept starts off every run");
            assert!(!t.rules.on, "the rules switch starts off every run");
        }
        // The settings' shared columns don't replace the device's own.
        w.set_traffic_prefs(&aemu_core::TrafficPrefs {
            columns: Some(vec!["time".into()]),
            filters_open: true,
        });
        assert_eq!(
            lock(&w.state).tools.traffic.columns_on().len(),
            COLUMN_NAMES.len() - 1
        );
        // Drawn as restored.
        w.open_panel(PanelKind::Traffic);
        pass(&ctx, &w, vec![]);
        assert_eq!(lock(&w.state).tools.traffic.query_text(), "host:a.test");
    }

    /// The shared settings hiding the Device column.
    fn shared_without_device() -> aemu_core::TrafficPrefs {
        aemu_core::TrafficPrefs {
            columns: Some(vec!["nodevice".into()]),
            filters_open: false,
        }
    }

    fn column(name: &str) -> usize {
        crate::panels::traffic::COLUMN_NAMES
            .iter()
            .position(|n| *n == name)
            .expect("column")
    }

    #[test]
    fn opening_a_window_writes_no_file() {
        let dir = tempfile::tempdir().expect("dir");
        let store = aemu_core::UiStateStore::new(dir.path());
        let file = store.path_for("d").expect("name");
        {
            let ctx = Context::default();
            let w = stored_window(&ctx, store.clone());
            w.set_traffic_prefs(&shared_without_device());
            for _ in 0..3 {
                pass(&ctx, &w, vec![]);
                save_ui(&ctx, &mut lock(&w.state));
            }
            assert!(!lock(&w.state).ui_saver.as_ref().unwrap().is_pending());
            // The window goes: still nothing to write.
        }
        assert!(!file.exists());
        // A device with a file: restoring it writes nothing either.
        store
            .save("d", &{
                let mut s = aemu_core::DeviceUiState::default();
                s.traffic.query = Some("host:a.test".into());
                s
            })
            .expect("save");
        let before = std::fs::read(&file).expect("file");
        {
            let ctx = Context::default();
            let w = stored_window(&ctx, store.clone());
            pass(&ctx, &w, vec![]);
            save_ui(&ctx, &mut lock(&w.state));
            assert!(!lock(&w.state).ui_saver.as_ref().unwrap().is_pending());
        }
        assert_eq!(std::fs::read(&file).expect("file"), before);
    }

    #[test]
    fn a_deleted_device_s_window_writes_nothing() {
        let dir = tempfile::tempdir().expect("dir");
        let store = aemu_core::UiStateStore::new(dir.path());
        let ctx = Context::default();
        let w = stored_window(&ctx, store.clone());
        lock(&w.state).tools.traffic.set_query("host:gone.test");
        w.discard_ui_state();
        drop(w);
        assert!(!store.path_for("d").expect("name").exists());
    }

    #[test]
    fn untouched_device_follows_shared_columns() {
        let dir = tempfile::tempdir().expect("dir");
        let store = aemu_core::UiStateStore::new(dir.path());
        let device_col = column("device");
        let ctx = Context::default();
        let w = stored_window(&ctx, store.clone());
        // Another window changes the shared columns: this one follows.
        w.set_traffic_prefs(&shared_without_device());
        pass(&ctx, &w, vec![]);
        assert!(
            !lock(&w.state)
                .tools
                .traffic
                .columns_on()
                .contains(&device_col)
        );
        w.set_traffic_prefs(&aemu_core::TrafficPrefs::default());
        pass(&ctx, &w, vec![]);
        assert!(
            lock(&w.state)
                .tools
                .traffic
                .columns_on()
                .contains(&device_col)
        );
        // A change elsewhere in the window doesn't make the columns its own.
        lock(&w.state).tools.traffic.set_query("host:b.test");
        w.flush_ui_state();
        let kept = store.load("d");
        assert_eq!(kept.traffic.query.as_deref(), Some("host:b.test"));
        assert_eq!(kept.traffic.hidden_columns, None);
        assert_eq!(kept.traffic.filters_open, None);
        drop(w);
        // Next run: still the shared columns, whatever they are now.
        let ctx = Context::default();
        let w = stored_window(&ctx, store);
        w.set_traffic_prefs(&shared_without_device());
        assert!(
            !lock(&w.state)
                .tools
                .traffic
                .columns_on()
                .contains(&device_col)
        );
    }

    #[test]
    fn device_override_wins_over_shared() {
        let dir = tempfile::tempdir().expect("dir");
        let store = aemu_core::UiStateStore::new(dir.path());
        let device_col = column("device");
        let ctx = Context::default();
        let w = stored_window(&ctx, store.clone());
        w.set_traffic_prefs(&aemu_core::TrafficPrefs::default());
        pass(&ctx, &w, vec![]);
        // The column is hidden in this window: the device's own now.
        let mut out = vec![];
        lock(&w.state)
            .tools
            .traffic
            .set_column(device_col, false, &mut out);
        assert!(matches!(out.as_slice(), [Command::SetTrafficPrefs(_)]));
        // Another window shows every column again: this one keeps its own.
        w.set_traffic_prefs(&aemu_core::TrafficPrefs {
            columns: None,
            filters_open: true,
        });
        assert!(
            !lock(&w.state)
                .tools
                .traffic
                .columns_on()
                .contains(&device_col)
        );
        drop(w);
        assert!(
            store
                .load("d")
                .traffic
                .hidden_columns
                .is_some_and(|h| h == ["device"])
        );
        let ctx = Context::default();
        let w = stored_window(&ctx, store);
        w.set_traffic_prefs(&aemu_core::TrafficPrefs::default());
        assert!(
            !lock(&w.state)
                .tools
                .traffic
                .columns_on()
                .contains(&device_col)
        );
    }

    #[test]
    fn reset_device_view_returns_to_shared() {
        let dir = tempfile::tempdir().expect("dir");
        let store = aemu_core::UiStateStore::new(dir.path());
        let file = store.path_for("d").expect("name");
        let device_col = column("device");
        let ctx = Context::default();
        let w = stored_window(&ctx, store.clone());
        w.set_traffic_prefs(&shared_without_device());
        pass(&ctx, &w, vec![]);
        {
            let mut st = lock(&w.state);
            let t = &mut st.tools.traffic;
            t.set_column(device_col, true, &mut vec![]);
            t.set_query("host:c.test");
        }
        w.flush_ui_state();
        assert!(file.exists());
        assert!(
            lock(&w.state)
                .tools
                .traffic
                .columns_on()
                .contains(&device_col)
        );
        // Reset: the file goes, the columns follow the shared settings.
        lock(&w.state).tools.traffic.reset_device_view();
        save_ui(&ctx, &mut lock(&w.state));
        assert!(!file.exists());
        assert!(
            !lock(&w.state)
                .tools
                .traffic
                .columns_on()
                .contains(&device_col)
        );
        // Untouched again: the shared settings apply as they change.
        w.set_traffic_prefs(&aemu_core::TrafficPrefs::default());
        assert!(
            lock(&w.state)
                .tools
                .traffic
                .columns_on()
                .contains(&device_col)
        );
        drop(w);
        assert!(!file.exists());
    }

    #[test]
    fn new_columns_show_for_a_device_saved_earlier() {
        use crate::panels::traffic::COLUMN_NAMES;
        let dir = tempfile::tempdir().expect("dir");
        let store = aemu_core::UiStateStore::new(dir.path());
        // Saved by an earlier version, which knew fewer columns (and one
        // that is gone now) and hid two of them.
        std::fs::create_dir_all(dir.path().join("ui")).expect("dir");
        std::fs::write(
            store.path_for("d").expect("name"),
            r#"{"version": 1, "window": {"tab": "Gone"},
                "traffic": {"hidden_columns": ["device", "proto", "retired"],
                            "view": "Gone", "sort": "Gone", "inspector_tab": "Gone"}}"#,
        )
        .expect("write");
        let ctx = Context::default();
        let w = stored_window(&ctx, store);
        let st = lock(&w.state);
        let on: Vec<&str> = st
            .tools
            .traffic
            .columns_on()
            .into_iter()
            .map(|i| COLUMN_NAMES[i])
            .collect();
        let want: Vec<&str> = COLUMN_NAMES
            .iter()
            .copied()
            .filter(|n| *n != "device" && *n != "proto")
            .collect();
        assert_eq!(on, want, "every column it didn't hide shows");
        // What no longer exists falls back to the defaults.
        assert_eq!(st.tools.last, Tools::default().last);
        assert_eq!(
            st.tools.traffic.mode(),
            crate::panels::traffic::TrafficMode::Flows
        );
    }

    #[test]
    fn screen_off_overlay_and_click_wakes() {
        let hint = screen_off_hint();
        assert!(hint.starts_with("Click to wake it, or press "), "{hint}");
        assert!(hint.ends_with('P') || hint.ends_with("P."), "{hint}");

        let ctx = Context::default();
        let w = running_window(&ctx);
        // Screen on: a click on the screen touches the device.
        assert_eq!(press_centre(&ctx, &w).len(), 1);
        pass(&ctx, &w, vec![click(Pos2::new(200.0, 400.0), false)]);

        let mut off = device("d", RunState::Running);
        off.screen_on = Some(false);
        assert!(w.update_device(&off, None));
        let centre = Pos2::new(200.0, 400.0);
        pass(&ctx, &w, vec![egui::Event::PointerMoved(centre)]);
        let mut out = pass(&ctx, &w, vec![click(centre, true)]);
        out.extend(pass(&ctx, &w, vec![click(centre, false)]));
        assert!(
            matches!(
                out.as_slice(),
                [Command::Key {
                    key: KeyPress::Power,
                    ..
                }]
            ),
            "a click wakes the screen and touches nothing: {out:?}"
        );
    }

    #[test]
    fn a_second_click_while_waking_does_not_turn_the_screen_off_again() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        let mut off = device("d", RunState::Running);
        off.screen_on = Some(false);
        w.update_device(&off, None);
        let centre = Pos2::new(200.0, 400.0);
        pass_at(&ctx, &w, vec![egui::Event::PointerMoved(centre)], 10.0);
        let click_at = |time: f64| {
            let (mut out, _) = pass_at(&ctx, &w, vec![click(centre, true)], time);
            let (more, _) = pass_at(&ctx, &w, vec![click(centre, false)], time + 0.01);
            out.extend(more);
            out.iter()
                .filter(|c| {
                    matches!(
                        c,
                        Command::Key {
                            key: KeyPress::Power,
                            ..
                        }
                    )
                })
                .count()
        };
        assert_eq!(click_at(10.0), 1);
        // The state has not caught up yet: this click is ignored.
        assert_eq!(click_at(11.0), 0);
        assert_eq!(click_at(12.4), 0);
        // After the cooldown a click counts again (the screen may be off again).
        assert_eq!(click_at(13.0), 1);
    }

    #[test]
    fn tab_then_enter_does_not_press_a_toolbar_button() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        let mut out = vec![];
        for _ in 0..3 {
            out.extend(pass(&ctx, &w, vec![key(egui::Key::Tab)]));
            out.extend(pass(&ctx, &w, vec![key(egui::Key::Enter)]));
            out.extend(pass(&ctx, &w, vec![key(egui::Key::Space)]));
        }
        assert!(
            !out.iter().any(|c| matches!(
                c,
                Command::Key {
                    key: KeyPress::Power,
                    ..
                }
            )),
            "{out:?}"
        );
        // The screen owns the keyboard; no toolbar button took it.
        let focused = ctx.memory(|m| m.focused());
        assert!(
            focused.is_none() || focused == Some(screen_id("d")),
            "{focused:?}"
        );
    }

    /// Presses at the centre and returns the touch commands of the press.
    fn press_centre(ctx: &Context, w: &DeviceWindow) -> Vec<Command> {
        let centre = Pos2::new(200.0, 400.0);
        pass(ctx, w, vec![egui::Event::PointerMoved(centre)]);
        pass(ctx, w, vec![click(centre, true)])
    }

    fn is_release(out: &[Command]) -> bool {
        matches!(out, [Command::Touch { pressed: false, .. }])
    }

    /// The screen's picture rect and the device's size in pixels.
    fn picture(w: &DeviceWindow) -> (Rect, (u32, u32)) {
        let st = lock(&w.state);
        let display = layout_display(&st);
        (
            fit_rect(st.screen_area.expect("screen drawn"), display),
            display,
        )
    }

    fn touches(out: &[Command]) -> Vec<(i32, i32, bool)> {
        out.iter()
            .filter_map(|c| match c {
                Command::Touch { x, y, pressed, .. } => Some((*x, *y, *pressed)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_press_near_the_top_or_bottom_edge_starts_at_the_exact_edge_row() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        let (pic, display) = picture(&w);
        let x = pic.center().x;
        // 5 pt below the top edge.
        let at = Pos2::new(x, pic.top() + 5.0);
        pass(&ctx, &w, vec![egui::Event::PointerMoved(at)]);
        let out = pass(&ctx, &w, vec![click(at, true)]);
        let t = touches(&out);
        assert_eq!(t.len(), 1, "{out:?}");
        assert_eq!((t[0].1, t[0].2), (0, true), "{t:?}");
        pass(&ctx, &w, vec![click(at, false)]);
        // 5 pt above the bottom edge.
        let at = Pos2::new(x, pic.bottom() - 5.0);
        pass(&ctx, &w, vec![egui::Event::PointerMoved(at)]);
        let out = pass(&ctx, &w, vec![click(at, true)]);
        let t = touches(&out);
        assert_eq!(t[0].1, display.1 as i32 - 1, "{t:?}");
        pass(&ctx, &w, vec![click(at, false)]);
        // Further in, the position maps normally and the drag after an edge
        // press maps normally too.
        let at = Pos2::new(x, pic.top() + 40.0);
        pass(&ctx, &w, vec![egui::Event::PointerMoved(at)]);
        let out = pass(&ctx, &w, vec![click(at, true)]);
        let y = touches(&out)[0].1;
        assert!(y > 20, "{y}");
    }

    /// A point in the blank part of the nav bar, left of the buttons.
    fn nav_gap(w: &DeviceWindow) -> Pos2 {
        let a = lock(&w.state).screen_area.expect("screen drawn");
        Pos2::new(a.left() + 8.0, a.bottom() + NAV_BAR_HEIGHT / 2.0)
    }

    #[test]
    fn a_drag_up_from_the_blank_nav_bar_starts_at_the_bottom_edge() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        let (pic, display) = picture(&w);
        let gap = nav_gap(&w);
        pass(&ctx, &w, vec![egui::Event::PointerMoved(gap)]);
        // The press alone sends nothing: it may be a plain click.
        let out = pass(&ctx, &w, vec![click(gap, true)]);
        assert!(touches(&out).is_empty(), "{out:?}");
        // Moving up into the screen puts the touch down at the bottom edge,
        // then moves it.
        let up = Pos2::new(gap.x, pic.bottom() - 80.0);
        let out = pass(&ctx, &w, vec![egui::Event::PointerMoved(up)]);
        let t = touches(&out);
        assert!(t.len() >= 2, "{t:?}");
        assert_eq!((t[0].1, t[0].2), (display.1 as i32 - 1, true), "{t:?}");
        assert!(t[1].1 < display.1 as i32 - 1 && t[1].2, "{t:?}");
        let out = pass(&ctx, &w, vec![click(up, false)]);
        assert!(
            matches!(touches(&out).as_slice(), [(_, _, false)]),
            "{out:?}"
        );
    }

    #[test]
    fn sideways_jitter_on_the_blank_nav_bar_sends_nothing_until_the_pointer_rises() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        let (pic, _) = picture(&w);
        let gap = nav_gap(&w);
        pass(&ctx, &w, vec![egui::Event::PointerMoved(gap)]);
        let mut all = pass(&ctx, &w, vec![click(gap, true)]);
        for dx in [12.0, -12.0, 25.0] {
            let to = Pos2::new(gap.x + dx, gap.y);
            all.extend(pass(&ctx, &w, vec![egui::Event::PointerMoved(to)]));
        }
        assert!(touches(&all).is_empty(), "{all:?}");
        // Rising into the screen then starts the gesture.
        let up = Pos2::new(gap.x, pic.bottom() - 40.0);
        let out = pass(&ctx, &w, vec![egui::Event::PointerMoved(up)]);
        assert!(!touches(&out).is_empty(), "{out:?}");
        pass(&ctx, &w, vec![click(up, false)]);
    }

    #[test]
    fn a_click_on_the_blank_nav_bar_sends_nothing() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        let gap = nav_gap(&w);
        pass(&ctx, &w, vec![egui::Event::PointerMoved(gap)]);
        let mut all = pass(&ctx, &w, vec![click(gap, true)]);
        all.extend(pass(&ctx, &w, vec![]));
        all.extend(pass(&ctx, &w, vec![click(gap, false)]));
        all.extend(pass(&ctx, &w, vec![]));
        assert!(all.is_empty(), "{all:?}");
    }

    #[test]
    fn a_held_touch_is_released_when_the_pointer_is_gone() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        assert_eq!(press_centre(&ctx, &w).len(), 1);
        let out = pass(&ctx, &w, vec![egui::Event::PointerGone]);
        assert!(is_release(&out), "{out:?}");
    }

    #[test]
    fn a_held_touch_is_released_when_the_window_loses_focus() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        assert_eq!(press_centre(&ctx, &w).len(), 1);
        let out = pass_with(&ctx, &w, vec![], false);
        assert!(is_release(&out), "{out:?}");
        // No new press while the button is still held in egui's view.
        assert!(pass_with(&ctx, &w, vec![], false).is_empty());
    }

    #[test]
    fn a_held_touch_is_released_when_the_close_dialog_opens() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        assert_eq!(press_centre(&ctx, &w).len(), 1);
        lock(&w.state).asking_close = true;
        let out = pass(&ctx, &w, vec![]);
        assert!(is_release(&out), "{out:?}");
    }

    /// Records which frames were asked for.
    #[derive(Default)]
    struct FakeFrames {
        asked: Mutex<Vec<String>>,
    }

    impl FrameSource for FakeFrames {
        fn latest_frame(&self, id: &str) -> Option<Arc<Frame>> {
            self.asked.lock().unwrap().push(id.to_string());
            Frame::validated(2, 2, 1, vec![0; 12]).ok().map(Arc::new)
        }
    }

    /// Always hands out the same frame, counting the reads.
    struct OneFrame {
        frame: Arc<Frame>,
        reads: Mutex<usize>,
    }

    impl FrameSource for OneFrame {
        fn latest_frame(&self, _id: &str) -> Option<Arc<Frame>> {
            *self.reads.lock().unwrap() += 1;
            Some(self.frame.clone())
        }
    }

    #[test]
    fn a_window_fetches_its_own_frames_without_the_main_window() {
        // The main window may be hidden (its passes slowed to 10 per
        // second): the device window reads the frame store in its own pass.
        let source = Arc::new(OneFrame {
            frame: Arc::new(Frame::validated(4, 8, 1, vec![0; 96]).unwrap()),
            reads: Mutex::new(0),
        });
        let w = DeviceWindow::new(device("d", RunState::Running), None).with_frames(source.clone());
        assert_eq!(w.viewport(), viewport_for("d"));
        let ctx = Context::default();
        let mut out = vec![];
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            window_ui(ui, &w.id, &w.state, w.frames.as_deref(), &mut out);
        });
        output.textures_delta.clear();
        assert_eq!(lock(&w.state).frame_size, Some((4, 8)));
        assert_eq!(*source.reads.lock().unwrap(), 1);
        // The same frame handed over again (the main window's path) is not
        // uploaded twice.
        w.push_frame(source.frame.clone());
        assert!(lock(&w.state).new_frame.is_none());
    }

    #[test]
    fn every_announced_frame_is_read_and_open_windows_get_it() {
        let frames = FakeFrames::default();
        let mut windows = BTreeMap::new();
        windows.insert(
            "a".to_string(),
            DeviceWindow::new(device("a", RunState::Running), None),
        );
        let mut events = vec![
            WindowEvent::Frame("a".into()),
            WindowEvent::Frame("b".into()),
        ];
        let (repaint, orphans) = hand_off_window_events(&frames, &mut events, &windows);
        assert!(orphans.is_empty());
        assert!(events.is_empty());
        // "b" has no window, but its frame is still read (the store's contract).
        assert_eq!(*frames.asked.lock().unwrap(), ["a", "b"]);
        assert_eq!(repaint, [windows["a"].viewport()]);
        assert!(lock(&windows["a"].state).new_frame.is_some());
    }

    #[test]
    fn script_store_answers_reach_every_window() {
        let mut windows = BTreeMap::new();
        for id in ["a", "b"] {
            windows.insert(
                id.to_string(),
                DeviceWindow::new(device(id, RunState::Running), None),
            );
        }
        let info = aemu_core::ScriptInfo {
            name: "probe".into(),
            bytes: 3,
            modified: aemu_core::OffsetDateTime::UNIX_EPOCH,
            sha256: aemu_core::sha256_hex(b"x()"),
        };
        // The app's view state hands the store's events to the windows.
        let mut state = crate::view_state::ViewState::new();
        state.apply(Event::Scripts(vec![info]));
        let mut events = std::mem::take(&mut state.window_events);
        assert!(matches!(events.as_slice(), [WindowEvent::Scripts(_)]));
        let (repaint, _) = hand_off_window_events(&FakeFrames::default(), &mut events, &windows);
        assert_eq!(repaint.len(), 2);
        for w in windows.values() {
            assert_eq!(lock(&w.state).tools.frida.scripts.list.len(), 1);
        }
    }

    /// Runs one batch of events through a running window and one pass.
    fn waiting_after(events: Vec<WindowEvent>) -> bool {
        let ctx = Context::default();
        let w = DeviceWindow::new(device("d", RunState::Running), None);
        pass(&ctx, &w, vec![]);
        assert!(w.is_waiting());
        let mut windows = BTreeMap::new();
        windows.insert("d".to_string(), w);
        let mut events = events;
        hand_off_window_events(&FakeFrames::default(), &mut events, &windows);
        pass(&ctx, &windows["d"], vec![]);
        windows["d"].is_waiting()
    }

    #[test]
    fn frame_then_end_in_one_batch_keeps_the_overlay() {
        assert!(waiting_after(vec![
            WindowEvent::Frame("d".into()),
            WindowEvent::StreamEnded("d".into()),
        ]));
    }

    #[test]
    fn end_then_frame_in_one_batch_shows_the_screen() {
        assert!(!waiting_after(vec![
            WindowEvent::StreamEnded("d".into()),
            WindowEvent::Frame("d".into()),
        ]));
    }

    #[test]
    fn tool_updates_reach_their_window_or_come_back() {
        let mut windows = BTreeMap::new();
        windows.insert(
            "a".to_string(),
            DeviceWindow::new(device("a", RunState::Running), None),
        );
        let failed = |title: &str| {
            ToolUpdate::Failed(aemu_core::UserError {
                title: title.into(),
                next_step: String::new(),
                details: String::new(),
            })
        };
        let mut events = vec![
            WindowEvent::Tool("a".into(), failed("for a")),
            WindowEvent::Tool("d".into(), failed("for d")),
        ];
        let (repaint, orphans) =
            hand_off_window_events(&FakeFrames::default(), &mut events, &windows);
        assert_eq!(repaint, [windows["a"].viewport()]);
        assert!(
            matches!(orphans.as_slice(), [ToolUpdate::Failed(e)] if e.title == "for d"),
            "{orphans:?}"
        );
        let notice = lock(&windows["a"].state).tools.notice.clone();
        assert_eq!(notice.map(|m| m.title), Some("for a".to_string()));
    }

    #[test]
    fn a_device_error_goes_to_its_window_or_else_to_the_library() {
        // The core sends errors it can pin on one device (Rotate, input) as
        // that device's `Failed` update.
        let error = |title: &str| aemu_core::UserError {
            title: title.into(),
            next_step: "Press Rotate twice to try again.".into(),
            details: String::new(),
        };
        let mut windows = BTreeMap::new();
        windows.insert(
            "a".to_string(),
            DeviceWindow::new(device("a", RunState::Running), None),
        );
        let mut events = vec![
            WindowEvent::Tool(
                "a".into(),
                ToolUpdate::Failed(error("Android on A didn't turn")),
            ),
            WindowEvent::Tool(
                "b".into(),
                ToolUpdate::Failed(error("Android on B didn't turn")),
            ),
        ];
        let (_, orphans) = hand_off_window_events(&FakeFrames::default(), &mut events, &windows);
        let notice = lock(&windows["a"].state).tools.notice.clone();
        assert_eq!(
            notice.map(|m| (m.kind, m.title)),
            Some((
                crate::widgets::MessageKind::Error,
                "Android on A didn't turn".to_string()
            ))
        );
        let banners: Vec<_> = orphans.iter().filter_map(crate::app::banner_for).collect();
        assert_eq!(banners.len(), 1, "{orphans:?}");
        assert_eq!(
            (banners[0].kind, banners[0].title.as_str()),
            (
                crate::widgets::MessageKind::Error,
                "Android on B didn't turn"
            )
        );
    }

    fn list_apps_count(out: &[Command]) -> usize {
        out.iter()
            .filter(|c| {
                matches!(
                    c,
                    Command::Tool {
                        cmd: ToolCommand::ListApps {
                            include_system: false
                        },
                        ..
                    }
                )
            })
            .count()
    }

    /// The panel open on `kind`, settled, with passes run at the returned
    /// times by the closure `at(events, time)`.
    fn settled_panel(ctx: &Context, kind: PanelKind) -> (DeviceWindow, Vec2) {
        let w = running_window(ctx);
        w.open_panel(kind);
        let (_, viewport) = pass_in(ctx, &w, vec![], 1.0, vec2(444.0, 800.0), None);
        let wide = inner_sizes(&viewport)[0];
        for i in 0..3 {
            pass_in(ctx, &w, vec![], 1.01 + f64::from(i) * 0.01, wide, None);
        }
        (w, wide)
    }

    fn click_at(ctx: &Context, w: &DeviceWindow, size: Vec2, pos: Pos2, t: f64) -> Vec<Command> {
        let mut out = vec![];
        out.extend(pass_in(ctx, w, vec![egui::Event::PointerMoved(pos)], t, size, None).0);
        out.extend(pass_in(ctx, w, vec![click(pos, true)], t + 0.01, size, None).0);
        out.extend(pass_in(ctx, w, vec![click(pos, false)], t + 0.02, size, None).0);
        out
    }

    fn tab_rect(ctx: &Context, w: &DeviceWindow, size: Vec2, label: &str, t: f64) -> Rect {
        let (_, output) = run_pass(ctx, w, vec![], t, size, None);
        text_rect(&output, label).expect("the tab is drawn")
    }

    #[test]
    fn clicking_the_adb_tab_puts_the_keyboard_in_its_input() {
        let ctx = Context::default();
        let (w, wide) = settled_panel(&ctx, PanelKind::Apps);
        let tab = tab_rect(&ctx, &w, wide, "adb", 1.1).center();
        click_at(&ctx, &w, wide, tab, 1.2);
        for i in 0..3 {
            pass_in(&ctx, &w, vec![], 1.3 + f64::from(i) * 0.01, wide, None);
        }
        assert_eq!(lock(&w.state).tools.panel, Some(PanelKind::Adb));
        assert_eq!(
            ctx.memory(|m| m.focused()),
            Some(crate::panels::adb::input_id("d")),
            "typing goes into the input"
        );
        let out = pass_in(
            &ctx,
            &w,
            vec![egui::Event::Text("d".into())],
            1.4,
            wide,
            None,
        )
        .0;
        assert!(texts(&out).is_empty(), "not on the device: {out:?}");
        assert_eq!(lock(&w.state).tools.adb.input, "d");
    }

    #[test]
    fn opening_the_adb_tab_without_a_click_leaves_the_keyboard_on_the_screen() {
        let ctx = Context::default();
        let (w, wide) = settled_panel(&ctx, PanelKind::Adb);
        pass_in(&ctx, &w, vec![], 1.2, wide, None);
        assert_ne!(
            ctx.memory(|m| m.focused()),
            Some(crate::panels::adb::input_id("d"))
        );
    }

    #[test]
    fn app_commands_work_while_a_panel_text_field_has_the_keyboard() {
        let ctx = Context::default();
        let (w, wide) = settled_panel(&ctx, PanelKind::Apps);
        let tab = tab_rect(&ctx, &w, wide, "adb", 1.1).center();
        click_at(&ctx, &w, wide, tab, 1.2);
        for i in 0..3 {
            pass_in(&ctx, &w, vec![], 1.3 + f64::from(i) * 0.01, wide, None);
        }
        assert!(ctx.text_edit_focused());
        pass_in(&ctx, &w, command_key(egui::Key::D, false), 1.5, wide, None);
        assert_eq!(lock(&w.state).tools.panel, None, "⌘D closes the panel");
    }

    #[test]
    fn a_clicked_app_row_takes_the_arrow_keys_until_escape() {
        let ctx = Context::default();
        let (w, wide) = settled_panel(&ctx, PanelKind::Apps);
        let app = |p: &str| aemu_core::PackageInfo {
            package: p.into(),
            apk_path: format!("/data/app/{p}/base.apk"),
        };
        w.apply_tool(ToolUpdate::Apps(vec![app("com.a.one"), app("com.b.two")]));
        pass_in(&ctx, &w, vec![], 1.1, wide, None);
        let (_, output) = run_pass(&ctx, &w, vec![], 1.12, wide, None);
        let row = text_rect(&output, "com.a.one").expect("row drawn").center();
        let out = click_at(&ctx, &w, wide, row, 1.2);
        assert!(
            !out.iter().any(|c| matches!(c, Command::Key { .. })),
            "{out:?}"
        );
        assert!(
            lock(&w.state).tools.apps.nav.focused,
            "the list has the keyboard"
        );
        // Down moves the selection; the device doesn't get the arrow.
        let out = pass_in(&ctx, &w, vec![key(egui::Key::ArrowDown)], 1.3, wide, None).0;
        assert!(
            !out.iter().any(|c| matches!(c, Command::Key { .. })),
            "{out:?}"
        );
        assert_eq!(lock(&w.state).tools.apps.nav.selected, Some(1));
        // Escape gives the keyboard back, and is not Back on the device.
        let out = pass_in(&ctx, &w, vec![key(egui::Key::Escape)], 1.4, wide, None).0;
        assert!(
            !out.iter().any(|c| matches!(c, Command::Key { .. })),
            "{out:?}"
        );
        assert!(!lock(&w.state).tools.apps.nav.focused);
        // Now the arrows are the device's again.
        let out = pass_in(&ctx, &w, vec![key(egui::Key::ArrowDown)], 1.5, wide, None).0;
        assert!(
            out.iter().any(|c| matches!(c, Command::Key { .. })),
            "{out:?}"
        );
    }

    #[test]
    fn a_press_on_the_device_screen_gives_a_list_its_keyboard_back() {
        let ctx = Context::default();
        let (w, wide) = settled_panel(&ctx, PanelKind::Apps);
        lock(&w.state).tools.apps.nav.focused = true;
        click_at(&ctx, &w, wide, Pos2::new(100.0, 300.0), 1.2);
        assert!(!lock(&w.state).tools.apps.nav.focused);
    }

    /// The Apps tab with two rows, the first one clicked (so the list has the
    /// keyboard).
    fn apps_list_with_the_keyboard(ctx: &Context) -> (DeviceWindow, Vec2) {
        let (w, wide) = settled_panel(ctx, PanelKind::Apps);
        let app = |p: &str| aemu_core::PackageInfo {
            package: p.into(),
            apk_path: format!("/data/app/{p}/base.apk"),
        };
        w.apply_tool(ToolUpdate::Apps(vec![app("com.a.one"), app("com.b.two")]));
        pass_in(ctx, &w, vec![], 1.1, wide, None);
        let (_, output) = run_pass(ctx, &w, vec![], 1.12, wide, None);
        let row = text_rect(&output, "com.a.one").expect("row drawn").center();
        click_at(ctx, &w, wide, row, 1.2);
        assert!(
            lock(&w.state).tools.apps.nav.focused,
            "the list has the keyboard"
        );
        (w, wide)
    }

    #[test]
    fn closing_the_panel_gives_a_list_its_keyboard_back_to_the_device() {
        let ctx = Context::default();
        let (w, wide) = apps_list_with_the_keyboard(&ctx);
        pass_in(&ctx, &w, command_key(egui::Key::D, false), 1.4, wide, None);
        assert_eq!(lock(&w.state).tools.panel, None, "⌘D closes the panel");
        assert!(!lock(&w.state).tools.has_list_keys());
        let out = pass_in(&ctx, &w, vec![key(egui::Key::ArrowDown)], 1.6, wide, None).0;
        assert!(
            out.iter().any(|c| matches!(c, Command::Key { .. })),
            "the arrow reaches the device: {out:?}"
        );
    }

    #[test]
    fn a_list_does_not_take_the_keys_of_a_text_field_that_has_the_keyboard() {
        let ctx = Context::default();
        let (w, wide) = apps_list_with_the_keyboard(&ctx);
        let filter = ctx
            .read_response(crate::panels::apps::filter_id("d"))
            .expect("filter drawn")
            .rect
            .center();
        click_at(&ctx, &w, wide, filter, 1.3);
        pass_in(&ctx, &w, vec![], 1.4, wide, None);
        assert!(ctx.text_edit_focused());
        assert!(
            !lock(&w.state).tools.apps.nav.focused,
            "the field has the keyboard, the list lets go"
        );
        // Enter in the field doesn't open the selected row.
        let out = pass_in(&ctx, &w, vec![key(egui::Key::Enter)], 1.5, wide, None).0;
        assert!(
            !out.iter().any(|c| matches!(c, Command::Tool { .. })),
            "{out:?}"
        );
    }

    #[test]
    fn opening_the_apps_panel_lists_apps_once() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        w.open_panel(PanelKind::Apps);
        let (mut out, viewport) = pass_in(&ctx, &w, vec![], 1.0, vec2(444.0, 800.0), None);
        let wide = inner_sizes(&viewport)[0];
        // The panel shows (and lists) once the window is wide enough.
        out.extend(pass_in(&ctx, &w, vec![], 1.1, wide, None).0);
        out.extend(pass_in(&ctx, &w, vec![], 1.2, wide, None).0);
        assert_eq!(list_apps_count(&out), 1, "{out:?}");
    }

    #[test]
    fn the_tools_shortcut_toggles_the_panel_and_install_asks_for_apks() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        pass(&ctx, &w, command_key(egui::Key::D, false));
        assert_eq!(lock(&w.state).tools.panel, Some(PanelKind::Apps));
        pass(&ctx, &w, command_key(egui::Key::D, false));
        assert_eq!(lock(&w.state).tools.panel, None);
        let out = pass(&ctx, &w, command_key(egui::Key::I, false));
        assert!(out.is_empty(), "{out:?}");
        assert_eq!(lock(&w.state).pending_pick, Some(Pick::Apks));
    }

    /// A file dropped on the window in tests.
    #[derive(Debug)]
    struct FakeDrop(std::path::PathBuf);

    impl egui::DroppedFile for FakeDrop {
        fn path(&self) -> &std::path::Path {
            &self.0
        }

        fn bytes(&self) -> Result<Vec<u8>, String> {
            Err("not read in tests".into())
        }
    }

    /// One pass with `dropped` files dropped on the window.
    fn pass_raw(ctx: &Context, w: &DeviceWindow, dropped: &[&str]) -> Vec<Command> {
        let mut input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(444.0, 800.0))),
            time: Some(1.0),
            ..Default::default()
        };
        input.dropped_files = dropped
            .iter()
            .map(|p| Arc::new(FakeDrop(p.into())) as egui::DroppedFileHandle)
            .collect();
        input.viewports.entry(ViewportId::ROOT).or_default().focused = Some(true);
        let mut out = vec![];
        let mut output = ctx.run_ui(input, |ui| draw(ui, &w.id, &mut lock(&w.state), &mut out));
        output.textures_delta.clear();
        out
    }

    #[test]
    fn dropping_an_apk_on_the_screen_installs_it() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        let out = pass_raw(&ctx, &w, &["x.apk"]);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Tool { id, cmd: ToolCommand::InstallApk(p) }]
                    if id == "d" && p == std::path::Path::new("x.apk")
            ),
            "{out:?}"
        );
        // Anything else is refused with a notice.
        let out = pass_raw(&ctx, &w, &["notes.txt"]);
        assert!(out.is_empty(), "{out:?}");
        let notice = lock(&w.state).tools.notice.clone().expect("a notice");
        assert_eq!(notice.title, crate::panels::ONLY_APKS);
    }

    #[test]
    fn files_dragged_over_the_screen_show_drop_to_install() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        let mut input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(444.0, 800.0))),
            time: Some(1.0),
            ..Default::default()
        };
        input.hovered_files = vec![egui::HoveredFile {
            path: Some("x.apk".into()),
            mime: String::new(),
        }];
        let mut out = vec![];
        let mut output = ctx.run_ui(input, |ui| draw(ui, &w.id, &mut lock(&w.state), &mut out));
        output.textures_delta.clear();
        assert!(shows_text(&output, "Drop to install"));
        assert!(out.is_empty(), "{out:?}");
        let (_, output) = run_pass(&ctx, &w, vec![], 1.1, vec2(444.0, 800.0), None);
        assert!(!shows_text(&output, "Drop to install"));
    }

    #[test]
    fn the_panel_widens_the_window_and_keeps_the_screen() {
        let ctx = Context::default();
        let monitor = Some(vec2(1600.0, 1000.0));
        let w = DeviceWindow::new(device("d", RunState::Running), monitor);
        let portrait = w.initial_size;
        let screen = |w: &DeviceWindow| lock(&w.state).screen_area.expect("screen drawn");
        let no_bars = |w: &DeviceWindow, display: (u32, u32)| {
            let a = screen(w);
            let fitted = fit_rect(a, display);
            assert!(
                (fitted.width() - a.width()).abs() < 1.0
                    && (fitted.height() - a.height()).abs() < 1.0,
                "bars beside the screen: {a:?} shows {fitted:?}"
            );
        };
        push(&w, 338, 750);
        pass_in(&ctx, &w, vec![], 1.0, portrait, monitor);
        let before = screen(&w).size();
        // Open: wider by the panel, the screen unchanged.
        let (_, viewport) = pass_in(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.1,
            portrait,
            monitor,
        );
        let with_panel = vec2(portrait.x + crate::panels::DEFAULT_PANEL_WIDTH, portrait.y);
        assert_eq!(inner_sizes(&viewport), [with_panel]);
        pass_in(&ctx, &w, vec![], 1.2, with_panel, monitor);
        assert_eq!(screen(&w).size(), before);
        no_bars(&w, (1080, 2400));
        // A landscape frame with the panel open: the turned screen keeps its
        // scale and has no bars either.
        push(&w, 750, 338);
        let (_, viewport) = pass_in(&ctx, &w, vec![], 1.3, with_panel, monitor);
        let landscape = inner_sizes(&viewport)[0];
        assert_eq!(
            landscape,
            vec2(
                before.y + TOOLBAR_WIDTH + crate::panels::DEFAULT_PANEL_WIDTH,
                before.x + NAV_BAR_HEIGHT
            )
        );
        pass_in(&ctx, &w, vec![], 1.4, landscape, monitor);
        no_bars(&w, (2400, 1080));
        // A portrait frame and closing the panel restore the window exactly.
        push(&w, 338, 750);
        let (_, viewport) = pass_in(&ctx, &w, vec![], 2.0, landscape, monitor);
        assert_eq!(inner_sizes(&viewport), [with_panel]);
        pass_in(&ctx, &w, vec![], 2.1, with_panel, monitor);
        let (_, viewport) = pass_in(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            2.2,
            with_panel,
            monitor,
        );
        assert_eq!(inner_sizes(&viewport), [portrait]);
        pass_in(&ctx, &w, vec![], 2.3, portrait, monitor);
        assert_eq!(screen(&w).size(), before);
    }

    /// A window with the panel open at its default width and settled, on a
    /// 1600x1000 monitor: (window, portrait size, screen rect before opening).
    fn settled_panel_window(
        ctx: &Context,
        cell: Option<Arc<AtomicU16>>,
    ) -> (DeviceWindow, Vec2, Rect) {
        let monitor = Some(vec2(1600.0, 1000.0));
        let mut w = DeviceWindow::new(device("d", RunState::Running), monitor);
        if let Some(cell) = cell {
            w = w.with_panel_width(cell);
        }
        let portrait = w.initial_size;
        push(&w, 338, 750);
        pass_in(ctx, &w, vec![], 1.0, portrait, monitor);
        let screen = lock(&w.state).screen_area.expect("screen drawn");
        pass_in(
            ctx,
            &w,
            command_key(egui::Key::D, false),
            1.1,
            portrait,
            monitor,
        );
        let width = lock(&w.state).panel_width;
        let open = vec2(portrait.x + width, portrait.y);
        pass_in(ctx, &w, vec![], 1.2, open, monitor);
        pass_in(ctx, &w, vec![], 1.3, open, monitor);
        (w, portrait, screen)
    }

    const MONITOR: Vec2 = vec2(1600.0, 1000.0);

    /// The widest panel on `MONITOR` for a window whose screen and toolbar
    /// are `left` wide.
    fn widest_panel(left: f32) -> f32 {
        1000.0f32.min(MONITOR.x * 0.9 - left)
    }

    #[test]
    fn the_window_is_resizable_in_width_only_while_the_panel_is_settled() {
        let ctx = Context::default();
        let monitor = Some(MONITOR);
        let w = DeviceWindow::new(device("d", RunState::Running), monitor);
        let portrait = w.initial_size;
        push(&w, 338, 750);
        pass_in(&ctx, &w, vec![], 1.0, portrait, monitor);
        let resizable = |v: &[ViewportCommand]| {
            v.iter().rev().find_map(|c| match c {
                ViewportCommand::Resizable(r) => Some(*r),
                _ => None,
            })
        };
        // While the window is on its way to the panel's width: locked.
        let (_, output) = run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.1,
            portrait,
            monitor,
        );
        assert_ne!(resizable(&viewport_of(&output)), Some(true));
        let open = vec2(portrait.x + 440.0, portrait.y);
        let (_, output) = run_pass(&ctx, &w, vec![], 1.2, open, monitor);
        let v = viewport_of(&output);
        assert_eq!(resizable(&v), Some(true), "{v:?}");
        // Height locked; width from the least panel to the widest that fits.
        let min = v.iter().find_map(|c| match c {
            ViewportCommand::MinInnerSize(s) => Some(*s),
            _ => None,
        });
        let max = v.iter().find_map(|c| match c {
            ViewportCommand::MaxInnerSize(s) => Some(*s),
            _ => None,
        });
        assert_eq!(min, Some(vec2(portrait.x + 320.0, portrait.y)), "{v:?}");
        assert_eq!(
            max,
            Some(vec2(portrait.x + widest_panel(portrait.x), portrait.y)),
            "{v:?}"
        );
        // Sent once, not on every pass.
        let (_, output) = run_pass(&ctx, &w, vec![], 1.3, open, monitor);
        assert_eq!(resizable(&viewport_of(&output)), None);
    }

    #[test]
    fn resizing_changes_only_the_panel_width_and_keeps_the_screen() {
        let ctx = Context::default();
        let monitor = Some(MONITOR);
        let cell = Arc::new(AtomicU16::new(440));
        let (w, portrait, before) = settled_panel_window(&ctx, Some(cell.clone()));
        let screen = |w: &DeviceWindow| lock(&w.state).screen_area.expect("screen drawn");
        assert_eq!(screen(&w).size(), before.size());
        let wider = vec2(portrait.x + 600.0, portrait.y);
        pass_in(&ctx, &w, vec![], 2.0, wider, monitor);
        assert_eq!(screen(&w), before);
        assert_eq!(lock(&w.state).panel_width, 600.0);
        assert_eq!(cell.load(Ordering::Relaxed), 600);
        // The width is remembered once the window has stayed that wide for a moment.
        let (out, _) = pass_in(&ctx, &w, vec![], 2.1, wider, monitor);
        assert!(
            !out.iter().any(|c| matches!(c, Command::SetPanelWidth(_))),
            "{out:?}"
        );
        let (out, _) = pass_in(&ctx, &w, vec![], 2.6, wider, monitor);
        let saved: Vec<_> = out
            .iter()
            .filter(|c| matches!(c, Command::SetPanelWidth(_)))
            .collect();
        assert!(
            matches!(saved.as_slice(), [Command::SetPanelWidth(600)]),
            "{out:?}"
        );
        let (out, _) = pass_in(&ctx, &w, vec![], 3.0, wider, monitor);
        assert!(
            !out.iter().any(|c| matches!(c, Command::SetPanelWidth(_))),
            "{out:?}"
        );
        // Narrower again, still the same screen.
        let narrower = vec2(portrait.x + 350.0, portrait.y);
        pass_in(&ctx, &w, vec![], 4.0, narrower, monitor);
        assert_eq!(screen(&w), before);
        assert_eq!(lock(&w.state).panel_width, 350.0);
    }

    #[test]
    fn the_panel_width_is_clamped() {
        let ctx = Context::default();
        let monitor = Some(MONITOR);
        let (w, portrait, _) = settled_panel_window(&ctx, None);
        pass_in(
            &ctx,
            &w,
            vec![],
            2.0,
            vec2(portrait.x + 1500.0, portrait.y),
            monitor,
        );
        assert_eq!(lock(&w.state).panel_width, widest_panel(portrait.x));
        pass_in(
            &ctx,
            &w,
            vec![],
            3.0,
            vec2(portrait.x + 100.0, portrait.y),
            monitor,
        );
        assert_eq!(lock(&w.state).panel_width, 320.0);
    }

    #[test]
    fn closing_after_a_resize_restores_the_closed_size_and_locks_the_window() {
        let ctx = Context::default();
        let monitor = Some(MONITOR);
        let (w, portrait, before) = settled_panel_window(&ctx, None);
        let wider = vec2(portrait.x + 600.0, portrait.y);
        pass_in(&ctx, &w, vec![], 2.0, wider, monitor);
        let (_, output) = run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            2.2,
            wider,
            monitor,
        );
        let v = viewport_of(&output);
        assert_eq!(inner_sizes(&v), [portrait]);
        // Not resizable by hand again, and the size limits are gone.
        let order: Vec<_> = v
            .iter()
            .filter_map(|c| match c {
                ViewportCommand::Resizable(false) => Some("locked"),
                ViewportCommand::InnerSize(_) => Some("size"),
                _ => None,
            })
            .collect();
        assert_eq!(order, ["locked", "size"], "{v:?}");
        assert!(
            v.iter()
                .any(|c| matches!(c, ViewportCommand::MaxInnerSize(m) if m.x > 5000.0)),
            "{v:?}"
        );
        pass_in(&ctx, &w, vec![], 2.3, portrait, monitor);
        assert_eq!(lock(&w.state).screen_area.unwrap().size(), before.size());
    }

    #[test]
    fn the_last_width_is_used_for_the_next_opening() {
        let ctx = Context::default();
        let cell = Arc::new(AtomicU16::new(520));
        let monitor = Some(MONITOR);
        let w = DeviceWindow::new(device("d", RunState::Running), monitor)
            .with_panel_width(cell.clone());
        let portrait = w.initial_size;
        push(&w, 338, 750);
        pass_in(&ctx, &w, vec![], 1.0, portrait, monitor);
        let (_, viewport) = pass_in(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.1,
            portrait,
            monitor,
        );
        assert_eq!(
            inner_sizes(&viewport),
            [vec2(portrait.x + 520.0, portrait.y)]
        );
        // Another window changed it meanwhile: the next opening takes that.
        pass_in(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.5,
            vec2(portrait.x + 520.0, portrait.y),
            monitor,
        );
        pass_in(&ctx, &w, vec![], 1.6, portrait, monitor);
        cell.store(700, Ordering::Relaxed);
        let (_, viewport) = pass_in(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            2.0,
            portrait,
            monitor,
        );
        assert_eq!(
            inner_sizes(&viewport),
            [vec2(portrait.x + 700.0, portrait.y)]
        );
    }

    #[test]
    fn rotating_with_the_panel_open_keeps_the_panel_width() {
        let ctx = Context::default();
        let monitor = Some(MONITOR);
        let (w, portrait, before) = settled_panel_window(&ctx, None);
        let wider = vec2(portrait.x + 600.0, portrait.y);
        pass_in(&ctx, &w, vec![], 2.0, wider, monitor);
        push(&w, 750, 338);
        let (_, output) = run_pass(&ctx, &w, vec![], 2.1, wider, monitor);
        let v = viewport_of(&output);
        assert_eq!(
            inner_sizes(&v),
            [vec2(
                before.height() + TOOLBAR_WIDTH + 600.0,
                before.width() + NAV_BAR_HEIGHT
            )]
        );
        // Unlocked first, or the locked height would hold the window back.
        let first = v.iter().find_map(|c| match c {
            ViewportCommand::Resizable(false) => Some("locked"),
            ViewportCommand::InnerSize(_) => Some("size"),
            _ => None,
        });
        assert_eq!(first, Some("locked"), "{v:?}");
        assert_eq!(lock(&w.state).panel_width, 600.0);
    }

    #[test]
    fn the_grip_on_the_panel_edge_resizes_the_window() {
        let ctx = Context::default();
        let monitor = Some(MONITOR);
        let (w, portrait, before) = settled_panel_window(&ctx, None);
        let open = vec2(portrait.x + 440.0, portrait.y);
        let grip = Pos2::new(portrait.x + 3.0, 300.0);
        let (_, output) = run_pass(
            &ctx,
            &w,
            vec![egui::Event::PointerMoved(grip)],
            2.0,
            open,
            monitor,
        );
        assert_eq!(
            output.platform_output.cursor_icon,
            egui::CursorIcon::ResizeHorizontal
        );
        run_pass(&ctx, &w, vec![click(grip, true)], 2.1, open, monitor);
        let (out, output) = run_pass(
            &ctx,
            &w,
            vec![egui::Event::PointerMoved(grip + vec2(60.0, 0.0))],
            2.2,
            open,
            monitor,
        );
        let v = viewport_of(&output);
        assert_eq!(
            inner_sizes(&v),
            [vec2(portrait.x + 500.0, portrait.y)],
            "{v:?}"
        );
        // Nothing reached the device: the press was on the grip, not the screen.
        assert!(touches(&out).is_empty(), "{out:?}");
        // The window arrives; dragging back narrows it.
        let wider = vec2(portrait.x + 500.0, portrait.y);
        let (_, output) = run_pass(
            &ctx,
            &w,
            vec![egui::Event::PointerMoved(grip + vec2(-30.0, 0.0))],
            2.3,
            wider,
            monitor,
        );
        assert_eq!(
            inner_sizes(&viewport_of(&output)),
            [vec2(portrait.x + 440.0 - 30.0, portrait.y)]
        );
        // Never past the limits.
        let (_, output) = run_pass(
            &ctx,
            &w,
            vec![egui::Event::PointerMoved(grip + vec2(-900.0, 0.0))],
            2.4,
            wider,
            monitor,
        );
        assert_eq!(
            inner_sizes(&viewport_of(&output)),
            [vec2(portrait.x + 320.0, portrait.y)]
        );
        run_pass(&ctx, &w, vec![click(grip, false)], 2.5, wider, monitor);
        assert_eq!(lock(&w.state).screen_area.unwrap().size(), before.size());
    }

    /// Where `text` is drawn, if it is.
    fn text_rect(output: &egui::FullOutput, text: &str) -> Option<Rect> {
        output.shapes.iter().find_map(|c| match &c.shape {
            egui::Shape::Text(t) if t.galley.text() == text => Some(t.visual_bounding_rect()),
            _ => None,
        })
    }

    fn viewport_of(output: &egui::FullOutput) -> Vec<ViewportCommand> {
        output
            .viewport_output
            .get(&ViewportId::ROOT)
            .map(|v| v.commands.clone())
            .unwrap_or_default()
    }

    #[test]
    fn the_panel_opens_to_the_right_and_never_covers_the_screen() {
        let ctx = Context::default();
        let monitor = Some(vec2(1600.0, 1000.0));
        let w = DeviceWindow::new(device("d", RunState::Running), monitor);
        let portrait = w.initial_size;
        let screen = |w: &DeviceWindow| lock(&w.state).screen_area.expect("screen drawn");
        let moved = |v: &[ViewportCommand]| {
            v.iter()
                .any(|c| matches!(c, ViewportCommand::OuterPosition(_)))
        };
        push(&w, 338, 750);
        run_pass(&ctx, &w, vec![], 1.0, portrait, monitor);
        let before = screen(&w);
        let with_panel = vec2(portrait.x + crate::panels::DEFAULT_PANEL_WIDTH, portrait.y);
        // Opening asks for the wider window; until it arrives the screen
        // stays where it is and the panel doesn't show.
        let (_, output) = run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.1,
            portrait,
            monitor,
        );
        let viewport = viewport_of(&output);
        assert_eq!(inner_sizes(&viewport), [with_panel]);
        assert!(!moved(&viewport), "{viewport:?}");
        assert_eq!(screen(&w), before);
        assert!(
            text_rect(&output, "Logcat").is_none(),
            "panel over the screen"
        );
        let (_, output) = run_pass(&ctx, &w, vec![], 1.2, portrait, monitor);
        assert_eq!(screen(&w), before);
        assert!(
            text_rect(&output, "Logcat").is_none(),
            "panel over the screen"
        );
        // The width arrived: the panel shows right of the screen and the
        // toolbar; the screen hasn't moved.
        let (_, output) = run_pass(&ctx, &w, vec![], 1.3, with_panel, monitor);
        assert_eq!(screen(&w), before);
        let tab = text_rect(&output, "Logcat").expect("the panel shows");
        assert!(
            tab.left() >= before.right() + TOOLBAR_WIDTH - 0.5,
            "{tab:?} left of the toolbar ({before:?})"
        );
        // Closing hides the panel first, then narrows the window; the
        // screen stays put throughout.
        let (_, output) = run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.4,
            with_panel,
            monitor,
        );
        let viewport = viewport_of(&output);
        assert_eq!(inner_sizes(&viewport), [portrait]);
        assert!(!moved(&viewport), "{viewport:?}");
        assert!(text_rect(&output, "Logcat").is_none());
        assert_eq!(screen(&w), before);
        run_pass(&ctx, &w, vec![], 1.5, portrait, monitor);
        assert_eq!(screen(&w), before);
    }

    #[test]
    fn the_panel_opens_to_the_right_in_landscape() {
        let ctx = Context::default();
        let monitor = Some(vec2(1600.0, 1000.0));
        let w = DeviceWindow::new(device("d", RunState::Running), monitor);
        let portrait = w.initial_size;
        let screen = |w: &DeviceWindow| lock(&w.state).screen_area.expect("screen drawn");
        push(&w, 338, 750);
        run_pass(&ctx, &w, vec![], 1.0, portrait, monitor);
        push(&w, 750, 338);
        let (_, output) = run_pass(&ctx, &w, vec![], 1.1, portrait, monitor);
        let landscape = inner_sizes(&viewport_of(&output))[0];
        run_pass(&ctx, &w, vec![], 1.2, landscape, monitor);
        let before = screen(&w);
        let (_, output) = run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.3,
            landscape,
            monitor,
        );
        let wide = vec2(
            landscape.x + crate::panels::DEFAULT_PANEL_WIDTH,
            landscape.y,
        );
        assert_eq!(inner_sizes(&viewport_of(&output)), [wide]);
        assert_eq!(screen(&w), before);
        assert!(
            text_rect(&output, "Logcat").is_none(),
            "panel over the screen"
        );
        let (_, output) = run_pass(&ctx, &w, vec![], 1.4, wide, monitor);
        assert_eq!(screen(&w), before);
        let tab = text_rect(&output, "Logcat").expect("the panel shows");
        assert!(
            tab.left() >= before.right() + TOOLBAR_WIDTH - 0.5,
            "{tab:?}"
        );
        let (_, output) = run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.5,
            wide,
            monitor,
        );
        assert_eq!(inner_sizes(&viewport_of(&output)), [landscape]);
        assert_eq!(screen(&w), before);
        run_pass(&ctx, &w, vec![], 1.6, landscape, monitor);
        assert_eq!(screen(&w), before);
    }

    /// A window with a portrait screen on a big monitor, the screen drawn:
    /// the window, its portrait size, the size with the panel and the
    /// screen's area.
    fn panel_window(ctx: &Context) -> (DeviceWindow, Option<Vec2>, Vec2, Vec2, Rect) {
        let monitor = Some(vec2(1600.0, 1000.0));
        let w = DeviceWindow::new(device("d", RunState::Running), monitor);
        let portrait = w.initial_size;
        push(&w, 338, 750);
        run_pass(ctx, &w, vec![], 1.0, portrait, monitor);
        let before = lock(&w.state).screen_area.expect("screen drawn");
        let wide = vec2(portrait.x + crate::panels::DEFAULT_PANEL_WIDTH, portrait.y);
        (w, monitor, portrait, wide, before)
    }

    #[test]
    fn a_window_that_stays_narrow_gets_one_more_request_and_then_the_panel_at_its_room() {
        let ctx = Context::default();
        let (w, monitor, portrait, wide, before) = panel_window(&ctx);
        let (_, output) = run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.1,
            portrait,
            monitor,
        );
        assert_eq!(inner_sizes(&viewport_of(&output)), [wide]);
        // The system gave 200 points of the 440 asked for. Within the first
        // second the panel waits for the rest.
        let part = vec2(portrait.x + 200.0, portrait.y);
        let (_, output) = run_pass(&ctx, &w, vec![], 1.5, part, monitor);
        assert!(inner_sizes(&viewport_of(&output)).is_empty());
        // It shows at its full width, clipped to the room, right of the
        // screen and the toolbar.
        let tab = text_rect(&output, "Logcat").expect("the panel shows");
        assert!(
            tab.left() >= before.right() + TOOLBAR_WIDTH - 0.5,
            "{tab:?}"
        );
        assert_eq!(lock(&w.state).screen_area, Some(before));
        // About a second after opening, the width is asked for once more...
        let (_, output) = run_pass(&ctx, &w, vec![], 2.2, part, monitor);
        assert_eq!(inner_sizes(&viewport_of(&output)), [wide]);
        // ...and the panel shows in the room there is, right of the screen
        // and the toolbar, never over the screen.
        let (_, output) = run_pass(&ctx, &w, vec![], 2.3, part, monitor);
        assert!(inner_sizes(&viewport_of(&output)).is_empty(), "only once");
        let tab = text_rect(&output, "Logcat").expect("the panel shows");
        assert!(
            tab.left() >= before.right() + TOOLBAR_WIDTH - 0.5,
            "{tab:?}"
        );
        assert!(tab.right() <= part.x, "{tab:?}");
        assert_eq!(lock(&w.state).screen_area, Some(before));
        let (_, output) = run_pass(&ctx, &w, vec![], 5.0, part, monitor);
        assert!(inner_sizes(&viewport_of(&output)).is_empty(), "still once");
        // A window with no room at all keeps the panel blank.
        let (w, monitor, portrait, _, _) = panel_window(&ctx);
        run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.1,
            portrait,
            monitor,
        );
        let (_, output) = run_pass(&ctx, &w, vec![], 3.0, portrait, monitor);
        assert!(text_rect(&output, "Logcat").is_none());
    }

    #[test]
    fn a_window_a_point_short_is_not_asked_again_but_two_points_short_is() {
        let ctx = Context::default();
        let (w, monitor, portrait, wide, _) = panel_window(&ctx);
        run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.1,
            portrait,
            monitor,
        );
        // Window sizes are rounded by the system: 1 point short counts as
        // having the width.
        let (_, output) = run_pass(&ctx, &w, vec![], 1.2, wide - vec2(1.0, 0.0), monitor);
        assert!(text_rect(&output, "Logcat").is_some());
        let (_, output) = run_pass(&ctx, &w, vec![], 3.0, wide - vec2(1.0, 0.0), monitor);
        assert!(inner_sizes(&viewport_of(&output)).is_empty());
        // 2 points short is asked again after a second.
        let (w, monitor, portrait, wide, _) = panel_window(&ctx);
        run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.1,
            portrait,
            monitor,
        );
        let (_, output) = run_pass(&ctx, &w, vec![], 3.0, wide - vec2(2.0, 0.0), monitor);
        assert_eq!(inner_sizes(&viewport_of(&output)), [wide]);
    }

    #[test]
    fn a_close_that_the_system_rounds_still_ends() {
        let ctx = Context::default();
        let (w, monitor, portrait, wide, _) = panel_window(&ctx);
        run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.1,
            portrait,
            monitor,
        );
        run_pass(&ctx, &w, vec![], 1.2, wide, monitor);
        assert!(lock(&w.state).panel_visible);
        let (_, output) = run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            2.0,
            wide,
            monitor,
        );
        assert_eq!(inner_sizes(&viewport_of(&output)), [portrait]);
        // The system narrows the window to 3 points more than asked, and no
        // further: the panel's room is gone anyway once the width settles.
        let rounded = portrait + vec2(3.0, 0.0);
        run_pass(&ctx, &w, vec![], 2.1, rounded, monitor);
        assert!(lock(&w.state).panel_left.is_some(), "still narrowing");
        run_pass(&ctx, &w, vec![], 2.2, rounded, monitor);
        run_pass(&ctx, &w, vec![], 2.6, rounded, monitor);
        assert!(
            lock(&w.state).panel_left.is_none(),
            "forgotten once it settled"
        );
        // The panel opens again as usual.
        let (_, output) = run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            3.0,
            rounded,
            monitor,
        );
        assert_eq!(inner_sizes(&viewport_of(&output)), [wide]);
        let (_, output) = run_pass(&ctx, &w, vec![], 3.1, wide, monitor);
        assert!(text_rect(&output, "Logcat").is_some());
    }

    #[test]
    fn rotating_with_the_panel_open_never_draws_it_over_the_screen() {
        let ctx = Context::default();
        let (w, monitor, portrait, wide, before) = panel_window(&ctx);
        run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.1,
            portrait,
            monitor,
        );
        let (_, output) = run_pass(&ctx, &w, vec![], 1.2, wide, monitor);
        assert!(text_rect(&output, "Logcat").is_some());
        // The device turns: the window is asked to turn, with the panel's
        // width on top.
        push(&w, 750, 338);
        let (_, output) = run_pass(&ctx, &w, vec![], 1.3, wide, monitor);
        let landscape = inner_sizes(&viewport_of(&output))[0];
        assert_eq!(
            landscape,
            vec2(
                before.height() + TOOLBAR_WIDTH + crate::panels::DEFAULT_PANEL_WIDTH,
                before.width() + NAV_BAR_HEIGHT
            )
        );
        // While the window still has its old size the panel doesn't show
        // (its room would be under the wider screen).
        let (_, output) = run_pass(&ctx, &w, vec![], 1.4, wide, monitor);
        let screen = lock(&w.state).screen_area.expect("screen drawn");
        if let Some(tab) = text_rect(&output, "Logcat") {
            assert!(
                tab.left() >= screen.right() + TOOLBAR_WIDTH - 0.5,
                "{tab:?}"
            );
        }
        let (_, output) = run_pass(&ctx, &w, vec![], 1.5, landscape, monitor);
        let screen = lock(&w.state).screen_area.expect("screen drawn");
        let tab = text_rect(&output, "Logcat").expect("the panel shows");
        assert!(
            tab.left() >= screen.right() + TOOLBAR_WIDTH - 0.5,
            "{tab:?}"
        );
        // And back to portrait.
        push(&w, 338, 750);
        let (_, output) = run_pass(&ctx, &w, vec![], 1.6, landscape, monitor);
        assert_eq!(inner_sizes(&viewport_of(&output)), [wide]);
        // Until it narrows, the panel has more room than it needs; it still
        // starts right of the screen and the toolbar.
        let (_, output) = run_pass(&ctx, &w, vec![], 1.7, landscape, monitor);
        let tab = text_rect(&output, "Logcat").expect("the panel shows");
        assert!(
            tab.left() >= before.right() + TOOLBAR_WIDTH - 0.5,
            "{tab:?}"
        );
        let (_, output) = run_pass(&ctx, &w, vec![], 1.8, wide, monitor);
        assert!(text_rect(&output, "Logcat").is_some());
        assert_eq!(lock(&w.state).screen_area, Some(before));
    }

    /// Runs passes every 16 ms from `t0` with the window at `window` (a
    /// system that follows a size request at once; `window` changes to it).
    /// Returns every size asked for, the contents' offset and the screen's
    /// rect at each pass.
    fn slide_passes(
        ctx: &Context,
        w: &DeviceWindow,
        monitor: Option<Vec2>,
        mut window: Vec2,
        t0: f64,
        passes: u32,
    ) -> (Vec<Vec2>, Vec<f32>, Vec<Rect>) {
        let (mut asked, mut offsets, mut screens) = (vec![], vec![], vec![]);
        for i in 0..passes {
            let (_, output) = run_pass(ctx, w, vec![], t0 + f64::from(i) * 0.016, window, monitor);
            screens.push(lock(&w.state).screen_area.expect("screen drawn"));
            offsets.push(lock(&w.state).panel_offset);
            for size in inner_sizes(&viewport_of(&output)) {
                asked.push(size);
                window = size;
            }
        }
        (asked, offsets, screens)
    }

    #[test]
    fn opening_asks_for_the_final_width_once_and_slides_the_contents_in() {
        let ctx = Context::default();
        let (w, monitor, portrait, wide, before) = panel_window(&ctx);
        w.slide_panel();
        let (_, output) = run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.1,
            portrait,
            monitor,
        );
        // One request, for the final width; no step in between.
        assert_eq!(inner_sizes(&viewport_of(&output)), [wide]);
        let (asked, offsets, screens) = slide_passes(&ctx, &w, monitor, wide, 1.116, 30);
        assert!(asked.is_empty(), "no per-frame resizing: {asked:?}");
        // The contents come out ease-out (fast first) and rest in place.
        assert!(offsets.windows(2).all(|p| p[1] >= p[0]), "{offsets:?}");
        assert!(
            offsets.iter().filter(|o| **o < 0.0).count() >= 8,
            "{offsets:?}"
        );
        assert_eq!(*offsets.last().unwrap(), 0.0);
        // Starts (almost) behind the toolbar.
        assert!(
            offsets[0] < -crate::panels::DEFAULT_PANEL_WIDTH * 0.6,
            "{offsets:?}"
        );
        let steps: Vec<f32> = offsets.windows(2).map(|p| p[1] - p[0]).collect();
        assert!(steps[0] > steps[5], "ease-out: {steps:?}");
        assert!(screens.iter().all(|s| *s == before), "{screens:?}");
        assert!(lock(&w.state).panel_visible);
    }

    #[test]
    fn closing_slides_the_contents_out_and_then_asks_for_the_closed_width_once() {
        let ctx = Context::default();
        let (w, monitor, portrait, wide, before) = panel_window(&ctx);
        w.slide_panel();
        run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.1,
            portrait,
            monitor,
        );
        slide_passes(&ctx, &w, monitor, wide, 1.116, 30);
        let (_, output) = run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            2.0,
            wide,
            monitor,
        );
        // Still as wide as it was; the tab stays in view while it slides out.
        assert!(inner_sizes(&viewport_of(&output)).is_empty());
        assert!(text_rect(&output, "Logcat").is_some());
        let (asked, offsets, screens) = slide_passes(&ctx, &w, monitor, wide, 2.016, 30);
        assert_eq!(asked, [portrait], "one request, for the closed width");
        // The contents go out, then the panel is gone.
        let offsets: Vec<f32> = offsets.into_iter().take_while(|o| *o != 0.0).collect();
        assert!(offsets.len() >= 8, "{offsets:?}");
        assert!(offsets.windows(2).all(|p| p[1] <= p[0]), "{offsets:?}");
        assert!(
            *offsets.iter().min_by(|a, b| a.total_cmp(b)).unwrap()
                <= -crate::panels::DEFAULT_PANEL_WIDTH + 1.0,
            "{offsets:?}"
        );
        assert!(screens.iter().all(|s| *s == before), "{screens:?}");
        run_pass(&ctx, &w, vec![], 3.0, portrait, monitor);
        let st = lock(&w.state);
        assert!(!st.panel_visible && !st.panel_shown && st.closing.is_none());
        assert_eq!(st.panel_left, None, "closed width reached: nothing is kept");
    }

    #[test]
    fn a_native_close_releases_the_size_limits_in_the_same_pass_and_animates_after_the_lock() {
        let ctx = Context::default();
        let (w, monitor, portrait, wide, _) = panel_window(&ctx);
        w.slide_panel();
        run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.1,
            portrait,
            monitor,
        );
        slide_passes(&ctx, &w, monitor, wide, 1.116, 30);
        // The panel settled, so the window is locked to its width range.
        run_pass(&ctx, &w, vec![], 1.8, wide, monitor);
        assert!(lock(&w.state).resize_locked);
        lock(&w.state).native_ok = true;
        let (_, output) = run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            2.0,
            wide,
            monitor,
        );
        let commands = viewport_of(&output);
        assert!(
            commands.contains(&ViewportCommand::MinInnerSize(Vec2::ZERO)),
            "the limits are released in the pass that starts the animation: {commands:?}"
        );
        // The animation is only requested; `window_ui` runs it with the lock
        // released (it blocks), after the pass.
        let st = lock(&w.state);
        assert_eq!(st.pending_animation, Some(f64::from(portrait.x - wide.x)));
        assert!(st.closing.is_some_and(|c| c.native));
        assert!(inner_sizes(&commands).is_empty());
    }

    #[test]
    fn reopening_while_closing_goes_back_to_the_open_width_and_closing_again_ends_closed() {
        let ctx = Context::default();
        let (w, monitor, portrait, wide, before) = panel_window(&ctx);
        w.slide_panel();
        run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.1,
            portrait,
            monitor,
        );
        slide_passes(&ctx, &w, monitor, wide, 1.116, 30);
        run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            2.0,
            wide,
            monitor,
        );
        let (_, output) = run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            2.05,
            wide,
            monitor,
        );
        assert!(lock(&w.state).closing.is_none() && lock(&w.state).panel_shown);
        assert_eq!(inner_sizes(&viewport_of(&output)), [wide]);
        let (asked, _, _) = slide_passes(&ctx, &w, monitor, wide, 2.1, 30);
        assert!(asked.is_empty(), "{asked:?}");
        // Close for good: the true closed width, the screen untouched.
        run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            4.0,
            wide,
            monitor,
        );
        let (asked, _, screens) = slide_passes(&ctx, &w, monitor, wide, 4.016, 30);
        assert_eq!(asked, [portrait]);
        assert!(screens.iter().all(|s| *s == before), "{screens:?}");
    }

    #[test]
    fn a_window_that_does_not_follow_gets_the_request_again_and_the_panel_takes_the_room_there_is()
    {
        let ctx = Context::default();
        let (w, monitor, portrait, wide, before) = panel_window(&ctx);
        w.slide_panel();
        run_pass(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.1,
            portrait,
            monitor,
        );
        // The system never changes the width: the screen stays, and the
        // request is repeated once (not every frame).
        let mut asked = vec![];
        for i in 0..100 {
            let t = 1.116 + f64::from(i) * 0.016;
            let (_, output) = run_pass(&ctx, &w, vec![], t, portrait, monitor);
            asked.extend(inner_sizes(&viewport_of(&output)));
            assert_eq!(lock(&w.state).screen_area, Some(before));
        }
        assert_eq!(asked, [wide], "asked once more after a while");
        assert!(lock(&w.state).content_slide.is_none());
        assert!(!lock(&w.state).panel_visible);
    }

    #[test]
    fn the_panel_on_a_small_monitor_shrinks_the_screen_without_bars() {
        let ctx = Context::default();
        let monitor = Some(vec2(800.0, 900.0));
        let w = DeviceWindow::new(device("d", RunState::Running), monitor);
        let portrait = w.initial_size;
        push(&w, 304, 675);
        pass_in(&ctx, &w, vec![], 1.0, portrait, monitor);
        let (_, viewport) = pass_in(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.1,
            portrait,
            monitor,
        );
        let wide = inner_sizes(&viewport)[0];
        assert_eq!(wide.x, 720.0, "90% of the monitor");
        assert!(wide.y < portrait.y, "the screen shrank: {wide:?}");
        pass_in(&ctx, &w, vec![], 1.2, wide, monitor);
        let a = lock(&w.state).screen_area.expect("screen drawn");
        assert!(
            (a.width() / a.height() - 1080.0 / 2400.0).abs() < 0.005,
            "{a:?}"
        );
        // Closing restores the window it had.
        let (_, viewport) = pass_in(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.3,
            wide,
            monitor,
        );
        assert_eq!(inner_sizes(&viewport), [portrait]);
    }

    #[test]
    fn the_panel_closes_with_the_device() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        let portrait = vec2(444.0, 800.0);
        let (_, viewport) = pass_in(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.0,
            portrait,
            None,
        );
        let wide = inner_sizes(&viewport)[0];
        pass_in(&ctx, &w, vec![], 1.1, wide, None);
        w.update_device(&device("d", RunState::Stopped), None);
        let (_, viewport) = pass_in(&ctx, &w, vec![], 1.2, wide, None);
        assert_eq!(inner_sizes(&viewport), [portrait]);
    }

    #[test]
    fn toolbar_buttons_work_in_a_short_landscape_window() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        let low = toolbar::min_toolbar_height();
        let size = vec2(600.0 + TOOLBAR_WIDTH, low);
        let bar = Rect::from_min_size(Pos2::new(600.0, 0.0), vec2(TOOLBAR_WIDTH, low));
        let at = |tool: Tool| {
            toolbar::toolbar_layout(bar)
                .into_iter()
                .find(|(b, _)| b.tool == tool)
                .map(|(_, r)| r.center())
                .expect("on the toolbar")
        };
        let click_at = |pos: Pos2, time: f64| {
            pass_in(
                &ctx,
                &w,
                vec![egui::Event::PointerMoved(pos)],
                time,
                size,
                None,
            );
            pass_in(&ctx, &w, vec![click(pos, true)], time + 0.01, size, None);
            pass_in(&ctx, &w, vec![click(pos, false)], time + 0.02, size, None).0
        };
        click_at(at(Tool::Tools), 1.0);
        assert_eq!(lock(&w.state).tools.panel, Some(PanelKind::Apps));
        lock(&w.state).tools.panel = None;
        let out = click_at(at(Tool::Power), 2.0);
        assert!(
            out.iter().any(|c| matches!(
                c,
                Command::Key {
                    key: KeyPress::Power,
                    ..
                }
            )),
            "{out:?}"
        );
    }

    #[test]
    fn a_short_landscape_screen_grows_to_the_toolbar_instead_of_bars() {
        let chrome = vec2(TOOLBAR_WIDTH, NAV_BAR_HEIGHT);
        let low = toolbar::min_toolbar_height();
        let s = fit_window(vec2(400.0, 180.0), chrome, None);
        assert_eq!(s.y, low);
        let screen = s - chrome;
        assert!(
            (screen.x / screen.y - 400.0 / 180.0).abs() < 0.02,
            "{screen:?}"
        );
        // Tall enough already: unchanged.
        assert_eq!(
            fit_window(vec2(760.0, 342.0), chrome, None),
            vec2(760.0, 342.0) + chrome
        );
    }

    #[test]
    fn updates_for_a_closing_window_become_banners() {
        let mut windows = BTreeMap::new();
        windows.insert(
            "a".to_string(),
            DeviceWindow::new(device("a", RunState::Running), None),
        );
        lock(&windows["a"].state).closed = true;
        let mut events = vec![WindowEvent::Tool(
            "a".into(),
            ToolUpdate::Installed {
                file_name: "x.apk".into(),
            },
        )];
        let (repaint, orphans) =
            hand_off_window_events(&FakeFrames::default(), &mut events, &windows);
        assert!(repaint.is_empty());
        assert!(matches!(orphans.as_slice(), [ToolUpdate::Installed { .. }]));
    }

    #[test]
    fn drops_wait_while_the_close_dialog_is_open() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        lock(&w.state).asking_close = true;
        let out = pass_raw(&ctx, &w, &["x.apk"]);
        assert!(
            !out.iter().any(|c| matches!(c, Command::Tool { .. })),
            "{out:?}"
        );
    }

    #[test]
    fn a_capped_panel_cycle_gives_the_phone_its_size_back() {
        let ctx = Context::default();
        let monitor = Some(vec2(800.0, 900.0));
        let w = DeviceWindow::new(device("d", RunState::Running), monitor);
        let portrait = w.initial_size;
        push(&w, 304, 675);
        pass_in(&ctx, &w, vec![], 1.0, portrait, monitor);
        let (_, viewport) = pass_in(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.1,
            portrait,
            monitor,
        );
        let wide = inner_sizes(&viewport)[0];
        // The system made the window a point wider than asked, so the
        // widening can't simply be undone.
        let given = wide + vec2(1.0, 0.0);
        pass_in(&ctx, &w, vec![], 1.2, given, monitor);
        let (_, viewport) = pass_in(
            &ctx,
            &w,
            command_key(egui::Key::D, false),
            1.3,
            given,
            monitor,
        );
        let back = inner_sizes(&viewport)[0];
        assert!((back - portrait).length() < 1.0, "{back:?} vs {portrait:?}");
    }

    /// The window at its panel-open size, after one pass that opened it.
    fn window_with_panel(ctx: &Context) -> (DeviceWindow, Vec2) {
        let w = running_window(ctx);
        w.open_panel(PanelKind::Apps);
        let (_, viewport) = pass_in(ctx, &w, vec![], 1.0, vec2(444.0, 800.0), None);
        let wide = inner_sizes(&viewport)[0];
        pass_in(ctx, &w, vec![], 1.01, wide, None);
        (w, wide)
    }

    fn texts(out: &[Command]) -> Vec<String> {
        out.iter()
            .filter_map(|c| match c {
                Command::Text { text, .. } => Some(text.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn the_screen_keeps_the_keyboard_while_the_panel_is_open() {
        let ctx = Context::default();
        let (w, wide) = window_with_panel(&ctx);
        let at = |events, time| pass_in(&ctx, &w, events, time, wide, None).0;
        let mut out = vec![];
        for i in 0..5 {
            out.extend(at(vec![key(egui::Key::Tab)], 1.1 + f64::from(i) * 0.01));
        }
        out.extend(at(vec![key(egui::Key::Enter)], 1.2));
        out.extend(at(vec![key(egui::Key::Space)], 1.21));
        out.extend(at(vec![egui::Event::Text("a".into())], 1.22));
        assert_eq!(texts(&out), ["a"], "{out:?}");
        let named = |k: &str| {
            out.iter()
                .filter(|c| matches!(c, Command::Key { key: KeyPress::Named(n), .. } if n == k))
                .count()
        };
        assert_eq!((named("Tab"), named("Enter")), (5, 1), "{out:?}");
        assert!(
            !out.iter().any(|c| matches!(c, Command::Tool { .. })),
            "a panel button was pressed: {out:?}"
        );
        let focused = ctx.memory(|m| m.focused());
        assert!(
            focused.is_none() || focused == Some(screen_id("d")),
            "{focused:?}"
        );
        // Clicking the filter gives it the keyboard...
        let filter = ctx
            .read_response(crate::panels::apps::filter_id("d"))
            .expect("filter drawn")
            .rect
            .center();
        at(vec![egui::Event::PointerMoved(filter)], 1.3);
        at(vec![click(filter, true)], 1.31);
        at(vec![click(filter, false)], 1.32);
        let out = at(vec![egui::Event::Text("x".into())], 1.33);
        assert!(texts(&out).is_empty(), "{out:?}");
        assert_eq!(lock(&w.state).tools.apps.filter, "x");
        // ...and clicking the screen takes it back.
        let screen = lock(&w.state).screen_area.expect("screen").center();
        at(vec![egui::Event::PointerMoved(screen)], 1.4);
        at(vec![click(screen, true)], 1.41);
        at(vec![click(screen, false)], 1.42);
        let out = at(vec![egui::Event::Text("y".into())], 1.43);
        assert_eq!(texts(&out), ["y"], "{out:?}");
        assert_eq!(lock(&w.state).tools.apps.filter, "x");
    }

    #[test]
    fn enter_in_the_files_path_field_opens_the_folder() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        w.open_panel(PanelKind::Files);
        let (_, viewport) = pass_in(&ctx, &w, vec![], 1.0, vec2(444.0, 800.0), None);
        let wide = inner_sizes(&viewport)[0];
        let at = |events, time| pass_in(&ctx, &w, events, time, wide, None).0;
        at(vec![], 1.01);
        at(vec![], 1.02);
        // A click on the breadcrumb's empty end makes it the path field.
        let end = lock(&w.state)
            .tools
            .files
            .path_end
            .expect("breadcrumb drawn")
            .center();
        at(vec![egui::Event::PointerMoved(end)], 1.1);
        at(vec![click(end, true)], 1.11);
        at(vec![click(end, false)], 1.12);
        at(vec![], 1.125);
        assert!(ctx.memory(|m| m.has_focus(crate::panels::files::path_id("d"))));
        let out = at(vec![egui::Event::Text("x".into())], 1.13);
        assert!(texts(&out).is_empty(), "typed into the field: {out:?}");
        let out = at(vec![key(egui::Key::Enter)], 1.2);
        let listed: Vec<&str> = out
            .iter()
            .filter_map(|c| match c {
                Command::Tool {
                    cmd: aemu_core::ToolCommand::ListFiles(p),
                    ..
                } => Some(p.as_str()),
                _ => None,
            })
            .collect();
        assert!(
            listed.iter().any(|p| p.contains('x')),
            "Enter navigates to the typed path: {out:?}"
        );
        assert!(
            !out.iter()
                .any(|c| matches!(c, Command::Key { key: KeyPress::Named(n), .. } if n == "Enter")),
            "Enter stays in the field: {out:?}"
        );
    }

    /// The Shell tab open and its terminal clicked (so it has the keyboard).
    fn terminal_focused_window(ctx: &Context) -> (DeviceWindow, Vec2, Vec<Command>) {
        let w = running_window(ctx);
        w.open_panel(PanelKind::Shell);
        let (mut out, viewport) = pass_in(ctx, &w, vec![], 1.0, vec2(444.0, 800.0), None);
        let wide = inner_sizes(&viewport)[0];
        let at = |events, time| pass_in(ctx, &w, events, time, wide, None).0;
        out.extend(at(vec![], 1.01));
        out.extend(at(vec![], 1.02));
        let term = ctx
            .read_response(crate::panels::shell::terminal_id("d"))
            .expect("terminal drawn")
            .rect
            .center();
        at(vec![egui::Event::PointerMoved(term)], 1.1);
        at(vec![click(term, true)], 1.11);
        at(vec![click(term, false)], 1.12);
        (w, wide, out)
    }

    fn shell_bytes(out: &[Command]) -> Vec<u8> {
        out.iter()
            .filter_map(|c| match c {
                Command::Tool {
                    cmd: aemu_core::ToolCommand::ShellInput { bytes: b, .. },
                    ..
                } => Some(b.clone().into_inner()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    #[test]
    fn typing_in_the_terminal_goes_to_the_shell_not_the_device() {
        let ctx = Context::default();
        let (w, wide, opened) = terminal_focused_window(&ctx);
        let opens = opened
            .iter()
            .filter(|c| {
                matches!(
                    c,
                    Command::Tool {
                        cmd: aemu_core::ToolCommand::OpenShell { .. },
                        ..
                    }
                )
            })
            .count();
        assert_eq!(opens, 1, "{opened:?}");
        let at = |events, time| pass_in(&ctx, &w, events, time, wide, None).0;
        let out = at(vec![egui::Event::Text("ls".into())], 1.2);
        assert_eq!(shell_bytes(&out), b"ls");
        assert!(texts(&out).is_empty(), "typed on the device: {out:?}");
        let out = at(vec![key(egui::Key::Enter)], 1.3);
        assert_eq!(shell_bytes(&out), b"\r");
        assert!(
            !out.iter().any(|c| matches!(c, Command::Key { .. })),
            "Enter stays with the shell: {out:?}"
        );
        // The arrows, Tab and Escape are the shell's too, and the terminal
        // keeps the keyboard through them.
        let out = at(
            vec![
                key(egui::Key::ArrowUp),
                key(egui::Key::Tab),
                key(egui::Key::Escape),
            ],
            1.4,
        );
        assert_eq!(shell_bytes(&out), b"\x1b[A\t\x1b");
        assert!(
            !out.iter().any(|c| matches!(c, Command::Key { .. })),
            "{out:?}"
        );
        assert_eq!(
            ctx.memory(|m| m.focused()),
            Some(crate::panels::shell::terminal_id("d"))
        );
        let out = at(vec![egui::Event::Text("z".into())], 1.5);
        assert_eq!(shell_bytes(&out), b"z");
        assert!(texts(&out).is_empty(), "{out:?}");
    }

    #[test]
    fn ctrl_c_interrupts_the_shell_and_command_keys_stay_with_the_app() {
        let ctx = Context::default();
        let (w, wide, _) = terminal_focused_window(&ctx);
        let ctrl_c = egui::Event::Key {
            key: egui::Key::C,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::CTRL,
        };
        let out = pass_in(&ctx, &w, vec![ctrl_c], 1.2, wide, None).0;
        assert_eq!(shell_bytes(&out), [3]);
        // ⌘D still closes the panel, and reaches neither the shell nor the device.
        let out = pass_in(&ctx, &w, command_key(egui::Key::D, false), 1.3, wide, None).0;
        assert_eq!(lock(&w.state).tools.panel, None, "⌘D closes the panel");
        assert!(shell_bytes(&out).is_empty(), "{out:?}");
        assert!(
            !out.iter().any(|c| matches!(c, Command::Key { .. })),
            "{out:?}"
        );
    }

    #[test]
    fn where_ctrl_is_the_command_key_the_terminal_gets_ctrl_d_i_and_l() {
        let ctx = Context::default();
        let (w, wide, _) = terminal_focused_window(&ctx);
        // Windows and Linux report Ctrl as both `ctrl` and `command`.
        let win_ctrl = egui::Modifiers {
            ctrl: true,
            command: true,
            ..Default::default()
        };
        let events = [egui::Key::D, egui::Key::I, egui::Key::L]
            .into_iter()
            .map(|key| egui::Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: win_ctrl,
            })
            .collect();
        let out = pass_in(&ctx, &w, events, 1.2, wide, None).0;
        assert_eq!(shell_bytes(&out), [4, 9, 12]);
        assert_eq!(
            lock(&w.state).tools.panel,
            Some(PanelKind::Shell),
            "Ctrl+D didn't close the panel"
        );
        assert!(
            !out.iter().any(|c| matches!(c, Command::Key { .. })),
            "{out:?}"
        );
    }

    #[test]
    fn a_press_on_the_device_screen_takes_the_keyboard_from_the_terminal() {
        let ctx = Context::default();
        let (w, wide, _) = terminal_focused_window(&ctx);
        click_at(&ctx, &w, wide, Pos2::new(100.0, 300.0), 1.2);
        let out = pass_in(
            &ctx,
            &w,
            vec![egui::Event::Text("q".into())],
            1.4,
            wide,
            None,
        )
        .0;
        assert!(shell_bytes(&out).is_empty(), "{out:?}");
        assert_eq!(
            texts(&out),
            ["q"],
            "the device screen has the keyboard again"
        );
    }

    /// The adb tab open and its input clicked (so it has the keyboard).
    fn adb_input_focused(ctx: &Context) -> (DeviceWindow, Vec2) {
        let w = running_window(ctx);
        w.open_panel(PanelKind::Adb);
        let (_, viewport) = pass_in(ctx, &w, vec![], 1.0, vec2(444.0, 800.0), None);
        let wide = inner_sizes(&viewport)[0];
        let at = |events, time| pass_in(ctx, &w, events, time, wide, None).0;
        at(vec![], 1.01);
        at(vec![], 1.02);
        let field = ctx
            .read_response(crate::panels::adb::input_id("d"))
            .expect("adb input drawn")
            .rect
            .center();
        at(vec![egui::Event::PointerMoved(field)], 1.1);
        at(vec![click(field, true)], 1.11);
        at(vec![click(field, false)], 1.12);
        (w, wide)
    }

    #[test]
    fn typing_in_the_adb_field_does_not_reach_the_device_and_enter_runs_the_line() {
        let ctx = Context::default();
        let (w, wide) = adb_input_focused(&ctx);
        let at = |events, time| pass_in(&ctx, &w, events, time, wide, None).0;
        let out = at(vec![egui::Event::Text("devices".into())], 1.2);
        assert!(texts(&out).is_empty(), "typed into the field: {out:?}");
        assert_eq!(lock(&w.state).tools.adb.input, "devices");
        let out = at(vec![key(egui::Key::Enter)], 1.3);
        assert!(
            out.iter().any(|c| matches!(
                c,
                Command::Tool { cmd: aemu_core::ToolCommand::AdbRun(l), .. } if l == "devices"
            )),
            "Enter runs the line: {out:?}"
        );
        assert!(
            !out.iter().any(|c| matches!(c, Command::Key { .. })),
            "Enter stays in the field: {out:?}"
        );
        // The field keeps the keyboard, also while the command runs.
        let out = at(vec![egui::Event::Text("y".into())], 1.4);
        assert!(texts(&out).is_empty(), "{out:?}");
        assert_eq!(lock(&w.state).tools.adb.input, "y");
        // Enter while it runs doesn't send another line, and keeps the keyboard.
        let out = at(vec![key(egui::Key::Enter)], 1.5);
        assert!(
            !out.iter()
                .any(|c| matches!(c, Command::Tool { .. } | Command::Key { .. })),
            "{out:?}"
        );
        let out = at(vec![egui::Event::Text("z".into())], 1.6);
        assert!(texts(&out).is_empty(), "{out:?}");
    }

    #[test]
    fn enter_on_an_empty_adb_line_keeps_the_keyboard_in_the_field() {
        let ctx = Context::default();
        let (w, wide) = adb_input_focused(&ctx);
        let at = |events, time| pass_in(&ctx, &w, events, time, wide, None).0;
        for (i, input) in ["", "   "].into_iter().enumerate() {
            let t = 1.2 + i as f64;
            if !input.is_empty() {
                at(vec![egui::Event::Text(input.into())], t);
            }
            let out = at(vec![key(egui::Key::Enter)], t + 0.1);
            assert!(
                !out.iter()
                    .any(|c| matches!(c, Command::Tool { .. } | Command::Key { .. })),
                "{out:?}"
            );
            let out = at(vec![egui::Event::Text("y".into())], t + 0.2);
            assert!(texts(&out).is_empty(), "typed on the device: {out:?}");
            assert_eq!(lock(&w.state).tools.adb.input.trim(), "y");
            lock(&w.state).tools.adb.input.clear();
        }
    }

    #[test]
    fn tab_in_the_adb_field_does_not_leave_it() {
        let ctx = Context::default();
        let (w, wide) = adb_input_focused(&ctx);
        let at = |events, time| pass_in(&ctx, &w, events, time, wide, None).0;
        let mut out = vec![];
        for i in 0..3 {
            out.extend(at(vec![key(egui::Key::Tab)], 1.2 + f64::from(i) * 0.1));
        }
        assert!(
            !out.iter().any(|c| matches!(c, Command::Tool { .. })),
            "a panel button was pressed: {out:?}"
        );
        assert_eq!(
            ctx.memory(|m| m.focused()),
            Some(crate::panels::adb::input_id("d"))
        );
    }

    #[test]
    fn closing_the_panel_stops_a_running_adb_command() {
        let ctx = Context::default();
        let (w, wide) = adb_input_focused(&ctx);
        let at = |events, time| pass_in(&ctx, &w, events, time, wide, None).0;
        at(vec![egui::Event::Text("bugreport".into())], 1.2);
        at(vec![key(egui::Key::Enter)], 1.3);
        assert!(lock(&w.state).tools.adb.running);
        lock(&w.state).tools.panel = None;
        let out = at(vec![], 1.4);
        let stops = out
            .iter()
            .filter(|c| {
                matches!(
                    c,
                    Command::Tool {
                        cmd: aemu_core::ToolCommand::AdbStop,
                        ..
                    }
                )
            })
            .count();
        assert_eq!(stops, 1, "{out:?}");
        assert!(!lock(&w.state).tools.adb.running);
    }

    #[test]
    fn closing_the_panel_closes_the_shell() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        w.open_panel(PanelKind::Shell);
        let size = vec2(884.0, 800.0);
        pass_in(&ctx, &w, vec![], 1.0, size, None);
        assert!(lock(&w.state).tools.shell.active().open);
        lock(&w.state).tools.panel = None;
        let (out, _) = pass_in(&ctx, &w, vec![], 1.1, size, None);
        let closes = out
            .iter()
            .filter(|c| {
                matches!(
                    c,
                    Command::Tool {
                        cmd: aemu_core::ToolCommand::CloseShell { .. },
                        ..
                    }
                )
            })
            .count();
        assert_eq!(closes, 1, "{out:?}");
        assert!(!lock(&w.state).tools.shell.active().open);
    }

    #[test]
    fn the_notice_over_the_screen_lets_touches_through() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        lock(&w.state).tools.error("Couldn't install");
        pass(&ctx, &w, vec![]);
        let area = lock(&w.state).screen_area.expect("screen");
        let (strip, close) = notice_strip(fit_rect(area, (360, 800)));
        assert!(strip.height() <= 32.0 && close.width() <= 32.0);
        // A touch inside the strip, away from its close button, reaches the device.
        let inside = Pos2::new(strip.left() + 20.0, strip.center().y);
        pass(&ctx, &w, vec![egui::Event::PointerMoved(inside)]);
        let out = pass(&ctx, &w, vec![click(inside, true)]);
        assert!(
            matches!(out.as_slice(), [Command::Touch { pressed: true, .. }]),
            "{out:?}"
        );
        pass(&ctx, &w, vec![click(inside, false)]);
        assert!(lock(&w.state).tools.notice.is_some());
        // The close button dismisses it and touches nothing.
        let x = close.center();
        pass(&ctx, &w, vec![egui::Event::PointerMoved(x)]);
        let mut out = pass(&ctx, &w, vec![click(x, true)]);
        out.extend(pass(&ctx, &w, vec![click(x, false)]));
        assert!(out.is_empty(), "{out:?}");
        assert!(lock(&w.state).tools.notice.is_none());
    }

    /// Clicks the centre of `pos` (a press and a release over two passes).
    fn click_in(ctx: &Context, w: &DeviceWindow, wide: Vec2, pos: Pos2, time: f64) {
        pass_in(
            ctx,
            w,
            vec![egui::Event::PointerMoved(pos)],
            time,
            wide,
            None,
        );
        pass_in(ctx, w, vec![click(pos, true)], time + 0.01, wide, None);
        pass_in(ctx, w, vec![click(pos, false)], time + 0.02, wide, None);
    }

    fn escapes(out: &[Command]) -> usize {
        out.iter()
            .filter(|c| matches!(c, Command::Key { key: KeyPress::Named(n), .. } if n == "Escape"))
            .count()
    }

    #[test]
    fn escape_in_a_panel_field_only_leaves_the_field() {
        let ctx = Context::default();
        let (w, wide) = window_with_panel(&ctx);
        for i in 0..3 {
            pass_in(&ctx, &w, vec![], 1.02 + f64::from(i) * 0.01, wide, None);
        }
        let filter = ctx
            .read_response(crate::panels::apps::filter_id("d"))
            .expect("filter drawn")
            .rect
            .center();
        click_in(&ctx, &w, wide, filter, 1.1);
        pass_in(
            &ctx,
            &w,
            vec![egui::Event::Text("x".into())],
            1.15,
            wide,
            None,
        );
        assert_eq!(
            lock(&w.state).tools.apps.filter,
            "x",
            "the field has the keyboard"
        );
        let (out, _) = pass_in(&ctx, &w, vec![key(egui::Key::Escape)], 1.2, wide, None);
        assert_eq!(escapes(&out), 0, "Escape went to the device: {out:?}");
        // The field let go: typing goes to the device, and so does the next Escape.
        let (out, _) = pass_in(
            &ctx,
            &w,
            vec![egui::Event::Text("y".into())],
            1.25,
            wide,
            None,
        );
        assert_eq!(texts(&out), ["y"], "{out:?}");
        assert_eq!(lock(&w.state).tools.apps.filter, "x");
        let (out, _) = pass_in(&ctx, &w, vec![key(egui::Key::Escape)], 1.3, wide, None);
        assert_eq!(escapes(&out), 1, "{out:?}");
    }

    #[test]
    fn escape_after_clicking_the_screen_reaches_the_device_once() {
        let ctx = Context::default();
        let (w, wide) = window_with_panel(&ctx);
        for i in 0..3 {
            pass_in(&ctx, &w, vec![], 1.02 + f64::from(i) * 0.01, wide, None);
        }
        let filter = ctx
            .read_response(crate::panels::apps::filter_id("d"))
            .expect("filter drawn")
            .rect
            .center();
        click_in(&ctx, &w, wide, filter, 1.1);
        let screen = lock(&w.state).screen_area.expect("screen").center();
        click_in(&ctx, &w, wide, screen, 1.2);
        let (out, _) = pass_in(&ctx, &w, vec![key(egui::Key::Escape)], 1.3, wide, None);
        assert_eq!(escapes(&out), 1, "{out:?}");
    }

    fn start_count(out: &[Command]) -> usize {
        out.iter()
            .filter(|c| {
                matches!(
                    c,
                    Command::Tool {
                        cmd: aemu_core::ToolCommand::StartLogcat { .. },
                        ..
                    }
                )
            })
            .count()
    }

    fn stop_count(out: &[Command]) -> usize {
        out.iter()
            .filter(|c| {
                matches!(
                    c,
                    Command::Tool {
                        cmd: aemu_core::ToolCommand::StopLogcat,
                        ..
                    }
                )
            })
            .count()
    }

    #[test]
    fn closing_the_panel_stops_logcat_and_reopening_continues_the_log_with_a_marker() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        // The stream runs on any tab, not only on Logcat.
        w.open_panel(PanelKind::Apps);
        let size = vec2(884.0, 800.0);
        let (out, _) = pass_in(&ctx, &w, vec![], 1.0, size, None);
        assert_eq!(start_count(&out), 1, "{out:?}");
        let line = aemu_core::LogLine {
            time: "12-15 10:00:00.000".into(),
            pid: 1,
            tid: 1,
            level: aemu_core::LogLevel::Info,
            tag: "T".into(),
            message: "old".into(),
            process: None,
        };
        lock(&w.state)
            .tools
            .apply(ToolUpdate::Logcat(vec![line.clone(), line]));
        assert_eq!(lock(&w.state).tools.logcat.buffer.len(), 2);
        lock(&w.state).tools.panel = None;
        let (out, _) = pass_in(&ctx, &w, vec![], 1.1, size, None);
        assert_eq!((stop_count(&out), start_count(&out)), (1, 0), "{out:?}");
        let (out, _) = pass_in(&ctx, &w, vec![], 1.2, size, None);
        assert_eq!(stop_count(&out), 0, "only once: {out:?}");
        w.open_panel(PanelKind::Apps);
        let mut out = vec![];
        for i in 0..3 {
            let t = 1.3 + f64::from(i) * 0.1;
            out.extend(pass_in(&ctx, &w, vec![], t, size, None).0);
        }
        // The stream starts again from the time of the newest line, and the
        // log the user was reading is still there, with a marker.
        assert_eq!(stop_count(&out), 0, "{out:?}");
        assert!(
            out.iter().any(|c| matches!(
                c,
                Command::Tool { cmd: aemu_core::ToolCommand::StartLogcatSince { since: t, .. }, .. }
                    if t == "12-15 10:00:00.000"
            )),
            "{out:?}"
        );
        assert_eq!(
            lock(&w.state).tools.logcat.buffer.len(),
            3,
            "2 lines + marker"
        );
    }

    #[test]
    fn opening_logcat_starts_the_stream_once() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        w.open_panel(PanelKind::Logcat);
        let mut out = vec![];
        for i in 0..3 {
            let (o, _) = pass_in(
                &ctx,
                &w,
                vec![],
                1.0 + f64::from(i) * 0.1,
                vec2(884.0, 800.0),
                None,
            );
            out.extend(o);
        }
        let starts = out
            .iter()
            .filter(|c| {
                matches!(
                    c,
                    Command::Tool {
                        cmd: aemu_core::ToolCommand::StartLogcat { .. },
                        ..
                    }
                )
            })
            .count();
        assert_eq!(starts, 1, "{out:?}");
    }

    #[test]
    fn a_stopped_device_marks_its_app_list_out_of_date() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        lock(&w.state).tools.apps.set_apps(vec![]);
        w.update_device(&device("d", RunState::Stopped), None);
        pass(&ctx, &w, vec![]);
        assert!(lock(&w.state).tools.apps.stale);
    }

    #[test]
    fn a_stopped_window_offers_start_with_capture() {
        let ctx = Context::default();
        let size = vec2(444.0, 800.0);
        let w = DeviceWindow::new(device("d", RunState::Stopped), None);
        let (_, output) = run_pass(&ctx, &w, vec![], 1.0, size, None);
        let at = text_rect(&output, crate::library::START_WITH_CAPTURE)
            .expect("the button is drawn")
            .center();
        let (mut out, _) = run_pass(
            &ctx,
            &w,
            vec![egui::Event::PointerMoved(at), click(at, true)],
            1.1,
            size,
            None,
        );
        out.extend(run_pass(&ctx, &w, vec![click(at, false)], 1.2, size, None).0);
        assert!(
            matches!(
                out.as_slice(),
                [Command::StartDevice { capture: true, cold_boot: false, snapshot: None, id }] if id == "d"
            ),
            "{out:?}"
        );
    }

    /// The Logcat tab open with lines from one app, so its app picker is
    /// enabled; returns the window and its size.
    fn logcat_window(ctx: &Context) -> (DeviceWindow, Vec2) {
        let w = running_window(ctx);
        let line = aemu_core::LogLine {
            time: "12-15 10:00:00.000".into(),
            pid: 1,
            tid: 1,
            level: aemu_core::LogLevel::Info,
            tag: "T".into(),
            message: "m".into(),
            process: Some("com.example.notes".into()),
        };
        lock(&w.state).tools.apply(ToolUpdate::Logcat(vec![line]));
        w.open_panel(PanelKind::Logcat);
        let (_, viewport) = pass_in(ctx, &w, vec![], 1.0, vec2(444.0, 800.0), None);
        let wide = inner_sizes(&viewport)[0];
        for i in 0..3 {
            pass_in(ctx, &w, vec![], 1.01 + f64::from(i) * 0.01, wide, None);
        }
        (w, wide)
    }

    /// Clicks the text field `field` (drawn last pass) and types `text`;
    /// returns the commands of the typing pass.
    fn click_and_type(
        ctx: &Context,
        w: &DeviceWindow,
        size: Vec2,
        field: Id,
        text: &str,
        t: f64,
    ) -> Vec<Command> {
        let pos = ctx
            .read_response(field)
            .expect("the field is drawn")
            .rect
            .center();
        let mut out = click_at(ctx, w, size, pos, t);
        assert!(ctx.memory(|m| m.has_focus(field)), "the click focused it");
        out.extend(
            pass_in(
                ctx,
                w,
                vec![egui::Event::Text(text.into())],
                t + 0.1,
                size,
                None,
            )
            .0,
        );
        out
    }

    #[test]
    fn typing_in_the_app_picker_search_keeps_it_open_and_sends_nothing_to_the_device() {
        let ctx = Context::default();
        let (w, wide) = logcat_window(&ctx);
        let (_, output) = run_pass(&ctx, &w, vec![], 1.1, wide, None);
        let picker = text_rect(&output, "All apps").expect("the picker is drawn");
        click_at(&ctx, &w, wide, picker.center(), 1.2);
        pass_in(&ctx, &w, vec![], 1.3, wide, None);
        assert!(egui::Popup::is_any_open(&ctx), "the picker opened");
        let search = Id::unique(("logcat-package", "d"))
            .with("search")
            .with("field");
        let mut out = click_and_type(&ctx, &w, wide, search, "n", 1.4);
        for i in 0..3 {
            out.extend(pass_in(&ctx, &w, vec![], 1.6 + f64::from(i) * 0.01, wide, None).0);
        }
        assert!(egui::Popup::is_any_open(&ctx), "the picker stayed open");
        assert!(
            ctx.memory(|m| m.has_focus(search)),
            "the search kept the keyboard"
        );
        assert!(
            texts(&out).is_empty(),
            "typed text reached the device: {out:?}"
        );
        let out = pass_in(
            &ctx,
            &w,
            vec![egui::Event::Text("o".into())],
            1.7,
            wide,
            None,
        )
        .0;
        assert!(texts(&out).is_empty(), "{out:?}");
        let query: String = ctx.data_mut(|d| {
            d.get_temp(Id::unique(("logcat-package", "d")).with("search"))
                .unwrap_or_default()
        });
        assert_eq!(query, "no");
        // Choosing an app still closes it.
        let (_, output) = run_pass(&ctx, &w, vec![], 1.8, wide, None);
        let row = text_rect(&output, "com.example.notes").expect("the app is listed");
        click_at(&ctx, &w, wide, row.center(), 1.9);
        pass_in(&ctx, &w, vec![], 2.0, wide, None);
        assert!(!egui::Popup::is_any_open(&ctx), "the picker closed");
        assert!(
            lock(&w.state)
                .tools
                .logcat
                .active
                .filter
                .query_text
                .contains("package:com.example.notes"),
            "the choice set the query"
        );
    }

    #[test]
    fn typing_in_the_saved_menu_name_keeps_it_open_and_sends_nothing_to_the_device() {
        let ctx = Context::default();
        let (w, wide) = logcat_window(&ctx);
        let (_, output) = run_pass(&ctx, &w, vec![], 1.1, wide, None);
        let menu = text_rect(&output, "Saved").expect("the menu button is drawn");
        click_at(&ctx, &w, wide, menu.center(), 1.2);
        let (_, output) = run_pass(&ctx, &w, vec![], 1.3, wide, None);
        assert!(egui::Popup::is_any_open(&ctx), "the menu opened");
        let field = text_rect(&output, "Name for this query").expect("the name field is drawn");
        let mut out = click_at(&ctx, &w, wide, field.center(), 1.4);
        assert!(ctx.text_edit_focused(), "the click focused the field");
        for (i, text) in ["E", "r"].into_iter().enumerate() {
            let t = 1.5 + f64::from(u8::try_from(i).expect("small")) * 0.1;
            out.extend(
                pass_in(
                    &ctx,
                    &w,
                    vec![egui::Event::Text(text.into())],
                    t,
                    wide,
                    None,
                )
                .0,
            );
        }
        for i in 0..3 {
            out.extend(pass_in(&ctx, &w, vec![], 1.8 + f64::from(i) * 0.01, wide, None).0);
        }
        assert!(egui::Popup::is_any_open(&ctx), "the menu stayed open");
        assert!(ctx.text_edit_focused(), "the field kept the keyboard");
        assert!(
            texts(&out).is_empty(),
            "typed text reached the device: {out:?}"
        );
        assert_eq!(lock(&w.state).tools.logcat.bar.save_name, "Er");
    }

    #[test]
    fn hook_template_opens_unsaved_script_in_frida_tab() {
        use crate::workbench::{TEMPLATE_COPIED_NO_WINDOW, TEMPLATE_SENT, WorkbenchAction};
        let mut windows = BTreeMap::new();
        windows.insert(
            "d".to_owned(),
            DeviceWindow::new(device("d", RunState::Running), None),
        );
        let action = WorkbenchAction::HookTemplate {
            name_hint: "hook-login-check".into(),
            text: "// the template".into(),
            abi: None,
        };
        let out = hand_off_workbench_actions(
            &windows,
            vec![(7, "d".into(), action.clone()), (8, "gone".into(), action)],
        );
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].request, 7);
        assert_eq!(out[0].note, TEMPLATE_SENT);
        assert_eq!(out[0].copy, None);
        assert_eq!(out[0].focus, Some(windows["d"].viewport()));
        assert_eq!(out[1].request, 8);
        assert_eq!(out[1].note, TEMPLATE_COPIED_NO_WINDOW);
        assert_eq!(out[1].copy.as_deref(), Some("// the template"));
        assert_eq!(out[1].focus, None);
        let st = lock(&windows["d"].state);
        assert_eq!(st.tools.panel, Some(PanelKind::Frida));
        // A new, unsaved script in the Scripts editor (no stand-in card).
        let open = st.tools.frida.scripts.open.as_ref().expect("opened");
        assert_eq!(open.name, None, "not saved yet");
        assert_eq!(open.hint, "hook-login-check");
        assert_eq!(open.text, "// the template");
        assert!(open.dirty);
        assert!(!format!("{open:?}").contains("template"));
        drop(st);
        // A native hook keeps its library's ABI for the note.
        windows["d"].open_hook_template(WorkbenchAction::HookTemplate {
            name_hint: "hook-native".into(),
            text: "// native".into(),
            abi: Some("x86_64".into()),
        });
        let st = lock(&windows["d"].state);
        let open = st.tools.frida.scripts.open.as_ref().expect("opened");
        assert_eq!(
            open.text, "// the template",
            "unsaved changes are asked about first"
        );
        drop(st);
        lock(&windows["d"].state).tools.frida.scripts.open = None;
        windows["d"].open_hook_template(WorkbenchAction::HookTemplate {
            name_hint: "hook-native".into(),
            text: "// native".into(),
            abi: Some("x86_64".into()),
        });
        let st = lock(&windows["d"].state);
        let open = st.tools.frida.scripts.open.as_ref().expect("opened");
        assert_eq!(open.abi.as_deref(), Some("x86_64"));
    }

    #[test]
    fn dumped_files_open_from_the_frida_tab() {
        let w = DeviceWindow::new(device("dev-1", RunState::Running), None);
        let source = aemu_core::WorkbenchSource::Dumped {
            device: "dev-1".into(),
            package: "com.ex".into(),
            files: vec!["/tmp/dexdump-1/d-0.dex".into()],
        };
        lock(&w.state).tools.frida.ask_workbench(source.clone());
        let (opens, _) = w.take_workbench();
        assert_eq!(opens, vec![source]);
        assert!(w.take_workbench().0.is_empty(), "taken once");
    }

    #[test]
    fn workbench_from_app_report_routes_hook_to_its_window() {
        use crate::workbench::{TEMPLATE_SENT, WorkbenchAction, WorkbenchWindows, open_workbench};
        let mut windows = BTreeMap::new();
        windows.insert(
            "dev-1".to_owned(),
            DeviceWindow::new(device("dev-1", RunState::Running), None),
        );
        windows.insert(
            "dev-2".to_owned(),
            DeviceWindow::new(device("dev-2", RunState::Running), None),
        );
        let w = &windows["dev-1"];
        {
            let mut st = lock(&w.state);
            let mut out = vec![];
            st.tools.apps.open_detail("dev-1", "com.ex", &mut out);
            let detail = st.tools.apps.detail.as_mut().expect("open");
            detail.report.open_in_workbench();
        }
        let (opens, _) = w.take_workbench();
        let [source] = opens.as_slice() else {
            panic!("{opens:?}");
        };
        assert_eq!(
            source,
            &aemu_core::WorkbenchSource::App {
                device: "dev-1".into(),
                package: "com.ex".into()
            },
            "the device window's key"
        );
        let mut set = WorkbenchWindows::default();
        let cmd = open_workbench(&mut set, source.clone());
        assert!(matches!(cmd, Command::Workbench(_)));
        set.push_action(
            0,
            WorkbenchAction::HookTemplate {
                name_hint: "hook-x".into(),
                text: "// hook".into(),
                abi: None,
            },
        );
        let done = hand_off_workbench_actions(&windows, set.take_actions());
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].note, TEMPLATE_SENT);
        assert_eq!(done[0].focus, Some(windows["dev-1"].viewport()));
        assert!(
            lock(&windows["dev-1"].state)
                .tools
                .frida
                .scripts
                .open
                .is_some()
        );
        assert!(
            lock(&windows["dev-2"].state)
                .tools
                .frida
                .scripts
                .open
                .is_none()
        );
    }

    #[test]
    fn closing_device_window_closes_its_summary_sessions() {
        use crate::panels::app_report::{ReportState, show_workbench_section_for_tests};
        use crate::workbench::WorkbenchWindows;
        use aemu_core::{WorkbenchCommand, WorkbenchId, WorkbenchUpdate};
        let w = DeviceWindow::new(device("dev-1", RunState::Running), None);
        let ctx = egui::Context::default();
        let report = Arc::new(crate::panels::app_report::tests::report());
        // The Workbench section opened in the detail report and in two
        // file reports' windows.
        let mut opens = vec![];
        {
            let mut st = lock(&w.state);
            let apps = &mut st.tools.apps;
            let mut out = vec![];
            apps.open_detail("dev-1", "com.example.app", &mut out);
            apps.open_file_report("dev-1", "/x/a.apk".into(), &mut out);
            apps.open_file_report("dev-1", "/x/b.apk".into(), &mut out);
            let views = apps
                .detail
                .as_mut()
                .map(|d| &mut d.report)
                .into_iter()
                .chain(apps.file_reports.iter_mut());
            for view in views {
                view.state = ReportState::Loaded(Arc::clone(&report));
                let mut out = vec![];
                let mut o = ctx.run_ui(egui::RawInput::default(), |ui| {
                    show_workbench_section_for_tests(ui, view, &mut out);
                });
                o.textures_delta.clear();
                let [Command::Workbench(WorkbenchCommand::Open { request, .. })] = out.as_slice()
                else {
                    panic!("{out:?}");
                };
                opens.push(*request);
            }
        }
        let [detail, file_a, file_b] = opens[..] else {
            panic!("{opens:?}");
        };
        // The detail report's session is asking for its summary (Asking),
        // file a's has its id (Opening), file b's has no id yet (Opening).
        let opened = || WorkbenchUpdate::Opened {
            title: "t".into(),
            apks: vec![],
            entries: 1,
            dex_magic: vec![],
            left_out: 0,
        };
        let progress = || WorkbenchUpdate::Progress("p".into());
        assert!(
            w.workbench_update(WorkbenchId(1), detail, progress())
                .is_ok()
        );
        assert!(w.workbench_update(WorkbenchId(1), detail, opened()).is_ok());
        assert!(
            w.workbench_update(WorkbenchId(2), file_a, progress())
                .is_ok()
        );
        let (_, sent) = w.take_workbench();
        assert!(
            matches!(
                sent.as_slice(),
                [Command::Workbench(WorkbenchCommand::Summary { .. })]
            ),
            "{sent:?}"
        );
        // The window closes.
        let (closes, orphans) = w.abandon_workbench();
        let closed: Vec<WorkbenchId> = closes
            .iter()
            .filter_map(|c| match c {
                Command::Workbench(WorkbenchCommand::Close(id)) => Some(*id),
                _ => None,
            })
            .collect();
        assert_eq!(closes.len(), closed.len(), "only Closes: {closes:?}");
        assert_eq!(closed, [WorkbenchId(1), WorkbenchId(2)]);
        assert_eq!(orphans, [file_b]);
        // The app hands the rest to the workbench windows: the first answer
        // to it gets exactly one Close, and a later one none.
        let mut set = WorkbenchWindows::default();
        for r in orphans {
            set.adopt_orphan(r);
        }
        let mut out = vec![];
        assert!(set.claims(WorkbenchId(3), file_b));
        let _ = set.route(WorkbenchId(3), file_b, progress(), &mut out);
        let _ = set.route(WorkbenchId(3), file_b, opened(), &mut out);
        assert!(
            matches!(out.as_slice(), [Command::Workbench(WorkbenchCommand::Close(c))] if *c == WorkbenchId(3)),
            "{out:?}"
        );
        assert!(!set.claims(WorkbenchId(3), file_b));
        // Nothing of the window's is left to send.
        assert_eq!(w.take_workbench().1.len(), 0);
        let (c, o) = w.abandon_workbench();
        assert!(c.is_empty() && o.is_empty(), "{c:?} {o:?}");
    }

    #[test]
    fn hook_hand_off_debug_shows_lengths_only() {
        let done = HookHandOff {
            request: 3,
            note: "n",
            copy: Some("const CLASS_NAME = \"com.secret.Thing\";".into()),
            focus: None,
        };
        let shown = format!("{done:?}");
        assert!(!shown.contains("secret"), "{shown}");
        assert!(shown.contains("38"), "the copy's length: {shown}");
    }
}
