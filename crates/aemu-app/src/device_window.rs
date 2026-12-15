//! One window per open device: the screen, a narrow toolbar on the right
//! and mouse/keyboard input.
//!
//! Each window is a deferred egui viewport. Its draw callback runs on its
//! own schedule, so everything it needs lives in a [`WindowState`] behind a
//! mutex; the app (root viewport) feeds it the device's summary and new
//! frames, and drops the window once it is closed. Commands are collected
//! while the lock is held and sent after it is released.

use crate::model::{format_bytes, is_active, valid_snapshot_name};
use crate::shortcuts::{self, ShortcutAction};
use crate::theme::{self, Palette};
use crate::toolbar::{
    self, NAV_BAR, NAV_BAR_HEIGHT, Slot, TOOLBAR, TOOLBAR_WIDTH, Tool, ToolAction, ToolButton,
};
use crate::view_state::WindowEvent;
use crate::widgets::{muted, primary_button, state_color, truncate};
use aemu_core::{Command, DeviceSummary, Frame, KeyPress, RunState, map_view_to_device};
use egui::{
    Button, CentralPanel, Color32, Context, Id, Modal, Panel, Pos2, Rect, RectAlign, RichText,
    Role, ScrollArea, Sense, TextEdit, TextureHandle, TextureOptions, Ui, Vec2, ViewportBuilder,
    ViewportCommand, ViewportId, WidgetInfo, vec2,
};
use std::collections::BTreeMap;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// Seconds the window size must stay the same before the stream is
/// re-requested at the new size.
pub const RESIZE_SETTLE: f64 = 0.3;
/// Seconds after a wake click during which more clicks on the "Screen off"
/// overlay are ignored (the screen state catches up within a poll).
const WAKE_COOLDOWN: f64 = 2.5;
/// Share of the monitor height the screen gets when a window opens.
const SCREEN_SHARE: f32 = 0.75;
/// Share of the monitor width a window may take.
const MAX_WIDTH_SHARE: f32 = 0.9;
/// Screen height when the monitor size is unknown.
const FALLBACK_SCREEN_HEIGHT: f32 = 900.0;
/// The toolbar's buttons need this much height.
const MIN_HEIGHT: f32 = 480.0;
const MIN_SCREEN_WIDTH: f32 = 160.0;
const BUTTON_SIZE: f32 = 36.0;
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

/// The display size in the orientation the frames show: the device's
/// resolution, swapped when the frame is landscape and the device portrait
/// (or the other way round).
pub fn oriented_size(resolution: (u32, u32), frame: Option<(u32, u32)>) -> (u32, u32) {
    match frame {
        Some((w, h)) if w != h && (w > h) != (resolution.0 > resolution.1) => {
            (resolution.1, resolution.0)
        }
        _ => resolution,
    }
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
    vec2(
        w.max(MIN_SCREEN_WIDTH).round() + TOOLBAR_WIDTH,
        (h.round() + NAV_BAR_HEIGHT).max(MIN_HEIGHT),
    )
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

/// Applies the screen events to the open windows in the order they
/// arrived. Reads the frame of every announced device (the frame store's
/// contract: otherwise no further `FrameReady` comes for it), whether or
/// not its window is open. Returns the windows to repaint.
pub fn hand_off_window_events(
    source: &impl FrameSource,
    events: &mut Vec<WindowEvent>,
    windows: &BTreeMap<String, DeviceWindow>,
) -> Vec<ViewportId> {
    let mut repaint = vec![];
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
        }
    }
    repaint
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
    /// The window should go away; the app drops it on its next pass.
    closed: bool,
}

/// The app's handle to one device window.
pub struct DeviceWindow {
    id: String,
    viewport: ViewportId,
    initial_size: Vec2,
    state: Arc<Mutex<WindowState>>,
}

fn lock(state: &Mutex<WindowState>) -> MutexGuard<'_, WindowState> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

impl DeviceWindow {
    pub fn new(device: DeviceSummary, monitor: Option<Vec2>) -> DeviceWindow {
        let id = device.id.clone();
        let initial_size = window_size_for(device.resolution, monitor);
        DeviceWindow {
            viewport: ViewportId::from_hash_of(&id),
            id,
            initial_size,
            state: Arc::new(Mutex::new(WindowState {
                device,
                failure_details: None,
                new_frame: None,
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
                closed: false,
            })),
        }
    }

    pub fn viewport(&self) -> ViewportId {
        self.viewport
    }

    /// Hands over a frame read from the core's frame store.
    pub fn push_frame(&self, frame: Arc<Frame>) {
        lock(&self.state).new_frame = Some((frame, true));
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

    /// Whether ⌘/ was pressed since the last call.
    pub fn take_shortcuts_request(&self) -> bool {
        std::mem::take(&mut lock(&self.state).shortcuts_requested)
    }

    pub fn is_closed(&self) -> bool {
        lock(&self.state).closed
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

    /// Shows the window; call every pass of the root viewport while open.
    pub fn show(&self, ctx: &Context, commands: Sender<Command>) {
        let name = truncate(&lock(&self.state).device.display_name, NAME_LIMIT);
        let builder = ViewportBuilder::default()
            .with_title(format!("{name} — AndroidEmulator"))
            .with_inner_size(self.initial_size)
            .with_min_inner_size([TOOLBAR_WIDTH + MIN_SCREEN_WIDTH, MIN_HEIGHT]);
        let state = self.state.clone();
        let id = self.id.clone();
        ctx.show_viewport_deferred(self.viewport, builder, move |ui, _class| {
            let mut out = vec![];
            {
                let mut st = lock(&state);
                draw(ui, &id, &mut st, &mut out);
            }
            for command in out {
                // A gone core is reported by the main window.
                let _ = commands.send(command);
            }
        });
    }
}

fn close_window(ctx: &Context, st: &mut WindowState) {
    st.closed = true;
    ctx.request_repaint_of(ViewportId::ROOT);
}

fn draw(ui: &mut Ui, id: &str, st: &mut WindowState, out: &mut Vec<Command>) {
    let ctx = ui.ctx().clone();
    let now = ctx.input(|i| i.time);
    let p = theme::palette_of(ui);
    if ctx.input(|i| i.viewport().close_requested()) {
        if close_needs_confirmation(&st.device.state) {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            st.asking_close = true;
        } else {
            close_window(&ctx, st);
        }
    }
    // Shortcuts first, so their keys reach neither a widget nor the device.
    // A focused text field keeps its own ⌘ keys.
    let shortcut = if st.asking_close || ctx.text_edit_focused() {
        None
    } else {
        ctx.input_mut(shortcuts::take)
    };
    // Decided before any widget runs: Enter in the snapshot name field must
    // not also reach the device when the field loses focus this pass.
    let popup_open = egui::Popup::is_any_open(&ctx);
    let keys_to_device = !ctx.text_edit_focused() && !popup_open && !st.asking_close;
    // A touch can't stay down while the pointer is elsewhere.
    let pointer_blocked = popup_open || st.asking_close;
    upload_frame(&ctx, st);

    let running = st.device.state == RunState::Running;
    if !running {
        st.sizer.reset();
        st.wait.reset();
        // After a restart, don't show the previous run's last frame.
        st.frame_size = None;
        st.touch.release();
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

    Panel::right("toolbar")
        .exact_size(TOOLBAR_WIDTH)
        .resizable(false)
        .show_separator_line(false)
        .frame(egui::Frame::new().fill(p.sidebar))
        .show(ui, |ui| toolbar_ui(ui, id, st, out));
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
            } else {
                status_ui(ui, id, st, &p, out);
            }
        });
    if st.asking_close {
        close_dialog(&ctx, id, st, out);
    }
}

/// Uploads a new frame into the window's texture. A rotated device keeps
/// the window's size: the screen area letterboxes the turned frame.
fn upload_frame(ctx: &Context, st: &mut WindowState) {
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
    match toolbar::action_for(tool, id, st.device.recording) {
        ToolAction::Send(command) => out.push(command),
        ToolAction::ShowLibrary => {
            ctx.send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Focus);
        }
        // A click toggles the popup itself (it is the popup's button).
        ToolAction::ToggleSnapshots => st.toggle_snapshots |= from_key,
    }
}

/// The toolbar: the `Top` buttons from the top, the `Bottom` stack at the
/// bottom.
fn toolbar_ui(ui: &mut Ui, id: &str, st: &mut WindowState, out: &mut Vec<Command>) {
    let in_slot = |slot| TOOLBAR.iter().filter(move |b| b.slot == slot);
    ui.add_space(6.0);
    ui.vertical_centered(|ui| button_stack(ui, id, st, in_slot(Slot::Top), out));
    ui.with_layout(egui::Layout::bottom_up(egui::Align::Center), |ui| {
        ui.add_space(6.0);
        // Bottom-up layout: draw the stack from its last button.
        button_stack(ui, id, st, in_slot(Slot::Bottom).rev(), out);
    });
}

/// Buttons one after the other, with a gap where the group changes.
fn button_stack<'a>(
    ui: &mut Ui,
    id: &str,
    st: &mut WindowState,
    buttons: impl Iterator<Item = &'a ToolButton>,
    out: &mut Vec<Command>,
) {
    ui.spacing_mut().item_spacing.y = 2.0;
    let mut group = None;
    for b in buttons {
        if group.is_some_and(|g| g != b.group) {
            ui.add_space(10.0);
        }
        group = Some(b.group);
        tool_button(ui, id, st, b, out);
    }
}

/// Back, Home and Recents, centred under the screen.
fn nav_bar_ui(ui: &mut Ui, id: &str, st: &mut WindowState, out: &mut Vec<Command>) {
    const GAP: f32 = 24.0;
    let n = NAV_BAR.len() as f32;
    let width = n * BUTTON_SIZE + (n - 1.0).max(0.0) * GAP;
    let rect = Rect::from_center_size(ui.max_rect().center(), vec2(width, BUTTON_SIZE));
    ui.scope_builder(
        egui::UiBuilder::new()
            .max_rect(rect)
            .layout(egui::Layout::left_to_right(egui::Align::Center)),
        |ui| {
            ui.spacing_mut().item_spacing.x = GAP;
            for b in NAV_BAR {
                tool_button(ui, id, st, b, out);
            }
        },
    );
}

fn tool_button(
    ui: &mut Ui,
    id: &str,
    st: &mut WindowState,
    b: &ToolButton,
    out: &mut Vec<Command>,
) {
    let p = theme::palette_of(ui);
    let running = st.device.state == RunState::Running;
    let enabled = running || !toolbar::needs_running(b.tool);
    let recording = b.tool == Tool::Record && st.device.recording;
    let tooltip = toolbar::tooltip(
        b.tool,
        if recording {
            toolbar::STOP_RECORDING
        } else {
            b.tooltip
        },
    );
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(BUTTON_SIZE), Sense::CLICK);
    response.widget_info(|| WidgetInfo::labeled(Role::Button, enabled, &tooltip));
    if enabled && (response.hovered() || response.has_focus()) {
        let fill = ui.style().interact(&response).bg_fill;
        ui.painter().rect_filled(rect, 8.0, fill);
    }
    let color = if enabled { p.text } else { p.muted };
    toolbar::paint_icon(ui.painter(), rect.shrink(8.0), b.tool, color, recording);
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
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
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
    // Not focusable: keys go to the device, not to egui widgets.
    let response = ui.allocate_rect(area, Sense::CLICK | Sense::DRAG);
    let display = oriented_size(st.device.resolution, st.frame_size);

    // Stream at the on-screen pixel size of the letterboxed screen,
    // re-requested once a resize or a rotation settles.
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

    if let (Some(texture), Some(size)) = (&st.texture, st.frame_size) {
        let uv = Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0));
        ui.painter()
            .image(texture.id(), fit_rect(area, size), uv, Color32::WHITE);
    }

    let screen_off = st.device.state == RunState::Running && st.device.screen_on == Some(false);
    if pointer_blocked || screen_off {
        // A popup or the close dialog has the pointer, or the screen is off
        // and a click only wakes it: end any touch.
        if let Some(t) = st.touch.release() {
            out.push(t.command(id));
        }
        // The screen state lags the key by up to a poll: a second click in
        // that time would turn the screen off again.
        let settled = st.wake_sent_at.is_none_or(|t| now - t >= WAKE_COOLDOWN);
        if screen_off && !pointer_blocked && settled && response.clicked() {
            st.wake_sent_at = Some(now);
            out.push(Command::Key {
                id: id.to_string(),
                key: KeyPress::Power,
            });
        }
    } else {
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
        screen_off_overlay(ui, area);
    } else if st.wait.waiting() {
        waiting_overlay(ui, area);
    }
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
        if let Some(at) = pos.and_then(to_device) {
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

/// Dims the screen and says it is off. The click that wakes it is handled
/// with the screen's input.
fn screen_off_overlay(ui: &mut Ui, area: Rect) {
    // Light text on a dark veil, whatever the theme.
    let (strong, soft) = (Color32::WHITE, Color32::from_gray(210));
    let painter = ui.painter();
    painter.rect_filled(area, 0.0, Color32::BLACK.gamma_multiply(0.6));
    let title = painter.layout_no_wrap(
        "Screen off".into(),
        egui::FontId::proportional(20.0),
        strong,
    );
    let hint = painter.layout(
        screen_off_hint(),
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

fn waiting_overlay(ui: &mut Ui, area: Rect) {
    let p = theme::palette_of(ui);
    let galley = ui.painter().layout_no_wrap(
        "Waiting for the screen…".into(),
        egui::FontId::proportional(13.0),
        p.text,
    );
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
                    out.push(Command::StartDevice {
                        id: id.to_string(),
                        cold_boot: false,
                        snapshot: None,
                    });
                }
                if ui.button("Close").clicked() {
                    close_window(&ctx, st);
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
                    close_window(&ctx, st);
                }
            }
            RunState::Running => {}
        }
    });
}

fn close_dialog(ctx: &Context, id: &str, st: &mut WindowState, out: &mut Vec<Command>) {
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
    use aemu_core::{DeviceKind, FormFactor};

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
    fn frames_turn_the_display_size() {
        assert_eq!(oriented_size((1080, 2400), None), (1080, 2400));
        assert_eq!(oriented_size((1080, 2400), Some((540, 1200))), (1080, 2400));
        assert_eq!(oriented_size((1080, 2400), Some((1200, 540))), (2400, 1080));
        // A tablet that is landscape by default, shown in portrait.
        assert_eq!(oriented_size((2560, 1600), Some((800, 1280))), (1600, 2560));
        assert_eq!(oriented_size((1080, 2400), Some((500, 500))), (1080, 2400));
    }

    #[test]
    fn touches_map_to_device_pixels_in_both_orientations() {
        // Portrait: a 500x1000 view shows a 1080x2400 device scaled down
        // (the frame itself may be smaller still; touches use device pixels).
        let area = Rect::from_min_size(Pos2::new(0.0, 0.0), vec2(500.0, 1000.0));
        let display = oriented_size((1080, 2400), Some((450, 1000)));
        let centre = area.center() - area.min;
        assert_eq!(
            map_view_to_device(centre.into(), area.size().into(), display),
            Some((540, 1200))
        );
        // Rotated: the frame is landscape, the same view is letterboxed
        // top and bottom and the far right edge is x = 2399.
        let wide = Rect::from_min_size(Pos2::ZERO, vec2(1000.0, 1000.0));
        let display = oriented_size((1080, 2400), Some((1000, 450)));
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
            MIN_HEIGHT.max(((1440.0 - TOOLBAR_WIDTH) / 2400.0 * 1080.0).round() + NAV_BAR_HEIGHT)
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
        let mut input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(444.0, 800.0))),
            time: Some(time),
            events,
            ..Default::default()
        };
        input.viewports.entry(ViewportId::ROOT).or_default().focused = Some(true);
        let mut out = vec![];
        let mut output = ctx.run_ui(input, |ui| draw(ui, &w.id, &mut lock(&w.state), &mut out));
        output.textures_delta.clear();
        let viewport = output
            .viewport_output
            .remove(&ViewportId::ROOT)
            .map(|v| v.commands)
            .unwrap_or_default();
        (out, viewport)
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
    }

    #[test]
    fn rotated_screen_letterboxes_without_resizing() {
        let ctx = Context::default();
        let w = running_window(&ctx);
        // The device turns: a landscape frame arrives in the portrait window.
        let frame = Frame::validated(400, 180, 1, vec![0; 400 * 180 * 3]).expect("frame");
        w.push_frame(Arc::new(frame));
        let (_, viewport) = pass_at(&ctx, &w, vec![], 10.0);
        assert!(
            !viewport
                .iter()
                .any(|c| matches!(c, ViewportCommand::InnerSize(_))),
            "{viewport:?}"
        );
        // Once the new size settles the stream is re-requested at the
        // letterboxed size: 400 points wide, 2400:1080 high.
        let (out, _) = pass_at(&ctx, &w, vec![], 10.1);
        assert!(out.is_empty(), "{out:?}");
        let (out, _) = pass_at(&ctx, &w, vec![], 10.5);
        assert!(
            matches!(
                out.as_slice(),
                [Command::OpenStream {
                    width: 400,
                    height: 180,
                    ..
                }]
            ),
            "{out:?}"
        );
        // The centre of the letterboxed screen is the device's centre.
        let area = Rect::from_min_size(Pos2::ZERO, vec2(400.0, 800.0 - NAV_BAR_HEIGHT));
        let screen = fit_rect(area, (2400, 1080));
        assert_eq!(
            map_view_to_device(
                (screen.center() - area.min).into(),
                area.size().into(),
                (2400, 1080)
            ),
            Some((1200, 540))
        );
        let centre = screen.center();
        pass_at(&ctx, &w, vec![egui::Event::PointerMoved(centre)], 10.6);
        let (out, _) = pass_at(&ctx, &w, vec![click(centre, true)], 10.7);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Touch {
                    x: 1200,
                    y: 540,
                    pressed: true,
                    ..
                }]
            ),
            "{out:?}"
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
        assert!(ctx.memory(|m| m.focused()).is_none(), "nothing took focus");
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
        let repaint = hand_off_window_events(&frames, &mut events, &windows);
        assert!(events.is_empty());
        // "b" has no window, but its frame is still read (the store's contract).
        assert_eq!(*frames.asked.lock().unwrap(), ["a", "b"]);
        assert_eq!(repaint, [windows["a"].viewport()]);
        assert!(lock(&windows["a"].state).new_frame.is_some());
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
}
