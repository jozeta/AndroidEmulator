//! The Location group (D1.3 to D1.5): a point set by hand, saved points,
//! and a GPX or KML route played back. No map: the route is a plain list of
//! its points with the current one marked.

use super::{Cx, Note, button, show_note, show_reason};
use crate::pickers::Pick;
use crate::widgets::truncate;
use aemu_core::{
    DEFAULT_KMH, KMH_RANGE, MAX_POINT_NAME, MAX_SAVED_POINTS, MULTIPLIERS, PlayPlan, Repeat,
    RouteError, RoutePoint, SavedPoint, SimCommand, SimCommandKind, Track, check_location,
    redact_secrets, sanitize_line,
};
use egui::{ComboBox, RichText, ScrollArea, TextEdit, Ui};
use std::borrow::Cow;

pub const LAT_ERROR: &str = "Latitude: −90 to 90";
pub const LON_ERROR: &str = "Longitude: −180 to 180";
pub const ALT_ERROR: &str = "Altitude: −500 to 9 000 m";
pub const NAME_ERROR: &str = "Name: 1 to 60 characters";
pub const NAME_SECRET: &str = "Name: looks like a secret, so it isn't saved";
pub const POINTS_FULL: &str = "At most 50 saved points. Remove one first.";
pub const SPEED_ERROR: &str = "Speed: 1 to 500 km/h";
pub const NO_ROUTE: &str = "Open a GPX or KML file to play a route.";
/// Characters of a track name shown.
const TRACK_NAME_CHARS: usize = 80;
/// Rows of the route list shown at once.
const ROUTE_ROWS: f32 = 8.0;

/// Whether the route plays, is paused or stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RouteState {
    #[default]
    Stopped,
    Playing,
    Paused,
}

/// A route file that was read (its `Debug`: the tracks' point counts
/// only).
#[derive(Debug)]
pub struct OpenRoute {
    /// The file's name, plain.
    pub file: String,
    pub tracks: Vec<Track>,
    /// The tracks' names, plain and cut (untrusted file text).
    pub names: Vec<String>,
    /// The track picked.
    pub track: usize,
    /// The index of the point last sent.
    pub at: Option<usize>,
    pub state: RouteState,
    /// A Pause was sent while playing: the next stop is a pause.
    pausing: bool,
}

impl OpenRoute {
    pub fn points(&self) -> &[RoutePoint] {
        self.tracks.get(self.track).map_or(&[], |t| &t.points)
    }

    /// Every point has a time: it replays at its recorded pace.
    pub fn timed(&self) -> bool {
        self.points().iter().all(|p| p.time_ms.is_some())
    }
}

/// One row of the route list.
#[derive(Debug, Clone, PartialEq)]
pub struct RouteRow {
    pub current: bool,
    pub text: String,
}

/// Row `i` of `points` (numbered from 1), marked when it is `current`.
pub fn route_row(points: &[RoutePoint], i: usize, current: Option<usize>) -> Option<RouteRow> {
    let p = points.get(i)?;
    let time = p
        .time_ms
        .and_then(|ms| {
            aemu_core::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000).ok()
        })
        .map(crate::panels::timeline::time_of_day)
        .unwrap_or_default();
    let mark = if current == Some(i) { "▶" } else { " " };
    Some(RouteRow {
        current: current == Some(i),
        text: format!(
            "{mark} {:>5}  {:>10.6}  {:>11.6}  {time}",
            i + 1,
            p.lat,
            p.lon
        ),
    })
}

/// The Location group.
pub struct LocationGroup {
    pub lat: String,
    pub lon: String,
    pub alt: String,
    pub note: Option<Note>,
    pub points: Vec<SavedPoint>,
    pub point_name: String,
    pub point_note: Option<Note>,
    pub route: Option<OpenRoute>,
    pub route_note: Option<Note>,
    pub multiplier: u8,
    pub repeat: Repeat,
    pub kmh: String,
}

// Coordinates and point names are personal data: counts only.
impl std::fmt::Debug for LocationGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocationGroup")
            .field("points", &self.points.len())
            .field("route", &self.route.as_ref().map(|r| r.tracks.len()))
            .field("multiplier", &self.multiplier)
            .field("repeat", &self.repeat)
            .finish_non_exhaustive()
    }
}

impl Default for LocationGroup {
    fn default() -> Self {
        LocationGroup {
            lat: String::new(),
            lon: String::new(),
            alt: "0".into(),
            note: None,
            points: vec![],
            point_name: String::new(),
            point_note: None,
            route: None,
            route_note: None,
            multiplier: 1,
            repeat: Repeat::Off,
            kmh: format!("{DEFAULT_KMH}"),
        }
    }
}

fn number(text: &str) -> Option<f64> {
    text.trim().parse::<f64>().ok().filter(|v| v.is_finite())
}

impl LocationGroup {
    /// The point typed, or the first field error (naming its field).
    pub fn fix(&self) -> Result<(f64, f64, f64), &'static str> {
        let lat = number(&self.lat)
            .filter(|v| (-90.0..=90.0).contains(v))
            .ok_or(LAT_ERROR)?;
        let lon = number(&self.lon)
            .filter(|v| (-180.0..=180.0).contains(v))
            .ok_or(LON_ERROR)?;
        let alt = number(&self.alt).ok_or(ALT_ERROR)?;
        check_location(lat, lon, alt).map_err(|_| ALT_ERROR)?;
        Ok((lat, lon, alt))
    }

    /// Whether the point typed can be saved as `point_name`, or why not.
    pub fn can_save_point(&self) -> Result<SavedPoint, &'static str> {
        if self.points.len() >= MAX_SAVED_POINTS {
            return Err(POINTS_FULL);
        }
        let name = self.point_name.trim();
        if !(1..=MAX_POINT_NAME).contains(&name.chars().count()) {
            return Err(NAME_ERROR);
        }
        if matches!(redact_secrets(name), Cow::Owned(_)) {
            return Err(NAME_SECRET);
        }
        let (lat, lon, alt_m) = self.fix()?;
        Ok(SavedPoint {
            name: name.to_owned(),
            lat,
            lon,
            alt_m,
        })
    }

    /// Saves the point typed; whether it was.
    pub fn save_point(&mut self) -> bool {
        match self.can_save_point() {
            Ok(p) => {
                self.point_note = Some(Note::ok(format!("Saved \u{201c}{}\u{201d}.", p.name)));
                self.points.push(p);
                self.point_name.clear();
                true
            }
            Err(_) => false,
        }
    }

    /// A route file was read (`file`: its name).
    pub fn route_opened(&mut self, file: &str, result: Result<Vec<Track>, RouteError>) {
        let tracks = match result {
            Ok(tracks) => tracks
                .into_iter()
                .filter(|t| !t.points.is_empty())
                .collect::<Vec<_>>(),
            Err(e) => {
                self.route_note = Some(Note::bad(e.text()));
                return;
            }
        };
        if tracks.is_empty() {
            self.route_note = Some(Note::bad("The file has no points."));
            return;
        }
        let names = tracks
            .iter()
            .enumerate()
            .map(|(i, t)| {
                let name = sanitize_line(&truncate(t.name.trim(), TRACK_NAME_CHARS), false);
                if name.trim().is_empty() {
                    format!("Track {}", i + 1)
                } else {
                    name
                }
            })
            .collect();
        let points: usize = tracks.iter().map(|t| t.points.len()).sum();
        let plural = |n: usize, one: &str, many: &str| {
            if n == 1 {
                format!("1 {one}")
            } else {
                format!("{n} {many}")
            }
        };
        self.route_note = Some(Note::ok(format!(
            "{}, {}.",
            plural(tracks.len(), "track", "tracks"),
            plural(points, "point", "points")
        )));
        self.route = Some(OpenRoute {
            file: sanitize_line(&truncate(file, TRACK_NAME_CHARS), false),
            tracks,
            names,
            track: 0,
            at: None,
            state: RouteState::Stopped,
            pausing: false,
        });
    }

    /// The route's progress: the point last sent, and whether it plays.
    pub fn route_at(&mut self, index: usize, playing: bool) {
        let Some(r) = self.route.as_mut() else {
            return;
        };
        r.at = Some(index);
        r.state = if playing {
            RouteState::Playing
        } else if std::mem::take(&mut r.pausing) {
            RouteState::Paused
        } else {
            RouteState::Stopped
        };
    }

    pub(super) fn done(&mut self, kind: SimCommandKind) {
        match kind {
            SimCommandKind::SetLocation => self.note = Some(Note::ok("Location set.")),
            SimCommandKind::PlayRoute => self.route_note = Some(Note::ok("Playing.")),
            SimCommandKind::StopRoute => {
                if let Some(r) = self.route.as_mut() {
                    r.state = RouteState::Stopped;
                }
                self.route_note = Some(Note::ok("Stopped."));
            }
            _ => {}
        }
    }

    pub(super) fn failed(&mut self, kind: SimCommandKind, note: Note) {
        if kind == SimCommandKind::SetLocation {
            self.note = Some(note);
            return;
        }
        if let Some(r) = self.route.as_mut() {
            r.pausing = false;
            if kind == SimCommandKind::PlayRoute {
                r.state = RouteState::Stopped;
            }
        }
        self.route_note = Some(note);
    }

    pub(super) fn device_stopped(&mut self) {
        if let Some(r) = self.route.as_mut() {
            r.state = RouteState::Stopped;
            r.pausing = false;
        }
    }

    /// The speed of an untimed route, or why it can't be used.
    fn speed(&self) -> Result<f64, &'static str> {
        number(&self.kmh)
            .filter(|v| (KMH_RANGE.0..=KMH_RANGE.1).contains(v))
            .ok_or(SPEED_ERROR)
    }

    /// Why Play can't be pressed, or the plan it sends.
    pub fn play_plan(&self) -> Result<PlayPlan, &'static str> {
        let route = self.route.as_ref().ok_or(NO_ROUTE)?;
        let kmh = if route.timed() {
            DEFAULT_KMH
        } else {
            self.speed()?
        };
        Ok(PlayPlan {
            points: route.points().to_vec(),
            multiplier: self.multiplier,
            kmh,
            repeat: self.repeat,
        })
    }

    pub(super) fn ui(&mut self, ui: &mut Ui, cx: &mut Cx<'_>) {
        self.point_ui(ui, cx);
        ui.add_space(6.0);
        self.saved_ui(ui, cx);
        ui.add_space(6.0);
        self.route_ui(ui, cx);
    }

    fn point_ui(&mut self, ui: &mut Ui, cx: &mut Cx<'_>) {
        egui::Grid::new("device-location")
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label("Latitude");
                ui.add(TextEdit::singleline(&mut self.lat).hint_text("59.3293"));
                ui.end_row();
                ui.label("Longitude");
                ui.add(TextEdit::singleline(&mut self.lon).hint_text("18.0686"));
                ui.end_row();
                ui.label("Altitude (m)");
                ui.add(TextEdit::singleline(&mut self.alt));
                ui.end_row();
            });
        let fix = self.fix();
        let waiting = cx.sim_waiting(&[SimCommandKind::SetLocation]);
        let can = match (&fix, waiting) {
            (Err(e), _) => Err(*e),
            (Ok(_), true) => Err(super::WAITING),
            (Ok(_), false) => Ok(()),
        };
        if button(ui, "Set location", can)
            && let Ok((lat, lon, alt_m)) = fix
        {
            self.note = None;
            cx.sim(SimCommand::SetLocation { lat, lon, alt_m });
        }
        if let Err(reason) = can {
            show_reason(ui, reason);
        }
        show_note(ui, self.note.as_ref());
    }

    fn saved_ui(&mut self, ui: &mut Ui, cx: &mut Cx<'_>) {
        ui.label(RichText::new("Saved points").strong());
        ui.horizontal_wrapped(|ui| {
            ui.add(
                TextEdit::singleline(&mut self.point_name)
                    .hint_text("Name")
                    .char_limit(MAX_POINT_NAME + 1)
                    .desired_width(140.0),
            );
            let can = self.can_save_point().map(|_| ());
            if button(ui, "Save point", can) {
                self.save_point();
            }
        });
        if let Err(reason) = self.can_save_point() {
            show_reason(ui, reason);
        }
        show_note(ui, self.point_note.as_ref());
        let mut used = None;
        let mut removed = None;
        for (i, p) in self.points.iter().enumerate() {
            ui.horizontal_wrapped(|ui| {
                let name = sanitize_line(&truncate(&p.name, MAX_POINT_NAME), false);
                ui.label(name);
                ui.label(
                    RichText::new(format!("{:.5}, {:.5}", p.lat, p.lon))
                        .small()
                        .monospace(),
                );
                if ui.button("Go to").clicked() {
                    used = Some(i);
                }
                if ui.button("Remove").clicked() {
                    removed = Some(i);
                }
            });
        }
        if let Some(i) = used
            && let Some(p) = self.points.get(i).cloned()
        {
            self.lat = p.lat.to_string();
            self.lon = p.lon.to_string();
            self.alt = p.alt_m.to_string();
            self.note = None;
            cx.sim(SimCommand::SetLocation {
                lat: p.lat,
                lon: p.lon,
                alt_m: p.alt_m,
            });
        }
        if let Some(i) = removed {
            self.points.remove(i);
            self.point_note = None;
        }
    }

    fn route_ui(&mut self, ui: &mut Ui, cx: &mut Cx<'_>) {
        ui.label(RichText::new("Route").strong());
        let playing = self.route.as_ref().map_or(RouteState::Stopped, |r| r.state);
        let busy = cx.sim_waiting(&[
            SimCommandKind::PlayRoute,
            SimCommandKind::PauseRoute,
            SimCommandKind::StopRoute,
        ]);
        ui.horizontal_wrapped(|ui| {
            let can_open = if playing == RouteState::Stopped {
                Ok(())
            } else {
                Err("Stop the route to open another.")
            };
            if button(ui, "Open route…", can_open) {
                *cx.pick = Some(Pick::OpenRoute);
            }
            if let Some(r) = &self.route {
                ui.label(RichText::new(&r.file).small());
            }
        });
        if playing != RouteState::Stopped {
            show_reason(ui, "Stop the route to open another.");
        }
        show_note(ui, self.route_note.as_ref());
        let Some(route) = self.route.as_mut() else {
            show_reason(ui, NO_ROUTE);
            return;
        };
        if route.tracks.len() > 1 {
            let shown = route.names.get(route.track).cloned().unwrap_or_default();
            ui.add_enabled_ui(route.state == RouteState::Stopped, |ui| {
                ComboBox::from_label("Track")
                    .selected_text(shown)
                    .show_ui(ui, |ui| {
                        for (i, name) in route.names.iter().enumerate() {
                            if ui.selectable_label(route.track == i, name).clicked() {
                                route.track = i;
                                route.at = None;
                            }
                        }
                    });
            });
        }
        let timed = route.timed();
        ui.horizontal_wrapped(|ui| {
            ComboBox::from_id_salt("route-multiplier")
                .selected_text(format!("{}×", self.multiplier))
                .show_ui(ui, |ui| {
                    for m in MULTIPLIERS {
                        ui.selectable_value(&mut self.multiplier, m, format!("{m}×"));
                    }
                });
            ComboBox::from_id_salt("route-repeat")
                .selected_text(repeat_label(self.repeat))
                .show_ui(ui, |ui| {
                    for r in [Repeat::Off, Repeat::Loop, Repeat::BackAndForth] {
                        ui.selectable_value(&mut self.repeat, r, repeat_label(r));
                    }
                });
            if !timed {
                ui.label("km/h");
                ui.add(TextEdit::singleline(&mut self.kmh).desired_width(50.0));
            }
        });
        if timed {
            show_reason(
                ui,
                "Every point has a time: the route replays at its recorded pace.",
            );
        } else {
            show_reason(
                ui,
                "The points have no times: the route plays at the speed set.",
            );
        }
        let plan = self.play_plan();
        let state = self.route.as_ref().map_or(RouteState::Stopped, |r| r.state);
        let play = match (&plan, busy) {
            (Err(e), _) => Err(*e),
            (Ok(_), true) => Err(super::WAITING),
            (Ok(_), false) => Ok(()),
        };
        let moving = if state == RouteState::Stopped {
            Err("No route is playing.")
        } else if busy {
            Err(super::WAITING)
        } else {
            Ok(())
        };
        ui.horizontal_wrapped(|ui| {
            if button(ui, "Play", play)
                && let Ok(plan) = plan.clone()
            {
                self.route_note = None;
                cx.sim(SimCommand::PlayRoute(plan));
            }
            let pause = if state == RouteState::Paused {
                "Resume"
            } else {
                "Pause"
            };
            if button(ui, pause, moving) {
                if let Some(r) = self.route.as_mut() {
                    r.pausing = state == RouteState::Playing;
                }
                cx.sim(SimCommand::PauseRoute);
            }
            if button(ui, "Stop", moving) {
                cx.sim(SimCommand::StopRoute);
            }
        });
        if let Err(reason) = play {
            show_reason(ui, reason);
        }
        if let Err(reason) = moving {
            show_reason(ui, reason);
        }
        let Some(route) = self.route.as_ref() else {
            return;
        };
        let points = route.points();
        let row_height = ui.text_style_height(&egui::TextStyle::Monospace) + 2.0;
        ScrollArea::vertical()
            .id_salt("route-points")
            .max_height(row_height * ROUTE_ROWS)
            .auto_shrink([false, true])
            .show_rows(ui, row_height, points.len(), |ui, range| {
                for i in range {
                    let Some(row) = route_row(points, i, route.at) else {
                        continue;
                    };
                    let mut text = RichText::new(row.text).monospace().small();
                    if row.current {
                        text = text.strong();
                    }
                    ui.label(text);
                }
            });
    }
}

fn repeat_label(r: Repeat) -> &'static str {
    match r {
        Repeat::Off => "Play once",
        Repeat::Loop => "Loop",
        Repeat::BackAndForth => "Back and forth",
    }
}
