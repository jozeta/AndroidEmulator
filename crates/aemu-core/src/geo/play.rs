//! Route playback (F1 D1.5): the schedule of fixes (pure, [`fixes`] and
//! [`sends`]) and one tokio task per device that sends them to the
//! emulator's GPS and reports where it is. The task ends with its device's
//! stop, its window's close and quit, as well as with `StopRoute`.
//!
//! - Every point timed: the recorded intervals, each clamped to
//!   [`MIN_INTERVAL`]..[`MAX_INTERVAL`] and divided by the multiplier
//!   (10× is faster; pre-flight #41).
//! - Otherwise: along the great circle at the plan's km/h × the
//!   multiplier, a position every second.
//! - At most one `setGps` a second: when several fixes fall due within a
//!   second of the last one sent, only the newest is sent, a second after
//!   it (pre-flight #14).
//! - Repeat: Loop starts over at the first point (timed: [`MIN_INTERVAL`]
//!   after the last, standing still; untimed: along the leg back to it);
//!   Back and forth turns at each end. A route of one place plays once.

use super::route::{MAX_ROUTE_POINTS, RoutePoint};
use crate::netcond::MarkerKind;
use crate::sim::SimUpdate;
use crate::state::SharedCore;
use crate::tools::ToolUpdate;
use aemu_emulator::GpsFix;
use aemu_emulator::sim::ALTITUDE_RANGE_M;
use aemu_sdk::UserError;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::AbortHandle;

/// The speed multipliers offered.
pub const MULTIPLIERS: [u8; 4] = [1, 2, 5, 10];
/// The speed of an untimed route, in km/h.
pub const KMH_RANGE: (f64, f64) = (1.0, 500.0);
pub const DEFAULT_KMH: f64 = 50.0;
/// The clamp of a recorded interval (before the multiplier).
pub const MIN_INTERVAL: Duration = Duration::from_millis(200);
pub const MAX_INTERVAL: Duration = Duration::from_secs(60);
/// At most one fix is sent per this.
const SEND_EVERY: Duration = Duration::from_secs(1);
/// The mean Earth radius.
const EARTH_RADIUS_M: f64 = 6_371_000.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Repeat {
    Off,
    Loop,
    BackAndForth,
}

/// What to play: the points of one track, a multiplier (1, 2, 5 or 10),
/// the speed for an untimed route (1–500 km/h) and the repeat.
#[derive(Clone, PartialEq)]
pub struct PlayPlan {
    pub points: Vec<RoutePoint>,
    pub multiplier: u8,
    pub kmh: f64,
    pub repeat: Repeat,
}

// Coordinates are personal data: the count only.
impl std::fmt::Debug for PlayPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlayPlan")
            .field("points", &self.points.len())
            .field("multiplier", &self.multiplier)
            .field("kmh", &self.kmh)
            .field("repeat", &self.repeat)
            .finish()
    }
}

/// Every value in its range: 1 to [`MAX_ROUTE_POINTS`] points, each finite
/// and in range, a multiplier of [`MULTIPLIERS`] and a speed in
/// [`KMH_RANGE`].
pub fn check_play_plan(plan: &PlayPlan) -> Result<(), &'static str> {
    if plan.points.is_empty() || plan.points.len() > MAX_ROUTE_POINTS {
        return Err("A route has 1 to 20 000 points");
    }
    if !MULTIPLIERS.contains(&plan.multiplier) {
        return Err("The speed multiplier is 1×, 2×, 5× or 10×");
    }
    if !(plan.kmh.is_finite() && (KMH_RANGE.0..=KMH_RANGE.1).contains(&plan.kmh)) {
        return Err("The speed is 1 to 500 km/h");
    }
    let ok = |p: &RoutePoint| {
        p.lat.is_finite()
            && p.lon.is_finite()
            && (-90.0..=90.0).contains(&p.lat)
            && (-180.0..=180.0).contains(&p.lon)
            && p.ele.is_none_or(f64::is_finite)
    };
    if !plan.points.iter().all(ok) {
        return Err("A route point is outside −90 to 90 and −180 to 180, or isn't a number");
    }
    Ok(())
}

/// The great-circle distance between two points, in metres (haversine).
pub fn great_circle_m(a: &RoutePoint, b: &RoutePoint) -> f64 {
    let (p1, p2) = (a.lat.to_radians(), b.lat.to_radians());
    let dp = p2 - p1;
    let dl = (b.lon - a.lon).to_radians();
    let h = (dp / 2.0).sin().powi(2) + p1.cos() * p2.cos() * (dl / 2.0).sin().powi(2);
    2.0 * EARTH_RADIUS_M * h.sqrt().min(1.0).asin()
}

/// The initial bearing from `a` to `b`, in degrees 0 (north) to under 360.
pub fn bearing_deg(a: &RoutePoint, b: &RoutePoint) -> f64 {
    let (p1, p2) = (a.lat.to_radians(), b.lat.to_radians());
    let dl = (b.lon - a.lon).to_radians();
    let y = dl.sin() * p2.cos();
    let x = p1.cos() * p2.sin() - p1.sin() * p2.cos() * dl.cos();
    let deg = y.atan2(x).to_degrees().rem_euclid(360.0);
    if deg.is_finite() && deg < 360.0 {
        deg
    } else {
        0.0
    }
}

/// The schedule of a plan: (time from the start, the fix, the index of the
/// point last reached). Pure. With a repeat it never ends.
pub fn fixes(plan: &PlayPlan) -> impl Iterator<Item = (Duration, GpsFix, usize)> + Send + use<> {
    let timed = !plan.points.is_empty() && plan.points.iter().all(|p| p.time_ms.is_some());
    if timed {
        Fixes::Timed(Timed::new(plan))
    } else {
        Fixes::Untimed(Untimed::new(plan))
    }
}

/// [`fixes`] thinned to at most one a second: what playback sends.
pub fn sends(plan: &PlayPlan) -> impl Iterator<Item = (Duration, GpsFix, usize)> + Send + use<> {
    Thin {
        inner: fixes(plan),
        carry: None,
        pending: None,
        last: None,
    }
}

type Item = (Duration, GpsFix, usize);

fn fix_at(p: &RoutePoint, speed_mps: f64, bearing_deg: f64) -> GpsFix {
    GpsFix {
        lat: p.lat,
        lon: p.lon,
        // The emulator takes −500..9 000 m.
        alt_m: p
            .ele
            .unwrap_or(0.0)
            .clamp(ALTITUDE_RANGE_M.0, ALTITUDE_RANGE_M.1),
        speed_mps: if speed_mps.is_finite() {
            speed_mps.max(0.0)
        } else {
            0.0
        },
        bearing_deg,
    }
}

enum Fixes {
    Timed(Timed),
    Untimed(Untimed),
}

impl Iterator for Fixes {
    type Item = Item;
    fn next(&mut self) -> Option<Item> {
        match self {
            Fixes::Timed(t) => t.next(),
            Fixes::Untimed(u) => u.next(),
        }
    }
}

/// The order points are visited in: (index, whether it is the jump back
/// to the start of a Loop).
#[derive(Clone, Copy)]
struct Order {
    n: usize,
    repeat: Repeat,
    cur: Option<usize>,
    forward: bool,
}

impl Order {
    fn new(n: usize, repeat: Repeat) -> Order {
        Order {
            n,
            // One point plays once.
            repeat: if n < 2 { Repeat::Off } else { repeat },
            cur: None,
            forward: true,
        }
    }

    fn step(&mut self) -> Option<(usize, bool)> {
        let (next, jump) = match self.cur {
            None if self.n == 0 => return None,
            None => (0, false),
            Some(c) => match self.repeat {
                Repeat::Off if c + 1 < self.n => (c + 1, false),
                Repeat::Off => return None,
                Repeat::Loop if c + 1 < self.n => (c + 1, false),
                Repeat::Loop => (0, true),
                Repeat::BackAndForth => {
                    if self.forward && c + 1 >= self.n {
                        self.forward = false;
                    } else if !self.forward && c == 0 {
                        self.forward = true;
                    }
                    (if self.forward { c + 1 } else { c - 1 }, false)
                }
            },
        };
        self.cur = Some(next);
        Some((next, jump))
    }
}

struct Timed {
    points: Vec<RoutePoint>,
    /// `intervals[i]`: from point `i - 1` to `i` (`[0]` unused).
    intervals: Vec<Duration>,
    /// Loop's jump back to the first point.
    jump: Duration,
    order: Order,
    prev: Option<usize>,
    at: Duration,
}

impl Timed {
    fn new(plan: &PlayPlan) -> Timed {
        let m = u32::from(plan.multiplier.max(1));
        let (lo, hi) = (
            MIN_INTERVAL.as_millis() as i64,
            MAX_INTERVAL.as_millis() as i64,
        );
        let mut intervals = vec![Duration::ZERO];
        for w in plan.points.windows(2) {
            let (a, b) = match w {
                [a, b] => (a.time_ms.unwrap_or(0), b.time_ms.unwrap_or(0)),
                _ => (0, 0),
            };
            let ms = b.saturating_sub(a).clamp(lo, hi).unsigned_abs();
            intervals.push(Duration::from_millis(ms) / m);
        }
        Timed {
            points: plan.points.clone(),
            intervals,
            jump: MIN_INTERVAL / m,
            order: Order::new(plan.points.len(), plan.repeat),
            prev: None,
            at: Duration::ZERO,
        }
    }
}

impl Iterator for Timed {
    type Item = Item;
    fn next(&mut self) -> Option<Item> {
        let (i, jump) = self.order.step()?;
        let point = *self.points.get(i)?;
        let moved = match self.prev {
            Some(p) if !jump => {
                let dt = self
                    .intervals
                    .get(p.max(i))
                    .copied()
                    .unwrap_or(MIN_INTERVAL);
                self.at = self.at.saturating_add(dt);
                self.points.get(p).map(|from| (from, dt))
            }
            Some(_) => {
                self.at = self.at.saturating_add(self.jump);
                None
            }
            None => None,
        };
        let fix = match moved {
            Some((from, dt)) => fix_at(
                &point,
                great_circle_m(from, &point) / dt.as_secs_f64(),
                bearing_deg(from, &point),
            ),
            // Standing still, heading for the next point.
            None => {
                let mut ahead = self.order;
                let next = ahead.step().and_then(|(j, _)| self.points.get(j));
                let bearing = next.map_or(0.0, |n| bearing_deg(&point, n));
                fix_at(&point, 0.0, bearing)
            }
        };
        self.prev = Some(i);
        Some((self.at, fix, i))
    }
}

struct Untimed {
    points: Vec<RoutePoint>,
    /// One cycle's indices (Loop ends with the first again; Back and forth
    /// comes back to it).
    seq: Vec<usize>,
    /// The distance along the cycle to each of `seq`.
    cum: Vec<f64>,
    length: f64,
    /// Metres a second.
    speed: f64,
    repeat: bool,
    second: u64,
    done: bool,
}

impl Untimed {
    fn new(plan: &PlayPlan) -> Untimed {
        let n = plan.points.len();
        let mut seq: Vec<usize> = (0..n).collect();
        match plan.repeat {
            Repeat::Loop if n > 1 => seq.push(0),
            Repeat::BackAndForth if n > 1 => seq.extend((0..n - 1).rev()),
            _ => {}
        }
        let mut cum = Vec::with_capacity(seq.len());
        let mut total = 0.0;
        let mut last: Option<&RoutePoint> = None;
        for p in seq.iter().filter_map(|&i| plan.points.get(i)) {
            if let Some(l) = last {
                total += great_circle_m(l, p);
            }
            cum.push(total);
            last = Some(p);
        }
        let kmh = if plan.kmh.is_finite() {
            plan.kmh.clamp(KMH_RANGE.0, KMH_RANGE.1)
        } else {
            DEFAULT_KMH
        };
        Untimed {
            points: plan.points.clone(),
            seq,
            cum,
            length: total,
            speed: kmh / 3.6 * f64::from(plan.multiplier.max(1)),
            // A route of one place plays once.
            repeat: plan.repeat != Repeat::Off && total > 0.0,
            second: 0,
            done: n == 0,
        }
    }

    /// The point `d` metres along the cycle, the index of the leg's start
    /// and the leg's bearing.
    fn along(&self, d: f64) -> Option<(RoutePoint, usize, f64)> {
        let legs = self.seq.len().checked_sub(1)?;
        let s = self.cum.partition_point(|c| *c <= d).saturating_sub(1);
        let s = s.min(legs.checked_sub(1)?);
        let (ia, ib) = (*self.seq.get(s)?, *self.seq.get(s + 1)?);
        let (a, b) = (self.points.get(ia)?, self.points.get(ib)?);
        let (c0, c1) = (*self.cum.get(s)?, *self.cum.get(s + 1)?);
        let f = if c1 > c0 {
            ((d - c0) / (c1 - c0)).clamp(0.0, 1.0)
        } else {
            0.0
        };
        Some((between(a, b, f), ia, bearing_deg(a, b)))
    }
}

impl Iterator for Untimed {
    type Item = Item;
    fn next(&mut self) -> Option<Item> {
        if self.done {
            return None;
        }
        let d = self.speed * self.second as f64;
        if !self.repeat && d >= self.length {
            // The end: the last point itself, standing still.
            self.done = true;
            let last = *self.seq.last()?;
            let point = self.points.get(last)?;
            let bearing = self
                .seq
                .len()
                .checked_sub(2)
                .and_then(|i| self.seq.get(i))
                .and_then(|&i| self.points.get(i))
                .map_or(0.0, |from| bearing_deg(from, point));
            let at = Duration::try_from_secs_f64(self.length / self.speed).unwrap_or(Duration::MAX);
            return Some((at, fix_at(point, 0.0, bearing), last));
        }
        let at = Duration::from_secs(self.second);
        self.second += 1;
        let d = if self.repeat { d % self.length } else { d };
        let (point, index, bearing) = self.along(d)?;
        Some((at, fix_at(&point, self.speed, bearing), index))
    }
}

/// The point a fraction `f` of the way from `a` to `b` along the great
/// circle (elevation linear).
fn between(a: &RoutePoint, b: &RoutePoint, f: f64) -> RoutePoint {
    let ele = match (a.ele, b.ele) {
        (Some(x), Some(y)) => Some(x + (y - x) * f),
        (x, _) => x,
    };
    if f <= 0.0 {
        return RoutePoint { ele, ..*a };
    }
    let v = |p: &RoutePoint| {
        let (la, lo) = (p.lat.to_radians(), p.lon.to_radians());
        [la.cos() * lo.cos(), la.cos() * lo.sin(), la.sin()]
    };
    let (va, vb) = (v(a), v(b));
    let delta = great_circle_m(a, b) / EARTH_RADIUS_M;
    let s = delta.sin();
    let (lat, lon) = if s.abs() < 1e-12 {
        (a.lat + (b.lat - a.lat) * f, a.lon + (b.lon - a.lon) * f)
    } else {
        let (ka, kb) = (((1.0 - f) * delta).sin() / s, (f * delta).sin() / s);
        let [x, y, z] = [0, 1, 2].map(|k| ka * va[k] + kb * vb[k]);
        (z.atan2(x.hypot(y)).to_degrees(), y.atan2(x).to_degrees())
    };
    RoutePoint {
        lat: lat.clamp(-90.0, 90.0),
        lon: lon.clamp(-180.0, 180.0),
        ele,
        time_ms: None,
    }
}

/// [`fixes`] with at most one item a second: an item due within a second of
/// the last one sent waits, replaced by any newer one, until a second after
/// it.
struct Thin<I> {
    inner: I,
    /// An item taken from `inner` to look at again.
    carry: Option<Item>,
    pending: Option<Item>,
    last: Option<Duration>,
}

impl<I: Iterator<Item = Item>> Iterator for Thin<I> {
    type Item = Item;
    fn next(&mut self) -> Option<Item> {
        loop {
            let Some((t, fix, i)) = self.carry.take().or_else(|| self.inner.next()) else {
                let (_, fix, i) = self.pending.take()?;
                let slot = self.last.unwrap_or_default().saturating_add(SEND_EVERY);
                self.last = Some(slot);
                return Some((slot, fix, i));
            };
            let Some(last) = self.last else {
                self.last = Some(t);
                return Some((t, fix, i));
            };
            let slot = last.saturating_add(SEND_EVERY);
            if t < slot {
                self.pending = Some((t, fix, i));
                continue;
            }
            if let Some((_, pfix, pi)) = self.pending.take() {
                // The held one goes first, at its slot; this one is looked
                // at again after it.
                self.carry = Some((t, fix, i));
                self.last = Some(slot);
                return Some((slot, pfix, pi));
            }
            self.last = Some(t);
            return Some((t, fix, i));
        }
    }
}

/// The playback of each device, at most one.
#[derive(Default)]
pub(crate) struct Playbacks {
    map: Mutex<HashMap<String, Playback>>,
    generation: AtomicU64,
}

struct Playback {
    generation: u64,
    task: AbortHandle,
    /// `true` while paused.
    pause: watch::Sender<bool>,
    /// The index of the point last sent.
    at: Arc<AtomicUsize>,
}

impl Playbacks {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Playback>> {
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Ends the device's playback, if any; its last index.
    pub(crate) fn end(&self, id: &str) -> Option<usize> {
        let p = self.lock().remove(id)?;
        p.task.abort();
        Some(p.at.load(Ordering::SeqCst))
    }

    pub(crate) fn end_all(&self) {
        for (_, p) in self.lock().drain() {
            p.task.abort();
        }
    }

    #[cfg(test)]
    pub(crate) fn is_playing(&self, id: &str) -> bool {
        self.lock().contains_key(id)
    }

    #[cfg(test)]
    pub(crate) fn insert_for_test(&self, id: &str, task: AbortHandle) {
        let (pause, _) = watch::channel(false);
        self.lock().insert(
            id.to_owned(),
            Playback {
                generation: 0,
                task,
                pause,
                at: Arc::default(),
            },
        );
    }

    /// The task with `generation` ended by itself: its entry goes, unless a
    /// newer playback replaced it. Whether it was still the device's
    /// playback.
    fn ended(&self, id: &str, generation: u64) -> bool {
        let mut map = self.lock();
        let current = map.get(id).is_some_and(|p| p.generation == generation);
        if current {
            map.remove(id);
        }
        current
    }
}

/// `PlayRoute`: checks the plan, then replaces any playback of the device
/// with a new one. Nothing is sent for a refused plan.
pub(crate) fn play(core: &SharedCore, id: &str, plan: PlayPlan) -> Result<(), UserError> {
    check_play_plan(&plan).map_err(crate::sim::refused)?;
    let client = core.client(id)?;
    let routes = &core.routes;
    let generation = routes.generation.fetch_add(1, Ordering::SeqCst) + 1;
    let (pause, paused) = watch::channel(false);
    let at = Arc::new(AtomicUsize::new(0));
    // Nothing can fail from here: marked before the task can end (and mark
    // its stop).
    crate::netcond::mark(core, id, MarkerKind::RouteStarted);
    // Held across the spawn: the task's own end finds its entry.
    let mut map = routes.lock();
    if let Some(old) = map.remove(id) {
        old.task.abort();
    }
    let task = tokio::spawn(run(
        core.clone(),
        id.to_owned(),
        client,
        plan,
        paused,
        at.clone(),
        generation,
    ));
    map.insert(
        id.to_owned(),
        Playback {
            generation,
            task: task.abort_handle(),
            pause,
            at,
        },
    );
    Ok(())
}

/// `PauseRoute`: pauses a playing route, or resumes a paused one.
pub(crate) fn pause(core: &SharedCore, id: &str) -> Result<SimUpdate, UserError> {
    let map = core.routes.lock();
    let p = map.get(id).ok_or_else(|| {
        crate::state::uerr(
            "No route is playing",
            "Open a route and press Play first.",
            "",
        )
    })?;
    let paused = !*p.pause.borrow();
    p.pause.send_replace(paused);
    Ok(SimUpdate::RouteAt {
        index: p.at.load(Ordering::SeqCst),
        playing: !paused,
    })
}

/// `StopRoute`: ends the device's playback, if any (marked on the
/// Timeline only then).
pub(crate) fn stop(core: &SharedCore, id: &str) -> Option<SimUpdate> {
    let index = core.routes.end(id)?;
    crate::netcond::mark(core, id, MarkerKind::RouteStopped);
    Some(SimUpdate::RouteAt {
        index,
        playing: false,
    })
}

/// The device's window closed.
pub(crate) fn window_closed(core: &SharedCore, id: &str) {
    core.routes.end(id);
}

/// The device stopped, failed, or is about to stop or restart.
pub(crate) fn device_gone(core: &SharedCore, id: &str) {
    core.routes.end(id);
}

/// Quit: every playback ends.
pub(crate) fn quit(core: &SharedCore) {
    core.routes.end_all();
}

/// Play time: it doesn't run while paused.
#[derive(Default)]
struct Clock {
    played: Duration,
    since: Option<tokio::time::Instant>,
}

impl Clock {
    fn now(&self) -> Duration {
        self.played + self.since.map_or(Duration::ZERO, |s| s.elapsed())
    }

    fn pause(&mut self) {
        self.played = self.now();
        self.since = None;
    }

    fn resume(&mut self) {
        if self.since.is_none() {
            self.since = Some(tokio::time::Instant::now());
        }
    }
}

/// The playback task: each of [`sends`] at its time of play, then
/// `RouteAt` with its index. A failed send ends it with `Failed`.
async fn run(
    core: SharedCore,
    id: String,
    client: aemu_emulator::EmulatorClient,
    plan: PlayPlan,
    mut paused: watch::Receiver<bool>,
    at: Arc<AtomicUsize>,
    generation: u64,
) {
    let emit = |u: SimUpdate| crate::tools::emit(&core, &id, ToolUpdate::Sim(u));
    let mut clock = Clock::default();
    for (due, fix, index) in sends(&plan) {
        loop {
            let pause_now = *paused.borrow_and_update();
            if pause_now {
                clock.pause();
                if paused.changed().await.is_err() {
                    return;
                }
                continue;
            }
            clock.resume();
            let now = clock.now();
            if now >= due {
                break;
            }
            tokio::select! {
                () = tokio::time::sleep(due - now) => {}
                changed = paused.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
            }
        }
        if let Err(e) = client.set_gps(&fix).await {
            core.routes.ended(&id, generation);
            emit(SimUpdate::Failed {
                kind: crate::sim::SimCommandKind::PlayRoute,
                error: crate::sim::failed("set the location", &e),
            });
            emit(SimUpdate::RouteAt {
                index: at.load(Ordering::SeqCst),
                playing: false,
            });
            return;
        }
        at.store(index, Ordering::SeqCst);
        emit(SimUpdate::RouteAt {
            index,
            playing: true,
        });
    }
    // Played to the end: marked only when no newer playback replaced it.
    if core.routes.ended(&id, generation) {
        crate::netcond::mark(&core, &id, MarkerKind::RouteStopped);
    }
    emit(SimUpdate::RouteAt {
        index: at.load(Ordering::SeqCst),
        playing: false,
    });
}

#[cfg(test)]
#[path = "play_tests.rs"]
mod tests;
