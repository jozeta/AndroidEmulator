//! The Traffic tab's TLS rejections view (Decision 13): the apps that
//! refused the proxy's certificate, one quiet card per app (or per host
//! when the app isn't known), with the likely reason, the hosts and their
//! counts, "Show flows" and "Unpin and restart this app". After an Unpin,
//! the card says what the app's next connection did.
//!
//! The groups come from `aemu_core::group_rejections`, made again only
//! when the rows (or the scope) change, at most once a second. The app's
//! facts (its network security config read per host) are asked for once
//! per app while its card shows, and again when a new host shows up.
//!
//! Package names, hosts and errors are device and network text: drawn
//! plain, cut, and truncated to the card's width with the full (plain,
//! capped) text on hover.
//!
//! M7 F10: a card shows its likely reason's MASVS category and MASTG tests,
//! and each host of a known app offers "Not an issue…" once its reason is
//! known (the key is app, host and reason); a suppressed host is left out
//! (a card with none left goes) unless "Show suppressed" is on.

use super::assessment::{
    SuppressAction, SuppressCtx, suppress_control, suppress_header, tag_label,
};
use super::traces::plain;
use super::traffic_filters as filt;
use crate::widgets::{self, muted};
use aemu_core::{
    CertStatus, Command, DeviceKind, FlowSummary, FridaCommand, FridaRunState, FridaView,
    MAX_GROUP_FLOWS, MAX_RUNS_PER_DEVICE, MasvsSource, OffsetDateTime, ReasonFacts, RejectGroup,
    RejectReason, ReportItem, RunId, RunView, SuppressKey, ToolCommand, UnpinOutcome, UserError,
    group_rejections, likely_reason, masvs_for, unpin_outcome, unpin_run,
};
use egui::{Align, Label, Layout, RichText, ScrollArea, Ui, vec2};
use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

/// The view's button that unpins an app.
pub const UNPIN_BUTTON: &str = "Unpin and restart this app";
/// The card's button that shows its flows in Flows.
pub const SHOW_FLOWS: &str = "Show flows";
/// The link that stops the Unpin run of a card.
pub const STOP_UNPINNING: &str = "Stop unpinning";
/// The title of a group whose app isn't known.
pub const APP_UNKNOWN: &str = "App unknown";
/// The reason line while the app's facts are being read.
pub const CHECKING_APP: &str = "Checking the app…";
/// Why Unpin is off: the device kind.
pub const NEEDS_RESEARCH: &str = "Needs a Research device";
/// Why Unpin is off: Frida isn't downloaded (a link to the Frida tab).
pub const DOWNLOAD_FRIDA_FIRST: &str = super::frida::NOT_DOWNLOADED;
/// Why Unpin is off: not the live traffic of a running device.
pub const OPEN_LIVE_DEVICE: &str = "Open a live device to unpin";
/// Why Unpin is off: the group's app isn't known.
pub const APP_NOT_KNOWN: &str = "The app isn't known for these connections";
/// Why a shared uid's card (its redirect names every package, M7 D21.8)
/// can't be unpinned from here: the restart needs one app.
pub const SHARED_UID: &str =
    "Several apps share this user id; unpin the one you want from the Frida tab";

/// Whether `label` names one app, not a shared uid's packages
/// ("shared uid: a, b", which no package name can be).
fn one_app_label(label: &str) -> bool {
    !label.starts_with("shared uid: ")
}
/// Why Unpin is off: Frida's state wasn't read yet.
const CHECKING_FRIDA: &str = "Checking Frida…";
/// Why Unpin is off: an Unpin from this card still runs.
const UNPINNING: &str = "Unpinning is on for this app";
/// Under the strip: what the view is.
pub const ABOUT_LINE: &str = "Apps that refused the proxy's certificate, with the likely reason. \
     Unpinning needs Frida on a Research device.";
/// Nothing rejected (yet).
pub const EMPTY_LINE: &str =
    "No TLS rejections yet. An app that refuses the proxy's certificate shows here.";
/// The groups are made again at most this often.
pub const REBUILD_EVERY: Duration = Duration::from_secs(1);
/// How long a clicked Unpin waits for its run to be listed.
pub const START_TIMEOUT: Duration = Duration::from_secs(10);
/// How long after a failed (or busy) facts reply the app is asked again.
pub const FACTS_RETRY: Duration = Duration::from_secs(10);
/// The outcome line of an Unpin whose device stopped.
pub const DEVICE_STOPPED: &str = "The device stopped";
/// The start of the outcome line of an Unpin that never started.
const NOT_STARTED: &str = "Unpinning didn't start:";
/// Hosts a card lists before "N more hosts".
const HOSTS_SHOWN: usize = 3;
/// Characters kept of a package name or a host (shown cut to the card).
const NAME_CHARS: usize = 300;
/// Characters kept of an error or a run's end text.
const ERROR_CHARS: usize = 300;
/// Most hosts whose facts are kept per app.
const MAX_RULES: usize = 4 * aemu_core::MAX_GROUP_HOSTS;
/// Below this width a card puts its buttons on a line of their own.
const NARROW: f32 = 480.0;

/// What the tab knows that the view needs (this pass).
#[derive(Debug, Clone, Copy)]
pub struct TlsContext<'a> {
    /// The window's device.
    pub id: &'a str,
    pub kind: DeviceKind,
    /// The live traffic of a running device is shown (not a saved session).
    pub live: bool,
    /// The device's API level.
    pub api: u32,
    /// The device's certificate status as the core last said.
    pub cert: Option<&'a CertStatus>,
    /// Every row the tab keeps, oldest first.
    pub rows: &'a [FlowSummary],
    /// Bumped whenever `rows` changes.
    pub version: u64,
    /// The store shown (a new one forgets the apps' facts).
    pub store_epoch: u64,
    /// Every device's rejections, not only this device's.
    pub all_devices: bool,
}

impl TlsContext<'_> {
    /// The facts of `g` that need no app analysis: the device's API level
    /// and its certificate status (known for this device only).
    fn base_facts(&self, g: &RejectGroup) -> ReasonFacts {
        let cert = match self.cert {
            Some(c) if g.device == self.id => c.clone(),
            _ => CertStatus::Unknown(String::new()),
        };
        ReasonFacts {
            api: self.api,
            cert,
            target_sdk: None,
            host_rules: None,
        }
    }

    /// Whether the app's facts of `g` can be asked for: a known app of
    /// this device's live traffic (the core reads them from there).
    fn can_ask(&self, g: &RejectGroup) -> bool {
        self.live && g.device == self.id && g.package.as_deref().is_some_and(one_app_label)
    }
}

/// What the view asks of the tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsAction {
    /// Show the Flows view with this filter.
    ShowFlows(String),
    /// Open the Frida tab ("Download Frida first").
    OpenFrida,
}

/// What is known of an app's facts (`ToolUpdate::RejectionFacts`).
#[derive(Debug, Default)]
struct Facts {
    /// Asked and not answered yet.
    pending: bool,
    /// The hosts the group had when last asked.
    asked: BTreeSet<String>,
    /// `(trusts_user, has_pins)` by host, from the answers.
    rules: HashMap<String, (bool, bool)>,
    /// The app couldn't be analysed: why (plain, cut).
    error: Option<String>,
    /// When that answer came (asked again [`TlsRejectView::facts_retry`]
    /// later).
    failed_at: Option<Instant>,
}

/// An Unpin started from a card.
#[derive(Debug, Default)]
struct Unpin {
    /// The app's run ids there were at the click (the new run is another).
    before: BTreeSet<u64>,
    /// The run, once the core's view lists it.
    run: Option<RunId>,
    /// When it was clicked (its run must be listed within
    /// [`START_TIMEOUT`]).
    clicked: Option<Instant>,
    /// The outcome once it can no longer change: the run ended, left the
    /// view or never started.
    frozen: Option<Outcome>,
}

/// The outcome line of a card.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    Next(UnpinOutcome),
    /// The run ended before the app was started, or never started: what
    /// happened (plain).
    Failed(String),
    /// The run ended with its device.
    Ended(&'static str),
}

impl Outcome {
    fn text(&self) -> String {
        match self {
            Outcome::Next(o) => plain(&o.text(), NAME_CHARS + 80),
            Outcome::Failed(t) => t.clone(),
            Outcome::Ended(t) => (*t).to_owned(),
        }
    }

    fn color(&self, p: &crate::theme::Palette) -> egui::Color32 {
        match self {
            Outcome::Next(UnpinOutcome::Works(_)) => p.ok,
            Outcome::Next(UnpinOutcome::StillRejected(_)) | Outcome::Failed(_) => p.bad,
            Outcome::Next(UnpinOutcome::Waiting | UnpinOutcome::NoConnection) => p.warn,
            Outcome::Next(UnpinOutcome::AppClosed) | Outcome::Ended(_) => p.muted,
        }
    }
}

/// A card's reason line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReasonLine {
    Reason(RejectReason),
    Checking,
}

impl ReasonLine {
    fn text(self) -> &'static str {
        match self {
            ReasonLine::Reason(r) => r.text(),
            ReasonLine::Checking => CHECKING_APP,
        }
    }
}

/// Why "Unpin and restart this app" is off.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Off {
    Because(String),
    /// Frida isn't downloaded: a link to the Frida tab.
    DownloadFrida,
}

/// What the groups were made for: the rows' version, the scope and the
/// window's device.
type GroupsKey = (u64, bool, String);

/// The view's state (kept while the window is open).
#[derive(Debug)]
pub struct TlsRejectView {
    groups: Vec<RejectGroup>,
    key: Option<GroupsKey>,
    built: Option<Instant>,
    /// The least time between two builds (tests set zero).
    pub every: Duration,
    /// How long a clicked Unpin waits for its run (tests shorten it).
    pub start_timeout: Duration,
    /// How long after a failed facts reply the app is asked again (tests
    /// shorten it).
    pub facts_retry: Duration,
    /// The store the facts are of.
    facts_epoch: u64,
    /// The live traffic of a running device was shown in the last pass.
    was_live: bool,
    facts: HashMap<String, Facts>,
    /// Unpins started here, by package.
    unpins: HashMap<String, Unpin>,
    /// Cards whose host lists are open: (device, app or host).
    open_hosts: BTreeSet<(String, String)>,
    /// The device's Frida state (fed by the panel each pass).
    pub frida: Option<FridaView>,
    /// The wall clock for outcomes; `None`: the real one (tests set it).
    pub clock: Option<OffsetDateTime>,
    /// An ended Unpin's outcome is still settling (see
    /// [`aemu_core::OUTCOME_GRACE`]): the view is drawn again until it
    /// freezes.
    settling: bool,
    /// The workspace's suppressions (set by the window each pass).
    pub suppress: SuppressCtx,
    /// What the view's "Not an issue…" controls asked for.
    actions: Vec<SuppressAction>,
}

impl Default for TlsRejectView {
    fn default() -> Self {
        TlsRejectView {
            groups: Vec::new(),
            key: None,
            built: None,
            every: REBUILD_EVERY,
            start_timeout: START_TIMEOUT,
            facts_retry: FACTS_RETRY,
            facts_epoch: 0,
            was_live: false,
            facts: HashMap::new(),
            unpins: HashMap::new(),
            open_hosts: BTreeSet::new(),
            frida: None,
            clock: None,
            settling: false,
            suppress: SuppressCtx::default(),
            actions: Vec::new(),
        }
    }
}

/// `text` without control characters (a filter value).
fn filter_value(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}

/// The Flows filter of a group: its app's TLS rejections, or (app
/// unknown) its host's.
pub fn show_flows_query(package: Option<&str>, hosts: &[(String, u32)]) -> String {
    let token = match (package, hosts.first()) {
        (Some(p), _) => filt::package_token(&filter_value(p)),
        (None, Some((h, _))) => filt::token(false, "host", &filter_value(h)),
        (None, None) => return "is:tls-rejected".to_owned(),
    };
    format!("is:tls-rejected {token}")
}

/// Next to "N more hosts" when a hidden host's reason differs.
pub const OTHER_REASONS: &str = "Other hosts have other reasons";

/// "1 rejection", "3 rejections"; "1000+ rejections" when the group's
/// list was cut (`capped`).
fn rejections(n: usize, capped: bool) -> String {
    if capped {
        format!("{n}+ rejections")
    } else if n == 1 {
        "1 rejection".to_owned()
    } else {
        format!("{n} rejections")
    }
}

/// A group's key for its open host list.
fn group_key(g: &RejectGroup) -> (String, String) {
    let name = match (&g.package, g.hosts.first()) {
        (Some(p), _) => p.clone(),
        (None, Some((h, _))) => format!("host:{h}"),
        (None, None) => String::new(),
    };
    (g.device.clone(), name)
}

/// One line cut to the room left; egui shows the whole text on hover when
/// it is cut.
fn cut_label(ui: &mut Ui, text: RichText) -> egui::Response {
    ui.add(Label::new(text).truncate())
}

impl TlsRejectView {
    /// The core refused or failed the Unpin of `package`
    /// (`ToolUpdate::UnpinFailed`): that app's Unpin, if it still waits for
    /// its run, takes it as its refusal. Another app's, and one whose run is
    /// listed, are left alone.
    pub fn unpin_failed(&mut self, package: &str, error: &UserError) {
        let why = plain(&error.title, ERROR_CHARS);
        if let Some(u) = self.unpins.get_mut(package)
            && u.run.is_none()
            && u.frozen.is_none()
        {
            u.frozen = Some(Outcome::Failed(format!("{NOT_STARTED} {why}")));
        }
    }

    /// The core's facts of `package` (`ToolUpdate::RejectionFacts`). An app
    /// not asked for is left out.
    pub fn facts_answered(&mut self, package: &str, rules: Vec<(String, bool, bool)>) {
        let Some(f) = self.facts.get_mut(package) else {
            return;
        };
        f.pending = false;
        f.error = None;
        f.failed_at = None;
        for (host, trusts_user, has_pins) in rules {
            if f.rules.len() < MAX_RULES || f.rules.contains_key(&host) {
                f.rules.insert(host, (trusts_user, has_pins));
            }
        }
    }

    /// As if the facts of `package` had been asked for (tests).
    #[cfg(test)]
    pub fn expect_facts(&mut self, package: &str) {
        self.facts.entry(package.to_owned()).or_default().pending = true;
    }

    /// Why the facts of `package` couldn't be read, if they couldn't
    /// (tests).
    #[cfg(test)]
    pub fn facts_error(&self, package: &str) -> Option<String> {
        self.facts.get(package).and_then(|f| f.error.clone())
    }

    /// The facts of `package` couldn't be read (the analyses were busy, or
    /// it failed): its reason stays unknown, with the error, until it is
    /// asked again [`Self::facts_retry`] later (or for a new store).
    pub fn facts_failed(&mut self, package: &str, error: &UserError) {
        if let Some(f) = self.facts.get_mut(package) {
            f.pending = false;
            f.error = Some(plain(&error.title, ERROR_CHARS));
            f.failed_at = Some(Instant::now());
        }
    }

    /// The time left until the next failed app is asked again, if one is
    /// waiting.
    fn next_retry(&self, now: Instant) -> Option<Duration> {
        self.facts
            .values()
            .filter_map(|f| f.failed_at)
            .map(|at| {
                self.facts_retry
                    .saturating_sub(now.saturating_duration_since(at))
            })
            .min()
    }

    /// Builds the groups again when the rows or the scope changed (new
    /// rows at most every [`Self::every`]); the wait left otherwise.
    fn refresh(&mut self, cx: &TlsContext<'_>, now: Instant) -> Option<Duration> {
        if cx.store_epoch != self.facts_epoch {
            self.facts_epoch = cx.store_epoch;
            self.facts.clear();
        }
        if cx.live && !self.was_live {
            // A new device run: a failure (say, the device stopped during
            // the pull) may not hold any more; such apps are asked again.
            for f in self.facts.values_mut() {
                if f.error.take().is_some() {
                    f.failed_at = None;
                    f.asked.clear();
                }
            }
        }
        self.was_live = cx.live;
        let key = (cx.version, cx.all_devices, cx.id.to_owned());
        if self.key.as_ref() == Some(&key) {
            return None;
        }
        let same_scope = self
            .key
            .as_ref()
            .is_some_and(|k| k.1 == key.1 && k.2 == key.2);
        if same_scope && let Some(built) = self.built {
            let since = now.saturating_duration_since(built);
            if since < self.every {
                return Some(self.every - since);
            }
        }
        self.groups = group_rejections(cx.rows, (!cx.all_devices).then_some(cx.id));
        self.key = Some(key);
        self.built = Some(now);
        None
    }

    /// The reason for `host` of group `g`.
    /// What the "Not an issue…" controls asked for since last taken.
    pub fn take_actions(&mut self) -> Vec<SuppressAction> {
        std::mem::take(&mut self.actions)
    }

    /// The suppression key of `host` in `g`: a known app's, once the
    /// host's reason is known.
    fn key_of(&self, cx: &TlsContext<'_>, g: &RejectGroup, host: &str) -> Option<SuppressKey> {
        let package = g.package.as_deref()?;
        match self.reason(cx, g, host) {
            ReasonLine::Reason(r) => Some(SuppressKey::reject(package, host, &r)),
            ReasonLine::Checking => None,
        }
    }

    /// Whether `host` of `g` is hidden as Not an issue.
    fn host_hidden(&self, cx: &TlsContext<'_>, g: &RejectGroup, host: &str) -> bool {
        self.key_of(cx, g, host)
            .is_some_and(|k| self.suppress.hides(&k))
    }

    /// This device's TLS rejections as report items (M7 F10): one per app
    /// and host, with the reason the card shows. A host whose app facts
    /// haven't come is "reason not yet known" (never a confirmed Unknown),
    /// keyed by a suppression the workspace keeps for its app and host.
    pub fn report_items(&self, cx: &TlsContext<'_>) -> Vec<ReportItem> {
        let mut items = Vec::new();
        for g in group_rejections(cx.rows, Some(cx.id)) {
            let package = g.package.as_deref().unwrap_or("unknown");
            for (host, _) in &g.hosts {
                items.push(match self.reason(cx, &g, host) {
                    ReasonLine::Reason(r) => ReportItem::reject(package, host, &r),
                    ReasonLine::Checking => {
                        ReportItem::reject_unchecked(package, host, &self.suppress.list)
                    }
                });
            }
        }
        items
    }

    /// Asks for the app facts of every group of this device the report
    /// covers, drawn or not (the view asks only for cards on screen).
    pub fn ask_report_facts(&mut self, cx: &TlsContext<'_>, out: &mut Vec<Command>) {
        let now = Instant::now();
        for g in group_rejections(cx.rows, Some(cx.id)) {
            self.ask_facts(cx, &g, now, out);
        }
    }

    /// How many of this device's groups still wait for their app facts.
    pub fn report_facts_pending(&self, cx: &TlsContext<'_>) -> usize {
        group_rejections(cx.rows, Some(cx.id))
            .iter()
            .filter(|g| {
                g.hosts
                    .iter()
                    .any(|(h, _)| matches!(self.reason(cx, g, h), ReasonLine::Checking))
            })
            .count()
    }

    fn reason(&self, cx: &TlsContext<'_>, g: &RejectGroup, host: &str) -> ReasonLine {
        let base = cx.base_facts(g);
        let without = likely_reason(&base);
        if !needs_facts(&base, without) {
            return ReasonLine::Reason(without);
        }
        let facts = g.package.as_ref().and_then(|p| self.facts.get(p));
        match facts {
            Some(f) => match f.rules.get(host) {
                Some(&rules) => ReasonLine::Reason(likely_reason(&ReasonFacts {
                    host_rules: Some(rules),
                    ..base
                })),
                None if f.pending => ReasonLine::Checking,
                None => ReasonLine::Reason(without),
            },
            // Asked for once its card shows.
            None if cx.can_ask(g) => ReasonLine::Checking,
            None => ReasonLine::Reason(without),
        }
    }

    /// Asks for the app's facts of `g` (its card shows): once per app, and
    /// again when a host shows up that wasn't asked about, or
    /// [`Self::facts_retry`] after a failure. Never while an answer is
    /// awaited (one request per app at a time).
    fn ask_facts(
        &mut self,
        cx: &TlsContext<'_>,
        g: &RejectGroup,
        now: Instant,
        out: &mut Vec<Command>,
    ) {
        let base = cx.base_facts(g);
        if !cx.can_ask(g) || !needs_facts(&base, likely_reason(&base)) {
            return;
        }
        let Some(package) = &g.package else {
            return;
        };
        let retry = self.facts_retry;
        let f = self.facts.entry(package.clone()).or_default();
        if f.pending {
            return;
        }
        match f.failed_at {
            Some(at) if now.saturating_duration_since(at) < retry => return,
            Some(_) => {}
            None if g.hosts.iter().all(|(h, _)| f.asked.contains(h)) => return,
            None => {}
        }
        f.failed_at = None;
        f.error = None;
        f.pending = true;
        f.asked = g.hosts.iter().map(|(h, _)| h.clone()).collect();
        out.push(Command::Tool {
            id: cx.id.to_owned(),
            cmd: ToolCommand::RejectionFacts {
                package: package.clone(),
            },
        });
    }

    /// Whether "Unpin and restart this app" can be used for `g`, or why
    /// not; `Ok` holds the app.
    fn unpin_availability<'g>(
        &self,
        cx: &TlsContext<'_>,
        g: &'g RejectGroup,
    ) -> Result<&'g str, Off> {
        let because = |t: &str| Err(Off::Because(t.to_owned()));
        // Another device's card first: this window's kind isn't its.
        if g.device != cx.id {
            return because(OPEN_LIVE_DEVICE);
        }
        if cx.kind != DeviceKind::Research {
            return because(NEEDS_RESEARCH);
        }
        if !cx.live || g.device != cx.id {
            return because(OPEN_LIVE_DEVICE);
        }
        let Some(package) = g.package.as_deref() else {
            return because(APP_NOT_KNOWN);
        };
        if !one_app_label(package) {
            return because(SHARED_UID);
        }
        let Some(view) = &self.frida else {
            return because(CHECKING_FRIDA);
        };
        if let Err(why) = &view.support {
            return Err(Off::Because(plain(why, ERROR_CHARS)));
        }
        if view.installed.is_none() {
            return Err(Off::DownloadFrida);
        }
        // Ours waits for its run, or its run is active.
        if self.unpins.get(package).is_some_and(|u| {
            u.frozen.is_none()
                && u.run
                    .is_none_or(|run| view.runs.iter().any(|r| r.run == run && is_active(r)))
        }) {
            return because(UNPINNING);
        }
        if view.runs.iter().filter(|r| is_active(r)).count() >= MAX_RUNS_PER_DEVICE {
            return because(super::frida::TOO_MANY);
        }
        Ok(package)
    }

    /// "Unpin and restart this app" was clicked for `package`.
    fn unpin(&mut self, id: &str, package: &str, out: &mut Vec<Command>) {
        let before = self
            .frida
            .iter()
            .flat_map(|v| &v.runs)
            .filter(|r| r.package == package)
            .map(|r| r.run.0)
            .collect();
        self.unpins.insert(
            package.to_owned(),
            Unpin {
                before,
                clicked: Some(Instant::now()),
                ..Unpin::default()
            },
        );
        out.push(Command::Frida(FridaCommand::Unpin {
            device: id.to_owned(),
            package: package.to_owned(),
        }));
    }

    /// The outcome of the Unpin started here for `package`, and its run
    /// while active (for "Stop unpinning"); `None` without one.
    fn outcome(
        &mut self,
        cx: &TlsContext<'_>,
        package: &str,
        now: OffsetDateTime,
    ) -> Option<(Outcome, Option<RunId>)> {
        let runs: &[RunView] = self.frida.as_ref().map_or(&[], |v| &v.runs);
        let u = self.unpins.get_mut(package)?;
        if let Some(f) = &u.frozen {
            return Some((f.clone(), None));
        }
        if u.run.is_none() {
            // Unpin alone or in a union with other bypass parts.
            u.run = unpin_run(runs, package, &u.before).map(|r| r.run);
        }
        let view_gone = self.frida.is_none();
        let Some(id) = u.run else {
            // Not listed yet: the device stopped, or no run came in time
            // (a refusal comes as `unpin_failed`).
            let waited = u.clicked.map_or(Duration::MAX, |c| c.elapsed());
            let outcome = if view_gone {
                Outcome::Ended(DEVICE_STOPPED)
            } else if waited >= self.start_timeout {
                Outcome::Failed(format!("{NOT_STARTED} no response"))
            } else {
                return Some((Outcome::Next(UnpinOutcome::Waiting), None));
            };
            u.frozen = Some(outcome.clone());
            return Some((outcome, None));
        };
        let Some(run) = runs.iter().find(|r| r.run == id) else {
            // Gone before its end reached the view.
            let outcome = if view_gone {
                Outcome::Ended(DEVICE_STOPPED)
            } else {
                Outcome::Next(UnpinOutcome::AppClosed)
            };
            u.frozen = Some(outcome.clone());
            return Some((outcome, None));
        };
        let active = is_active(run);
        let outcome = match (run.spawned, &run.state) {
            (None, FridaRunState::Ended(text)) => Outcome::Failed(plain(text, ERROR_CHARS)),
            (None, _) => Outcome::Next(UnpinOutcome::Waiting),
            (Some(since), _) => {
                // Ended, its end time not in the view yet: until now.
                let ended = run.ended.or((!active).then_some(now));
                Outcome::Next(unpin_outcome(cx.rows, cx.id, package, since, now, ended))
            }
        };
        if let Some(ended) = run.ended {
            // A flow of the run gets its app only seconds later: flows that
            // started before the end keep counting for a grace, then the
            // outcome is fixed.
            if now >= ended + aemu_core::OUTCOME_GRACE {
                u.frozen = Some(outcome.clone());
            } else {
                self.settling = true;
            }
        }
        Some((outcome, active.then_some(run.run)))
    }

    /// The view. Commands it sends go into `out`; `every_device` is the
    /// tab's scope switch.
    pub fn ui(
        &mut self,
        ui: &mut Ui,
        cx: TlsContext<'_>,
        every_device: &mut bool,
        out: &mut Vec<Command>,
    ) -> Option<TlsAction> {
        if let Some(wait) = self.refresh(&cx, Instant::now()) {
            ui.ctx().request_repaint_after(wait);
        }
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(every_device, "All devices")
                .on_hover_text("TLS rejections of every device's flows, not only this device's");
        });
        let muted_color = crate::theme::palette_of(ui).muted;
        ui.add(Label::new(RichText::new(ABOUT_LINE).color(muted_color)).wrap());
        suppress_header(ui, &self.suppress, &mut self.actions);
        ui.add_space(4.0);
        if self.groups.is_empty() {
            ui.add_space(4.0);
            ui.add(Label::new(EMPTY_LINE).wrap());
            return None;
        }
        let groups = std::mem::take(&mut self.groups);
        let now = self.clock.unwrap_or_else(OffsetDateTime::now_utc);
        self.settling = false;
        let mut action = None;
        let mut waiting = false;
        ScrollArea::vertical()
            .id_salt(("tls-rejections", cx.id))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for g in &groups {
                    // Every host marked Not an issue: the card goes.
                    if !g.hosts.is_empty()
                        && g.hosts.iter().all(|(h, _)| self.host_hidden(&cx, g, h))
                    {
                        continue;
                    }
                    let mut pass = Pass {
                        out: &mut *out,
                        action: &mut action,
                        waiting: &mut waiting,
                    };
                    let shown = ui
                        .scope(|ui| self.card(ui, &cx, g, now, &mut pass))
                        .response;
                    if ui.is_rect_visible(shown.rect) {
                        self.ask_facts(&cx, g, Instant::now(), out);
                    }
                    ui.add_space(6.0);
                }
            });
        self.groups = groups;
        if let Some(wait) = self.next_retry(Instant::now()) {
            ui.ctx().request_repaint_after(wait);
        }
        if waiting || self.settling {
            // "No new connection yet" comes by time alone, and so does
            // the end of an ended run's grace.
            ui.ctx().request_repaint_after(Duration::from_secs(1));
        }
        action
    }

    /// One group's card.
    fn card(
        &mut self,
        ui: &mut Ui,
        cx: &TlsContext<'_>,
        g: &RejectGroup,
        now: OffsetDateTime,
        pass: &mut Pass<'_>,
    ) {
        let p = crate::theme::palette_of(ui);
        // The outcome first: it may end a wait, which frees the button.
        let outcome = g
            .package
            .as_deref()
            .filter(|_| g.device == cx.id)
            .and_then(|pkg| self.outcome(cx, pkg, now));
        let available = self.unpin_availability(cx, g);
        let main = g
            .hosts
            .first()
            .map_or(ReasonLine::Reason(RejectReason::Unknown), |(h, _)| {
                self.reason(cx, g, h)
            });
        let error = g
            .package
            .as_ref()
            .and_then(|pkg| self.facts.get(pkg))
            .and_then(|f| f.error.clone());
        let key = group_key(g);
        let mut hosts_open = self.open_hosts.contains(&key);
        let mut clicked = Clicked::default();
        let mut acts = Vec::new();
        widgets::card(ui, |ui| {
            let narrow = ui.available_width() < NARROW;
            let row = ui.spacing().interact_size.y;
            // The title, and the actions on the right.
            ui.allocate_ui_with_layout(
                vec2(ui.available_width(), row),
                Layout::right_to_left(Align::Center),
                |ui| {
                    if !narrow {
                        actions(ui, g, &available, &mut clicked);
                    }
                    ui.allocate_ui_with_layout(
                        vec2(ui.available_width(), row),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            let title = match &g.package {
                                Some(pkg) => plain(pkg, NAME_CHARS),
                                None => APP_UNKNOWN.to_owned(),
                            };
                            cut_label(ui, RichText::new(title).strong());
                        },
                    );
                },
            );
            ui.horizontal_wrapped(|ui| {
                let total = g
                    .hosts
                    .iter()
                    .map(|(_, n)| *n as usize)
                    .sum::<usize>()
                    .max(g.flows.len());
                let capped = g.flows.len() >= MAX_GROUP_FLOWS && total == g.flows.len();
                muted(ui, rejections(total, capped));
                let last = super::timeline::time_of_day(g.last);
                muted(ui, format!("· last {}", last.get(..8).unwrap_or(&last)));
                if g.device != cx.id {
                    muted(ui, format!("· {}", plain(&g.device, 80)));
                }
            });
            ui.add_space(4.0);
            // The likely reason: the card's main line, and its MASVS tag.
            ui.add(Label::new(RichText::new(main.text()).color(p.text)).wrap());
            if let ReasonLine::Reason(r) = &main {
                tag_label(ui, masvs_for(MasvsSource::Reject(r)));
            }
            if let Some(e) = &error {
                cut_label(
                    ui,
                    RichText::new(format!("Couldn't check the app: {e}")).color(p.muted),
                );
            }
            ui.add_space(4.0);
            // Hosts marked Not an issue are left out (and out of the
            // counts) unless "Show suppressed" is on.
            let visible: Vec<&(String, u32)> = g
                .hosts
                .iter()
                .filter(|(h, _)| !self.host_hidden(cx, g, h))
                .collect();
            let shown = if hosts_open {
                visible.len()
            } else {
                HOSTS_SHOWN.min(visible.len())
            };
            for (host, count) in visible.iter().take(shown).map(|e| (&e.0, &e.1)) {
                ui.allocate_ui_with_layout(
                    vec2(ui.available_width(), row - 4.0),
                    Layout::right_to_left(Align::Center),
                    |ui| {
                        ui.label(RichText::new(format!("×{count}")).color(p.muted));
                        ui.allocate_ui_with_layout(
                            vec2(ui.available_width(), row - 4.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                cut_label(ui, RichText::new(plain(host, NAME_CHARS)).monospace());
                            },
                        );
                    },
                );
                let own = self.reason(cx, g, host);
                if own != main {
                    cut_label(
                        ui,
                        RichText::new(format!("↳ {}", own.text())).color(p.muted),
                    );
                }
                if let Some(key) = self.key_of(cx, g, host) {
                    let what = format!(
                        "{} · {} · {}",
                        plain(g.package.as_deref().unwrap_or(""), NAME_CHARS),
                        plain(host, NAME_CHARS),
                        own.text()
                    );
                    ui.horizontal_wrapped(|ui| {
                        suppress_control(ui, &self.suppress, &key, &what, &mut acts);
                    });
                }
            }
            if visible.len() > HOSTS_SHOWN {
                let label = if hosts_open {
                    "Fewer hosts".to_owned()
                } else {
                    format!("{} more hosts", visible.len() - HOSTS_SHOWN)
                };
                let hidden_differ = !hosts_open
                    && visible
                        .iter()
                        .skip(HOSTS_SHOWN)
                        .any(|(h, _)| self.reason(cx, g, h) != main);
                ui.horizontal_wrapped(|ui| {
                    if ui.link(label).clicked() {
                        hosts_open = !hosts_open;
                    }
                    if hidden_differ {
                        muted(ui, OTHER_REASONS);
                    }
                });
            }
            if narrow {
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| actions(ui, g, &available, &mut clicked));
            }
            match &available {
                Ok(_) => {}
                Err(Off::DownloadFrida) => {
                    if ui
                        .link(DOWNLOAD_FRIDA_FIRST)
                        .on_hover_text("Open the Frida tab to download it")
                        .clicked()
                    {
                        clicked.open_frida = true;
                    }
                }
                Err(Off::Because(why)) => {
                    ui.add(Label::new(RichText::new(why.as_str()).color(p.muted)).wrap());
                }
            }
            if let Some((o, run)) = &outcome {
                ui.add_space(2.0);
                ui.allocate_ui_with_layout(
                    vec2(ui.available_width(), row),
                    Layout::right_to_left(Align::Center),
                    |ui| {
                        if let Some(run) = run
                            && ui
                                .link(STOP_UNPINNING)
                                .on_hover_text("Stops the bypass")
                                .clicked()
                        {
                            clicked.stop = Some(*run);
                        }
                        ui.allocate_ui_with_layout(
                            vec2(ui.available_width(), row),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                widgets::status_dot(ui, o.color(&p));
                                cut_label(ui, RichText::new(o.text()).color(p.text));
                            },
                        );
                    },
                );
            }
        });
        if let Some((Outcome::Next(UnpinOutcome::Waiting), _)) = &outcome {
            *pass.waiting = true;
        }
        self.actions.extend(acts);
        if hosts_open {
            self.open_hosts.insert(key);
        } else {
            self.open_hosts.remove(&key);
        }
        if let Some(query) = clicked.show_flows {
            *pass.action = Some(TlsAction::ShowFlows(query));
        }
        if clicked.open_frida {
            *pass.action = Some(TlsAction::OpenFrida);
        }
        if let Some(package) = clicked.unpin {
            self.unpin(cx.id, &package, pass.out);
        }
        if let Some(run) = clicked.stop {
            pass.out.push(Command::Frida(FridaCommand::StopRun {
                device: cx.id.to_owned(),
                run,
            }));
        }
    }
}

/// What one pass of the view hands back to the tab.
struct Pass<'a> {
    out: &'a mut Vec<Command>,
    action: &'a mut Option<TlsAction>,
    waiting: &'a mut bool,
}

/// What a card's controls were clicked for.
#[derive(Debug, Default)]
struct Clicked {
    show_flows: Option<String>,
    unpin: Option<String>,
    stop: Option<RunId>,
    open_frida: bool,
}

/// A card's buttons: Unpin rightmost in a right-to-left row, after Show
/// flows in a wrapping one.
fn actions(ui: &mut Ui, g: &RejectGroup, available: &Result<&str, Off>, clicked: &mut Clicked) {
    let show = |ui: &mut Ui, clicked: &mut Clicked| {
        if ui
            .button(SHOW_FLOWS)
            .on_hover_text("Show these rejections in the Flows view")
            .clicked()
        {
            clicked.show_flows = Some(show_flows_query(g.package.as_deref(), &g.hosts));
        }
    };
    let unpin = |ui: &mut Ui, clicked: &mut Clicked| {
        let button = ui.add_enabled(available.is_ok(), egui::Button::new(UNPIN_BUTTON));
        match available {
            Ok(package) => {
                if button
                    .on_hover_text(
                        "Force-stops the app and starts it again with certificate pinning \
                         switched off (Frida)",
                    )
                    .clicked()
                {
                    clicked.unpin = Some((*package).to_owned());
                }
            }
            Err(Off::DownloadFrida) => {
                button.on_disabled_hover_text(DOWNLOAD_FRIDA_FIRST);
            }
            Err(Off::Because(why)) => {
                button.on_disabled_hover_text(why.as_str());
            }
        }
    };
    if ui.layout().prefer_right_to_left() {
        unpin(ui, clicked);
        show(ui, clicked);
    } else {
        show(ui, clicked);
        unpin(ui, clicked);
    }
}

/// Whether the reason needs the app's facts: the certificate is trusted
/// and nothing decided the reason without them.
fn needs_facts(base: &ReasonFacts, without: RejectReason) -> bool {
    matches!(base.cert, CertStatus::Trusted(_)) && without == RejectReason::Unknown
}

fn is_active(r: &RunView) -> bool {
    !matches!(r.state, FridaRunState::Ended(_))
}

#[cfg(test)]
mod tests {
    use super::super::certs::DeviceCertView;
    use super::super::table;
    use super::super::traffic::{TrafficMode, TrafficView};
    use super::*;
    use aemu_core::{
        CertCurrency, FlowId, FlowState, FlowStore, FridaAbi, NewFlow, Protocol, ServerHealth,
        StoreLimits, Transport, TrustStore,
    };
    use std::sync::Arc;

    const T0: i64 = 1_800_000_000;

    fn at(secs: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(T0 + secs).expect("time")
    }

    fn store(dir: &tempfile::TempDir) -> Arc<FlowStore> {
        Arc::new(FlowStore::new(
            dir.path().join("spill"),
            StoreLimits::default(),
        ))
    }

    fn flow(s: &FlowStore, conn: u64, method: &str, host: &str, secs: i64) -> FlowId {
        s.begin(
            NewFlow {
                started: at(secs),
                device: "d".into(),
                conn,
                method: method.into(),
                scheme: "https".into(),
                host: host.into(),
                path: if method == "CONNECT" { "" } else { "/x" }.into(),
                protocol: (method != "CONNECT").then_some(Protocol::Http1),
                transport: Transport::Tcp,
                origin: aemu_core::Origin::Device,
            },
            vec![],
        )
    }

    /// A TLS-rejected CONNECT of connection `conn` to `host`.
    fn rejected(s: &FlowStore, conn: u64, host: &str, secs: i64) {
        let id = flow(s, conn, "CONNECT", host, secs);
        s.finish(id, FlowState::TlsRejected);
    }

    /// A completed decrypted GET of connection `conn` to `host`.
    fn decrypted(s: &FlowStore, conn: u64, host: &str, secs: i64) {
        let id = flow(s, conn, "GET", host, secs);
        s.finish(id, FlowState::Complete);
    }

    fn frida(installed: bool, runs: Vec<RunView>) -> FridaView {
        FridaView {
            support: Ok(FridaAbi::Arm64),
            installed: installed.then(|| "17.32.1".to_owned()),
            on_device: installed,
            server: ServerHealth::Stopped,
            runs,
        }
    }

    fn unpin_run(id: u64, spawned: Option<i64>, ended: Option<i64>) -> RunView {
        RunView {
            run: RunId(id),
            package: "com.a".into(),
            kind: aemu_core::RunKind::Bypass(vec![aemu_core::BypassPart::Unpin]),
            started: at(5),
            spawned: spawned.map(at),
            ended: ended.map(at),
            state: if ended.is_some() {
                FridaRunState::Ended("The app closed".into())
            } else {
                FridaRunState::Running
            },
            ready_parts: vec![],
            hooked: vec![],
            missing: vec![],
            hits: 0,
            events: 0,
            dropped: 0,
            too_long: 0,
            errors: 0,
            output_lines: 0,
        }
    }

    /// A Traffic tab on `s` showing the TLS rejections view of a running
    /// Research device that trusts the certificate as a user CA, with
    /// Frida downloaded.
    fn tab(s: &Arc<FlowStore>) -> TrafficView {
        let mut v = TrafficView::default();
        v.set_source(Arc::clone(s), 1);
        v.pull(s, 1);
        v.running = true;
        v.api = 34;
        v.cert.set_status(DeviceCertView {
            status: CertStatus::Trusted(TrustStore::User),
            currency: CertCurrency::Current,
            identity: None,
            detail: None,
        });
        v.set_mode(TrafficMode::TlsRejections);
        v.tls.every = Duration::ZERO;
        v.tls.frida = Some(frida(true, vec![]));
        v
    }

    /// One store with com.a rejecting two hosts (connection 1).
    fn one_app(dir: &tempfile::TempDir) -> Arc<FlowStore> {
        let s = store(dir);
        rejected(&s, 1, "a1.test", 1);
        rejected(&s, 1, "a1.test", 2);
        rejected(&s, 1, "a2.test", 3);
        s.set_package_for_conn("d", 1, "com.a".into());
        s
    }

    type Drawn = Vec<(String, egui::Rect)>;

    fn pass(
        ctx: &egui::Context,
        v: &mut TrafficView,
        kind: DeviceKind,
        size: (f32, f32),
        events: Vec<egui::Event>,
    ) -> (Vec<Command>, Drawn) {
        let mut out = vec![];
        let mut pick = None;
        let input = table::testing::input(size, events);
        let mut output = ctx.run_ui(input, |ui| v.ui(ui, "d", kind, &mut pick, &mut out));
        output.textures_delta.clear();
        let texts = output
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Text(t) => {
                    Some((t.galley.text().to_string(), t.visual_bounding_rect()))
                }
                _ => None,
            })
            .collect();
        (out, texts)
    }

    /// Two passes (the first lays out); the commands of both and the
    /// texts of the second.
    fn draw(v: &mut TrafficView, kind: DeviceKind) -> (Vec<Command>, Vec<String>) {
        let ctx = egui::Context::default();
        let (mut out, _) = pass(&ctx, v, kind, (1400.0, 900.0), vec![]);
        let (more, texts) = pass(&ctx, v, kind, (1400.0, 900.0), vec![]);
        out.extend(more);
        (out, texts.into_iter().map(|t| t.0).collect())
    }

    /// Clicks the text `label`; the commands of every pass.
    fn click(v: &mut TrafficView, kind: DeviceKind, label: &str) -> Vec<Command> {
        let ctx = egui::Context::default();
        let size = (1400.0, 900.0);
        let (mut out, _) = pass(&ctx, v, kind, size, vec![]);
        let (more, texts) = pass(&ctx, v, kind, size, vec![]);
        out.extend(more);
        let at = texts
            .iter()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label} in {texts:?}"))
            .1
            .center();
        let [down, up] = table::testing::click_at(at);
        out.extend(pass(&ctx, v, kind, size, down).0);
        out.extend(pass(&ctx, v, kind, size, up).0);
        out
    }

    fn facts_asked(out: &[Command]) -> Vec<String> {
        out.iter()
            .filter_map(|c| match c {
                Command::Tool {
                    id,
                    cmd: ToolCommand::RejectionFacts { package },
                } if id == "d" => Some(package.clone()),
                _ => None,
            })
            .collect()
    }

    fn unpins(out: &[Command]) -> Vec<(String, String)> {
        out.iter()
            .filter_map(|c| match c {
                Command::Frida(FridaCommand::Unpin { device, package }) => {
                    Some((device.clone(), package.clone()))
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn view_lists_groups_with_reason() {
        let dir = tempfile::tempdir().expect("dir");
        let s = one_app(&dir);
        // Connection 2 has no app: its group is the host's.
        rejected(&s, 2, "x.test", 4);
        let mut v = tab(&s);
        v.pull(&s, 1);
        let (out, texts) = draw(&mut v, DeviceKind::Research);
        assert_eq!(facts_asked(&out), ["com.a"]);
        assert!(texts.iter().any(|t| t == CHECKING_APP), "{texts:?}");
        v.tls.facts_answered(
            "com.a",
            vec![
                ("a1.test".into(), true, true),
                ("a2.test".into(), true, true),
            ],
        );
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        for want in [
            "com.a",
            APP_UNKNOWN,
            "a1.test",
            "a2.test",
            "x.test",
            RejectReason::Pinning { config_pins: true }.text(),
            RejectReason::Unknown.text(),
            "3 rejections",
            SHOW_FLOWS,
            UNPIN_BUTTON,
        ] {
            assert!(texts.iter().any(|t| t == want), "{want}: {texts:?}");
        }
        // The counts of each host.
        assert!(texts.iter().any(|t| t == "×2"), "{texts:?}");
    }

    #[test]
    fn unpin_disabled_on_play_store_with_reason() {
        let dir = tempfile::tempdir().expect("dir");
        let s = one_app(&dir);
        let mut v = tab(&s);
        let (_, texts) = draw(&mut v, DeviceKind::PlayStore);
        assert!(texts.iter().any(|t| t == NEEDS_RESEARCH), "{texts:?}");
        let out = click(&mut v, DeviceKind::PlayStore, UNPIN_BUTTON);
        assert!(unpins(&out).is_empty(), "{out:?}");
    }

    #[test]
    fn unpin_disabled_without_frida_links_to_tab() {
        let dir = tempfile::tempdir().expect("dir");
        let s = one_app(&dir);
        let mut v = tab(&s);
        v.tls.frida = Some(frida(false, vec![]));
        let out = click(&mut v, DeviceKind::Research, UNPIN_BUTTON);
        assert!(unpins(&out).is_empty(), "{out:?}");
        // The reason is a link to the Frida tab.
        click(&mut v, DeviceKind::Research, DOWNLOAD_FRIDA_FIRST);
        assert!(v.take_open_frida());
        assert!(!v.take_open_frida(), "once");
        // A saved session (or a stopped device) can't unpin.
        v.tls.frida = Some(frida(true, vec![]));
        v.running = false;
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        assert!(texts.iter().any(|t| t == OPEN_LIVE_DEVICE), "{texts:?}");
    }

    #[test]
    fn unknown_app_cant_be_unpinned() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        rejected(&s, 2, "x.test", 4);
        let mut v = tab(&s);
        let (out, texts) = draw(&mut v, DeviceKind::Research);
        assert!(texts.iter().any(|t| t == APP_NOT_KNOWN), "{texts:?}");
        assert!(facts_asked(&out).is_empty(), "{out:?}");
    }

    #[test]
    fn shared_uid_card_is_not_unpinned_or_asked_about() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        rejected(&s, 1, "a1.test", 1);
        s.set_package_for_conn("d", 1, "shared uid: com.a, com.b".into());
        let mut v = tab(&s);
        let (out, texts) = draw(&mut v, DeviceKind::Research);
        assert!(texts.iter().any(|t| t == SHARED_UID), "{texts:?}");
        assert!(facts_asked(&out).is_empty(), "{out:?}");
    }

    #[test]
    fn unpin_click_sends_command_and_shows_waiting() {
        let dir = tempfile::tempdir().expect("dir");
        let s = one_app(&dir);
        let mut v = tab(&s);
        let out = click(&mut v, DeviceKind::Research, UNPIN_BUTTON);
        assert_eq!(unpins(&out), [("d".to_owned(), "com.a".to_owned())]);
        let (out, texts) = draw(&mut v, DeviceKind::Research);
        assert!(
            texts
                .iter()
                .any(|t| t == UnpinOutcome::Waiting.text().as_str()),
            "{texts:?}"
        );
        assert!(unpins(&out).is_empty(), "one click, one command");
    }

    #[test]
    fn waiting_until_spawned() {
        let dir = tempfile::tempdir().expect("dir");
        let s = one_app(&dir);
        let mut v = tab(&s);
        click(&mut v, DeviceKind::Research, UNPIN_BUTTON);
        // The run is listed, not spawned yet; a rejection meanwhile (the
        // old process) never counts.
        v.tls.frida = Some(frida(true, vec![unpin_run(7, None, None)]));
        rejected(&s, 1, "a1.test", 20);
        v.pull(&s, 1);
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        assert!(
            texts
                .iter()
                .any(|t| t == UnpinOutcome::Waiting.text().as_str()),
            "{texts:?}"
        );
        assert!(texts.iter().any(|t| t == STOP_UNPINNING), "{texts:?}");
    }

    #[test]
    fn outcome_updates_to_works_when_a_flow_completes() {
        let dir = tempfile::tempdir().expect("dir");
        let s = one_app(&dir);
        let mut v = tab(&s);
        click(&mut v, DeviceKind::Research, UNPIN_BUTTON);
        v.tls.frida = Some(frida(true, vec![unpin_run(7, Some(10), None)]));
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        assert!(
            texts
                .iter()
                .any(|t| t == UnpinOutcome::Waiting.text().as_str()),
            "{texts:?}"
        );
        decrypted(&s, 1, "a1.test", 20);
        v.pull(&s, 1);
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        let works = UnpinOutcome::Works("a1.test".into()).text();
        assert!(texts.contains(&works), "{texts:?}");
        // Stop unpinning sends StopRun for that run.
        let out = click(&mut v, DeviceKind::Research, STOP_UNPINNING);
        assert!(
            out.iter().any(|c| matches!(
                c,
                Command::Frida(FridaCommand::StopRun { device, run }) if device == "d" && *run == RunId(7)
            )),
            "{out:?}"
        );
    }

    #[test]
    fn outcome_frozen_after_run_end() {
        let dir = tempfile::tempdir().expect("dir");
        let s = one_app(&dir);
        let mut v = tab(&s);
        click(&mut v, DeviceKind::Research, UNPIN_BUTTON);
        v.tls.frida = Some(frida(true, vec![unpin_run(7, Some(10), Some(30))]));
        // After the end: the app reopened without the bypass.
        rejected(&s, 1, "a1.test", 40);
        v.pull(&s, 1);
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        let closed = UnpinOutcome::AppClosed.text();
        assert!(texts.contains(&closed), "{texts:?}");
        assert!(!texts.iter().any(|t| t == STOP_UNPINNING), "{texts:?}");
        // Later flows, or the run leaving the view, change nothing.
        decrypted(&s, 1, "a1.test", 50);
        v.pull(&s, 1);
        v.tls.frida = Some(frida(true, vec![]));
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        assert!(texts.contains(&closed), "{texts:?}");
    }

    #[test]
    fn late_attributed_flow_still_decides_outcome() {
        let dir = tempfile::tempdir().expect("dir");
        let s = one_app(&dir);
        let mut v = tab(&s);
        click(&mut v, DeviceKind::Research, UNPIN_BUTTON);
        // The app's connection 2 was rejected at 25 s; the run ended at
        // 30 s, before the connection's app was known.
        rejected(&s, 2, "late.test", 25);
        v.pull(&s, 1);
        v.tls.frida = Some(frida(true, vec![unpin_run(7, Some(10), Some(30))]));
        v.tls.clock = Some(at(31));
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        assert!(texts.contains(&UnpinOutcome::AppClosed.text()), "{texts:?}");
        // Within the grace the app is attributed: that flow decides.
        s.set_package_for_conn("d", 2, "com.a".into());
        v.pull(&s, 1);
        v.tls.clock = Some(at(33));
        let still = UnpinOutcome::StillRejected("late.test".into()).text();
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        assert!(texts.contains(&still), "{texts:?}");
        // And stays once the grace is over.
        v.tls.clock = Some(at(40));
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        assert!(texts.contains(&still), "{texts:?}");
    }

    #[test]
    fn outcome_freezes_after_grace() {
        let dir = tempfile::tempdir().expect("dir");
        let s = one_app(&dir);
        let mut v = tab(&s);
        click(&mut v, DeviceKind::Research, UNPIN_BUTTON);
        rejected(&s, 2, "late.test", 25);
        v.pull(&s, 1);
        v.tls.frida = Some(frida(true, vec![unpin_run(7, Some(10), Some(30))]));
        // 5 s after the end: frozen as it is.
        v.tls.clock = Some(at(35));
        let closed = UnpinOutcome::AppClosed.text();
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        assert!(texts.contains(&closed), "{texts:?}");
        // An attribution after the grace changes nothing.
        s.set_package_for_conn("d", 2, "com.a".into());
        v.pull(&s, 1);
        v.tls.clock = Some(at(36));
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        assert!(texts.contains(&closed), "{texts:?}");
    }

    fn waiting(texts: &[String]) -> bool {
        texts
            .iter()
            .any(|t| t == UnpinOutcome::Waiting.text().as_str())
    }

    #[test]
    fn refused_unpin_clears_waiting() {
        let dir = tempfile::tempdir().expect("dir");
        let s = one_app(&dir);
        let mut v = tab(&s);
        click(&mut v, DeviceKind::Research, UNPIN_BUTTON);
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        assert!(waiting(&texts), "{texts:?}");
        // Pending: no second click.
        assert!(unpins(&click(&mut v, DeviceKind::Research, UNPIN_BUTTON)).is_empty());
        // Another app's refusal (say, the Frida tab's) isn't this one's.
        v.tls.unpin_failed(
            "com.other",
            &UserError {
                title: "Another app's refusal".into(),
                next_step: String::new(),
                details: String::new(),
            },
        );
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        assert!(waiting(&texts), "{texts:?}");
        // The core refused it, naming the app, before any run.
        v.tls.unpin_failed(
            "com.a",
            &UserError {
                title: "The app isn't installed\u{1b}".into(),
                next_step: String::new(),
                details: String::new(),
            },
        );
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        assert!(!waiting(&texts), "{texts:?}");
        assert!(
            texts.iter().any(
                |t| t.starts_with("Unpinning didn't start: The app isn't installed")
                    && !t.contains('\u{1b}')
            ),
            "{texts:?}"
        );
        // The button works again.
        let out = click(&mut v, DeviceKind::Research, UNPIN_BUTTON);
        assert_eq!(unpins(&out), [("d".to_owned(), "com.a".to_owned())]);
        // An error once a run is listed is that run's business.
        v.tls.frida = Some(frida(true, vec![unpin_run(9, Some(10), None)]));
        draw(&mut v, DeviceKind::Research);
        v.tls.unpin_failed(
            "com.a",
            &UserError {
                title: "Something else".into(),
                next_step: String::new(),
                details: String::new(),
            },
        );
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        assert!(waiting(&texts), "{texts:?}");
    }

    #[test]
    fn no_run_within_10s_clears_waiting() {
        assert_eq!(START_TIMEOUT, Duration::from_secs(10));
        let dir = tempfile::tempdir().expect("dir");
        let s = one_app(&dir);
        let mut v = tab(&s);
        click(&mut v, DeviceKind::Research, UNPIN_BUTTON);
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        assert!(waiting(&texts), "within 10 s: {texts:?}");
        v.tls.start_timeout = Duration::ZERO;
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        assert!(!waiting(&texts), "{texts:?}");
        assert!(
            texts
                .iter()
                .any(|t| t == "Unpinning didn't start: no response"),
            "{texts:?}"
        );
        // A run that shows up late changes nothing; the button works.
        v.tls.frida = Some(frida(true, vec![unpin_run(7, Some(10), None)]));
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        assert!(
            texts
                .iter()
                .any(|t| t == "Unpinning didn't start: no response")
        );
        v.tls.frida = Some(frida(true, vec![]));
        let out = click(&mut v, DeviceKind::Research, UNPIN_BUTTON);
        assert_eq!(unpins(&out).len(), 1);
    }

    #[test]
    fn device_stop_freezes_outcome() {
        let dir = tempfile::tempdir().expect("dir");
        let s = one_app(&dir);
        let mut v = tab(&s);
        click(&mut v, DeviceKind::Research, UNPIN_BUTTON);
        v.tls.frida = Some(frida(true, vec![unpin_run(7, Some(10), None)]));
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        assert!(waiting(&texts), "{texts:?}");
        // The device stops: the Frida view goes.
        v.tls.frida = None;
        v.running = false;
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        assert!(!waiting(&texts), "{texts:?}");
        assert!(texts.iter().any(|t| t == DEVICE_STOPPED), "{texts:?}");
        assert!(!texts.iter().any(|t| t == STOP_UNPINNING), "{texts:?}");
        // It boots again: the line stays.
        v.running = true;
        v.tls.frida = Some(frida(true, vec![]));
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        assert!(texts.iter().any(|t| t == DEVICE_STOPPED), "{texts:?}");
        // A run that leaves the view before it ends: the app closed.
        click(&mut v, DeviceKind::Research, UNPIN_BUTTON);
        v.tls.frida = Some(frida(true, vec![unpin_run(8, Some(10), None)]));
        draw(&mut v, DeviceKind::Research);
        v.tls.frida = Some(frida(true, vec![]));
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        let closed = UnpinOutcome::AppClosed.text();
        assert!(texts.contains(&closed), "{texts:?}");
        assert!(!waiting(&texts), "{texts:?}");
    }

    #[test]
    fn facts_failure_retried_after_device_restart() {
        let dir = tempfile::tempdir().expect("dir");
        let s = one_app(&dir);
        let mut v = tab(&s);
        assert_eq!(
            facts_asked(&draw(&mut v, DeviceKind::Research).0),
            ["com.a"]
        );
        v.tls.facts_failed(
            "com.a",
            &UserError {
                title: "The device stopped".into(),
                next_step: String::new(),
                details: String::new(),
            },
        );
        v.running = false;
        assert!(facts_asked(&draw(&mut v, DeviceKind::Research).0).is_empty());
        v.running = true;
        assert_eq!(
            facts_asked(&draw(&mut v, DeviceKind::Research).0),
            ["com.a"]
        );
    }

    #[test]
    fn tls_facts_retry_after_busy() {
        let dir = tempfile::tempdir().expect("dir");
        let s = one_app(&dir);
        let mut v = tab(&s);
        v.tls.facts_retry = Duration::from_millis(100);
        assert_eq!(
            facts_asked(&draw(&mut v, DeviceKind::Research).0),
            ["com.a"]
        );
        v.tls.facts_failed(
            "com.a",
            &UserError {
                title: "An analysis is still finishing".into(),
                next_step: String::new(),
                details: String::new(),
            },
        );
        // Not at once...
        assert!(facts_asked(&draw(&mut v, DeviceKind::Research).0).is_empty());
        // ...but once the wait has passed, and only one at a time.
        std::thread::sleep(Duration::from_millis(150));
        assert_eq!(
            facts_asked(&draw(&mut v, DeviceKind::Research).0),
            ["com.a"]
        );
        assert!(facts_asked(&draw(&mut v, DeviceKind::Research).0).is_empty());
        v.tls
            .facts_answered("com.a", vec![("a.test".into(), true, false)]);
        assert!(v.tls.facts_error("com.a").is_none());
    }

    #[test]
    fn hidden_hosts_with_other_reasons_are_said() {
        let dir = tempfile::tempdir().expect("dir");
        let s = one_app(&dir);
        rejected(&s, 1, "a3.test", 4);
        rejected(&s, 1, "a4.test", 5);
        let mut v = tab(&s);
        v.pull(&s, 1);
        draw(&mut v, DeviceKind::Research);
        v.tls.facts_answered(
            "com.a",
            vec![
                ("a1.test".into(), true, true),
                ("a2.test".into(), true, true),
                ("a3.test".into(), true, true),
                ("a4.test".into(), false, false),
            ],
        );
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        assert!(texts.iter().any(|t| t == OTHER_REASONS), "{texts:?}");
    }

    #[test]
    fn another_devices_card_says_open_a_live_device() {
        let g = RejectGroup {
            device: "e".into(),
            package: Some("com.a".into()),
            hosts: vec![("a1.test".into(), 1)],
            first: at(1),
            last: at(1),
            flows: vec![],
        };
        let cx = TlsContext {
            id: "d",
            kind: DeviceKind::PlayStore,
            live: true,
            api: 34,
            cert: None,
            rows: &[],
            version: 0,
            store_epoch: 1,
            all_devices: true,
        };
        let v = TlsRejectView::default();
        assert_eq!(
            v.unpin_availability(&cx, &g),
            Err(Off::Because(OPEN_LIVE_DEVICE.into()))
        );
    }

    #[test]
    fn a_capped_count_says_so() {
        assert_eq!(rejections(3, false), "3 rejections");
        assert_eq!(rejections(1, false), "1 rejection");
        assert_eq!(rejections(1000, true), "1000+ rejections");
    }

    #[test]
    fn show_flows_sets_the_filter() {
        let dir = tempfile::tempdir().expect("dir");
        let s = one_app(&dir);
        let mut v = tab(&s);
        click(&mut v, DeviceKind::Research, SHOW_FLOWS);
        assert_eq!(v.mode(), TrafficMode::Flows);
        assert_eq!(v.query_text(), "is:tls-rejected package:=com.a");
        assert_eq!(v.visible("d").len(), 3);
        // An unknown app's group filters by its host.
        assert_eq!(
            show_flows_query(None, &[("x.test".into(), 1)]),
            "is:tls-rejected host:x.test"
        );
    }

    #[test]
    fn facts_requested_once_per_package() {
        let dir = tempfile::tempdir().expect("dir");
        let s = one_app(&dir);
        let mut v = tab(&s);
        let mut asked = vec![];
        for _ in 0..4 {
            asked.extend(facts_asked(&draw(&mut v, DeviceKind::Research).0));
        }
        assert_eq!(asked, ["com.a"]);
        // Answered: nothing more while no new host shows up.
        v.tls.facts_answered(
            "com.a",
            vec![
                ("a1.test".into(), true, false),
                ("a2.test".into(), true, false),
            ],
        );
        rejected(&s, 1, "a1.test", 9);
        v.pull(&s, 1);
        assert!(facts_asked(&draw(&mut v, DeviceKind::Research).0).is_empty());
        // A decided reason needs no facts: a device without the CA.
        let s2 = one_app(&tempfile::tempdir().expect("dir"));
        let mut w = tab(&s2);
        w.cert.set_status(DeviceCertView {
            status: CertStatus::NotTrusted,
            currency: CertCurrency::Current,
            identity: None,
            detail: None,
        });
        let (out, texts) = draw(&mut w, DeviceKind::Research);
        assert!(facts_asked(&out).is_empty(), "{out:?}");
        assert!(
            texts
                .iter()
                .any(|t| t == RejectReason::CaNotInstalled.text()),
            "{texts:?}"
        );
    }

    #[test]
    fn new_host_requests_facts_again() {
        let dir = tempfile::tempdir().expect("dir");
        let s = one_app(&dir);
        let mut v = tab(&s);
        assert_eq!(
            facts_asked(&draw(&mut v, DeviceKind::Research).0),
            ["com.a"]
        );
        v.tls.facts_answered(
            "com.a",
            vec![
                ("a1.test".into(), true, false),
                ("a2.test".into(), true, false),
            ],
        );
        rejected(&s, 1, "new.test", 9);
        v.pull(&s, 1);
        assert_eq!(
            facts_asked(&draw(&mut v, DeviceKind::Research).0),
            ["com.a"]
        );
        assert!(facts_asked(&draw(&mut v, DeviceKind::Research).0).is_empty());
    }

    #[test]
    fn facts_failure_shows_unknown_reason() {
        let dir = tempfile::tempdir().expect("dir");
        let s = one_app(&dir);
        let mut v = tab(&s);
        draw(&mut v, DeviceKind::Research);
        v.tls.facts_failed(
            "com.a",
            &UserError {
                title: "Couldn't pull the app\u{1b}[31m\u{202e}".into(),
                next_step: String::new(),
                details: String::new(),
            },
        );
        let (out, texts) = draw(&mut v, DeviceKind::Research);
        assert!(facts_asked(&out).is_empty(), "not asked again: {out:?}");
        assert!(
            texts.iter().any(|t| t == RejectReason::Unknown.text()),
            "{texts:?}"
        );
        let error = texts
            .iter()
            .find(|t| t.contains("Couldn't pull the app"))
            .unwrap_or_else(|| panic!("{texts:?}"));
        assert!(
            !error.contains('\u{1b}') && !error.contains('\u{202e}'),
            "{error:?}"
        );
    }

    #[test]
    fn long_host_does_not_break_the_card() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let host = format!("{}.test", "h".repeat(400));
        let package = format!("com.{}", "p".repeat(200));
        rejected(&s, 1, &host, 1);
        s.set_package_for_conn("d", 1, package);
        let mut v = tab(&s);
        let ctx = egui::Context::default();
        for width in [1400.0, 420.0] {
            pass(&ctx, &mut v, DeviceKind::Research, (width, 900.0), vec![]);
            let (_, texts) = pass(&ctx, &mut v, DeviceKind::Research, (width, 900.0), vec![]);
            for (t, r) in &texts {
                assert!(r.right() <= width + 0.5, "{width}: {t:?} at {r:?}");
            }
            for label in [SHOW_FLOWS, UNPIN_BUTTON] {
                assert!(texts.iter().any(|(t, _)| t == label), "{width}: {label}");
            }
            assert!(
                texts
                    .iter()
                    .any(|(t, _)| t.starts_with("hhh") && t.ends_with('…')),
                "{width}: {texts:?}"
            );
        }
    }

    #[test]
    fn groups_built_only_when_rows_change() {
        let dir = tempfile::tempdir().expect("dir");
        let s = one_app(&dir);
        let mut v = tab(&s);
        v.tls.every = REBUILD_EVERY;
        draw(&mut v, DeviceKind::Research);
        let built = v.tls.built;
        assert!(built.is_some());
        draw(&mut v, DeviceKind::Research);
        assert_eq!(v.tls.built, built, "same rows: no new build");
    }

    /// The texts of three passes of App analysis's sections for `view`.
    fn report_texts(view: &mut super::super::app_report::ReportView) -> Vec<String> {
        let ctx = egui::Context::default();
        let mut texts = vec![];
        for _ in 0..3 {
            let mut out = vec![];
            let input = table::testing::input((900.0, 1400.0), vec![]);
            let mut o = ctx.run_ui(input, |ui| {
                super::super::app_report::show_report_sections(ui, view, &mut out);
            });
            o.textures_delta.clear();
            texts = o
                .shapes
                .iter()
                .filter_map(|c| match &c.shape {
                    egui::Shape::Text(t) => Some(t.galley.text().to_string()),
                    _ => None,
                })
                .collect();
        }
        texts
    }

    /// M7 T22: each view shows its items' MASVS category and MASTG tests,
    /// and, with no workspace open, why "Not an issue…" is off as text.
    #[test]
    fn tags_shown_in_findings_app_analysis_tls_rejections() {
        use super::super::assessment::{SuppressCtx, tag_text};
        use aemu_core::{
            Finding, FindingKind, FindingsSnapshot, MasvsSource, NO_WORKSPACE, NOTE_DEBUGGABLE,
            Note, NoteLevel, Where, masvs_for,
        };
        let no_ws = |t: &[String]| t.iter().any(|s| s == NO_WORKSPACE);

        // TLS rejections: the group's reason with its tag.
        let dir = tempfile::tempdir().expect("dir");
        let s = one_app(&dir);
        let mut v = tab(&s);
        v.pull(&s, 1);
        draw(&mut v, DeviceKind::Research);
        v.tls.facts_answered(
            "com.a",
            vec![
                ("a1.test".into(), true, true),
                ("a2.test".into(), true, true),
            ],
        );
        let (_, all) = draw(&mut v, DeviceKind::Research);
        assert!(
            all.iter().any(|t| t.starts_with("MASVS-NETWORK")),
            "{all:?}"
        );
        assert!(no_ws(&all), "{all:?}");

        // Findings: each kind's tag.
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let f = flow(&s, 1, "GET", "api.test", 1);
        s.finish(f, FlowState::Complete);
        let mut v = tab(&s);
        v.set_findings(Arc::new(FindingsSnapshot {
            epoch: 1,
            version: 1,
            by_flow: [(
                f,
                vec![Finding {
                    kind: FindingKind::TokenInUrl,
                    side: aemu_core::Side::Request,
                    at: Where::Query("token".into()),
                    rule: "token-in-url",
                }],
            )]
            .into_iter()
            .collect(),
            tech: std::collections::HashMap::new(),
            pending: 0,
        }));
        v.set_mode(TrafficMode::Findings);
        let (_, texts) = draw(&mut v, DeviceKind::Research);
        let want = tag_text(masvs_for(MasvsSource::Finding(FindingKind::TokenInUrl)));
        assert!(want.starts_with("MASVS-"), "{want}");
        assert!(texts.contains(&want), "{want}: {texts:?}");
        assert!(no_ws(&texts), "{texts:?}");
        // Its report items are the finding (one per flow and kind).
        assert_eq!(v.report_items("d", DeviceKind::Research).len(), 1);

        // App analysis: each note's tag, and the unprotected components'.
        let mut report = super::super::app_report::tests::report();
        report.notes = vec![Note {
            level: NoteLevel::Warn,
            text: NOTE_DEBUGGABLE.into(),
        }];
        let mut view = super::super::app_report::ReportView::for_app("d", "com.example.app");
        view.default_open = true;
        view.state = super::super::app_report::ReportState::Loaded(Arc::new(report));
        let texts = report_texts(&mut view);
        let want = tag_text(masvs_for(MasvsSource::Note(NOTE_DEBUGGABLE)));
        assert!(want.starts_with("MASVS-"), "{want}");
        assert!(texts.contains(&want), "{want}: {texts:?}");
        assert!(no_ws(&texts), "{texts:?}");
        // With a workspace, no reason: "Not an issue…" is on.
        view.suppress = SuppressCtx {
            workspace: Some("0123456789abcdef".into()),
            ..SuppressCtx::default()
        };
        let texts = report_texts(&mut view);
        assert!(!no_ws(&texts), "{texts:?}");
        assert!(
            texts
                .iter()
                .any(|t| t == super::super::assessment::NOT_AN_ISSUE)
        );
    }

    /// Fix round 1: the report asks for the facts of every group (the TLS
    /// view never drawn), takes the real reasons once answered, and a
    /// suppression of the real reason hides its host; a group still
    /// unanswered is "reason not yet known", never a confirmed Unknown.
    #[test]
    fn report_asks_every_group_for_facts_and_keeps_suppressions() {
        use super::super::assessment::SuppressCtx;
        use aemu_core::{
            Masvs, REASON_NOT_KNOWN, ReportInput, SuppressKey, Suppression, assessment_report,
        };
        let dir = tempfile::tempdir().expect("dir");
        let s = one_app(&dir);
        let pinned = SuppressKey::reject(
            "com.a",
            "a1.test",
            &RejectReason::Pinning { config_pins: true },
        );
        let list = vec![Suppression {
            key: pinned.clone(),
            reason: "Pinning is wanted".into(),
            at: at(0),
        }];
        let cx = SuppressCtx {
            workspace: Some("0123456789abcdef".into()),
            list: Arc::new(list.clone()),
            show: false,
        };
        let report = |items| ReportInput {
            workspace: "W".into(),
            range: None,
            saved: at(0),
            devices: vec![],
            apps: vec![],
            analysed: vec![],
            items,
            suppressions: list.clone(),
            notes: String::new(),
            app_version: "1".into(),
            lab: None,
        };

        // Answered: the real reasons, the suppression hides a1.test.
        let mut v = tab(&s);
        v.set_suppress(&cx);
        let mut out = vec![];
        v.ask_report_facts("d", DeviceKind::Research, &mut out);
        assert_eq!(facts_asked(&out), ["com.a"], "never drawn, still asked");
        assert_eq!(v.report_facts_pending("d", DeviceKind::Research), 1);
        v.tls.facts_answered(
            "com.a",
            vec![
                ("a1.test".into(), true, true),
                ("a2.test".into(), true, true),
            ],
        );
        assert_eq!(v.report_facts_pending("d", DeviceKind::Research), 0);
        let items = v.report_items("d", DeviceKind::Research);
        assert_eq!(items.len(), 2, "{items:?}");
        assert!(items.iter().all(|i| i.what != REASON_NOT_KNOWN));
        assert!(items.iter().all(|i| i.row.category == Masvs::Network));
        assert!(items.iter().any(|i| i.key.as_ref() == Some(&pinned)));
        let md = assessment_report(&report(items), &[]);
        assert!(md.contains("hides 1 item here"), "{md}");
        assert!(!md.contains("a1.test (com.a)"), "hidden: {md}");

        // Unanswered at the limit: said as not yet known, the saved
        // suppression still hides its host.
        let mut v = tab(&s);
        v.set_suppress(&cx);
        v.ask_report_facts("d", DeviceKind::Research, &mut vec![]);
        let items = v.report_items("d", DeviceKind::Research);
        assert!(
            items.iter().all(|i| i.what == REASON_NOT_KNOWN),
            "{items:?}"
        );
        assert!(items.iter().all(|i| i.row.category == Masvs::Info));
        assert!(items.iter().any(|i| i.key.as_ref() == Some(&pinned)));
        let md = assessment_report(&report(items), &[]);
        assert!(md.contains("hides 1 item here"), "{md}");
        assert!(!md.contains("## MASVS-NETWORK"), "{md}");
        assert!(md.contains("a2.test"), "{md}");
    }
}
