//! The Frida tab's Classes view (F8, D8.1, D8.2, D8.6): "List classes"
//! runs a short listing of an app's loaded classes under a prefix (the
//! package by default, editable); the listing is pulled from the core's
//! memory-only store after `InspectUpdate::Classes` and shown filtered,
//! with a "New" badge on classes new since the app's last listing and its
//! "Partial: …" lines. Each overload is its own row, ticked on its own;
//! "All overloads" ticks every row of one method; at most
//! [`MAX_WATCHED`] rows are ticked. "Watch ticked methods" starts a watch
//! of them ([`super::watch`] shows its calls).
//!
//! Every run asks for consent first, with the core's `consent_text`, and
//! has no "don't ask again": a consent is used once. Class and method
//! names are the device's: plain text, cut, never markup. Nothing here is
//! saved or put in `ui_state`; `Debug` shows counts only.

use super::scripts::CANCEL_LABEL;
use super::traces::plain;
use super::watch::InspectSource;
use crate::model::Availability;
use crate::widgets::{self, muted, primary_button};
use aemu_core::{
    ClassListing, Command, ConsentFacts, FridaCommand, Inspect, MAX_WATCHED, RunKind,
    TO_STRING_NOTE, consent_text, default_class_prefix,
};
use egui::{Id, Label, Modal, RichText, ScrollArea, Ui};

pub const LIST_LABEL: &str = "List classes";
pub const WATCH_LABEL: &str = "Watch ticked methods";
pub const ALL_OVERLOADS_LABEL: &str = "All overloads";
/// The badge of a class new since the app's last listing.
pub const NEW_BADGE: &str = "New";
/// The consent dialog's run button (the risky choice, not the accent one).
pub const CONSENT_RUN: &str = "Run as root";
/// Why a tick is refused.
pub const TICK_LIMIT: &str = "At most 64 methods per watch. Untick one first.";
const NO_TICKS: &str = "Tick at least one method";
const LIST_FIRST: &str = "List this app's classes first";
/// The watch's spawn or attach choice (the M6 choice, its own words so
/// they don't read as Trace's).
pub const SPAWN_LABEL: &str = "Restart the app watched";
pub const ATTACH_LABEL: &str = "Watch it as it runs";
const TO_STRING_LABEL: &str = "Use toString() on other objects";
/// Most characters of a class name, a signature or a partial line.
const NAME_CHARS: usize = 300;
/// The prefix field's longest text.
const PREFIX_CHARS: usize = 255;

/// What the view's actions need from the tab.
pub struct InspectContext<'a> {
    /// The device window's id.
    pub device: &'a str,
    /// The app the actions are for.
    pub package: Option<&'a str>,
    /// Whether "List classes" can run, or why not.
    pub list: Availability,
    /// Whether a watch can start in the app (before the ticks), or why not.
    pub watch: Availability,
}

/// A run waiting for the user's consent.
#[derive(Clone, PartialEq, Eq)]
pub enum Consent {
    List {
        package: String,
        prefix: String,
    },
    Watch {
        package: String,
        methods: Vec<String>,
        spawn: bool,
        backtraces: bool,
        to_string: bool,
    },
}

impl Consent {
    fn kind(&self) -> RunKind {
        match self {
            Consent::List { .. } => RunKind::Inspect(Inspect::Classes),
            Consent::Watch { methods, .. } => RunKind::Watch {
                methods: methods.clone(),
                also: vec![],
            },
        }
    }

    fn package(&self) -> &str {
        match self {
            Consent::List { package, .. } | Consent::Watch { package, .. } => package,
        }
    }
}

impl std::fmt::Debug for Consent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Consent::List { .. } => f.write_str("Consent::List"),
            Consent::Watch { methods, .. } => f
                .debug_struct("Consent::Watch")
                .field("methods", &methods.len())
                .finish(),
        }
    }
}

/// One row of the shown listing.
#[derive(Clone, Copy)]
enum Row {
    Class(usize),
    /// Class, overload; the count of the method's overloads on its first
    /// row (for "All overloads"), else 0.
    Overload(usize, usize, usize),
}

/// The method name of an overload key (`La/B;->m(I)V` → `m`).
fn method_name(key: &str) -> &str {
    key.split_once("->")
        .and_then(|(_, rest)| rest.split_once('('))
        .map_or(key, |(name, _)| name)
}

/// The Classes view of one device window.
pub struct ClassesView {
    /// The prefix typed for the next listing, and the app it was made for.
    pub prefix: String,
    prefix_for: Option<String>,
    /// The filter over the shown listing (names, case-blind).
    pub filter: String,
    /// The app and its last listing, as pulled.
    listing: Option<(String, ClassListing)>,
    /// A listing of this app is ready to pull.
    pending: Option<String>,
    /// The rows the filter leaves, and the filter they were made with.
    rows: Vec<Row>,
    rows_filter: Option<String>,
    /// The ticked overload keys of the listed app, in the order ticked.
    ticked: Vec<String>,
    refusal: Option<&'static str>,
    consent: Option<Consent>,
    /// Watch by starting the app (true) or by attaching to it.
    pub spawn: bool,
    pub backtraces: bool,
    /// Off by default (D8.4).
    pub to_string: bool,
}

impl Default for ClassesView {
    fn default() -> Self {
        ClassesView {
            prefix: String::new(),
            prefix_for: None,
            filter: String::new(),
            listing: None,
            pending: None,
            rows: Vec::new(),
            rows_filter: None,
            ticked: Vec::new(),
            refusal: None,
            consent: None,
            spawn: true,
            backtraces: false,
            to_string: false,
        }
    }
}

impl std::fmt::Debug for ClassesView {
    /// Counts only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClassesView")
            .field("listing", &self.listing.as_ref().map(|(_, l)| l))
            .field("ticked", &self.ticked.len())
            .field("consent", &self.consent)
            .finish()
    }
}

impl ClassesView {
    /// A listing of `package` is complete: pulled at the next
    /// [`ClassesView::pull`].
    pub fn listing_ready(&mut self, package: &str) {
        self.pending = Some(package.to_owned());
    }

    /// Pulls a ready listing. Ticks of another app go; ticks of this one
    /// stay where the new listing still has them.
    pub fn pull(&mut self, device: &str, src: &dyn InspectSource) {
        let Some(package) = self.pending.take() else {
            return;
        };
        let Some(listing) = src.class_listing(device, &package) else {
            return;
        };
        let same_app = self.listing.as_ref().is_some_and(|(p, _)| *p == package);
        if same_app {
            self.ticked.retain(|k| {
                listing
                    .classes
                    .iter()
                    .any(|c| c.methods.iter().any(|o| o.key == *k))
            });
        } else {
            self.ticked.clear();
        }
        self.refusal = None;
        self.listing = Some((package, listing));
        self.rows_filter = None;
    }

    /// The listing shown.
    pub fn listing(&self) -> Option<&ClassListing> {
        self.listing.as_ref().map(|(_, l)| l)
    }

    /// The ticked overload keys, in the order ticked.
    #[cfg(test)]
    pub fn ticked(&self) -> &[String] {
        &self.ticked
    }

    /// Why the last tick was refused.
    #[cfg(test)]
    pub fn refusal(&self) -> Option<&'static str> {
        self.refusal
    }

    /// The consent waiting for an answer.
    #[cfg(test)]
    pub fn consent_open(&self) -> Option<&Consent> {
        self.consent.as_ref()
    }

    /// Ticks or unticks overload `key`; whether it is ticked now. A tick
    /// past [`MAX_WATCHED`] is refused with [`TICK_LIMIT`].
    pub fn toggle(&mut self, key: &str) -> bool {
        if let Some(at) = self.ticked.iter().position(|k| k == key) {
            self.ticked.remove(at);
            self.refusal = None;
            return false;
        }
        if self.ticked.len() >= MAX_WATCHED {
            self.refusal = Some(TICK_LIMIT);
            return false;
        }
        self.refusal = None;
        self.ticked.push(key.to_owned());
        true
    }

    /// "All overloads": ticks every overload of method `name` of the
    /// listing's class `class`; refused whole (none ticked) when they
    /// don't all fit under [`MAX_WATCHED`].
    pub fn tick_all(&mut self, class: usize, name: &str) -> bool {
        let Some(c) = self.listing().and_then(|l| l.classes.get(class)) else {
            return false;
        };
        let new: Vec<String> = c
            .methods
            .iter()
            .filter(|o| method_name(&o.key) == name && !self.ticked.contains(&o.key))
            .map(|o| o.key.clone())
            .collect();
        if self.ticked.len() + new.len() > MAX_WATCHED {
            self.refusal = Some(TICK_LIMIT);
            return false;
        }
        self.refusal = None;
        self.ticked.extend(new);
        true
    }

    /// The device stopped: its listing, ticks and questions go.
    pub fn device_stopped(&mut self) {
        let prefix = std::mem::take(&mut self.prefix);
        let prefix_for = self.prefix_for.take();
        *self = ClassesView {
            prefix,
            prefix_for,
            spawn: self.spawn,
            backtraces: self.backtraces,
            ..ClassesView::default()
        };
    }

    /// The rows the filter leaves: a class whose name matches with all its
    /// overloads, else only the overloads whose signature matches.
    fn refresh_rows(&mut self) {
        let filter = self.filter.trim().to_lowercase();
        if self.rows_filter.as_deref() == Some(filter.as_str()) {
            return;
        }
        self.rows.clear();
        if let Some((_, l)) = &self.listing {
            for (ci, c) in l.classes.iter().enumerate() {
                let whole = filter.is_empty() || c.name.to_lowercase().contains(&filter);
                let shown: Vec<usize> = (0..c.methods.len())
                    .filter(|&oi| whole || c.methods[oi].display.to_lowercase().contains(&filter))
                    .collect();
                if !whole && shown.is_empty() {
                    continue;
                }
                self.rows.push(Row::Class(ci));
                let mut seen: Vec<&str> = Vec::new();
                for oi in shown {
                    let name = method_name(&c.methods[oi].key);
                    let group = if seen.contains(&name) {
                        0
                    } else {
                        seen.push(name);
                        c.methods
                            .iter()
                            .filter(|o| method_name(&o.key) == name)
                            .count()
                    };
                    self.rows.push(Row::Overload(ci, oi, group));
                }
            }
        }
        self.rows_filter = Some(filter);
    }

    /// The view: the prefix and List classes, the listing with its filter,
    /// and the watch's options and its button. Every reason is text.
    pub fn ui(&mut self, ui: &mut Ui, cx: &InspectContext) {
        if let Some(p) = cx.package
            && self.prefix_for.as_deref() != Some(p)
        {
            self.prefix = default_class_prefix(p);
            self.prefix_for = Some(p.to_owned());
        }
        ui.horizontal_wrapped(|ui| {
            muted(ui, "Prefix");
            ui.add(
                egui::TextEdit::singleline(&mut self.prefix)
                    .char_limit(PREFIX_CHARS)
                    .desired_width(240.0)
                    .hint_text("Empty: every class"),
            );
            if widgets::action_button(ui, LIST_LABEL, cx.list)
                && let Some(package) = cx.package
            {
                self.consent = Some(Consent::List {
                    package: package.to_owned(),
                    prefix: self.prefix.trim().to_owned(),
                });
            }
        });
        if let Err(why) = cx.list {
            super::menu::small_note(ui, why);
        }
        let listed_app = self.listing.as_ref().map(|(p, _)| p.clone());
        if let Some(l) = self.listing() {
            let classes = l.classes.len();
            let methods: usize = l.classes.iter().map(|c| c.methods.len()).sum();
            muted(
                ui,
                format!(
                    "{} · {classes} classes, {methods} methods",
                    plain(listed_app.as_deref().unwrap_or(""), NAME_CHARS)
                ),
            );
            for line in &l.partial {
                super::menu::small_note(ui, &plain(line, NAME_CHARS));
            }
            ui.horizontal(|ui| {
                muted(ui, "Filter");
                ui.add(
                    egui::TextEdit::singleline(&mut self.filter)
                        .char_limit(200)
                        .desired_width(240.0),
                );
            });
            self.refresh_rows();
            self.rows_ui(ui);
        } else {
            muted(ui, "No classes listed yet.");
        }
        self.watch_ui(ui, cx, listed_app.as_deref());
    }

    fn rows_ui(&mut self, ui: &mut Ui) {
        let row_height = ui.spacing().interact_size.y;
        let mut toggles: Vec<String> = Vec::new();
        let mut all: Option<(usize, String)> = None;
        let rows = std::mem::take(&mut self.rows);
        if let Some(l) = self.listing() {
            ScrollArea::vertical()
                .id_salt("frida-classes")
                .max_height(320.0)
                .auto_shrink([false, true])
                .show_rows(ui, row_height, rows.len(), |ui, range| {
                    for row in rows.get(range).unwrap_or(&[]) {
                        match *row {
                            Row::Class(ci) => {
                                let c = &l.classes[ci];
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(plain(&c.name, NAME_CHARS)).strong());
                                    if c.new_since_last {
                                        let p = crate::theme::palette_of(ui);
                                        ui.label(
                                            RichText::new(NEW_BADGE)
                                                .small()
                                                .color(p.on_accent)
                                                .background_color(p.accent),
                                        );
                                    }
                                    if c.methods.is_empty() {
                                        muted(ui, "No methods read");
                                    }
                                });
                            }
                            Row::Overload(ci, oi, group) => {
                                let o = &l.classes[ci].methods[oi];
                                ui.horizontal(|ui| {
                                    ui.add_space(16.0);
                                    let mut on = self.ticked.contains(&o.key);
                                    if ui
                                        .checkbox(&mut on, plain(&o.display, NAME_CHARS))
                                        .changed()
                                    {
                                        toggles.push(o.key.clone());
                                    }
                                    if group > 1
                                        && ui
                                            .small_button(ALL_OVERLOADS_LABEL)
                                            .on_hover_text("Ticks every overload of this method")
                                            .clicked()
                                    {
                                        all = Some((ci, method_name(&o.key).to_owned()));
                                    }
                                });
                            }
                        }
                    }
                });
        }
        self.rows = rows;
        for k in toggles {
            self.toggle(&k);
        }
        if let Some((ci, name)) = all {
            self.tick_all(ci, &name);
        }
        if let Some(why) = self.refusal {
            ui.label(
                RichText::new(why)
                    .small()
                    .color(crate::theme::palette_of(ui).warn_text),
            );
        }
    }

    /// The watch's options and "Watch ticked methods".
    fn watch_ui(&mut self, ui: &mut Ui, cx: &InspectContext, listed_app: Option<&str>) {
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.radio_value(&mut self.spawn, true, SPAWN_LABEL);
            ui.radio_value(&mut self.spawn, false, ATTACH_LABEL);
            ui.checkbox(&mut self.backtraces, "Backtraces");
            ui.checkbox(&mut self.to_string, TO_STRING_LABEL);
        });
        super::menu::small_note(ui, TO_STRING_NOTE);
        let available: Availability = cx.watch.and_then(|()| {
            if listed_app.is_none() || listed_app != cx.package {
                Err(LIST_FIRST)
            } else if self.ticked.is_empty() {
                Err(NO_TICKS)
            } else {
                Ok(())
            }
        });
        ui.horizontal_wrapped(|ui| {
            if widgets::action_button(ui, WATCH_LABEL, available)
                && let Some(package) = cx.package
            {
                self.consent = Some(Consent::Watch {
                    package: package.to_owned(),
                    methods: self.ticked.clone(),
                    spawn: self.spawn,
                    backtraces: self.backtraces,
                    to_string: self.to_string,
                });
            }
            muted(ui, format!("{} of {MAX_WATCHED} ticked", self.ticked.len()));
        });
        if let Err(why) = available
            && cx.list != Err(why)
        {
            super::menu::small_note(ui, why);
        }
    }

    /// The consent dialog (every run; no "don't ask again"): the run goes
    /// only from "Run as root", and the consent is used once.
    pub fn dialogs(&mut self, ui: &mut Ui, cx: &InspectContext, out: &mut Vec<Command>) {
        let Some(c) = &self.consent else {
            return;
        };
        let question = consent_text(&c.kind(), c.package(), &ConsentFacts::default());
        let mut close = false;
        let response =
            Modal::new(Id::unique(("frida-inspect-consent", cx.device))).show(ui.ctx(), |ui| {
                ui.set_width(460.0);
                ui.heading(match c {
                    Consent::List { .. } => "List the classes as root?",
                    Consent::Watch { .. } => "Watch the methods as root?",
                });
                ui.add_space(4.0);
                ui.add(Label::new(question.as_str()).wrap());
                if let Consent::Watch { spawn, .. } = c {
                    muted(
                        ui,
                        if *spawn {
                            "The app is force-stopped and started again with the watch."
                        } else {
                            "The watch is put into the app as it runs now."
                        },
                    );
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button(CONSENT_RUN).clicked() {
                        out.push(Command::Frida(command(cx.device, c)));
                        close = true;
                    }
                    if primary_button(ui, true, CANCEL_LABEL).clicked() {
                        close = true;
                    }
                });
            });
        if close || response.should_close() {
            self.consent = None;
        }
    }
}

/// The run a consent was given for.
fn command(device: &str, c: &Consent) -> FridaCommand {
    match c.clone() {
        Consent::List { package, prefix } => FridaCommand::ListClasses {
            device: device.to_owned(),
            package,
            prefix,
        },
        Consent::Watch {
            package,
            methods,
            spawn,
            backtraces,
            to_string,
        } => FridaCommand::Watch {
            device: device.to_owned(),
            package,
            methods,
            spawn,
            backtraces,
            to_string,
            also: vec![],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::super::frida::FridaTab;
    use super::super::table::testing as input;
    use super::super::watch::testing::FakeInspect;
    use super::*;
    use aemu_core::{
        ClassListing, Command, DeviceKind, FRIDA_NEEDS_ROOT, FRIDA_VERSION, FridaAbi, FridaCommand,
        FridaView, LiveClass, LiveOverload, PackageInfo, ServerHealth,
    };

    fn overload(class: &str, name: &str, params: &str, display: &str) -> LiveOverload {
        LiveOverload {
            key: format!("L{};->{name}({params})V", class.replace('.', "/")),
            display: display.to_owned(),
        }
    }

    /// A listing of `com.example.app` with `a.B` (three overloads of `m`
    /// and one `n`) and 70 one-method classes `c.K<i>`.
    fn listing() -> ClassListing {
        let mut classes = vec![LiveClass {
            name: "a.B".into(),
            methods: vec![
                overload("a.B", "m", "", "void m()"),
                overload("a.B", "m", "I", "void m(int)"),
                overload("a.B", "m", "J", "void m(long)"),
                overload("a.B", "n", "", "void n()"),
            ],
            new_since_last: true,
        }];
        for i in 0..70 {
            let name = format!("c.K{i:02}");
            classes.push(LiveClass {
                methods: vec![overload(&name, "run", "", "void run()")],
                name,
                new_since_last: false,
            });
        }
        ClassListing {
            prefix: "com.example.app".into(),
            classes,
            partial: vec!["Partial: 3 classes over the cap".into()],
        }
    }

    fn view_with_listing() -> ClassesView {
        let mut v = ClassesView::default();
        let src = FakeInspect::default().with_listing("com.example.app", listing());
        v.listing_ready("com.example.app");
        v.pull("d", &src);
        v
    }

    fn texts(output: &egui::FullOutput) -> Vec<(String, egui::Rect)> {
        output
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Text(t) => {
                    Some((t.galley.text().to_string(), t.visual_bounding_rect()))
                }
                _ => None,
            })
            .collect()
    }

    /// One view in a window, with its context.
    struct Bench {
        ctx: egui::Context,
        view: ClassesView,
        kind: DeviceKind,
        list: Availability,
        watch: Availability,
    }

    impl Bench {
        fn new(view: ClassesView) -> Bench {
            Bench {
                ctx: egui::Context::default(),
                view,
                kind: DeviceKind::Research,
                list: Ok(()),
                watch: Ok(()),
            }
        }

        fn pass(&mut self, events: Vec<egui::Event>) -> (Vec<Command>, egui::FullOutput) {
            let mut out = vec![];
            let cx = InspectContext {
                device: "d",
                package: Some("com.example.app"),
                list: self.list,
                watch: self.watch,
            };
            let view = &mut self.view;
            let mut output = self
                .ctx
                .run_ui(input::input((900.0, 1400.0), events), |ui| {
                    view.ui(ui, &cx);
                    view.dialogs(ui, &cx, &mut out);
                });
            output.textures_delta.clear();
            (out, output)
        }

        fn drawn(&mut self) -> Vec<String> {
            self.pass(vec![]);
            texts(&self.pass(vec![]).1)
                .into_iter()
                .map(|t| t.0)
                .collect()
        }

        fn click(&mut self, label: &str) -> Vec<Command> {
            self.pass(vec![]);
            let shown = texts(&self.pass(vec![]).1);
            let at = shown
                .iter()
                .rev()
                .find(|(t, _)| t == label)
                .unwrap_or_else(|| panic!("{label} in {shown:?}"))
                .1
                .center();
            let [down, up] = input::click_at(at);
            let mut out = self.pass(down).0;
            out.extend(self.pass(up).0);
            out
        }
    }

    fn frida(out: &[Command]) -> Vec<&FridaCommand> {
        out.iter()
            .filter_map(|c| match c {
                Command::Frida(f) => Some(f),
                _ => None,
            })
            .collect()
    }

    fn tab_drawn(kind: DeviceKind) -> Vec<String> {
        let mut tab = FridaTab::default();
        tab.on_view(FridaView {
            support: Ok(FridaAbi::Arm64),
            installed: Some(FRIDA_VERSION.to_owned()),
            on_device: true,
            server: ServerHealth::Stopped,
            runs: vec![],
        });
        tab.package = Some("com.example.app".into());
        let apps = vec![PackageInfo {
            package: "com.example.app".into(),
            apk_path: "/data/app/base.apk".into(),
        }];
        let ctx = egui::Context::default();
        let mut pick = None;
        let mut shown = vec![];
        for _ in 0..2 {
            let mut out = vec![];
            let mut output = ctx.run_ui(input::input((900.0, 2400.0), vec![]), |ui| {
                tab.ui(
                    ui, "d", kind, &apps, None, None, None, 1.0, &mut pick, &mut out,
                );
            });
            output.textures_delta.clear();
            shown = texts(&output).into_iter().map(|t| t.0).collect();
        }
        shown
    }

    #[test]
    fn research_only_with_reason_on_play_store() {
        let play = tab_drawn(DeviceKind::PlayStore);
        assert!(play.iter().any(|t| t == LIST_LABEL), "{play:?}");
        assert!(play.iter().any(|t| t == FRIDA_NEEDS_ROOT), "{play:?}");
        // The view itself refuses with the reason as small text.
        let mut b = Bench::new(ClassesView::default());
        b.kind = DeviceKind::PlayStore;
        b.list = Err(FRIDA_NEEDS_ROOT);
        b.watch = Err(FRIDA_NEEDS_ROOT);
        let shown = b.drawn();
        assert!(shown.iter().any(|t| t == FRIDA_NEEDS_ROOT), "{shown:?}");
        assert!(frida(&b.click(LIST_LABEL)).is_empty());
        assert!(b.view.consent_open().is_none(), "no consent on Play Store");
        // On a Research device List classes is on.
        let research = tab_drawn(DeviceKind::Research);
        assert!(research.iter().any(|t| t == LIST_LABEL), "{research:?}");
        assert!(
            !research.iter().any(|t| t == FRIDA_NEEDS_ROOT),
            "{research:?}"
        );
    }

    #[test]
    fn sixty_fifth_tick_refused_with_reason() {
        let mut v = view_with_listing();
        let keys: Vec<String> = v
            .listing()
            .unwrap()
            .classes
            .iter()
            .skip(1)
            .map(|c| c.methods[0].key.clone())
            .collect();
        for k in keys.iter().take(aemu_core::MAX_WATCHED) {
            assert!(v.toggle(k));
        }
        assert_eq!(v.ticked().len(), 64);
        assert!(!v.toggle(&keys[64]), "the 65th tick is refused");
        assert_eq!(v.ticked().len(), 64);
        assert_eq!(v.refusal(), Some(TICK_LIMIT));
        // The reason is shown as text, never only on hover.
        let mut b = Bench::new(v);
        let shown = b.drawn();
        assert!(shown.iter().any(|t| t == TICK_LIMIT), "{shown:?}");
        // Unticking one makes room again and clears the reason.
        assert!(!b.view.toggle(&keys[0]));
        assert_eq!(b.view.refusal(), None);
        assert!(b.view.toggle(&keys[64]));
        assert_eq!(b.view.ticked().len(), 64);
    }

    #[test]
    fn all_overloads_ticks_one_method() {
        let mut b = Bench::new(view_with_listing());
        b.click(ALL_OVERLOADS_LABEL);
        let l = listing();
        let m: Vec<&String> = l.classes[0].methods[..3].iter().map(|o| &o.key).collect();
        assert_eq!(b.view.ticked().iter().collect::<Vec<_>>(), m);
        assert!(
            !b.view.ticked().contains(&l.classes[0].methods[3].key),
            "n is another method"
        );
        // Each overload is its own row with its full signature.
        let shown = b.drawn();
        for o in &l.classes[0].methods {
            assert!(shown.contains(&o.display), "{shown:?}");
        }
        // Past the limit, All overloads ticks nothing and says why.
        let mut v = view_with_listing();
        let keys: Vec<String> = l.classes[1..63]
            .iter()
            .map(|c| c.methods[0].key.clone())
            .collect();
        for k in &keys {
            assert!(v.toggle(k));
        }
        assert!(!v.tick_all(0, "m"), "62 + 3 is over 64");
        assert_eq!(v.ticked().len(), 62);
        assert_eq!(v.refusal(), Some(TICK_LIMIT));
    }

    #[test]
    fn classes_new_badge_filter_and_partial_shown() {
        let mut b = Bench::new(view_with_listing());
        let shown = b.drawn();
        assert!(shown.iter().any(|t| t == NEW_BADGE), "{shown:?}");
        assert!(
            shown.iter().any(|t| t == "Partial: 3 classes over the cap"),
            "{shown:?}"
        );
        b.view.filter = "K07".into();
        let shown = b.drawn();
        assert!(shown.iter().any(|t| t == "c.K07"), "{shown:?}");
        assert!(!shown.iter().any(|t| t == "a.B"), "{shown:?}");
    }

    #[test]
    fn consent_every_run_no_dont_ask() {
        let mut b = Bench::new(view_with_listing());
        // List classes: the consent first, every time.
        assert!(
            frida(&b.click(LIST_LABEL)).is_empty(),
            "nothing before consent"
        );
        let question = aemu_core::consent_text(
            &aemu_core::RunKind::Inspect(aemu_core::Inspect::Classes),
            "com.example.app",
            &aemu_core::ConsentFacts::default(),
        );
        let shown = b.drawn();
        assert!(shown.contains(&question), "{shown:?}");
        assert!(
            !shown.iter().any(|t| t.to_lowercase().contains("ask again")),
            "{shown:?}"
        );
        let out = b.click(CONSENT_RUN);
        assert!(matches!(
            frida(&out).as_slice(),
            [FridaCommand::ListClasses { device, package, prefix }]
                if device == "d" && package == "com.example.app" && prefix == "com.example.app"
        ));
        assert!(b.view.consent_open().is_none(), "a consent is used once");
        assert!(frida(&b.click(LIST_LABEL)).is_empty());
        assert!(b.view.consent_open().is_some(), "asked again");
        b.click(super::super::scripts::CANCEL_LABEL);
        assert!(b.view.consent_open().is_none());

        // Watch: the same, naming the count and the app.
        b.view.tick_all(0, "m");
        assert!(
            frida(&b.click(WATCH_LABEL)).is_empty(),
            "nothing before consent"
        );
        let ticked = b.view.ticked().to_vec();
        let question = aemu_core::consent_text(
            &aemu_core::RunKind::Watch {
                methods: ticked.clone(),
                also: vec![],
            },
            "com.example.app",
            &aemu_core::ConsentFacts::default(),
        );
        let shown = b.drawn();
        assert!(shown.contains(&question), "{shown:?}");
        assert!(question.starts_with("Watch 3 methods in"));
        assert!(
            !shown.iter().any(|t| t.to_lowercase().contains("ask again")),
            "{shown:?}"
        );
        let out = b.click(CONSENT_RUN);
        match frida(&out).as_slice() {
            [
                FridaCommand::Watch {
                    device,
                    package,
                    methods,
                    to_string,
                    ..
                },
            ] => {
                assert_eq!(device, "d");
                assert_eq!(package, "com.example.app");
                assert_eq!(methods, &ticked);
                assert!(!to_string, "toString() is off by default");
            }
            other => panic!("{other:?}"),
        }
        assert!(b.view.consent_open().is_none());
        assert!(frida(&b.click(WATCH_LABEL)).is_empty());
        assert!(b.view.consent_open().is_some(), "asked again");
    }

    #[test]
    fn to_string_note_shown_as_text() {
        let mut b = Bench::new(view_with_listing());
        let shown = b.drawn();
        assert!(
            shown.iter().any(|t| t == aemu_core::TO_STRING_NOTE),
            "{shown:?}"
        );
    }

    #[test]
    fn classes_debug_shows_counts_only() {
        let v = view_with_listing();
        let d = format!("{v:?}");
        assert!(!d.contains("a.B"), "{d}");
        assert!(!d.contains("com.example"), "{d}");
    }
}
