//! The new-device wizard: pick a kind, form factor, Android version, device
//! profile and name, then create the device. The state and its rules are pure
//! (tested below); the drawing is at the bottom of the file.

use crate::app::Action;
use crate::first_run::{self, Progress, progress_text};
use crate::model::{android_label, format_bytes, fraction};
use crate::theme;
use crate::widgets::{Message, banner, card, muted, primary_button, truncate};
use aemu_core::{
    AvdSpec, Channel, Command, ComponentsView, DeviceKind, DeviceProfile, FormFactor, ImageChoice,
    UserError, builtin_profiles,
};
use egui::{
    Frame, Id, Margin, Modal, ProgressBar, RichText, ScrollArea, Sense, Slider, Stroke, TextEdit,
    Ui,
};
use std::collections::BTreeMap;

pub const RAM_RANGE: (u32, u32) = (1024, 16384);
pub const RAM_STEP: u32 = 512;
pub const CORES_RANGE: (u32, u32) = (1, 8);
pub const STORAGE_RANGE: (u32, u32) = (2, 64);
pub const NAME_MAX: usize = 64;

const KIND_PLAY_STORE: &str = "Play Store: For normal app testing. Has the Play Store. No root, so HTTPS \
     decryption and Frida are limited.";
const KIND_RESEARCH: &str = "Research: For security testing. Root, system certificates and Frida. No Play \
     Store app.";
const INTEGRITY_NOTE: &str = "Apps that check device integrity (some banking apps and games) don't run on any \
     emulator.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WizardStep {
    Kind,
    FormFactor,
    Version,
    Profile,
    Details,
    Confirm,
}

/// A device's facts the wizard starts from (a matching device for a
/// workspace whose device is missing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WizardPreset {
    pub kind: DeviceKind,
    pub profile_id: String,
    pub api_level: String,
    pub abi: String,
}

/// A create that waits for its system image to finish installing.
#[derive(Debug, Clone)]
struct PendingCreate {
    path: String,
    spec: AvdSpec,
}

#[derive(Debug, Clone)]
pub struct WizardState {
    pub step: WizardStep,
    pub kind: Option<DeviceKind>,
    pub form: Option<FormFactor>,
    pub image: Option<ImageChoice>,
    pub profile: Option<DeviceProfile>,
    pub name: String,
    pub ram_mb: u32,
    pub storage_gb: u32,
    pub cores: u32,
    pub show_previews: bool,
    /// The user typed the name, so a new profile or version doesn't replace it.
    name_edited: bool,
    pending: Option<PendingCreate>,
    /// `CreateDevice` was sent and the core hasn't answered yet.
    creating: bool,
}

/// The API level as a sortable pair (`"36.1"` is `(36, 1)`); unknown text sorts first.
fn api_key(api: &str) -> (u32, u32) {
    let mut parts = api.split('.');
    let major = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let minor = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    (major, minor)
}

/// Stable images only (unless `show_previews`) of this kind, newest first.
/// There are no tablet system images: tablets are device profiles.
pub fn versions_for(
    images: &[ImageChoice],
    kind: DeviceKind,
    show_previews: bool,
) -> Vec<&ImageChoice> {
    let mut list: Vec<&ImageChoice> = images
        .iter()
        .filter(|i| i.kind == kind && (show_previews || i.channel == Channel::Stable))
        .collect();
    list.sort_by_key(|i| std::cmp::Reverse(api_key(&i.api_level)));
    list
}

/// `"Pixel 9 · Research · 16"`; the core turns it into a safe id.
pub fn default_name(profile: &DeviceProfile, kind: DeviceKind, api: &str) -> String {
    format!("{} · {} · {}", profile.name, kind.label(), api)
}

/// Profiles of one form factor, in the built-in order.
pub fn profiles_for(form: FormFactor) -> Vec<DeviceProfile> {
    builtin_profiles()
        .into_iter()
        .filter(|p| p.form_factor == form)
        .collect()
}

/// The name as it will be used: trimmed, 1 to [`NAME_MAX`] characters, no
/// control characters.
pub fn clean_name(name: &str) -> Result<String, &'static str> {
    let name = name.trim();
    if name.is_empty() {
        Err("Give the device a name")
    } else if name.chars().count() > NAME_MAX {
        Err("The name can be at most 64 characters")
    } else if name.chars().any(char::is_control) {
        Err("The name can't contain control characters")
    } else {
        Ok(name.to_string())
    }
}

/// Why the version list is empty, for the user.
pub fn empty_versions_reason(
    images: &[ImageChoice],
    kind: DeviceKind,
    show_previews: bool,
    host_abi: &str,
) -> &'static str {
    let of_kind: Vec<&ImageChoice> = images.iter().filter(|i| i.kind == kind).collect();
    let fitting: Vec<&&ImageChoice> = of_kind.iter().filter(|i| i.abi == host_abi).collect();
    if !of_kind.is_empty() && fitting.is_empty() {
        "None of the Android versions for this type run on this computer."
    } else if !show_previews && fitting.iter().any(|i| i.channel != Channel::Stable) {
        "Only preview versions are available. Tick Show preview versions."
    } else {
        "No Android versions are available. Open Components and check for updates."
    }
}

fn in_range(value: u32, (low, high): (u32, u32)) -> bool {
    (low..=high).contains(&value)
}

impl Default for WizardState {
    fn default() -> Self {
        WizardState::new()
    }
}

impl WizardState {
    pub fn new() -> WizardState {
        WizardState {
            step: WizardStep::Kind,
            kind: None,
            form: None,
            image: None,
            profile: None,
            name: String::new(),
            ram_mb: 2048,
            storage_gb: 8,
            cores: 2,
            show_previews: false,
            name_edited: false,
            pending: None,
            creating: false,
        }
    }

    /// A wizard with `preset`'s choices made where they are still offered
    /// (the profile among the built-in ones, the image among `images`), on
    /// the first step that still needs a choice.
    pub fn from_preset(preset: &WizardPreset, images: &[ImageChoice]) -> WizardState {
        let mut w = WizardState::new();
        w.pick_kind(preset.kind);
        if let Some(profile) = builtin_profiles()
            .into_iter()
            .find(|p| p.id == preset.profile_id)
        {
            w.pick_form(profile.form_factor);
            w.pick_profile(&profile);
        }
        if let Some(image) = images.iter().find(|i| {
            i.kind == preset.kind && i.api_level == preset.api_level && i.abi == preset.abi
        }) {
            w.show_previews = image.channel != Channel::Stable;
            w.pick_image(image);
        }
        w.step = if w.form.is_none() {
            WizardStep::FormFactor
        } else if w.image.is_none() {
            WizardStep::Version
        } else {
            WizardStep::Details
        };
        w
    }

    pub fn can_next(&self) -> bool {
        match self.step {
            WizardStep::Kind => self.kind.is_some(),
            WizardStep::FormFactor => self.form.is_some(),
            WizardStep::Version => self.image.is_some(),
            WizardStep::Profile => self.profile.is_some(),
            WizardStep::Details => self.check_details().is_ok(),
            WizardStep::Confirm => false,
        }
    }

    pub fn next(&mut self) {
        if !self.can_next() {
            return;
        }
        self.step = match self.step {
            WizardStep::Kind => WizardStep::FormFactor,
            WizardStep::FormFactor => WizardStep::Version,
            WizardStep::Version => WizardStep::Profile,
            WizardStep::Profile => WizardStep::Details,
            WizardStep::Details | WizardStep::Confirm => WizardStep::Confirm,
        };
    }

    pub fn back(&mut self) {
        if self.busy() {
            return;
        }
        self.step = match self.step {
            WizardStep::Kind | WizardStep::FormFactor => WizardStep::Kind,
            WizardStep::Version => WizardStep::FormFactor,
            WizardStep::Profile => WizardStep::Version,
            WizardStep::Details => WizardStep::Profile,
            WizardStep::Confirm => WizardStep::Details,
        };
    }

    /// Unticking previews also drops a preview that was already chosen.
    pub fn set_show_previews(&mut self, show: bool) {
        self.show_previews = show;
        if !show
            && self
                .image
                .as_ref()
                .is_some_and(|i| i.channel != Channel::Stable)
        {
            self.image = None;
            self.refresh_name();
        }
    }

    /// Choosing another kind drops the version (each kind has its own images).
    pub fn pick_kind(&mut self, kind: DeviceKind) {
        if self.kind != Some(kind) {
            self.kind = Some(kind);
            self.image = None;
            self.refresh_name();
        }
    }

    /// Choosing another form factor drops a profile of the other one.
    pub fn pick_form(&mut self, form: FormFactor) {
        if self.form != Some(form) {
            self.form = Some(form);
            if self.profile.as_ref().is_some_and(|p| p.form_factor != form) {
                self.profile = None;
            }
        }
    }

    pub fn pick_image(&mut self, image: &ImageChoice) {
        self.image = Some(image.clone());
        self.refresh_name();
    }

    /// Takes the profile's hardware as the starting point.
    pub fn pick_profile(&mut self, profile: &DeviceProfile) {
        self.ram_mb = profile.ram_mb;
        self.cores = profile.cores;
        self.storage_gb = profile.storage_gb;
        self.profile = Some(profile.clone());
        self.refresh_name();
    }

    pub fn set_name(&mut self, name: String) {
        self.name = name;
        self.name_edited = true;
    }

    /// The suggested name follows the choices until the user types one.
    fn refresh_name(&mut self) {
        if self.name_edited {
            return;
        }
        self.name = match (&self.profile, self.kind, &self.image) {
            (Some(p), Some(k), Some(i)) => default_name(p, k, &i.api_level),
            _ => String::new(),
        };
    }

    /// The name and hardware, checked.
    pub fn check_details(&self) -> Result<String, &'static str> {
        let name = clean_name(&self.name)?;
        if !in_range(self.ram_mb, RAM_RANGE) {
            return Err("Memory must be between 1024 and 16384 MB");
        }
        if !in_range(self.cores, CORES_RANGE) {
            return Err("Cores must be between 1 and 8");
        }
        if !in_range(self.storage_gb, STORAGE_RANGE) {
            return Err("Storage must be between 2 and 64 GB");
        }
        Ok(name)
    }

    pub fn build_spec(&self, host_abi: &str) -> Result<AvdSpec, &'static str> {
        let kind = self.kind.ok_or("Choose a device type")?;
        let image = self.image.as_ref().ok_or("Choose an Android version")?;
        let profile = self.profile.clone().ok_or("Choose a device")?;
        if image.kind != kind {
            return Err("The Android version doesn't match the device type");
        }
        if image.abi != host_abi {
            return Err("This Android version doesn't run on this computer");
        }
        let display_name = self.check_details()?;
        Ok(AvdSpec {
            display_name,
            kind,
            profile,
            api_level: image.api_level.clone(),
            abi: host_abi.to_string(),
            ram_mb: self.ram_mb,
            storage_gb: self.storage_gb,
            cores: self.cores,
        })
    }

    /// What to send when the user confirms: just `CreateDevice` if the image
    /// is installed, otherwise `InstallComponent` now and `CreateDevice` once
    /// [`WizardState::on_install_result`] says the install finished.
    pub fn begin_create(&mut self, host_abi: &str) -> Result<Command, &'static str> {
        let spec = self.build_spec(host_abi)?;
        let Some(image) = &self.image else {
            return Err("Choose an Android version");
        };
        if image.installed {
            self.creating = true;
            return Ok(Command::CreateDevice(spec));
        }
        let path = image.package_path.clone();
        self.pending = Some(PendingCreate {
            path: path.clone(),
            spec,
        });
        Ok(Command::InstallComponent(path))
    }

    /// The package path of the image being installed for this wizard.
    pub fn installing(&self) -> Option<&str> {
        self.pending.as_ref().map(|p| p.path.as_str())
    }

    pub fn cancel_install(&self) -> Option<Command> {
        self.installing()
            .map(|p| Command::CancelInstall(p.to_string()))
    }

    /// An install finished (`ok`) or failed or was cancelled. Returns the
    /// `CreateDevice` command if it was the image this wizard waits for; on
    /// failure nothing is created and the wizard stays on its last step.
    pub fn on_install_result(&mut self, path: &str, ok: bool) -> Option<Command> {
        if self.installing() != Some(path) {
            return None;
        }
        let pending = self.pending.take()?;
        if ok {
            self.creating = true;
            Some(Command::CreateDevice(pending.spec))
        } else {
            None
        }
    }

    /// An image is downloading, or the create is waiting for the core.
    pub fn busy(&self) -> bool {
        self.pending.is_some() || self.creating
    }

    /// The core answered `CreateDevice`. Returns true when the wizard is done;
    /// on a rejection it stays on Confirm so the choices are kept.
    pub fn on_device_created(&mut self, ok: bool) -> bool {
        self.creating = false;
        ok
    }
}

// ---------------------------------------------------------------- drawing

/// What the wizard needs to draw itself.
pub struct WizardView<'a> {
    pub view: &'a ComponentsView,
    pub progress: &'a BTreeMap<String, Progress>,
    /// The license on screen has been visible long enough to accept.
    pub license_armed: bool,
    pub host_abi: &'static str,
}

/// Shows the wizard as a modal window. Returns true when it should close
/// (cancelled, or the create command was sent).
pub fn show(
    ctx: &egui::Context,
    w: &mut WizardState,
    v: &WizardView,
    messages: &mut Vec<Message>,
    actions: &mut Vec<Action>,
) -> bool {
    let response = Modal::new(Id::unique("new-device-wizard")).show(ctx, |ui| {
        ui.set_width(480.0);
        ui.heading("New device");
        muted(ui, step_title(w.step));
        ui.add_space(4.0);
        let mut dismiss = None;
        for (i, m) in messages.iter().enumerate() {
            ui.push_id(i, |ui| {
                if banner(ui, m) {
                    dismiss = Some(i);
                }
            });
            ui.add_space(6.0);
        }
        if let Some(i) = dismiss {
            messages.remove(i);
        }
        ScrollArea::vertical()
            .max_height(360.0)
            .show(ui, |ui| match w.step {
                WizardStep::Kind => kind_step(ui, w),
                WizardStep::FormFactor => form_step(ui, w),
                WizardStep::Version => version_step(ui, w, v),
                WizardStep::Profile => profile_step(ui, w),
                WizardStep::Details => details_step(ui, w),
                WizardStep::Confirm => confirm_step(ui, w, v, actions),
            });
        ui.add_space(8.0);
        footer(ui, w, v, messages, actions)
    });
    response.inner || (response.should_close() && !w.busy())
}

fn step_title(step: WizardStep) -> &'static str {
    match step {
        WizardStep::Kind => "Step 1 of 6: What is the device for?",
        WizardStep::FormFactor => "Step 2 of 6: Phone or tablet",
        WizardStep::Version => "Step 3 of 6: Android version",
        WizardStep::Profile => "Step 4 of 6: Device",
        WizardStep::Details => "Step 5 of 6: Name and hardware",
        WizardStep::Confirm => "Step 6 of 6: Review",
    }
}

/// A selectable card; returns true when clicked.
fn choice(ui: &mut Ui, selected: bool, title: &str, lines: &[&str]) -> bool {
    let p = theme::palette_of(ui);
    let (color, width) = if selected {
        (p.accent, 2.0)
    } else {
        (p.border, 1.0)
    };
    let frame = Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(width, color))
        .corner_radius(theme::card_radius())
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(title).strong());
            for line in lines {
                muted(ui, *line);
            }
        });
    ui.add_space(6.0);
    frame
        .response
        .interact(Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}

fn kind_step(ui: &mut Ui, w: &mut WizardState) {
    let options = [
        (DeviceKind::PlayStore, KIND_PLAY_STORE),
        (DeviceKind::Research, KIND_RESEARCH),
    ];
    for (kind, text) in options {
        let (title, rest) = text.split_once(": ").unwrap_or((kind.label(), text));
        if choice(ui, w.kind == Some(kind), title, &[rest]) {
            w.pick_kind(kind);
        }
    }
}

fn form_step(ui: &mut Ui, w: &mut WizardState) {
    for (form, title, text) in [
        (FormFactor::Phone, "Phone", "Pixel and Samsung phones."),
        (FormFactor::Tablet, "Tablet", "Larger screens."),
    ] {
        if choice(ui, w.form == Some(form), title, &[text]) {
            w.pick_form(form);
        }
    }
}

fn version_step(ui: &mut Ui, w: &mut WizardState, v: &WizardView) {
    let Some(kind) = w.kind else {
        return;
    };
    if kind == DeviceKind::PlayStore {
        muted(ui, INTEGRITY_NOTE);
        ui.add_space(4.0);
    }
    let mut previews = w.show_previews;
    if ui
        .checkbox(&mut previews, "Show preview versions")
        .changed()
    {
        w.set_show_previews(previews);
    }
    ui.add_space(4.0);
    let host_abi = v.host_abi;
    let versions: Vec<&ImageChoice> = versions_for(&v.view.images, kind, w.show_previews)
        .into_iter()
        .filter(|i| i.abi == host_abi)
        .collect();
    if versions.is_empty() {
        muted(
            ui,
            empty_versions_reason(&v.view.images, kind, w.show_previews, host_abi),
        );
    }
    let picked = w.image.as_ref().map(|i| i.package_path.clone());
    let mut chosen = None;
    for image in versions {
        let size = if image.installed {
            "Installed".to_string()
        } else {
            format!("Download {}", format_bytes(image.size))
        };
        let preview = if image.channel == Channel::Stable {
            ""
        } else {
            " (preview)"
        };
        let title = format!(
            "{}{preview}",
            android_label(&image.android_version, &image.api_level)
        );
        if choice(
            ui,
            picked.as_deref() == Some(image.package_path.as_str()),
            &title,
            &[&size],
        ) {
            chosen = Some(image.clone());
        }
    }
    if let Some(image) = chosen {
        w.pick_image(&image);
    }
}

fn profile_step(ui: &mut Ui, w: &mut WizardState) {
    let Some(form) = w.form else {
        return;
    };
    let picked = w.profile.as_ref().map(|p| p.id.clone());
    let mut chosen = None;
    for profile in profiles_for(form) {
        let size = format!(
            "{} × {} px · {} dpi · {} MB memory",
            profile.width, profile.height, profile.density, profile.ram_mb
        );
        if choice(
            ui,
            picked.as_deref() == Some(profile.id.as_str()),
            &profile.name,
            &[&size],
        ) {
            chosen = Some(profile);
        }
    }
    if let Some(profile) = chosen {
        w.pick_profile(&profile);
    }
}

fn details_step(ui: &mut Ui, w: &mut WizardState) {
    ui.label("Name");
    let mut name = w.name.clone();
    if ui
        .add(TextEdit::singleline(&mut name).desired_width(f32::INFINITY))
        .changed()
    {
        w.set_name(name);
    }
    if let Err(reason) = w.check_details() {
        let p = theme::palette_of(ui);
        ui.label(RichText::new(reason).color(p.bad_text));
    }
    ui.add_space(8.0);
    ui.collapsing("Advanced", |ui| {
        muted(ui, "Starts from the device's own values.");
        egui::Grid::new("wizard-hardware")
            .num_columns(2)
            .spacing([16.0, 10.0])
            .show(ui, |ui| {
                ui.label("Memory (MB)");
                ui.add(
                    Slider::new(&mut w.ram_mb, RAM_RANGE.0..=RAM_RANGE.1)
                        .step_by(f64::from(RAM_STEP)),
                );
                ui.end_row();
                ui.label("Cores");
                ui.add(Slider::new(&mut w.cores, CORES_RANGE.0..=CORES_RANGE.1));
                ui.end_row();
                ui.label("Storage (GB)");
                ui.add(Slider::new(
                    &mut w.storage_gb,
                    STORAGE_RANGE.0..=STORAGE_RANGE.1,
                ));
                ui.end_row();
            });
    });
}

fn confirm_step(ui: &mut Ui, w: &WizardState, v: &WizardView, actions: &mut Vec<Action>) {
    let (Some(kind), Some(image), Some(profile)) = (w.kind, &w.image, &w.profile) else {
        return;
    };
    card(ui, |ui| {
        ui.label(RichText::new(truncate(w.name.trim(), NAME_MAX)).strong());
        muted(ui, kind.label());
        muted(ui, android_label(&image.android_version, &image.api_level));
        muted(ui, &profile.name);
        muted(
            ui,
            format!(
                "{} MB memory · {} cores · {} GB storage",
                w.ram_mb, w.cores, w.storage_gb
            ),
        );
    });
    ui.add_space(8.0);
    if image.installed {
        return;
    }
    if w.installing().is_none() {
        muted(
            ui,
            format!(
                "The Android image is downloaded first ({}).",
                format_bytes(image.size)
            ),
        );
        ui.add_space(4.0);
    }
    if let Some(path) = w.installing() {
        match v.progress.get(path) {
            Some(p) => {
                ui.add(
                    ProgressBar::new(fraction(p.done, p.total))
                        .desired_width(ui.available_width())
                        .text(progress_text(p)),
                );
            }
            None => muted(ui, "Waiting…"),
        }
    } else if let Some(license) = v.view.licenses_pending.first() {
        ui.push_id(&license.id, |ui| {
            first_run::license_step(
                ui,
                "License",
                v.view.licenses_pending.len(),
                license,
                v.license_armed,
                None,
                actions,
            );
        });
    }
}

/// Back, Next and Create. Returns true when the wizard should close.
fn footer(
    ui: &mut Ui,
    w: &mut WizardState,
    v: &WizardView,
    messages: &mut Vec<Message>,
    actions: &mut Vec<Action>,
) -> bool {
    let mut close = false;
    ui.horizontal(|ui| {
        if w.installing().is_some() {
            if ui.button("Cancel download").clicked()
                && let Some(cmd) = w.cancel_install()
            {
                actions.push(Action::Send(cmd));
            }
            return;
        }
        if w.busy() {
            ui.spinner();
            ui.label("Creating the device…");
            return;
        }
        if w.step == WizardStep::Confirm {
            let needs_license = w.image.as_ref().is_some_and(|i| !i.installed)
                && !v.view.licenses_pending.is_empty();
            let label = if w.image.as_ref().is_some_and(|i| i.installed) {
                "Create device"
            } else {
                "Download and create"
            };
            let response = primary_button(ui, !needs_license, label);
            if needs_license {
                response.on_disabled_hover_text("Accept the license first");
            } else if response.clicked() {
                match w.begin_create(v.host_abi) {
                    Ok(cmd) => actions.push(Action::Send(cmd)),
                    Err(reason) => messages.push(Message::error(UserError {
                        title: reason.into(),
                        next_step: "Go back and check your choices.".into(),
                        details: String::new(),
                    })),
                }
            }
        } else if primary_button(ui, w.can_next(), "Next").clicked() {
            w.next();
        }
        if w.step != WizardStep::Kind && ui.button("Back").clicked() {
            w.back();
        }
        if ui.button("Cancel").clicked() {
            close = true;
        }
    });
    close
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(kind: DeviceKind, api: &str, channel: Channel, installed: bool) -> ImageChoice {
        ImageChoice {
            kind,
            api_level: api.into(),
            android_version: api.into(),
            package_path: format!("system-images;android-{api};google_apis;arm64-v8a"),
            abi: "arm64-v8a".into(),
            installed,
            size: 1_000_000,
            channel,
            tablet_image: false,
        }
    }

    fn profile() -> DeviceProfile {
        builtin_profiles()
            .into_iter()
            .next()
            .expect("built-in profiles")
    }

    fn complete(installed: bool) -> WizardState {
        let mut w = WizardState::new();
        w.pick_kind(DeviceKind::Research);
        w.pick_form(FormFactor::Phone);
        w.pick_image(&image(
            DeviceKind::Research,
            "35",
            Channel::Stable,
            installed,
        ));
        w.pick_profile(&profile());
        w
    }

    #[test]
    fn a_preset_fills_in_what_is_still_offered() {
        let images = vec![
            image(DeviceKind::Research, "35", Channel::Stable, true),
            image(DeviceKind::Research, "36", Channel::Beta, false),
        ];
        let preset = WizardPreset {
            kind: DeviceKind::Research,
            profile_id: "pixel_tablet".into(),
            api_level: "36".into(),
            abi: "arm64-v8a".into(),
        };
        let w = WizardState::from_preset(&preset, &images);
        assert_eq!(w.step, WizardStep::Details);
        assert_eq!(w.kind, Some(DeviceKind::Research));
        assert_eq!(w.form, Some(FormFactor::Tablet));
        assert_eq!(
            w.profile.as_ref().map(|p| p.id.as_str()),
            Some("pixel_tablet")
        );
        assert_eq!(w.image.as_ref().map(|i| i.api_level.as_str()), Some("36"));
        assert!(w.show_previews, "the preview image stays chosen");
        assert!(w.check_details().is_ok());
        // The image isn't offered (another ABI): the version step.
        let other = WizardPreset {
            abi: "x86_64".into(),
            ..preset.clone()
        };
        let w = WizardState::from_preset(&other, &images);
        assert_eq!((w.step, w.image.is_none()), (WizardStep::Version, true));
        // An unknown profile: from the form factor on.
        let unknown = WizardPreset {
            profile_id: "gone".into(),
            ..preset
        };
        let w = WizardState::from_preset(&unknown, &images);
        assert_eq!(
            (w.step, w.profile.is_none()),
            (WizardStep::FormFactor, true)
        );
    }

    #[test]
    fn versions_hide_previews_by_default() {
        let images = vec![
            image(DeviceKind::Research, "35", Channel::Stable, false),
            image(DeviceKind::Research, "36", Channel::Beta, false),
            image(DeviceKind::PlayStore, "34", Channel::Stable, false),
        ];
        let v = versions_for(&images, DeviceKind::Research, false);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].api_level, "35");
        assert_eq!(versions_for(&images, DeviceKind::Research, true).len(), 2);
    }

    #[test]
    fn versions_newest_first() {
        let images = vec![
            image(DeviceKind::Research, "9", Channel::Stable, false),
            image(DeviceKind::Research, "34", Channel::Stable, false),
            image(DeviceKind::Research, "36", Channel::Stable, false),
        ];
        let apis: Vec<&str> = versions_for(&images, DeviceKind::Research, false)
            .iter()
            .map(|i| i.api_level.as_str())
            .collect();
        assert_eq!(apis, ["36", "34", "9"]);
    }

    #[test]
    fn build_spec_requires_all_choices() {
        let w = WizardState::new();
        assert!(w.build_spec("arm64-v8a").is_err());
        let mut w = WizardState::new();
        w.pick_kind(DeviceKind::Research);
        assert!(w.build_spec("arm64-v8a").is_err());
        let w = complete(true);
        let spec = w.build_spec("arm64-v8a").expect("complete wizard");
        assert_eq!(spec.api_level, "35");
        assert_eq!(spec.abi, "arm64-v8a");
        assert_eq!(spec.kind, DeviceKind::Research);
        assert!(w.build_spec("x86_64").is_err(), "image abi must match host");
    }

    #[test]
    fn default_name_format() {
        let mut p = profile();
        p.name = "Pixel 9".into();
        assert_eq!(
            default_name(&p, DeviceKind::Research, "36"),
            "Pixel 9 · Research · 36"
        );
        assert_eq!(
            default_name(&p, DeviceKind::PlayStore, "35"),
            "Pixel 9 · Play Store · 35"
        );
    }

    #[test]
    fn names_are_validated() {
        assert_eq!(clean_name("  Test  "), Ok("Test".to_string()));
        assert!(clean_name("   ").is_err());
        assert!(clean_name(&"a".repeat(65)).is_err());
        assert!(clean_name(&"a".repeat(64)).is_ok());
        assert!(clean_name("a\nb").is_err());
        let mut w = complete(true);
        w.set_name("bad\u{7}name".into());
        assert!(w.build_spec("arm64-v8a").is_err());
    }

    #[test]
    fn hardware_is_bounded() {
        let mut w = complete(true);
        w.ram_mb = 512;
        assert!(w.build_spec("arm64-v8a").is_err());
        w.ram_mb = 4096;
        w.cores = 9;
        assert!(w.build_spec("arm64-v8a").is_err());
        w.cores = 4;
        w.storage_gb = 1;
        assert!(w.build_spec("arm64-v8a").is_err());
        w.storage_gb = 16;
        assert!(w.build_spec("arm64-v8a").is_ok());
    }

    #[test]
    fn profile_sets_defaults_and_name() {
        let w = complete(true);
        let p = profile();
        assert_eq!(
            (w.ram_mb, w.cores, w.storage_gb),
            (p.ram_mb, p.cores, p.storage_gb)
        );
        assert_eq!(w.name, default_name(&p, DeviceKind::Research, "35"));
    }

    #[test]
    fn typed_name_survives_a_new_profile() {
        let mut w = complete(true);
        w.set_name("Mine".into());
        w.pick_profile(&profile());
        assert_eq!(w.name, "Mine");
    }

    #[test]
    fn steps_need_their_choice() {
        let mut w = WizardState::new();
        assert!(!w.can_next());
        w.pick_kind(DeviceKind::PlayStore);
        assert!(w.can_next());
        w.next();
        assert_eq!(w.step, WizardStep::FormFactor);
        w.back();
        assert_eq!(w.step, WizardStep::Kind);
    }

    #[test]
    fn create_without_install_when_image_present() {
        let mut w = complete(true);
        let c = w.begin_create("arm64-v8a").expect("spec");
        assert!(matches!(c, Command::CreateDevice(_)));
        assert!(w.installing().is_none());
    }

    #[test]
    fn create_waits_for_install() {
        let mut w = complete(false);
        let path = "system-images;android-35;google_apis;arm64-v8a";
        let c = w.begin_create("arm64-v8a").expect("spec");
        assert!(matches!(&c, Command::InstallComponent(p) if p == path));
        assert_eq!(w.installing(), Some(path));
        // Another component finishing changes nothing.
        assert!(w.on_install_result("emulator", true).is_none());
        assert_eq!(w.installing(), Some(path));
        // The image finishing sends the create.
        assert!(matches!(
            w.on_install_result(path, true),
            Some(Command::CreateDevice(_))
        ));
        assert!(w.installing().is_none());
    }

    #[test]
    fn failed_install_never_creates() {
        let mut w = complete(false);
        let path = "system-images;android-35;google_apis;arm64-v8a";
        w.step = WizardStep::Confirm;
        w.begin_create("arm64-v8a").expect("spec");
        assert!(matches!(
            w.cancel_install(),
            Some(Command::CancelInstall(_))
        ));
        assert!(w.on_install_result(path, false).is_none());
        assert!(w.installing().is_none());
        assert_eq!(w.step, WizardStep::Confirm);
        // A late success for it must not create anything either.
        assert!(w.on_install_result(path, true).is_none());
    }

    #[test]
    fn device_answer_closes_only_on_success() {
        let mut w = complete(true);
        w.step = WizardStep::Confirm;
        w.begin_create("arm64-v8a").expect("spec");
        assert!(w.busy());
        assert!(
            !w.on_device_created(false),
            "a rejection keeps the wizard open"
        );
        assert!(!w.busy());
        assert_eq!(w.step, WizardStep::Confirm);
        w.begin_create("arm64-v8a").expect("spec");
        assert!(w.on_device_created(true));
    }

    #[test]
    fn install_success_then_creating_until_answered() {
        let mut w = complete(false);
        let path = "system-images;android-35;google_apis;arm64-v8a";
        w.begin_create("arm64-v8a").expect("spec");
        assert!(w.on_install_result(path, true).is_some());
        assert!(w.busy(), "still busy until the core answers the create");
        assert!(w.installing().is_none());
        assert!(w.on_device_created(true));
    }

    #[test]
    fn busy_wizard_cannot_go_back() {
        let mut w = complete(true);
        w.step = WizardStep::Confirm;
        w.begin_create("arm64-v8a").expect("spec");
        w.back();
        assert_eq!(w.step, WizardStep::Confirm);
    }

    #[test]
    fn unticking_previews_drops_a_preview_selection() {
        let mut w = WizardState::new();
        w.pick_kind(DeviceKind::Research);
        w.set_show_previews(true);
        w.pick_image(&image(DeviceKind::Research, "37", Channel::Beta, false));
        w.set_show_previews(false);
        assert!(w.image.is_none());
        w.set_show_previews(true);
        w.pick_image(&image(DeviceKind::Research, "36", Channel::Stable, false));
        w.set_show_previews(false);
        assert!(w.image.is_some(), "a stable choice stays");
    }

    #[test]
    fn empty_version_list_explains_itself() {
        let beta = vec![image(DeviceKind::Research, "37", Channel::Beta, false)];
        let r = empty_versions_reason(&beta, DeviceKind::Research, false, "arm64-v8a");
        assert!(r.contains("Show preview versions"), "{r}");
        let r = empty_versions_reason(&beta, DeviceKind::Research, true, "x86_64");
        assert!(r.contains("this computer"), "{r}");
        let r = empty_versions_reason(&[], DeviceKind::Research, false, "arm64-v8a");
        assert!(r.contains("Components"), "{r}");
    }

    #[test]
    fn copy_is_pinned() {
        assert_eq!(
            KIND_PLAY_STORE,
            "Play Store: For normal app testing. Has the Play Store. No root, so HTTPS \
             decryption and Frida are limited."
        );
        assert_eq!(
            KIND_RESEARCH,
            "Research: For security testing. Root, system certificates and Frida. No Play \
             Store app."
        );
        assert_eq!(
            INTEGRITY_NOTE,
            "Apps that check device integrity (some banking apps and games) don't run on any \
             emulator."
        );
    }
}
