//! The reopen plan: what opening a workspace would change, one step at a
//! time, each with a check box (decisions 4 to 7). `build_plan` is pure: the
//! caller gathers the facts (`gather_facts`) and this module only compares.
//!
//! Every name or count taken from the manifest may come from someone else's
//! bundle: it reaches a step's text only through `display` (plain text, cut).
//!
//! The certificate identity is matched by the public certificate the
//! workspace keeps (`identity.pem`), never by the manifest's fingerprint or
//! name alone: the caller computes the kept file's SHA-256 into
//! [`ReopenFacts::kept_pem_sha256`].

use aemu_avd::DeviceKind;
use aemu_certs::{Identity, IdentityStatus};

use super::model::{WorkspaceManifest, WorkspaceOrigin, WorkspaceScripts, display};
use crate::{InterceptSettings, ProxySettings, Rule, RunState};

/// A device on this computer, as the plan needs it.
#[derive(Debug, Clone, PartialEq)]
pub struct AvdFacts {
    pub id: String,
    pub display_name: String,
    pub kind: DeviceKind,
    pub api_level: String,
    pub abi: String,
    pub state: RunState,
    /// Its snapshot names.
    pub snapshots: Vec<String>,
    /// The id of the certificate identity it uses (its own or the default).
    pub identity: Option<String>,
    /// Whether its proxy is on.
    pub proxy_on: bool,
    /// Whether the user had its certificate installed (`aemu.toml`'s
    /// `ca_installed`): an identity change then installs the new one too.
    pub ca_installed: bool,
}

/// This computer's current state, as far as a reopen can change it.
#[derive(Debug, Clone)]
pub struct ReopenFacts {
    pub avds: Vec<AvdFacts>,
    pub identities: Vec<Identity>,
    pub proxy: ProxySettings,
    pub rules: Vec<Rule>,
    pub intercept: InterceptSettings,
    /// SHA-256 (lower hex) of the certificate in the workspace's own
    /// `identity.pem`, computed by the caller from that file; `None` when the
    /// workspace keeps none (an import drops one that doesn't match) or it
    /// can't be read.
    pub kept_pem_sha256: Option<String>,
    /// Whether the Match & Replace switch is on now (new rules then apply
    /// at once).
    pub rules_on: bool,
}

/// How the recorded device compares with the devices on this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceMatch {
    /// The recorded device, with the same kind, API level and ABI.
    Same,
    /// The recorded device's id, but each listed fact differs
    /// ("API level 36, recorded 35").
    Differs(Vec<String>),
    /// The recorded device isn't on this computer.
    Missing,
    /// The workspace has no device.
    NoDevice,
}

/// What a step does (the order of `ReopenPlan::steps` is decision 5's).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepKind {
    /// Set the upstream proxy and the "accept any server certificate" choice.
    Upstream,
    /// Replace the Match & Replace rules (the switch stays off).
    Rules,
    /// Replace the Intercept settings (Intercept stays off).
    Intercept,
    /// Assign the workspace's certificate identity to the device.
    Identity,
    /// Start the stopped device, from the snapshot when there is one.
    Boot { snapshot: Option<String> },
    /// Load the snapshot on the running device (off by default).
    LoadSnapshot(String),
    /// Install the CA certificate of identity `identity` (its id) on the
    /// device: exactly that one, the one the step's text names (`None` only
    /// on a step that can't run).
    InstallCa { identity: Option<String> },
    /// Turn the device's proxy on.
    ProxyOn,
    /// Show this traffic part read-only.
    ShowTraffic(String),
}

/// One step of the plan, as the reopen dialog shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReopenStep {
    pub kind: StepKind,
    /// What it changes, in full.
    pub text: String,
    /// Ticked by default.
    pub checked: bool,
    /// `Err(reason)`: shown, can't be ticked.
    pub enabled: Result<(), String>,
    pub note: Option<String>,
    /// The index in `ReopenPlan::steps` of a step this one needs ticked:
    /// the CA install that names the workspace's identity needs the
    /// Identity step. When that step is unticked, `install_step_for` gives
    /// the install step to show instead.
    pub depends_on: Option<usize>,
}

/// What opening a workspace would do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReopenPlan {
    /// The workspace id.
    pub workspace: String,
    pub name: String,
    /// The device the device steps are for.
    pub target: Option<String>,
    pub device: DeviceMatch,
    /// Other devices of the recorded kind: id, name and differences.
    pub candidates: Vec<(String, String, Vec<String>)>,
    pub steps: Vec<ReopenStep>,
    /// The CA install with and without the Identity step, when it depends
    /// on it (see `install_step_for`).
    pub ca_variants: Option<Box<CaVariants>>,
    /// Turning the proxy on installs the target's own certificate (a
    /// Research device): the ProxyOn step says so whenever the CA install
    /// won't run (see `proxy_step_for`).
    pub proxy_installs_ca: bool,
    /// What the settings steps would set, for the dialog's Details.
    pub details: ReopenDetails,
}

/// Rules named in [`ReopenDetails::rules`]; the rest are counted.
pub const MAX_DETAIL_RULES: usize = 50;

/// The settings steps in detail, each only when its step is listed. Every
/// string is plain text, cut (it may come from someone else's file).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ReopenDetails {
    /// The workspace's Match & Replace rules by name (at most
    /// [`MAX_DETAIL_RULES`]), when the Rules step is listed.
    pub rules: Vec<String>,
    /// The workspace's rules not named in `rules`.
    pub more_rules: usize,
    /// The workspace's Intercept pause condition (empty: everything), when
    /// the Intercept step is listed.
    pub pause_when: Option<String>,
    /// The upstream proxy now and after the step, when the Upstream step
    /// is listed: `host:port` or "None", with the certificate choice.
    pub upstream: Option<(String, String)>,
}

impl std::fmt::Debug for ReopenDetails {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReopenDetails")
            .field("rules", &(self.rules.len() + self.more_rules))
            .field("pause_when", &self.pause_when.as_ref().map(String::len))
            .field("upstream", &self.upstream.is_some())
            .finish()
    }
}

/// An upstream proxy as the Details section shows it.
fn upstream_label(upstream: Option<(&str, u16)>, accept_invalid: bool) -> String {
    let mut text = match upstream {
        Some((host, port)) => host_port(host, port),
        None => "None".to_owned(),
    };
    if upstream.is_some() && accept_invalid {
        text.push_str(", accepting any server certificate");
    }
    text
}

/// The ProxyOn step as it reads when the CA install runs (`install_runs`:
/// ticked and enabled) or not: on a Research device it then carries
/// [`PROXY_INSTALLS_CA`]. `None` when the plan has no ProxyOn step. Pure.
pub fn proxy_step_for(plan: &ReopenPlan, install_runs: bool) -> Option<ReopenStep> {
    let mut step = plan
        .steps
        .iter()
        .find(|s| s.kind == StepKind::ProxyOn)?
        .clone();
    step.note = (plan.proxy_installs_ca && !install_runs).then(|| PROXY_INSTALLS_CA.to_owned());
    Some(step)
}

/// The two forms of the CA install step when it depends on the Identity
/// step: installing the workspace's identity (Identity ticked), or the
/// device's own one with decision 7's note (Identity unticked).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaVariants {
    pub with_identity: ReopenStep,
    pub without_identity: ReopenStep,
}

/// The CA install step as it reads with the Identity step ticked or not:
/// its text names the identity it would really install. `None` when the
/// plan has no CA install step. Pure.
pub fn install_step_for(plan: &ReopenPlan, identity_ticked: bool) -> Option<ReopenStep> {
    match &plan.ca_variants {
        Some(v) if identity_ticked => Some(v.with_identity.clone()),
        Some(v) => Some(v.without_identity.clone()),
        None => plan
            .steps
            .iter()
            .find(|s| matches!(s.kind, StepKind::InstallCa { .. }))
            .cloned(),
    }
}

/// The reason a device step can't run without a device.
pub const CHOOSE_DEVICE: &str = "Choose a device first";
/// The reason a step can't run for a workspace that records no device.
pub const NO_DEVICE: &str = "This workspace has no device; only its saved traffic opens";
/// The reason a CA install isn't offered on Play Store devices.
pub const PLAY_STORE_CA: &str =
    "Install the certificate in Android's settings on Play Store devices";
/// The note on a CA install with this device's own identity.
pub const OTHER_CERTIFICATE: &str =
    "Traffic in this workspace was intercepted with another certificate";
/// The note on ProxyOn for a Research device when the CA install won't run.
pub const PROXY_INSTALLS_CA: &str =
    "Turning the proxy on also installs this device's certificate, as the proxy switch does.";
/// The note on the Identity step for a device that trusts its certificate.
pub const IDENTITY_INSTALLS_CA: &str =
    "This device trusts its certificate, so the new one is installed on it too";

/// The facts of `avd` that differ from the recorded device `d`.
fn differences(d: &super::DeviceRef, avd: &AvdFacts) -> Vec<String> {
    let mut out = Vec::new();
    if avd.kind != d.kind {
        out.push(format!(
            "Kind {}, recorded {}",
            avd.kind.label(),
            d.kind.label()
        ));
    }
    if avd.api_level != d.api_level {
        out.push(format!(
            "API level {}, recorded {}",
            display(&avd.api_level),
            display(&d.api_level)
        ));
    }
    if avd.abi != d.abi {
        out.push(format!(
            "ABI {}, recorded {}",
            display(&avd.abi),
            display(&d.abi)
        ));
    }
    out
}

/// `n` and `word`, with an `s` unless `n` is 1.
fn count(n: u64, word: &str) -> String {
    match n {
        1 => format!("1 {word}"),
        _ => format!("{n} {word}s"),
    }
}

/// `host:port`, with an IPv6 address in brackets.
fn host_port(host: &str, port: u16) -> String {
    let host = display(host);
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn upstream_text(m: &WorkspaceManifest, current: &ProxySettings) -> String {
    let mut text = match &m.proxy.upstream {
        Some((host, port)) => {
            format!(
                "Send all proxied traffic through {}",
                host_port(host, *port)
            )
        }
        None => "Send proxied traffic directly, without an upstream proxy".to_owned(),
    };
    if m.proxy.accept_invalid_upstream {
        text.push_str(" and accept any server certificate");
    } else if current.accept_invalid_upstream {
        text.push_str(" and check server certificates again");
    }
    text
}

fn rules_text(workspace: usize, current: usize, switch_on: bool) -> String {
    let current = match current {
        0 => "you have none now".to_owned(),
        n => format!("replaces your {}", count(n as u64, "rule")),
    };
    let switch = match switch_on {
        true => "Match & Replace is on, so they apply at once",
        false => "Match & Replace stays off",
    };
    format!(
        "Use the workspace's {} ({current}; {switch})",
        count(workspace as u64, "Match & Replace rule")
    )
}

/// The local identity the workspace's kept certificate is, if any: `Ok`
/// when it may be used, else the reason.
pub(crate) fn workspace_identity<'a>(
    m: &WorkspaceManifest,
    f: &'a ReopenFacts,
) -> Option<Result<&'a Identity, String>> {
    let recorded = m.identity.as_ref()?;
    let missing = || {
        format!(
            "The certificate identity {} isn't on this computer",
            display(&recorded.name)
        )
    };
    // The kept file decides; a file that isn't the recorded certificate
    // counts as no file.
    let Some(fp) = f
        .kept_pem_sha256
        .as_deref()
        .filter(|fp| *fp == recorded.fingerprint_sha256)
    else {
        return Some(Err(missing()));
    };
    let Some(local) = f.identities.iter().find(|i| i.fingerprint_sha256 == fp) else {
        return Some(Err(missing()));
    };
    let name = display(&local.name);
    Some(match local.status {
        IdentityStatus::Active => Ok(local),
        IdentityStatus::Revoked => Err(format!("{name} was revoked")),
        IdentityStatus::Rotated => Err(format!("{name} was replaced by a newer identity")),
    })
}

/// Builds the plan for opening workspace `m` (scripts `s`) on `target`, or
/// on the recorded device when `target` is `None` and it is here. A target
/// that isn't on this computer, or isn't of the recorded kind, counts as no
/// target. Pure: no I/O.
pub fn build_plan(
    m: &WorkspaceManifest,
    s: &WorkspaceScripts,
    f: &ReopenFacts,
    target: Option<&str>,
) -> ReopenPlan {
    let imported = matches!(m.origin, WorkspaceOrigin::Imported { .. });
    let recorded = m.device.as_ref();
    let recorded_avd = recorded.and_then(|d| f.avds.iter().find(|a| a.id == d.avd_id));
    let device = match (recorded, recorded_avd) {
        (None, _) => DeviceMatch::NoDevice,
        (Some(_), None) => DeviceMatch::Missing,
        (Some(d), Some(a)) => match differences(d, a) {
            diffs if diffs.is_empty() => DeviceMatch::Same,
            diffs => DeviceMatch::Differs(diffs),
        },
    };
    let candidates = recorded.map_or_else(Vec::new, |d| {
        f.avds
            .iter()
            .filter(|a| a.kind == d.kind && a.id != d.avd_id)
            .map(|a| (a.id.clone(), display(&a.display_name), differences(d, a)))
            .collect()
    });
    let chosen = match target {
        Some(t) => f
            .avds
            .iter()
            .find(|a| a.id == t && recorded.is_none_or(|d| a.id == d.avd_id || a.kind == d.kind)),
        None => recorded_avd,
    };
    let on_recorded = chosen.is_some_and(|a| recorded.is_some_and(|d| d.avd_id == a.id));
    let need_device: Result<(), String> = match (chosen, recorded) {
        (Some(_), _) => Ok(()),
        (None, Some(_)) => Err(CHOOSE_DEVICE.to_owned()),
        (None, None) => Err(NO_DEVICE.to_owned()),
    };
    // Turning the proxy on installs a Research device's own certificate.
    let proxy_installs_ca = chosen.is_some_and(|a| a.kind == DeviceKind::Research);

    let mut steps = Vec::new();
    let mut ca_variants = None;
    // `record`: ticked in a local workspace; `changes`: changes the device
    // or global settings, so never ticked in an imported one.
    let mk = |kind: StepKind,
              text: String,
              record: bool,
              changes: bool,
              enabled: Result<(), String>,
              note: Option<String>| {
        let checked = enabled.is_ok() && record && !(imported && changes);
        ReopenStep {
            kind,
            text,
            checked,
            enabled,
            note,
            depends_on: None,
        }
    };

    // (a) Settings that don't need the device, each only when it differs.
    let current_upstream = f.proxy.upstream_host.clone().zip(f.proxy.upstream_port);
    if m.proxy.upstream != current_upstream
        || m.proxy.accept_invalid_upstream != f.proxy.accept_invalid_upstream
    {
        steps.push(mk(
            StepKind::Upstream,
            upstream_text(m, &f.proxy),
            true,
            true,
            need_device.clone(),
            None,
        ));
    }
    if s.rules != f.rules {
        steps.push(mk(
            StepKind::Rules,
            rules_text(s.rules.len(), f.rules.len(), f.rules_on),
            true,
            true,
            need_device.clone(),
            None,
        ));
    }
    if s.intercept != f.intercept {
        steps.push(mk(
            StepKind::Intercept,
            "Use the workspace's Intercept settings (Intercept stays off)".to_owned(),
            true,
            true,
            need_device.clone(),
            None,
        ));
    }

    // (b) to (e) are for the recorded device; a workspace without one has
    // none of them.
    let ws_identity = workspace_identity(m, f);
    // Where the Identity step that assigns a usable identity is.
    let mut identity_step = None;
    if recorded.is_some() {
        // (b) The certificate identity, unless the device uses it already.
        if let (Some(result), Some(r)) = (&ws_identity, &m.identity) {
            let in_use = match result {
                Ok(i) => chosen.is_some_and(|a| a.identity.as_deref() == Some(i.id.as_str())),
                Err(_) => false,
            };
            if !in_use {
                let name = match result {
                    Ok(i) => display(&i.name),
                    Err(_) => display(&r.name),
                };
                let enabled = match result {
                    Ok(_) => need_device.clone(),
                    Err(reason) => Err(reason.clone()),
                };
                if result.is_ok() {
                    identity_step = Some(steps.len());
                }
                // A device that trusts its certificate gets the new one
                // installed by the assignment itself (AssignDevice).
                let trusting = result.is_ok()
                    && chosen.is_some_and(|a| a.kind == DeviceKind::Research && a.ca_installed);
                steps.push(mk(
                    StepKind::Identity,
                    format!("Use the certificate identity {name}"),
                    true,
                    true,
                    enabled,
                    trusting.then(|| IDENTITY_INSTALLS_CA.to_owned()),
                ));
            }
        }

        // (c) Boot, or load the snapshot on a running device.
        let snapshot = m.start_snapshot.as_deref().map(display);
        match chosen.map(|a| (a, &a.state)) {
            None => {
                let text = match &snapshot {
                    Some(n) => format!("Start from the snapshot {n}"),
                    None => "Start the device".to_owned(),
                };
                steps.push(mk(
                    StepKind::Boot { snapshot },
                    text,
                    true,
                    false,
                    need_device.clone(),
                    None,
                ));
            }
            Some((a, RunState::Stopped | RunState::Failed(_))) => {
                let (from, note) = match snapshot {
                    Some(n) if on_recorded && a.snapshots.contains(&n) => (Some(n), None),
                    Some(n) if on_recorded => (
                        None,
                        Some(format!(
                            "The snapshot {n} is gone; the device starts normally"
                        )),
                    ),
                    Some(n) => (
                        None,
                        Some(format!(
                            "The snapshot {n} is on the recorded device; this device starts \
                             normally"
                        )),
                    ),
                    None => (None, None),
                };
                let text = match &from {
                    Some(n) => format!("Start from the snapshot {n}"),
                    None => "Start the device".to_owned(),
                };
                steps.push(mk(
                    StepKind::Boot { snapshot: from },
                    text,
                    true,
                    false,
                    Ok(()),
                    note,
                ));
            }
            Some((_, RunState::Starting | RunState::Booting)) => {
                steps.push(mk(
                    StepKind::Boot { snapshot: None },
                    "Wait for the device to finish starting".to_owned(),
                    true,
                    false,
                    Ok(()),
                    None,
                ));
            }
            Some((_, RunState::Stopping)) => {
                steps.push(mk(
                    StepKind::Boot { snapshot: None },
                    "Start the device".to_owned(),
                    false,
                    false,
                    Err(
                        "The device is stopping; open the workspace again when it has stopped"
                            .to_owned(),
                    ),
                    None,
                ));
            }
            Some((a, RunState::Running)) => {
                if let Some(n) = snapshot {
                    // Off by default: it throws the current state away.
                    let enabled = if !on_recorded {
                        Err(format!(
                            "The snapshot {n} is on the recorded device, not this one"
                        ))
                    } else if !a.snapshots.contains(&n) {
                        Err(format!("The snapshot {n} is gone from this device"))
                    } else {
                        Ok(())
                    };
                    steps.push(mk(
                        StepKind::LoadSnapshot(n.clone()),
                        format!("Load the snapshot {n} (replaces the device's current state)"),
                        false,
                        true,
                        enabled,
                        None,
                    ));
                }
            }
        }

        // (d) The CA, only where it was installed. The step names the
        // identity it installs; installing the workspace's one depends on
        // the Identity step, so the form without it is kept too.
        if m.ca_installed {
            let pem_dropped = m.identity.is_some()
                && f.kept_pem_sha256.as_deref()
                    != m.identity.as_ref().map(|i| i.fingerprint_sha256.as_str());
            let own = chosen
                .and_then(|a| a.identity.as_deref())
                .and_then(|id| f.identities.iter().find(|i| i.id.as_str() == id))
                .filter(|i| i.status == IdentityStatus::Active);
            let device_reason = match chosen {
                None => need_device.clone().err(),
                Some(a) if a.kind == DeviceKind::PlayStore => Some(PLAY_STORE_CA.to_owned()),
                Some(_) => None,
            };
            let ca = |who: Option<&Identity>,
                      name: Option<String>,
                      note: Option<&str>,
                      reason: Result<(), String>,
                      depends_on: Option<usize>| {
                let enabled = match &device_reason {
                    Some(r) => Err(r.clone()),
                    None => reason,
                };
                let text = match name {
                    Some(name) => format!("Install the certificate of {name} on this device"),
                    None => "Install the certificate on this device".to_owned(),
                };
                let mut step = mk(
                    StepKind::InstallCa {
                        identity: who.map(|i| i.id.to_string()),
                    },
                    text,
                    true,
                    true,
                    enabled,
                    note.map(str::to_owned),
                );
                step.depends_on = depends_on;
                step
            };
            let own_step = |note: Option<&str>| match own {
                Some(i) => ca(Some(i), Some(display(&i.name)), note, Ok(()), None),
                None => ca(None, None, note, Err(no_identity()), None),
            };
            let step = match &ws_identity {
                Some(Ok(i)) => {
                    let with = ca(Some(i), Some(display(&i.name)), None, Ok(()), identity_step);
                    match identity_step.and_then(|at| steps.get(at)) {
                        Some(assign) => {
                            let without = own_step(Some(OTHER_CERTIFICATE));
                            let shown = match assign.checked {
                                true => with.clone(),
                                false => without.clone(),
                            };
                            ca_variants = Some(Box::new(CaVariants {
                                with_identity: with,
                                without_identity: without,
                            }));
                            shown
                        }
                        // The device uses it already.
                        None => with,
                    }
                }
                Some(Err(reason)) if pem_dropped => ca(
                    None,
                    m.identity.as_ref().map(|i| display(&i.name)),
                    None,
                    Err(reason.clone()),
                    None,
                ),
                Some(Err(_)) => own_step(Some(OTHER_CERTIFICATE)),
                None => own_step(None),
            };
            steps.push(step);
        }

        // (e) The proxy, unless it is on already.
        if m.proxy.on && !chosen.is_some_and(|a| a.proxy_on) {
            let install_runs = steps.iter().any(|s| {
                matches!(s.kind, StepKind::InstallCa { .. }) && s.checked && s.enabled.is_ok()
            });
            steps.push(mk(
                StepKind::ProxyOn,
                "Turn the proxy on".to_owned(),
                true,
                true,
                need_device.clone(),
                (proxy_installs_ca && !install_runs).then(|| PROXY_INSTALLS_CA.to_owned()),
            ));
        }
    }

    // (f) The newest traffic part, read-only.
    let newest = m
        .traffic
        .iter()
        .enumerate()
        .max_by_key(|(i, p)| (p.saved, *i))
        .map(|(_, p)| p);
    if let Some(part) = newest {
        let name = display(&part.name);
        steps.push(mk(
            StepKind::ShowTraffic(part.name.clone()),
            // Someone else's count isn't checked until the part opens.
            match imported {
                true => format!(
                    "Show the saved traffic ({name}, recorded: {})",
                    count(part.flows, "flow")
                ),
                false => format!(
                    "Show the saved traffic ({name}, {})",
                    count(part.flows, "flow")
                ),
            },
            true,
            false,
            Ok(()),
            None,
        ));
    }

    let listed = |want: fn(&StepKind) -> bool| steps.iter().any(|s| want(&s.kind));
    let rules_listed = listed(|k| matches!(k, StepKind::Rules));
    let details = ReopenDetails {
        rules: match rules_listed {
            true => s
                .rules
                .iter()
                .take(MAX_DETAIL_RULES)
                .map(|r| display(&r.name))
                .collect(),
            false => Vec::new(),
        },
        more_rules: match rules_listed {
            true => s.rules.len().saturating_sub(MAX_DETAIL_RULES),
            false => 0,
        },
        pause_when: listed(|k| matches!(k, StepKind::Intercept))
            .then(|| display(&s.intercept.pause_when)),
        upstream: listed(|k| matches!(k, StepKind::Upstream)).then(|| {
            (
                upstream_label(
                    f.proxy.upstream_host.as_deref().zip(f.proxy.upstream_port),
                    f.proxy.accept_invalid_upstream,
                ),
                upstream_label(
                    m.proxy.upstream.as_ref().map(|(h, p)| (h.as_str(), *p)),
                    m.proxy.accept_invalid_upstream,
                ),
            )
        }),
    };

    ReopenPlan {
        workspace: m.id.to_string(),
        name: display(&m.name),
        target: chosen.map(|a| a.id.clone()),
        device,
        candidates,
        steps,
        ca_variants,
        proxy_installs_ca,
        details,
    }
}

fn no_identity() -> String {
    "This device has no usable certificate identity; choose one under Certificates".to_owned()
}

/// The SHA-256 of the certificate in workspace `id`'s `identity.pem`:
/// `None` when there is no such file, it is too large, or it isn't exactly
/// one public certificate. Blocking.
pub(crate) fn kept_pem_sha256(
    store: &super::WorkspaceStore,
    id: &super::WorkspaceId,
) -> Option<String> {
    let bytes = super::store::read_capped(
        &store.dir_of(id).join(super::store::IDENTITY_FILE),
        super::store::MAX_PEM_BYTES,
        "certificate",
    )
    .ok()
    .flatten()?;
    let pem = String::from_utf8(bytes).ok()?;
    if !pem.starts_with("-----BEGIN CERTIFICATE-----") || pem.contains("PRIVATE KEY") {
        return None;
    }
    aemu_certs::pem_fingerprint(&pem).ok()
}

/// This computer's facts for a plan: its devices (with their run state,
/// snapshots, identity and proxy), the given identities, the current
/// settings, and the kept certificate's SHA-256; `proxy_on` tells whether
/// a device's proxy is on. Blocking.
pub(crate) fn gather_facts(
    core: &crate::state::Core,
    settings: &crate::Settings,
    identities: Vec<Identity>,
    kept_pem_sha256: Option<String>,
    proxy_on: impl Fn(&str) -> bool,
) -> ReopenFacts {
    let avds = aemu_avd::list_avds(&core.paths.avd_home)
        .into_iter()
        .map(|a| AvdFacts {
            state: core.state_of(&a.id),
            snapshots: aemu_avd::list_snapshots(&a)
                .into_iter()
                .map(|s| s.name)
                .collect(),
            identity: crate::certs::identity_for(settings, &a.id).map(str::to_owned),
            proxy_on: proxy_on(&a.id),
            ca_installed: a.meta.ca_installed,
            kind: a.meta.kind,
            api_level: a.api_level(),
            abi: a.abi(),
            display_name: a.display_name,
            id: a.id,
        })
        .collect();
    ReopenFacts {
        avds,
        identities,
        proxy: settings.proxy.clone(),
        rules: settings.match_replace.rules.clone(),
        intercept: settings.intercept.clone(),
        kept_pem_sha256,
        rules_on: core.proxy.rules.is_on(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;
    use crate::workspace::{
        DeviceRef, IdentityRef, TrafficPart, WORKSPACE_FORMAT, WORKSPACE_VERSION, WorkspaceId,
        WorkspaceProxy,
    };
    use crate::{MatchMode, RuleSide, RuleTarget};
    use aemu_certs::IdentityId;
    use time::macros::datetime;

    const LAB: &str = "fedcba9876543210";
    const OTHER: &str = "0123456789abcdef";

    fn lab_fp() -> String {
        "ab".repeat(32)
    }

    fn manifest() -> WorkspaceManifest {
        WorkspaceManifest {
            format: WORKSPACE_FORMAT.into(),
            version: WORKSPACE_VERSION,
            app: "AndroidEmulator 1.3.0".into(),
            id: WorkspaceId::parse("00112233aabbccdd").unwrap(),
            name: "Bank app test".into(),
            created: datetime!(2026-12-17 10:00:00 UTC),
            updated: datetime!(2026-12-17 11:30:00 UTC),
            origin: WorkspaceOrigin::Local,
            device: Some(DeviceRef {
                avd_id: "research_1".into(),
                display_name: "Pixel 8 (Research)".into(),
                kind: DeviceKind::Research,
                api_level: "36".into(),
                abi: "arm64-v8a".into(),
                profile_id: "pixel_8".into(),
            }),
            start_snapshot: Some("clean_start".into()),
            identity: Some(IdentityRef {
                id: LAB.into(),
                name: "Lab CA".into(),
                fingerprint_sha256: lab_fp(),
            }),
            ca_installed: true,
            proxy: WorkspaceProxy {
                on: true,
                upstream: Some(("127.0.0.1".into(), 8080)),
                accept_invalid_upstream: false,
                block_quic: true,
            },
            traffic: vec![TrafficPart {
                name: "t-first".into(),
                saved: datetime!(2026-12-17 10:30:00 UTC),
                flows: 12,
                traces: Vec::new(),
                bytes: 4096,
            }],
            captures: Vec::new(),
            removed_captures: Vec::new(),
        }
    }

    fn imported(mut m: WorkspaceManifest) -> WorkspaceManifest {
        m.origin = WorkspaceOrigin::Imported {
            file: "bank.aemuworkspace".into(),
            at: datetime!(2026-12-18 09:00:00 UTC),
        };
        m
    }

    fn rule(i: usize) -> Rule {
        Rule {
            name: format!("rule {i}"),
            enabled: true,
            side: RuleSide::Request,
            target: RuleTarget::HeaderLine,
            mode: MatchMode::Literal,
            find: "a".into(),
            replace: "b".into(),
            scope: String::new(),
        }
    }

    fn scripts() -> WorkspaceScripts {
        WorkspaceScripts {
            rules: vec![rule(1), rule(2), rule(3)],
            intercept: InterceptSettings {
                pause_when: "host:bank.example".into(),
                ..InterceptSettings::default()
            },
            frida: Vec::new(),
        }
    }

    fn identity(id: &str, name: &str, fp: String, status: IdentityStatus) -> Identity {
        Identity {
            id: IdentityId::parse(id).unwrap(),
            name: name.into(),
            created: datetime!(2026-12-01 00:00:00 UTC),
            expires: datetime!(2036-12-01 00:00:00 UTC),
            fingerprint_sha256: fp,
            status,
        }
    }

    fn avd(id: &str, name: &str, kind: DeviceKind, api: &str) -> AvdFacts {
        AvdFacts {
            id: id.into(),
            display_name: name.into(),
            kind,
            api_level: api.into(),
            abi: "arm64-v8a".into(),
            state: RunState::Stopped,
            snapshots: vec!["clean_start".into()],
            identity: Some(OTHER.into()),
            proxy_on: false,
            ca_installed: false,
        }
    }

    /// The recorded device, stopped, with another identity and its proxy
    /// off; five rules and default settings now.
    fn facts() -> ReopenFacts {
        ReopenFacts {
            avds: vec![avd(
                "research_1",
                "Pixel 8 (Research)",
                DeviceKind::Research,
                "36",
            )],
            identities: vec![
                identity(LAB, "Lab CA", lab_fp(), IdentityStatus::Active),
                identity(OTHER, "Other CA", "cd".repeat(32), IdentityStatus::Active),
            ],
            proxy: ProxySettings::default(),
            rules: (1..=5).map(|i| rule(i + 10)).collect(),
            intercept: InterceptSettings::default(),
            kept_pem_sha256: Some(lab_fp()),
            rules_on: false,
        }
    }

    fn step(plan: &ReopenPlan, want: fn(&StepKind) -> bool) -> &ReopenStep {
        plan.steps
            .iter()
            .find(|s| want(&s.kind))
            .unwrap_or_else(|| panic!("no such step in {:#?}", plan.steps))
    }

    fn has(plan: &ReopenPlan, want: fn(&StepKind) -> bool) -> bool {
        plan.steps.iter().any(|s| want(&s.kind))
    }

    fn kinds(plan: &ReopenPlan) -> Vec<StepKind> {
        plan.steps.iter().map(|s| s.kind.clone()).collect()
    }

    fn is_identity(k: &StepKind) -> bool {
        matches!(k, StepKind::Identity)
    }

    fn is_ca(k: &StepKind) -> bool {
        matches!(k, StepKind::InstallCa { .. })
    }

    fn is_boot(k: &StepKind) -> bool {
        matches!(k, StepKind::Boot { .. })
    }

    fn is_load(k: &StepKind) -> bool {
        matches!(k, StepKind::LoadSnapshot(_))
    }

    fn is_upstream(k: &StepKind) -> bool {
        matches!(k, StepKind::Upstream)
    }

    fn is_traffic(k: &StepKind) -> bool {
        matches!(k, StepKind::ShowTraffic(_))
    }

    #[test]
    fn same_device_plan_follows_the_record() {
        let plan = build_plan(&manifest(), &scripts(), &facts(), None);
        assert_eq!(plan.workspace, "00112233aabbccdd");
        assert_eq!(plan.name, "Bank app test");
        assert_eq!(plan.device, DeviceMatch::Same);
        assert_eq!(plan.target.as_deref(), Some("research_1"));
        assert!(!plan.steps.is_empty());
        for s in &plan.steps {
            assert_eq!(s.enabled, Ok(()), "{s:?}");
            assert!(s.checked, "a local workspace ticks the record: {s:?}");
        }
        let texts: Vec<&str> = plan.steps.iter().map(|s| s.text.as_str()).collect();
        assert_eq!(
            texts,
            [
                "Send all proxied traffic through 127.0.0.1:8080",
                "Use the workspace's 3 Match & Replace rules (replaces your 5 rules; Match & \
                 Replace stays off)",
                "Use the workspace's Intercept settings (Intercept stays off)",
                "Use the certificate identity Lab CA",
                "Start from the snapshot clean_start",
                "Install the certificate of Lab CA on this device",
                "Turn the proxy on",
                "Show the saved traffic (t-first, 12 flows)",
            ]
        );
        // A local record without the proxy or CA leaves them out.
        let mut m = manifest();
        m.proxy.on = false;
        m.ca_installed = false;
        let plan = build_plan(&m, &scripts(), &facts(), None);
        assert!(!has(&plan, |k| matches!(k, StepKind::ProxyOn)));
        assert!(!has(&plan, is_ca));
    }

    #[test]
    fn imported_plan_ticks_nothing_that_changes_state() {
        let plan = build_plan(&imported(manifest()), &scripts(), &facts(), None);
        assert_eq!(plan.steps.len(), 8, "{:#?}", plan.steps);
        for s in &plan.steps {
            assert_eq!(s.enabled, Ok(()), "listed and allowed: {s:?}");
            let read_only = matches!(s.kind, StepKind::Boot { .. } | StepKind::ShowTraffic(_));
            assert_eq!(s.checked, read_only, "{s:?}");
        }
        // Nor a snapshot load on a running device.
        let mut f = facts();
        f.avds[0].state = RunState::Running;
        let plan = build_plan(&imported(manifest()), &scripts(), &f, None);
        assert!(!step(&plan, is_load).checked);
        for s in &plan.steps {
            assert_eq!(s.checked, is_traffic(&s.kind), "{s:?}");
        }
    }

    #[test]
    fn upstream_step_names_host_and_invalid_cert_choice() {
        let mut m = imported(manifest());
        m.proxy.upstream = Some(("203.0.113.5".into(), 8080));
        m.proxy.accept_invalid_upstream = true;
        let plan = build_plan(&m, &scripts(), &facts(), None);
        let s = step(&plan, is_upstream);
        assert_eq!(
            s.text,
            "Send all proxied traffic through 203.0.113.5:8080 and accept any server certificate"
        );
        assert!(!s.checked);
        // An IPv6 address is bracketed.
        m.proxy.upstream = Some(("::1".into(), 3128));
        m.proxy.accept_invalid_upstream = false;
        let plan = build_plan(&m, &scripts(), &facts(), None);
        assert_eq!(
            step(&plan, is_upstream).text,
            "Send all proxied traffic through [::1]:3128"
        );
        // No upstream where one is set now, and the accept choice going off.
        m.proxy.upstream = None;
        let mut f = facts();
        f.proxy.upstream_host = Some("proxy.example.com".into());
        f.proxy.upstream_port = Some(8080);
        f.proxy.accept_invalid_upstream = true;
        let plan = build_plan(&m, &scripts(), &f, None);
        assert_eq!(
            step(&plan, is_upstream).text,
            "Send proxied traffic directly, without an upstream proxy and check server \
             certificates again"
        );
        // Only the accept choice differs: still listed and named.
        let mut m = manifest();
        m.proxy.accept_invalid_upstream = true;
        let mut f = facts();
        f.proxy.upstream_host = Some("127.0.0.1".into());
        f.proxy.upstream_port = Some(8080);
        let plan = build_plan(&m, &scripts(), &f, None);
        assert!(
            step(&plan, is_upstream)
                .text
                .ends_with(" and accept any server certificate")
        );
    }

    #[test]
    fn settings_equal_to_current_are_not_listed() {
        let m = manifest();
        let s = scripts();
        let mut f = facts();
        f.proxy.upstream_host = Some("127.0.0.1".into());
        f.proxy.upstream_port = Some(8080);
        f.rules = s.rules.clone();
        f.intercept = s.intercept.clone();
        f.avds[0].identity = Some(LAB.into());
        f.avds[0].proxy_on = true;
        let plan = build_plan(&m, &s, &f, None);
        assert_eq!(
            kinds(&plan),
            [
                StepKind::Boot {
                    snapshot: Some("clean_start".into())
                },
                StepKind::InstallCa {
                    identity: Some(LAB.into())
                },
                StepKind::ShowTraffic("t-first".into()),
            ]
        );
        // Rules text when there are none now, and one of each.
        let mut f = facts();
        f.rules.clear();
        let mut one = scripts();
        one.rules.truncate(1);
        let plan = build_plan(&m, &one, &f, None);
        assert_eq!(
            step(&plan, |k| matches!(k, StepKind::Rules)).text,
            "Use the workspace's 1 Match & Replace rule (you have none now; Match & Replace \
             stays off)"
        );
    }

    #[test]
    fn missing_device_offers_only_read_only_steps() {
        let mut f = facts();
        f.avds.clear();
        for m in [manifest(), imported(manifest())] {
            let plan = build_plan(&m, &scripts(), &f, None);
            assert_eq!(plan.device, DeviceMatch::Missing);
            assert_eq!(plan.target, None);
            assert!(plan.candidates.is_empty());
            for s in &plan.steps {
                let read_only = is_traffic(&s.kind);
                assert_eq!(s.enabled.is_ok(), read_only, "{s:?}");
                assert_eq!(s.checked, read_only, "{s:?}");
            }
            assert_eq!(step(&plan, is_boot).enabled, Err(CHOOSE_DEVICE.into()));
            assert_eq!(step(&plan, is_upstream).enabled, Err(CHOOSE_DEVICE.into()));
            assert_eq!(step(&plan, is_ca).enabled, Err(CHOOSE_DEVICE.into()));
        }
        // An unknown target is no target.
        let plan = build_plan(&manifest(), &scripts(), &f, Some("nowhere"));
        assert_eq!(plan.target, None);
        // A workspace without a device has no device steps at all.
        let mut m = manifest();
        m.device = None;
        m.start_snapshot = None;
        let plan = build_plan(&m, &scripts(), &facts(), None);
        assert_eq!(plan.device, DeviceMatch::NoDevice);
        assert!(!has(&plan, is_boot) && !has(&plan, is_ca) && !has(&plan, is_identity));
        assert_eq!(step(&plan, is_upstream).enabled, Err(NO_DEVICE.into()));
        assert!(
            plan.steps
                .iter()
                .all(|s| s.enabled.is_ok() == is_traffic(&s.kind))
        );
    }

    #[test]
    fn candidates_are_same_kind_with_differences() {
        let mut f = facts();
        let mut other_abi = avd("research_3", "Pixel 6", DeviceKind::Research, "36");
        other_abi.abi = "x86_64".into();
        f.avds = vec![
            avd(
                "research_2",
                "Pixel 7 (Research)",
                DeviceKind::Research,
                "35",
            ),
            avd(
                "play_1",
                "Pixel 8 (Play Store)",
                DeviceKind::PlayStore,
                "36",
            ),
            other_abi,
        ];
        let plan = build_plan(&manifest(), &scripts(), &f, None);
        assert_eq!(plan.device, DeviceMatch::Missing);
        assert_eq!(
            plan.candidates,
            [
                (
                    "research_2".to_string(),
                    "Pixel 7 (Research)".to_string(),
                    vec!["API level 35, recorded 36".to_string()]
                ),
                (
                    "research_3".to_string(),
                    "Pixel 6".to_string(),
                    vec!["ABI x86_64, recorded arm64-v8a".to_string()]
                ),
            ]
        );
        // A candidate as the target: its device steps run, without the
        // recorded device's snapshot.
        let plan = build_plan(&manifest(), &scripts(), &f, Some("research_2"));
        assert_eq!(plan.target.as_deref(), Some("research_2"));
        let boot = step(&plan, is_boot);
        assert_eq!(boot.kind, StepKind::Boot { snapshot: None });
        assert_eq!(boot.enabled, Ok(()));
        assert!(boot.note.as_deref().unwrap().contains("recorded device"));
        // Another kind is not a candidate, nor a target.
        let plan = build_plan(&manifest(), &scripts(), &f, Some("play_1"));
        assert_eq!(plan.target, None);
    }

    #[test]
    fn different_api_level_is_listed() {
        let mut f = facts();
        f.avds[0].api_level = "35".into();
        let plan = build_plan(&manifest(), &scripts(), &f, None);
        assert_eq!(
            plan.device,
            DeviceMatch::Differs(vec!["API level 35, recorded 36".into()])
        );
        assert_eq!(plan.target.as_deref(), Some("research_1"));
        f.avds[0].kind = DeviceKind::PlayStore;
        let plan = build_plan(&manifest(), &scripts(), &f, None);
        assert_eq!(
            plan.device,
            DeviceMatch::Differs(vec![
                "Kind Play Store, recorded Research".into(),
                "API level 35, recorded 36".into()
            ])
        );
    }

    #[test]
    fn missing_snapshot_falls_back_with_note() {
        let mut f = facts();
        f.avds[0].snapshots = vec!["something_else".into()];
        let plan = build_plan(&manifest(), &scripts(), &f, None);
        let boot = step(&plan, is_boot);
        assert_eq!(boot.kind, StepKind::Boot { snapshot: None });
        assert_eq!(boot.text, "Start the device");
        assert_eq!(
            boot.note.as_deref(),
            Some("The snapshot clean_start is gone; the device starts normally")
        );
        assert_eq!(boot.enabled, Ok(()));
        assert!(boot.checked);
        // Gone on a running device: the load is shown, refused with why.
        f.avds[0].state = RunState::Running;
        let plan = build_plan(&manifest(), &scripts(), &f, None);
        assert!(!has(&plan, is_boot));
        let load = step(&plan, is_load);
        assert_eq!(
            load.enabled,
            Err("The snapshot clean_start is gone from this device".into())
        );
        assert!(!load.checked);
        // On another running device: the snapshot is the recorded one's.
        let mut f = facts();
        let mut other = avd("research_2", "Pixel 7", DeviceKind::Research, "36");
        other.state = RunState::Running;
        f.avds = vec![other];
        let plan = build_plan(&manifest(), &scripts(), &f, Some("research_2"));
        let load = step(&plan, is_load);
        assert!(
            load.enabled
                .as_ref()
                .is_err_and(|r| r.contains("recorded device")),
            "{load:?}"
        );
        assert!(!load.checked);
    }

    #[test]
    fn running_device_does_not_load_snapshot_by_default() {
        let mut f = facts();
        f.avds[0].state = RunState::Running;
        let plan = build_plan(&manifest(), &scripts(), &f, None);
        assert!(!has(&plan, is_boot));
        let load = step(&plan, is_load);
        assert_eq!(load.kind, StepKind::LoadSnapshot("clean_start".into()));
        assert_eq!(
            load.text,
            "Load the snapshot clean_start (replaces the device's current state)"
        );
        assert_eq!(load.enabled, Ok(()));
        assert!(!load.checked);
        // A starting device is waited for; a stopping one can't be used yet.
        f.avds[0].state = RunState::Booting;
        let plan = build_plan(&manifest(), &scripts(), &f, None);
        let boot = step(&plan, is_boot);
        assert_eq!(
            (boot.kind.clone(), boot.enabled.clone()),
            (StepKind::Boot { snapshot: None }, Ok(()))
        );
        assert!(!has(&plan, is_load));
        f.avds[0].state = RunState::Stopping;
        let plan = build_plan(&manifest(), &scripts(), &f, None);
        let boot = step(&plan, is_boot);
        assert!(boot.enabled.is_err() && !boot.checked);
    }

    #[test]
    fn missing_identity_disables_assign_and_notes_it() {
        let reason = "The certificate identity Lab CA isn't on this computer".to_string();
        // The kept certificate isn't here (another machine): no assign; the
        // CA step offers this device's own identity, with the note.
        let mut f = facts();
        f.identities.retain(|i| i.id.as_str() != LAB);
        let plan = build_plan(&manifest(), &scripts(), &f, None);
        let assign = step(&plan, is_identity);
        assert_eq!(assign.enabled, Err(reason.clone()));
        assert!(!assign.checked);
        let ca = step(&plan, is_ca);
        assert_eq!(
            ca.text,
            "Install the certificate of Other CA on this device"
        );
        assert_eq!(ca.note.as_deref(), Some(OTHER_CERTIFICATE));
        assert_eq!(ca.enabled, Ok(()));

        // The workspace keeps no certificate (an import dropped it): the
        // manifest's fingerprint and name alone never claim a local
        // identity, and neither step is allowed.
        let mut f = facts();
        f.kept_pem_sha256 = None;
        for m in [manifest(), imported(manifest())] {
            let plan = build_plan(&m, &scripts(), &f, None);
            assert_eq!(step(&plan, is_identity).enabled, Err(reason.clone()));
            assert_eq!(step(&plan, is_ca).enabled, Err(reason.clone()));
            assert!(!step(&plan, is_ca).checked);
        }
        // A kept certificate that isn't the recorded one counts as none,
        // even when it is a local identity.
        let mut f = facts();
        f.kept_pem_sha256 = Some("cd".repeat(32));
        let plan = build_plan(&manifest(), &scripts(), &f, None);
        assert_eq!(step(&plan, is_identity).enabled, Err(reason.clone()));
        assert_eq!(step(&plan, is_ca).enabled, Err(reason));
        // A local identity is found by the kept certificate, not the name.
        let mut f = facts();
        f.identities[0].name = "Renamed here".into();
        let plan = build_plan(&manifest(), &scripts(), &f, None);
        let assign = step(&plan, is_identity);
        assert_eq!(assign.text, "Use the certificate identity Renamed here");
        assert_eq!(assign.enabled, Ok(()));
    }

    #[test]
    fn revoked_identity_is_refused_with_reason() {
        let mut f = facts();
        f.identities[0].status = IdentityStatus::Revoked;
        // Even when the device still uses it.
        f.avds[0].identity = Some(LAB.into());
        let plan = build_plan(&manifest(), &scripts(), &f, None);
        let assign = step(&plan, is_identity);
        assert_eq!(assign.enabled, Err("Lab CA was revoked".into()));
        assert!(!assign.checked);
        // The device's own identity is that revoked one: no CA install.
        assert!(step(&plan, is_ca).enabled.is_err());
        f.avds[0].identity = Some(OTHER.into());
        let plan = build_plan(&manifest(), &scripts(), &f, None);
        let ca = step(&plan, is_ca);
        assert_eq!(
            ca.text,
            "Install the certificate of Other CA on this device"
        );
        assert_eq!(ca.note.as_deref(), Some(OTHER_CERTIFICATE));
        f.identities[0].status = IdentityStatus::Rotated;
        let plan = build_plan(&manifest(), &scripts(), &f, None);
        assert_eq!(
            step(&plan, is_identity).enabled,
            Err("Lab CA was replaced by a newer identity".into())
        );
    }

    #[test]
    fn play_store_ca_step_is_disabled_with_reason() {
        let mut m = manifest();
        m.device.as_mut().unwrap().kind = DeviceKind::PlayStore;
        let mut f = facts();
        f.avds[0].kind = DeviceKind::PlayStore;
        let plan = build_plan(&m, &scripts(), &f, None);
        assert_eq!(plan.device, DeviceMatch::Same);
        let ca = step(&plan, is_ca);
        assert_eq!(ca.enabled, Err(PLAY_STORE_CA.into()));
        assert!(!ca.checked);
        assert_eq!(
            PLAY_STORE_CA,
            "Install the certificate in Android's settings on Play Store devices"
        );
    }

    #[test]
    fn traffic_step_names_the_newest_part() {
        let mut m = manifest();
        let newer = TrafficPart {
            name: "t-second".into(),
            saved: datetime!(2026-12-17 12:00:00 UTC),
            flows: 1,
            traces: Vec::new(),
            bytes: 10,
        };
        let older = TrafficPart {
            name: "t-zero".into(),
            saved: datetime!(2026-12-16 08:00:00 UTC),
            ..newer.clone()
        };
        m.traffic = vec![newer, older];
        let plan = build_plan(&imported(m.clone()), &scripts(), &facts(), None);
        let s = step(&plan, is_traffic);
        assert_eq!(s.kind, StepKind::ShowTraffic("t-second".into()));
        assert_eq!(
            s.text,
            "Show the saved traffic (t-second, recorded: 1 flow)"
        );
        assert!(s.checked && s.enabled.is_ok());
        m.traffic.clear();
        let plan = build_plan(&m, &scripts(), &facts(), None);
        assert!(!has(&plan, is_traffic));
    }

    #[test]
    fn steps_are_in_order() {
        let plan = build_plan(&manifest(), &scripts(), &facts(), None);
        assert_eq!(
            kinds(&plan),
            [
                StepKind::Upstream,
                StepKind::Rules,
                StepKind::Intercept,
                StepKind::Identity,
                StepKind::Boot {
                    snapshot: Some("clean_start".into())
                },
                StepKind::InstallCa {
                    identity: Some(LAB.into())
                },
                StepKind::ProxyOn,
                StepKind::ShowTraffic("t-first".into()),
            ]
        );
        let mut f = facts();
        f.avds[0].state = RunState::Running;
        let plan = build_plan(&manifest(), &scripts(), &f, None);
        let k = kinds(&plan);
        let at = |want: fn(&StepKind) -> bool| k.iter().position(want).unwrap();
        assert!(at(is_identity) < at(is_load) && at(is_load) < at(is_ca));
    }

    fn identity_index(plan: &ReopenPlan) -> usize {
        plan.steps
            .iter()
            .position(|s| is_identity(&s.kind))
            .unwrap()
    }

    #[test]
    fn imported_plan_with_identity_unticked_installs_the_devices_own() {
        let plan = build_plan(&imported(manifest()), &scripts(), &facts(), None);
        assert!(!plan.steps[identity_index(&plan)].checked);
        let ca = step(&plan, is_ca);
        assert_eq!(
            ca.kind,
            StepKind::InstallCa {
                identity: Some(OTHER.into())
            }
        );
        assert_eq!(
            ca.text,
            "Install the certificate of Other CA on this device"
        );
        assert_eq!(ca.note.as_deref(), Some(OTHER_CERTIFICATE));
        assert_eq!(ca.depends_on, None);
        assert!(!ca.checked && ca.enabled.is_ok());
        assert_eq!(install_step_for(&plan, false).as_ref(), Some(ca));
        // No identity of its own: refused with the reason.
        let mut f = facts();
        f.avds[0].identity = None;
        let plan = build_plan(&imported(manifest()), &scripts(), &f, None);
        let ca = step(&plan, is_ca);
        assert_eq!(ca.kind, StepKind::InstallCa { identity: None });
        assert!(ca.enabled.is_err() && !ca.checked);
    }

    #[test]
    fn ticking_identity_names_the_workspaces_identity() {
        for m in [manifest(), imported(manifest())] {
            let plan = build_plan(&m, &scripts(), &facts(), None);
            let at = identity_index(&plan);
            let with = install_step_for(&plan, true).unwrap();
            assert_eq!(
                with.kind,
                StepKind::InstallCa {
                    identity: Some(LAB.into())
                }
            );
            assert_eq!(
                with.text,
                "Install the certificate of Lab CA on this device"
            );
            assert_eq!(with.note, None);
            assert_eq!(with.depends_on, Some(at));
            let without = install_step_for(&plan, false).unwrap();
            assert_eq!(
                without.kind,
                StepKind::InstallCa {
                    identity: Some(OTHER.into())
                }
            );
            assert_eq!(without.depends_on, None);
        }
        // A local plan shows the ticked form; the identity in use needs no
        // Identity step and no variants.
        let plan = build_plan(&manifest(), &scripts(), &facts(), None);
        assert_eq!(step(&plan, is_ca).depends_on, Some(identity_index(&plan)));
        let mut f = facts();
        f.avds[0].identity = Some(LAB.into());
        let plan = build_plan(&imported(manifest()), &scripts(), &f, None);
        assert!(plan.ca_variants.is_none() && !has(&plan, is_identity));
        assert_eq!(
            install_step_for(&plan, false).unwrap().kind,
            StepKind::InstallCa {
                identity: Some(LAB.into())
            }
        );
    }

    #[test]
    fn ca_step_identity_matches_its_text() {
        let mut cases = Vec::new();
        cases.push(facts());
        let mut f = facts();
        f.identities.retain(|i| i.id.as_str() != LAB);
        cases.push(f);
        let mut f = facts();
        f.identities[0].status = IdentityStatus::Revoked;
        cases.push(f);
        let mut f = facts();
        f.avds[0].identity = Some(LAB.into());
        cases.push(f);
        let mut f = facts();
        f.avds[0].identity = None;
        cases.push(f);
        let mut f = facts();
        f.kept_pem_sha256 = None;
        cases.push(f);
        for f in &cases {
            for m in [manifest(), imported(manifest())] {
                let plan = build_plan(&m, &scripts(), f, None);
                for ticked in [true, false] {
                    let ca = install_step_for(&plan, ticked).unwrap();
                    let StepKind::InstallCa { identity } = &ca.kind else {
                        panic!("{ca:?}");
                    };
                    match identity {
                        Some(id) => {
                            let named = f.identities.iter().find(|i| i.id.as_str() == id).unwrap();
                            assert_eq!(named.status, IdentityStatus::Active);
                            assert_eq!(
                                ca.text,
                                format!("Install the certificate of {} on this device", named.name)
                            );
                        }
                        None => assert!(ca.enabled.is_err() && !ca.checked, "{ca:?}"),
                    }
                }
            }
        }
    }

    /// The plan for workspace `id` from the command, through the event.
    async fn plan_of(
        core: &crate::state::SharedCore,
        events: &std::sync::mpsc::Receiver<crate::Event>,
        id: &str,
    ) -> ReopenPlan {
        crate::workspace::handle(
            core,
            crate::WorkspaceCommand::Plan {
                id: id.into(),
                target: None,
                seq: 41,
            },
        );
        for _ in 0..1000 {
            while let Ok(e) = events.try_recv() {
                match e {
                    crate::Event::WorkspacePlan { id: w, seq, plan } if w == id => {
                        assert_eq!(seq, 41, "the request's number comes back");
                        return plan.unwrap_or_else(|e| panic!("{e:?}"));
                    }
                    crate::Event::Error(e) => panic!("{e:?}"),
                    _ => {}
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("no plan");
    }

    #[tokio::test]
    async fn plan_command_matches_the_identity_by_the_kept_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let paths = crate::AppPaths::from_root(dir.path().join("data"));
        paths.ensure_dirs().unwrap();
        let (core, events) = crate::test_core(paths);
        let lab = crate::certs::store(&core, |s| s.create("Lab CA"))
            .await
            .unwrap();
        let identity = crate::certs::store(&core, move |s| {
            Ok(crate::workspace::store::identity_of(s, lab.as_str()))
        })
        .await
        .unwrap()
        .unwrap();
        let init = crate::NewWorkspace {
            device: manifest().device,
            start_snapshot: None,
            identity,
            ca_installed: false,
            proxy: manifest().proxy,
            scripts: scripts(),
        };
        let m = core.workspaces.create("Assessment", init).unwrap();
        let id = m.id.to_string();
        assert_eq!(
            kept_pem_sha256(&core.workspaces, &m.id),
            m.identity.as_ref().map(|i| i.fingerprint_sha256.clone())
        );
        // Found by the kept certificate; only the missing device stops it.
        let plan = plan_of(&core, &events, &id).await;
        assert_eq!(plan.device, DeviceMatch::Missing);
        let assign = step(&plan, is_identity);
        assert_eq!(assign.text, "Use the certificate identity Lab CA");
        assert_eq!(assign.enabled, Err(CHOOSE_DEVICE.into()));
        // Without the kept certificate the manifest alone claims nothing.
        let pem = core
            .workspaces
            .dir_of(&m.id)
            .join(crate::workspace::store::IDENTITY_FILE);
        std::fs::remove_file(&pem).unwrap();
        assert_eq!(kept_pem_sha256(&core.workspaces, &m.id), None);
        let plan = plan_of(&core, &events, &id).await;
        assert_eq!(
            step(&plan, is_identity).enabled,
            Err("The certificate identity Lab CA isn't on this computer".into())
        );
        // Nor does a file that isn't a public certificate.
        std::fs::write(&pem, "-----BEGIN PRIVATE KEY-----\nAAAA\n").unwrap(); // secret-scan:allow (a fake, not a key)
        assert_eq!(kept_pem_sha256(&core.workspaces, &m.id), None);
    }

    #[tokio::test]
    async fn a_plan_that_cant_be_made_is_its_numbered_reply() {
        let dir = tempfile::tempdir().unwrap();
        let paths = crate::AppPaths::from_root(dir.path().join("data"));
        paths.ensure_dirs().unwrap();
        let (core, events) = crate::test_core(paths);
        let id = "ffffffffffffffff";
        crate::workspace::handle(
            &core,
            crate::WorkspaceCommand::Plan {
                id: id.into(),
                target: None,
                seq: 9,
            },
        );
        for _ in 0..1000 {
            while let Ok(e) = events.try_recv() {
                match e {
                    crate::Event::WorkspacePlan { id: w, seq, plan } if w == id => {
                        assert_eq!(seq, 9);
                        let e = plan.expect_err("no such workspace");
                        assert_eq!(e.title, crate::REOPEN_PLAN_FAILED);
                        // Said once, in the reply: no banner as well.
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        assert!(
                            !events
                                .try_iter()
                                .any(|e| matches!(e, crate::Event::Error(_)))
                        );
                        return;
                    }
                    crate::Event::Error(e) => panic!("an error event: {e:?}"),
                    _ => {}
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("no reply");
    }

    #[test]
    fn imported_traffic_counts_are_labelled_recorded() {
        // Someone else's manifest says how many flows: not checked until
        // the part is opened, so it is said as recorded.
        let plan = build_plan(&imported(manifest()), &scripts(), &facts(), None);
        assert_eq!(
            step(&plan, is_traffic).text,
            "Show the saved traffic (t-first, recorded: 12 flows)"
        );
        let plan = build_plan(&manifest(), &scripts(), &facts(), None);
        assert_eq!(
            step(&plan, is_traffic).text,
            "Show the saved traffic (t-first, 12 flows)"
        );
    }

    #[test]
    fn plan_command_debug_shows_no_names() {
        let cmd = crate::WorkspaceCommand::Plan {
            id: "0123456789abcdef".into(),
            target: Some("bank_device".into()),
            seq: 1,
        };
        let shown = format!("{cmd:?}");
        assert!(!shown.contains("bank_device"), "{shown}");
    }

    #[test]
    fn untrusted_names_reach_step_text_plain() {
        let mut m = imported(manifest());
        m.identity.as_mut().unwrap().name = "Lab\u{202e}CA\u{7}".into();
        m.name = "Bank\u{200f}".into();
        let mut f = facts();
        f.kept_pem_sha256 = None;
        let plan = build_plan(&m, &scripts(), &f, None);
        let mut texts = vec![plan.name.clone()];
        for s in &plan.steps {
            texts.push(s.text.clone());
            texts.extend(s.enabled.clone().err());
        }
        for text in texts {
            assert!(
                !text.contains(['\u{202e}', '\u{7}', '\u{200f}']),
                "{text:?}"
            );
        }
    }

    #[test]
    fn details_name_rules_pause_and_upstream_of_listed_steps() {
        let mut f = facts();
        f.proxy.upstream_host = Some("proxy.example.com".into());
        f.proxy.upstream_port = Some(3128);
        let mut m = manifest();
        m.proxy.accept_invalid_upstream = true;
        let mut s = scripts();
        s.rules[1].name = "Bearer\u{202e}rule\u{7}".into();
        s.rules.extend((4..=60).map(rule));
        let plan = build_plan(&m, &s, &f, None);
        let d = &plan.details;
        assert_eq!(d.rules.len(), MAX_DETAIL_RULES);
        assert_eq!(d.rules[0], "rule 1");
        assert!(
            !d.rules[1].contains(['\u{202e}', '\u{7}']),
            "{:?}",
            d.rules[1]
        );
        assert_eq!(d.more_rules, 60 - MAX_DETAIL_RULES);
        assert_eq!(d.pause_when.as_deref(), Some("host:bank.example"));
        assert_eq!(
            d.upstream,
            Some((
                "proxy.example.com:3128".to_owned(),
                "127.0.0.1:8080, accepting any server certificate".to_owned()
            ))
        );
        // Debug shows counts only.
        let shown = format!("{d:?}");
        assert!(
            !shown.contains("rule 1") && !shown.contains("bank.example"),
            "{shown}"
        );
        // Settings equal to the current ones: nothing to detail.
        let mut f = facts();
        f.proxy.upstream_host = Some("127.0.0.1".into());
        f.proxy.upstream_port = Some(8080);
        f.rules = scripts().rules;
        f.intercept = scripts().intercept;
        let plan = build_plan(&manifest(), &scripts(), &f, None);
        assert_eq!(plan.details, ReopenDetails::default());
        // No upstream on either side reads "None".
        let mut m = manifest();
        m.proxy.upstream = None;
        let plan = build_plan(&m, &scripts(), &facts(), None);
        assert_eq!(plan.details.upstream, None, "equal: not listed");
        let mut f = facts();
        f.proxy.upstream_host = Some("10.0.0.1".into());
        f.proxy.upstream_port = Some(80);
        let plan = build_plan(&m, &scripts(), &f, None);
        assert_eq!(
            plan.details.upstream,
            Some(("10.0.0.1:80".to_owned(), "None".to_owned()))
        );
        // An empty pause condition pauses everything.
        let mut s = scripts();
        s.intercept.pause_when.clear();
        s.intercept.responses = true;
        let plan = build_plan(&manifest(), &s, &facts(), None);
        assert_eq!(plan.details.pause_when.as_deref(), Some(""));
    }

    fn is_rules(k: &StepKind) -> bool {
        matches!(k, StepKind::Rules)
    }

    fn is_proxy(k: &StepKind) -> bool {
        matches!(k, StepKind::ProxyOn)
    }

    #[test]
    fn rules_step_says_whether_the_switch_is_on() {
        let off = build_plan(&manifest(), &scripts(), &facts(), None);
        assert!(
            step(&off, is_rules)
                .text
                .ends_with("; Match & Replace stays off)"),
            "{}",
            step(&off, is_rules).text
        );
        let mut f = facts();
        f.rules_on = true;
        let on = build_plan(&manifest(), &scripts(), &f, None);
        assert_eq!(
            step(&on, is_rules).text,
            "Use the workspace's 3 Match & Replace rules (replaces your 5 rules; Match & \
             Replace is on, so they apply at once)"
        );
    }

    #[test]
    fn proxy_step_on_research_notes_the_certificate_install() {
        // The CA install is ticked and runs: no note.
        let plan = build_plan(&manifest(), &scripts(), &facts(), None);
        assert_eq!(step(&plan, is_proxy).note, None);
        assert_eq!(proxy_step_for(&plan, true).unwrap().note, None);
        // Unticked in the dialog: the note.
        assert_eq!(
            proxy_step_for(&plan, false).unwrap().note.as_deref(),
            Some(PROXY_INSTALLS_CA)
        );
        // No CA install in the plan: the note by default.
        let mut m = manifest();
        m.ca_installed = false;
        let plan = build_plan(&m, &scripts(), &facts(), None);
        assert!(!has(&plan, is_ca));
        assert_eq!(
            step(&plan, is_proxy).note.as_deref(),
            Some(PROXY_INSTALLS_CA)
        );
        // An install that can't run (another computer's identity, its own
        // unusable) is no install either.
        let mut f = facts();
        f.avds[0].identity = None;
        f.kept_pem_sha256 = None;
        let plan = build_plan(&manifest(), &scripts(), &f, None);
        assert!(step(&plan, is_ca).enabled.is_err());
        assert_eq!(
            step(&plan, is_proxy).note.as_deref(),
            Some(PROXY_INSTALLS_CA)
        );
        // Play Store devices get no system certificate from the proxy.
        let mut m = manifest();
        m.ca_installed = false;
        m.device.as_mut().unwrap().kind = DeviceKind::PlayStore;
        let mut f = facts();
        f.avds[0].kind = DeviceKind::PlayStore;
        let plan = build_plan(&m, &scripts(), &f, None);
        assert_eq!(step(&plan, is_proxy).note, None);
        assert_eq!(proxy_step_for(&plan, false).unwrap().note, None);
    }

    #[test]
    fn identity_step_notes_the_install_on_a_trusting_device() {
        let plan = build_plan(&manifest(), &scripts(), &facts(), None);
        assert_eq!(step(&plan, is_identity).note, None);
        let mut f = facts();
        f.avds[0].ca_installed = true;
        let plan = build_plan(&manifest(), &scripts(), &f, None);
        let identity = step(&plan, is_identity);
        assert_eq!(identity.note.as_deref(), Some(IDENTITY_INSTALLS_CA));
        assert!(identity.checked);
        // The install it brings is the workspace's identity, as the CA step
        // with Identity ticked names it.
        assert_eq!(
            install_step_for(&plan, true).unwrap().kind,
            StepKind::InstallCa {
                identity: Some(LAB.into())
            }
        );
        // Never ticked for an imported workspace.
        let plan = build_plan(&imported(manifest()), &scripts(), &f, None);
        let identity = step(&plan, is_identity);
        assert_eq!(identity.note.as_deref(), Some(IDENTITY_INSTALLS_CA));
        assert!(!identity.checked);
        // A Play Store device has no such install.
        let mut m = manifest();
        m.device.as_mut().unwrap().kind = DeviceKind::PlayStore;
        f.avds[0].kind = DeviceKind::PlayStore;
        let plan = build_plan(&m, &scripts(), &f, None);
        assert_eq!(step(&plan, is_identity).note, None);
    }
}
