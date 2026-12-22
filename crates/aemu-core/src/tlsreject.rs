//! From TLS rejection to unpinning (Decision 13): TLS-rejected flows grouped
//! by device and app, a likely reason for each, and what the next
//! connection did after "Unpin and restart this app" (whose run may hold
//! other bypass parts too: `unpin_run` finds it by Unpin alone).
//!
//! Everything read here is untrusted: package names and hosts are device
//! and network text (sanitized and cut by the flow store), shown as plain
//! text only. The groups are capped while they are built.

use aemu_apk::{AppReport, EffectiveDomain, EffectiveNsc};
use aemu_certs::{CertStatus, TrustStore};
use aemu_proxy::{FlowId, FlowState, FlowStore, FlowSummary, Origin};
use std::collections::{HashMap, VecDeque};
use std::time::Duration;
use time::OffsetDateTime;

/// The most groups kept.
pub const MAX_GROUPS: usize = 200;
/// The most hosts kept per group.
pub const MAX_GROUP_HOSTS: usize = 100;
/// The most hosts counted per group while it is built; the most rejected
/// [`MAX_GROUP_HOSTS`] of them are kept.
const MAX_COUNTED_HOSTS: usize = 4 * MAX_GROUP_HOSTS;
/// The most flow ids kept per group.
pub const MAX_GROUP_FLOWS: usize = 1000;
/// How long the outcome of an Unpin waits for the app's next connection.
pub const OUTCOME_WINDOW: Duration = Duration::from_secs(60);
/// How long after an Unpin run ended its outcome keeps being read: a
/// connection gets its app only after `uidmap`'s window and slack (up to
/// 3 s), so a flow that started before the end may count late. Flows that
/// start after the end never count.
pub const OUTCOME_GRACE: Duration = Duration::from_secs(5);

/// TLS rejections of one app on one device (or, when the app isn't known,
/// of one host).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectGroup {
    pub device: String,
    /// `None`: "App unknown" (the group is then one host's).
    pub package: Option<String>,
    /// Hosts with their rejection counts, most rejected first.
    pub hosts: Vec<(String, u32)>,
    pub first: OffsetDateTime,
    pub last: OffsetDateTime,
    /// At most [`MAX_GROUP_FLOWS`]: the last ones read.
    pub flows: Vec<FlowId>,
}

/// Groups the TLS-rejected flows of `flows` (of `device` only, when given)
/// by device and app; flows of an unknown app are grouped by host. Newest
/// group first, hosts by count. At most [`MAX_GROUPS`] groups (a full set
/// drops the group seen longest ago for a newer one; a dropped group that
/// comes back starts over, with only its later rejections),
/// [`MAX_GROUP_HOSTS`] hosts per group (the most rejected of the first
/// `MAX_COUNTED_HOSTS` seen) and [`MAX_GROUP_FLOWS`] flow ids per group
/// (the last read).
pub fn group_rejections(flows: &[FlowSummary], device: Option<&str>) -> Vec<RejectGroup> {
    let mut g = Grouper::default();
    for s in flows {
        if device.is_none_or(|d| s.device == d) {
            g.add(s);
        }
    }
    g.finish()
}

/// What a group is keyed by: the device and the app, or the device and the
/// host when the app isn't known.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum GroupKey {
    App(String, String),
    Host(String, String),
}

/// A group while it is built.
#[derive(Debug)]
struct Building {
    hosts: Vec<(String, u32)>,
    first: OffsetDateTime,
    last: OffsetDateTime,
    flows: VecDeque<FlowId>,
}

/// Builds [`RejectGroup`]s one row at a time, within the caps.
#[derive(Debug, Default)]
pub(crate) struct Grouper {
    groups: HashMap<GroupKey, Building>,
}

/// The app a row names, or `None` when it isn't known (not decided yet, or
/// `unknown`).
fn known_package(s: &FlowSummary) -> Option<&str> {
    s.package
        .as_deref()
        .filter(|p| !p.is_empty() && *p != crate::uidmap::UNKNOWN)
}

impl Grouper {
    /// Adds `s` when it is a TLS rejection.
    pub(crate) fn add(&mut self, s: &FlowSummary) {
        if s.state != FlowState::TlsRejected {
            return;
        }
        let key = match known_package(s) {
            Some(p) => GroupKey::App(s.device.clone(), p.to_owned()),
            None => GroupKey::Host(s.device.clone(), s.host.clone()),
        };
        if !self.groups.contains_key(&key) && self.groups.len() >= MAX_GROUPS {
            // Full: the group seen longest ago makes room for a newer one.
            let oldest = self
                .groups
                .iter()
                .min_by_key(|(_, b)| b.last)
                .map(|(k, b)| (k.clone(), b.last));
            match oldest {
                Some((k, last)) if last < s.started => {
                    self.groups.remove(&k);
                }
                _ => return,
            }
        }
        let b = self.groups.entry(key).or_insert_with(|| Building {
            hosts: Vec::new(),
            first: s.started,
            last: s.started,
            flows: VecDeque::new(),
        });
        b.first = b.first.min(s.started);
        b.last = b.last.max(s.started);
        if let Some((_, n)) = b.hosts.iter_mut().find(|(h, _)| *h == s.host) {
            *n = n.saturating_add(1);
        } else if b.hosts.len() < MAX_COUNTED_HOSTS {
            b.hosts.push((s.host.clone(), 1));
        }
        if b.flows.len() >= MAX_GROUP_FLOWS {
            b.flows.pop_front();
        }
        b.flows.push_back(s.id);
    }

    /// The groups, newest first; hosts by count, then by name.
    pub(crate) fn finish(self) -> Vec<RejectGroup> {
        let mut out: Vec<RejectGroup> = self
            .groups
            .into_iter()
            .map(|(key, mut b)| {
                let (device, package) = match key {
                    GroupKey::App(d, p) => (d, Some(p)),
                    GroupKey::Host(d, _) => (d, None),
                };
                b.hosts
                    .sort_by(|x, y| y.1.cmp(&x.1).then_with(|| x.0.cmp(&y.0)));
                b.hosts.truncate(MAX_GROUP_HOSTS);
                RejectGroup {
                    device,
                    package,
                    hosts: b.hosts,
                    first: b.first,
                    last: b.last,
                    flows: b.flows.into(),
                }
            })
            .collect();
        out.sort_by(|x, y| {
            y.last
                .cmp(&x.last)
                .then_with(|| x.device.cmp(&y.device))
                .then_with(|| x.package.cmp(&y.package))
                .then_with(|| x.hosts.first().cmp(&y.hosts.first()))
        });
        out
    }
}

/// Why an app likely refused the proxy's certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    CertificateTransparency,
    CaNotInstalled,
    UserCaNotTrusted,
    /// `config_pins`: the app's network security config pins the host.
    Pinning {
        config_pins: bool,
    },
    Unknown,
}

impl RejectReason {
    pub fn text(&self) -> &'static str {
        match self {
            RejectReason::CertificateTransparency => aemu_proxy::tls_rejected_label(37, true),
            RejectReason::CaNotInstalled => "Install the certificate on this device first",
            RejectReason::UserCaNotTrusted => {
                "The app doesn't trust user certificates (targets Android 7 or later without a \
                 network security config that allows them)"
            }
            RejectReason::Pinning { config_pins: true } => {
                "Likely certificate pinning (the app's network security config pins this host)"
            }
            RejectReason::Pinning { config_pins: false } => "Likely certificate pinning",
            RejectReason::Unknown => "Reason unknown",
        }
    }
}

/// What the likely reason is judged from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReasonFacts {
    /// The device's API level.
    pub api: u32,
    /// Whether the device trusts our certificate, and where.
    pub cert: CertStatus,
    /// The app's targetSdk as Android applies its defaults (the lowest any
    /// device configuration gives); `None` when not known. Shown only:
    /// `host_rules` already holds its trust default.
    pub target_sdk: Option<u32>,
    /// `(trusts_user, has_pins)` for the host, from the app's network
    /// security config; `None` when the app couldn't be analysed.
    pub host_rules: Option<(bool, bool)>,
}

/// The likely reason, in Decision 13's order.
pub fn likely_reason(f: &ReasonFacts) -> RejectReason {
    let system = matches!(
        f.cert,
        CertStatus::Trusted(TrustStore::System | TrustStore::SystemAndUser)
    );
    if f.api >= 37 && system {
        return RejectReason::CertificateTransparency;
    }
    if f.cert == CertStatus::NotTrusted {
        return RejectReason::CaNotInstalled;
    }
    // Everything below needs the app's report.
    let Some((trusts_user, has_pins)) = f.host_rules else {
        return RejectReason::Unknown;
    };
    let user_only = f.cert == CertStatus::Trusted(TrustStore::User);
    // `trusts_user` is the only trust input: it already holds Android's
    // targetSdk default (user CAs trusted up to target 23, from
    // `exposure_target_sdk`) and every config's anchors. False means the
    // app leaves user CAs out, whatever its target: never pinning.
    if user_only && !trusts_user {
        return RejectReason::UserCaNotTrusted;
    }
    if system || user_only {
        return RejectReason::Pinning {
            config_pins: has_pins,
        };
    }
    RejectReason::Unknown
}

/// What the app's next connection did after "Unpin and restart this app".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnpinOutcome {
    Waiting,
    Works(String),
    StillRejected(String),
    NoConnection,
    AppClosed,
}

impl UnpinOutcome {
    pub fn text(&self) -> String {
        match self {
            UnpinOutcome::Waiting => "Waiting for the app's next connection".into(),
            UnpinOutcome::Works(host) => format!("Works now: {host}"),
            UnpinOutcome::StillRejected(host) => {
                format!("Still rejected: {host}. The app may pin in native code.")
            }
            UnpinOutcome::NoConnection => "No new connection yet. Use the app to make one.".into(),
            UnpinOutcome::AppClosed => "The app closed".into(),
        }
    }
}

/// The outcome of an Unpin of `package` on `device` spawned at `since`
/// (`RunView::spawned`) whose run `ended` (`RunView::ended`; `None` while
/// it runs). Only the bypassed run's connections count: flows of that app
/// on that device that start in `[since, ended)`. The first of them that
/// decides (a decrypted request, or a TLS rejection) gives it; without one,
/// an ended run is "The app closed" (the UI reads it again for [`OUTCOME_GRACE`]
/// after the end, then fixes it), and an active one waits up to
/// [`OUTCOME_WINDOW`]. Flows of other apps and devices never count.
///
/// The brief had `run_ended: bool`; `ended` replaces it (fix round 1) so
/// that the app reopened without the bypass never decides the outcome.
pub fn unpin_outcome(
    flows: &[FlowSummary],
    device: &str,
    package: &str,
    since: OffsetDateTime,
    now: OffsetDateTime,
    ended: Option<OffsetDateTime>,
) -> UnpinOutcome {
    // The deciding flow that started first (ties: the lower id).
    let mut first: Option<(&FlowSummary, bool)> = None;
    for s in flows {
        let in_run = s.started >= since && ended.is_none_or(|end| s.started < end);
        if s.device != device || known_package(s) != Some(package) || !in_run {
            continue;
        }
        let Some(works) = decides(s) else {
            continue;
        };
        if first.is_none_or(|(f, _)| (s.started, s.id) < (f.started, f.id)) {
            first = Some((s, works));
        }
    }
    match first {
        Some((s, true)) => UnpinOutcome::Works(s.host.clone()),
        Some((s, false)) => UnpinOutcome::StillRejected(s.host.clone()),
        None if ended.is_some() => UnpinOutcome::AppClosed,
        None => {
            let waited = now - since;
            if waited.is_positive() && waited.unsigned_abs() >= OUTCOME_WINDOW {
                UnpinOutcome::NoConnection
            } else {
                UnpinOutcome::Waiting
            }
        }
    }
}

/// The run of `package` whose outcome "Unpin and restart this app" follows:
/// the newest in `runs` that unpins ([`RunKind::unpins`](crate::RunKind::unpins):
/// Unpin alone, or in a union with other bypass parts) and isn't one of
/// `before` (the app's run ids at the click). Its `spawned` and `ended`
/// go to [`unpin_outcome`].
pub fn unpin_run<'a>(
    runs: &'a [crate::RunView],
    package: &str,
    before: &std::collections::BTreeSet<u64>,
) -> Option<&'a crate::RunView> {
    runs.iter()
        .filter(|r| r.package == package && r.kind.unpins() && !before.contains(&r.run.0))
        .max_by_key(|r| (r.started, r.run.0))
}

/// Whether `s` decides an Unpin's outcome: `Some(true)` for a decrypted
/// request that completed or is still open, `Some(false)` for a TLS
/// rejection. CONNECT rows, plain HTTP, failures and the user's own sends
/// don't decide.
fn decides(s: &FlowSummary) -> Option<bool> {
    if s.origin != Origin::Device {
        return None;
    }
    if s.state == FlowState::TlsRejected {
        return Some(false);
    }
    let decrypted = !s.method.eq_ignore_ascii_case("connect")
        && (s.scheme.eq_ignore_ascii_case("https") || s.scheme.eq_ignore_ascii_case("wss"));
    (decrypted && matches!(s.state, FlowState::Complete | FlowState::Pending)).then_some(true)
}

/// `(trusts_user, has_pins)` for `host` from an app's effective network
/// security config. `certain` is false when the report is incomplete; then,
/// as when `nsc` itself is incomplete, the most permissive reading: user
/// certificates trusted, no pins.
pub(crate) fn host_rules(nsc: &EffectiveNsc, certain: bool, host: &str) -> (bool, bool) {
    if !certain || !nsc.complete {
        return (true, false);
    }
    match effective_domain(nsc, host) {
        Some(d) => (d.rules.trusts_user, d.pinned),
        None => (nsc.base.trusts_user, false),
    }
}

/// The entry of `nsc` Android applies to `host`, as
/// `ApplicationConfig.getConfigForHostname` picks it: the host's own entry,
/// else the nearest parent entry that includes subdomains; `None`: the
/// base. The verdict's entries are already merged over every candidate
/// file, with the targetSdk defaults of `exposure_target_sdk`.
fn effective_domain<'a>(nsc: &'a EffectiveNsc, host: &str) -> Option<&'a EffectiveDomain> {
    if host.len() > aemu_apk::MAX_HOST_LEN {
        return None;
    }
    let mut host = host.to_lowercase();
    if host.ends_with('.') {
        host.pop();
    }
    if host.is_empty() || host.starts_with('.') {
        return None;
    }
    let find = |name: &str, sub: bool| {
        nsc.domains
            .iter()
            .find(|d| d.include_subdomains == sub && d.domain == name)
    };
    // The host's own entry; one without subdomains covers exactly it.
    if let Some(d) = find(&host, false).or_else(|| find(&host, true)) {
        return Some(d);
    }
    host.match_indices('.')
        .find_map(|(at, _)| host.get(at + 1..).and_then(|parent| find(parent, true)))
}

/// `host_rules` for `host` from a whole report: anything left unchecked
/// (the manifest, a split, a network security config file) makes it the
/// most permissive reading.
pub fn report_host_rules(report: &AppReport, host: &str) -> (bool, bool) {
    let certain = report.complete
        && report.manifest.complete
        && report.manifest.app.nsc_complete
        && !report.nsc.as_ref().is_some_and(|n| n.truncated);
    host_rules(&report.nsc_effective, certain, host)
}

/// Rows read per page of the store.
const PAGE: usize = 2000;
/// The most pages read in one pass (a store that keeps changing is not
/// chased for ever).
const MAX_PAGES: usize = 1000;

/// Calls `f` on every row of `store`, oldest change first.
pub(crate) fn for_each_row(store: &FlowStore, mut f: impl FnMut(&FlowSummary)) {
    let mut seq = 0;
    for _ in 0..MAX_PAGES {
        let pull = store.summaries_since(seq, PAGE);
        pull.rows.iter().for_each(&mut f);
        if pull.rows.len() < PAGE || pull.next_seq == seq {
            break;
        }
        seq = pull.next_seq;
    }
}

/// The hosts `package` was seen rejecting on `device` in `store`, most
/// rejected first (at most [`MAX_GROUP_HOSTS`]).
pub(crate) fn rejected_hosts(store: &FlowStore, device: &str, package: &str) -> Vec<String> {
    let mut g = Grouper::default();
    for_each_row(store, |s| {
        if s.device == device && known_package(s) == Some(package) {
            g.add(s);
        }
    });
    g.finish()
        .into_iter()
        .next()
        .map(|group| group.hosts.into_iter().map(|(h, _)| h).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_apk::EffectiveRules;
    use aemu_proxy::{EditMark, Protocol, Transport};

    fn at(s: i64) -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(s)
    }

    fn flow(id: u64, device: &str, package: Option<&str>, host: &str, s: i64) -> FlowSummary {
        FlowSummary {
            id: FlowId(id),
            seq: id,
            conn: id,
            started: at(s),
            device: device.into(),
            package: package.map(Into::into),
            method: "CONNECT".into(),
            scheme: "https".into(),
            host: host.into(),
            path: String::new(),
            status: None,
            content_type: None,
            req_size: 0,
            res_size: 0,
            duration_ms: None,
            state: FlowState::TlsRejected,
            transport: Transport::Tcp,
            protocol: None,
            origin: Origin::Device,
            req_edit: EditMark::default(),
            res_edit: EditMark::default(),
            app_source: aemu_proxy::AppSource::Inferred,
            ws_messages: 0,
        }
    }

    fn request(id: u64, package: &str, host: &str, s: i64, state: FlowState) -> FlowSummary {
        FlowSummary {
            method: "GET".into(),
            path: "/".into(),
            protocol: Some(Protocol::Http1),
            state,
            ..flow(id, "Pixel", Some(package), host, s)
        }
    }

    fn facts(
        api: u32,
        cert: CertStatus,
        target: Option<u32>,
        rules: Option<(bool, bool)>,
    ) -> ReasonFacts {
        ReasonFacts {
            api,
            cert,
            target_sdk: target,
            host_rules: rules,
        }
    }

    fn rules(trusts_user: bool) -> EffectiveRules {
        EffectiveRules {
            cleartext: false,
            trusts_user,
        }
    }

    fn domain(name: &str, sub: bool, trusts_user: bool, pinned: bool) -> EffectiveDomain {
        EffectiveDomain {
            domain: name.into(),
            include_subdomains: sub,
            rules: rules(trusts_user),
            pinned,
        }
    }

    fn nsc(domains: Vec<EffectiveDomain>, complete: bool) -> EffectiveNsc {
        EffectiveNsc {
            base: rules(false),
            domains,
            candidates: 1,
            complete,
        }
    }

    #[test]
    fn groups_by_device_and_package() {
        let mut flows = vec![
            flow(1, "Pixel", Some("com.a"), "api.a.test", 10),
            flow(2, "Pixel", Some("com.a"), "cdn.a.test", 20),
            flow(3, "Pixel", Some("com.a"), "api.a.test", 30),
            flow(4, "Tablet", Some("com.a"), "api.a.test", 5),
            flow(5, "Pixel", Some("com.b"), "b.test", 40),
        ];
        // Not rejections: never grouped.
        let mut ok = flow(6, "Pixel", Some("com.c"), "c.test", 50);
        ok.state = FlowState::Complete;
        flows.push(ok);

        let all = group_rejections(&flows, None);
        assert_eq!(all.len(), 3);
        // Newest group first.
        assert_eq!(all[0].package.as_deref(), Some("com.b"));
        let a = &all[1];
        assert_eq!(
            (a.device.as_str(), a.package.as_deref()),
            ("Pixel", Some("com.a"))
        );
        assert_eq!(
            a.hosts,
            vec![("api.a.test".to_string(), 2), ("cdn.a.test".to_string(), 1)]
        );
        assert_eq!((a.first, a.last), (at(10), at(30)));
        assert_eq!(a.flows, vec![FlowId(1), FlowId(2), FlowId(3)]);
        assert_eq!(all[2].device, "Tablet");

        let pixel = group_rejections(&flows, Some("Pixel"));
        assert_eq!(pixel.len(), 2);
        assert!(pixel.iter().all(|g| g.device == "Pixel"));
    }

    #[test]
    fn unknown_package_groups_by_host() {
        let flows = [
            flow(1, "Pixel", None, "x.test", 1),
            flow(2, "Pixel", Some("unknown"), "x.test", 2),
            flow(3, "Pixel", Some("unknown"), "y.test", 3),
        ];
        let groups = group_rejections(&flows, None);
        assert_eq!(groups.len(), 2);
        assert!(groups.iter().all(|g| g.package.is_none()));
        assert_eq!(groups[0].hosts, vec![("y.test".to_string(), 1)]);
        assert_eq!(groups[1].hosts, vec![("x.test".to_string(), 2)]);
    }

    #[test]
    fn caps_hold_while_building() {
        let mut flows = Vec::new();
        let mut id = 0;
        // MAX_GROUPS + 10 apps: the oldest are dropped for the newer.
        for n in 0..(MAX_GROUPS + 10) {
            id += 1;
            let p = format!("com.app{n}");
            flows.push(flow(id, "Pixel", Some(&p), "h.test", n as i64));
        }
        let groups = group_rejections(&flows, None);
        assert_eq!(groups.len(), MAX_GROUPS);
        assert_eq!(groups[0].last, at((MAX_GROUPS + 9) as i64));
        assert!(groups.iter().all(|g| g.last >= at(10)));

        // One app over every host and flow limit.
        let mut flows = Vec::new();
        for n in 0..(MAX_GROUP_FLOWS + 50) {
            id += 1;
            let host = format!("h{}.test", n % (MAX_GROUP_HOSTS + 20));
            flows.push(flow(id, "Pixel", Some("com.big"), &host, n as i64));
        }
        let g = &group_rejections(&flows, None)[0];
        assert_eq!(g.hosts.len(), MAX_GROUP_HOSTS);
        assert_eq!(g.flows.len(), MAX_GROUP_FLOWS);
        assert_eq!(g.flows.last(), Some(&FlowId(id)));
        assert!(g.hosts.windows(2).all(|w| w[0].1 >= w[1].1));

        // A host first seen after MAX_GROUP_HOSTS others, but rejected most,
        // is kept.
        let mut flows = Vec::new();
        for n in 0..MAX_GROUP_HOSTS {
            id += 1;
            let host = format!("once{n}.test");
            flows.push(flow(id, "Pixel", Some("com.late"), &host, 1));
        }
        for _ in 0..5 {
            id += 1;
            flows.push(flow(id, "Pixel", Some("com.late"), "late.test", 2));
        }
        let g = &group_rejections(&flows, None)[0];
        assert_eq!(g.hosts.len(), MAX_GROUP_HOSTS);
        assert_eq!(g.hosts[0], ("late.test".to_string(), 5));
    }

    #[test]
    fn rejected_hosts_reads_only_that_apps_rejections_on_that_device() {
        let dir = tempfile::tempdir().unwrap();
        let store = FlowStore::new(dir.path().to_path_buf(), Default::default());
        let add = |device: &str, conn: u64, pkg: &str, host: &str, state: FlowState| {
            let id = store.begin(
                aemu_proxy::NewFlow {
                    started: at(conn as i64),
                    device: device.into(),
                    conn,
                    method: "CONNECT".into(),
                    scheme: "https".into(),
                    host: host.into(),
                    path: String::new(),
                    protocol: None,
                    transport: Transport::Tcp,
                    origin: Origin::Device,
                },
                Vec::new(),
            );
            store.set_package_for_conn(device, conn, pkg.into());
            store.finish(id, state);
        };
        add("Pixel", 1, "com.a", "one.test", FlowState::TlsRejected);
        add("Pixel", 2, "com.a", "two.test", FlowState::TlsRejected);
        add("Pixel", 3, "com.a", "two.test", FlowState::TlsRejected);
        add("Pixel", 4, "com.a", "fine.test", FlowState::Complete);
        add("Pixel", 5, "com.b", "b.test", FlowState::TlsRejected);
        add("Tablet", 6, "com.a", "tablet.test", FlowState::TlsRejected);
        assert_eq!(
            rejected_hosts(&store, "Pixel", "com.a"),
            ["two.test", "one.test"]
        );
        assert!(rejected_hosts(&store, "Pixel", "com.none").is_empty());
    }

    #[test]
    fn ct_reason_on_api_37_system_trusted() {
        for store in [TrustStore::System, TrustStore::SystemAndUser] {
            let f = facts(37, CertStatus::Trusted(store), Some(34), None);
            assert_eq!(likely_reason(&f), RejectReason::CertificateTransparency);
        }
        assert_eq!(
            RejectReason::CertificateTransparency.text(),
            aemu_proxy::tls_rejected_label(37, true)
        );
        // API 36: not CT.
        let f = facts(
            36,
            CertStatus::Trusted(TrustStore::System),
            Some(34),
            Some((false, false)),
        );
        assert_eq!(
            likely_reason(&f),
            RejectReason::Pinning { config_pins: false }
        );
    }

    #[test]
    fn ca_not_installed_reason() {
        let f = facts(36, CertStatus::NotTrusted, Some(34), Some((true, false)));
        assert_eq!(likely_reason(&f), RejectReason::CaNotInstalled);
        assert_eq!(
            RejectReason::CaNotInstalled.text(),
            "Install the certificate on this device first"
        );
    }

    #[test]
    fn user_ca_not_trusted_for_target_24_without_config() {
        let user = CertStatus::Trusted(TrustStore::User);
        let f = facts(36, user.clone(), Some(24), Some((false, false)));
        assert_eq!(likely_reason(&f), RejectReason::UserCaNotTrusted);
        assert_eq!(
            RejectReason::UserCaNotTrusted.text(),
            "The app doesn't trust user certificates (targets Android 7 or later without a \
             network security config that allows them)"
        );
        // Target 23 trusts user certificates by default, which `host_rules`
        // already says: then it pins. A target-23 config that leaves them
        // out doesn't trust them.
        let f = facts(36, user.clone(), Some(23), Some((true, false)));
        assert_eq!(
            likely_reason(&f),
            RejectReason::Pinning { config_pins: false }
        );
        let f = facts(36, user, Some(23), Some((false, false)));
        assert_eq!(likely_reason(&f), RejectReason::UserCaNotTrusted);
    }

    #[test]
    fn user_ca_trusted_by_config_means_pinning() {
        let f = facts(
            36,
            CertStatus::Trusted(TrustStore::User),
            Some(34),
            Some((true, false)),
        );
        assert_eq!(
            likely_reason(&f),
            RejectReason::Pinning { config_pins: false }
        );
        assert_eq!(
            RejectReason::Pinning { config_pins: false }.text(),
            "Likely certificate pinning"
        );
    }

    #[test]
    fn pin_set_for_host_marks_config_pins() {
        let f = facts(
            36,
            CertStatus::Trusted(TrustStore::SystemAndUser),
            Some(34),
            Some((true, true)),
        );
        assert_eq!(
            likely_reason(&f),
            RejectReason::Pinning { config_pins: true }
        );
        assert_eq!(
            RejectReason::Pinning { config_pins: true }.text(),
            "Likely certificate pinning (the app's network security config pins this host)"
        );
        // The host lookup: exact, then the nearest parent with subdomains.
        let n = nsc(
            vec![
                domain("a.test", true, false, true),
                domain("api.a.test", false, false, false),
            ],
            true,
        );
        assert_eq!(host_rules(&n, true, "x.a.test"), (false, true));
        assert_eq!(host_rules(&n, true, "A.TEST."), (false, true));
        assert_eq!(host_rules(&n, true, "api.a.test"), (false, false));
        assert_eq!(host_rules(&n, true, "other.test"), (false, false));
    }

    #[test]
    fn unknown_without_report() {
        for cert in [
            CertStatus::Trusted(TrustStore::User),
            CertStatus::Trusted(TrustStore::System),
            CertStatus::Unknown("Verify first".into()),
        ] {
            let f = facts(36, cert, None, None);
            assert_eq!(likely_reason(&f), RejectReason::Unknown);
        }
        assert_eq!(RejectReason::Unknown.text(), "Reason unknown");
    }

    #[test]
    fn incomplete_nsc_is_read_as_most_permissive() {
        let pinned = vec![domain("a.test", true, false, true)];
        // An incomplete verdict: user certificates trusted, no pins.
        assert_eq!(
            host_rules(&nsc(pinned.clone(), false), true, "a.test"),
            (true, false)
        );
        // An incomplete report (manifest, split, file): the same.
        assert_eq!(
            host_rules(&nsc(pinned, true), false, "a.test"),
            (true, false)
        );
        // So a user-only CA is never read as "doesn't trust user certificates".
        let f = facts(
            36,
            CertStatus::Trusted(TrustStore::User),
            Some(34),
            Some((true, false)),
        );
        assert_ne!(likely_reason(&f), RejectReason::UserCaNotTrusted);
    }

    #[test]
    fn works_on_first_completed_flow_after_spawn() {
        let flows = [
            request(1, "com.a", "late.test", 20, FlowState::TlsRejected),
            request(2, "com.a", "ok.test", 12, FlowState::Complete),
            // CONNECT rows (open or done), plain HTTP, a failure and the
            // user's own send don't decide.
            FlowSummary {
                state: FlowState::Pending,
                ..flow(3, "Pixel", Some("com.a"), "tunnel.test", 11)
            },
            request(
                7,
                "com.a",
                "fail.test",
                11,
                FlowState::Error("reset".into()),
            ),
            FlowSummary {
                origin: Origin::Repeater,
                ..request(8, "com.a", "sent.test", 11, FlowState::Complete)
            },
            FlowSummary {
                state: FlowState::Complete,
                ..flow(4, "Pixel", Some("com.a"), "tunnel.test", 11)
            },
            FlowSummary {
                scheme: "http".into(),
                ..request(5, "com.a", "plain.test", 11, FlowState::Complete)
            },
        ];
        let out = unpin_outcome(&flows[1..], "Pixel", "com.a", at(10), at(30), None);
        assert_eq!(out, UnpinOutcome::Works("ok.test".into()));
        assert_eq!(out.text(), "Works now: ok.test");
        // A pending decrypted request works too.
        let pending = [request(6, "com.a", "p.test", 15, FlowState::Pending)];
        assert_eq!(
            unpin_outcome(&pending, "Pixel", "com.a", at(10), at(30), Some(at(30))),
            UnpinOutcome::Works("p.test".into())
        );
        assert_eq!(
            unpin_outcome(&flows, "Pixel", "com.a", at(10), at(30), None),
            UnpinOutcome::Works("ok.test".into())
        );
    }

    #[test]
    fn still_rejected_outcome_names_native_pinning() {
        let flows = [
            flow(1, "Pixel", Some("com.a"), "pinned.test", 11),
            request(2, "com.a", "ok.test", 12, FlowState::Complete),
        ];
        let out = unpin_outcome(&flows, "Pixel", "com.a", at(10), at(30), None);
        assert_eq!(out, UnpinOutcome::StillRejected("pinned.test".into()));
        assert_eq!(
            out.text(),
            "Still rejected: pinned.test. The app may pin in native code."
        );
    }

    #[test]
    fn flows_of_other_packages_never_count() {
        let flows = [
            request(1, "com.other", "ok.test", 11, FlowState::Complete),
            flow(2, "Pixel", Some("com.other"), "x.test", 12),
            flow(3, "Pixel", None, "x.test", 12),
            flow(4, "Pixel", Some("unknown"), "x.test", 12),
            FlowSummary {
                device: "Tablet".into(),
                ..request(5, "com.a", "ok.test", 12, FlowState::Complete)
            },
        ];
        assert_eq!(
            unpin_outcome(&flows, "Pixel", "com.a", at(10), at(20), None),
            UnpinOutcome::Waiting
        );
    }

    #[test]
    fn flows_before_spawn_never_count() {
        let flows = [
            request(1, "com.a", "ok.test", 9, FlowState::Complete),
            flow(2, "Pixel", Some("com.a"), "x.test", 5),
        ];
        assert_eq!(
            unpin_outcome(&flows, "Pixel", "com.a", at(10), at(20), None),
            UnpinOutcome::Waiting
        );
        assert_eq!(
            UnpinOutcome::Waiting.text(),
            "Waiting for the app's next connection"
        );
    }

    #[test]
    fn no_connection_after_60_s() {
        let since = at(100);
        let window = time::Duration::seconds(60);
        assert_eq!(
            unpin_outcome(
                &[],
                "Pixel",
                "com.a",
                since,
                since + window - time::Duration::milliseconds(1),
                None
            ),
            UnpinOutcome::Waiting
        );
        let out = unpin_outcome(&[], "Pixel", "com.a", since, since + window, None);
        assert_eq!(out, UnpinOutcome::NoConnection);
        assert_eq!(
            out.text(),
            "No new connection yet. Use the app to make one."
        );
        // A clock that went back is still waiting.
        assert_eq!(
            unpin_outcome(&[], "Pixel", "com.a", since, at(0), None),
            UnpinOutcome::Waiting
        );
    }

    #[test]
    fn app_closed_when_run_ended_first() {
        let out = unpin_outcome(&[], "Pixel", "com.a", at(10), at(20), Some(at(20)));
        assert_eq!(out, UnpinOutcome::AppClosed);
        assert_eq!(out.text(), "The app closed");
        // Even after the window: the run's end is what happened.
        assert_eq!(
            unpin_outcome(&[], "Pixel", "com.a", at(10), at(200), Some(at(15))),
            UnpinOutcome::AppClosed
        );
        // A connection that decided before the end still counts.
        let flows = [request(1, "com.a", "ok.test", 11, FlowState::Complete)];
        assert_eq!(
            unpin_outcome(&flows, "Pixel", "com.a", at(10), at(20), Some(at(20))),
            UnpinOutcome::Works("ok.test".into())
        );
    }

    #[test]
    fn flows_after_run_end_never_count() {
        // The app reopened without the bypass after the run ended.
        let flows = [
            flow(1, "Pixel", Some("com.a"), "pinned.test", 20),
            request(2, "com.a", "ok.test", 25, FlowState::Complete),
        ];
        assert_eq!(
            unpin_outcome(&flows, "Pixel", "com.a", at(10), at(30), Some(at(20))),
            UnpinOutcome::AppClosed
        );
        // Just before the end still counts.
        let before = [flow(3, "Pixel", Some("com.a"), "pinned.test", 19)];
        assert_eq!(
            unpin_outcome(&before, "Pixel", "com.a", at(10), at(30), Some(at(20))),
            UnpinOutcome::StillRejected("pinned.test".into())
        );
    }

    #[test]
    fn outcome_is_frozen_after_end() {
        let ended = Some(at(40));
        let mut flows = Vec::new();
        // Asked again and again as rows arrive after the end: the same.
        for (n, now) in [41, 70, 500].into_iter().enumerate() {
            assert_eq!(
                unpin_outcome(&flows, "Pixel", "com.a", at(10), at(now), ended),
                UnpinOutcome::AppClosed
            );
            flows.push(request(
                n as u64,
                "com.a",
                "ok.test",
                now,
                FlowState::Complete,
            ));
            flows.push(flow(100 + n as u64, "Pixel", Some("com.a"), "x.test", now));
        }
        // A decision inside the run stays whatever comes later.
        let mut flows = vec![request(9, "com.a", "ok.test", 15, FlowState::Complete)];
        for now in [41, 70, 500] {
            flows.push(flow(now as u64, "Pixel", Some("com.a"), "x.test", now));
            assert_eq!(
                unpin_outcome(&flows, "Pixel", "com.a", at(10), at(now), ended),
                UnpinOutcome::Works("ok.test".into())
            );
        }
    }

    #[test]
    fn config_without_user_ca_is_not_pinning() {
        // `trusts_user` already holds Android's targetSdk default: false
        // means the app leaves user CAs out, whatever its target.
        let user = CertStatus::Trusted(TrustStore::User);
        for target in [None, Some(17), Some(23), Some(24), Some(36)] {
            for pins in [false, true] {
                let f = facts(36, user.clone(), target, Some((false, pins)));
                assert_eq!(
                    likely_reason(&f),
                    RejectReason::UserCaNotTrusted,
                    "{target:?}"
                );
            }
        }
    }

    fn run(id: u64, package: &str, kind: crate::RunKind, started: i64) -> crate::RunView {
        crate::RunView {
            run: aemu_frida::RunId(id),
            package: package.into(),
            kind,
            started: at(started),
            spawned: Some(at(started + 1)),
            ended: None,
            state: crate::FridaRunState::Running,
            ready_parts: Vec::new(),
            hooked: Vec::new(),
            missing: Vec::new(),
            hits: 0,
            events: 0,
            dropped: 0,
            too_long: 0,
            errors: 0,
            output_lines: 0,
        }
    }

    #[test]
    fn tls_outcome_still_tracks_unpin_in_union() {
        use crate::RunKind;
        use aemu_frida::{BypassPart, Preset};
        let runs = vec![
            run(1, "com.a", RunKind::Bypass(vec![BypassPart::Unpin]), 1),
            run(2, "com.a", RunKind::Trace(vec![Preset::Crypto]), 2),
            run(3, "com.a", RunKind::Bypass(vec![BypassPart::Root]), 3),
            run(
                4,
                "com.a",
                RunKind::Bypass(vec![BypassPart::Unpin, BypassPart::Root]),
                4,
            ),
            run(5, "com.b", RunKind::Bypass(vec![BypassPart::Unpin]), 5),
        ];
        // The newest run of the app that unpins, the union included.
        let before = std::collections::BTreeSet::from([1]);
        let got = unpin_run(&runs, "com.a", &before).map(|r| r.run.0);
        assert_eq!(got, Some(4));
        // A run without Unpin (root alone, a trace) is never the Unpin's.
        let before = std::collections::BTreeSet::from([1, 4]);
        assert_eq!(unpin_run(&runs, "com.a", &before), None);
        // Its outcome counts from the union run's spawn, as for Unpin.
        let union = unpin_run(&runs, "com.a", &std::collections::BTreeSet::new()).unwrap();
        let ok = request(9, "com.a", "ok.test", 6, FlowState::Complete);
        let since = union.spawned.unwrap();
        assert_eq!(
            unpin_outcome(&[ok], "Pixel", "com.a", since, at(30), union.ended),
            UnpinOutcome::Works("ok.test".into())
        );
    }
}
