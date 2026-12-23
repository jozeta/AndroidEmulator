#![allow(clippy::indexing_slicing)]

use super::*;
use crate::state::{Emitter, Live};
use crate::{Command, CoreOptions, ProxyCommand};
use aemu_adb::LogLevel;
use aemu_avd::{AvdMeta, FormFactor};
use aemu_platform::AppPaths;
use std::path::Path;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};

const DEV: &str = "dev_1";
const PKG: &str = "com.example.app";
const HELPER: &str = "com.example.helper";
const UID: u32 = 10_123;
/// `pm list packages -U`: a shared uid (two packages), another app, and the
/// app again for a second user (never taken).
const PM: &str = "package:com.example.app uid:10123\npackage:com.other uid:10200\npackage:com.example.helper uid:10123\npackage:com.example.app uid:1010123\n";
const LISTENER: u16 = 41_000;

#[derive(Default)]
struct FakePorts {
    started: Mutex<Vec<u32>>,
    stopped: Mutex<Vec<u32>>,
    /// Each start's and each stop's uid and generation.
    started_pairs: Mutex<Vec<(u32, u64)>>,
    stopped_pairs: Mutex<Vec<(u32, u64)>>,
    next: AtomicU16,
}

impl RedirectPorts for FakePorts {
    fn start<'a>(
        &'a self,
        _device: &'a str,
        uid: u32,
        _packages: Vec<String>,
    ) -> PortsFuture<'a, Result<PairPorts, UserError>> {
        Box::pin(async move {
            lock(&self.started).push(uid);
            let n = self.next.fetch_add(2, Ordering::SeqCst);
            let generation = 7_000 + u64::from(n);
            lock(&self.started_pairs).push((uid, generation));
            Ok(PairPorts {
                tls: 50_000 + n,
                http: 50_001 + n,
                generation,
            })
        })
    }

    fn stop<'a>(&'a self, _device: &'a str, uid: u32, generation: u64) -> PortsFuture<'a, ()> {
        Box::pin(async move {
            lock(&self.stopped).push(uid);
            lock(&self.stopped_pairs).push((uid, generation));
        })
    }
}

struct Fx {
    dir: tempfile::TempDir,
    core: SharedCore,
    events: std::sync::mpsc::Receiver<Event>,
    log: Arc<Mutex<Vec<DevCall>>>,
    /// What the process check answers.
    alive: Arc<AtomicU32>,
    /// What the probe answers.
    probe: Arc<Mutex<String>>,
    /// The other-ports count the counter listing shows.
    other: Arc<AtomicU32>,
    ports: Arc<FakePorts>,
}

fn fake_avd(home: &Path, id: &str, kind: DeviceKind) {
    std::fs::create_dir_all(home.join(format!("{id}.avd"))).unwrap();
    std::fs::write(home.join(format!("{id}.ini")), "path=ignored\n").unwrap();
    std::fs::write(
        home.join(format!("{id}.avd")).join("config.ini"),
        "avd.ini.displayname=Pixel 8\ntarget=android-36\nabi.type=arm64-v8a\n",
    )
    .unwrap();
    let meta = AvdMeta {
        kind,
        profile_id: "pixel_8".into(),
        form_factor: FormFactor::Phone,
        last_used: None,
        ca_installed: false,
        chrome_fix: None,
    };
    std::fs::write(
        home.join(format!("{id}.avd")).join("aemu.toml"),
        meta.to_toml().unwrap(),
    )
    .unwrap();
}

/// `DEV` (of `kind`) running with its window open, its proxy on when
/// `proxy`; the device's answers come from the fake.
fn fx(kind: DeviceKind, proxy: bool) -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_root(dir.path().join("data"));
    paths.ensure_dirs().unwrap();
    fake_avd(&paths.avd_home, DEV, kind);
    let (tx, events) = std::sync::mpsc::channel();
    let opts = CoreOptions {
        sources: Some(Vec::new()),
        check_accel: false,
        keystore: Some(Arc::new(aemu_platform::MemoryKeyStore::default())),
        host_isolation: false,
        ..CoreOptions::default()
    };
    let (core, _, _, _) = crate::build_core(paths, Emitter::new(tx, Box::new(|_| {})), opts);
    let (ltx, lrx) = tokio::sync::mpsc::unbounded_channel();
    std::mem::forget(lrx);
    let mut live = Live::new(RunState::Running, "Phone".into(), ltx);
    live.stream = Some(tokio::spawn(async {}).abort_handle());
    core.live().insert(DEV.into(), live);
    if proxy {
        crate::proxy::test_on(&core, DEV, LISTENER);
    }
    let log: Arc<Mutex<Vec<DevCall>>> = Arc::default();
    let alive = Arc::new(AtomicU32::new(1));
    let probe = Arc::new(Mutex::new("aemu-redir-probe: ok\n".to_owned()));
    let other = Arc::new(AtomicU32::new(0));
    let (l, a, p, o) = (log.clone(), alive.clone(), probe.clone(), other.clone());
    core.proxy.redirects.set_fake(Arc::new(move |call: &DevCall| {
        lock(&l).push(call.clone());
        Ok(match call {
            DevCall::Probe => lock(&p).clone(),
            DevCall::Packages => PM.to_owned(),
            DevCall::Alive(_) => format!("aemu-redir-alive: {}\n", a.load(Ordering::SeqCst)),
            DevCall::Count => format!(
                "Chain AEMU_REDIR (1 references)\n    pkts bytes target prot opt in out source destination\n{} 0 RETURN tcp -- * * 0.0.0.0/0 0.0.0.0/0 owner UID match 10123\n",
                o.load(Ordering::SeqCst)
            ),
            DevCall::On { .. } | DevCall::Off(_) | DevCall::Sweep => String::new(),
        })
    }));
    let ports = Arc::new(FakePorts::default());
    core.proxy.redirects.set_ports(ports.clone());
    Fx {
        dir,
        core,
        events,
        log,
        alive,
        probe,
        other,
        ports,
    }
}

impl Fx {
    fn calls(&self) -> Vec<DevCall> {
        lock(&self.log).clone()
    }

    /// Whether the uid's rules were removed: its own removal, or the
    /// sweep that removes every rule of ours (the proxy-off paths).
    fn off_ran_for(&self, uid: u32) -> bool {
        let calls = self.calls();
        calls.contains(&DevCall::Off(uid)) || calls.contains(&DevCall::Sweep)
    }

    fn dirty(&self) -> bool {
        self.core.proxy.redirects.rules_may_remain(DEV)
    }

    fn alive_checks(&self) -> usize {
        self.calls()
            .iter()
            .filter(|c| matches!(c, DevCall::Alive(_)))
            .count()
    }

    fn rows(&self) -> Vec<RedirectRow> {
        self.core.proxy.redirects.rows(DEV)
    }

    fn redirect_events(&self) -> Vec<Vec<RedirectRow>> {
        self.events
            .try_iter()
            .filter_map(|e| match e {
                Event::Redirect { device, rows } if device == DEV => Some(rows),
                _ => None,
            })
            .collect()
    }
}

/// Waits (at most 10 s) for `pred`.
async fn until(what: &str, pred: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !pred() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn death(process: &str) -> LogLine {
    LogLine {
        time: "12-22 10:00:00.000".into(),
        pid: 600,
        tid: 600,
        level: LogLevel::Info,
        tag: "ActivityManager".into(),
        message: format!("Process {process} (pid 4242) has died: fg TOP"),
        process: Some("system_server".into()),
    }
}

async fn redirect_on_with_scripted_adb() -> Fx {
    let f = fx(DeviceKind::Research, true);
    on(&f.core, DEV, PKG).await.expect("on");
    f
}

#[derive(Debug, Clone, Copy)]
enum Way {
    SwitchOff,
    AppStop,
    ProxyOff,
    DeviceStop,
    WindowClose,
    Quit,
}

async fn trigger(f: &Fx, way: Way) {
    let core = &f.core;
    match way {
        Way::SwitchOff => handle(
            core,
            RedirectCommand::Off {
                device: DEV.into(),
                package: PKG.into(),
            },
        ),
        Way::AppStop => {
            f.alive.store(0, Ordering::SeqCst);
            on_log_lines(core, DEV, &[death(PKG)]);
        }
        Way::ProxyOff => crate::proxy::handle(core, ProxyCommand::Disable(DEV.into())),
        Way::DeviceStop => crate::commands::handle(core, Command::StopDevice(DEV.into())),
        Way::WindowClose => crate::commands::handle(core, Command::CloseStream(DEV.into())),
        Way::Quit => crate::proxy::quit(core).await,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rules_removed_on_every_way_out() {
    for way in [
        Way::SwitchOff,
        Way::AppStop,
        Way::ProxyOff,
        Way::DeviceStop,
        Way::WindowClose,
        Way::Quit,
    ] {
        let f = redirect_on_with_scripted_adb().await;
        assert!(f.calls().contains(&DevCall::On {
            uid: UID,
            tls: 50_000,
            http: 50_001
        }));
        trigger(&f, way).await;
        until(&format!("{way:?}"), || f.off_ran_for(UID)).await;
        until(&format!("{way:?} pair"), || {
            lock(&f.ports.stopped).contains(&UID)
        })
        .await;
        until(&format!("{way:?} state"), || f.rows().is_empty()).await;
        assert!(f.core.proxy.redirects.owned_ports(DEV).is_empty());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn device_gone_drops_state_and_pair_without_adb() {
    let f = redirect_on_with_scripted_adb().await;
    let before = f.calls().len();
    crate::proxy::device_gone(&f.core, DEV);
    until("state", || f.rows().is_empty()).await;
    until("pair", || lock(&f.ports.stopped).contains(&UID)).await;
    // The device is gone: nothing more was asked of it.
    assert_eq!(f.calls().len(), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn device_up_sweep_removes_leftovers() {
    let f = redirect_on_with_scripted_adb().await;
    device_up(&f.core, DEV).await;
    assert_eq!(f.calls().last(), Some(&DevCall::Sweep));
    assert!(f.rows().is_empty());
    until("pair", || *lock(&f.ports.stopped) == [UID]).await;
    // On a device with no redirect state too (a crash's leftovers).
    let g = fx(DeviceKind::Research, true);
    device_up(&g.core, DEV).await;
    assert_eq!(g.calls(), [DevCall::Sweep]);
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_missing_owner_refuses_named() {
    let f = fx(DeviceKind::Research, true);
    *lock(&f.probe) = "aemu-redir-probe: owner\n".into();
    let e = on(&f.core, DEV, PKG).await.unwrap_err();
    assert_eq!(e.title, REDIRECT_ON_FAILED);
    assert_eq!(e.next_step, "This device's kernel has no `owner` match");
    // The probe ran first, and nothing else.
    assert_eq!(f.calls(), [DevCall::Probe]);
    assert!(lock(&f.ports.started).is_empty());
    // An answer that isn't understood refuses too.
    *lock(&f.probe) = "something else\n".into();
    assert!(on(&f.core, DEV, PKG).await.is_err());
    assert!(f.rows().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn refused_on_play_store_and_when_proxy_off() {
    let f = fx(DeviceKind::PlayStore, true);
    let e = on(&f.core, DEV, PKG).await.unwrap_err();
    assert_eq!(e.next_step, REDIRECT_NEEDS_ROOT);
    assert!(f.calls().is_empty(), "nothing reached the device");
    let f = fx(DeviceKind::Research, false);
    let e = on(&f.core, DEV, PKG).await.unwrap_err();
    assert_eq!(e.next_step, REDIRECT_NEEDS_PROXY);
    assert!(f.calls().is_empty(), "nothing reached the device");
    assert!(lock(&f.ports.started).is_empty());
    // An app of another user only (or none) is refused.
    let f = fx(DeviceKind::Research, true);
    assert!(on(&f.core, DEV, "com.missing").await.is_err());
    assert!(lock(&f.ports.started).is_empty());
    assert!(!f.calls().iter().any(|c| matches!(c, DevCall::On { .. })));
}

#[test]
fn consent_text_exact() {
    assert_eq!(
        redirect_consent("com.a", "Pixel 8"),
        "Send com.a's web traffic (TCP ports 80 and 443) through the proxy, even though it ignores \
         the proxy setting? This adds firewall rules on Pixel 8 for this app's user id; they are \
         removed when you turn it off, the app stops or the device stops."
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn shared_uid_names_all_packages() {
    let f = redirect_on_with_scripted_adb().await;
    let rows = f.rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].package, PKG);
    assert_eq!(rows[0].packages, [PKG, HELPER]);
    assert_eq!(rows[0].uid, UID);
    assert_eq!(f.redirect_events().last(), Some(&rows));
    // The other package of the uid is already on: no second pair.
    on(&f.core, DEV, HELPER).await.unwrap();
    assert_eq!(*lock(&f.ports.started), [UID]);
    // Off through either package removes the uid's rules.
    off(&f.core, DEV, HELPER).await.unwrap();
    assert!(f.off_ran_for(UID));
    assert!(f.rows().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn rules_stay_while_another_process_lives() {
    let f = redirect_on_with_scripted_adb().await;
    // The main process died; its `:remote` process (same uid) lives.
    let before = f.alive_checks();
    on_log_lines(&f.core, DEV, &[death(PKG)]);
    until("the check", || f.alive_checks() > before).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!f.off_ran_for(UID));
    assert_eq!(f.rows().len(), 1);
    // Then the last one goes.
    f.alive.store(0, Ordering::SeqCst);
    tokio::time::sleep(MARKER_GAP).await;
    on_log_lines(&f.core, DEV, &[death(&format!("{PKG}:remote"))]);
    until("off", || f.off_ran_for(UID)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn death_marker_triggers_uid_check_not_removal_alone() {
    let f = redirect_on_with_scripted_adb().await;
    f.alive.store(0, Ordering::SeqCst);
    // Lines that aren't a marker of the app's packages check nothing.
    let mut forged = death(PKG);
    forged.tag = "MyApp".into();
    on_log_lines(&f.core, DEV, &[death("com.other"), forged]);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(f.alive_checks(), 1, "only the switch-on's check");
    // A marker with a process left: the check runs at once (not after
    // 10 s) and finds one, so nothing is removed.
    f.alive.store(1, Ordering::SeqCst);
    let start = Instant::now();
    on_log_lines(&f.core, DEV, &[death(PKG)]);
    until("the check", || f.alive_checks() == 2).await;
    assert!(start.elapsed() < ALIVE_EVERY);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!f.off_ran_for(UID));
}

#[test]
fn uid_process_check_every_10_s() {
    let t0 = Instant::now();
    let mut s = Schedule::new(t0);
    assert_eq!(s.wake_at(t0), t0 + COUNT_EVERY);
    assert!(!s.take(t0 + Duration::from_secs(9)).alive);
    assert!(s.take(t0 + ALIVE_EVERY).alive);
    assert!(!s.take(t0 + Duration::from_secs(19)).alive);
    assert!(s.take(t0 + Duration::from_secs(20)).alive);
    assert_eq!(ALIVE_EVERY, Duration::from_secs(10));
    // A marker brings the check forward, at most once per gap.
    let t = t0 + Duration::from_secs(21);
    s.marker();
    assert_eq!(s.wake_at(t), t);
    assert!(s.take(t).alive);
    s.marker();
    assert_eq!(s.wake_at(t), t + MARKER_GAP);
    assert!(!s.take(t + Duration::from_millis(500)).alive);
    assert!(s.take(t + MARKER_GAP).alive);
}

#[tokio::test(flavor = "multi_thread")]
async fn our_restart_holds_redirect() {
    let f = redirect_on_with_scripted_adb().await;
    hold_for_restart(&f.core, DEV, PKG);
    f.alive.store(0, Ordering::SeqCst);
    on_log_lines(&f.core, DEV, &[death(PKG)]);
    until("the check", || f.alive_checks() == 2).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!f.off_ran_for(UID), "held across our restart");
    // The hold's rules, step by step.
    let now = Instant::now();
    let mut e = Entry {
        package: PKG.into(),
        packages: vec![PKG.into()],
        tls: 50_000,
        http: 50_001,
        generation: 1,
        other_ports: 0,
        seen_alive: true,
        hold: Some(Hold::new(now)),
        epoch: 1,
        failed: false,
    };
    assert_eq!(verdict(&mut e, Some(0), now), Verdict::Keep);
    // The new process seen: the hold ends, and a later stop removes.
    assert_eq!(verdict(&mut e, Some(1), now), Verdict::Keep);
    assert!(e.hold.is_none());
    assert_eq!(verdict(&mut e, Some(0), now), Verdict::Remove);
    // Never respawned: the hold runs out after 30 s.
    e.hold = Some(Hold::new(now));
    assert_eq!(
        verdict(&mut e, Some(0), now + Duration::from_secs(29)),
        Verdict::Keep
    );
    assert_eq!(
        verdict(&mut e, Some(0), now + RESTART_HOLD),
        Verdict::Remove
    );
    assert_eq!(RESTART_HOLD, Duration::from_secs(30));
    // An unreadable check removes nothing; an app never seen running
    // isn't taken for stopped, but whether it is still installed is read.
    assert_eq!(verdict(&mut e, None, now), Verdict::Keep);
    e.seen_alive = false;
    assert_eq!(verdict(&mut e, Some(0), now), Verdict::CheckInstalled);
}

#[tokio::test(flavor = "multi_thread")]
async fn other_ports_counter_read_every_5_s() {
    let t0 = Instant::now();
    let mut s = Schedule::new(t0);
    assert!(!s.take(t0 + Duration::from_secs(4)).count);
    assert!(s.take(t0 + COUNT_EVERY).count);
    assert!(!s.take(t0 + Duration::from_secs(9)).count);
    assert!(s.take(t0 + Duration::from_secs(10)).count);
    assert_eq!(COUNT_EVERY, Duration::from_secs(5));
    // A read updates the row and sends it once per change.
    let f = redirect_on_with_scripted_adb().await;
    let _ = f.redirect_events();
    f.other.store(7, Ordering::SeqCst);
    read_counts(&f.core, DEV).await;
    assert_eq!(f.rows()[0].other_ports, 7);
    assert_eq!(f.redirect_events().len(), 1);
    read_counts(&f.core, DEV).await;
    assert!(f.redirect_events().is_empty(), "unchanged: nothing sent");
}

#[tokio::test(flavor = "multi_thread")]
async fn host_isolation_allows_transparent_ports() {
    let f = redirect_on_with_scripted_adb().await;
    assert_eq!(
        f.core.proxy.redirects.owned_ports(DEV),
        [(UID, 50_000), (UID, 50_001)]
    );
    on(&f.core, DEV, "com.other").await.unwrap();
    assert_eq!(
        f.core.proxy.redirects.owned_ports(DEV),
        [
            (UID, 50_000),
            (UID, 50_001),
            (10_200, 50_002),
            (10_200, 50_003)
        ]
    );
    off(&f.core, DEV, PKG).await.unwrap();
    assert_eq!(
        f.core.proxy.redirects.owned_ports(DEV),
        [(10_200, 50_002), (10_200, 50_003)]
    );
    // The most pairs the rules can carry still make a short script.
    let owned: Vec<(u32, u16)> = (0..2 * MAX_REDIRECTS as u16)
        .map(|n| (19_990 + u32::from(n / 2), 60_000 + n))
        .collect();
    let args = aemu_adb::host_isolation_owned_args(
        5137,
        &[(5554, 5683), (8554, 8682)],
        Some(&[LISTENER, 42_000]),
        &owned,
    );
    assert!(args[2].len() < 2048, "{}", args[2].len());
    assert!(args[2].contains("19997:60015"));
}

#[tokio::test(flavor = "multi_thread")]
async fn at_most_max_redirects_per_device() {
    let f = fx(DeviceKind::Research, true);
    let listing: String = (0..=MAX_REDIRECTS)
        .map(|n| format!("package:com.app{n} uid:{}\n", 10_300 + n))
        .collect();
    let l = f.log.clone();
    f.core
        .proxy
        .redirects
        .set_fake(Arc::new(move |call: &DevCall| {
            lock(&l).push(call.clone());
            Ok(match call {
                DevCall::Probe => "aemu-redir-probe: ok\n".into(),
                DevCall::Packages => listing.clone(),
                DevCall::Alive(_) => "aemu-redir-alive: 1\n".into(),
                _ => String::new(),
            })
        }));
    for n in 0..MAX_REDIRECTS {
        on(&f.core, DEV, &format!("com.app{n}")).await.unwrap();
    }
    assert!(
        on(&f.core, DEV, &format!("com.app{MAX_REDIRECTS}"))
            .await
            .is_err()
    );
    assert_eq!(f.rows().len(), MAX_REDIRECTS);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_rule_script_undoes_everything() {
    let f = fx(DeviceKind::Research, true);
    let l = f.log.clone();
    f.core
        .proxy
        .redirects
        .set_fake(Arc::new(move |call: &DevCall| {
            lock(&l).push(call.clone());
            match call {
                DevCall::Probe => Ok("aemu-redir-probe: ok\n".into()),
                DevCall::Packages => Ok(PM.into()),
                DevCall::On { .. } => Err(uerr("x", "", "iptables: a rule can't be added")),
                _ => Ok(String::new()),
            }
        }));
    assert!(on(&f.core, DEV, PKG).await.is_err());
    assert!(f.off_ran_for(UID));
    assert_eq!(*lock(&f.ports.stopped), [UID]);
    assert!(f.rows().is_empty());
    assert!(f.core.proxy.redirects.owned_ports(DEV).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn redirect_state_memory_only() {
    let f = redirect_on_with_scripted_adb().await;
    f.other.store(3, Ordering::SeqCst);
    read_counts(&f.core, DEV).await;
    // Nothing of it reached a file.
    let mut stack = vec![f.dir.path().to_path_buf()];
    while let Some(p) = stack.pop() {
        if p.is_dir() {
            for e in std::fs::read_dir(&p).unwrap() {
                stack.push(e.unwrap().path());
            }
        } else if let Ok(text) = std::fs::read(&p) {
            let text = String::from_utf8_lossy(&text);
            assert!(!text.contains(PKG), "{}", p.display());
            assert!(!text.contains("10123"), "{}", p.display());
        }
    }
    // Debug shows lengths only.
    let row = &f.rows()[0];
    let debug = format!(
        "{row:?} {:?} {:?}",
        RedirectCommand::On {
            device: DEV.into(),
            package: PKG.into()
        },
        Event::Redirect {
            device: DEV.into(),
            rows: vec![row.clone()]
        }
    );
    assert!(!debug.contains(PKG), "{debug}");
    assert!(!debug.contains(HELPER), "{debug}");
}

#[tokio::test(flavor = "multi_thread")]
async fn cleanup_survives_the_off_limit() {
    let f = redirect_on_with_scripted_adb().await;
    f.core
        .proxy
        .redirects
        .set_slow(Some(Duration::from_secs(4)));
    let start = Instant::now();
    crate::proxy::off_bounded(&f.core, DEV).await;
    assert!(start.elapsed() < Duration::from_secs(4), "bounded");
    // The pair stops at once, while the device's answer is still slow.
    until("pair", || lock(&f.ports.stopped).contains(&UID)).await;
    assert!(f.rows().is_empty());
    assert!(f.dirty(), "rules may remain until the sweep is done");
    // The sweep wasn't cut off by the limit.
    until("sweep done", || !f.dirty()).await;
    assert!(f.calls().contains(&DevCall::Sweep));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_sweep_is_retried_and_said() {
    let f = redirect_on_with_scripted_adb().await;
    let sweeps = Arc::new(AtomicU32::new(0));
    let (l, n) = (f.log.clone(), sweeps.clone());
    f.core
        .proxy
        .redirects
        .set_fake(Arc::new(move |call: &DevCall| {
            lock(&l).push(call.clone());
            match call {
                DevCall::Sweep if n.fetch_add(1, Ordering::SeqCst) == 0 => {
                    Err(uerr("x", "", "busy"))
                }
                DevCall::Probe => Ok("aemu-redir-probe: ok\n".into()),
                DevCall::Packages => Ok(PM.into()),
                DevCall::Alive(_) => Ok("aemu-redir-alive: 1\n".into()),
                DevCall::Off(_) => Err(uerr("x", "", "busy")),
                _ => Ok(String::new()),
            }
        }));
    crate::proxy::handle(&f.core, ProxyCommand::Disable(DEV.into()));
    until("first sweep", || sweeps.load(Ordering::SeqCst) == 1).await;
    until("pair", || lock(&f.ports.stopped).contains(&UID)).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(f.dirty());
    let notices: Vec<Event> = f.events.try_iter().collect();
    assert!(
        notices
            .iter()
            .any(|e| matches!(e, Event::ProxyNotice { device, .. } if device == DEV)),
        "{notices:?}"
    );
    // The next switch-on sweeps first.
    crate::proxy::test_on(&f.core, DEV, LISTENER);
    on(&f.core, DEV, PKG).await.unwrap();
    assert_eq!(sweeps.load(Ordering::SeqCst), 2);
    assert!(!f.dirty());
    let calls = f.calls();
    let sweep = calls.iter().rposition(|c| *c == DevCall::Sweep).unwrap();
    let add = calls
        .iter()
        .rposition(|c| matches!(c, DevCall::On { .. }))
        .unwrap();
    assert!(sweep < add, "{calls:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_rollback_keeps_the_entry_and_pair() {
    let f = fx(DeviceKind::Research, true);
    let l = f.log.clone();
    f.core
        .proxy
        .redirects
        .set_fake(Arc::new(move |call: &DevCall| {
            lock(&l).push(call.clone());
            match call {
                DevCall::Probe => Ok("aemu-redir-probe: ok\n".into()),
                DevCall::Packages => Ok(PM.into()),
                DevCall::On { .. } | DevCall::Off(_) => Err(uerr("x", "", "iptables failed")),
                _ => Ok(String::new()),
            }
        }));
    let e = on(&f.core, DEV, PKG).await.unwrap_err();
    assert!(e.next_step.contains("Turn it off"), "{}", e.next_step);
    // Rules may be on the device: the entry and its pair stay, so a
    // switch-off (or the proxy's off) can remove them.
    assert_eq!(f.rows().len(), 1);
    assert!(lock(&f.ports.stopped).is_empty());
    assert_eq!(f.core.proxy.redirects.owned_ports(DEV).len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_entry_is_shown_and_a_switch_on_runs_the_rules_again() {
    let f = fx(DeviceKind::Research, true);
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (l, fl) = (f.log.clone(), fail.clone());
    f.core
        .proxy
        .redirects
        .set_fake(Arc::new(move |call: &DevCall| {
            lock(&l).push(call.clone());
            match call {
                DevCall::Probe => Ok("aemu-redir-probe: ok\n".into()),
                DevCall::Packages => Ok(PM.into()),
                DevCall::Alive(_) => Ok("aemu-redir-alive: 1\n".into()),
                DevCall::On { .. } | DevCall::Off(_) if fl.load(Ordering::SeqCst) => {
                    Err(uerr("x", "", "iptables failed"))
                }
                _ => Ok(String::new()),
            }
        }));
    on(&f.core, DEV, PKG).await.unwrap_err();
    let rows = f.rows();
    assert!(rows[0].failed, "{rows:?}");
    // Still failing: the switch-on runs the rules again and says so.
    let ons = |f: &Fx| {
        f.calls()
            .iter()
            .filter(|c| matches!(c, DevCall::On { .. }))
            .count()
    };
    on(&f.core, DEV, PKG).await.unwrap_err();
    assert_eq!(ons(&f), 2);
    assert!(f.rows()[0].failed);
    // Now it works: the same pair, the flag cleared.
    fail.store(false, Ordering::SeqCst);
    on(&f.core, DEV, PKG).await.unwrap();
    assert_eq!(ons(&f), 3);
    assert!(f.calls().contains(&DevCall::On {
        uid: UID,
        tls: 50_000,
        http: 50_001
    }));
    let rows = f.rows();
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].failed);
    assert_eq!(*lock(&f.ports.started), [UID]);
    // A working redirect switched on again runs nothing.
    on(&f.core, DEV, PKG).await.unwrap();
    assert_eq!(ons(&f), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_timed_out_proxy_off_abandons_the_redirects() {
    let f = redirect_on_with_scripted_adb().await;
    let lock_ = f.core.proxy.op_lock(DEV);
    let held = lock_.lock().await;
    let start = Instant::now();
    crate::proxy::off_bounded(&f.core, DEV).await;
    assert!(start.elapsed() < Duration::from_secs(5));
    assert!(!crate::proxy::is_on(&f.core, DEV));
    assert!(f.rows().is_empty());
    assert!(f.core.proxy.redirects.owned_ports(DEV).is_empty());
    assert!(f.dirty());
    until("pair", || lock(&f.ports.stopped).contains(&UID)).await;
    // The sweep runs once the lock is free.
    drop(held);
    until("sweep", || !f.dirty()).await;
    assert!(f.calls().contains(&DevCall::Sweep));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_switch_on_racing_a_proxy_off_ends_off() {
    let f = fx(DeviceKind::Research, true);
    let (l, core) = (f.log.clone(), f.core.clone());
    f.core
        .proxy
        .redirects
        .set_fake(Arc::new(move |call: &DevCall| {
            lock(&l).push(call.clone());
            if let DevCall::On { .. } = call {
                // The proxy's off ran out of time meanwhile.
                crate::proxy::test_off(&core, DEV);
                abandon(&core, DEV);
            }
            match call {
                DevCall::Probe => Ok("aemu-redir-probe: ok\n".into()),
                DevCall::Packages => Ok(PM.into()),
                _ => Ok(String::new()),
            }
        }));
    let e = on(&f.core, DEV, PKG).await.unwrap_err();
    assert_eq!(e.next_step, REDIRECT_NEEDS_PROXY);
    assert!(f.rows().is_empty());
    assert!(f.core.proxy.redirects.owned_ports(DEV).is_empty());
    assert!(f.off_ran_for(UID));
    until("pair", || lock(&f.ports.stopped).contains(&UID)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_queued_sweep_after_a_newer_one_does_nothing() {
    let f = redirect_on_with_scripted_adb().await;
    let lock_ = f.core.proxy.op_lock(DEV);
    let held = lock_.lock().await;
    let mark = mark_dirty(&f.core, DEV);
    let (c, d) = (f.core.clone(), DEV.to_owned());
    let queued = tokio::spawn(async move { sweep_later(&c, &d, mark).await });
    // A newer sweep (here: under the held lock) clears the mark first.
    sweep_now(&f.core, DEV).await.unwrap();
    let sweeps = || f.calls().iter().filter(|c| **c == DevCall::Sweep).count();
    assert_eq!(sweeps(), 1);
    drop(held);
    queued.await.unwrap();
    assert_eq!(sweeps(), 1);
    assert_eq!(f.rows().len(), 1, "the newer redirect stays");
}

#[test]
fn restart_hold_survives_the_old_process() {
    let now = Instant::now();
    let mut e = Entry {
        package: PKG.into(),
        packages: vec![PKG.into()],
        tls: 50_000,
        http: 50_001,
        generation: 1,
        other_ports: 0,
        seen_alive: true,
        hold: None,
        epoch: 1,
        failed: false,
    };
    e.hold = Some(Hold::new(now));
    // The old process, still there before the forced stop ends, keeps
    // the hold.
    assert_eq!(verdict(&mut e, Some(1), now), Verdict::Keep);
    assert!(e.hold.is_some());
    // The stop, then the new process: the hold ends.
    assert_eq!(verdict(&mut e, Some(0), now), Verdict::Keep);
    assert!(e.hold.is_some());
    assert_eq!(verdict(&mut e, Some(1), now), Verdict::Keep);
    assert!(e.hold.is_none());
    assert_eq!(verdict(&mut e, Some(0), now), Verdict::Remove);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_process_count_is_read_under_the_lock() {
    let f = redirect_on_with_scripted_adb().await;
    let lock_ = f.core.proxy.op_lock(DEV);
    let held = lock_.lock().await;
    on_log_lines(&f.core, DEV, &[death(PKG)]);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(f.alive_checks(), 1, "no read while another change runs");
    drop(held);
    until("the check", || f.alive_checks() == 2).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn device_up_says_whether_it_dropped_state() {
    let f = redirect_on_with_scripted_adb().await;
    assert!(device_up(&f.core, DEV).await);
    assert!(!device_up(&f.core, DEV).await);
    assert!(!f.dirty());
}

#[tokio::test(flavor = "multi_thread")]
async fn proxy_on_sweeps_a_marked_device_only() {
    let f = fx(DeviceKind::Research, true);
    sweep_if_marked(&f.core, DEV).await;
    assert!(!f.calls().contains(&DevCall::Sweep));
    mark_dirty(&f.core, DEV);
    sweep_if_marked(&f.core, DEV).await;
    assert!(f.calls().contains(&DevCall::Sweep));
    assert!(!f.dirty());
}

#[test]
fn shared_packages_are_capped_with_the_app_kept() {
    let listing: String = (0..20)
        .map(|n| format!("package:com.a{n:02} uid:10500\n"))
        .chain(std::iter::once("package:com.z uid:10500\n".to_owned()))
        .collect();
    let (uid, packages) = uid_of(&listing, "com.z").unwrap();
    assert_eq!(uid, 10_500);
    assert_eq!(packages.len(), MAX_SHARED);
    assert!(packages.iter().any(|p| p == "com.z"));
}

#[test]
fn row_label_is_the_flows_app_label() {
    let mut row = RedirectRow {
        package: PKG.into(),
        packages: vec![PKG.into()],
        uid: UID,
        other_ports: 0,
        failed: false,
    };
    assert_eq!(row.label(), PKG);
    row.packages.push(HELPER.into());
    assert_eq!(row.label(), format!("shared uid: {PKG}, {HELPER}"));
}

fn accepts(port: u16) -> bool {
    std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
}

/// `fx` with the engine's real listener pairs instead of the fake ones.
fn fx_with_engine_pairs() -> Fx {
    let f = fx(DeviceKind::Research, true);
    crate::proxy::wire_redirects(&f.core);
    f
}

#[tokio::test(flavor = "multi_thread")]
async fn pair_stopped_with_its_uid_redirect() {
    for way in [
        Way::SwitchOff,
        Way::AppStop,
        Way::ProxyOff,
        Way::DeviceStop,
        Way::WindowClose,
        Way::Quit,
    ] {
        let f = fx_with_engine_pairs();
        on(&f.core, DEV, PKG).await.expect("on");
        let owned = f.core.proxy.redirects.owned_ports(DEV);
        assert_eq!(owned.len(), 2, "{way:?}");
        assert!(owned.iter().all(|(uid, _)| *uid == UID));
        let (tls, http) = (owned[0].1, owned[1].1);
        // The rules point at the live pair.
        assert!(f.calls().contains(&DevCall::On {
            uid: UID,
            tls,
            http
        }));
        assert!(accepts(tls) && accepts(http), "{way:?}");
        trigger(&f, way).await;
        until(&format!("{way:?} pair"), || !accepts(tls) && !accepts(http)).await;
        assert!(f.core.proxy.redirects.owned_ports(DEV).is_empty());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_stop_names_its_pairs_generation() {
    let f = redirect_on_with_scripted_adb().await;
    off(&f.core, DEV, PKG).await.expect("off");
    on(&f.core, DEV, PKG).await.expect("on again");
    abandon(&f.core, DEV);
    until("pair", || lock(&f.ports.stopped_pairs).len() == 2).await;
    let started = lock(&f.ports.started_pairs).clone();
    assert_eq!(started.len(), 2);
    assert_ne!(started[0].1, started[1].1);
    assert_eq!(*lock(&f.ports.stopped_pairs), started);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_late_stop_never_closes_a_newer_pair() {
    let f = fx_with_engine_pairs();
    let ports = f.core.proxy.redirects.ports();
    let old = ports.start(DEV, UID, vec![PKG.to_owned()]).await.unwrap();
    // A new redirect of the uid starts before the old pair's stop (which an
    // abandon sends from its own task) has run.
    let new = ports.start(DEV, UID, vec![PKG.to_owned()]).await.unwrap();
    assert_ne!(old.generation, new.generation);
    ports.stop(DEV, UID, old.generation).await;
    assert!(
        accepts(new.tls) && accepts(new.http),
        "the newer pair stays"
    );
    ports.stop(DEV, UID, new.generation).await;
    assert!(!accepts(new.tls) && !accepts(new.http));
}

/// Quit and a bounded proxy off sweep the device's rules before they
/// return (no detached sweep that the runtime's end or a stop can skip).
#[tokio::test(flavor = "multi_thread")]
async fn quit_and_bounded_off_sweep_before_returning() {
    let f = redirect_on_with_scripted_adb().await;
    crate::proxy::quit(&f.core).await;
    assert!(f.calls().contains(&DevCall::Sweep), "quit: {:?}", f.calls());
    assert!(!f.dirty());

    let f = redirect_on_with_scripted_adb().await;
    crate::proxy::off_bounded(&f.core, DEV).await;
    assert!(f.calls().contains(&DevCall::Sweep), "off: {:?}", f.calls());
    assert!(!f.dirty());
}

/// The uid's packages as the device lists them after `PKG`'s uninstall:
/// its uid reused by a new app.
const PM_REUSED: &str = "package:com.other uid:10200\npackage:com.newapp uid:10123\n";

/// A redirect whose app never ran, then was uninstalled (its uid reused):
/// the next process check reads the packages again and removes it.
#[tokio::test(flavor = "multi_thread")]
async fn an_uninstalled_app_never_seen_running_loses_its_redirect() {
    let f = fx(DeviceKind::Research, true);
    f.alive.store(0, Ordering::SeqCst);
    on(&f.core, DEV, PKG).await.expect("on");
    // Still installed and not started yet: kept.
    on_log_lines(&f.core, DEV, &[death(PKG)]);
    until("the check", || f.alive_checks() >= 2).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!f.off_ran_for(UID));
    assert_eq!(f.rows().len(), 1);
    // Uninstalled; a new app has the uid now.
    let l = f.log.clone();
    f.core
        .proxy
        .redirects
        .set_fake(Arc::new(move |call: &DevCall| {
            lock(&l).push(call.clone());
            Ok(match call {
                DevCall::Packages => PM_REUSED.to_owned(),
                DevCall::Alive(_) => "aemu-redir-alive: 0\n".to_owned(),
                _ => String::new(),
            })
        }));
    tokio::time::sleep(MARKER_GAP).await;
    on_log_lines(&f.core, DEV, &[death(PKG)]);
    until("off", || f.calls().contains(&DevCall::Off(UID))).await;
    until("row gone", || f.rows().is_empty()).await;
}

/// Our own uninstall of a redirected package (the patched install) ends
/// its redirect at once.
#[tokio::test(flavor = "multi_thread")]
async fn our_uninstall_ends_the_redirect() {
    let f = redirect_on_with_scripted_adb().await;
    package_gone(&f.core, DEV, PKG).await;
    assert!(f.calls().contains(&DevCall::Off(UID)));
    assert!(f.rows().is_empty());
}

/// A device gone with redirects (no adb) is marked: when its next boot
/// wait fails before the device-up sweep, the next proxy on sweeps.
#[tokio::test(flavor = "multi_thread")]
async fn device_gone_marks_rules_for_the_next_proxy_on() {
    let f = redirect_on_with_scripted_adb().await;
    crate::proxy::device_gone(&f.core, DEV);
    until("state", || f.rows().is_empty()).await;
    assert!(f.dirty(), "rules may remain on the device");
    let before = f.calls().len();
    sweep_if_marked(&f.core, DEV).await;
    assert_eq!(f.calls()[before..], [DevCall::Sweep]);
    assert!(!f.dirty());
}

/// Re-review R2: the inline sweep takes at most half the proxy's off
/// budget, so clearing the device's proxy setting still fits after it.
#[test]
fn the_off_sweep_leaves_room_in_the_off_budget() {
    assert!(OFF_SWEEP_LIMIT * 2 <= crate::proxy::OFF_LIMIT);
    assert_eq!(OFF_SWEEP_LIMIT, Duration::from_millis(1500));
}
