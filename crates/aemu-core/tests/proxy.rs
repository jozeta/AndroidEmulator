//! The device proxy through the core: switching a device onto its loopback
//! listener (`settings global http_proxy`), cleaning up after it on every
//! exit path, the QUIC block, identity changes and Verify. A fake adb keeps
//! the device's global settings in files; identities live in a
//! `MemoryKeyStore` (never the OS keystore); TLS checks go to the proxy's
//! own check host, so no test reaches the network.
#![cfg(unix)]

mod common;

use aemu_certs::CertStore;
use aemu_core::*;
use aemu_testkit::scripts::{
    AdbRule, fail_global_deletes, fail_global_puts, global_put_held, global_setting,
    global_settings_rules, hold_global_puts, set_global_setting,
};
use common::certdev::*;
use common::*;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const PLAY_QUIC_TEXT: &str = "Needs root. Apps that honour the proxy setting don't use QUIC through it; others may bypass the proxy.";

/// What one `Event::ProxyState` said.
#[derive(Debug, Clone)]
struct PState {
    on: bool,
    port: Option<u16>,
    quic: Option<bool>,
    error: Option<UserError>,
}

/// A device with the fake settings store, QUIC rules and a fake browser.
struct Rig {
    h: Harness,
    dev: FakeDevice,
    id: String,
    /// The device's global settings, one file per key.
    global: PathBuf,
    /// Where the QUIC rules log `on` and `off`.
    quic_log: PathBuf,
    /// How many `ProxyState` events were taken already.
    seen_states: usize,
}

impl Rig {
    /// A running Research device whose host isolation script is refused.
    fn prepare_failing_isolation() -> (Rig, Option<Cert>) {
        let (mut h, dev, global, quic_log) = Rig::prepare();
        let c = lab(&h);
        set_default(&h, &c.id);
        dev.holds(&[&c]);
        std::fs::write(quic_log.with_file_name("hostiso.fail"), "").unwrap();
        h.with_adb(&Rig::rules(&dev, &global, &quic_log));
        let id = h.running(DeviceKind::Research);
        (
            Rig {
                h,
                dev,
                id,
                global,
                quic_log,
                seen_states: 0,
            },
            Some(c),
        )
    }

    /// Creates the harness and its rules; the core isn't started yet.
    fn prepare() -> (Harness, FakeDevice, PathBuf, PathBuf) {
        let mut h = Harness::new();
        h.host_isolation = true;
        let dev = FakeDevice::new(&h);
        let global = h.tmp.path().join("global");
        let quic_log = h.tmp.path().join("quic");
        (h, dev, global, quic_log)
    }

    fn rules(
        dev: &FakeDevice,
        global: &std::path::Path,
        quic_log: &std::path::Path,
    ) -> Vec<AdbRule> {
        let mut rules = global_settings_rules(global);
        // The host isolation script: its port rules, one line per run
        // (refused as "not root" while `<log>.fail` exists; with
        // `<log>.v6fail` the IPv4 set is logged, then the IPv6 table fails).
        let iso = quic_log.with_file_name("hostiso");
        let i = iso.display();
        rules.push(AdbRule::ok("*AEMU_HOST_NEXT*", "").then(&format!(
            r#"[ -f '{i}.fail' ] && {{ echo "not root" >&2; exit 1; }}
echo "$*" | grep -oE 'mode="[a-z]+" allow="[0-9 ]*" private="[0-9: ]*"' >> '{i}'
[ -f '{i}.v6fail' ] && {{ echo "ip6tables: the new chain can't be made" >&2; exit 1; }}
exit 0"#
        )));
        let q = quic_log.display();
        // The block (logged as `on`) fails in ip6tables after the IPv4 rule
        // is in while `<log>.fail` exists.
        rules.push(
            AdbRule::ok("*\"-I OUTPUT -j AEMU_QUIC\"*", "").then(&format!(
                r#"echo on >> '{q}'
[ -f '{q}.fail' ] && {{ echo "ip6tables: failed" >&2; exit 1; }}
exit 0"#
            )),
        );
        rules.push(
            AdbRule::ok("*\"-D OUTPUT -j AEMU_QUIC\"*", "").then(&format!("echo off >> '{q}'")),
        );
        // The browser opens the check page through the device's proxy
        // (unless `no-browser` exists).
        let d = dev.dir.display();
        let g = global.display();
        rules.push(
            AdbRule::ok("*\"'android.intent.action.VIEW'\"*", "").then(&format!(
                r#"[ -f '{d}/no-browser' ] && exit 0
eval "u=\${{$#}}"; u=${{u#\'}}; u=${{u%\'}}
p=$(cut -d: -f2 '{g}/http_proxy')
curl -q -sk --max-time 5 --noproxy '' --proxy "http://127.0.0.1:$p" "$u" > /dev/null
echo "browser $u" >> '{d}/calls'"#
            )),
        );
        // The device's TCP tables: one socket of uid 10190 to the proxy's
        // port (the one `http_proxy` names), a new one (local port) for
        // every read, and its package table.
        rules.push(
            AdbRule::ok("*\"cat /proc/net/tcp;\"*", "").then(&format!(
                r#"p=$(cut -d: -f2 '{g}/http_proxy'); h=$(printf '%04X' "$p")
n=$(cat '{d}/netreads' 2>/dev/null | wc -l); l=$(printf '%04X' $((50000 + n)))
echo "$p" >> '{d}/netreads'
echo AEMU_TCP4
echo "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
echo "   1: 0F02000A:$l 0202000A:$h 01 00000000:00000000 00:00000000 00000000 10190        0 54321 1"
echo AEMU_TCP6
echo AEMU_NET_END"#
            )),
        );
        rules.push(AdbRule::ok(
            "*\"'pm' 'list' 'packages' '-U'\"*",
            aemu_testkit::fixtures::PM_LIST_PACKAGES_U,
        ));
        // Forget HSTS in Chrome: `... exec-out sh -c <script> sh <marker>
        // <folder>` runs the app's own script here, with Chrome's folder
        // moved under `<device>/chrome` (by its real path: the script
        // checks that it got where it was told).
        let real = std::fs::canonicalize(&dev.dir).unwrap();
        let c = real.display();
        rules.push(AdbRule::ok("*\"app_chrome/Default\"*", "").then(&format!(
            "while [ $# -gt 0 ] && [ \"$1\" != -c ]; do shift; done; \
                 s=$2; m=$4; f=$5; sh -c \"$s\" sh \"$m\" '{c}/chrome'\"$f\" || exit $?"
        )));
        rules.extend(dev.rules());
        rules
    }

    /// A running device of `kind`; `default` (if any) is the default
    /// identity and the device already holds `holds`; `presets` are global
    /// settings the device has before it starts.
    fn running(
        kind: DeviceKind,
        default: Option<&dyn Fn(&Harness) -> Cert>,
        presets: &[(&str, &str)],
    ) -> (Rig, Option<Cert>) {
        let (mut h, dev, global, quic_log) = Rig::prepare();
        let cert = default.map(|make| make(&h));
        if let Some(c) = &cert {
            set_default(&h, &c.id);
            dev.holds(&[c]);
        }
        for (k, v) in presets {
            set_global_setting(&global, k, v);
        }
        h.with_adb(&Rig::rules(&dev, &global, &quic_log));
        let id = h.running(kind);
        (
            Rig {
                h,
                dev,
                id,
                global,
                quic_log,
                seen_states: 0,
            },
            cert,
        )
    }

    /// Like [`Rig::running`], but the app's marker says it wrote `marker`
    /// as the device's proxy value in an earlier run.
    fn running_marked(kind: DeviceKind, presets: &[(&str, &str)], marker: &str) -> Rig {
        let (mut h, dev, global, quic_log) = Rig::prepare();
        for (k, v) in presets {
            set_global_setting(&global, k, v);
        }
        h.with_adb(&Rig::rules(&dev, &global, &quic_log));
        let id = h.create_kind("Phone", kind);
        write_marker(&h, &id, marker);
        h.start(h.options(RUN_FOREVER));
        h.send(Command::StartDevice {
            id: id.clone(),
            cold_boot: false,
            snapshot: None,
            capture: false,
        });
        h.wait_state(&id, |s| *s == RunState::Running);
        Rig {
            h,
            dev,
            id,
            global,
            quic_log,
            seen_states: 0,
        }
    }

    fn marker(&self) -> Option<String> {
        std::fs::read_to_string(marker_path(&self.h, &self.id)).ok()
    }

    /// Waits for the notice about a proxy set outside the app.
    fn notice(&mut self) -> String {
        let id = self.id.clone();
        match self.h.wait_for(
            "a proxy notice",
            |e| matches!(e, Event::ProxyNotice { device, .. } if *device == id),
        ) {
            Event::ProxyNotice { message, .. } => message,
            _ => unreachable!(),
        }
    }

    fn send(&self, c: ProxyCommand) {
        self.h.send(Command::Proxy(c));
    }

    /// The next `ProxyState` for the device (in order; also one received
    /// while waiting for something else).
    fn next_state(&mut self) -> PState {
        let id = self.id.clone();
        let mine = |e: &Event| matches!(e, Event::ProxyState { device, .. } if *device == id);
        while self.h.seen.iter().filter(|e| mine(e)).count() <= self.seen_states {
            self.h.wait_for("a proxy state", mine);
        }
        let e = self
            .h
            .seen
            .iter()
            .filter(|e| mine(e))
            .nth(self.seen_states)
            .cloned();
        self.seen_states += 1;
        match e {
            Some(Event::ProxyState {
                on,
                port,
                quic_blocked,
                error,
                ..
            }) => PState {
                on,
                port,
                quic: quic_blocked,
                error,
            },
            _ => unreachable!(),
        }
    }

    /// The next state that `pred` accepts (earlier ones are skipped).
    fn state_where(&mut self, pred: impl Fn(&PState) -> bool) -> PState {
        loop {
            let s = self.next_state();
            if pred(&s) {
                return s;
            }
        }
    }

    fn enable(&mut self) -> u16 {
        self.send(ProxyCommand::Enable(self.id.clone()));
        let s = self.state_where(|s| s.on || s.error.is_some());
        assert!(s.on, "{s:?}");
        s.port.unwrap()
    }

    fn setting(&self, key: &str) -> Option<String> {
        global_setting(&self.global, key)
    }

    /// The host isolation rule sets applied, oldest first.
    fn isolation(&self) -> Vec<String> {
        std::fs::read_to_string(self.quic_log.with_file_name("hostiso"))
            .unwrap_or_default()
            .lines()
            .map(|l| l.trim().to_owned())
            .collect()
    }

    /// Waits for the device's next host isolation state that `pred` likes.
    fn isolation_where(&mut self, pred: impl Fn(&HostIsolation) -> bool) -> HostIsolation {
        let id = self.id.clone();
        let hit = |e: &Event| matches!(e, Event::HostIsolation { device, state } if *device == id && pred(state));
        let e = match self.h.seen.iter().rev().find(|e| hit(e)).cloned() {
            Some(e) => e,
            None => self.h.wait_for("a host isolation state", hit),
        };
        match e {
            Event::HostIsolation { state, .. } => state,
            _ => unreachable!(),
        }
    }

    fn quic(&self) -> Vec<String> {
        std::fs::read_to_string(&self.quic_log)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// The device-shell commands adb ran so far, one string each.
    fn shell_cmds(&self) -> Vec<String> {
        shell_cmds(&self.h.adb_log)
    }
}

fn shell_cmds(log: &std::path::Path) -> Vec<String> {
    let mut cmds: Vec<Vec<String>> = vec![];
    for line in aemu_testkit::scripts::argv_words(log) {
        if line == "-P" {
            cmds.push(vec![]);
        }
        if let Some(c) = cmds.last_mut() {
            c.push(line);
        }
    }
    cmds.iter()
        .filter_map(|c| {
            let at = c.iter().position(|a| a == "shell" || a == "exec-out")?;
            Some(c[at + 1..].join(" "))
        })
        .collect()
}

/// Waits until `cond` holds (or panics after the harness's wait).
fn eventually(what: &str, cond: impl Fn() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn marker_path(h: &Harness, id: &str) -> PathBuf {
    h.paths.root.join("proxy").join(id)
}

fn write_marker(h: &Harness, id: &str, value: &str) {
    let p = marker_path(h, id);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, value).unwrap();
}

/// Where `cmd` comes in the device's shell commands (first match).
fn position(cmds: &[String], cmd: &str) -> usize {
    cmds.iter()
        .position(|c| c == cmd)
        .unwrap_or_else(|| panic!("no {cmd}: {cmds:?}"))
}

const CLEAR: &str = "'settings' 'put' 'global' 'http_proxy' ':0'";

/// Whether the core's proxy has let go of `port`. Asked of the engine, not
/// by connecting: the OS may hand a freed port to another test's listener
/// at once.
fn port_closed(h: &Harness, port: u16) -> bool {
    !h.handle.as_ref().unwrap().proxy_ports().contains(port)
}

/// Our listener holds `port` and answers on it.
fn port_open(h: &Harness, port: u16) -> bool {
    h.handle.as_ref().unwrap().proxy_ports().contains(port)
        && std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
}

fn ours(port: u16) -> String {
    format!("10.0.2.2:{port}")
}

/// GETs the proxy's check page through the listener on `port`, trusting
/// only `ca_pem`: the status, or the error.
fn check_through(port: u16, ca_pem: &str) -> Result<u16, String> {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).unwrap())
            .tls_certs_only([reqwest::Certificate::from_pem(ca_pem.as_bytes()).unwrap()])
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        client
            .get(format!("https://{CHECK_HOST}/probe"))
            .send()
            .await
            .map(|r| r.status().as_u16())
            .map_err(|e| format!("{e:?}"))
    })
}

/// Two GETs of the check page through the listener on `port`, on one
/// connection (one client, keep-alive).
fn two_checks_on_one_connection(port: u16, ca_pem: &str) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).unwrap())
            .tls_certs_only([reqwest::Certificate::from_pem(ca_pem.as_bytes()).unwrap()])
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        for n in 0..2 {
            let r = client
                .get(format!("https://{CHECK_HOST}/probe{n}"))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status().as_u16(), 200);
        }
    });
}

/// The check page flows of the device, once there are `n`.
fn check_flows(h: &Harness, n: usize) -> Vec<FlowSummary> {
    let store = h.handle().flows().0;
    let rows = || {
        store
            .summaries_since(0, 100)
            .rows
            .into_iter()
            .filter(|f| f.host == CHECK_HOST)
            .collect::<Vec<_>>()
    };
    eventually("the check page flows", || rows().len() >= n);
    rows()
}

fn ca_pem(h: &Harness, id: &str) -> String {
    let store = CertStore::open(&h.paths.certs, h.keys.clone()).unwrap();
    store
        .cert_pem(&aemu_certs::IdentityId::parse(id).unwrap())
        .unwrap()
}

fn lab(h: &Harness) -> Cert {
    new_identity(h, "Lab")
}

#[test]
fn enable_sets_global_proxy_to_the_listener_port() {
    let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
    assert_eq!(r.marker(), None);
    let port = r.enable();
    assert_eq!(r.setting("http_proxy"), Some(ours(port)));
    assert!(port_open(&r.h, port), "the listener answers on 127.0.0.1");
    // A Play Store device has no QUIC switch, and no root was asked for.
    let s = r.h.seen.iter().rev().find_map(|e| match e {
        Event::ProxyState { quic_blocked, .. } => Some(*quic_blocked),
        _ => None,
    });
    assert_eq!(s, Some(None));
    assert!(r.quic().is_empty());
    assert!(
        !aemu_testkit::scripts::argv_words(&r.h.adb_log)
            .iter()
            .any(|a| a == "root")
    );
    // The default identity was made for it.
    r.h.send(Command::Certs(CertCommand::List));
    let list = match r
        .h
        .wait_for("identities", |e| matches!(e, Event::Identities(_)))
    {
        Event::Identities(l) => l,
        _ => unreachable!(),
    };
    assert_eq!(list.len(), 1);
    assert!(list[0].is_default);
}

#[test]
fn enable_on_research_injects_a_new_default_identity() {
    let (mut r, _) = Rig::running(DeviceKind::Research, None, &[]);
    // Without an identity the device is only checked when it comes up.
    let (status, _, identity, _) = match r.h.wait_for("a device certificate status", |e| {
        matches!(e, Event::DeviceCert { .. })
    }) {
        Event::DeviceCert {
            status,
            currency,
            identity,
            detail,
            ..
        } => (status, currency, identity, detail),
        _ => unreachable!(),
    };
    assert_eq!(status, CertStatus::NotTrusted);
    assert_eq!(identity, None);
    let port = r.enable();
    let made = std::fs::read_dir(&r.h.paths.certs)
        .unwrap()
        .filter_map(|e| {
            let name = e.unwrap().file_name().into_string().unwrap();
            name.strip_suffix(".pem").map(str::to_owned)
        })
        .collect::<Vec<_>>();
    assert_eq!(made.len(), 1, "one default identity: {made:?}");
    let cert = cert_of(&r.h, &made[0]);
    let calls = r.dev.calls();
    let inject = calls
        .iter()
        .position(|c| *c == format!("inject {}", cert.file_name))
        .unwrap_or_else(|| panic!("injected before the first flow: {calls:?}"));
    assert_eq!(calls.last(), Some(&"status".to_owned()), "{calls:?}");
    assert!(inject > 0);
    // Only then was the device pointed at the proxy.
    let cmds = r.shell_cmds();
    let put = cmds
        .iter()
        .position(|c| c.contains("'put' 'global' 'http_proxy'"))
        .unwrap();
    let pushed = cmds
        .iter()
        .position(|c| c.contains("check arguments"))
        .unwrap();
    assert!(pushed < put, "{cmds:?}");
    assert_eq!(r.setting("http_proxy"), Some(ours(port)));
    // The QUIC block is on by default on a Research device.
    assert_eq!(r.quic(), ["on"]);
    let s = r.h.seen.iter().rev().find_map(|e| match e {
        Event::ProxyState { quic_blocked, .. } => Some(*quic_blocked),
        _ => None,
    });
    assert_eq!(s, Some(Some(true)));
    // The listener signs with that identity.
    assert_eq!(check_through(port, &ca_pem(&r.h, &cert.id)), Ok(200));
}

#[test]
fn disable_deletes_all_three_settings() {
    let (mut r, _) = Rig::running(DeviceKind::Research, Some(&lab), &[]);
    let port = r.enable();
    // The app noted what it wrote, before writing it.
    assert_eq!(r.marker(), Some(ours(port)));
    set_global_setting(&r.global, "global_http_proxy_host", "10.0.2.2");
    set_global_setting(&r.global, "global_http_proxy_port", &port.to_string());
    set_global_setting(&r.global, "global_http_proxy_exclusion_list", "");
    r.send(ProxyCommand::Disable(r.id.clone()));
    let s = r.state_where(|s| !s.on);
    assert!(s.error.is_none(), "{s:?}");
    assert_eq!(s.port, None);
    // `:0` first: Android drops a proxy at once only for that value.
    let cmds = r.shell_cmds();
    let cleared = position(&cmds, CLEAR);
    for key in [
        "http_proxy",
        "global_http_proxy_host",
        "global_http_proxy_port",
        "global_http_proxy_exclusion_list",
    ] {
        assert_eq!(r.setting(key), None, "{key}");
        let deleted = position(&cmds, &format!("'settings' 'delete' 'global' '{key}'"));
        assert!(cleared < deleted, "{key}: {cmds:?}");
    }
    assert_eq!(r.marker(), None, "the marker goes after a clear");
    assert!(port_closed(&r.h, port));
    assert_eq!(r.quic(), ["on", "off"], "the QUIC block went with it");
}

#[test]
fn device_up_clears_our_stale_proxy() {
    let r = Rig::running_marked(
        DeviceKind::PlayStore,
        &[
            ("http_proxy", "10.0.2.2:41234"),
            ("global_http_proxy_host", "10.0.2.2"),
            ("global_http_proxy_port", "41234"),
        ],
        "10.0.2.2:41234",
    );
    eventually("the stale proxy to go", || {
        [
            "http_proxy",
            "global_http_proxy_host",
            "global_http_proxy_port",
        ]
        .iter()
        .all(|k| r.setting(k).is_none())
            && r.marker().is_none()
    });
    let cmds = r.shell_cmds();
    assert!(position(&cmds, CLEAR) < position(&cmds, "'settings' 'delete' 'global' 'http_proxy'"));
}

#[test]
fn a_host_proxy_set_outside_the_app_survives_device_up_with_a_notice() {
    // A researcher's own Burp on the host, set by hand.
    let (mut r, _) = Rig::running(
        DeviceKind::Research,
        None,
        &[("http_proxy", "10.0.2.2:8080")],
    );
    let message = r.notice();
    assert!(message.contains("outside the app"), "{message}");
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(r.setting("http_proxy").as_deref(), Some("10.0.2.2:8080"));
    let cmds = r.shell_cmds();
    assert!(
        !cmds.iter().any(|c| c.contains("'delete'") || c == CLEAR),
        "{cmds:?}"
    );
    // No iptables for it (the root a Research device's tools get at start
    // is theirs, not the proxy's).
    assert!(r.quic().is_empty());
    assert!(!cmds.iter().any(|c| c.contains("AEMU_QUIC")), "{cmds:?}");
}

#[test]
fn a_stale_marker_with_another_value_does_not_clear() {
    let mut r = Rig::running_marked(
        DeviceKind::Research,
        &[("http_proxy", "10.0.2.2:8080")],
        "10.0.2.2:41234",
    );
    r.notice();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(r.setting("http_proxy").as_deref(), Some("10.0.2.2:8080"));
    let cmds = r.shell_cmds();
    assert!(
        !cmds.iter().any(|c| c.contains("'delete'") || c == CLEAR),
        "{cmds:?}"
    );
    assert!(r.quic().is_empty());
}

#[test]
fn device_up_after_a_serial_is_reused_leaves_the_other_device_alone() {
    let (mut h, dev, global, quic_log) = Rig::prepare();
    // Boot doesn't complete until `booted` exists.
    let gate = h.tmp.path().join("booted");
    let mut rules = vec![
        AdbRule::ok("*\"'getprop' 'sys.boot_completed'\"*", "")
            .then(&format!("[ -f '{}' ] && echo 1", gate.display())),
    ];
    rules.extend(Rig::rules(&dev, &global, &quic_log));
    h.with_adb(&rules);
    let a = h.create_kind("Phone", DeviceKind::Research);
    let b = h.create_kind("Tablet", DeviceKind::Research);
    h.start(h.options(RUN_FOREVER));
    h.send(Command::StartDevice {
        id: a.clone(),
        cold_boot: false,
        snapshot: None,
        capture: false,
    });
    h.wait_state(&a, |s| *s == RunState::Running);
    // A stops while still booting; B gets the freed console port.
    h.send(Command::StopDevice(a.clone()));
    h.wait_state(&a, |s| *s == RunState::Stopped);
    h.send(Command::StartDevice {
        id: b.clone(),
        cold_boot: false,
        snapshot: None,
        capture: false,
    });
    h.wait_state(&b, |s| *s == RunState::Running);
    // B's device holds a value A's marker names (A wrote it once).
    set_global_setting(&global, "http_proxy", "10.0.2.2:41234");
    write_marker(&h, &a, "10.0.2.2:41234");
    std::fs::write(&gate, "").unwrap();
    let mut r = Rig {
        h,
        dev,
        id: b.clone(),
        global,
        quic_log,
        seen_states: 0,
    };
    // B's own check sees a value it didn't write.
    r.notice();
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(r.setting("http_proxy").as_deref(), Some("10.0.2.2:41234"));
    let cmds = r.shell_cmds();
    assert!(
        !cmds.iter().any(|c| c.contains("'delete'") || c == CLEAR),
        "{cmds:?}"
    );
    assert!(r.quic().is_empty());
}

#[test]
fn foreign_proxy_value_is_left_alone() {
    let (r, _) = Rig::running(
        DeviceKind::PlayStore,
        None,
        &[("http_proxy", "192.168.1.5:3128")],
    );
    eventually("the device-up check", || {
        r.shell_cmds()
            .iter()
            .any(|c| c == "'settings' 'get' 'global' 'http_proxy'")
    });
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(r.setting("http_proxy").as_deref(), Some("192.168.1.5:3128"));
    assert!(
        !r.shell_cmds().iter().any(|c| c.contains("'delete'")),
        "{:?}",
        r.shell_cmds()
    );
}

#[test]
fn device_up_keeps_an_enabled_proxy_and_reapplies_quic() {
    let parts = std::cell::RefCell::new(None);
    let mut a = Attached::prepared(&[], 0.0, |h, _| {
        let dev = FakeDevice::new(h);
        let c = new_identity(h, "Lab");
        dev.holds(&[&c]);
        let global = h.tmp.path().join("global");
        let quic_log = h.tmp.path().join("quic");
        h.with_adb(&Rig::rules(&dev, &global, &quic_log));
        set_default(h, &c.id);
        *parts.borrow_mut() = Some((dev, global, quic_log));
    });
    let (dev, global, quic_log) = parts.into_inner().unwrap();
    let id = a.id.clone();
    let h = std::mem::replace(&mut a.h, Harness::new());
    let mut r = Rig {
        h,
        dev,
        id: id.clone(),
        global,
        quic_log,
        seen_states: 0,
    };
    let port = r.enable();
    assert_eq!(r.quic(), ["on"]);
    // The snapshot brings back a device whose iptables rules are gone.
    a.fake.snapshots.lock().unwrap().push("before".into());
    r.h.send(Command::LoadSnapshot {
        id: id.clone(),
        name: "before".into(),
    });
    eventually("the QUIC block again", || r.quic() == ["on", "on"]);
    assert_eq!(r.setting("http_proxy"), Some(ours(port)));
    assert!(!r.shell_cmds().iter().any(|c| c.contains("'delete'")));
    assert!(port_open(&r.h, port));
    std::mem::swap(&mut a.h, &mut r.h);
    a.end();
}

#[test]
fn quit_turns_every_proxy_off() {
    let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
    let port = r.enable();
    // The handle goes with quit; its view of the ports stays.
    let ports = r.h.handle.as_ref().unwrap().proxy_ports();
    assert!(ports.contains(port));
    r.h.quit(true);
    assert_eq!(r.setting("http_proxy"), None);
    assert!(!ports.contains(port));
    // Off went out before the device was stopped.
    let cmds = r.shell_cmds();
    assert!(cmds.contains(&"'settings' 'delete' 'global' 'http_proxy'".to_owned()));
}

#[test]
fn stop_request_turns_proxy_off() {
    let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
    let port = r.enable();
    r.h.send(Command::StopDevice(r.id.clone()));
    let id = r.id.clone();
    r.h.wait_state(&id, |s| *s == RunState::Stopped);
    assert_eq!(r.setting("http_proxy"), None);
    assert!(port_closed(&r.h, port));
}

#[test]
fn window_close_turns_proxy_off() {
    let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
    let port = r.enable();
    r.h.send(Command::CloseStream(r.id.clone()));
    let s = r.state_where(|s| !s.on);
    assert!(s.error.is_none(), "{s:?}");
    assert_eq!(r.setting("http_proxy"), None);
    assert!(port_closed(&r.h, port));
    assert_eq!(r.h.wait_state(&r.id.clone(), |_| true), RunState::Running);
}

#[test]
fn device_exit_stops_its_listener() {
    let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
    let port = r.enable();
    let pid = r.h.emulator_pid(&r.id);
    std::process::Command::new("kill")
        .args(["-KILL", "--", &format!("-{pid}")])
        .status()
        .unwrap();
    let s = r.state_where(|s| !s.on);
    assert_eq!(s.port, None);
    assert!(
        port_closed(&r.h, port),
        "no MITM listener outlives its device"
    );
}

#[test]
fn rotate_restarts_listeners_with_the_new_issuer() {
    let (mut r, a) = Rig::running(DeviceKind::Research, Some(&lab), &[]);
    let a = a.unwrap();
    let port = r.enable();
    assert_eq!(check_through(port, &ca_pem(&r.h, &a.id)), Ok(200));
    r.h.send(Command::Certs(CertCommand::Rotate(a.id.clone())));
    let s = r.state_where(|s| s.on);
    // Make-before-break: a new listener on a new port, the device moved to
    // it, then the old one stopped.
    let old = port;
    let port = s.port.unwrap();
    assert_ne!(port, old);
    assert!(port_closed(&r.h, old));
    assert_eq!(r.marker(), Some(ours(port)));
    let two = |e: &Event| matches!(e, Event::Identities(l) if l.len() == 2);
    let seen = r.h.seen.iter().find(|e| two(e)).cloned();
    let list = match seen.unwrap_or_else(|| r.h.wait_for("identities", two)) {
        Event::Identities(l) => l,
        _ => unreachable!(),
    };
    let new = list
        .iter()
        .find(|i| i.status == IdentityStatus::Active)
        .unwrap();
    let b = cert_of(&r.h, &new.id);
    assert_eq!(check_through(port, &ca_pem(&r.h, &b.id)), Ok(200));
    assert!(check_through(port, &ca_pem(&r.h, &a.id)).is_err());
    assert!(r.dev.calls().contains(&format!("inject {}", b.file_name)));
    assert_eq!(r.setting("http_proxy"), Some(ours(port)));
}

/// Stop trusting with the proxy on, then an identity change: the listener
/// restarts with the new identity, but the user's withdrawal stands (no
/// record, nothing pushed).
#[test]
fn an_identity_change_after_stop_trusting_records_and_pushes_nothing() {
    let (mut r, a) = Rig::running(DeviceKind::Research, Some(&lab), &[]);
    let a = a.unwrap();
    let old = r.enable();
    assert!(install_recorded(&r.h, &r.id));
    r.h.send(Command::Certs(CertCommand::StopTrusting(r.id.clone())));
    eventually("the record cleared", || !install_recorded(&r.h, &r.id));
    eventually("the certificate removed", || {
        r.dev.calls().iter().any(|c| c == "inject")
    });
    r.h.send(Command::Certs(CertCommand::Rotate(a.id.clone())));
    let s = r.state_where(|s| s.on && s.port != Some(old));
    assert!(s.error.is_none(), "{s:?}");
    r.h.drain(Duration::from_millis(300));
    assert!(!install_recorded(&r.h, &r.id), "consent not re-recorded");
    assert!(
        r.dev
            .calls()
            .iter()
            .filter(|c| c.starts_with("inject"))
            .all(|c| c == "inject" || c == &format!("inject {}", a.file_name)),
        "nothing new pushed: {:?}",
        r.dev.calls()
    );
}

#[test]
fn a_restart_whose_put_fails_keeps_the_old_listener() {
    let (mut r, a) = Rig::running(DeviceKind::Research, Some(&lab), &[]);
    let a = a.unwrap();
    let port = r.enable();
    fail_global_puts(&r.global, true);
    r.h.send(Command::Certs(CertCommand::Rotate(a.id.clone())));
    let s = r.state_where(|s| s.error.is_some());
    // Still on, on the port the device was last told, which still listens.
    assert!(s.on, "{s:?}");
    assert_eq!(s.port, Some(port));
    assert_eq!(r.setting("http_proxy"), Some(ours(port)));
    assert_eq!(r.marker(), Some(ours(port)));
    assert_eq!(check_through(port, &ca_pem(&r.h, &a.id)), Ok(200));
    // Once puts work again, turning it off clears the device.
    fail_global_puts(&r.global, false);
    r.send(ProxyCommand::Disable(r.id.clone()));
    let s = r.state_where(|s| !s.on);
    assert!(s.error.is_none(), "{s:?}");
    assert_eq!(r.setting("http_proxy"), None);
    assert!(port_closed(&r.h, port));
}

#[test]
fn a_failed_clear_keeps_the_proxy_on_with_an_error() {
    let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
    let port = r.enable();
    fail_global_puts(&r.global, true);
    r.send(ProxyCommand::Disable(r.id.clone()));
    let s = r.state_where(|s| s.error.is_some());
    // The device may still use the proxy: the record and listener stay.
    assert!(s.on, "{s:?}");
    assert_eq!(s.port, Some(port));
    assert!(port_open(&r.h, port));
    assert_eq!(r.marker(), Some(ours(port)));
    // Once the device takes it, off works.
    fail_global_puts(&r.global, false);
    r.send(ProxyCommand::Disable(r.id.clone()));
    let s = r.state_where(|s| !s.on);
    assert!(s.error.is_none(), "{s:?}");
    assert!(port_closed(&r.h, port));
    assert_eq!(r.setting("http_proxy"), None);
    assert_eq!(r.marker(), None);
}

/// A running device whose device-up check is done, with the proxy off.
fn checked_rig() -> Rig {
    let (r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
    eventually("the device-up check", || {
        r.shell_cmds()
            .iter()
            .any(|c| c == "'settings' 'get' 'global' 'http_proxy'")
    });
    std::thread::sleep(Duration::from_millis(300));
    r
}

#[test]
fn disable_without_a_record_clears_a_value_the_marker_names() {
    let mut r = checked_rig();
    // Written by this app in a run whose record is gone.
    set_global_setting(&r.global, "http_proxy", "10.0.2.2:41234");
    write_marker(&r.h, &r.id, "10.0.2.2:41234");
    r.send(ProxyCommand::Disable(r.id.clone()));
    let s = r.state_where(|s| !s.on);
    assert!(s.error.is_none(), "{s:?}");
    assert_eq!(r.setting("http_proxy"), None);
    assert!(r.shell_cmds().iter().any(|c| c == CLEAR));
    assert_eq!(r.marker(), None);
}

#[test]
fn disable_without_a_record_leaves_another_value_alone() {
    let mut r = checked_rig();
    set_global_setting(&r.global, "http_proxy", "10.0.2.2:8080");
    write_marker(&r.h, &r.id, "10.0.2.2:41234");
    r.send(ProxyCommand::Disable(r.id.clone()));
    let s = r.state_where(|s| !s.on);
    assert!(s.error.is_none(), "{s:?}");
    assert_eq!(r.setting("http_proxy").as_deref(), Some("10.0.2.2:8080"));
    let cmds = r.shell_cmds();
    assert!(
        !cmds.iter().any(|c| c.contains("'delete'") || c == CLEAR),
        "{cmds:?}"
    );
}

#[test]
fn revoke_stops_the_listener_even_when_the_device_cant_be_cleared() {
    let (mut r, a) = Rig::running(DeviceKind::Research, Some(&lab), &[]);
    let a = a.unwrap();
    let port = r.enable();
    fail_global_puts(&r.global, true);
    fail_global_deletes(&r.global, true);
    r.h.send(Command::Certs(CertCommand::Revoke(a.id.clone())));
    let s = r.state_where(|s| !s.on);
    // A revoked CA never signs again: the listener stops regardless.
    let e = s.error.expect("says why");
    assert!(e.next_step.contains("no network"), "{e:?}");
    assert!(port_closed(&r.h, port));
    // The device still holds our value, and the marker says so.
    assert_eq!(r.setting("http_proxy"), Some(ours(port)));
    assert_eq!(r.marker(), Some(ours(port)));
    // A later Disable (no record now) clears it through the marker.
    fail_global_puts(&r.global, false);
    fail_global_deletes(&r.global, false);
    r.send(ProxyCommand::Disable(r.id.clone()));
    let s = r.state_where(|s| !s.on && s.error.is_none());
    assert_eq!(s.port, None);
    assert_eq!(r.setting("http_proxy"), None);
    assert_eq!(r.marker(), None);
}

/// The ports of one logged base set.
fn private_ports(set: &str) -> Vec<&str> {
    set.split("private=\"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .map(|l| l.split(' ').collect())
        .unwrap_or_default()
}

/// The base set: our private ports refused, including the user's adb
/// server and the ephemeral range (the proxy engine's ports).
fn is_base(set: &str) -> bool {
    let ports = private_ports(set);
    set.starts_with("mode=\"base\"")
        && ["5037", "5554:5683", "8554:8682", "49152:65535"]
            .iter()
            .all(|p| ports.contains(p))
}

fn allows_only(set: &str, ports: &[u16]) -> bool {
    let list: Vec<String> = ports.iter().map(u16::to_string).collect();
    set.starts_with(&format!("mode=\"allow\" allow=\"{}\"", list.join(" ")))
}

/// Not the "not set yet" state a booting device shows first.
fn settled(s: &HostIsolation) -> bool {
    !matches!(s, HostIsolation::Unavailable(why) if why.starts_with("Not set yet"))
}

#[test]
fn a_research_device_blocks_our_host_ports_from_device_up() {
    let (mut r, _) = Rig::running(DeviceKind::Research, None, &[]);
    assert_eq!(r.isolation_where(settled), HostIsolation::Blocked);
    let sets = r.isolation();
    assert!(
        !sets.is_empty() && sets.iter().all(|s| is_base(s)),
        "{sets:?}"
    );
    // The private adb server's port is refused too.
    let adb = r.h.adb_port;
    assert!(
        private_ports(&sets[0]).contains(&adb.to_string().as_str()),
        "{sets:?}"
    );
}

#[test]
fn rules_are_set_before_boot_completes_and_again_after() {
    let (mut h, dev, global, quic_log) = Rig::prepare();
    // Boot doesn't complete until `booted` exists.
    let gate = h.tmp.path().join("booted");
    let mut rules = vec![
        AdbRule::ok("*\"'getprop' 'sys.boot_completed'\"*", "")
            .then(&format!("[ -f '{}' ] && echo 1", gate.display())),
    ];
    rules.extend(Rig::rules(&dev, &global, &quic_log));
    h.with_adb(&rules);
    let id = h.running(DeviceKind::Research);
    let mut r = Rig {
        h,
        dev,
        id,
        global,
        quic_log,
        seen_states: 0,
    };
    // Still booting: the base set is in already.
    assert_eq!(r.isolation_where(settled), HostIsolation::Blocked);
    assert_eq!(r.isolation().len(), 1);
    std::fs::write(&gate, "").unwrap();
    // After boot it is set again (the authoritative one).
    eventually("the set after boot", || r.isolation().len() >= 2);
    assert!(r.isolation().iter().all(|s| is_base(s)));
}

#[test]
fn a_device_up_that_fails_says_isolation_could_not_be_applied() {
    let (mut h, dev, global, quic_log) = Rig::prepare();
    // adbd never gets root and the boot never completes.
    let mut rules = vec![
        AdbRule::ok("*\" root\"", "").then("echo 'adbd cannot run as root' >&2; exit 1"),
        AdbRule::ok("*\"'getprop' 'sys.boot_completed'\"*", ""),
    ];
    rules.push(AdbRule::ok("*\"'id' '-u'\"*", "2000\n"));
    rules.extend(Rig::rules(&dev, &global, &quic_log));
    // Without the harness's default rules (they make root work).
    aemu_testkit::scripts::scripted_adb(&h.bin(), &rules);
    let id = h.create_kind("Phone", DeviceKind::Research);
    let mut opts = h.options(RUN_FOREVER);
    opts.boot_timeout = Duration::from_secs(2);
    h.start(opts);
    h.send(Command::StartDevice {
        id: id.clone(),
        cold_boot: false,
        snapshot: None,
        capture: false,
    });
    h.wait_state(&id, |s| *s == RunState::Running);
    let mut r = Rig {
        h,
        dev,
        id,
        global,
        quic_log,
        seen_states: 0,
    };
    let HostIsolation::Unavailable(why) = r.isolation_where(
        |s| matches!(s, HostIsolation::Unavailable(w) if w.starts_with("could not apply")),
    ) else {
        unreachable!()
    };
    assert!(why.contains("root"), "{why}");
    assert!(r.isolation().is_empty());
}

#[test]
fn enabling_allows_only_the_listener_and_disabling_goes_back() {
    let (mut r, _) = Rig::running(DeviceKind::Research, Some(&lab), &[]);
    r.isolation_where(|s| *s == HostIsolation::Blocked);
    let port = r.enable();
    assert_eq!(
        r.isolation_where(|s| matches!(s, HostIsolation::ListenerOnly(_))),
        HostIsolation::ListenerOnly(vec![port])
    );
    let last = r.isolation().last().cloned().unwrap();
    assert!(allows_only(&last, &[port]), "{last}");
    // The device is let through to its listener before it is told to use it.
    let cmds = r.shell_cmds();
    let allowed = cmds
        .iter()
        .position(|c| c.contains("AEMU_HOST_NEXT") && c.contains(&format!("allow=\"{port}\"")))
        .unwrap_or_else(|| panic!("no listener-only set: {cmds:?}"));
    let put = position(
        &cmds,
        &format!("'settings' 'put' 'global' 'http_proxy' '{}'", ours(port)),
    );
    assert!(allowed < put, "listener-only before the put");
    r.send(ProxyCommand::Disable(r.id.clone()));
    r.state_where(|s| !s.on);
    eventually("the base set again", || {
        r.isolation().last().is_some_and(|s| is_base(s))
    });
}

#[test]
fn a_listener_move_allows_the_new_port_before_the_device_moves() {
    let (mut r, a) = Rig::running(DeviceKind::Research, Some(&lab), &[]);
    let a = a.unwrap();
    let old = r.enable();
    r.h.send(Command::Certs(CertCommand::Rotate(a.id.clone())));
    let new = r.state_where(|s| s.on && s.port != Some(old)).port.unwrap();
    let cmds = r.shell_cmds();
    let both = cmds
        .iter()
        .position(|c| c.contains("AEMU_HOST_NEXT") && c.contains(&format!("allow=\"{old} {new}\"")))
        .unwrap_or_else(|| panic!("no rule set with both ports: {cmds:?}"));
    let put = position(
        &cmds,
        &format!("'settings' 'put' 'global' 'http_proxy' '{}'", ours(new)),
    );
    assert!(both < put, "both ports allowed before the device moves");
    eventually("only the new port", || {
        r.isolation().last().is_some_and(|s| allows_only(s, &[new]))
    });
    let cmds = r.shell_cmds();
    let only_new = cmds
        .iter()
        .rposition(|c| c.contains("AEMU_HOST_NEXT"))
        .unwrap();
    assert!(put < only_new);
}

#[test]
fn a_play_store_device_runs_no_iptables_and_says_why() {
    let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
    let HostIsolation::Unavailable(why) = r.isolation_where(settled) else {
        panic!("expected unavailable");
    };
    assert!(why.contains("Play Store"), "{why}");
    r.enable();
    assert!(r.isolation().is_empty());
    assert!(!r.shell_cmds().iter().any(|c| c.contains("iptables")));
}

#[test]
fn an_ipv6_only_failure_says_ipv4_is_active_and_never_claims_full_protection() {
    let (mut h, dev, global, quic_log) = Rig::prepare();
    std::fs::write(quic_log.with_file_name("hostiso.v6fail"), "").unwrap();
    h.with_adb(&Rig::rules(&dev, &global, &quic_log));
    let id = h.running(DeviceKind::Research);
    let mut r = Rig {
        h,
        dev,
        id,
        global,
        quic_log,
        seen_states: 0,
    };
    let HostIsolation::Unavailable(why) = r.isolation_where(settled) else {
        panic!("full protection claimed without IPv6 rules");
    };
    assert_eq!(
        why,
        "IPv6 rules could not be applied: the new chain can't be made; IPv4 rules are active"
    );
    assert!(r.isolation().iter().all(|s| is_base(s)));
}

#[test]
fn a_device_up_without_adb_says_isolation_could_not_be_applied() {
    let (mut h, dev, global, quic_log) = Rig::prepare();
    // The private adb server never starts.
    let mut rules = vec![AdbRule::ok("*start-server*", "").then("exit 1")];
    rules.extend(Rig::rules(&dev, &global, &quic_log));
    aemu_testkit::scripts::scripted_adb(&h.bin(), &rules);
    // A device that already runs when the app starts.
    let id = h.create_kind("Phone", DeviceKind::Research);
    let mut child = std::process::Command::new("sleep")
        .arg("60")
        .spawn()
        .unwrap();
    h.plant_discovery(child.id(), &id, "");
    h.start(h.options(RUN_FOREVER));
    let want = id.clone();
    let e = h.wait_for("the isolation state", |e| {
        matches!(e, Event::HostIsolation { device, state: HostIsolation::Unavailable(w) }
            if *device == want && w.starts_with("could not apply"))
    });
    let Event::HostIsolation {
        state: HostIsolation::Unavailable(why),
        ..
    } = e
    else {
        unreachable!()
    };
    assert!(why.contains("adb"), "{why}");
    h.quit(true);
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn a_failed_isolation_is_recorded_and_doesnt_block_the_proxy() {
    let (mut r, _) = Rig::prepare_failing_isolation();
    let HostIsolation::Unavailable(why) =
        r.isolation_where(|s| matches!(s, HostIsolation::Unavailable(w) if w.contains("not root")))
    else {
        unreachable!()
    };
    assert!(why.starts_with("could not apply"), "{why}");
    let s = {
        r.send(ProxyCommand::Enable(r.id.clone()));
        r.state_where(|s| s.on || s.error.is_some())
    };
    assert!(s.on && s.error.is_none(), "{s:?}");
    assert!(matches!(
        r.isolation_where(settled),
        HostIsolation::Unavailable(_)
    ));
}

/// A Revoke that commits while Enable is still switching the device (its
/// listener already signs, the record not in yet): the listener must not
/// keep signing with the revoked identity.
#[test]
fn a_revoke_during_enable_never_leaves_its_listener_signing() {
    let (mut r, a) = Rig::running(DeviceKind::Research, Some(&lab), &[]);
    let a = a.unwrap();
    hold_global_puts(&r.global, true);
    r.send(ProxyCommand::Enable(r.id.clone()));
    eventually("the put to wait", || global_put_held(&r.global));
    r.h.send(Command::Certs(CertCommand::Revoke(a.id.clone())));
    identities_where(&mut r.h, |l| {
        l.iter()
            .any(|i| i.id == a.id && i.status == IdentityStatus::Revoked)
    });
    hold_global_puts(&r.global, false);
    let s = r.state_where(|s| s.on || s.error.is_some());
    let port = s.port;
    let s = r.state_where(|s| !s.on);
    let e = s.error.expect("says why");
    assert!(
        format!("{} {}", e.title, e.next_step).contains("revoked"),
        "{e:?}"
    );
    if let Some(port) = port {
        assert!(port_closed(&r.h, port), "no listener signs with it");
    }
}

fn identities_where(h: &mut Harness, pred: impl Fn(&[IdentityView]) -> bool) {
    if !h
        .seen
        .iter()
        .any(|e| matches!(e, Event::Identities(l) if pred(l)))
    {
        h.wait_for(
            "identities",
            |e| matches!(e, Event::Identities(l) if pred(l)),
        );
    }
}

#[test]
fn revoke_stops_listeners_using_it() {
    let (mut r, a) = Rig::running(DeviceKind::Research, Some(&lab), &[]);
    let a = a.unwrap();
    let port = r.enable();
    r.h.send(Command::Certs(CertCommand::Revoke(a.id.clone())));
    let s = r.state_where(|s| !s.on);
    let e = s.error.expect("says why");
    assert!(
        format!("{} {}", e.title, e.next_step).contains("revoked"),
        "{e:?}"
    );
    assert!(port_closed(&r.h, port));
    assert_eq!(r.setting("http_proxy"), None);
}

#[test]
fn assign_device_reinjects_and_restarts_listener() {
    let (mut r, a) = Rig::running(DeviceKind::Research, Some(&lab), &[]);
    let a = a.unwrap();
    let b = new_identity(&r.h, "Client");
    r.enable();
    r.h.send(Command::Certs(CertCommand::AssignDevice {
        device: r.id.clone(),
        identity: Some(b.id.clone()),
    }));
    let s = r.state_where(|s| s.on);
    let port = s.port.unwrap();
    assert_eq!(r.setting("http_proxy"), Some(ours(port)));
    assert!(r.dev.calls().contains(&format!("inject {}", b.file_name)));
    assert_eq!(check_through(port, &ca_pem(&r.h, &b.id)), Ok(200));
    assert!(check_through(port, &ca_pem(&r.h, &a.id)).is_err());
}

#[test]
fn quic_block_only_on_research() {
    let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
    r.enable();
    r.send(ProxyCommand::SetQuicBlock {
        device: r.id.clone(),
        on: true,
    });
    let s = r.state_where(|s| s.error.is_some());
    assert!(s.on, "the proxy stays on");
    assert_eq!(s.quic, None);
    assert_eq!(s.error.unwrap().next_step, PLAY_QUIC_TEXT);
    assert!(r.quic().is_empty());
    assert!(
        !aemu_testkit::scripts::argv_words(&r.h.adb_log)
            .iter()
            .any(|a| a == "root" || a.contains("iptables")),
        "no root call"
    );
}

#[test]
fn quic_block_can_be_switched_on_research() {
    let (mut r, _) = Rig::running(DeviceKind::Research, Some(&lab), &[]);
    r.enable();
    r.send(ProxyCommand::SetQuicBlock {
        device: r.id.clone(),
        on: false,
    });
    let s = r.state_where(|s| s.quic == Some(false));
    assert!(s.on && s.error.is_none(), "{s:?}");
    r.send(ProxyCommand::SetQuicBlock {
        device: r.id.clone(),
        on: true,
    });
    r.state_where(|s| s.quic == Some(true));
    assert_eq!(r.quic(), ["on", "off", "on"]);
}

/// A block that failed half-way (IPv4 in, IPv6 refused) is undone when the
/// proxy goes off.
#[test]
fn a_partial_quic_block_is_undone_when_the_proxy_goes_off() {
    let (mut r, _) = Rig::running(DeviceKind::Research, Some(&lab), &[]);
    let fail = r.quic_log.with_file_name("quic.fail");
    std::fs::write(&fail, "").unwrap();
    r.send(ProxyCommand::Enable(r.id.clone()));
    let s = r.state_where(|s| s.error.is_some());
    assert!(s.error.unwrap().title.contains("QUIC"));
    std::fs::remove_file(&fail).unwrap();
    r.send(ProxyCommand::Disable(r.id.clone()));
    let s = r.state_where(|s| !s.on);
    assert!(s.error.is_none(), "{s:?}");
    assert_eq!(
        r.quic().last().map(String::as_str),
        Some("off"),
        "{:?}",
        r.quic()
    );
}

#[test]
fn revoked_identity_cannot_enable_proxy() {
    let revoked = |h: &Harness| {
        let c = new_identity(h, "Lab");
        let mut store = CertStore::open(&h.paths.certs, h.keys.clone()).unwrap();
        store
            .revoke(&aemu_certs::IdentityId::parse(&c.id).unwrap())
            .unwrap();
        c
    };
    let (mut r, _) = Rig::running(DeviceKind::Research, Some(&revoked), &[]);
    r.send(ProxyCommand::Enable(r.id.clone()));
    let s = r.state_where(|s| s.error.is_some() || s.on);
    assert!(!s.on, "{s:?}");
    assert_eq!(s.port, None);
    assert_eq!(r.setting("http_proxy"), None);
    assert!(
        !r.shell_cmds().iter().any(|c| c.contains("'put'")),
        "{:?}",
        r.shell_cmds()
    );
}

#[test]
fn upstream_settings_are_checked_before_they_are_saved() {
    let (r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
    let big = r.h.tmp.path().join("big.pem");
    std::fs::write(&big, vec![b'a'; 2 * 1024 * 1024]).unwrap();
    let mut s = Settings::load(&r.h.paths.settings_file).0;
    s.proxy.upstream_host = Some("127.0.0.1".into());
    s.proxy.upstream_port = Some(8080);
    s.proxy.upstream_ca = Some(big);
    r.h.send(Command::UpdateSettings(s));
    let mut h = r.h;
    let e = h.wait_error("These settings can't be used");
    assert!(e.details.contains("1 MiB"), "{e:?}");
    assert_eq!(
        Settings::load(&h.paths.settings_file).0.proxy.upstream_host,
        None
    );
}

#[test]
fn upstream_change_reaches_the_engine() {
    let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
    let port = r.enable();
    // A stand-in upstream proxy that notes the first line it gets.
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let up_port = upstream.local_addr().unwrap().port();
    let got = std::thread::spawn(move || {
        use std::io::{BufRead, BufReader};
        // Never hangs the test: nothing within 20 s is a failure.
        upstream.set_nonblocking(true).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let conn = loop {
            match upstream.accept() {
                Ok((c, _)) => break c,
                Err(_) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return format!("no connection: {e}"),
            }
        };
        conn.set_nonblocking(false).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut line = String::new();
        let _ = BufReader::new(conn).read_line(&mut line);
        line
    });
    let mut s = Settings::load(&r.h.paths.settings_file).0;
    s.proxy.upstream_host = Some("127.0.0.1".into());
    s.proxy.upstream_port = Some(up_port);
    r.h.send(Command::UpdateSettings(s));
    r.h.wait_for("settings", |e| {
        matches!(e, Event::Settings { settings, .. } if settings.proxy.upstream_port == Some(up_port))
    });
    assert_eq!(
        Settings::load(&r.h.paths.settings_file)
            .0
            .proxy
            .upstream_port,
        Some(up_port)
    );
    // The listener was restarted (on the same port when it was free).
    let s = r.state_where(|s| s.on);
    assert_eq!(r.setting("http_proxy"), Some(ours(s.port.unwrap())));
    let port = s.port.unwrap_or(port);
    // A request through the device's listener now goes to the upstream.
    let rt = tokio::runtime::Runtime::new().unwrap();
    let _ = rt.block_on(async {
        reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).unwrap())
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap()
            .get("http://192.0.2.1/")
            .send()
            .await
    });
    let line = got.join().unwrap();
    assert!(line.starts_with("CONNECT 192.0.2.1:80 "), "{line:?}");
}

#[test]
fn verify_resolves_on_check_hit_and_times_out_otherwise() {
    let (h, dev, global, quic_log) = Rig::prepare();
    let mut h = h;
    h.with_adb(&Rig::rules(&dev, &global, &quic_log));
    let id = h.create_kind("Phone", DeviceKind::PlayStore);
    let mut opts = h.options(RUN_FOREVER);
    opts.verify_timeout = Duration::from_millis(700);
    h.start(opts);
    h.send(Command::StartDevice {
        id: id.clone(),
        cold_boot: false,
        snapshot: None,
        capture: false,
    });
    h.wait_state(&id, |s| *s == RunState::Running);
    let mut r = Rig {
        h,
        dev,
        id: id.clone(),
        global,
        quic_log,
        seen_states: 0,
    };
    r.enable();
    let verified = |r: &mut Rig| {
        let want = r.id.clone();
        match r.h.wait_for("a verify answer", |e| {
            matches!(e, Event::DeviceCert { device, status, .. }
                if *device == want && *status != CertStatus::Unknown("Use Verify to check".into()))
        }) {
            Event::DeviceCert { status, detail, .. } => (status, detail),
            _ => unreachable!(),
        }
    };
    r.h.send(Command::Certs(CertCommand::Verify(id.clone())));
    let (status, detail) = verified(&mut r);
    assert_eq!(status, CertStatus::Trusted(TrustStore::User));
    assert_eq!(detail.as_deref(), Some("Verified in the browser"));
    assert!(
        r.dev
            .calls()
            .iter()
            .any(|c| c.starts_with("browser https://check.androidemulator.invalid/"))
    );
    // The browser doesn't get there this time.
    std::fs::write(r.dev.dir.join("no-browser"), "").unwrap();
    let asked = Instant::now();
    r.h.send(Command::Certs(CertCommand::Verify(id)));
    let (status, _) = verified(&mut r);
    assert!(
        matches!(status, CertStatus::Unknown(ref why) if why.contains("didn't")),
        "{status:?}"
    );
    assert!(asked.elapsed() >= Duration::from_millis(700));
}

#[test]
fn a_check_page_hit_shows_up_as_flows_changed_and_clear_empties_the_store() {
    let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
    let port = r.enable();
    let ca = {
        let store = CertStore::open(&r.h.paths.certs, r.h.keys.clone()).unwrap();
        store.list()[0].id.as_str().to_owned()
    };
    assert_eq!(check_through(port, &ca_pem(&r.h, &ca)), Ok(200));
    r.h.wait_for("flows changed", |e| matches!(e, Event::FlowsChanged));
    let (store, epoch) = r.h.handle().flows();
    let pull = store.summaries_since(0, 100);
    assert!(pull.rows.iter().any(|f| f.host == CHECK_HOST), "{pull:?}");
    assert_eq!(pull.rows[0].device, r.id);
    r.send(ProxyCommand::Clear);
    r.h.wait_for("flows changed", |e| matches!(e, Event::FlowsChanged));
    assert!(store.summaries_since(0, 100).rows.is_empty());
    assert_eq!(r.h.handle().flows().1, epoch, "still the live store");
}

#[test]
fn research_connections_are_mapped_to_their_app() {
    let (mut r, cert) = Rig::running(DeviceKind::Research, Some(&lab), &[]);
    let port = r.enable();
    let ca = ca_pem(&r.h, &cert.unwrap().id);
    two_checks_on_one_connection(port, &ca);
    let flows = check_flows(&r.h, 2);
    assert_eq!(flows[0].conn, flows[1].conn, "one connection");
    // The first read can't date what it shows: no app for that connection.
    eventually("the first connection decided", || {
        check_flows(&r.h, 2)
            .iter()
            .all(|f| f.package.as_deref() == Some("unknown"))
    });
    // A connection after its window, with steady reads: named.
    std::thread::sleep(Duration::from_millis(2500));
    two_checks_on_one_connection(port, &ca);
    eventually("the app of the next connection", || {
        let flows = check_flows(&r.h, 4);
        flows
            .iter()
            .filter(|f| f.conn != flows[0].conn)
            .all(|f| f.package.as_deref() == Some("com.example.notes"))
            && flows.iter().filter(|f| f.conn != flows[0].conn).count() == 2
    });
    // The device was read for the listener's port.
    let reads = std::fs::read_to_string(r.dev.dir.join("netreads")).unwrap();
    assert!(reads.lines().all(|l| l == port.to_string()), "{reads}");
}

#[test]
fn play_store_connections_are_unknown_without_reading_the_device() {
    let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
    let port = r.enable();
    let ca = {
        let store = CertStore::open(&r.h.paths.certs, r.h.keys.clone()).unwrap();
        store.list()[0].id.as_str().to_owned()
    };
    two_checks_on_one_connection(port, &ca_pem(&r.h, &ca));
    eventually("the unknown app", || {
        check_flows(&r.h, 2)
            .iter()
            .all(|f| f.package.as_deref() == Some("unknown"))
    });
    assert!(!r.dev.dir.join("netreads").exists());
    assert!(
        !r.shell_cmds()
            .iter()
            .any(|c| c.contains("/proc/net") || c.contains("'-U'"))
    );
}

#[test]
fn export_har_answers_saved_or_a_proxy_state_error() {
    let mut h = Harness::new();
    h.start(h.options(RUN_FOREVER));
    let dest = h.tmp.path().join("flows.har");
    let epoch = h.handle().flows().0.version().0;
    h.send(Command::Proxy(ProxyCommand::ExportHar {
        ids: vec![],
        credentials: HarCredentials::Redact,
        epoch,
        dest: dest.clone(),
    }));
    let e = h.wait_for("the HAR file", |e| matches!(e, Event::Saved { .. }));
    let Event::Saved { what, path } = e else {
        unreachable!()
    };
    assert_eq!(what, "HAR file");
    assert_eq!(path, dest);
    let text = std::fs::read_to_string(&dest).unwrap();
    assert!(text.contains("\"version\":\"1.2\""), "{text}");
    assert!(text.contains("\"entries\":[]"), "{text}");

    h.send(Command::Proxy(ProxyCommand::ExportHar {
        ids: vec![],
        credentials: HarCredentials::Include,
        epoch,
        dest: h.tmp.path().join("no-such-folder").join("x.har"),
    }));
    let e = h.wait_for("the export error", |e| {
        matches!(e, Event::ProxyState { error: Some(_), .. })
    });
    let Event::ProxyState {
        error: Some(error), ..
    } = e
    else {
        unreachable!()
    };
    assert_eq!(error.title, "Couldn't export the HAR file");

    // Checked against a store that is no longer shown (or was cleared):
    // refused, nothing written.
    let stale = h.tmp.path().join("stale.har");
    h.send(Command::Proxy(ProxyCommand::ExportHar {
        ids: vec![],
        credentials: HarCredentials::NoneFound,
        epoch: epoch.wrapping_add(1_000_000),
        dest: stale.clone(),
    }));
    let e = h.wait_for("the refusal", |e| {
        matches!(e, Event::ProxyState { error: Some(_), .. })
    });
    let Event::ProxyState {
        error: Some(error), ..
    } = e
    else {
        unreachable!()
    };
    assert_eq!(error.title, HAR_EXPORT_FAILED);
    assert_eq!(error.details, TRAFFIC_CHANGED_EXPORT);
    assert_eq!(error.next_step, "");
    assert!(!stale.exists());
    h.quit(true);
}

/// Intercept through the core: switched per device, and every held item
/// released (sent on unchanged) on every way out.
mod intercept {
    use super::*;

    /// A plain-HTTP GET of `http://192.0.2.1<path>` through the listener on
    /// `port`, in the background (it waits at the breakpoint): its status
    /// or error. 192.0.2.1 is a documentation address: nothing answers, so
    /// a released request just waits for the server until its timeout.
    fn request(port: u16, path: &str) -> std::thread::JoinHandle<Result<u16, String>> {
        let url = format!("http://192.0.2.1{path}");
        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async {
                reqwest::Client::builder()
                    .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).unwrap())
                    .timeout(Duration::from_secs(6))
                    .build()
                    .unwrap()
                    .get(url)
                    .send()
                    .await
                    .map(|r| r.status().as_u16())
                    .map_err(|e| format!("{e:?}"))
            })
        })
    }

    fn send(r: &Rig, c: InterceptCommand) {
        r.h.send(Command::Intercept(c));
    }

    /// The device's held items, once there are `n`.
    fn held(r: &Rig, n: usize) -> Vec<HeldView> {
        let handle = r.h.handle();
        eventually("held items", || handle.intercept_held(&r.id).len() >= n);
        handle.intercept_held(&r.id)
    }

    /// The next `InterceptState` of the device: whether it is on, and the
    /// error.
    fn state(r: &mut Rig) -> (bool, Option<UserError>) {
        let id = r.id.clone();
        match r.h.wait_for(
            "an intercept state",
            |e| matches!(e, Event::InterceptState { device, .. } if *device == id),
        ) {
            Event::InterceptState { on, error, .. } => (on, error),
            _ => unreachable!(),
        }
    }

    fn turn_on(r: &mut Rig) {
        send(r, InterceptCommand::On(r.id.clone()));
        assert_eq!(state(r), (true, None));
    }

    /// What happened to the flow's request at the breakpoint.
    fn outcome(store: &FlowStore, flow: FlowId) -> Option<HoldOutcome> {
        store.detail(flow).and_then(|d| d.req_hold)
    }

    fn released(store: &FlowStore, items: &[HeldView]) {
        for item in items {
            eventually("the release", || {
                outcome(store, item.flow) == Some(HoldOutcome::Released)
            });
        }
    }

    /// Waits until the store has a flow whose path is `path`.
    fn flow_seen(r: &Rig, path: &str) {
        let store = r.h.handle().flows().0;
        eventually("the flow", || {
            store
                .summaries_since(0, 100)
                .rows
                .iter()
                .any(|f| f.path == path)
        });
    }

    #[test]
    fn intercept_on_needs_no_proxy_but_holds_only_proxied_traffic() {
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        turn_on(&mut r);
        assert!(r.h.handle().intercept_held(&r.id).is_empty());
        let port = r.enable();
        let client = request(port, "/a/b?x=1");
        let items = held(&r, 1);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].kind, HeldKind::Request);
        assert_eq!(items[0].summary.host, "192.0.2.1");
        assert_eq!(items[0].summary.path, "/a/b?x=1");
        let id = r.id.clone();
        r.h.wait_for(
            "intercept changed",
            |e| matches!(e, Event::InterceptChanged { device } if *device == id),
        );
        // A static file is never held (skip static is on by default).
        let _image = request(port, "/logo.PNG?v=2");
        flow_seen(&r, "/logo.PNG?v=2");
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(r.h.handle().intercept_held(&r.id).len(), 1);
        // The count and the one item with its body, through the core.
        assert_eq!(r.h.handle().intercept_held_count(&r.id), 1);
        assert_eq!(r.h.handle().intercept_held_count("other"), 0);
        let full =
            r.h.handle()
                .intercept_held_body(&r.id, items[0].id)
                .expect("held");
        assert_eq!(full.id, items[0].id);
        assert!(full.head.starts_with("GET /a/b?x=1 "), "{:?}", full.head);
        assert!(
            r.h.handle()
                .intercept_held_body("other", items[0].id)
                .is_none()
        );
        send(
            &r,
            InterceptCommand::Drop {
                device: r.id.clone(),
                id: items[0].id,
            },
        );
        assert_eq!(client.join().unwrap(), Ok(502));
        eventually("gone", || {
            r.h.handle()
                .intercept_held_body(&r.id, items[0].id)
                .is_none()
        });
        assert_eq!(r.h.handle().intercept_held_count(&r.id), 0);
        let store = r.h.handle().flows().0;
        assert_eq!(outcome(&store, items[0].flow), Some(HoldOutcome::Dropped));
    }

    #[test]
    fn intercept_off_releases_held() {
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        let port = r.enable();
        turn_on(&mut r);
        let _client = request(port, "/off");
        let items = held(&r, 1);
        send(&r, InterceptCommand::Off(r.id.clone()));
        assert_eq!(state(&mut r), (false, None));
        assert!(r.h.handle().intercept_held(&r.id).is_empty());
        released(&r.h.handle().flows().0, &items);
        // The proxy stays on.
        assert_eq!(r.setting("http_proxy"), Some(ours(port)));
    }

    #[test]
    fn proxy_off_releases_every_held_request() {
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        let port = r.enable();
        turn_on(&mut r);
        let _clients: Vec<_> = (0..3).map(|n| request(port, &format!("/p{n}"))).collect();
        let items = held(&r, 3);
        r.send(ProxyCommand::Disable(r.id.clone()));
        assert_eq!(state(&mut r), (false, None));
        assert!(r.h.handle().intercept_held(&r.id).is_empty());
        released(&r.h.handle().flows().0, &items);
        let s = r.state_where(|s| !s.on);
        assert!(s.error.is_none(), "{s:?}");
    }

    #[test]
    fn window_close_turns_intercept_off() {
        // Without the proxy (the proxy's own window hook has nothing to do).
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        turn_on(&mut r);
        r.h.send(Command::CloseStream(r.id.clone()));
        assert_eq!(state(&mut r), (false, None));
        // With the proxy and a held request.
        turn_on(&mut r);
        let port = r.enable();
        let _client = request(port, "/w");
        let items = held(&r, 1);
        r.h.send(Command::CloseStream(r.id.clone()));
        assert_eq!(state(&mut r), (false, None));
        released(&r.h.handle().flows().0, &items);
    }

    #[test]
    fn device_gone_releases_held() {
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        let port = r.enable();
        turn_on(&mut r);
        let _client = request(port, "/gone");
        let items = held(&r, 1);
        let pid = r.h.emulator_pid(&r.id);
        std::process::Command::new("kill")
            .args(["-KILL", "--", &format!("-{pid}")])
            .status()
            .unwrap();
        assert_eq!(state(&mut r), (false, None));
        assert!(r.h.handle().intercept_held(&r.id).is_empty());
        // Released before its listener stopped (a stopped listener drops
        // the connection, and the flow would have no hold outcome).
        released(&r.h.handle().flows().0, &items);
    }

    #[test]
    fn stop_request_turns_intercept_off() {
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        turn_on(&mut r);
        r.h.send(Command::StopDevice(r.id.clone()));
        assert_eq!(state(&mut r), (false, None));
    }

    #[test]
    fn intercept_on_a_stopped_device_is_refused() {
        let mut h = Harness::new();
        let id = h.create_kind("Phone", DeviceKind::PlayStore);
        h.start(h.options(RUN_FOREVER));
        h.send(Command::Intercept(InterceptCommand::On(id.clone())));
        let e = h.wait_for(
            "an intercept state",
            |e| matches!(e, Event::InterceptState { device, .. } if *device == id),
        );
        let Event::InterceptState { on, error, .. } = e else {
            unreachable!()
        };
        assert!(!on);
        assert!(error.is_some());
        h.quit(true);
    }

    #[test]
    fn quit_releases_held_before_listeners_stop() {
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        let port = r.enable();
        turn_on(&mut r);
        let _clients: Vec<_> = (0..2).map(|n| request(port, &format!("/q{n}"))).collect();
        let items = held(&r, 2);
        let store = r.h.handle().flows().0;
        let asked = Instant::now();
        r.h.quit(true);
        // Proxy off (at most 3 s), then the devices stop (1 s grace).
        assert!(
            asked.elapsed() < Duration::from_secs(8),
            "{:?}",
            asked.elapsed()
        );
        // A listener stopped first would have dropped the connections, and
        // their flows would have no hold outcome.
        for item in &items {
            assert_eq!(outcome(&store, item.flow), Some(HoldOutcome::Released));
        }
    }

    #[test]
    fn intercept_is_off_at_start_even_if_on_before() {
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        turn_on(&mut r);
        r.h.quit(true);
        r.h.seen.clear();
        r.seen_states = 0;
        r.h.start(r.h.options(RUN_FOREVER));
        r.h.send(Command::StartDevice {
            id: r.id.clone(),
            cold_boot: false,
            snapshot: None,
            capture: false,
        });
        let id = r.id.clone();
        r.h.wait_state(&id, |s| *s == RunState::Running);
        let port = r.enable();
        let _client = request(port, "/after");
        flow_seen(&r, "/after");
        std::thread::sleep(Duration::from_millis(300));
        assert!(r.h.handle().intercept_held(&r.id).is_empty());
        assert!(
            !r.h.seen
                .iter()
                .any(|e| matches!(e, Event::InterceptState { on: true, .. })),
            "{:#?}",
            r.h.seen
        );
    }

    #[test]
    fn forward_edited_records_the_original_and_the_body_change() {
        // What the user does: Intercept on, a POST is held, a header value
        // and the body are changed in the editor, Forward.
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        let port = r.enable();
        turn_on(&mut r);
        let _client = std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async {
                let _ = reqwest::Client::builder()
                    .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).unwrap())
                    .timeout(Duration::from_secs(6))
                    .build()
                    .unwrap()
                    .post("http://192.0.2.1/form")
                    .header("x-a", "1")
                    .body("name=device")
                    .send()
                    .await;
            })
        });
        let items = held(&r, 1);
        let item = &items[0];
        let full =
            r.h.handle()
                .intercept_held_body(&r.id, item.id)
                .expect("held");
        let head = full.head.replace("x-a: 1\r\n", "x-a: 2\r\n");
        assert_ne!(head, *full.head, "the header was in the head");
        send(
            &r,
            InterceptCommand::ForwardEdited {
                device: r.id.clone(),
                id: item.id,
                head,
                body: Some("name=mine".into()),
            },
        );
        let store = r.h.handle().flows().0;
        eventually("the edit", || {
            outcome(&store, item.flow) == Some(HoldOutcome::Edited)
        });
        let d = store.detail(item.flow).unwrap();
        assert!(d.summary.req_edit.hand);
        let original = d.req_original.as_ref().expect("the device's version");
        assert!(original.head.contains("x-a: 1\r\n"), "{:?}", original.head);
        assert_eq!(original.body.as_deref(), Some(&b"name=device"[..]));
        assert!(original.body_changed);
        let x_a = d
            .req_headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("x-a"));
        assert_eq!(x_a.map(|h| h.value.as_slice()), Some(&b"2"[..]));
    }

    #[test]
    fn a_refused_edit_then_forward_all_goes_unchanged() {
        // Forward all sends the user's edits first: one that is refused
        // stays held and goes on unchanged with the rest.
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        let port = r.enable();
        turn_on(&mut r);
        let _client = request(port, "/bulk");
        let items = held(&r, 1);
        let item = &items[0];
        send(
            &r,
            InterceptCommand::ForwardEdited {
                device: r.id.clone(),
                id: item.id,
                head: "GET /bulk HTTP/1.1\r\nHost: 192.0.2.1\r\nX-A: 1\rX-B: 2\r\n".into(),
                body: None,
            },
        );
        send(&r, InterceptCommand::ForwardAll(r.id.clone()));
        let id = r.id.clone();
        r.h.wait_for(
            "the refusal",
            |e| matches!(e, Event::InterceptRefused { device, .. } if *device == id),
        );
        let store = r.h.handle().flows().0;
        eventually("forwarded", || {
            outcome(&store, item.flow) == Some(HoldOutcome::Forwarded)
        });
        let d = store.detail(item.flow).unwrap();
        assert!(d.req_original.is_none() && !d.summary.req_edit.is_edited());
    }

    #[test]
    fn an_edit_then_intercept_off_goes_on_edited() {
        // The switch going off sends the user's edit first: it is decided
        // before Off releases the rest.
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        let port = r.enable();
        turn_on(&mut r);
        let _client = request(port, "/off");
        let items = held(&r, 1);
        let item = &items[0];
        let head = item.head.replace("GET /off ", "GET /edited ");
        send(
            &r,
            InterceptCommand::ForwardEdited {
                device: r.id.clone(),
                id: item.id,
                head,
                body: None,
            },
        );
        send(&r, InterceptCommand::Off(r.id.clone()));
        assert_eq!(state(&mut r), (false, None));
        let store = r.h.handle().flows().0;
        // The hold outcome is recorded before the edited path and the hand
        // mark: wait for all three.
        eventually("the edit", || {
            outcome(&store, item.flow) == Some(HoldOutcome::Edited)
                && store
                    .detail(item.flow)
                    .is_some_and(|d| d.summary.path == "/edited" && d.summary.req_edit.hand)
        });
    }

    #[test]
    fn window_close_still_releases_unchanged() {
        // Only Forward all and the switch send the user's edits; a closed
        // window releases what is held as it came.
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        let port = r.enable();
        turn_on(&mut r);
        let _client = request(port, "/closing");
        let items = held(&r, 1);
        r.h.send(Command::CloseStream(r.id.clone()));
        assert_eq!(state(&mut r), (false, None));
        let store = r.h.handle().flows().0;
        released(&store, &items);
        let d = store.detail(items[0].flow).unwrap();
        assert!(d.req_original.is_none() && !d.summary.req_edit.is_edited());
    }

    #[test]
    fn forward_edited_with_crlf_answers_refused() {
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        let port = r.enable();
        turn_on(&mut r);
        let client = request(port, "/edit");
        let items = held(&r, 1);
        let item = items[0].id;
        send(
            &r,
            InterceptCommand::ForwardEdited {
                device: r.id.clone(),
                id: item,
                head: "GET /edit HTTP/1.1\r\nHost: 192.0.2.1\r\nX-A: 1\rX-Injected: 1\r\n".into(),
                body: None,
            },
        );
        let id = r.id.clone();
        let e = r.h.wait_for(
            "the refusal",
            |e| matches!(e, Event::InterceptRefused { device, .. } if *device == id),
        );
        let Event::InterceptRefused {
            id: refused,
            reason,
            ..
        } = e
        else {
            unreachable!()
        };
        assert_eq!(refused, item);
        assert!(reason.starts_with("Line 3"), "{reason}");
        assert!(!reason.contains("Injected"), "{reason}");
        // Still held: the edit changed nothing.
        assert_eq!(r.h.handle().intercept_held(&r.id).len(), 1);
        send(
            &r,
            InterceptCommand::Drop {
                device: r.id.clone(),
                id: item,
            },
        );
        assert_eq!(client.join().unwrap(), Ok(502));
        // A verdict on an item that is gone is refused too.
        send(
            &r,
            InterceptCommand::Forward {
                device: r.id.clone(),
                id: item,
            },
        );
        let e = r.h.wait_for(
            "the second refusal",
            |e| matches!(e, Event::InterceptRefused { device, .. } if *device == id),
        );
        let Event::InterceptRefused { reason, .. } = e else {
            unreachable!()
        };
        assert_eq!(reason, "It isn't held any more");
    }

    /// A stand-in upstream proxy on loopback: every connection's CONNECT
    /// is accepted, and the request inside gets `200 ok` (for 20 s).
    fn answering_upstream() -> u16 {
        use std::io::{BufRead, BufReader, Write};
        let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = upstream.local_addr().unwrap().port();
        upstream.set_nonblocking(true).unwrap();
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(20);
            while Instant::now() < deadline {
                let Ok((conn, _)) = upstream.accept() else {
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                };
                std::thread::spawn(move || {
                    conn.set_nonblocking(false).unwrap();
                    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    let mut w = conn.try_clone().unwrap();
                    let mut r = BufReader::new(conn);
                    let head = |r: &mut BufReader<std::net::TcpStream>| {
                        let mut line = String::new();
                        loop {
                            line.clear();
                            if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                                break;
                            }
                        }
                    };
                    head(&mut r);
                    let _ = w.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n");
                    head(&mut r);
                    let _ = w.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                });
            }
        });
        port
    }

    #[test]
    fn intercept_listener_restart_releases_held_items_and_they_get_answers() {
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        let port = r.enable();
        turn_on(&mut r);
        let client = request(port, "/restart");
        let items = held(&r, 1);
        // An upstream change restarts the device's listener.
        let up = answering_upstream();
        let mut s = Settings::load(&r.h.paths.settings_file).0;
        s.proxy.upstream_host = Some("127.0.0.1".into());
        s.proxy.upstream_port = Some(up);
        r.h.send(Command::UpdateSettings(s));
        // Released, not cut: the client gets the server's answer.
        assert_eq!(client.join().unwrap(), Ok(200));
        let store = r.h.handle().flows().0;
        assert_eq!(outcome(&store, items[0].flow), Some(HoldOutcome::Released));
        let s = r.state_where(|s| s.on && s.port.is_some());
        let new_port = s.port.unwrap();
        // Intercept stays on (no off state) and pauses on the new listener.
        assert!(
            !r.h.seen
                .iter()
                .any(|e| matches!(e, Event::InterceptState { on: false, .. })),
            "{:#?}",
            r.h.seen
        );
        let again = request(new_port, "/again");
        let items = held(&r, 1);
        assert_eq!(items[0].summary.path, "/again");
        send(
            &r,
            InterceptCommand::Drop {
                device: r.id.clone(),
                id: items[0].id,
            },
        );
        assert_eq!(again.join().unwrap(), Ok(502));
    }

    #[test]
    fn intercept_listener_restart_never_holds_the_released_response() {
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        let port = r.enable();
        send(
            &r,
            InterceptCommand::SetSettings(InterceptSettings {
                responses: true,
                ..InterceptSettings::default()
            }),
        );
        r.h.wait_for(
            "intercept settings",
            |e| matches!(e, Event::InterceptSettings(s) if s.responses),
        );
        turn_on(&mut r);
        let client = request(port, "/both");
        let items = held(&r, 1);
        assert_eq!(items[0].kind, HeldKind::Request);
        let up = answering_upstream();
        let mut s = Settings::load(&r.h.paths.settings_file).0;
        s.proxy.upstream_host = Some("127.0.0.1".into());
        s.proxy.upstream_port = Some(up);
        let asked = Instant::now();
        r.h.send(Command::UpdateSettings(s));
        // The response passes the draining listener at once and reaches the
        // client before the old listener stops (well within the 5 s drain).
        assert_eq!(client.join().unwrap(), Ok(200));
        assert!(
            asked.elapsed() < Duration::from_secs(4),
            "{:?}",
            asked.elapsed()
        );
        let store = r.h.handle().flows().0;
        let d = store.detail(items[0].flow).unwrap();
        assert_eq!(d.req_hold, Some(HoldOutcome::Released));
        assert_eq!(d.res_hold, None);
        assert!(r.h.handle().intercept_held(&r.id).is_empty());
    }

    #[test]
    fn intercept_forward_all_sends_every_held_item_on() {
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        let port = r.enable();
        turn_on(&mut r);
        let _clients: Vec<_> = (0..2).map(|n| request(port, &format!("/f{n}"))).collect();
        let items = held(&r, 2);
        send(&r, InterceptCommand::ForwardAll(r.id.clone()));
        let store = r.h.handle().flows().0;
        for item in &items {
            eventually("forwarded", || {
                outcome(&store, item.flow) == Some(HoldOutcome::Forwarded)
            });
        }
        assert!(r.h.handle().intercept_held(&r.id).is_empty());
    }

    fn intercept_settings() -> InterceptSettings {
        InterceptSettings {
            auto_forward_secs: 90,
            responses: true,
            requests: true,
            skip_static: false,
            pause_when: "host:example.com".into(),
        }
    }

    #[test]
    fn bad_pause_query_is_refused_with_its_error() {
        let mut h = Harness::new();
        h.start(h.options(RUN_FOREVER));
        h.send(Command::Intercept(InterceptCommand::SetSettings(
            InterceptSettings {
                pause_when: "host:x status:abc".into(),
                ..intercept_settings()
            },
        )));
        let e = h.wait_error("Intercept");
        assert!(e.details.contains("status:abc"), "{e:?}");
        assert_eq!(
            Settings::load(&h.paths.settings_file).0.intercept,
            InterceptSettings::default()
        );
        // An auto-forward out of range too.
        h.send(Command::Intercept(InterceptCommand::SetSettings(
            InterceptSettings {
                auto_forward_secs: 30,
                ..intercept_settings()
            },
        )));
        let e = h.wait_error("Intercept");
        assert!(e.details.contains("1 to 4 minutes"), "{e:?}");
        h.quit(true);
    }

    #[test]
    fn settings_dialog_cannot_overwrite_intercept_settings() {
        let mut h = Harness::new();
        h.start(h.options(RUN_FOREVER));
        let file = h.paths.settings_file.clone();
        let wanted = intercept_settings();
        h.send(Command::Intercept(InterceptCommand::SetSettings(
            wanted.clone(),
        )));
        h.wait_for(
            "intercept settings",
            |e| matches!(e, Event::InterceptSettings(s) if *s == wanted),
        );
        assert_eq!(Settings::load(&file).0.intercept, wanted);
        // The settings dialog doesn't know them: they stay.
        h.send(Command::UpdateSettings(Settings {
            adb_port: h.adb_port,
            channel: Channel::Beta,
            ..Settings::default()
        }));
        h.wait_for("settings", |e| {
            matches!(e, Event::Settings { settings, .. }
                if settings.channel == Channel::Beta && settings.intercept == wanted)
        });
        assert_eq!(Settings::load(&file).0.intercept, wanted);
        h.quit(true);
    }

    #[test]
    fn new_intercept_settings_apply_to_a_device_that_is_on() {
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        let port = r.enable();
        turn_on(&mut r);
        // Only example.com pauses now.
        send(
            &r,
            InterceptCommand::SetSettings(InterceptSettings {
                pause_when: "host:example.com".into(),
                ..InterceptSettings::default()
            }),
        );
        r.h.wait_for("intercept settings", |e| {
            matches!(e, Event::InterceptSettings(_))
        });
        let _client = request(port, "/not-paused");
        flow_seen(&r, "/not-paused");
        std::thread::sleep(Duration::from_millis(300));
        assert!(r.h.handle().intercept_held(&r.id).is_empty());
    }
}

mod hsts {
    use super::*;

    const CHROME_DIR: &str = "/data/data/com.android.chrome/app_chrome/Default";

    /// The next `RemoveHsts` state of the device: on, and the error.
    fn state(r: &mut Rig) -> (bool, Option<UserError>) {
        let id = r.id.clone();
        match r.h.wait_for(
            "a Remove HSTS state",
            |e| matches!(e, Event::RemoveHsts { device, .. } if *device == id),
        ) {
            Event::RemoveHsts { on, error, .. } => (on, error),
            _ => unreachable!(),
        }
    }

    fn set(r: &mut Rig, on: bool) -> (bool, Option<UserError>) {
        r.send(ProxyCommand::SetStripHsts {
            device: r.id.clone(),
            on,
        });
        state(r)
    }

    /// The outcome of the next `ForgetChromeHsts` of the device.
    fn forget(r: &mut Rig) -> Result<String, UserError> {
        r.send(ProxyCommand::ForgetChromeHsts {
            device: r.id.clone(),
        });
        let id = r.id.clone();
        match r.h.wait_for(
            "a Chrome HSTS outcome",
            |e| matches!(e, Event::ChromeHsts { device, .. } if *device == id),
        ) {
            Event::ChromeHsts { result, .. } => result,
            _ => unreachable!(),
        }
    }

    /// Chrome's folder on the fake device (under the device folder).
    fn chrome_dir(r: &Rig) -> PathBuf {
        r.dev.dir.join(format!("chrome{CHROME_DIR}"))
    }

    #[test]
    fn strip_hsts_is_off_at_start() {
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        assert!(!r.h.handle().removes_hsts(&r.id));
        // On needs the proxy.
        let (on, error) = set(&mut r, true);
        assert!(!on);
        assert!(error.is_some());
        assert!(!r.h.handle().removes_hsts(&r.id));
        r.enable();
        assert!(!r.h.handle().removes_hsts(&r.id), "the proxy alone");
        assert_eq!(set(&mut r, true), (true, None));
        assert!(r.h.handle().removes_hsts(&r.id));
        // Not saved: a new run starts with it off.
        r.h.quit(true);
        r.h.seen.clear();
        r.seen_states = 0;
        r.h.start(r.h.options(RUN_FOREVER));
        r.h.send(Command::StartDevice {
            id: r.id.clone(),
            cold_boot: false,
            snapshot: None,
            capture: false,
        });
        let id = r.id.clone();
        r.h.wait_state(&id, |s| *s == RunState::Running);
        r.enable();
        assert!(!r.h.handle().removes_hsts(&r.id));
        assert!(
            !r.h.seen
                .iter()
                .any(|e| matches!(e, Event::RemoveHsts { on: true, .. })),
            "{:#?}",
            r.h.seen
        );
    }

    #[test]
    fn strip_hsts_off_on_device_stop() {
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        r.enable();
        assert_eq!(set(&mut r, true), (true, None));
        r.h.send(Command::StopDevice(r.id.clone()));
        assert_eq!(state(&mut r), (false, None));
        assert!(!r.h.handle().removes_hsts(&r.id));
    }

    #[test]
    fn strip_hsts_off_on_window_close_and_proxy_off() {
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        r.enable();
        assert_eq!(set(&mut r, true), (true, None));
        r.h.send(Command::CloseStream(r.id.clone()));
        assert_eq!(state(&mut r), (false, None));
        assert!(!r.h.handle().removes_hsts(&r.id));
        r.enable();
        assert_eq!(set(&mut r, true), (true, None));
        r.send(ProxyCommand::Disable(r.id.clone()));
        assert_eq!(state(&mut r), (false, None));
        assert!(!r.h.handle().removes_hsts(&r.id));
    }

    #[test]
    fn strip_hsts_survives_an_identity_change() {
        let (mut r, _) = Rig::running(DeviceKind::Research, Some(&lab), &[]);
        let b = new_identity(&r.h, "Client");
        let port = r.enable();
        assert_eq!(set(&mut r, true), (true, None));
        r.h.send(Command::Certs(CertCommand::AssignDevice {
            device: r.id.clone(),
            identity: Some(b.id.clone()),
        }));
        let s = r.state_where(|s| s.port.is_some_and(|p| p != port) || s.error.is_some());
        assert!(s.error.is_none(), "{s:?}");
        assert!(r.h.handle().removes_hsts(&r.id));
        assert!(
            !r.h.seen
                .iter()
                .any(|e| matches!(e, Event::RemoveHsts { on: false, .. })),
            "{:#?}",
            r.h.seen
        );
    }

    #[test]
    fn forget_chrome_hsts_runs_force_stop_then_removes_as_root() {
        let (mut r, _) = Rig::running(DeviceKind::Research, None, &[]);
        let dir = chrome_dir(&r);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("TransportSecurity"), "{}").unwrap();
        std::fs::write(dir.join("TransportSecurity-journal"), "").unwrap();
        std::fs::write(dir.join("Cookies"), "keep").unwrap();
        assert_eq!(
            forget(&mut r),
            Ok("Chrome forgot the sites it had learned are HTTPS-only.".into())
        );
        assert!(!dir.join("TransportSecurity").exists());
        assert!(!dir.join("TransportSecurity-journal").exists());
        assert!(dir.join("Cookies").exists());
        let cmds = r.shell_cmds();
        let stop = cmds
            .iter()
            .position(|c| c == "'am' 'force-stop' 'com.android.chrome'")
            .unwrap_or_else(|| panic!("{cmds:#?}"));
        let script = cmds
            .iter()
            .position(|c| c.contains("TransportSecurity"))
            .unwrap_or_else(|| panic!("{cmds:#?}"));
        assert!(stop < script, "{cmds:#?}");
        // The script runs as adbd (root), not through `su`; the folder is
        // the fixed path, the only other word the marker.
        let line = &cmds[script];
        assert!(line.starts_with("'sh' '-c' 'exec 2>/dev/null"), "{line}");
        assert!(line.ends_with(&format!(" '{CHROME_DIR}'")), "{line}");
        let words: Vec<&str> = line.rsplitn(4, ' ').collect();
        assert_eq!(words[1].len(), 18, "{line}");
        assert_eq!(words[2], "'sh'", "{line}");
        // The adb lines: one quoted line after `shell` and `exec-out`.
        let log = std::fs::read_to_string(&r.h.adb_log).unwrap();
        assert!(
            log.contains("\nshell\n'am' 'force-stop' 'com.android.chrome'\n"),
            "{log}"
        );
        assert!(
            log.contains("\nexec-out\n'sh' '-c' 'exec 2>/dev/null"),
            "{log}"
        );
        assert!(log.contains(&format!("' '{CHROME_DIR}'\n")), "{log}");
        // Nothing left to forget.
        assert_eq!(
            forget(&mut r),
            Ok("Chrome had no HSTS list to forget.".into())
        );
    }

    #[test]
    fn forget_chrome_hsts_leaves_a_linked_folder_alone() {
        let (mut r, _) = Rig::running(DeviceKind::Research, None, &[]);
        let dir = chrome_dir(&r);
        std::fs::create_dir_all(dir.parent().unwrap()).unwrap();
        let elsewhere = r.h.tmp.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("TransportSecurity"), "{}").unwrap();
        std::os::unix::fs::symlink(&elsewhere, &dir).unwrap();
        let e = forget(&mut r).unwrap_err();
        assert!(e.title.contains("HSTS"), "{e:?}");
        assert!(elsewhere.join("TransportSecurity").exists());
    }

    #[test]
    fn forget_chrome_hsts_never_follows_a_link_higher_up() {
        // Chrome's own folder (`/data/data/com.android.chrome`) is a link:
        // `Default` and `app_chrome` are plain folders, but elsewhere.
        let (mut r, _) = Rig::running(DeviceKind::Research, None, &[]);
        let dir = chrome_dir(&r);
        let top = dir.parent().unwrap().parent().unwrap();
        std::fs::create_dir_all(top.parent().unwrap()).unwrap();
        let elsewhere = r.h.tmp.path().join("elsewhere-top");
        let inner = elsewhere.join("app_chrome/Default");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::write(inner.join("TransportSecurity"), "{}").unwrap();
        std::os::unix::fs::symlink(&elsewhere, top).unwrap();
        let e = forget(&mut r).unwrap_err();
        assert!(e.next_step.contains("link"), "{e:?}");
        assert!(inner.join("TransportSecurity").exists());
    }

    #[test]
    fn forget_chrome_hsts_without_chrome_data_forgets_nothing() {
        let (mut r, _) = Rig::running(DeviceKind::Research, None, &[]);
        assert_eq!(
            forget(&mut r),
            Ok("Chrome had no HSTS list to forget.".into())
        );
    }

    /// A Remove HSTS switched on while a failed proxy-off still had its
    /// record (a revoked identity whose device couldn't be cleared) is not
    /// carried into the next time the proxy goes on.
    #[test]
    fn proxy_on_starts_with_remove_hsts_off() {
        let (mut r, a) = Rig::running(DeviceKind::Research, Some(&lab), &[]);
        let a = a.unwrap();
        let b = new_identity(&r.h, "Client");
        r.enable();
        assert_eq!(set(&mut r, true), (true, None));
        // The revoke turns the proxy off; clearing the device fails after a
        // held put, so the record goes only after the lock was let go.
        fail_global_deletes(&r.global, true);
        hold_global_puts(&r.global, true);
        r.h.send(Command::Certs(CertCommand::Revoke(a.id.clone())));
        eventually("the put to wait", || global_put_held(&r.global));
        assert_eq!(state(&mut r), (false, None));
        // Waits for the proxy's lock (first in line).
        r.send(ProxyCommand::SetStripHsts {
            device: r.id.clone(),
            on: true,
        });
        std::thread::sleep(Duration::from_millis(300));
        hold_global_puts(&r.global, false);
        let s = r.state_where(|s| !s.on);
        assert!(s.error.is_some(), "{s:?}");
        fail_global_deletes(&r.global, false);
        r.h.send(Command::Certs(CertCommand::AssignDevice {
            device: r.id.clone(),
            identity: Some(b.id.clone()),
        }));
        let (id, bid) = (r.id.clone(), b.id.clone());
        identities_where(&mut r.h, |l| {
            l.iter().any(|i| i.id == bid && i.devices.contains(&id))
        });
        r.enable();
        assert!(!r.h.handle().removes_hsts(&r.id));
    }

    #[test]
    fn forget_chrome_hsts_refused_on_play_store() {
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        let e = forget(&mut r).unwrap_err();
        assert_eq!(e.next_step, "Needs a Research device (root)");
        let cmds = r.shell_cmds();
        assert!(
            !cmds
                .iter()
                .any(|c| c.contains("force-stop") || c.contains("TransportSecurity")),
            "{cmds:#?}"
        );
    }
}

mod rules {
    use super::*;

    fn tag_rule() -> Rule {
        Rule {
            name: "Tag".into(),
            enabled: true,
            side: RuleSide::Request,
            target: RuleTarget::AddHeader,
            mode: MatchMode::Literal,
            find: String::new(),
            replace: "X-Rule: 1".into(),
            scope: String::new(),
        }
    }

    fn send(h: &Harness, c: RulesCommand) {
        h.send(Command::Rules(c));
    }

    /// The next `RulesState`: on, enabled count, error.
    fn rules_state(h: &mut Harness) -> (bool, usize, Option<UserError>) {
        match h.wait_for("a rules state", |e| matches!(e, Event::RulesState { .. })) {
            Event::RulesState { on, count, error } => (on, count, error),
            _ => unreachable!(),
        }
    }

    /// A plain-HTTP GET of `http://192.0.2.1<path>` through the listener
    /// on `port`, in the background (nothing answers there).
    fn request(port: u16, path: &str) -> std::thread::JoinHandle<()> {
        let url = format!("http://192.0.2.1{path}");
        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async {
                let _ = reqwest::Client::builder()
                    .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).unwrap())
                    .timeout(Duration::from_secs(3))
                    .build()
                    .unwrap()
                    .get(url)
                    .send()
                    .await;
            })
        })
    }

    /// The flow whose path is `path`, once there is one.
    fn flow(r: &Rig, path: &str) -> FlowSummary {
        let store = r.h.handle().flows().0;
        eventually("the flow", || {
            store
                .summaries_since(0, 100)
                .rows
                .iter()
                .any(|f| f.path == path)
        });
        let rows = store.summaries_since(0, 100).rows;
        rows.into_iter().find(|f| f.path == path).unwrap()
    }

    #[test]
    fn rules_are_off_at_every_start() {
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        send(&r.h, RulesCommand::SetRules(vec![tag_rule()]));
        assert_eq!(rules_state(&mut r.h), (false, 1, None));
        send(&r.h, RulesCommand::SetOn(true));
        assert_eq!(rules_state(&mut r.h), (true, 1, None));
        let port = r.enable();
        let _before = request(port, "/before");
        let store = r.h.handle().flows().0;
        eventually("the rule applied", || {
            store
                .summaries_since(0, 100)
                .rows
                .iter()
                .any(|f| f.path == "/before" && f.req_edit.rules)
        });
        r.h.quit(true);

        // The rules are saved; the switch isn't.
        assert_eq!(
            Settings::load(&r.h.paths.settings_file)
                .0
                .match_replace
                .rules,
            vec![tag_rule()]
        );
        r.h.seen.clear();
        r.seen_states = 0;
        r.h.start(r.h.options(RUN_FOREVER));
        r.h.send(Command::StartDevice {
            id: r.id.clone(),
            cold_boot: false,
            snapshot: None,
            capture: false,
        });
        let id = r.id.clone();
        r.h.wait_state(&id, |s| *s == RunState::Running);
        let port = r.enable();
        let _after = request(port, "/after");
        flow(&r, "/after");
        std::thread::sleep(Duration::from_millis(300));
        assert!(!flow(&r, "/after").req_edit.is_edited());
        assert!(
            !r.h.seen
                .iter()
                .any(|e| matches!(e, Event::RulesState { on: true, .. })),
            "{:#?}",
            r.h.seen
        );
        r.h.quit(true);
    }

    #[test]
    fn bad_rule_is_refused_with_index_and_reason() {
        let mut h = Harness::new();
        h.start(h.options(RUN_FOREVER));
        let bad = Rule {
            target: RuleTarget::HeaderLine,
            mode: MatchMode::Regex,
            find: "(unclosed".into(),
            ..tag_rule()
        };
        send(&h, RulesCommand::SetRules(vec![tag_rule(), bad]));
        let (on, count, error) = rules_state(&mut h);
        assert!(!on);
        assert_eq!(count, 0, "nothing was saved");
        let e = error.expect("refused");
        assert!(e.details.contains("Rule 2:"), "{e:?}");
        assert!(e.details.contains("isn't valid"), "{e:?}");
        assert!(
            Settings::load(&h.paths.settings_file)
                .0
                .match_replace
                .rules
                .is_empty()
        );
        // A scope the filter refuses, named with its token.
        let scoped = Rule {
            scope: "host:x status:abc".into(),
            ..tag_rule()
        };
        send(&h, RulesCommand::SetRules(vec![scoped]));
        let (_, _, error) = rules_state(&mut h);
        let e = error.expect("refused");
        assert!(e.details.contains("Rule 1:"), "{e:?}");
        assert!(e.details.contains("status:abc"), "{e:?}");
        h.quit(true);
    }

    #[test]
    fn settings_dialog_cannot_overwrite_rules() {
        let mut h = Harness::new();
        h.start(h.options(RUN_FOREVER));
        let file = h.paths.settings_file.clone();
        send(&h, RulesCommand::SetRules(vec![tag_rule()]));
        assert_eq!(rules_state(&mut h), (false, 1, None));
        assert_eq!(
            Settings::load(&file).0.match_replace.rules,
            vec![tag_rule()]
        );
        // The settings dialog doesn't know them: they stay.
        h.send(Command::UpdateSettings(Settings {
            adb_port: h.adb_port,
            channel: Channel::Beta,
            ..Settings::default()
        }));
        h.wait_for("settings", |e| {
            matches!(e, Event::Settings { settings, .. }
                if settings.channel == Channel::Beta
                    && settings.match_replace.rules == vec![tag_rule()])
        });
        assert_eq!(
            Settings::load(&file).0.match_replace.rules,
            vec![tag_rule()]
        );
        h.quit(true);
    }

    /// Saved rules are announced, so every window (and one opened later)
    /// lists what is saved; refused rules are not.
    #[test]
    fn saved_rules_are_announced() {
        let mut h = Harness::new();
        h.start(h.options(RUN_FOREVER));
        send(&h, RulesCommand::SetRules(vec![tag_rule()]));
        h.wait_for(
            "the saved rules",
            |e| matches!(e, Event::MatchReplaceSettings(s) if s.rules == vec![tag_rule()]),
        );
        assert_eq!(rules_state(&mut h), (false, 1, None));
        let bad = Rule {
            mode: MatchMode::Regex,
            target: RuleTarget::Body,
            find: "(a".into(),
            ..tag_rule()
        };
        send(&h, RulesCommand::SetRules(vec![bad]));
        let (_, _, error) = rules_state(&mut h);
        assert!(error.is_some());
        let announced = h
            .seen
            .iter()
            .filter(|e| matches!(e, Event::MatchReplaceSettings(_)))
            .count();
        assert_eq!(announced, 1, "refused rules are not announced");
        h.quit(true);
    }

    #[test]
    fn rules_tester_answers_with_its_token() {
        let mut h = Harness::new();
        h.start(h.options(RUN_FOREVER));
        send(
            &h,
            RulesCommand::Test {
                token: 42,
                rules: vec![tag_rule()],
                id: FlowId(12345),
                side: RuleSide::Request,
            },
        );
        let e = h.wait_for("the test", |e| matches!(e, Event::RuleTest { .. }));
        let Event::RuleTest { token, result } = e else {
            unreachable!()
        };
        assert_eq!(token, 42);
        assert!(result.unwrap_err().contains("no longer stored"));
        h.quit(true);
    }

    #[test]
    fn rules_switch_off_stops_rewriting() {
        let (mut r, _) = Rig::running(DeviceKind::PlayStore, None, &[]);
        send(&r.h, RulesCommand::SetRules(vec![tag_rule()]));
        rules_state(&mut r.h);
        send(&r.h, RulesCommand::SetOn(true));
        assert_eq!(rules_state(&mut r.h), (true, 1, None));
        send(&r.h, RulesCommand::SetOn(false));
        assert_eq!(rules_state(&mut r.h), (false, 1, None));
        let port = r.enable();
        let _c = request(port, "/off");
        flow(&r, "/off");
        std::thread::sleep(Duration::from_millis(300));
        assert!(!flow(&r, "/off").req_edit.is_edited());
    }
}
