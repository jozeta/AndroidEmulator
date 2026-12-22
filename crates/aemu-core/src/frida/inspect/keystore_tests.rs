use super::*;
use crate::frida::runs::{self, RunKind};
use aemu_frida::KEYSTORE_SCRIPT as KEYSTORE;
use aemu_platform::{AppPaths, ensure_private_dir};
use std::time::Duration;

const DEV: &str = "dev_1";
const PKG: &str = "com.example.app";

fn core_with_device() -> (tempfile::TempDir, SharedCore) {
    let dir = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_root(dir.path().join("data"));
    ensure_private_dir(&paths.tmp).unwrap();
    let (core, _events) = crate::test_core(paths);
    core.frida.devices().entry(DEV.to_owned()).or_default();
    (dir, core)
}

fn collector(watching: bool) -> KeystoreCollector {
    KeystoreCollector::new(PKG.into(), watching, Instant::now())
}

/// An AES key's entry as the script sends it.
fn aes(alias: &str) -> Value {
    json!({ "k": { "a": alias, "t": "secret", "at": [
        ["algorithm", "AES"], ["size", 256], ["purposes", 3],
        ["blockModes", ["GCM"]], ["encryptionPaddings", ["NoPadding"]],
        ["signaturePaddings", []], ["digests", []],
        ["userAuthRequired", false], ["authValiditySeconds", -1],
        ["authType", 2], ["securityLevel", 1], ["origin", 1],
        ["invalidatedByBiometricEnrollment", true],
        ["validityStart", null], ["validityOriginationEnd", 0],
        ["validityConsumptionEnd", null]
    ], "c": [] } })
}

fn summary() -> Value {
    json!({ "summary": { "aliases": 1, "over": 0, "failed": 0, "cut": 0, "unsent": 0,
        "timedOut": 0, "watch": false, "hooksFailed": 0, "sdk": 34 } })
}

#[test]
fn attributes_read_and_labelled() {
    let mut c = collector(false);
    c.payload(aes("my-aes"), 0);
    c.payload(
        json!({ "k": { "a": "my-ec", "t": "private", "at": [["algorithm", "EC"], ["size", 256]],
            "c": [["CN=me", "CN=me", 4_102_444_800_000_i64]] } }),
        0,
    );
    c.payload(summary(), 0);
    let r = c.snapshot(Some(&Ending::Done));
    assert!(r.partial.is_empty(), "{:?}", r.partial);
    assert!(r.listed && !r.watching);
    assert_eq!(r.entries.len(), 2);
    let aes = &r.entries[0];
    assert_eq!(
        (aes.alias.as_str(), aes.kind.as_str()),
        ("my-aes", "Secret key")
    );
    let get = |label: &str| {
        aes.attrs
            .iter()
            .find(|(l, _)| l == label)
            .map(|(_, v)| v.as_str())
    };
    assert_eq!(get("Algorithm"), Some("AES"));
    assert_eq!(get("Size"), Some("256 bits"));
    assert_eq!(get("Purposes"), Some("encrypt, decrypt"));
    assert_eq!(get("Block modes"), Some("GCM"));
    assert_eq!(get("Signature paddings"), Some("none"));
    assert_eq!(get("Authentication valid for"), Some("every use"));
    assert_eq!(get("Authentication types"), Some("strong biometric"));
    assert_eq!(get("Security level"), Some("trusted environment (TEE)"));
    assert_eq!(get("Origin"), Some("generated"));
    assert_eq!(get("Invalidated by biometric enrollment"), Some("yes"));
    assert_eq!(get("Valid from"), Some("not limited"));
    assert_eq!(
        get("Valid for encrypting and signing until"),
        Some("1970-01-01 00:00 UTC")
    );
    // The shown order is ours, whatever order the parts came in.
    assert_eq!(aes.attrs.first().unwrap().0, "Algorithm");
    let ec = &r.entries[1];
    assert_eq!(ec.kind, "Private key");
    assert_eq!(ec.chain.len(), 1);
    assert_eq!(ec.chain[0].subject, "CN=me");
    assert_eq!(ec.chain[0].not_after, "2100-01-01 00:00 UTC");
}

#[test]
fn an_alias_spread_over_parts_is_one_entry() {
    let mut c = collector(false);
    c.payload(
        json!({ "k": { "a": "k1", "t": "private", "at": [["algorithm", "RSA"]], "c": [] } }),
        0,
    );
    c.payload(
        json!({ "k": { "a": "k1", "t": "private", "at": [["size", 2048]],
            "c": [["CN=a", "CN=b", 0]] } }),
        0,
    );
    // A part that says another type for the alias is unreadable.
    c.payload(
        json!({ "k": { "a": "k1", "t": "secret", "at": [], "c": [] } }),
        0,
    );
    c.payload(summary(), 0);
    let r = c.snapshot(Some(&Ending::Done));
    assert_eq!(r.entries.len(), 1);
    assert_eq!(r.entries[0].attrs.len(), 2);
    assert_eq!(r.entries[0].chain.len(), 1);
    assert_eq!(
        r.partial,
        vec!["Partial: 1 part of the results couldn't be read.".to_owned()]
    );
}

#[test]
fn aliases_capped_at_500() {
    assert_eq!(MAX_ALIASES, 500);
    let mut c = collector(false);
    for i in 0..(MAX_ALIASES + 3) {
        c.payload(aes(&format!("k{i:04}")), 0);
    }
    c.payload(summary(), 0);
    let r = c.snapshot(Some(&Ending::Done));
    assert_eq!(r.entries.len(), MAX_ALIASES);
    assert!(
        r.partial
            .contains(&"Partial: 3 aliases past 500 weren't read.".to_owned()),
        "{:?}",
        r.partial
    );
    // The script's own count of aliases it left out is said too.
    let mut c = collector(false);
    c.payload(json!({ "summary": { "over": 12 } }), 0);
    let r = c.snapshot(Some(&Ending::Done));
    assert!(
        r.partial
            .contains(&"Partial: 12 aliases past 500 weren't read.".to_owned()),
        "{:?}",
        r.partial
    );
    // The script is told the same cap.
    assert!(config_for(false).contains("\"maxAliases\":500"));
    assert!(KEYSTORE.source.contains("const MAX_ALIASES = 500;"));
}

#[test]
fn key_use_names_alias_or_unknown() {
    let mut c = collector(true);
    c.payload(
        json!({ "use": { "op": "encrypt", "tf": "AES/GCM/NoPadding", "a": "my-aes" } }),
        1_000,
    );
    c.payload(
        json!({ "use": { "op": "sign", "tf": "SHA256withECDSA", "a": null } }),
        2_000,
    );
    let r = c.snapshot(None);
    assert_eq!(r.uses.len(), 2);
    assert_eq!(
        (
            r.uses[0].op.as_str(),
            r.uses[0].transformation.as_str(),
            r.uses[0].alias.as_str(),
            r.uses[0].at_ms
        ),
        ("encrypt", "AES/GCM/NoPadding", "my-aes", 1_000)
    );
    assert_eq!(r.uses[1].alias, UNKNOWN_ALIAS);
    assert_eq!(UNKNOWN_ALIAS, "unknown alias");
    // An operation we don't know, or data where none may be, is refused.
    c.payload(
        json!({ "use": { "op": "doFinal", "tf": "AES", "a": null } }),
        3_000,
    );
    c.payload(
        json!({ "use": { "op": "encrypt", "tf": 5, "a": null } }),
        3_000,
    );
    let r = c.snapshot(None);
    assert_eq!(r.uses.len(), 2);
    assert!(
        r.partial
            .contains(&"Partial: 2 parts of the results couldn't be read.".to_owned())
    );
    // A read that doesn't watch keeps no use.
    let mut c = collector(false);
    c.payload(
        json!({ "use": { "op": "encrypt", "tf": "AES", "a": "x" } }),
        0,
    );
    assert!(c.snapshot(None).uses.is_empty());
    // Past the cap the oldest go, and that is said.
    let mut c = collector(true);
    for i in 0..(MAX_KEY_USES + 5) {
        c.payload(
            json!({ "use": { "op": "mac", "tf": "HmacSHA256", "a": format!("k{i}") } }),
            i as i64,
        );
    }
    let r = c.snapshot(None);
    assert_eq!(r.uses.len(), MAX_KEY_USES);
    assert_eq!(r.uses[0].alias, "k5");
    assert!(
        r.partial
            .iter()
            .any(|p| p.contains("older uses removed: 5"))
    );
    // Uses the script didn't send are counted.
    c.payload(json!({ "usesDropped": 7 }), 0);
    assert!(
        c.snapshot(None)
            .partial
            .contains(&"Partial: 7 key uses over 40 a second weren't shown.".to_owned())
    );
}

#[test]
fn watch_listing_kept_at_a_flush_or_late() {
    let start = Instant::now();
    let mut c = KeystoreCollector::new(PKG.into(), true, start);
    // Nothing new: nothing to store.
    assert!(c.take_update(start).is_none());
    c.payload(aes("a"), 0);
    c.payload(summary(), 0);
    let r = c.take_update(start).expect("the listing");
    assert!(r.listed && r.watching && r.partial.is_empty());
    assert!(c.take_update(start).is_none());
    // A watch whose listing never came is said once its time passed.
    let mut c = KeystoreCollector::new(PKG.into(), true, start);
    assert!(c.take_update(start + Duration::from_secs(5)).is_none());
    let r = c
        .take_update(start + KEYSTORE_LIMIT + Duration::from_millis(1))
        .expect("late");
    assert!(r.listed);
    assert_eq!(
        r.partial,
        vec!["Partial: the listing didn't finish within 30 s.".to_owned()]
    );
    // A read stores only at its end.
    let mut c = collector(false);
    c.payload(summary(), 0);
    assert!(c.take_update(start + KEYSTORE_LIMIT * 2).is_none());
}

#[test]
fn endings_say_why_and_limits_per_mode() {
    // A read that hit its limit is Partial.
    let mut c = collector(false);
    c.timed_out();
    let r = c.snapshot(Some(&Ending::TimedOut));
    assert_eq!(
        r.partial,
        vec!["Partial: the read reached its time limit (30 s) before it finished.".to_owned()]
    );
    // A watch that ran to its limit after its listing is not.
    let mut c = collector(true);
    c.payload(summary(), 0);
    let r = c.snapshot(Some(&Ending::TimedOut));
    assert!(r.partial.is_empty(), "{:?}", r.partial);
    assert_eq!(
        r.notes,
        vec!["Watching stopped at its time limit (30 min).".to_owned()]
    );
    // A failed attach or spawn says why, never an empty listing.
    let c = collector(false);
    let r = c.snapshot(Some(&Ending::NotStarted(
        "Frida couldn't start: \u{1b}[31mno such process".into(),
    )));
    let why = r.not_started.expect("not started");
    assert!(why.ends_with("no such process") && !why.contains('\u{1b}'));
    assert!(r.entries.is_empty() && r.partial.is_empty());
    // The mode's limit.
    let n = RunNonce::new_random().unwrap();
    let m = InspectMode::keystore(n.clone(), collector(false));
    assert_eq!(m.limit(), Some(KEYSTORE_LIMIT));
    let m = InspectMode::keystore(n, collector(true));
    assert_eq!(m.limit(), Some(KEYSTORE_WATCH_LIMIT));
}

#[test]
fn copy_as_markdown_plain() {
    let entries = vec![KeyEntry {
        alias: "a|b*<script>`x`".into(),
        kind: "Secret key".into(),
        attrs: vec![("Algorithm".into(), "AES [x](http://e)".into())],
        chain: vec![CertSummary {
            subject: "CN=_me_".into(),
            issuer: "CN=#ca".into(),
            not_after: "2100-01-01 00:00 UTC".into(),
        }],
    }];
    let md = keys_markdown(&entries);
    assert!(md.starts_with("## Android Keystore entries\n"));
    assert!(md.contains("### a\\|b\\*\\<script\\>\\`x\\`\n"), "{md}");
    assert!(md.contains("- Type: Secret key\n"));
    assert!(
        md.contains("- Algorithm: AES \\[x\\]\\(http\\://e\\)\n"),
        "{md}"
    );
    assert!(
        md.contains(
            "subject CN\\=\\_me\\_; issuer CN\\=\\#ca; not after 2100\\-01\\-01 00\\:00 UTC"
        ),
        "{md}"
    );
    // Nothing of the app's text keeps a meaning: no raw tag or link.
    assert!(!md.contains("<script>") && !md.contains("](http"));
    // A control character can't start a line of its own.
    let e = vec![KeyEntry {
        alias: "a\n# b".into(),
        kind: "Unknown".into(),
        attrs: vec![],
        chain: vec![],
    }];
    assert!(!keys_markdown(&e).contains("\n# b"));
    assert!(keys_markdown(&[]).contains("No entries."));
}

#[test]
fn keystore_read_debug_shows_lengths_only() {
    let mut c = collector(true);
    c.payload(aes("hunter2-alias"), 0);
    c.payload(
        json!({ "use": { "op": "encrypt", "tf": "AES/GCM/NoPadding", "a": "hunter2-alias" } }),
        0,
    );
    let r = c.snapshot(None);
    for shown in [
        format!("{r:?}"),
        format!("{:?}", r.entries),
        format!("{:?}", r.uses),
    ] {
        assert!(
            !shown.contains("hunter2") && !shown.contains("AES"),
            "{shown}"
        );
    }
    let u = InspectUpdate::Keystore {
        entries: 1,
        uses: 1,
        partial: false,
    };
    assert!(format!("{u:?}").contains("Keystore"));
    let cmd = crate::FridaCommand::ReadKeystore {
        device: DEV.into(),
        package: PKG.into(),
        watch_use: true,
    };
    assert!(format!("{cmd:?}").contains("ReadKeystore"));
}

#[test]
fn consent_names_the_app_and_the_watch() {
    let read = crate::frida::consent_text(
        &RunKind::Inspect(Inspect::Keystore),
        PKG,
        &crate::frida::ConsentFacts::default(),
    );
    assert_eq!(
        read,
        "Read the Android Keystore entries of `com.example.app` as root? Key attributes are \
         shown on screen and kept in memory only; key material is never read. If the app \
         isn't running, it is started."
    );
    let watch = crate::frida::consent_text(
        &RunKind::Inspect(Inspect::Keystore),
        PKG,
        &crate::frida::ConsentFacts {
            watch_use: true,
            ..Default::default()
        },
    );
    assert!(watch.starts_with(&read), "{watch}");
    assert!(
        watch.ends_with(
            " It then keeps watching which keys the app uses until you stop it or 30 min pass."
        ),
        "{watch}"
    );
}

/// The top-level test module's start (as T14's scan, pre-flight #6 as
/// amended in its fix round).
const TEST_MODULE: &str = "\n#[cfg(test)]\nmod tests {";

fn before_test_module(text: &str) -> Option<&str> {
    text.find(TEST_MODULE).and_then(|at| text.get(..at))
}

#[test]
fn not_in_mcp_source_scan() {
    // Keystore results are memory only (§10) and not an MCP tool (D11.4):
    // no persisted type and no MCP source names them; `mcp_tools.rs` must
    // exist and is scanned.
    let core_src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = vec![
        core_src.join("ui_state.rs"),
        core_src.join("traces.rs"),
        core_src.join("../../aemu-proxy/src/session.rs"),
    ];
    let mut ws: Vec<_> = std::fs::read_dir(core_src.join("workspace"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "rs"))
        .collect();
    ws.sort();
    assert!(ws.len() >= 8, "{ws:?}");
    files.extend(ws);
    let mcp = core_src.join("mcp_tools.rs");
    assert!(mcp.exists(), "{} is missing", mcp.display());
    files.push(mcp);
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        let scanned = before_test_module(&text)
            .unwrap_or_else(|| panic!("{} has no test module to cut at", file.display()));
        assert!(scanned.len() > 1000, "{} is too short", file.display());
        for banned in [
            "KeyEntry",
            "KeyUse",
            "KeystoreRead",
            "CertSummary",
            "keys_markdown",
            "ReadKeystore",
            "Inspect::Keystore",
        ] {
            assert!(
                !scanned.contains(banned),
                "{} names {banned}",
                file.display()
            );
        }
    }
    // Our own module never logs an entry or a use.
    let own = include_str!("keystore.rs");
    let own = before_test_module(own).unwrap_or(own);
    assert!(!own.contains("tracing::"), "keystore.rs logs");
}

/// A mutation generator (seeded).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n.max(1) as u64)).unwrap_or(0)
    }
}

#[test]
fn keystore_payload_mutations_never_panic() {
    let seeds = [
        aes("my-aes").to_string(),
        json!({ "k": { "a": "é\u{202e}\u{0}", "t": "private",
            "at": [["validityStart", 9_223_372_036_854_775_807_i64], ["size", -5]],
            "c": [["", "", -62_135_596_800_001_i64]] } })
        .to_string(),
        json!({ "use": { "op": "verify", "tf": "SHA256withRSA", "a": "k" } }).to_string(),
        summary().to_string(),
        r#"{"usesDropped":18446744073709551615}"#.to_owned(),
    ];
    let bytes: &[u8] = b"{}[]\":,0-9aknt\\\x00\xff\xc3";
    let mut rng = Rng(0x5eed_1919);
    for watching in [false, true] {
        let mut c = collector(watching);
        for round in 0..3000 {
            let seed = &seeds[rng.below(seeds.len())];
            let mut b = seed.clone().into_bytes();
            match round % 3 {
                // Truncation.
                0 => b.truncate(rng.below(b.len() + 1)),
                // Byte flips.
                1 => {
                    for _ in 0..=rng.below(4) {
                        let at = rng.below(b.len());
                        if let Some(x) = b.get_mut(at) {
                            *x = bytes[rng.below(bytes.len())];
                        }
                    }
                }
                // Random bytes.
                _ => {
                    b = (0..rng.below(64)).map(|_| rng.next() as u8).collect();
                }
            }
            let line = String::from_utf8_lossy(&b);
            if let Ok(v) = serde_json::from_str::<Value>(&line) {
                c.payload(v, rng.next() as i64);
            }
        }
        for ending in [
            None,
            Some(Ending::Done),
            Some(Ending::Early),
            Some(Ending::TimedOut),
        ] {
            let r = c.snapshot(ending.as_ref());
            assert!(r.entries.len() <= MAX_ALIASES);
            assert!(r.uses.len() <= MAX_KEY_USES);
            for e in &r.entries {
                assert!(e.alias.chars().count() <= ALIAS_CHARS);
                assert!(e.attrs.len() <= MAX_ATTRS && e.chain.len() <= MAX_CHAIN);
                for (_, v) in &e.attrs {
                    assert_eq!(aemu_adb::sanitize_line(v, false), *v);
                }
                assert_eq!(aemu_adb::sanitize_line(&e.alias, false), e.alias);
            }
            for u in &r.uses {
                assert!(OPS.contains(&u.op.as_str()));
                assert_eq!(
                    aemu_adb::sanitize_line(&u.transformation, false),
                    u.transformation
                );
            }
        }
    }
}

/// A Target on a fake adb running `body`.
#[cfg(unix)]
fn fake_target(dir: &std::path::Path, body: &str) -> (crate::tools::Target, std::path::PathBuf) {
    let (bin, log) = aemu_testkit::scripts::fake_adb(dir, body);
    (
        crate::tools::Target {
            adb: aemu_adb::Adb::new(bin, 5137, vec![]),
            serial: "emulator-5554".into(),
            kind: aemu_avd::DeviceKind::Research,
            root: true,
            generation: 0,
            progress: Default::default(),
        },
        log,
    )
}

/// `pidof` answers `pidof`; the process detail script answers `cmdline`
/// with uid 10123, which the device lists for `listed`; `pm path` lists
/// the app when `installed`.
fn device_body(pidof: Option<&str>, cmdline: &str, listed: &str, installed: bool) -> String {
    let pidof = match pidof {
        Some(p) => format!("echo {p}; exit 0"),
        None => "exit 1".to_owned(),
    };
    let pm = if installed {
        "echo package:/data/app/x/base.apk; exit 0"
    } else {
        "exit 0"
    };
    format!(
        r#"case "$_match" in
*pidof*) {pidof};;
*pm*path*) {pm};;
esac
for a in "$@"; do m="$a"; done
printf 'x\n%scmdline\n{cmdline}\n%sstatus\nUid:\t10123\t10123\t10123\t10123\nPPid:\t1\n%sparent\nzygote64\n%sfdacc\ndenied\n%sfdtotal\n0\n%sfd\n\n%suidpk\npackage:{listed} uid:10123\n%stcp\n\n%stcp6\n\n%sudp\n\n%sudp6\n\n%send\n' "$m" "$m" "$m" "$m" "$m" "$m" "$m" "$m" "$m" "$m" "$m" "$m"
"#
    )
}

#[cfg(unix)]
#[tokio::test]
async fn spawn_if_not_running() {
    // Not running, installed: spawned (D11.1).
    let dir = tempfile::tempdir().unwrap();
    let (t, log) = fake_target(dir.path(), &device_body(None, "", PKG, true));
    assert_eq!(
        keystore_target(&t, PKG).await.unwrap(),
        KeystoreTarget::Spawn
    );
    let argv = std::fs::read_to_string(&log).unwrap();
    assert!(argv.contains("pidof") && argv.contains("path"), "{argv}");
    // Not running and not installed: refused.
    let dir = tempfile::tempdir().unwrap();
    let (t, _) = fake_target(dir.path(), &device_body(None, "", PKG, false));
    let e = keystore_target(&t, PKG).await.unwrap_err();
    assert_eq!(e.title, "That app isn't installed");
    // Running: its one process, once the device confirmed it.
    let dir = tempfile::tempdir().unwrap();
    let (t, log) = fake_target(dir.path(), &device_body(Some("4242"), PKG, PKG, true));
    assert_eq!(
        keystore_target(&t, PKG).await.unwrap(),
        KeystoreTarget::Attach(4242)
    );
    let argv = std::fs::read_to_string(&log).unwrap();
    assert!(argv.contains("4242") && !argv.contains("path"), "{argv}");
    // The pid now runs another process, or another app's: refused.
    for (cmdline, listed) in [("com.other", PKG), (PKG, "com.other")] {
        let dir = tempfile::tempdir().unwrap();
        let (t, _) = fake_target(
            dir.path(),
            &device_body(Some("4242"), cmdline, listed, true),
        );
        let e = keystore_target(&t, PKG).await.unwrap_err();
        assert_eq!(e.title, "The app's process changed", "{cmdline} {listed}");
    }
    // Several processes of the name: refused (an attach takes one).
    let dir = tempfile::tempdir().unwrap();
    let (t, _) = fake_target(dir.path(), &device_body(Some("4242 4343"), PKG, PKG, true));
    let e = keystore_target(&t, PKG).await.unwrap_err();
    assert_eq!(
        e.title,
        "The app runs in more than one process of that name"
    );
}

#[tokio::test]
async fn spawn_refused_beside_a_starting_run_of_the_app() {
    let (_dir, core) = core_with_device();
    let (_run, _rx, _) = runs::reserve(
        &core,
        DEV,
        PKG,
        RunKind::Trace(vec![aemu_frida::Preset::Crypto]),
        false,
    )
    .unwrap();
    let keystore = || RunKind::Inspect(Inspect::Keystore);
    let Err(e) = runs::reserve_spawn(&core, DEV, PKG, keystore()) else {
        panic!("a spawn beside a starting run of the app was reserved")
    };
    assert_eq!(e.title, "Another Frida run of this app is starting");
    assert!(runs::reserve_spawn(&core, DEV, "com.other", keystore()).is_ok());
}

#[tokio::test]
async fn results_kept_per_run_and_dropped_with_it() {
    let (_dir, core) = core_with_device();
    let stored = |core: &SharedCore| {
        core.frida.devices().entry(DEV.to_owned()).or_default();
        let (run, _rx, _) =
            runs::reserve(core, DEV, PKG, RunKind::Inspect(Inspect::Keystore), false).unwrap();
        let mut c = collector(false);
        c.payload(aes("a"), 0);
        c.payload(summary(), 0);
        let u = store_result(core, DEV, run, c.snapshot(Some(&Ending::Done))).unwrap();
        assert_eq!(
            u,
            InspectUpdate::Keystore {
                entries: 1,
                uses: 0,
                partial: false
            }
        );
        run
    };
    let run = stored(&core);
    assert_eq!(keystore(&core, DEV, run).unwrap().entries.len(), 1);
    assert!(keystore(&core, "dev_2", run).is_none());
    // A run that isn't listed keeps nothing.
    assert!(
        store_result(
            &core,
            DEV,
            RunId(run.0 + 99),
            collector(false).snapshot(None)
        )
        .is_none()
    );
    crate::frida::off_bounded(&core, DEV).await;
    assert!(keystore(&core, DEV, run).is_none(), "kept after stop");
    let run = stored(&core);
    crate::frida::device_gone(&core, DEV);
    assert!(keystore(&core, DEV, run).is_none());
    let run = stored(&core);
    crate::frida::quit(&core).await;
    assert!(keystore(&core, DEV, run).is_none());
    // An ended run keeps its result until it leaves the run list.
    let (_dir, core) = core_with_device();
    let first = stored(&core);
    runs::finish(&core, DEV, first, "Done".into()).await;
    assert!(keystore(&core, DEV, first).is_some());
    for _ in 0..runs::MAX_ENDED_KEPT {
        let r = stored(&core);
        runs::finish(&core, DEV, r, "Done".into()).await;
    }
    assert!(keystore(&core, DEV, first).is_none(), "kept after leaving");
    // The window's close drops it.
    let run = stored(&core);
    crate::frida::window_closed(&core, DEV);
    for _ in 0..100 {
        if keystore(&core, DEV, run).is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(keystore(&core, DEV, run).is_none(), "kept after close");
}

/// The script's `ready` line for `nonce`, as Frida prints it.
fn ready_line(nonce: &RunNonce) -> String {
    format!(
        r#"{{"type":"send","payload":{{"aemu":1,"kind":"ready","nonce":"{}"}}}}"#,
        nonce.expose()
    )
}

#[cfg(unix)]
#[tokio::test]
async fn read_without_done_ends_at_host_limit_partial() {
    let (dir, core) = core_with_device();
    let nonce = RunNonce::new_random().unwrap();
    let (t, log) = fake_target(
        dir.path(),
        &format!(
            r#"case "$_match" in *hang*) echo '{}'; sleep 30;; esac; exit 0"#,
            ready_line(&nonce)
        ),
    );
    let (run, stop_rx, _) =
        runs::reserve(&core, DEV, PKG, RunKind::Inspect(Inspect::Keystore), false).unwrap();
    let mode =
        InspectMode::keystore(nonce, collector(false)).with_limit(Duration::from_millis(300));
    let stream = t
        .adb
        .shell_lines(&t.serial, &["hang"], false)
        .await
        .unwrap();
    let started = std::time::Instant::now();
    runs::run_task(
        core.clone(),
        DEV.to_owned(),
        run,
        t,
        stream,
        stop_rx,
        false,
        runs::Pump::inspect(mode),
    )
    .await;
    assert!(started.elapsed() < Duration::from_secs(20));
    let r = keystore(&core, DEV, run).expect("what came is kept");
    assert!(
        r.partial.iter().any(|p| p.contains("time limit")),
        "{:?}",
        r.partial
    );
    let argv = std::fs::read_to_string(&log).unwrap();
    assert!(argv.contains(&run.0.to_string()), "{argv}");
}

#[cfg(unix)]
#[tokio::test]
async fn failed_attach_keeps_its_reason() {
    let (dir, core) = core_with_device();
    let (t, _log) = fake_target(
        dir.path(),
        r#"case "$_match" in *attach*) echo 'Failed to attach: unable to access process with pid 4242'; exit 1;; esac; exit 0"#,
    );
    let (run, stop_rx, _) =
        runs::reserve(&core, DEV, PKG, RunKind::Inspect(Inspect::Keystore), false).unwrap();
    let nonce = RunNonce::new_random().unwrap();
    let mode = InspectMode::keystore(nonce, collector(true));
    let stream = t
        .adb
        .shell_lines(&t.serial, &["attach"], false)
        .await
        .unwrap();
    runs::run_task(
        core.clone(),
        DEV.to_owned(),
        run,
        t,
        stream,
        stop_rx,
        false,
        runs::Pump::inspect(mode),
    )
    .await;
    let r = keystore(&core, DEV, run).expect("the failure is kept");
    let why = r.not_started.expect("not started");
    assert!(why.contains("unable to access process"), "{why}");
}

/// One payload line of a keystore run, as Frida prints it.
fn payload_line(nonce: &RunNonce, data: &str) -> String {
    format!(
        r#"{{"type":"send","payload":{{"aemu":1,"kind":"payload","data":{data},"nonce":"{}"}}}}"#,
        nonce.expose()
    )
}

#[cfg(unix)]
#[tokio::test]
async fn unreadable_line_is_lost_and_partial() {
    // Fix round 1: an alias with a lone surrogate still arrives (as
    // U+FFFD), and a line of ours that still can't be read counts as lost
    // and makes the read Partial.
    let (dir, core) = core_with_device();
    let nonce = RunNonce::new_random().unwrap();
    let lone = payload_line(
        &nonce,
        r#"{"k":{"a":"key\ud800","t":"certificate","at":[],"c":[]}}"#,
    );
    let broken = payload_line(&nonce, r#"{"k":{"a":"gone","t":"secret","at":[]"#);
    let summary = payload_line(
        &nonce,
        r#"{"summary":{"aliases":2,"over":0,"failed":0,"cut":0,"unsent":0,"timedOut":0,"watch":false,"hooksFailed":0,"sdk":34}}"#,
    );
    let done = format!(
        r#"{{"type":"send","payload":{{"aemu":1,"kind":"done","nonce":"{}"}}}}"#,
        nonce.expose()
    );
    let (t, _log) = fake_target(
        dir.path(),
        &format!(
            "case \"$_match\" in *lines*) printf '%s\\n' '{}' '{}' '{}' '{}' '{}';; esac; exit 0",
            ready_line(&nonce),
            lone,
            broken,
            summary,
            done
        ),
    );
    let (run, stop_rx, _) =
        runs::reserve(&core, DEV, PKG, RunKind::Inspect(Inspect::Keystore), false).unwrap();
    let mode = InspectMode::keystore(nonce, collector(false));
    let stream = t
        .adb
        .shell_lines(&t.serial, &["lines"], false)
        .await
        .unwrap();
    runs::run_task(
        core.clone(),
        DEV.to_owned(),
        run,
        t,
        stream,
        stop_rx,
        false,
        runs::Pump::inspect(mode),
    )
    .await;
    let r = keystore(&core, DEV, run).expect("kept");
    assert!(
        r.entries.iter().any(|e| e.alias == "key\u{FFFD}"),
        "{:?}",
        r.entries
            .iter()
            .map(|e| e.alias.clone())
            .collect::<Vec<_>>()
    );
    assert!(
        r.partial.iter().any(|p| p.contains("didn't arrive")),
        "{:?}",
        r.partial
    );
}
