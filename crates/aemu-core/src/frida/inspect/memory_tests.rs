use super::*;
use crate::frida::runs::{self, RunKind};
use aemu_frida::MEMORY_SCRIPT as MEMORY;
use aemu_platform::{AppPaths, ensure_private_dir};
use serde_json::json;

const DEV: &str = "dev_1";
const PKG: &str = "com.example.app";
const PROC: &str = "com.example.app:remote";

fn core_with_device() -> (tempfile::TempDir, SharedCore) {
    let dir = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_root(dir.path().join("data"));
    ensure_private_dir(&paths.tmp).unwrap();
    let (core, _events) = crate::test_core(paths);
    core.frida.devices().entry(DEV.to_owned()).or_default();
    (dir, core)
}

fn ps(user: &str) -> ProcessInfo {
    ProcessInfo {
        pid: 4242,
        ppid: 1,
        user: user.into(),
        state: "S".into(),
        name: PROC.into(),
        rss_kb: None,
        cpu_tenths: None,
    }
}

fn text(t: &str) -> MemPattern {
    MemPattern::Text {
        text: t.into(),
        utf16le: true,
    }
}

fn collector(pattern: &MemPattern) -> MemCollector {
    MemCollector::new(PROC.into(), 4242, pattern).unwrap()
}

/// One hit as the script sends it: at 0x7f00001000, with `before` bytes
/// before it and `x` (hex) as the whole excerpt.
fn hit_json(at: u64, x: &str, before: u64) -> Value {
    json!({ "a": format!("{at:x}"), "m": "libapp.so", "o": "1000", "p": "rw-p", "x": x, "at": before, "k": 0 })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn app_process_rule() {
    assert_eq!(uid_of_user("u0_a123"), Some(10_123));
    assert_eq!(uid_of_user("u10_i5"), Some(99_005));
    assert_eq!(uid_of_user("system"), None);
    assert_eq!(uid_of_user("1000"), Some(1000));
    // Odd forms are not apps.
    for odd in [
        "",
        "u0_a",
        "u_a1",
        "ua_a1",
        "u0_x1",
        "u0_a1x",
        "+1",
        "u0_a99999999999",
        "root",
    ] {
        assert_eq!(uid_of_user(odd), None, "{odd}");
    }
    assert!(is_app_process(&ps("u0_a123")));
    assert!(is_app_process(&ps("u10_i5")));
    assert!(is_app_process(&ps("10123")));
    assert!(!is_app_process(&ps("1000")));
    assert!(!is_app_process(&ps("system")));
    assert!(!is_app_process(&ps("root")));
}

#[test]
fn regex_runs_on_host_only_with_prefix_at_least_3_bytes() {
    assert!(MemPattern::text_then_regex("FL", "FLAG\\{.*\\}").is_err());
    // Three bytes, not three characters: one two-byte character and one
    // more byte is enough.
    assert!(MemPattern::text_then_regex("éa", "x").is_ok());
    // memory.js's own text, not the bundle (pre-flight #26); the config
    // holds the prefix only.
    assert!(!MEMORY.source.contains("RegExp"));
    let config = config_for(&MemPattern::text_then_regex("FLA", "FLAG\\{[^}]+\\}").unwrap());
    assert!(!config.contains("[^}]+"));
    let v: Value = serde_json::from_str(&config).unwrap();
    assert_eq!(v, json!({ "patterns": ["46 4c 41"] }));
    // Text: UTF-8, and its UTF-16LE form unless unticked.
    let v: Value = serde_json::from_str(&config_for(&text("Ab"))).unwrap();
    assert_eq!(v, json!({ "patterns": ["41 62", "41 00 62 00"] }));
    let only = MemPattern::Text {
        text: "Ab".into(),
        utf16le: false,
    };
    let v: Value = serde_json::from_str(&config_for(&only)).unwrap();
    assert_eq!(v, json!({ "patterns": ["41 62"] }));
    // Hex keeps its wildcards.
    let h = MemPattern::Hex(HexNeedle::Bytes(vec![Some(0xde), None, Some(0x0f)]));
    let v: Value = serde_json::from_str(&config_for(&h)).unwrap();
    assert_eq!(v, json!({ "patterns": ["de ?? 0f"] }));
    // The host keeps a hit only where the regex matches from its start.
    let p = MemPattern::text_then_regex("FLA", "FLAG\\{[^}]+\\}").unwrap();
    let mut c = collector(&p);
    let mut before = vec![b'.'; 4];
    before.extend_from_slice(b"FLAG{yes} tail");
    let mut other = vec![b'.'; 4];
    other.extend_from_slice(b"FLAT FLAG{later}");
    c.payload(json!({ "hits": [
        hit_json(0x7f00001000, &hex(&before), 4),
        hit_json(0x7f00002000, &hex(&other), 4),
    ] }));
    c.payload(json!({ "summary": {} }));
    let r = c.finish(Ending::Done);
    assert_eq!(r.hits.len(), 1);
    assert_eq!(r.hits[0].address, 0x7f00001000);
    assert!(r.partial.is_empty(), "{:?}", r.partial);
    assert!(r.notes.iter().any(|n| n.contains("1 hit")), "{:?}", r.notes);
}

#[test]
fn regex_size_limit_1_mib() {
    assert_eq!(REGEX_SIZE_LIMIT, 1 << 20);
    // A regex whose program is far over 1 MiB is refused, not built.
    let Err(why) = MemPattern::text_then_regex("abc", "(?:a{1000}){1000}") else {
        panic!("a huge regex was accepted")
    };
    assert_eq!(why, "This regex is too complex");
    assert_eq!(
        MemPattern::text_then_regex("abc", "(").err(),
        Some("This regex isn't valid")
    );
    let long = "a".repeat(MAX_REGEX_BYTES + 1);
    assert!(MemPattern::text_then_regex("abc", &long).is_err());
    assert!(MemPattern::text_then_regex("abc", "abc[0-9]+").is_ok());
    // A pattern built by hand is checked as strictly.
    let hand = MemPattern::TextThenRegex {
        prefix: "abc".into(),
        regex: "(?:a{1000}){1000}".into(),
    };
    assert_eq!(hand.problem(), Some("This regex is too complex"));
}

#[test]
fn pattern_rules() {
    assert_eq!(text("").problem(), Some("Type something to search for"));
    assert!(
        text(&"a".repeat(129)).problem().is_some(),
        "UTF-16 over 256 bytes"
    );
    assert!(
        MemPattern::Text {
            text: "a".repeat(256),
            utf16le: false
        }
        .problem()
        .is_none()
    );
    // Hex: no wildcard first or last, at least one byte, at most 256.
    for bad in [
        vec![],
        vec![None, Some(1)],
        vec![Some(1), None],
        vec![Some(0); 257],
    ] {
        assert!(
            MemPattern::Hex(HexNeedle::Bytes(bad.clone()))
                .problem()
                .is_some(),
            "{bad:?}"
        );
    }
    assert!(
        MemPattern::Hex(HexNeedle::Utf8("x".into()))
            .problem()
            .is_some()
    );
    assert!(
        MemPattern::Hex(HexNeedle::Bytes(vec![Some(1), None, Some(2)]))
            .problem()
            .is_none()
    );
    // Debug shows lengths only.
    let d = format!("{:?}", text("hunter2-secret"));
    assert!(!d.contains("hunter2"), "{d}");
    let d = format!(
        "{:?}",
        MemPattern::text_then_regex("hunter2", "hunter2.*").unwrap()
    );
    assert!(!d.contains("hunter2"), "{d}");
}

#[test]
fn caps_in_script() {
    let js = MEMORY.source;
    assert_eq!(MEM_RANGE_MAX, 512 << 20);
    assert_eq!(MEM_TOTAL_MAX, 4 << 30);
    assert_eq!(MEM_HITS_MAX, 1_000);
    assert_eq!(MEM_LIMIT, Duration::from_secs(60));
    assert!(js.contains(&format!("const MAX_RANGE = {MEM_RANGE_MAX};")));
    assert!(js.contains(&format!("const MAX_TOTAL = {MEM_TOTAL_MAX};")));
    assert!(js.contains(&format!("const MAX_HITS = {MEM_HITS_MAX};")));
    assert!(js.contains(&format!("const LIMIT_MS = {};", MEM_LIMIT.as_millis())));
    assert!(js.contains(&format!("const BEFORE = {EXCERPT_BEFORE};")));
    assert!(js.contains(&format!("const AFTER = {EXCERPT_AFTER};")));
    // The scan stops early enough to send its hits within the limit.
    assert!(js.contains("const deadline = Date.now() + LIMIT_MS - RESERVE_MS;"));
    assert!(js.contains("const RESERVE_MS = 15000;"));
    // Each range in its own try; a fault ends that range.
    assert!(js.contains("got = scanRange(r, patterns, hits, summary, stop);"));
    assert!(js.contains("summary.failed++;"));
    // Ranges over the cap are skipped and counted, the total stops the scan.
    assert!(js.contains("if (r.size > MAX_RANGE) {\n      summary.big++;"));
    assert!(js.contains("if (summary.scanned + r.size > MAX_TOTAL) {"));
    // The host's own time limit ends a run that never says done.
    let mode = InspectMode::for_run(
        &RunKind::Inspect(Inspect::Memory),
        RunNonce::new_random().unwrap(),
    )
    .unwrap();
    assert_eq!(mode.limit(), Some(MEM_LIMIT));
}

#[test]
fn skips_agent_ranges_and_guard_pages() {
    let js = MEMORY.source;
    assert!(js.contains("Process.enumerateRanges('r--')"));
    assert!(js.contains("if (isAgent(r)) {"));
    assert!(js.contains("Cloak.hasRangeContaining(range.base)"));
    // Our own agent only: exact memfd names and our device folder, never a
    // substring of any path.
    assert!(js.contains("'/memfd:frida-agent-64.so'"));
    assert!(js.contains("'/memfd:frida-agent-32.so'"));
    assert!(js.contains("path.indexOf(OUR_FOLDER) === 0"));
    assert!(js.contains(&format!(
        "const OUR_FOLDER = '{}/';",
        aemu_frida::DEVICE_ROOT
    )));
    // Guard pages are told by their protection only, and counted.
    assert!(js.contains("if (p.charAt(0) !== 'r') {"));
    assert!(js.contains("summary.noread++"));
    // Device mappings are not read (ashmem is ordinary memory).
    assert!(js.contains("path.indexOf('/dev/') === 0 && path.indexOf('/dev/ashmem') !== 0"));
    // No regex anywhere in the app's process.
    assert!(!js.contains("RegExp") && !js.contains(".test(") && !js.contains(".match("));
}

#[test]
fn libdexguard_range_is_scanned() {
    // Review of T18: a range is never skipped for a name that merely
    // contains "guard" or "frida" (DexGuard, an app's own anti-Frida
    // library).
    let js = MEMORY.source;
    for banned in [
        "indexOf('guard')",
        "indexOf('frida')",
        "indexOf(\"guard\")",
        "indexOf(\"frida\")",
    ] {
        assert!(!js.contains(banned), "{banned}");
    }
    let agent = js
        .split("function isAgent")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("isAgent");
    assert!(!agent.contains("guard"), "{agent}");
    // The only path tests are exact names and our own folder.
    assert!(!agent.contains("indexOf('"), "{agent}");
}

#[test]
fn skips_are_partial_with_their_reason() {
    let mut c = collector(&text("abc"));
    c.payload(json!({ "summary": { "skipped": 2, "noread": 1, "devices": 3 } }));
    let r = c.finish(Ending::Done);
    let all = r.partial.join("\n");
    assert!(all.contains("1 range that can't be read"), "{all}");
    assert_eq!(r.partial.len(), 1, "{all}");
    assert!(r.partial.iter().all(|p| p.starts_with("Partial: ")));
}

/// Final review item 19: what is skipped by design (our own agent's
/// ranges, device mappings) is a note, never Partial.
#[test]
fn by_design_skips_are_notes_not_partial() {
    let mut c = collector(&text("abc"));
    c.payload(json!({ "summary": { "skipped": 2, "devices": 3 } }));
    let r = c.finish(Ending::Done);
    assert!(r.partial.is_empty(), "{:?}", r.partial);
    let notes = r.notes.join("\n");
    assert!(notes.contains("2 ranges of our Frida agent"), "{notes}");
    assert!(notes.contains("3 device mappings"), "{notes}");
    assert!(r.notes.iter().all(|n| !n.starts_with("Partial")), "{notes}");
}

#[test]
fn attach_failure_shows_its_reason() {
    // Review of T18 (M2): an attach that fails is said as such, with its
    // reason, never as an empty Partial search.
    let c = collector(&text("abc"));
    let r = c.finish(Ending::NotStarted(
        "Frida couldn't start: \u{1b}[31mno such process".into(),
    ));
    let why = r.not_started.as_deref().expect("not started");
    assert!(why.starts_with("Frida couldn't start: "), "{why}");
    assert!(
        why.ends_with("no such process") && !why.contains('\u{1b}'),
        "{why}"
    );
    assert!(r.hits.is_empty());
    assert!(r.partial.is_empty(), "{:?}", r.partial);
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
        runs::reserve(&core, DEV, PKG, RunKind::Inspect(Inspect::Memory), false).unwrap();
    let nonce = RunNonce::new_random().unwrap();
    let mode = InspectMode::memory_search(nonce, collector(&text("abc")));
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
    let r = memory_hits(&core, DEV, run).expect("the failure is kept");
    let why = r.not_started.expect("not started");
    assert!(why.contains("unable to access process"), "{why}");
    assert!(r.partial.is_empty(), "{:?}", r.partial);
}

#[test]
fn hits_kept_plain_and_capped() {
    let mut c = collector(&text("abc"));
    let mut bytes = vec![0u8; 64];
    bytes.extend_from_slice(b"abc\x1b[31m\x00");
    c.payload(json!({ "hits": [
        hit_json(0xffff_ffff_ffff_f000, &hex(&bytes), 64),
        // Module names that aren't plain are made plain, and counted.
        { "a": "10", "m": "lib\u{202e}x.so\n", "o": "0", "p": "r--p", "x": "616263", "at": 0, "k": 0 },
        // Unreadable entries are counted.
        { "a": "zz", "m": null, "o": null, "p": "r--p", "x": "00", "at": 0, "k": 0 },
        { "a": "10", "m": null, "o": null, "p": "rw-p; rm", "x": "00", "at": 0, "k": 0 },
        { "a": "10", "m": null, "o": null, "p": "r--p", "x": "0", "at": 0, "k": 0 },
        { "a": "10", "m": null, "o": null, "p": "r--p", "x": "00", "at": 5, "k": 0 },
        { "a": "10", "m": null, "o": null, "p": "r--p", "x": "00".repeat(EXCERPT_BEFORE + EXCERPT_AFTER + 1), "at": 0, "k": 0 },
        "x",
    ] }));
    c.payload(json!({ "summary": { "ranges": 3, "scanned": 4096 } }));
    let r = c.finish(Ending::Done);
    assert_eq!(r.hits.len(), 2);
    assert_eq!(r.hits[0].address, 0xffff_ffff_ffff_f000);
    assert_eq!(r.hits[0].module, Some(("libapp.so".to_owned(), 0x1000)));
    assert_eq!(r.hits[0].protection, "rw-p");
    assert_eq!(r.hits[0].at, 64);
    assert_eq!(r.hits[0].excerpt, bytes);
    let (name, _) = r.hits[1].module.clone().unwrap();
    assert_eq!(aemu_adb::sanitize_line(&name, false), name);
    assert!(!name.contains('\u{202e}') && !name.contains('\n'));
    assert!(
        r.partial.iter().any(|p| p.contains("1 module name")),
        "{:?}",
        r.partial
    );
    assert!(
        r.partial.iter().any(|p| p.contains("6 parts")),
        "{:?}",
        r.partial
    );
    assert_eq!(r.scanned, 4096);
    assert_eq!((r.process.as_str(), r.pid), (PROC, 4242));
    // At most 1 000 hits are kept; the rest are counted.
    let mut c = collector(&text("abc"));
    for i in 0..(MEM_HITS_MAX as u64 + 5) {
        c.payload(json!({ "hits": [hit_json(i, "616263", 0)] }));
    }
    c.payload(json!({ "summary": {} }));
    let r = c.finish(Ending::Done);
    assert_eq!(r.hits.len(), MEM_HITS_MAX);
    assert!(
        r.partial.iter().any(|p| p.contains("5 hits")),
        "{:?}",
        r.partial
    );
}

#[test]
fn summary_caps_and_losses_make_it_partial() {
    let summary = json!({ "summary": {
        "ranges": 900, "scanned": 1234, "big": 2, "skipped": 7, "devices": 3, "failed": 4,
        "totalOver": 5, "timedOut": 6, "hitsOver": true, "unsent": 8, "names": 0
    } });
    let mut c = collector(&text("abc"));
    c.payload(summary);
    c.lost(9);
    let r = c.finish(Ending::Done);
    for want in [
        "2 ranges over 512 MiB",
        "4 GiB",
        "time limit",
        "1 000 hits",
        "4 ranges",
        "8 hits",
        "9 parts",
    ] {
        assert!(
            r.partial
                .iter()
                .any(|p| p.starts_with("Partial: ") && p.contains(want)),
            "{want}: {:?}",
            r.partial
        );
    }
    // Skipped device mappings are said with their reason (review of T18:
    // any skip is said), as a note: they are skipped by design (final
    // review item 19).
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("3 device mappings") && n.contains("stall")),
        "{:?}",
        r.notes
    );
    assert!(!r.partial.iter().any(|p| p.contains("device mappings")));
    // A complete search says nothing partial.
    let mut c = collector(&text("abc"));
    c.payload(json!({ "summary": { "ranges": 1, "scanned": 4096 } }));
    assert!(c.finish(Ending::Done).partial.is_empty());
    // No summary, an error on the device, a stop or an early end: partial.
    let c = collector(&text("abc"));
    assert!(!c.finish(Ending::Done).partial.is_empty());
    let mut c = collector(&text("abc"));
    c.payload(json!({ "summary": { "error": "ranges" } }));
    assert!(!c.finish(Ending::Done).partial.is_empty());
    let mut c = collector(&text("abc"));
    c.payload(json!({ "summary": {} }));
    let r = c.finish(Ending::TimedOut);
    assert!(
        r.partial.iter().any(|p| p.contains("60 s")),
        "{:?}",
        r.partial
    );
    let mut c = collector(&text("abc"));
    c.payload(json!({ "summary": {} }));
    let r = c.finish(Ending::Early);
    assert!(
        r.partial.iter().any(|p| p.contains("ended before")),
        "{:?}",
        r.partial
    );
}

#[test]
fn memory_search_debug_shows_lengths_only() {
    let mut c = collector(&text("abc"));
    c.payload(json!({ "hits": [hit_json(0x10, &hex(b"hunter2-secret"), 0)] }));
    c.payload(json!({ "summary": {} }));
    let r = c.finish(Ending::Done);
    let shown = format!("{r:?} {:?}", r.hits[0]);
    assert!(
        !shown.contains("hunter2") && !shown.contains("68756e746572"),
        "{shown}"
    );
    assert!(
        !shown.contains("libapp") && !shown.contains("remote"),
        "{shown}"
    );
    let u = InspectUpdate::Memory {
        hits: 1,
        partial: false,
    };
    assert!(format!("{u:?}").contains("Memory"));
    let cmd = crate::FridaCommand::SearchMemory {
        device: DEV.into(),
        pid: 1,
        process: PROC.into(),
        pattern: text("hunter2"),
    };
    assert!(!format!("{cmd:?}").contains("hunter2"));
}

/// The top-level test module's start (as T14's scan, pre-flight #6 as
/// amended in its fix round).
const TEST_MODULE: &str = "\n#[cfg(test)]\nmod tests {";

fn before_test_module(text: &str) -> Option<&str> {
    text.find(TEST_MODULE).and_then(|at| text.get(..at))
}

#[test]
fn hits_memory_only_source_scan() {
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
    // The AI connection's tools (D20.7): memory hits are never answered.
    let mcp = core_src.join("mcp_tools.rs");
    assert!(mcp.exists(), "{} is missing", mcp.display());
    files.push(mcp);
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        let scanned = before_test_module(&text)
            .unwrap_or_else(|| panic!("{} has no test module to cut at", file.display()));
        assert!(scanned.len() > 1000, "{} is too short", file.display());
        for banned in ["MemHit", "MemorySearch", "memory_hits", "MemPattern"] {
            assert!(
                !scanned.contains(banned),
                "{} names {banned}",
                file.display()
            );
        }
    }
    // Our own module never logs a hit or a pattern.
    let own = include_str!("memory.rs");
    let own = before_test_module(own).unwrap_or(own);
    assert!(!own.contains("tracing::"), "memory.rs logs");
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
fn hit_payload_mutations_never_panic() {
    let seeds = [
        json!({ "hits": [hit_json(0x7f00001000, &hex(b"0123456789abcdef"), 4)] }).to_string(),
        json!({ "summary": { "ranges": 3, "scanned": 4096, "big": 1, "hitsOver": true } })
            .to_string(),
        r#"{"hits":[{"a":"ffffffffffffffff","m":"é","o":"ffffffffffffffff","p":"rwxp","x":"","at":0,"k":1}]}"#
            .to_owned(),
    ];
    let patterns = [
        text("abc"),
        MemPattern::text_then_regex("abc", "abc.*").unwrap(),
    ];
    let mut rng = Rng(0x5EED_0018_3E35_EA7C);
    for pattern in &patterns {
        let mut c = collector(pattern);
        for i in 0..20_000 {
            let seed = seeds
                .get(rng.below(seeds.len()))
                .cloned()
                .unwrap_or_default();
            let mut b = seed.into_bytes();
            match i % 4 {
                0 => b.truncate(rng.below(b.len() + 1)),
                1 => {
                    for _ in 0..=rng.below(4) {
                        let at = rng.below(b.len());
                        if let Some(byte) = b.get_mut(at) {
                            *byte = u8::try_from(rng.below(256)).unwrap_or(0);
                        }
                    }
                }
                2 => {
                    let bytes = *b"[]{}\",:-0123456789abcdefnull ";
                    for _ in 0..=rng.below(6) {
                        let at = rng.below(b.len() + 1);
                        b.insert(at, bytes[rng.below(bytes.len())]);
                    }
                }
                _ => b = (0..rng.below(80)).map(|_| rng.next() as u8).collect(),
            }
            if let Ok(v) = serde_json::from_slice::<Value>(&b) {
                c.payload(v);
            }
            if i % 7_000 == 0 {
                c.lost(rng.next());
            }
        }
        for odd in [
            json!(null),
            json!({ "hits": "x" }),
            json!({ "hits": [null, 1, [], { "a": 1 }] }),
            json!({ "summary": { "scanned": -1, "big": u64::MAX, "failed": 1.5, "hitsOver": 3 } }),
        ] {
            c.payload(odd);
        }
        c.lost(u64::MAX);
        let r = c.finish(Ending::Early);
        assert!(r.hits.len() <= MEM_HITS_MAX);
        for h in &r.hits {
            assert!(h.excerpt.len() <= EXCERPT_BEFORE + EXCERPT_AFTER);
            assert!(h.at <= EXCERPT_BEFORE && h.at <= h.excerpt.len());
            assert_eq!(aemu_adb::sanitize_line(&h.protection, false), h.protection);
            if let Some((m, _)) = &h.module {
                assert_eq!(aemu_adb::sanitize_line(m, false), *m);
                assert!(m.chars().count() <= MODULE_CHARS);
            }
        }
        assert!(!r.partial.is_empty());
    }
}

#[tokio::test]
async fn results_kept_per_run_and_dropped_with_it() {
    let (_dir, core) = core_with_device();
    let (run, _rx, _) =
        runs::reserve(&core, DEV, PKG, RunKind::Inspect(Inspect::Memory), false).unwrap();
    let mut c = collector(&text("abc"));
    c.payload(json!({ "hits": [hit_json(0x10, "616263", 0)] }));
    c.payload(json!({ "summary": {} }));
    let update = store_result(&core, DEV, run, c.finish(Ending::Done));
    assert_eq!(
        update,
        Some(InspectUpdate::Memory {
            hits: 1,
            partial: false
        })
    );
    assert_eq!(memory_hits(&core, DEV, run).unwrap().hits.len(), 1);
    assert!(memory_hits(&core, DEV, RunId(run.0 + 1)).is_none());
    assert!(memory_hits(&core, "dev_2", run).is_none());
    // A run that isn't listed keeps nothing.
    let c = collector(&text("abc"));
    assert!(store_result(&core, DEV, RunId(run.0 + 99), c.finish(Ending::Done)).is_none());
    // The window's close drops it.
    crate::frida::window_closed(&core, DEV);
    for _ in 0..100 {
        if memory_hits(&core, DEV, run).is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        memory_hits(&core, DEV, run).is_none(),
        "kept after the window closed"
    );
}

#[tokio::test]
async fn results_dropped_on_device_stop_quit_and_run_leaving() {
    let (_dir, core) = core_with_device();
    let stored = |core: &SharedCore| {
        core.frida.devices().entry(DEV.to_owned()).or_default();
        let (run, _rx, _) =
            runs::reserve(core, DEV, PKG, RunKind::Inspect(Inspect::Memory), false).unwrap();
        let mut c = collector(&text("abc"));
        c.payload(json!({ "summary": {} }));
        store_result(core, DEV, run, c.finish(Ending::Done)).unwrap();
        run
    };
    let run = stored(&core);
    crate::frida::off_bounded(&core, DEV).await;
    assert!(
        memory_hits(&core, DEV, run).is_none(),
        "kept after the device stopped"
    );
    let run = stored(&core);
    crate::frida::device_gone(&core, DEV);
    assert!(memory_hits(&core, DEV, run).is_none());
    let run = stored(&core);
    crate::frida::quit(&core).await;
    assert!(memory_hits(&core, DEV, run).is_none());
    // An ended run keeps its hits until it leaves the run list.
    let (_dir, core) = core_with_device();
    let first = stored(&core);
    runs::finish(&core, DEV, first, "Done".into()).await;
    assert!(memory_hits(&core, DEV, first).is_some());
    for _ in 0..runs::MAX_ENDED_KEPT {
        let r = stored(&core);
        runs::finish(&core, DEV, r, "Done".into()).await;
    }
    assert!(
        memory_hits(&core, DEV, first).is_none(),
        "kept after leaving the list"
    );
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

/// The process detail script's answer for `cmdline` with `uid`, where the
/// device lists `listed` for that uid (`pidof` answers another pid).
fn detail_body(cmdline: &str, uid: u32, listed: &str) -> String {
    format!(
        r#"case "$_match" in
*pidof*) echo 1111; exit 0;;
esac
for a in "$@"; do m="$a"; done
printf 'x\n%scmdline\n{cmdline}\n%sstatus\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nPPid:\t1\n%sparent\nzygote64\n%sfdacc\ndenied\n%sfdtotal\n0\n%sfd\n\n%suidpk\npackage:{listed} uid:{uid}\n%stcp\n\n%stcp6\n\n%sudp\n\n%sudp6\n\n%send\n' "$m" "$m" "$m" "$m" "$m" "$m" "$m" "$m" "$m" "$m" "$m" "$m"
"#
    )
}

#[cfg(unix)]
#[tokio::test]
async fn attaches_to_the_consented_process_only() {
    // The consented pid, after the device confirms it is still that app
    // process; never the package's pid by `pidof`.
    let dir = tempfile::tempdir().unwrap();
    let (t, log) = fake_target(dir.path(), &detail_body(PROC, 10_123, PKG));
    let (package, target) = consented_target(&t, 4242, PROC).await.unwrap();
    assert_eq!(package, PKG);
    assert_eq!(target, aemu_frida::InjectTarget::Pid(4242));
    let argv = std::fs::read_to_string(&log).unwrap();
    assert!(!argv.contains("pidof"), "{argv}");
    assert!(argv.contains("4242"), "{argv}");
    // The pid now runs another process: refused.
    let dir = tempfile::tempdir().unwrap();
    let (t, _) = fake_target(dir.path(), &detail_body("com.example.app", 10_123, PKG));
    let e = consented_target(&t, 4242, PROC).await.unwrap_err();
    assert_eq!(e.title, "The process changed");
    // Not an app's uid: refused.
    let dir = tempfile::tempdir().unwrap();
    let (t, _) = fake_target(dir.path(), &detail_body(PROC, 1000, PKG));
    let e = consented_target(&t, 4242, PROC).await.unwrap_err();
    assert_eq!(e.title, "Only app processes can be searched");
    // The device doesn't list that app for the uid: refused.
    let dir = tempfile::tempdir().unwrap();
    let (t, _) = fake_target(dir.path(), &detail_body(PROC, 10_123, "com.other"));
    let e = consented_target(&t, 4242, PROC).await.unwrap_err();
    assert_eq!(e.title, "The device didn't confirm this process's app");
    // A name that isn't an app process's never reaches the device.
    let dir = tempfile::tempdir().unwrap();
    let (t, log) = fake_target(dir.path(), &detail_body(PROC, 10_123, PKG));
    for bad in ["system_server", "", "com.a;rm", "/system/bin/sh"] {
        let e = consented_target(&t, 4242, bad).await.unwrap_err();
        assert_eq!(e.title, "Only app processes can be searched", "{bad}");
    }
    assert!(consented_target(&t, 0, PROC).await.is_err());
    assert!(!log.exists() || std::fs::read_to_string(&log).unwrap().is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn run_without_done_ends_at_host_limit_partial() {
    // Review of T12: a short run whose script never sends `done` ends at
    // the host's limit, stops the device side and keeps what came, Partial.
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
        runs::reserve(&core, DEV, PKG, RunKind::Inspect(Inspect::Memory), false).unwrap();
    let mode = InspectMode::memory_search(nonce, collector(&text("abc")))
        .with_limit(Duration::from_millis(300));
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
    let state = core.frida.devices()[DEV]
        .runs
        .iter()
        .find(|r| r.view.run == run)
        .map(|r| r.view.state.clone())
        .unwrap();
    assert_eq!(
        state,
        crate::FridaRunState::Ended(runs::END_TIMED_OUT.to_owned())
    );
    let r = memory_hits(&core, DEV, run).expect("what came is kept");
    assert!(
        r.partial
            .iter()
            .any(|p| p.contains("60 s") || p.contains("time limit")),
        "{:?}",
        r.partial
    );
    // The device side was asked to stop the run.
    let argv = std::fs::read_to_string(&log).unwrap();
    assert!(argv.contains(&run.0.to_string()), "{argv}");
}

/// The script's `ready` line for `nonce`, as Frida prints it.
fn ready_line(nonce: &RunNonce) -> String {
    format!(
        r#"{{"type":"send","payload":{{"aemu":1,"kind":"ready","nonce":"{}"}}}}"#,
        nonce.expose()
    )
}
