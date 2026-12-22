//! Inspection runs (M7 §9): short runs that list classes, search memory or
//! read the keystore, and the long Watch and DEX dump runs. Each is one of
//! our own scripts, packed with a run nonce and its settings, sending
//! one-way events that [`parse_inspect_line`] reads.
//!
//! - [`inspect_bundle`] packs a kind's module with the run's nonce (first,
//!   so every event carries it), the bypass parts the user added, and its
//!   settings: the config is the module `/inspect/config.js`,
//!   `export default JSON.parse("<the JSON text>");`, data and never code.
//! - [`parse_inspect_line`] takes an event only with the run's nonce: an
//!   event-shaped line without it is console text, whatever printed it.
//!   Payloads stay JSON values (the core's per-kind handler reads them);
//!   their text is the app's, so it is never logged, and [`InspectLine`]'s
//!   `Debug` shows lengths only.

use crate::bundle::{
    ALIASES, BypassPart, INSPECT_CLASSES, INSPECT_DEXDUMP, INSPECT_KEYSTORE, INSPECT_MEMORY,
    INSPECT_RUNTIME, INSPECT_WATCH, JsAsset, pack_sources, part_assets, with_runtime,
};
use crate::output::{ERROR_MAX_BYTES, LOG_MAX_BYTES};
use crate::script::{MAX_BUNDLE_BYTES, RunNonce, ScriptError, js_string};
use crate::text::{plain_bytes, plain_chars};
use serde_json::{Map, Value};

/// Longest config text an inspection takes, in bytes.
pub const MAX_CONFIG_BYTES: usize = 256 * 1024;
/// Most class names one listing keeps (D8.1).
pub const MAX_CLASS_NAMES: usize = 20_000;
/// Most classes one listing reads the methods of (D8.1).
pub const MAX_CLASSES_WITH_METHODS: usize = 2_000;
/// Most methods and constructors one listing keeps of a class (D8.1).
pub const MAX_METHODS_PER_CLASS: usize = 200;
/// Most methods and constructors one listing keeps in all (D8.1).
pub const MAX_METHODS_TOTAL: usize = 100_000;
/// Most class names in one payload of a listing.
pub const CLASS_BATCH: usize = 500;
/// Most overloads one watch run hooks (D8.2).
pub const MAX_WATCHED: usize = 64;
/// Most calls a watch run sends a second; the rest are counted as dropped
/// (D8.5).
pub const WATCH_CALLS_PER_SECOND: u32 = 200;
/// Most calls the host keeps of one watch run (D8.5).
pub const WATCH_CALLS_KEPT: usize = 5_000;
/// Most text one watched call keeps, in bytes (D8.5).
pub const WATCH_CALL_BYTES: usize = 16 * 1024;
/// Most watched-call text kept per device, in bytes: past it the oldest
/// calls go (D8.5).
pub const WATCH_DEVICE_BYTES: usize = 64 << 20;
/// Most dumps one DEX dump run lists; later ones are refused and counted
/// (D6.3).
pub const MAX_DUMPS_PER_RUN: usize = 16;
/// Most bytes one DEX dump run writes on the device and copies (D6.3).
pub const MAX_DUMP_BYTES_PER_RUN: u64 = 512 << 20;
/// Most frames of a dump's stack (D6.2).
pub const DUMP_STACK_FRAMES: usize = 16;
/// A memory search skips (and counts) a range larger than this (D9.3).
pub const MEM_RANGE_MAX: u64 = 512 << 20;
/// Most bytes one memory search scans in all (D9.3).
pub const MEM_TOTAL_MAX: u64 = 4 << 30;
/// Most hits one memory search keeps (D9.3).
pub const MEM_HITS_MAX: usize = 1_000;
/// A memory search's time limit (D9.3): its script stops scanning in time
/// to send its hits within it, and the host ends the run at it.
pub const MEM_LIMIT: std::time::Duration = std::time::Duration::from_secs(60);
/// Bytes of a memory hit's excerpt before it (D9.3).
pub const EXCERPT_BEFORE: usize = 64;
/// Bytes of a memory hit's excerpt from it on (D9.3).
pub const EXCERPT_AFTER: usize = 192;
/// The memory search's own script (`/inspect/memory.js`), for checks of
/// its text (never of a packed bundle, pre-flight #26).
pub const MEMORY_SCRIPT: JsAsset = INSPECT_MEMORY;
/// Most Android Keystore aliases one read lists; the rest are counted
/// (D11.2).
pub const MAX_ALIASES: usize = 500;
/// A keystore read's time limit: its script lists within 20 s and says
/// `done`; the host ends the run here if it doesn't.
pub const KEYSTORE_LIMIT: std::time::Duration = std::time::Duration::from_secs(30);
/// A keystore read that also watches key use (D11.3) stays alive on
/// purpose, until it is stopped or this limit: the one Inspect slot of the
/// app is never held for good.
pub const KEYSTORE_WATCH_LIMIT: std::time::Duration = std::time::Duration::from_secs(30 * 60);
/// The keystore view's own script (`/inspect/keystore.js`), for checks of
/// its text (never of a packed bundle, pre-flight #26).
pub const KEYSTORE_SCRIPT: JsAsset = INSPECT_KEYSTORE;
/// Most names in each list of a bypass part's report.
const LIST_MAX: usize = 64;
/// Longest name of a hook, in chars.
const NAME_MAX_CHARS: usize = 200;
/// Longest host name, in chars (DNS limit).
const HOST_MAX_CHARS: usize = 253;
/// Shown for a script error without a description.
const ERROR_WITHOUT_TEXT: &str = "The script failed";

/// What an inspection run's script does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InspectKind {
    /// Loaded classes and their methods (short).
    Classes,
    /// Calls of chosen methods with their values (long).
    Watch,
    /// Code the app loads at runtime (long).
    DexDump,
    /// A pattern in the process's memory (short).
    Memory,
    /// The app's Android Keystore entries (short).
    Keystore,
}

impl InspectKind {
    /// Every kind.
    pub const ALL: [InspectKind; 5] = [
        InspectKind::Classes,
        InspectKind::Watch,
        InspectKind::DexDump,
        InspectKind::Memory,
        InspectKind::Keystore,
    ];

    /// The kind's module.
    fn module(self) -> JsAsset {
        match self {
            InspectKind::Classes => INSPECT_CLASSES,
            InspectKind::Watch => INSPECT_WATCH,
            InspectKind::DexDump => INSPECT_DEXDUMP,
            InspectKind::Memory => INSPECT_MEMORY,
            InspectKind::Keystore => INSPECT_KEYSTORE,
        }
    }
}

/// `config_json` as the module `/inspect/config.js`: the canonical JSON
/// text of one JSON object, as a JavaScript string literal handed to
/// `JSON.parse` (so a `__proto__` key is an own property, and nothing of
/// the text is ever code).
pub(crate) fn config_module(config_json: &str) -> Result<String, ScriptError> {
    if config_json.len() > MAX_CONFIG_BYTES {
        return Err(ScriptError::ConfigTooLarge);
    }
    let value: Value = serde_json::from_str(config_json).map_err(|_| ScriptError::BadConfig)?;
    if !value.is_object() {
        return Err(ScriptError::BadConfig);
    }
    let canonical = serde_json::to_string(&value).map_err(|_| ScriptError::BadConfig)?;
    Ok(format!(
        "export default JSON.parse({});\n",
        js_string(&canonical)
    ))
}

/// The generated entry `/inspect/main.js` of `kind` with `parts` (each
/// once, in [`BypassPart::ALL`] order): the nonce first, then the parts
/// (they place their hooks and report as in a bypass run), the config and
/// the kind's module, which runs; then `ready`.
pub(crate) fn main_module(kind: InspectKind, parts: &[BypassPart]) -> String {
    let mut main = String::from("import './nonce.js';\n");
    for p in BypassPart::ALL.into_iter().filter(|p| parts.contains(p)) {
        main.push_str(&format!("import '..{}';\n", p.asset().path));
    }
    main.push_str("import config from './config.js';\n");
    main.push_str("import { ready } from './runtime.js';\n");
    let module = kind.module();
    let file = module.path.rsplit('/').next().unwrap_or_default();
    main.push_str(&format!("import run from './{file}';\n"));
    main.push_str("run(config);\nready();\n");
    main
}

/// An inspection run of `kind` with the settings `config_json` (one JSON
/// object, at most [`MAX_CONFIG_BYTES`]), the bypass parts `also` and the
/// run's `nonce`. The package is at most [`MAX_BUNDLE_BYTES`].
pub fn inspect_bundle(
    kind: InspectKind,
    config_json: &str,
    also: &[BypassPart],
    nonce: &RunNonce,
) -> Result<String, ScriptError> {
    let config = config_module(config_json)?;
    let chosen: Vec<BypassPart> = BypassPart::ALL
        .into_iter()
        .filter(|p| also.contains(p))
        .collect();
    let main = main_module(kind, &chosen);
    let stamp = format!(
        "import {{ setNonce }} from '../trace/common.js';\nsetNonce({});\n",
        js_string(nonce.expose())
    );
    let module = kind.module();
    let mut first = part_assets(&chosen);
    first.push(INSPECT_RUNTIME);
    if !first.contains(&module) {
        first.push(module);
    }
    let mut assets = vec![
        ("/inspect/main.js", main.as_str()),
        ("/inspect/nonce.js", stamp.as_str()),
        ("/inspect/config.js", config.as_str()),
    ];
    assets.extend(with_runtime(&first).iter().map(|a| (a.path, a.source)));
    let pkg = pack_sources(&assets, &ALIASES);
    if pkg.len() > MAX_BUNDLE_BYTES {
        return Err(ScriptError::BundleTooLarge);
    }
    Ok(pkg)
}

/// One line of an inspection run's output. Every text is plain and capped;
/// a payload is the JSON value the script sent (at most [`MAX_LINE`](crate::MAX_LINE) as a
/// line), whose strings are the app's and still raw: the core's handler
/// makes what it keeps plain. `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq)]
pub enum InspectLine {
    /// The kind's module started without a throw.
    Ready,
    /// A short run's script is complete.
    Done,
    /// Events the script dropped over its rate.
    Dropped(u64),
    /// One bypass part's hooks (a part added under "Also").
    Hooks {
        part: BypassPart,
        hooked: Vec<String>,
        missing: Vec<String>,
    },
    /// A bypass hook did its work.
    Hit { what: String, host: Option<String> },
    /// One result, carrying the run's nonce.
    Payload(Value),
    /// A script or Frida error, at most [`ERROR_MAX_BYTES`].
    Error(String),
    /// Anything else, a forged event too: at most [`LOG_MAX_BYTES`].
    Console(String),
}

impl std::fmt::Debug for InspectLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let lens = |v: &[String]| v.iter().map(String::len).collect::<Vec<_>>();
        match self {
            InspectLine::Ready => f.write_str("Ready"),
            InspectLine::Done => f.write_str("Done"),
            InspectLine::Dropped(n) => f.debug_tuple("Dropped").field(n).finish(),
            InspectLine::Hooks {
                part,
                hooked,
                missing,
            } => f
                .debug_struct("Hooks")
                .field("part", part)
                .field("hooked_lens", &lens(hooked))
                .field("missing_lens", &lens(missing))
                .finish(),
            InspectLine::Hit { what, host } => f
                .debug_struct("Hit")
                .field("what_len", &what.len())
                .field("host_len", &host.as_ref().map(String::len))
                .finish(),
            InspectLine::Payload(v) => f
                .debug_struct("Payload")
                .field("json_len", &v.to_string().len())
                .finish(),
            InspectLine::Error(t) => f.debug_struct("Error").field("len", &t.len()).finish(),
            InspectLine::Console(t) => f.debug_struct("Console").field("len", &t.len()).finish(),
        }
    }
}

/// Our event kinds in an inspection run: each needs the run's nonce.
const NONCE_KINDS: [&str; 6] = ["ready", "done", "dropped", "hooks", "hit", "payload"];

/// Reads one output line of an inspection run whose events carry `nonce`
/// (a trailing `\r` or `\n` is ignored). A send whose payload has
/// `"aemu": 1` and one of our event kinds is ours only with the run's
/// nonce; without it, or malformed, or longer than [`MAX_LINE`](crate::MAX_LINE), the line
/// is console text. Never panics.
pub fn parse_inspect_line(line: &str, nonce: &RunNonce) -> InspectLine {
    let line = line.trim_end_matches(['\r', '\n']);
    let console = || InspectLine::Console(plain_bytes(line, LOG_MAX_BYTES));
    let Some(mut msg) = json_object(line) else {
        return console();
    };
    match msg.get("type").and_then(Value::as_str) {
        Some("send") => {}
        Some("error") => {
            let text = msg
                .get("description")
                .and_then(Value::as_str)
                .filter(|d| !d.is_empty())
                .unwrap_or(ERROR_WITHOUT_TEXT);
            return InspectLine::Error(plain_bytes(text, ERROR_MAX_BYTES));
        }
        _ => return console(),
    }
    let Some(Value::Object(mut p)) = msg.remove("payload") else {
        return console();
    };
    if p.get("aemu").and_then(Value::as_u64) != Some(1)
        || p.get("nonce").and_then(Value::as_str) != Some(nonce.expose())
    {
        return console();
    }
    let kind = match p.get("kind").and_then(Value::as_str) {
        Some(k) if NONCE_KINDS.contains(&k) => k.to_owned(),
        _ => return console(),
    };
    event(&kind, &mut p).unwrap_or_else(console)
}

/// One of our events, read from its payload `p`.
fn event(kind: &str, p: &mut Map<String, Value>) -> Option<InspectLine> {
    match kind {
        "ready" => Some(InspectLine::Ready),
        "done" => Some(InspectLine::Done),
        "dropped" => Some(InspectLine::Dropped(p.get("n")?.as_u64()?)),
        "hooks" => Some(InspectLine::Hooks {
            part: BypassPart::from_id(p.get("part")?.as_str()?)?,
            hooked: names(p.get("hooked")?)?,
            missing: names(p.get("missing")?)?,
        }),
        "hit" => Some(InspectLine::Hit {
            what: plain_chars(p.get("what")?.as_str()?, NAME_MAX_CHARS),
            host: match p.get("host") {
                None | Some(Value::Null) => None,
                Some(h) => Some(plain_chars(h.as_str()?, HOST_MAX_CHARS)),
            },
        }),
        "payload" => p.remove("data").map(InspectLine::Payload),
        _ => None,
    }
}

/// A list of strings, capped in count and length; `None` if it isn't one.
fn names(v: &Value) -> Option<Vec<String>> {
    let items = v.as_array()?;
    let mut out = Vec::with_capacity(items.len().min(LIST_MAX));
    for item in items {
        let s = item.as_str()?;
        if out.len() < LIST_MAX {
            out.push(plain_chars(s, NAME_MAX_CHARS));
        }
    }
    Some(out)
}

/// `line` as a JSON object, if it is one within [`MAX_LINE`](crate::MAX_LINE) (the output
/// module's reader: serde_json's depth limit, lone surrogates as U+FFFD).
fn json_object(line: &str) -> Option<Map<String, Value>> {
    crate::output::json_object(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BypassPart, MAX_LINE, RunNonce};

    fn nonce() -> RunNonce {
        RunNonce::new_random().unwrap()
    }

    /// One send line with `body` in an `aemu` payload, stamped with `n`.
    fn sent(n: &RunNonce, body: &str) -> String {
        format!(
            r#"{{"type":"send","payload":{{"aemu":1,{body},"nonce":"{}"}}}}"#,
            n.expose()
        )
    }

    #[test]
    fn forged_payload_without_nonce_is_console() {
        let n = nonce();
        let forged = r#"{"type":"send","payload":{"aemu":1,"kind":"payload","data":{"k":1}}}"#;
        assert!(
            matches!(parse_inspect_line(forged, &n), InspectLine::Console(ref t) if t == forged),
            "{:?}",
            parse_inspect_line(forged, &n)
        );
        // Another run's nonce is no better.
        let other = sent(&nonce(), r#""kind":"payload","data":1"#);
        assert!(matches!(
            parse_inspect_line(&other, &n),
            InspectLine::Console(_)
        ));
        for kind in [
            "ready",
            "done",
            "dropped\",\"n\":3,\"x\":\"",
            "hooks",
            "hit",
        ] {
            let line = format!(r#"{{"type":"send","payload":{{"aemu":1,"kind":"{kind}"}}}}"#);
            assert!(
                matches!(parse_inspect_line(&line, &n), InspectLine::Console(_)),
                "{line}"
            );
        }
        // The run's own events, with its nonce.
        assert_eq!(
            parse_inspect_line(&sent(&n, r#""kind":"ready""#), &n),
            InspectLine::Ready
        );
        assert_eq!(
            parse_inspect_line(&sent(&n, r#""kind":"done""#), &n),
            InspectLine::Done
        );
        assert_eq!(
            parse_inspect_line(&sent(&n, r#""kind":"dropped","n":7"#), &n),
            InspectLine::Dropped(7)
        );
        assert_eq!(
            parse_inspect_line(&sent(&n, r#""kind":"payload","data":{"a":[1,"b"]}"#), &n),
            InspectLine::Payload(serde_json::json!({"a": [1, "b"]}))
        );
        assert_eq!(
            parse_inspect_line(
                &sent(
                    &n,
                    r#""kind":"hooks","part":"root","hooked":["a"],"missing":["b"]"#
                ),
                &n
            ),
            InspectLine::Hooks {
                part: BypassPart::Root,
                hooked: vec!["a".into()],
                missing: vec!["b".into()],
            }
        );
        assert_eq!(
            parse_inspect_line(&sent(&n, r#""kind":"hit","what":"root","host":null"#), &n),
            InspectLine::Hit {
                what: "root".into(),
                host: None,
            }
        );
        // A payload without data, or an unknown kind, is not an event.
        for body in [r#""kind":"payload""#, r#""kind":"trace""#] {
            assert!(matches!(
                parse_inspect_line(&sent(&n, body), &n),
                InspectLine::Console(_)
            ));
        }
        // Errors are Frida's; plain text is console text, made plain.
        assert_eq!(
            parse_inspect_line(r#"{"type":"error","description":"boom"}"#, &n),
            InspectLine::Error("boom".into())
        );
        assert_eq!(
            parse_inspect_line("Failed to attach\u{1b}[31m\r\n", &n),
            InspectLine::Console("Failed to attach\u{241b}[31m".into())
        );
    }

    #[test]
    fn payload_over_the_line_cap_is_not_parsed() {
        let n = nonce();
        let big = "x".repeat(MAX_LINE);
        let line = sent(&n, &format!(r#""kind":"payload","data":"{big}""#));
        assert!(line.len() > MAX_LINE);
        let InspectLine::Console(text) = parse_inspect_line(&line, &n) else {
            panic!("a line over the cap was parsed")
        };
        assert!(text.len() <= crate::LOG_MAX_BYTES);
    }

    #[test]
    fn inspect_line_debug_shows_lengths_only() {
        let n = nonce();
        let line = sent(
            &n,
            r#""kind":"payload","data":{"value":"secret-token","k":["secret-token"]}"#,
        );
        let parsed = parse_inspect_line(&line, &n);
        assert!(matches!(parsed, InspectLine::Payload(_)));
        let shown = format!("{parsed:?}");
        assert!(!shown.contains("secret-token"), "{shown}");
        assert!(shown.contains("Payload"), "{shown}");
        for l in [
            InspectLine::Console("secret-token".into()),
            InspectLine::Error("secret-token".into()),
            InspectLine::Hit {
                what: "secret-token".into(),
                host: Some("secret-token".into()),
            },
            InspectLine::Hooks {
                part: BypassPart::Unpin,
                hooked: vec!["secret-token".into()],
                missing: vec![],
            },
        ] {
            let shown = format!("{l:?}");
            assert!(!shown.contains("secret-token"), "{shown}");
        }
        assert_eq!(format!("{:?}", InspectLine::Dropped(3)), "Dropped(3)");
        assert_eq!(format!("{:?}", InspectLine::Done), "Done");
    }

    #[test]
    fn config_is_json_literal_not_code() {
        let n = nonce();
        let hostile = r#"{"prefix":"'); Java.perform(() => {}); (' </x>","b":[1,2]}"#;
        let module = config_module(hostile).unwrap();
        // One line: JSON.parse of one string literal, never spliced code.
        assert!(
            module.starts_with("export default JSON.parse(\""),
            "{module}"
        );
        assert!(module.ends_with("\");\n"), "{module}");
        assert_eq!(module.lines().count(), 1);
        assert!(!module.contains('\u{2028}'));
        let literal = module
            .strip_prefix("export default JSON.parse(")
            .and_then(|m| m.strip_suffix(");\n"))
            .unwrap();
        // The literal is the canonical JSON text of the config.
        let text: String = serde_json::from_str(literal).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            value,
            serde_json::from_str::<serde_json::Value>(hostile).unwrap()
        );
        // The bundle carries exactly that module.
        let js = inspect_bundle(InspectKind::Classes, hostile, &[], &n).unwrap();
        assert!(js.contains("/inspect/config.js"));
        assert!(js.contains(&module));
        assert!(js.contains(n.expose()));
        // Anything but one JSON object is refused.
        for bad in [
            "alert(1)",
            "{\"a\":1} + 1",
            "[1,2]",
            "\"text\"",
            "1",
            "",
            "{\"a\":",
        ] {
            assert_eq!(
                inspect_bundle(InspectKind::Classes, bad, &[], &n),
                Err(ScriptError::BadConfig),
                "{bad}"
            );
        }
        let huge = format!(r#"{{"a":"{}"}}"#, "x".repeat(MAX_CONFIG_BYTES));
        assert_eq!(
            inspect_bundle(InspectKind::Classes, &huge, &[], &n),
            Err(ScriptError::ConfigTooLarge)
        );
    }

    #[test]
    fn bundle_imports_nonce_first_then_parts_then_the_kind() {
        let n = nonce();
        for kind in InspectKind::ALL {
            let js =
                inspect_bundle(kind, "{}", &[BypassPart::Root, BypassPart::Unpin], &n).unwrap();
            assert!(js.starts_with("📦\n"));
            let main = main_module(kind, &[BypassPart::Unpin, BypassPart::Root]);
            assert!(js.contains(&main), "{main}");
            let nonce_at = main.find("import './nonce.js';").unwrap();
            let unpin_at = main.find("import '../unpin.js';").unwrap();
            let root_at = main.find("import '../bypass/root.js';").unwrap();
            let config_at = main.find("import config from './config.js';").unwrap();
            assert!(nonce_at < unpin_at && unpin_at < root_at && root_at < config_at);
            assert!(main.contains("ready();"));
        }
    }

    #[test]
    fn class_listing_script_reads_names_and_declared_members_only() {
        // Our asset's text (pre-flight #26), not the bundle with the bridge.
        let js = crate::bundle::INSPECT_CLASSES.source;
        assert!(js.contains("Java.enumerateLoadedClassesSync()"));
        assert!(js.contains("getDeclaredConstructors()") && js.contains("getDeclaredMethods()"));
        // No class is initialised, and no app method is called.
        assert!(js.contains("ClassClass.forName(name, false, loaders[i])"));
        assert!(!js.contains("toString()") && !js.contains(".$new("));
        // Paced under the event cap, each payload well under the line cap.
        assert!(js.contains("const PER_TICK = 15;") && js.contains("const TICK_MS = 100;"));
        // adb cuts run output at 4 KiB a line: a payload, with the send
        // wrapper and the nonce around it, stays under that.
        assert!(js.contains("const PAYLOAD_MAX = 3584;"));
        const { assert!(3584 + 256 < aemu_adb::MAX_LINE_BYTES) };
        assert!(js.contains("const NAME_BYTES = 1024;") && js.contains("const METHOD_MAX = 2048;"));
        // Nothing is left out uncounted: every unsendable entry, and a
        // listing that hits its time limit, is in the summary.
        assert_eq!(js.matches("summary.methodsSkipped++;").count(), 2);
        assert!(js.contains("const DEADLINE_MS = 60000;"));
        assert!(js.contains("summary.timedOut = Math.min(names.length, maxClasses) - i;"));
        // The caps come from the config, never above ours.
        for cap in [
            format!("count(config.maxNames, {MAX_CLASS_NAMES}, {MAX_CLASS_NAMES})"),
            format!(
                "count(config.maxClasses, {MAX_CLASSES_WITH_METHODS}, {MAX_CLASSES_WITH_METHODS})"
            ),
            format!("count(config.maxPerClass, {MAX_METHODS_PER_CLASS}, {MAX_METHODS_PER_CLASS})"),
            format!("count(config.maxTotal, {MAX_METHODS_TOTAL}, {MAX_METHODS_TOTAL})"),
            format!("count(config.batch, {CLASS_BATCH}, {CLASS_BATCH})"),
        ] {
            assert!(js.contains(&cap), "{cap}");
        }
        // The Classes kind runs it.
        let n = nonce();
        let bundle = inspect_bundle(InspectKind::Classes, "{}", &[], &n).unwrap();
        assert!(main_module(InspectKind::Classes, &[]).contains("import run from './classes.js';"));
        assert!(bundle.contains("/inspect/classes.js"));
    }

    #[test]
    fn inspect_scripts_never_log() {
        for (name, src) in [
            ("inspect/runtime.js", crate::bundle::INSPECT_RUNTIME.source),
            ("inspect/keystore.js", KEYSTORE_SCRIPT.source),
            ("inspect/classes.js", crate::bundle::INSPECT_CLASSES.source),
            ("inspect/watch.js", crate::bundle::INSPECT_WATCH.source),
            ("inspect/dexdump.js", crate::bundle::INSPECT_DEXDUMP.source),
            ("inspect/memory.js", MEMORY_SCRIPT.source),
        ] {
            assert!(!src.contains("console."), "{name}");
            assert!(!src.contains("eval("), "{name}");
        }
        // Payloads go through the capped channel; ready and done don't.
        let rt = crate::bundle::INSPECT_RUNTIME.source;
        assert!(rt.contains("sendEvent({ kind: 'payload', data: data });"));
        assert!(rt.contains("sendReport({ kind: 'done' });"));
        assert!(rt.contains("sendReport({ kind: 'ready' });"));
    }

    #[test]
    fn value_rendering_rules_in_script() {
        // Our asset's text (pre-flight #26).
        let js = crate::bundle::INSPECT_WATCH.source;
        assert!(
            js.contains("STRING_MAX = 4096")
                && js.contains("BYTES_MAX = 1024")
                && js.contains("ARRAY_MAX = 16")
                && js.contains("FRAMES_MAX = 16")
        );
        assert!(js.contains("toUri(0)"));
        // Other objects by identity; their toString() only when asked.
        assert!(js.contains("identityHashCode(v)"));
        assert!(js.contains("current = { toString: config.toString === true"));
        assert_eq!(js.matches("current.toString === true").count(), 1);
        // An Intent is rendered without its extras, and a parcelled Bundle
        // is never unparcelled without the opt-in.
        assert!(js.contains("intent.cloneFilter().toUri(0)"));
        assert!(!js.contains("intent.toUri(0)"));
        assert!(js.contains("parcelled = bundle.isParcelled() === true;"));
        assert!(js.contains("if (parcelled && current.toString !== true) {"));
        assert!(js.contains("return '(extras not read)';"));
        assert_eq!(js.matches(".keySet()").count(), 1);
    }

    #[test]
    fn watch_script_matches_host_caps() {
        let js = crate::bundle::INSPECT_WATCH.source;
        assert!(js.contains(&format!("const MAX_METHODS = {MAX_WATCHED};")));
        assert!(js.contains(&format!("const CALL_MAX = {WATCH_CALL_BYTES};")));
        assert!(js.contains(&format!(
            "const CALLS_PER_SECOND = {WATCH_CALLS_PER_SECOND};"
        )));
        // Every line stays under adb's cut, and under the host's rate.
        assert!(js.contains("const PAYLOAD_MAX = 3584;"));
        const { assert!(3584 + 256 < aemu_adb::MAX_LINE_BYTES) };
        assert!(js.contains("const LINES_PER_SECOND = 400;"));
        // Parts and calls go out uncapped by common.js (the script counts
        // its own drops); nothing is logged.
        assert!(js.contains("sendReport({ kind: 'payload', data: data });"));
        assert!(!js.contains("sendEvent("));
        // The Watch kind runs it.
        let n = nonce();
        assert!(main_module(InspectKind::Watch, &[]).contains("import run from './watch.js';"));
        let bundle = inspect_bundle(InspectKind::Watch, "{}", &[], &n).unwrap();
        assert!(bundle.contains("/inspect/watch.js"));
    }

    #[test]
    fn dexdump_script_matches_host_caps() {
        // Our asset's text (pre-flight #26).
        let js = crate::bundle::INSPECT_DEXDUMP.source;
        assert!(js.contains(&format!("const MAX_DUMPS = {MAX_DUMPS_PER_RUN};")));
        assert!(js.contains(&format!("const MAX_TOTAL = {MAX_DUMP_BYTES_PER_RUN};")));
        assert!(js.contains(&format!("const FRAMES_MAX = {DUMP_STACK_FRAMES};")));
        assert!(js.contains("const MAX_ONE = 134217728;"));
        assert!(js.contains("const PAYLOAD_MAX = 3584;"));
        // Every hook the spec names (D6.1).
        for hook in [
            "use('dalvik.system.BaseDexClassLoader').$init",
            "use('dalvik.system.InMemoryDexClassLoader').$init",
            "use('dalvik.system.DexFile').loadDex",
            "use('dalvik.system.DexFile').$init",
            "t === 'java.nio.ByteBuffer'",
            "t === '[Ljava.nio.ByteBuffer;'",
        ] {
            assert!(js.contains(hook), "{hook}");
        }
        // A new owner-only file, never through a link, named by the run's
        // folder and a counter only, after the device's free space.
        assert!(js.contains("C.O_EXCL.value | C.O_NOFOLLOW.value"));
        assert!(js.contains("Os.open(where.dir + '/d-' + n + '.dex', flags, 384)"));
        assert!(js.contains("Os.mkdir(where.dir, 448)"));
        assert!(js.contains("'/cache/' + config.dir"));
        assert!(js.contains("use('android.os.StatFs').$new(where.dir).getAvailableBytes()"));
        // Results go out uncapped by common.js (16 at most); nothing logged.
        assert!(js.contains("sendReport({ kind: 'payload', data: data });"));
        assert!(!js.contains("sendEvent("));
        // The DexDump kind runs it.
        let n = nonce();
        assert!(main_module(InspectKind::DexDump, &[]).contains("import run from './dexdump.js';"));
        let bundle = inspect_bundle(InspectKind::DexDump, "{}", &[], &n).unwrap();
        assert!(bundle.contains("/inspect/dexdump.js"));
    }

    #[test]
    fn memory_kind_runs_memory_js() {
        // Our asset's text (pre-flight #26): the scan, and no regex.
        let js = MEMORY_SCRIPT.source;
        assert!(js.contains("Memory.scanSync(start, span, p.matcher)"));
        assert!(js.contains("Process.enumerateRanges('r--')"));
        assert!(!js.contains("RegExp") && !js.contains(".match("));
        // Every payload stays under adb's cut, paced under the event cap.
        assert!(js.contains("const PAYLOAD_MAX = 3584;"));
        assert!(js.contains("const PER_TICK = 15;") && js.contains("const TICK_MS = 100;"));
        let n = nonce();
        assert!(main_module(InspectKind::Memory, &[]).contains("import run from './memory.js';"));
        let bundle = inspect_bundle(InspectKind::Memory, r#"{"patterns":[]}"#, &[], &n).unwrap();
        assert!(bundle.contains("/inspect/memory.js"));
        assert_eq!(MEMORY_SCRIPT.path, "/inspect/memory.js");
        // The caps in seconds and bytes the host shows.
        assert_eq!(MEM_LIMIT, std::time::Duration::from_secs(60));
        assert_eq!(MEM_RANGE_MAX, 512 << 20);
        assert_eq!(MEM_TOTAL_MAX, 4 << 30);
        assert_eq!(MEM_HITS_MAX, 1_000);
        assert_eq!((EXCERPT_BEFORE, EXCERPT_AFTER), (64, 192));
    }

    #[test]
    fn keystore_script_never_reads_key_material() {
        // Our asset's text (pre-flight #26), never the packed bundle.
        let js = KEYSTORE_SCRIPT.source;
        assert!(!js.contains("getEncoded") && !js.contains("getPrivateExponent"));
        // No export of any kind, and KeyInfo only through the provider's
        // own factories (D11.2).
        for banned in ["getModulus", "getPrivateKeyInfo", "PKCS12", ".store("] {
            assert!(!js.contains(banned), "{banned}");
        }
        assert!(js.contains("factory.getKeySpec(key, KeyInfo.class)"));
        assert!(js.contains("'javax.crypto.SecretKeyFactory'"));
        assert!(js.contains("'java.security.KeyFactory'"));
        // Only framework objects are called.
        assert!(js.contains("'java.lang.BootClassLoader'"));
        assert_eq!(KEYSTORE_SCRIPT.path, "/inspect/keystore.js");
        let n = nonce();
        assert!(
            main_module(InspectKind::Keystore, &[]).contains("import run from './keystore.js';")
        );
        let bundle = inspect_bundle(InspectKind::Keystore, r#"{"watch":false}"#, &[], &n).unwrap();
        assert!(bundle.contains("/inspect/keystore.js"));
    }

    #[test]
    fn keystore_provider_picked_before_any_lookup() {
        // Fix round 1: the framework's AndroidKeyStore provider is taken
        // from Security.getProviders() by its class loader before anything
        // is asked of it, and every lookup goes to that provider object: no
        // lookup by name walks the providers (an app's provider ahead of it
        // would run first).
        let js = KEYSTORE_SCRIPT.source;
        assert!(js.contains("Java.use('java.security.Security').getProviders()"));
        assert!(js.contains("if (boot(p) && read(() => p.getName()) === 'AndroidKeyStore')"));
        let by_provider = ".overload('java.lang.String', 'java.security.Provider')";
        assert_eq!(
            js.matches(by_provider).count(),
            3,
            "KeyStore and both factories"
        );
        assert!(!js.contains(".overload('java.lang.String', 'java.lang.String')"));
        assert!(!js.contains(".overload('java.lang.String').call(null, 'AndroidKeyStore')"));
    }

    #[test]
    fn keystore_texts_never_split_a_surrogate_pair() {
        // Fix round 1: every text sent goes through common.js `cut`, which
        // replaces a lone surrogate (the host's JSON parser refuses one)
        // and never cuts between a pair.
        let js = KEYSTORE_SCRIPT.source;
        assert!(js.contains("import { cut } from '../trace/common.js';"));
        assert!(js.contains("const whole = cut(s, s.length);"));
        assert!(!js.contains("s.charAt(i)"));
    }

    #[test]
    fn keystore_use_reported_once_per_call() {
        // Fix round 1: Cipher.init(int, Key) calls the hooked
        // init(int, Key, SecureRandom); a per-thread depth means only the
        // outermost hooked call reports, after it returned.
        let js = KEYSTORE_SCRIPT.source;
        assert!(js.contains("const depth = new Map();"));
        assert!(js.contains("const outer = level === 0;"));
        assert!(js.contains("if (outer) {"));
        let apply = js.find("const result = ov.apply(this, args);").unwrap();
        let note = js.find("note(this, args);").unwrap();
        assert!(apply < note, "reported only after init returned");
    }

    #[test]
    fn aliases_capped_at_500() {
        assert_eq!(MAX_ALIASES, 500);
        let js = KEYSTORE_SCRIPT.source;
        assert!(js.contains(&format!("const MAX_ALIASES = {MAX_ALIASES};")));
        // The rest are counted, never silently left out.
        assert!(js.contains("summary.over += all.length - maxAliases;"));
        // Every payload stays under adb's cut, paced under the event cap.
        assert!(js.contains("const PAYLOAD_MAX = 3584;"));
        assert!(js.contains("n += (json.charCodeAt(i) < 0x80) ? 1 : 6;"));
        assert!(js.contains("const PER_TICK = 15;") && js.contains("const TICK_MS = 100;"));
        // Limits per mode: a read ends on its own, a watch runs longer.
        assert_eq!(KEYSTORE_LIMIT, std::time::Duration::from_secs(30));
        assert_eq!(
            KEYSTORE_WATCH_LIMIT,
            std::time::Duration::from_secs(30 * 60)
        );
        assert!(js.contains("const LIST_MS = 20000;"));
    }

    #[test]
    fn api_30_and_31_fields_conditional() {
        let js = KEYSTORE_SCRIPT.source;
        let auth = js.find("if (sdk >= 30) {").expect("the API 30 check");
        assert!(
            js.get(auth..)
                .unwrap()
                .starts_with("if (sdk >= 30) {\n    put('authType'")
        );
        let level = js.find("if (sdk >= 31) {").expect("the API 31 check");
        let tail = js.get(level..).unwrap();
        assert!(tail.starts_with("if (sdk >= 31) {\n    put('securityLevel'"));
        assert!(tail.contains("} else {\n    put('insideSecureHardware'"));
        // Each attribute API appears once, inside its check.
        assert_eq!(js.matches("getUserAuthenticationType()").count(), 1);
        assert_eq!(js.matches("getSecurityLevel()").count(), 1);
        assert_eq!(js.matches("isInsideSecureHardware()").count(), 1);
        assert!(js.contains("'android.os.Build$VERSION').SDK_INT.value"));
        // A method newer releases added is called only where it exists.
        assert!(js.contains("if (typeof info.isUnlockedDeviceRequired === 'function') {"));
    }

    #[test]
    fn no_data_iv_or_output_sent() {
        let js = KEYSTORE_SCRIPT.source;
        // No doFinal or update is hooked or called, and of the hooked init
        // calls only the opmode and the key are read.
        for banned in [
            "doFinal",
            "update",
            "getIV",
            "getParameters",
            "a[2]",
            "args[1]",
            ".sign(",
            ".verify(",
        ] {
            assert!(!js.contains(banned), "{banned}");
        }
        assert!(js.contains("(self, a) => used(self, CIPHER_OPS[a[0]] || 'cipher', a[1])"));
        assert!(js.contains("(self, a) => used(self, 'sign', a[0])"));
        assert!(js.contains("(self, a) => used(self, 'verify', a[0])"));
        assert!(js.contains("(self, a) => used(self, 'mac', a[0])"));
        // A use names the alias or none.
        assert!(js.contains(
            "payload({ use: { op: op, tf: (typeof tf === 'string') ? tf : '', a: aliasOf(key) } });"
        ));
        // Our own listing never counts as the app's use.
        assert!(js.contains("listing.has(Process.getCurrentThreadId())"));
        // A watch keeps running: `done` only when not watching.
        assert!(js.contains("if (!watching) {\n          done();"));
    }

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
    fn parse_inspect_line_mutations_never_panic() {
        let n = nonce();
        let seeds = [
            sent(
                &n,
                r#""kind":"payload","data":{"a":[1,"b",{"c":null}],"d":1.5e3}"#,
            ),
            sent(&n, r#""kind":"ready""#),
            sent(&n, r#""kind":"done""#),
            sent(&n, r#""kind":"dropped","n":12"#),
            sent(
                &n,
                r#""kind":"hooks","part":"unpin","hooked":["a","b"],"missing":[]"#,
            ),
            sent(&n, r#""kind":"hit","what":"pin","host":"a.example""#),
            sent(&n, r#""kind":"payload","data":"𐀀 \ud800""#),
            r#"{"type":"error","description":"x","stack":"at y"}"#.to_owned(),
            "plain text".to_owned(),
        ];
        const BYTES: &[u8] = b"0x/\\\".,:[]{}abcdnu \xc3\xa9\x00\x1b";
        let mut rng = Rng(0x5EED_0012_1A5B_EC70);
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
                        let with = BYTES.get(rng.below(BYTES.len())).copied().unwrap_or(b'0');
                        if let Some(byte) = b.get_mut(at) {
                            *byte = with;
                        }
                    }
                }
                2 => {
                    for _ in 0..=rng.below(6) {
                        let at = rng.below(b.len() + 1);
                        b.insert(at, u8::try_from(rng.below(256)).unwrap_or(0));
                    }
                }
                _ => {
                    let mut r = vec![0u8; rng.below(200)];
                    for byte in &mut r {
                        *byte = u8::try_from(rng.below(256)).unwrap_or(0);
                    }
                    b = r;
                }
            }
            let text = String::from_utf8_lossy(&b);
            match parse_inspect_line(&text, &n) {
                InspectLine::Console(t) => assert!(t.len() <= crate::LOG_MAX_BYTES),
                InspectLine::Error(t) => assert!(t.len() <= crate::ERROR_MAX_BYTES),
                InspectLine::Payload(v) => assert!(v.to_string().len() <= MAX_LINE),
                _ => {}
            }
        }
    }
}
