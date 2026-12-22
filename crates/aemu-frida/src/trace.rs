//! The trace model: the presets a trace run can hook and one recorded call.
//! Events come from our own script on the device and from saved session
//! attachments; both are untrusted, so every field is capped on the way in
//! (`TraceEvent::capped`). Traces never hold secret values: the script
//! records algorithms, lengths, and the keys of preferences and extras, never
//! their values.

use crate::output::MAX_LINE;
use crate::text::plain_chars;
use serde::{Deserialize, Serialize};

/// Longest API name kept, in chars.
pub const API_MAX_CHARS: usize = 200;
/// Longest argument or return value kept, in chars.
pub const ARG_MAX_CHARS: usize = 256;
/// Most arguments kept per call.
pub const MAX_ARGS: usize = 8;

/// A group of APIs a trace run hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Preset {
    Crypto,
    File,
    Network,
    Intents,
    Prefs,
    WebView,
    /// Native methods an app registers with `RegisterNatives` (M7 D4.5):
    /// names and offsets only, in the layout [`jni_target`] reads.
    Jni,
}

impl Preset {
    /// Every preset, in display order.
    pub const ALL: [Preset; 7] = [
        Preset::Crypto,
        Preset::File,
        Preset::Network,
        Preset::Intents,
        Preset::Prefs,
        Preset::WebView,
        Preset::Jni,
    ];

    /// The name shown in the UI.
    pub fn label(self) -> &'static str {
        match self {
            Preset::Crypto => "Crypto",
            Preset::File => "File",
            Preset::Network => "Network",
            Preset::Intents => "Intents",
            Preset::Prefs => "Prefs",
            Preset::WebView => "WebView",
            Preset::Jni => "JNI registrations",
        }
    }

    /// The id in script events (`"p"`), saved lines and script file names.
    pub fn id(self) -> &'static str {
        match self {
            Preset::Crypto => "crypto",
            Preset::File => "file",
            Preset::Network => "network",
            Preset::Intents => "intents",
            Preset::Prefs => "prefs",
            Preset::WebView => "webview",
            Preset::Jni => "jni",
        }
    }

    /// The preset with exactly this [`Preset::id`].
    pub fn from_id(id: &str) -> Option<Preset> {
        Preset::ALL.into_iter().find(|p| p.id() == id)
    }
}

/// One recorded call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceEvent {
    /// The device's clock, in ms since the Unix epoch.
    pub at_ms: i64,
    pub preset: Preset,
    /// `class.method`, at most [`API_MAX_CHARS`].
    pub api: String,
    /// At most [`MAX_ARGS`], each at most [`ARG_MAX_CHARS`].
    pub args: Vec<String>,
    /// At most [`ARG_MAX_CHARS`].
    pub ret: Option<String>,
    /// The calling thread's id.
    pub thread: Option<u32>,
}

impl TraceEvent {
    /// The event with every field within its cap.
    pub(crate) fn capped(mut self) -> TraceEvent {
        self.api = plain_chars(&self.api, API_MAX_CHARS);
        self.args.truncate(MAX_ARGS);
        for arg in &mut self.args {
            *arg = plain_chars(arg, ARG_MAX_CHARS);
        }
        self.ret = self.ret.map(|r| plain_chars(&r, ARG_MAX_CHARS));
        self
    }
}

/// The API name of a JNI registration event (`jni.js`).
pub const JNI_API: &str = "JNIEnv.RegisterNatives";
/// Longest module name [`jni_target`] takes, in chars (a file name).
pub const MODULE_MAX_CHARS: usize = 255;
/// Most hex digits of a JNI event's offset (a `u64`).
const OFFSET_MAX_DIGITS: usize = 16;

/// The library and runtime offset (the function's address − the module's
/// `base`) of a JNI registration event, whose `args` are
/// `[class, method, signature, module, "0x<offset>"]` and which has no
/// return value. `None` for any other event, or when the module isn't a
/// plain file name or the offset isn't `0x` and 1 to 16 hex digits. The
/// event is untrusted (the app's process can send anything): the module
/// is only ever compared with the workbench's library names.
pub fn jni_target(e: &TraceEvent) -> Option<(String, u64)> {
    if e.preset != Preset::Jni || e.ret.is_some() {
        return None;
    }
    let [_, _, _, module, offset] = e.args.as_slice() else {
        return None;
    };
    let plain_name = !module.is_empty()
        && module.chars().count() <= MODULE_MAX_CHARS
        && module != "."
        && module != ".."
        && !module.contains(['/', '\\'])
        && !module.chars().any(char::is_control);
    if !plain_name {
        return None;
    }
    let digits = offset.strip_prefix("0x")?;
    if digits.is_empty()
        || digits.len() > OFFSET_MAX_DIGITS
        || !digits.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let offset = u64::from_str_radix(digits, 16).ok()?;
    Some((module.clone(), offset))
}

/// One saved line (JSON without a newline) for a session attachment, capped.
pub fn trace_line(e: &TraceEvent) -> String {
    // Serializing strings and integers can't fail.
    serde_json::to_string(&e.clone().capped()).unwrap_or_default()
}

/// A saved line read back: `None` when it is longer than [`MAX_LINE`] or
/// isn't an event; the fields are capped.
pub fn parse_trace_line(line: &str) -> Option<TraceEvent> {
    if line.len() > MAX_LINE {
        return None;
    }
    serde_json::from_str::<TraceEvent>(line)
        .ok()
        .map(TraceEvent::capped)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event() -> TraceEvent {
        TraceEvent {
            at_ms: 1_734_400_000_123,
            preset: Preset::WebView,
            api: "android.webkit.WebView.loadUrl".into(),
            args: vec!["https://example.com/\"x\"?a=1&b=<2>".into(), "é".into()],
            ret: None,
            thread: Some(4242),
        }
    }

    #[test]
    fn trace_line_roundtrips() {
        let e = event();
        let line = trace_line(&e);
        assert!(!line.contains('\n'), "{line}");
        assert_eq!(parse_trace_line(&line), Some(e));
        let with_ret = TraceEvent {
            ret: Some("true".into()),
            thread: None,
            preset: Preset::Crypto,
            ..event()
        };
        assert_eq!(parse_trace_line(&trace_line(&with_ret)), Some(with_ret));
    }

    #[test]
    fn saved_lines_are_capped_and_checked() {
        let mut big = event();
        big.api = "a".repeat(1000);
        big.args = vec!["é".repeat(1000); 20];
        big.ret = Some("r".repeat(1000));
        let back = parse_trace_line(&serde_json::to_string(&big).unwrap_or_default());
        let Some(back) = back else {
            panic!("not parsed")
        };
        assert_eq!(back.api.chars().count(), API_MAX_CHARS);
        assert_eq!(back.args.len(), MAX_ARGS);
        assert!(back.args.iter().all(|a| a.chars().count() == ARG_MAX_CHARS));
        assert_eq!(back.ret.map(|r| r.chars().count()), Some(ARG_MAX_CHARS));
        for bad in [
            "",
            "{}",
            "not json",
            r#"{"at_ms":1,"preset":"nope","api":"a","args":[],"ret":null,"thread":null}"#,
        ] {
            assert_eq!(parse_trace_line(bad), None, "{bad:?}");
        }
        let huge = format!(
            r#"{{"at_ms":1,"preset":"file","api":"{}","args":[],"ret":null,"thread":null}}"#,
            "a".repeat(crate::MAX_LINE)
        );
        assert_eq!(parse_trace_line(&huge), None);
    }

    #[test]
    fn presets_have_ids_and_labels() {
        let ids: Vec<&str> = Preset::ALL.iter().map(|p| p.id()).collect();
        assert_eq!(
            ids,
            [
                "crypto", "file", "network", "intents", "prefs", "webview", "jni"
            ]
        );
        let labels: Vec<&str> = Preset::ALL.iter().map(|p| p.label()).collect();
        assert_eq!(
            labels,
            [
                "Crypto",
                "File",
                "Network",
                "Intents",
                "Prefs",
                "WebView",
                "JNI registrations"
            ]
        );
        for p in Preset::ALL {
            assert_eq!(Preset::from_id(p.id()), Some(p));
            assert_eq!(
                serde_json::to_string(&p).unwrap_or_default(),
                format!("\"{}\"", p.id())
            );
        }
        assert_eq!(Preset::from_id("Crypto"), None);
    }

    fn jni(args: &[&str]) -> TraceEvent {
        TraceEvent {
            at_ms: 1,
            preset: Preset::Jni,
            api: JNI_API.into(),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            ret: None,
            thread: Some(3),
        }
    }

    const GOOD: [&str; 5] = [
        "com.example.app.Main",
        "nativeCall",
        "(Ljava/lang/String;)I",
        "libfoo.so",
        "0x1f2c0",
    ];

    #[test]
    fn jni_target_parses_module_and_hex_offset() {
        assert_eq!(
            jni_target(&jni(&GOOD)),
            Some(("libfoo.so".to_owned(), 0x1f2c0))
        );
        let mut upper = GOOD;
        upper[4] = "0xABCDEF0123456789";
        assert_eq!(
            jni_target(&jni(&upper)),
            Some(("libfoo.so".to_owned(), 0xABCD_EF01_2345_6789))
        );
        for (at, bad) in [
            (3, ""),
            (3, "../libfoo.so"),
            (3, "lib/foo.so"),
            (3, "lib\\foo.so"),
            (3, ".."),
            (4, ""),
            (4, "0x"),
            (4, "1f2c0"),
            (4, "0X1f"),
            (4, "0x-1"),
            (4, "0x+1"),
            (4, "0x1f 2"),
            (4, "0x10000000000000000"),
            (4, "0x0000000000000000001"),
            (4, "null"),
        ] {
            let mut args = GOOD;
            if let Some(slot) = args.get_mut(at) {
                *slot = bad;
            }
            assert_eq!(jni_target(&jni(&args)), None, "{at}: {bad:?}");
        }
        let long = "l".repeat(MODULE_MAX_CHARS + 1);
        let mut args = GOOD;
        args[3] = &long;
        assert_eq!(jni_target(&jni(&args)), None);
        // Another preset, another shape, a return value: not a JNI row.
        let other = TraceEvent {
            preset: Preset::File,
            ..jni(&GOOD)
        };
        assert_eq!(jni_target(&other), None);
        assert_eq!(jni_target(&jni(&GOOD[..4])), None);
        let mut six = GOOD.to_vec();
        six.push("x");
        assert_eq!(jni_target(&jni(&six)), None);
        let with_ret = TraceEvent {
            ret: Some("0".into()),
            ..jni(&GOOD)
        };
        assert_eq!(jni_target(&with_ret), None);
    }

    #[test]
    fn jni_event_has_names_and_offset_only() {
        // What jni.js sends, read as the host reads it: the five names and
        // the offset, no return value.
        let line = format!(
            r#"{{"type":"send","payload":{{"aemu":1,"kind":"trace","p":"jni","api":"{JNI_API}","args":["com.example.app.Main","nativeCall","(Ljava/lang/String;)I","libfoo.so","0x1f2c0"],"ret":null,"tid":9,"ts":5}}}}"#
        );
        let crate::InjectLine::Event(crate::ScriptEvent::Trace(e)) =
            crate::parse_inject_line(&line)
        else {
            panic!("not a trace event: {line}");
        };
        assert_eq!(e.preset, Preset::Jni);
        assert_eq!(e.args, GOOD.map(String::from).to_vec());
        assert_eq!(e.ret, None);
        assert_eq!(jni_target(&e), Some(("libfoo.so".into(), 0x1f2c0)));
        // The script itself sends those five and nothing it reads from the
        // app's memory beyond the names (no argument values, no bytes).
        let js = crate::bundle::JNI.source;
        assert!(
            js.contains("trace(P, API, [className, name, signature, moduleName, offset], null)"),
            "{js}"
        );
        for banned in ["readByteArray", "readU8", "readUtf16String", "hexdump"] {
            assert!(!js.contains(banned), "{banned}");
        }
    }

    /// A small xorshift generator for the seeded tests.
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
    fn jni_event_mutations_never_panic() {
        let seeds = [
            format!(
                r#"{{"type":"send","payload":{{"aemu":1,"kind":"trace","p":"jni","api":"{JNI_API}","args":["a.B","m","()V","libfoo.so","0x10"],"ret":null,"tid":1,"ts":5}}}}"#
            ),
            trace_line(&jni(&GOOD)),
        ];
        const BYTES: &[u8] = b"0x/\\\".,:[]{}abcfFXn \xc3\xa9\x00";
        let mut rng = Rng(0x5EED_007A_5C00_0010);
        for i in 0..10_000 {
            let seed = seeds
                .get(rng.below(seeds.len()))
                .cloned()
                .unwrap_or_default();
            let mut b = seed.into_bytes();
            match i % 3 {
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
                _ => {
                    for _ in 0..=rng.below(6) {
                        let at = rng.below(b.len() + 1);
                        b.insert(at, u8::try_from(rng.below(256)).unwrap_or(0));
                    }
                }
            }
            let text = String::from_utf8_lossy(&b);
            if let crate::InjectLine::Event(crate::ScriptEvent::Trace(e)) =
                crate::parse_inject_line(&text)
                && let Some((module, _)) = jni_target(&e)
            {
                assert!(!module.is_empty() && !module.contains('/'));
            }
            if let Some(e) = parse_trace_line(&text)
                && let Some((module, _)) = jni_target(&e)
            {
                assert!(!module.is_empty() && !module.contains('/'));
            }
        }
    }
}
