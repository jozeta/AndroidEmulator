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
}

impl Preset {
    /// Every preset, in display order.
    pub const ALL: [Preset; 6] = [
        Preset::Crypto,
        Preset::File,
        Preset::Network,
        Preset::Intents,
        Preset::Prefs,
        Preset::WebView,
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
            ["crypto", "file", "network", "intents", "prefs", "webview"]
        );
        let labels: Vec<&str> = Preset::ALL.iter().map(|p| p.label()).collect();
        assert_eq!(
            labels,
            ["Crypto", "File", "Network", "Intents", "Prefs", "WebView"]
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
}
