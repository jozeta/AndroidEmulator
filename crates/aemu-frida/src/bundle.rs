//! The JavaScript we inject with `frida-inject`, packed into Frida's
//! multi-module package format. Frida 17 no longer bundles the Java bridge,
//! so every script carries the vendored, unmodified `frida-java-bridge`
//! (`js/vendor/frida-java-bridge`, see its `VERSION`) and our `buffer` shim.
//! Everything is compiled in with `include_str!`: nothing is downloaded,
//! built by a JS tool or evaluated from elsewhere.
//!
//! The format is what frida-gum's `gumquickscriptbackend.c` reads:
//! `"📦\n"`, then one header line `"<size> <path>"` per asset (size in
//! bytes) with a `"\n↻ <alias>"` line after it for each alias, then
//! `"\n✄\n"` and the assets joined by `"\n✄\n"`. The first `.js` asset is
//! the entry point. A trailing `"\n✄\n"` would start a second program, so
//! there is none.

use crate::script::{
    MAX_BUNDLE_BYTES, MAX_SCRIPT_BYTES, RunNonce, ScriptError, js_string, valid_script_name,
};
use crate::trace::Preset;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

/// The vendored `frida-java-bridge` release.
pub const BRIDGE_VERSION: &str = "7.1.0";

/// One module of a package: its absolute path and its source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsAsset {
    pub path: &'static str,
    pub source: &'static str,
}

/// Packs `entry` (first) and `modules` into one package. `aliases` are
/// `(alias, path)` pairs; each alias is listed after the asset at `path`.
/// Every input is one of our constants: a path or alias holding `\n`, or an
/// alias naming no asset, panics in debug builds (tests).
pub fn pack(entry: &JsAsset, modules: &[JsAsset], aliases: &[(&str, &str)]) -> String {
    let assets: Vec<(&str, &str)> = std::iter::once(entry)
        .chain(modules)
        .map(|a| (a.path, a.source))
        .collect();
    pack_sources(&assets, aliases)
}

/// [`pack`] over `(path, source)` pairs, the first being the entry.
pub(crate) fn pack_sources(assets: &[(&str, &str)], aliases: &[(&str, &str)]) -> String {
    for (alias, path) in aliases {
        debug_assert!(!alias.contains('\n'), "alias {alias:?} holds a newline");
        debug_assert!(
            assets.iter().any(|(p, _)| p == path),
            "alias {alias:?} names no packed asset ({path})"
        );
    }
    let mut out = String::from("📦\n");
    for (i, (path, source)) in assets.iter().enumerate() {
        debug_assert!(!path.contains('\n'), "path {path:?} holds a newline");
        // frida-gum refuses an asset of size 0.
        debug_assert!(!source.is_empty(), "{path} is empty");
        if i > 0 {
            out.push('\n');
        }
        out.push_str(&format!("{} {path}", source.len()));
        for (alias, _) in aliases.iter().filter(|(_, p)| p == path) {
            out.push_str("\n↻ ");
            out.push_str(alias);
        }
    }
    for (_, source) in assets {
        out.push_str(DELIMITER);
        out.push_str(source);
    }
    out
}

/// Separates the header from the first asset and each asset from the next.
const DELIMITER: &str = "\n✄\n";

macro_rules! js {
    ($path:expr) => {
        JsAsset {
            path: concat!("/", $path),
            source: include_str!(concat!("../js/", $path)),
        }
    };
}

macro_rules! bridge {
    ($file:literal) => {
        js!(concat!("vendor/frida-java-bridge/", $file))
    };
}

const BRIDGE_ENTRY: &str = "/vendor/frida-java-bridge/index.js";
const BUFFER_SHIM: &str = "/shim/buffer.js";

/// The vendored bridge: `index.js` and every module of `lib/`.
const BRIDGE: [JsAsset; 16] = [
    bridge!("index.js"),
    bridge!("lib/alloc.js"),
    bridge!("lib/android.js"),
    bridge!("lib/api.js"),
    bridge!("lib/class-factory.js"),
    bridge!("lib/class-model.js"),
    bridge!("lib/env.js"),
    bridge!("lib/jvm.js"),
    bridge!("lib/jvmti.js"),
    bridge!("lib/lru.js"),
    bridge!("lib/machine-code.js"),
    bridge!("lib/memoize.js"),
    bridge!("lib/mkdex.js"),
    bridge!("lib/result.js"),
    bridge!("lib/types.js"),
    bridge!("lib/vm.js"),
];

/// Bare names our scripts and the bridge import.
pub(crate) const ALIASES: [(&str, &str); 2] =
    [("frida-java-bridge", BRIDGE_ENTRY), ("buffer", BUFFER_SHIM)];

const UNPIN: JsAsset = js!("unpin.js");
const ROOT: JsAsset = js!("bypass/root.js");
const SCREENSHOTS: JsAsset = js!("bypass/screenshots.js");
const ANTIFRIDA: JsAsset = js!("bypass/antifrida.js");
const EMULATOR: JsAsset = js!("bypass/emulator.js");
/// The SystemProperties.get hook the Root and Emulator parts share.
const PROPS: JsAsset = js!("bypass/props.js");
/// The File.exists hook the Root and Emulator parts share.
const FILES: JsAsset = js!("bypass/files.js");
/// The native hook helpers the Frida-detection, Emulator and Flutter parts
/// share.
const NATIVE: JsAsset = js!("bypass/native.js");
const FLUTTER: JsAsset = js!("bypass/flutter.js");
/// Where the generated Flutter pattern table is packed.
pub(crate) const FLUTTER_TABLE_PATH: &str = "/bypass/flutter_patterns.js";
/// The Flutter part's shared modules: the native helpers and the pattern
/// table, generated once from `FLUTTER_PATTERNS` (D15.3).
static FLUTTER_SHARED: LazyLock<[JsAsset; 2]> = LazyLock::new(|| {
    static TABLE: LazyLock<String> = LazyLock::new(crate::flutter_patterns::patterns_js);
    [
        NATIVE,
        JsAsset {
            path: FLUTTER_TABLE_PATH,
            source: TABLE.as_str(),
        },
    ]
});

/// A note the Emulator part always shows (D2.3).
pub const NOTE_ATTESTATION: &str =
    "Hardware-backed key attestation and Play Integrity can't be faked on an emulator.";
/// A note the Emulator part always shows (D2.3).
pub const NOTE_PROC_FILES: &str = "/proc/cpuinfo and /proc/tty/drivers contents aren't changed.";
/// A note the Frida-detection part always shows (D2.2).
pub const NOTE_DEFAULT_PORT: &str = "Frida's default port (27042) needs no hiding: our server is off by default and listens on a random port.";
/// The Emulator part's report entry: `Build` fields are set as the app
/// starts, since the compiler may inline them (D2.3).
pub const NOTE_BUILD_AT_START: &str = "Build fields set at start";
/// The Frida-detection part's missing entry when `strstr` can't be hooked
/// through a CModule (D2.2).
pub const NOTE_STRING_CHECKS: &str = "String checks not covered";
const COMMON: JsAsset = js!("trace/common.js");
const BUFFER: JsAsset = js!("shim/buffer.js");

/// One part of a bypass run: our own generic hooks (decision 7). Parts
/// combine in one run; the core restarts an app with the union of its
/// bypass run's parts and the new ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BypassPart {
    /// Certificate-pinning bypass (`unpin.js`).
    Unpin,
    /// Root-detection bypass (`bypass/root.js`).
    Root,
    /// Screenshot-block bypass (`bypass/screenshots.js`).
    Screenshots,
    /// Frida-detection bypass (`bypass/antifrida.js`).
    AntiFrida,
    /// Emulator-detection bypass (`bypass/emulator.js`).
    Emulator,
    /// Flutter's own TLS verification (`bypass/flutter.js`, M7 F15).
    Flutter,
}

impl BypassPart {
    /// Every part, in display and packing order.
    pub const ALL: [BypassPart; 6] = [
        BypassPart::Unpin,
        BypassPart::Root,
        BypassPart::Screenshots,
        BypassPart::AntiFrida,
        BypassPart::Emulator,
        BypassPart::Flutter,
    ];

    /// The name shown in the UI.
    pub fn label(self) -> &'static str {
        match self {
            BypassPart::Unpin => "Unpin",
            BypassPart::Root => "Root detection",
            BypassPart::Screenshots => "Screenshots",
            BypassPart::AntiFrida => "Frida detection",
            BypassPart::Emulator => "Emulator detection",
            BypassPart::Flutter => "Flutter TLS",
        }
    }

    /// The id in script events (`"part"`) and in serde.
    pub fn id(self) -> &'static str {
        match self {
            BypassPart::Unpin => "unpin",
            BypassPart::Root => "root",
            BypassPart::Screenshots => "screenshots",
            BypassPart::AntiFrida => "antifrida",
            BypassPart::Emulator => "emulator",
            BypassPart::Flutter => "flutter",
        }
    }

    /// The part with exactly this [`BypassPart::id`].
    pub fn from_id(id: &str) -> Option<BypassPart> {
        BypassPart::ALL.into_iter().find(|p| p.id() == id)
    }

    pub(crate) fn asset(self) -> JsAsset {
        match self {
            BypassPart::Unpin => UNPIN,
            BypassPart::Root => ROOT,
            BypassPart::Screenshots => SCREENSHOTS,
            BypassPart::AntiFrida => ANTIFRIDA,
            BypassPart::Emulator => EMULATOR,
            BypassPart::Flutter => FLUTTER,
        }
    }

    /// The shared modules the part imports itself (packed once each).
    fn shared(self) -> &'static [JsAsset] {
        match self {
            BypassPart::Root => &[PROPS, FILES],
            BypassPart::Emulator => &[PROPS, FILES, NATIVE],
            BypassPart::AntiFrida => &[NATIVE],
            BypassPart::Flutter => &*FLUTTER_SHARED,
            BypassPart::Unpin | BypassPart::Screenshots => &[],
        }
    }

    /// How `/bypass/main.js` imports the part.
    fn import(self) -> &'static str {
        match self {
            BypassPart::Unpin => "../unpin.js",
            BypassPart::Root => "./root.js",
            BypassPart::Screenshots => "./screenshots.js",
            BypassPart::AntiFrida => "./antifrida.js",
            BypassPart::Emulator => "./emulator.js",
            BypassPart::Flutter => "./flutter.js",
        }
    }
}

/// The JNI registrations preset (M7 D4.5).
pub(crate) const JNI: JsAsset = js!("trace/jni.js");

/// The inspection runs' event helpers (`ready`, `payload`, `done`).
pub(crate) const INSPECT_RUNTIME: JsAsset = js!("inspect/runtime.js");
/// The class listing (M7 D8.1).
pub(crate) const INSPECT_CLASSES: JsAsset = js!("inspect/classes.js");
/// Watched calls (M7 D8.3–D8.5).
pub(crate) const INSPECT_WATCH: JsAsset = js!("inspect/watch.js");
/// Code the app loads at runtime (M7 D6.1–D6.3).
pub(crate) const INSPECT_DEXDUMP: JsAsset = js!("inspect/dexdump.js");
/// The process memory search (M7 D9.2, D9.3).
pub(crate) const INSPECT_MEMORY: JsAsset = js!("inspect/memory.js");
/// The Android Keystore view (M7 D11.2, D11.3).
pub(crate) const INSPECT_KEYSTORE: JsAsset = js!("inspect/keystore.js");

/// The module of one preset (`/trace/<id>.js`).
fn preset_asset(p: Preset) -> JsAsset {
    match p {
        Preset::Crypto => js!("trace/crypto.js"),
        Preset::File => js!("trace/file.js"),
        Preset::Network => js!("trace/network.js"),
        Preset::Intents => js!("trace/intents.js"),
        Preset::Prefs => js!("trace/prefs.js"),
        Preset::WebView => js!("trace/webview.js"),
        Preset::Jni => JNI,
    }
}

/// `first`, then the shared modules every package needs.
pub(crate) fn with_runtime(first: &[JsAsset]) -> Vec<JsAsset> {
    let mut modules = first.to_vec();
    modules.extend(BRIDGE);
    modules.push(BUFFER);
    modules
}

/// The assets of `chosen` parts and the shared modules they import, each
/// once, after `common.js`.
pub(crate) fn part_assets(chosen: &[BypassPart]) -> Vec<JsAsset> {
    let mut first = vec![COMMON];
    first.extend(chosen.iter().map(|p| p.asset()));
    for shared in chosen.iter().flat_map(|p| p.shared()) {
        if !first.contains(shared) {
            first.push(*shared);
        }
    }
    first
}

/// The pinning bypass alone: [`bypass_bundle`] of [`BypassPart::Unpin`].
pub fn unpin_bundle() -> String {
    bypass_bundle(&[BypassPart::Unpin])
}

/// A bypass run of `parts` (each once, in [`BypassPart::ALL`] order). The
/// entry `/bypass/main.js` is generated: it imports `common.js` and the
/// chosen parts, which install their hooks as they are evaluated (imports
/// first, in order), then sends `ready` once. With no part it only sends
/// `ready` (the core never runs that).
pub fn bypass_bundle(parts: &[BypassPart]) -> String {
    let chosen: Vec<BypassPart> = BypassPart::ALL
        .into_iter()
        .filter(|p| parts.contains(p))
        .collect();
    let mut main = String::from("import { sendReport } from '../trace/common.js';\n");
    for p in &chosen {
        main.push_str(&format!("import '{}';\n", p.import()));
    }
    main.push_str("sendReport({ kind: 'ready' });\n");
    let first = part_assets(&chosen);
    let mut assets = vec![("/bypass/main.js", main.as_str())];
    assets.extend(with_runtime(&first).iter().map(|a| (a.path, a.source)));
    pack_sources(&assets, &ALIASES)
}

const RUNNER: JsAsset = js!("custom/runner.js");

/// A custom script run (M6 decision 3): the user's `source`, named `name`
/// ([`valid_script_name`]), with the bypass parts `also` (each once, in
/// [`BypassPart::ALL`] order).
///
/// The entry `/custom/main.js` is generated: it imports `/custom/nonce.js`
/// first (which hands the run's `nonce` to `common.js`, so every event of
/// ours carries it from the first one on), then the chosen parts (which
/// place their hooks and report as in a bypass run), then
/// `/custom/runner.js` and `/custom/source.js`, and calls
/// `run("/user/<name>.js", source)`. `/custom/source.js` is
/// `export default <JSON string literal>;`: the source is never spliced in
/// as code, and only the runner hands it to `Script.evaluate`, which runs
/// it as a strict global script. The name is checked first, then the
/// source (not blank, at most [`MAX_SCRIPT_BYTES`], no NUL), then the
/// package (at most [`MAX_BUNDLE_BYTES`]).
pub fn script_bundle(
    name: &str,
    source: &str,
    also: &[BypassPart],
    nonce: &RunNonce,
) -> Result<String, ScriptError> {
    if !valid_script_name(name) {
        return Err(ScriptError::BadName);
    }
    if source.trim().is_empty() {
        return Err(ScriptError::Empty);
    }
    if source.len() > MAX_SCRIPT_BYTES {
        return Err(ScriptError::TooLarge);
    }
    if source.contains('\0') {
        return Err(ScriptError::Nul);
    }
    let chosen: Vec<BypassPart> = BypassPart::ALL
        .into_iter()
        .filter(|p| also.contains(p))
        .collect();
    let mut main = String::from("import './nonce.js';\n");
    for p in &chosen {
        main.push_str(&format!("import '..{}';\n", p.asset().path));
    }
    main.push_str("import { run } from './runner.js';\n");
    main.push_str("import source from './source.js';\n");
    main.push_str(&format!(
        "run({}, source);\n",
        js_string(&format!("/user/{name}.js"))
    ));
    let literal = format!("export default {};\n", js_string(source));
    let stamp = format!(
        "import {{ setNonce }} from '../trace/common.js';\nsetNonce({});\n",
        js_string(nonce.expose())
    );
    let first = part_assets(&chosen);
    let mut assets = vec![
        ("/custom/main.js", main.as_str()),
        ("/custom/nonce.js", stamp.as_str()),
        (RUNNER.path, RUNNER.source),
        ("/custom/source.js", literal.as_str()),
    ];
    assets.extend(with_runtime(&first).iter().map(|a| (a.path, a.source)));
    let pkg = pack_sources(&assets, &ALIASES);
    if pkg.len() > MAX_BUNDLE_BYTES {
        return Err(ScriptError::BundleTooLarge);
    }
    Ok(pkg)
}

/// A trace run hooking `presets` (each once, in [`Preset::ALL`] order). The
/// entry `/trace/main.js` is generated: it imports `common.js` and the
/// chosen preset modules and installs them.
pub fn trace_bundle(presets: &[Preset]) -> String {
    let chosen: Vec<Preset> = Preset::ALL
        .into_iter()
        .filter(|p| presets.contains(p))
        .collect();
    let mut main = String::from("import { start } from './common.js';\n");
    for p in &chosen {
        main.push_str(&format!("import {id} from './{id}.js';\n", id = p.id()));
    }
    let names: Vec<&str> = chosen.iter().map(|p| p.id()).collect();
    main.push_str(&format!("start([{}]);\n", names.join(", ")));
    let mut first = vec![COMMON];
    first.extend(chosen.iter().map(|p| preset_asset(*p)));
    let mut assets = vec![("/trace/main.js", main.as_str())];
    assets.extend(with_runtime(&first).iter().map(|a| (a.path, a.source)));
    pack_sources(&assets, &ALIASES)
}

#[cfg(test)]
#[path = "bundle_tests.rs"]
mod tests;
