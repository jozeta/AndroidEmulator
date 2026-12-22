use super::*;
use crate::{InjectLine, ScriptEvent, parse_inject_line};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// One asset as frida-gum reads it back.
#[derive(Debug)]
struct Parsed {
    name: String,
    data: String,
    aliases: Vec<String>,
}

/// Reads a package the way `gumquickscriptbackend.c` does, but strictly:
/// sizes in bytes and above zero, each name and alias once, no NUL, no
/// trailing delimiter (which would start a second program).
fn parse_like_gum(pkg: &str) -> Result<Vec<Parsed>, String> {
    const DELIM: &str = "\n✄\n";
    let rest = pkg.strip_prefix("📦\n").ok_or("no package marker")?;
    let header_end = rest.find(DELIM).ok_or("no delimiter")?;
    let (header, mut body) = rest.split_at(header_end);
    let mut out: Vec<Parsed> = Vec::new();
    let mut sizes = Vec::new();
    for line in header.split('\n') {
        if let Some(alias) = line.strip_prefix("↻ ") {
            out.last_mut()
                .ok_or("alias first")?
                .aliases
                .push(alias.into());
            continue;
        }
        let (size, name) = line.split_once(' ').ok_or(format!("bad line {line:?}"))?;
        let size: usize = size.parse().map_err(|_| format!("bad size {line:?}"))?;
        if size == 0 {
            return Err(format!("empty asset {name}"));
        }
        sizes.push(size);
        out.push(Parsed {
            name: name.into(),
            data: String::new(),
            aliases: Vec::new(),
        });
    }
    for (asset, size) in out.iter_mut().zip(sizes) {
        body = body.strip_prefix(DELIM).ok_or("missing delimiter")?;
        if body.len() < size || !body.is_char_boundary(size) {
            return Err(format!("{} runs past the end", asset.name));
        }
        let (data, after) = body.split_at(size);
        asset.data = data.into();
        body = after;
    }
    if !body.is_empty() {
        return Err(format!("trailing bytes: {:?}", body.get(..20)));
    }
    let mut seen = BTreeSet::new();
    for a in &out {
        if a.data.contains('\0') {
            return Err(format!("NUL in {}", a.name));
        }
        for n in std::iter::once(&a.name).chain(&a.aliases) {
            if !seen.insert(n.clone()) {
                return Err(format!("{n} twice"));
            }
        }
    }
    Ok(out)
}

/// The module specifiers a source imports (`import … from '…'`,
/// `export … from '…'`, `} from '…'` and `import '…'`).
fn imports(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in src.lines() {
        let t = line.trim_start();
        let is_stmt = t.starts_with("import ")
            || t.starts_with("import{")
            || t.starts_with("export ")
            || t.starts_with("} from ");
        if !is_stmt {
            continue;
        }
        let spec_start = t
            .find(" from '")
            .map(|i| i + " from '".len())
            .or_else(|| t.find(" from \"").map(|i| i + " from \"".len()))
            .or_else(|| t.strip_prefix("import '").map(|_| "import '".len()));
        if let Some(start) = spec_start {
            let rest = t.get(start..).unwrap_or_default();
            if let Some(end) = rest.find(['\'', '"']) {
                out.push(rest.get(..end).unwrap_or_default().to_owned());
            }
        }
    }
    out
}

/// `gum_es_program_normalize_module_name`: bare names are looked up as they
/// are; relative ones resolve against the importer's folder.
fn normalize(base: &str, spec: &str) -> String {
    if !spec.starts_with('.') {
        return spec.to_owned();
    }
    let mut dir = base
        .rsplit_once('/')
        .map(|(d, _)| d)
        .unwrap_or("")
        .to_owned();
    let mut cursor = spec;
    loop {
        if let Some(r) = cursor.strip_prefix("./") {
            cursor = r;
        } else if let Some(r) = cursor.strip_prefix("../") {
            dir = dir
                .rsplit_once('/')
                .map(|(d, _)| d)
                .unwrap_or("")
                .to_owned();
            cursor = r;
        } else {
            break;
        }
    }
    format!("{dir}/{cursor}")
}

/// Parses `pkg`, checks that `entry` is first and that every import of
/// every asset resolves to a packed path or alias. Returns the assets.
fn check_package(pkg: &str, entry: &str) -> Vec<Parsed> {
    let assets = match parse_like_gum(pkg) {
        Ok(a) => a,
        Err(e) => panic!("malformed package: {e}"),
    };
    assert_eq!(assets.first().map(|a| a.name.as_str()), Some(entry));
    let names: BTreeSet<&str> = assets
        .iter()
        .flat_map(|a| std::iter::once(a.name.as_str()).chain(a.aliases.iter().map(String::as_str)))
        .collect();
    for a in &assets {
        for spec in imports(&a.data) {
            let target = normalize(&a.name, &spec);
            assert!(
                names.contains(target.as_str()),
                "{} imports {spec:?} ({target}), which isn't packed",
                a.name
            );
        }
    }
    assets
}

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Every file under `dir`, as paths relative to it with `/`.
fn files_under(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            panic!("can't read {}", d.display())
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Ok(rel) = p.strip_prefix(dir) {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    out.sort();
    out
}

/// Our own scripts (everything under `js/` but the vendored bridge).
fn own_scripts() -> Vec<(String, String)> {
    let js = crate_dir().join("js");
    files_under(&js)
        .into_iter()
        .filter(|f| !f.starts_with("vendor/"))
        .map(|f| {
            let src = std::fs::read_to_string(js.join(&f)).unwrap_or_default();
            (f, src)
        })
        .collect()
}

fn script(rel: &str) -> String {
    let path = crate_dir().join("js").join(rel);
    match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => panic!("{}: {e}", path.display()),
    }
}

/// `src` without `//` line comments and `/* */` block comments (good enough
/// for our own scripts, which hold no `//` inside strings).
fn strip_comments(src: &str) -> String {
    let mut out = String::new();
    let mut rest = src;
    while let Some(i) = rest.find("/*") {
        out.push_str(rest.get(..i).unwrap_or_default());
        rest = rest
            .get(i..)
            .and_then(|r| r.find("*/").map(|j| r.get(j + 2..).unwrap_or_default()))
            .unwrap_or_default();
    }
    out.push_str(rest);
    out.lines()
        .map(|l| match line_comment_start(l) {
            Some(i) => l.get(..i).unwrap_or_default(),
            None => l,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Where a `//` comment starts in `line`, outside '…', "…" and `…` strings.
fn line_comment_start(line: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut prev = '\0';
    for (i, c) in line.char_indices() {
        match quote {
            Some(q) => {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
            }
            None => {
                if c == '/' && prev == '/' {
                    return Some(i - 1);
                }
                if matches!(c, '\'' | '"' | '`') {
                    quote = Some(c);
                }
            }
        }
        prev = if quote.is_some() { '\0' } else { c };
    }
    None
}

#[test]
fn strip_comments_keeps_slashes_inside_strings() {
    assert_eq!(
        strip_comments("a + '://' + b; // note\n// all\nc"),
        "a + '://' + b; \n\nc"
    );
}

/// Where each `a[` (the hooked call's arguments) occurs in `src`: the text
/// just before it, which must be one of `wrappers` (`"len("`, …).
fn bare_arg_uses<'a>(src: &'a str, wrappers: &[&str]) -> Vec<&'a str> {
    let mut bad = Vec::new();
    for (i, _) in src.match_indices("a[") {
        let before = src.get(..i).unwrap_or_default();
        // An identifier ending in `a` (e.g. `data[`) isn't the arguments.
        if before
            .chars()
            .last()
            .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '$' || c == '.')
        {
            continue;
        }
        if !wrappers.iter().any(|w| before.ends_with(w)) {
            let from = i.saturating_sub(30);
            bad.push(src.get(from..i + 6).unwrap_or_default());
        }
    }
    bad
}

#[test]
fn pack_matches_the_gum_format() {
    let entry = JsAsset {
        path: "/main.js",
        source: "import x from 'dep';\nx();",
    };
    let dep = JsAsset {
        path: "/node_modules/dep/index.js",
        source: "export default () => 'é';",
    };
    // Sizes are bytes of UTF-8, not chars.
    assert_eq!(dep.source.chars().count(), 25);
    assert_eq!(dep.source.len(), 26);
    let got = pack(&entry, &[dep], &[("dep", "/node_modules/dep/index.js")]);
    let want = "📦\n\
                25 /main.js\n\
                26 /node_modules/dep/index.js\n\
                ↻ dep\n\
                ✄\n\
                import x from 'dep';\nx();\n\
                ✄\n\
                export default () => 'é';";
    assert_eq!(got, want);
    let assets = check_package(&got, "/main.js");
    assert_eq!(assets.len(), 2);
    assert_eq!(assets.get(1).map(|a| a.data.as_str()), Some(dep.source));
}

#[test]
fn pack_puts_aliases_after_their_asset() {
    let a = JsAsset {
        path: "/a.js",
        source: "import 'b'; import 'c';",
    };
    let b = JsAsset {
        path: "/lib/b.js",
        source: "export const b = 1;",
    };
    let c = JsAsset {
        path: "/lib/c.js",
        source: "export const c = 2;",
    };
    let got = pack(
        &a,
        &[b, c],
        &[("c", "/lib/c.js"), ("b", "/lib/b.js"), ("bee", "/lib/b.js")],
    );
    let header = got.split("\n✄\n").next().unwrap_or_default();
    assert_eq!(
        header,
        "📦\n23 /a.js\n19 /lib/b.js\n↻ b\n↻ bee\n19 /lib/c.js\n↻ c"
    );
    let assets = check_package(&got, "/a.js");
    let aliases: Vec<Vec<String>> = assets.iter().map(|a| a.aliases.clone()).collect();
    assert_eq!(
        aliases,
        [vec![], vec!["b".to_owned(), "bee".into()], vec!["c".into()]]
    );
}

#[test]
#[cfg(debug_assertions)]
#[should_panic]
fn pack_refuses_a_newline_in_a_path() {
    let a = JsAsset {
        path: "/a\n.js",
        source: "1",
    };
    let _ = pack(&a, &[], &[]);
}

#[test]
#[cfg(debug_assertions)]
#[should_panic]
fn pack_refuses_an_alias_without_its_asset() {
    let a = JsAsset {
        path: "/a.js",
        source: "1",
    };
    let _ = pack(&a, &[], &[("x", "/nope.js")]);
}

/// Every non-empty choice of bypass parts.
fn part_choices() -> Vec<Vec<BypassPart>> {
    (1u8..(1 << BypassPart::ALL.len()))
        .map(|mask| {
            BypassPart::ALL
                .into_iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, p)| p)
                .collect()
        })
        .collect()
}

/// The packed module of one part.
fn part_path(p: BypassPart) -> &'static str {
    match p {
        BypassPart::Unpin => "/unpin.js",
        BypassPart::Root => "/bypass/root.js",
        BypassPart::Screenshots => "/bypass/screenshots.js",
        BypassPart::AntiFrida => "/bypass/antifrida.js",
        BypassPart::Emulator => "/bypass/emulator.js",
        BypassPart::Flutter => "/bypass/flutter.js",
    }
}

#[test]
fn bypass_bundle_holds_only_chosen_parts() {
    let pkg = bypass_bundle(&[
        BypassPart::Screenshots,
        BypassPart::Unpin,
        BypassPart::Screenshots,
    ]);
    let assets = check_package(&pkg, "/bypass/main.js");
    let ours: Vec<&str> = assets
        .iter()
        .map(|a| a.name.as_str())
        .filter(|n| !n.starts_with("/vendor/") && !n.starts_with("/shim/"))
        .collect();
    assert_eq!(
        ours,
        [
            "/bypass/main.js",
            "/trace/common.js",
            "/unpin.js",
            "/bypass/screenshots.js"
        ]
    );
    // The entry imports the parts once each, in `BypassPart::ALL` order,
    // and reports `ready` after they were all evaluated.
    let main = assets.first().map(|a| a.data.as_str()).unwrap_or_default();
    assert_eq!(
        imports(main),
        ["../trace/common.js", "../unpin.js", "./screenshots.js"]
    );
    assert_eq!(main.matches("kind: 'ready'").count(), 1);
    assert!(main.rfind("import ") < main.find("kind: 'ready'"));
    // Each choice holds exactly its parts.
    for parts in part_choices() {
        let assets = check_package(&bypass_bundle(&parts), "/bypass/main.js");
        for p in BypassPart::ALL {
            assert_eq!(
                assets.iter().any(|a| a.name == part_path(p)),
                parts.contains(&p),
                "{parts:?} {p:?}"
            );
        }
    }
    // Labels and ids.
    let labels: Vec<&str> = BypassPart::ALL.iter().map(|p| p.label()).collect();
    assert_eq!(
        labels,
        [
            "Unpin",
            "Root detection",
            "Screenshots",
            "Frida detection",
            "Emulator detection",
            "Flutter TLS"
        ]
    );
    for p in BypassPart::ALL {
        assert_eq!(BypassPart::from_id(p.id()), Some(p));
        assert_eq!(
            serde_json::to_string(&p).unwrap_or_default(),
            format!("\"{}\"", p.id())
        );
    }
    assert_eq!(BypassPart::from_id("Root"), None);
}

#[test]
fn bypass_bundle_imports_resolve() {
    let lib = files_under(&crate_dir().join("js/vendor/frida-java-bridge"));
    for parts in part_choices() {
        let assets = check_package(&bypass_bundle(&parts), "/bypass/main.js");
        let names: Vec<&str> = assets.iter().map(|a| a.name.as_str()).collect();
        // Every vendored bridge module is packed (none left out by mistake).
        for f in lib.iter().filter(|f| f.ends_with(".js")) {
            let path = format!("/vendor/frida-java-bridge/{f}");
            assert!(names.contains(&path.as_str()), "{path} not packed");
        }
        assert!(names.contains(&"/shim/buffer.js"), "{names:?}");
        // No trace preset rides along.
        assert!(
            !names
                .iter()
                .any(|n| n.starts_with("/trace/") && *n != "/trace/common.js"),
            "{names:?}"
        );
        // The packed sources are the files on disk, byte for byte; the
        // Flutter pattern table is generated from `FLUTTER_PATTERNS`.
        for a in assets.iter().skip(1) {
            if a.name == FLUTTER_TABLE_PATH {
                assert_eq!(a.data, crate::flutter_patterns::patterns_js());
                continue;
            }
            let rel = a.name.trim_start_matches('/');
            let disk =
                std::fs::read_to_string(crate_dir().join("js").join(rel)).unwrap_or_default();
            assert_eq!(a.data, disk, "{}", a.name);
        }
    }
    // Every part with Java hooks brings the bridge; the Frida-detection
    // and Flutter parts hook only native code.
    for p in BypassPart::ALL {
        let src = script(part_path(p).trim_start_matches('/'));
        assert_eq!(
            imports(&src).contains(&"frida-java-bridge".to_owned()),
            !matches!(p, BypassPart::AntiFrida | BypassPart::Flutter),
            "{p:?}"
        );
    }
    // The shared modules ride along once each, exactly with the parts
    // that import them: props.js and files.js with Root or Emulator,
    // native.js with Frida detection or Emulator.
    for parts in part_choices() {
        let assets = check_package(&bypass_bundle(&parts), "/bypass/main.js");
        let has = |p: BypassPart| parts.contains(&p);
        for (path, want) in [
            (
                "/bypass/props.js",
                has(BypassPart::Root) || has(BypassPart::Emulator),
            ),
            (
                "/bypass/files.js",
                has(BypassPart::Root) || has(BypassPart::Emulator),
            ),
            (
                "/bypass/native.js",
                has(BypassPart::AntiFrida) || has(BypassPart::Emulator) || has(BypassPart::Flutter),
            ),
            (FLUTTER_TABLE_PATH, has(BypassPart::Flutter)),
        ] {
            assert_eq!(
                assets.iter().filter(|a| a.name == path).count(),
                usize::from(want),
                "{parts:?} {path}"
            );
        }
    }
}

#[test]
fn unpin_bundle_unchanged_in_behaviour() {
    // Unpin alone is the bypass bundle of Unpin: the same hooks, the same
    // events, nothing of the other parts.
    assert_eq!(unpin_bundle(), bypass_bundle(&[BypassPart::Unpin]));
    let assets = check_package(&unpin_bundle(), "/bypass/main.js");
    assert!(assets.iter().any(|a| a.name == "/unpin.js"));
    assert!(
        !assets
            .iter()
            .any(|a| a.name.starts_with("/bypass/") && a.name != "/bypass/main.js")
    );
    let unpin = strip_comments(&script("unpin.js"));
    for hook in [
        "'com.android.org.conscrypt.TrustManagerImpl', 'verifyChain'",
        "'com.android.org.conscrypt.TrustManagerImpl', 'checkTrustedRecursive'",
        "'android.net.http.X509TrustManagerExtensions', 'checkServerTrusted'",
        "'android.security.net.config.NetworkSecurityTrustManager', 'checkPins'",
        "'okhttp3.CertificatePinner', 'check'",
        "'okhttp3.CertificatePinner', 'check$okhttp'",
        "'com.squareup.okhttp.CertificatePinner', 'check'",
        "'com.android.org.conscrypt.CertPinManager', 'checkChainPinning'",
        "'android.webkit.WebViewClient', 'onReceivedSslError'",
        "'com.datatheorem.android.trustkit.pinning.OkHostnameVerifier', 'verify'",
    ] {
        assert!(unpin.contains(hook), "unpin.js lost {hook}");
    }
    // Its report names its part; hits carry the host only.
    assert!(unpin.contains(
        "sendReport({ kind: 'hooks', part: 'unpin', hooked: hooked, missing: missing });"
    ));
    assert!(unpin.contains("sendEvent({ kind: 'hit', what: what, host: h });"));
    // The report parses as Unpin's.
    let line = sent(r#"{"aemu":1,"kind":"hooks","part":"unpin","hooked":["a"],"missing":[]}"#);
    assert_eq!(
        parse_inject_line(&line),
        InjectLine::Event(ScriptEvent::HooksReady {
            part: BypassPart::Unpin,
            hooked: vec!["a".into()],
            missing: vec![],
        })
    );
}

/// RootBeer's boolean checks (`com.scottyab.rootbeer.RootBeer`).
const ROOTBEER_CHECKS: [&str; 16] = [
    "isRooted",
    "isRootedWithBusyBoxCheck",
    "isRootedWithoutBusyBoxCheck",
    "detectRootManagementApps",
    "detectPotentiallyDangerousApps",
    "detectRootCloakingApps",
    "detectTestKeys",
    "checkForBusyBoxBinary",
    "checkForSuBinary",
    "checkForMagiskBinary",
    "checkForBinary",
    "checkSuExists",
    "checkForRWPaths",
    "checkForDangerousProps",
    "checkForRootNative",
    "isAnyPackageFromListInstalled",
];

#[test]
fn root_hooks_every_rootbeer_check_named_in_decision_7() {
    let root = strip_comments(&script("bypass/root.js"));
    assert!(root.contains("const ROOTBEER = 'com.scottyab.rootbeer.RootBeer';"));
    for check in ROOTBEER_CHECKS {
        assert!(
            root.contains(&format!("'{check}'")),
            "root.js misses {check}"
        );
    }
    // Each RootBeer check answers false, RootBeerNative.checkForRoot 0.
    assert!(root.contains("ROOTBEER_CHECKS.map((m) => answer(ROOTBEER, m, false))"));
    assert!(root.contains("answer('com.scottyab.rootbeer.RootBeerNative', 'checkForRoot', 0)"));
    // File.exists for su, busybox and magisk names and /sbin/.magisk.
    // File.exists goes through the hook shared with Emulator.
    assert!(root.contains("import { fileExistsSpec, hideFiles } from './files.js';"));
    assert!(root.contains("hideFiles(isRootPath);"));
    assert!(root.contains("    fileExistsSpec(),\n"));
    let files = strip_comments(&script("bypass/files.js"));
    assert!(files.contains("cls: 'java.io.File',"));
    assert!(files.contains("method: 'exists',"));
    assert!(files.contains("hide = fileHidden(this.getAbsolutePath());"));
    for name in ["'su'", "'busybox'", "'magisk'", "'/sbin/.magisk'"] {
        assert!(root.contains(name), "root.js misses {name}");
    }
    // Runtime.exec and ProcessBuilder.start throw for su and `which su`.
    assert!(root.contains("'java.lang.Runtime', 'exec'"));
    assert!(root.contains("'java.lang.ProcessBuilder', 'start'"));
    assert!(root.contains("'java.io.IOException'"));
    assert!(root.contains("words[0] === 'which' && words[1] === 'su'"));
    // Package lookups of RootBeer's lists throw NameNotFoundException.
    assert!(root.contains("'android.content.pm.PackageManager$NameNotFoundException'"));
    assert!(root.contains("'android.app.ApplicationPackageManager', 'getPackageInfo'"));
    for pkg in [
        "'com.topjohnwu.magisk'",
        "'eu.chainfire.supersu'",
        "'com.noshufou.android.su'",
        "'com.koushikdutta.superuser'",
        "'com.devadvance.rootcloak'",
        "'de.robv.android.xposed.installer'",
        "'com.dimonvideo.luckypatcher'",
    ] {
        assert!(root.contains(pkg), "root.js misses {pkg}");
    }
    // Build.TAGS and the system properties.
    assert!(root.contains("Java.use('android.os.Build').TAGS.value = 'release-keys';"));
    // SystemProperties.get goes through the hook shared with Emulator.
    assert!(root.contains("import { answerProps, propsSpec } from './props.js';"));
    assert!(root.contains("answerProps((key) =>"));
    assert!(root.contains("    propsSpec()\n"));
    let props = strip_comments(&script("bypass/props.js"));
    assert!(props.contains("cls: 'android.os.SystemProperties',"));
    assert!(props.contains("method: 'get',"));
    for prop in [
        "'ro.debuggable': '0'",
        "'ro.secure': '1'",
        "'ro.build.tags': 'release-keys'",
        "'ro.build.type': 'user'",
    ] {
        assert!(root.contains(prop), "root.js misses {prop}");
    }
    // libc access, stat, lstat and fopen fail with ENOENT for the su paths.
    for f in ["'access'", "'stat'", "'lstat'", "'fopen'"] {
        assert!(root.contains(f), "root.js misses libc {f}");
    }
    assert!(root.contains("const ENOENT = 2;"));
    assert!(root.contains("this.errno = ENOENT;"));
    // One report for the part; hits carry no app values.
    assert!(root.contains(
        "sendReport({ kind: 'hooks', part: 'root', hooked: hooked.concat(placed), missing: missing.concat(notPlaced) });"
    ));
    assert!(root.contains("hookWhenLoaded("));
    assert!(root.contains("sendEvent({ kind: 'hit', what: what });"));
    assert!(!root.contains("host:"), "root.js sends a host");
}

#[test]
fn root_uses_no_removed_frida_16_api() {
    // Frida 17 dropped the static Module and Memory lookups.
    for (name, src) in own_scripts() {
        let code = strip_comments(&src);
        for gone in [
            "Module.findExportByName",
            "Module.getExportByName",
            "Module.findBaseAddress",
            "Module.getBaseAddress",
            "Module.ensureInitialized",
            "Module.enumerate",
            "Module.findSymbolByName",
            "Memory.read",
            "Memory.write",
            "Process.enumerateModulesSync",
        ] {
            assert!(!code.contains(gone), "{name} uses {gone}");
        }
    }
    let root = strip_comments(&script("bypass/root.js"));
    assert!(root.contains("Process.getModuleByName('libc.so')"));
    assert!(root.contains("libc.findExportByName(name)"));
    assert!(root.contains("args[0].readCString()"));
    // A NULL path is never read.
    assert!(root.contains("args[0].isNull()"));
}

#[test]
fn screenshots_clears_0x2000_in_set_flags_add_flags_and_attributes() {
    let shots = strip_comments(&script("bypass/screenshots.js"));
    assert!(shots.contains("const FLAG_SECURE = 0x2000;"));
    assert!(shots.contains("return flags & ~FLAG_SECURE;"));
    assert!(shots.contains("'android.view.Window', 'setFlags'"));
    assert!(shots.contains("'android.view.Window', 'addFlags'"));
    assert!(shots.contains("'android.view.Window', 'setAttributes'"));
    // setFlags(flags, mask) and addFlags(flags) get the flag cleared;
    // setAttributes(params) its params' flags.
    assert!(shots.contains("ov.call(this, withoutSecure(a[0]), a[1])"));
    assert!(shots.contains("ov.call(this, withoutSecure(a[0]))"));
    assert!(shots.contains("a[0].flags.value = withoutSecure(a[0].flags.value);"));
    // SurfaceView.setSecure always passes false.
    assert!(shots.contains("'android.view.SurfaceView', 'setSecure'"));
    assert!(shots.contains("ov.call(this, false)"));
    // Windows that exist already are cleared on the main thread.
    assert!(shots.contains("const PHONE_WINDOW = 'com.android.internal.policy.PhoneWindow';"));
    assert!(shots.contains("Java.choose(PHONE_WINDOW, {"));
    assert!(shots.contains("Java.scheduleOnMainThread("));
    assert!(shots.contains("w.clearFlags(FLAG_SECURE);"));
    assert!(shots.contains(
        "sendReport({ kind: 'hooks', part: 'screenshots', hooked: hooked.concat(placed), missing: missing.concat(notPlaced) });"
    ));
    assert!(!shots.contains("host:"), "screenshots.js sends a host");
}

#[test]
fn jni_preset_uses_table_slot_215() {
    // jni.js's own text: every bundle carries the vendored bridge, which
    // names _ZN3art symbols (pre-flight #3).
    let js = JNI.source;
    assert!(js.contains("215 * Process.pointerSize"));
    assert!(!js.contains("_ZN3art"));
    assert!(trace_bundle(&[Preset::Jni]).contains(JNI.path));
    assert_eq!(JNI.path, "/trace/jni.js");
    // Only names and offsets: the module and offset of each function, the
    // rate cap of every trace event.
    assert!(js.contains("Process.findModuleByAddress"));
    assert!(js.contains("from './common.js'"));
}

#[test]
fn trace_bundle_holds_only_chosen_presets() {
    let pkg = trace_bundle(&[Preset::Prefs, Preset::Crypto, Preset::Prefs]);
    let assets = check_package(&pkg, "/trace/main.js");
    let traces: Vec<&str> = assets
        .iter()
        .map(|a| a.name.as_str())
        .filter(|n| n.starts_with("/trace/"))
        .collect();
    assert_eq!(
        traces,
        [
            "/trace/main.js",
            "/trace/common.js",
            "/trace/crypto.js",
            "/trace/prefs.js"
        ]
    );
    assert!(!assets.iter().any(|a| a.name == "/unpin.js"));
    let main = assets.first().map(|a| a.data.as_str()).unwrap_or_default();
    assert_eq!(imports(main), ["./common.js", "./crypto.js", "./prefs.js"]);

    // Every preset alone and all together pack and resolve.
    for p in Preset::ALL {
        let assets = check_package(&trace_bundle(&[p]), "/trace/main.js");
        let want = format!("/trace/{}.js", p.id());
        assert!(assets.iter().any(|a| a.name == want), "{want}");
    }
    let all = check_package(&trace_bundle(&Preset::ALL), "/trace/main.js");
    assert_eq!(
        all.iter().filter(|a| a.name.starts_with("/trace/")).count(),
        2 + Preset::ALL.len()
    );
}

#[test]
fn bridge_files_match_version_manifest() {
    let dir = crate_dir().join("js/vendor/frida-java-bridge");
    let version = std::fs::read_to_string(dir.join("VERSION")).unwrap_or_default();
    assert!(version.starts_with(&format!("frida-java-bridge {BRIDGE_VERSION}\n")));
    assert!(
        version.contains(&format!("tag: v{BRIDGE_VERSION} ")),
        "{version}"
    );
    assert!(version.contains("commit: f9d1620947f926fa0f5c8ba2095666be74fb2e36\n"));
    assert!(version.contains("commit date: 2026-11-16"));
    assert!(version.contains("https://github.com/frida/frida-java-bridge"));
    let package = std::fs::read_to_string(dir.join("package.json")).unwrap_or_default();
    assert!(package.contains(&format!("\"version\": \"{BRIDGE_VERSION}\"")));

    let mut listed = BTreeMap::new();
    for line in version.lines() {
        if let Some((hash, file)) = line.split_once("  ")
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            listed.insert(file.to_owned(), hash.to_owned());
        }
    }
    let on_disk: Vec<String> = files_under(&dir)
        .into_iter()
        .filter(|f| f != "VERSION")
        .collect();
    assert_eq!(
        listed.keys().cloned().collect::<Vec<_>>(),
        on_disk,
        "VERSION must list every vendored file"
    );
    for (file, want) in &listed {
        let bytes = std::fs::read(dir.join(file)).unwrap_or_default();
        let got = hex::encode(aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA256,
            &bytes,
        ));
        assert_eq!(&got, want, "{file} differs from the vendored release");
    }
}

#[test]
fn no_script_uses_register_class_or_eval() {
    let scripts = own_scripts();
    let names: Vec<&str> = scripts.iter().map(|s| s.0.as_str()).collect();
    assert!(scripts.len() >= 11, "{names:?}");
    for want in ["bypass/root.js", "bypass/screenshots.js", "unpin.js"] {
        assert!(names.contains(&want), "{want} not checked: {names:?}");
    }
    for (name, src) in &scripts {
        let code = strip_comments(src);
        for bad in ["registerClass", "eval(", "console."] {
            assert!(!code.contains(bad), "{name} uses {bad}");
        }
        // The Function constructor (NativeFunction is Frida's, and fine).
        for (i, _) in code.match_indices("Function(") {
            let before = code.get(..i).and_then(|b| b.chars().next_back());
            assert!(
                before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_'),
                "{name} uses Function("
            );
        }
    }
    for want in [
        "bypass/antifrida.js",
        "bypass/emulator.js",
        "bypass/props.js",
        "bypass/files.js",
        "bypass/native.js",
    ] {
        assert!(names.contains(&want), "{want} not checked: {names:?}");
    }
}

#[test]
fn crypto_preset_never_sends_key_bytes() {
    let crypto = strip_comments(&script("trace/crypto.js"));
    let common = strip_comments(&script("trace/common.js"));
    // Nothing reads key, IV or data bytes.
    for src in [&crypto, &common] {
        for bad in [
            "getEncoded",
            "getIV",
            "getIv",
            "getParameters",
            "readByteArray",
            "hexdump",
            "getKey(",
        ] {
            assert!(!src.contains(bad), "{bad}");
        }
    }
    // Nothing turns values into text.
    for bad in [
        "toString",
        "join(",
        "JSON",
        "Array.from",
        "String(",
        "+ ''",
        "`",
    ] {
        assert!(!crypto.contains(bad), "crypto.js uses {bad}");
    }
    // Every argument of a hooked call is reduced to a name, a length, a
    // number or a class name before it is sent.
    let bad = bare_arg_uses(
        &crypto,
        &[
            "len(",
            "name(",
            "num(",
            "cls(",
            "mode(",
            "algOf(",
            "remaining(",
        ],
    );
    assert!(bad.is_empty(), "crypto.js sends raw arguments: {bad:?}");
    // The object hooked is asked only for its algorithm or type.
    for (i, _) in crypto.match_indices("self.") {
        let at = crypto.get(i..).unwrap_or_default();
        assert!(
            at.starts_with("self.getAlgorithm()") || at.starts_with("self.getType()"),
            "crypto.js reads {:?}",
            at.get(..30)
        );
    }
    // Return values are only lengths.
    assert!(!crypto.contains("=> r"), "crypto.js returns a raw value");
}

#[test]
fn prefs_and_network_presets_never_send_values() {
    let prefs = strip_comments(&script("trace/prefs.js"));
    // a[0] is the key (a name); every other argument is a value, sent only
    // as its type and length.
    let bad = bare_arg_uses(&prefs, &["name(", "shape("]);
    assert!(bad.is_empty(), "prefs.js sends raw arguments: {bad:?}");
    for (i, _) in prefs.match_indices("name(a[") {
        let at = prefs.get(i..).unwrap_or_default();
        assert!(
            at.starts_with("name(a[0])"),
            "prefs.js names a value: {:?}",
            at.get(..12)
        );
    }
    for bad in ["toString", "JSON", "String(", "`"] {
        assert!(!prefs.contains(bad), "prefs.js uses {bad}");
    }

    let network = strip_comments(&script("trace/network.js"));
    for bad in [
        "toString",
        "getQuery",
        "getFile",
        "getRef",
        "query(",
        "header",
        "Header",
        "body(",
        "getRequestProperty",
        "JSON",
    ] {
        assert!(!network.contains(bad), "network.js uses {bad}");
    }

    let intents = strip_comments(&script("trace/intents.js"));
    for bad in [
        "getStringExtra",
        "get(",
        "getString(",
        "toUri",
        "toString",
        "getDataString",
        "getPath",
    ] {
        assert!(!intents.contains(bad), "intents.js uses {bad}");
    }
}

/// One line as `frida-inject` prints a `send(payload)`.
fn sent(payload: &str) -> String {
    format!(r#"{{"type":"send","payload":{payload}}}"#)
}

#[test]
fn script_events_parse_on_the_host() {
    // The shapes our scripts send, field for field.
    let unpin = sent(
        r#"{"aemu":1,"kind":"hooks","part":"unpin","hooked":["com.android.org.conscrypt.TrustManagerImpl.verifyChain"],"missing":["okhttp3.CertificatePinner.check"]}"#,
    );
    assert_eq!(
        parse_inject_line(&unpin),
        InjectLine::Event(ScriptEvent::HooksReady {
            part: BypassPart::Unpin,
            hooked: vec!["com.android.org.conscrypt.TrustManagerImpl.verifyChain".into()],
            missing: vec!["okhttp3.CertificatePinner.check".into()],
        })
    );
    let hit = sent(
        r#"{"aemu":1,"kind":"hit","what":"okhttp3.CertificatePinner.check","host":"api.example.com"}"#,
    );
    assert_eq!(
        parse_inject_line(&hit),
        InjectLine::Event(ScriptEvent::Hit {
            what: "okhttp3.CertificatePinner.check".into(),
            host: Some("api.example.com".into()),
        })
    );
    let hit_no_host = sent(
        r#"{"aemu":1,"kind":"hit","what":"android.security.net.config.NetworkSecurityTrustManager.checkPins","host":null}"#,
    );
    assert!(matches!(
        parse_inject_line(&hit_no_host),
        InjectLine::Event(ScriptEvent::Hit { host: None, .. })
    ));
    let trace = sent(
        r#"{"aemu":1,"kind":"trace","p":"crypto","api":"javax.crypto.Cipher.init","args":["AES/GCM/NoPadding","ENCRYPT_MODE","AES","javax.crypto.spec.GCMParameterSpec"],"ret":null,"tid":4242,"ts":1734400000123}"#,
    );
    let InjectLine::Event(ScriptEvent::Trace(t)) = parse_inject_line(&trace) else {
        panic!("trace not parsed")
    };
    assert_eq!(t.preset, Preset::Crypto);
    assert_eq!(t.api, "javax.crypto.Cipher.init");
    assert_eq!(t.args.len(), 4);
    assert_eq!(
        (t.ret, t.thread, t.at_ms),
        (None, Some(4242), 1_734_400_000_123)
    );
    let numbers = sent(
        r#"{"aemu":1,"kind":"trace","p":"crypto","api":"javax.crypto.Cipher.doFinal","args":["AES/GCM/NoPadding",32],"ret":48,"tid":7,"ts":1}"#,
    );
    let InjectLine::Event(ScriptEvent::Trace(t)) = parse_inject_line(&numbers) else {
        panic!("trace not parsed")
    };
    assert_eq!(
        (t.args.get(1).map(String::as_str), t.ret.as_deref()),
        (Some("32"), Some("48"))
    );
    let dropped = sent(r#"{"aemu":1,"kind":"dropped","n":37}"#);
    assert_eq!(
        parse_inject_line(&dropped),
        InjectLine::Event(ScriptEvent::Dropped(37))
    );
    let ready = sent(r#"{"aemu":1,"kind":"ready"}"#);
    assert_eq!(
        parse_inject_line(&ready),
        InjectLine::Event(ScriptEvent::Ready)
    );

    // The scripts send these kinds and fields.
    let unpin_js = script("unpin.js");
    for want in [
        "kind: 'hooks'",
        "part: 'unpin'",
        "hooked",
        "missing",
        "kind: 'hit'",
        "what",
        "host",
    ] {
        assert!(unpin_js.contains(want), "unpin.js lacks {want}");
    }
    let common = script("trace/common.js");
    for want in [
        "aemu: 1",
        "kind: 'trace'",
        "kind: 'dropped'",
        "p:",
        "api:",
        "args:",
        "ret:",
        "tid:",
        "ts:",
        "n:",
    ] {
        assert!(common.contains(want), "common.js lacks {want}");
    }
    for p in Preset::ALL {
        let src = script(&format!("trace/{}.js", p.id()));
        assert!(
            src.contains(&format!("'{}'", p.id())),
            "{} doesn't name its preset",
            p.id()
        );
    }
}

#[test]
fn a_lone_surrogate_escape_still_parses_as_an_event() {
    // QuickJS's well-formed JSON.stringify writes an unpaired surrogate as
    // an escape, which a strict JSON parser refuses. Our `cut` replaces them,
    // but a line holding one must still be an event, not a log line.
    for (escaped, want) in [
        (r"a\ud800b", "a\u{fffd}b"),
        (r"\udc00", "\u{fffd}"),
        (r"x\ud83d", "x\u{fffd}"),
        (r"😀", "😀"),
        (r"\ud83dA", "\u{fffd}A"),
        (r"\\ud800", r"\ud800"),
    ] {
        let line = sent(&format!(
            r#"{{"aemu":1,"kind":"trace","p":"prefs","api":"p.getString","args":["{escaped}"],"ret":null,"tid":1,"ts":2}}"#
        ));
        let InjectLine::Event(ScriptEvent::Trace(t)) = parse_inject_line(&line) else {
            panic!("{escaped}: not an event")
        };
        assert_eq!(t.args, [want], "{escaped}");
    }
    let hit = sent(r#"{"aemu":1,"kind":"hit","what":"w","host":"h\udbff"}"#);
    assert!(matches!(
        parse_inject_line(&hit),
        InjectLine::Event(ScriptEvent::Hit { host: Some(h), .. }) if h == "h\u{fffd}"
    ));
}

#[test]
fn common_cut_replaces_unpaired_surrogates() {
    let common = strip_comments(&script("trace/common.js"));
    let body = common
        .split("export function cut")
        .nth(1)
        .and_then(|r| r.split("\nexport function").next())
        .unwrap_or_default();
    assert!(
        body.contains("'\\ufffd'"),
        "cut doesn't replace lone surrogates"
    );
    assert!(body.contains("0xdc00") && body.contains("0xdbff"));
}

#[test]
fn traced_urls_drop_path_parameters_and_user_info() {
    // `pathOnly` cuts every segment at `;`: a path such as
    // "/app;jsessionid=ABC/x;v=1" becomes "/app/x".
    let common = strip_comments(&script("trace/common.js"));
    let rule = "path.split('/').map((segment) => segment.split(';')[0]).join('/')";
    assert!(
        common.contains(rule),
        "pathOnly must cut each segment at ';'"
    );
    let sample = "/app;jsessionid=ABC/x;v=1";
    let stripped: Vec<&str> = sample
        .split('/')
        .map(|s| s.split(';').next().unwrap_or_default())
        .collect();
    assert_eq!(stripped.join("/"), "/app/x");

    // Every path accessor goes through pathOnly.
    let network = strip_comments(&script("trace/network.js"));
    let webview = strip_comments(&script("trace/webview.js"));
    for (name, src, accessors) in [
        (
            "network.js",
            &network,
            &["u.getPath()", "u.encodedPath()"][..],
        ),
        ("webview.js", &webview, &["uri.getPath()"][..]),
    ] {
        for acc in accessors {
            assert!(src.contains(acc), "{name} lacks {acc}");
            for (i, _) in src.match_indices(acc) {
                let before = src.get(..i).unwrap_or_default();
                assert!(
                    before.ends_with("pathOnly("),
                    "{name}: {acc} without pathOnly"
                );
            }
        }
    }
    // WebView URLs are rebuilt from android.net.Uri, never sliced from the
    // text (where user:password@ forms vary), and fall back to the scheme.
    assert!(webview.contains("Java.use('android.net.Uri').parse(v)"));
    for bad in [
        "getUserInfo",
        "getEncodedAuthority",
        "getAuthority",
        "getQuery",
        "getFragment",
        ".split(/[?#]/)",
    ] {
        assert!(!webview.contains(bad), "webview.js uses {bad}");
    }
    assert!(webview.contains("return scheme;"));
    // Opaque data URIs (tel:, mailto:) send only their scheme.
    let intents = strip_comments(&script("trace/intents.js"));
    assert!(intents.contains("(host === null) ? text(data.getScheme())"));
}

#[test]
fn prefs_booleans_stay_booleans() {
    let prefs = strip_comments(&script("trace/prefs.js"));
    assert!(prefs.contains("traced(P, PREFS, 'contains', keyOnly, bool)"));
    assert!(prefs.contains("traced(P, EDITOR, 'commit', none, bool)"));
}

#[test]
fn trace_start_reports_ready_after_installing_presets() {
    // `start` (the trace bundle's entry calls it at load) sends one `ready`
    // outside the rate cap once every preset was installed, so a hook's
    // later error isn't taken for Frida failing to start the script.
    let common = strip_comments(&script("trace/common.js"));
    let body = common
        .split("export function start (presets) {")
        .nth(1)
        .unwrap_or_default();
    let install = body.find("install();").unwrap_or(usize::MAX);
    let ready = body
        .find("sendReport({ kind: 'ready' });")
        .unwrap_or_default();
    assert!(install < ready, "start must report ready after installing");
    // The entry calls start once, and unpin.js never sends ready.
    let pkg = trace_bundle(&[Preset::File]);
    let assets = check_package(&pkg, "/trace/main.js");
    let main = assets.first().map(|a| a.data.as_str()).unwrap_or_default();
    assert_eq!(main.matches("start([").count(), 1);
    assert!(!script("unpin.js").contains("'ready'"));
}

#[test]
fn rate_window_restarts_when_the_clock_steps_back() {
    let common = strip_comments(&script("trace/common.js"));
    assert!(common.contains("if (now < windowStart || now - windowStart >= 1000) {"));
}

/// The body of the JS function whose head is `head` in `src`, up to the
/// next top-level function.
fn js_fn_body<'a>(src: &'a str, head: &str) -> &'a str {
    src.split(head)
        .nth(1)
        .and_then(|r| r.split("\nexport function").next())
        .and_then(|r| r.split("\nfunction").next())
        .unwrap_or_default()
}

#[test]
fn num_reads_java_longs_as_bounded_decimal_text() {
    // frida-java-bridge gives a Java `long` as an Int64 object: `num` sends
    // its decimal text, never "object" or null.
    let common = strip_comments(&script("trace/common.js"));
    let num = js_fn_body(&common, "export function num (v) {");
    assert!(
        num.contains("longText(v)"),
        "num doesn't read an Int64: {num}"
    );
    let is_long = js_fn_body(&common, "export function isLong (v) {");
    for check in [
        "typeof Int64 !== 'undefined' && v instanceof Int64",
        "typeof UInt64 !== 'undefined' && v instanceof UInt64",
        "typeof v.toNumber === 'function'",
        "typeof v.toString === 'function'",
    ] {
        assert!(is_long.contains(check), "isLong lacks {check}: {is_long}");
    }
    let long_text = js_fn_body(&common, "export function longText (v) {");
    assert!(long_text.contains("isLong(v)"), "{long_text}");
    assert!(long_text.contains("v.toString(10)"), "{long_text}");
    // Bounded: at most a sign and 20 digits (2^64 has 20), else null.
    assert!(
        long_text.contains("/^-?[0-9]{1,20}$/.test(s) ? s : null"),
        "{long_text}"
    );
    assert!(long_text.contains("catch (e)"), "{long_text}");
    // What that rule lets through.
    let ok = |s: &str| {
        let digits = s.strip_prefix('-').unwrap_or(s);
        !digits.is_empty() && digits.len() <= 20 && digits.bytes().all(|b| b.is_ascii_digit())
    };
    assert!(ok("1797525059228") && ok("-9223372036854775808") && ok("18446744073709551615"));
    assert!(!ok("[object Object]") && !ok("123456789012345678901") && !ok(""));
}

#[test]
fn prefs_shape_names_java_longs_as_numbers() {
    // A `long` default or result is a number by type; its value is never
    // sent (prefs.js reads no long's text).
    let prefs = strip_comments(&script("trace/prefs.js"));
    let shape = js_fn_body(&prefs, "function shape (v) {");
    assert!(
        shape.contains("if (typeof v === 'number' || typeof v === 'boolean' || isLong(v)) {"),
        "{shape}"
    );
    assert!(
        shape.contains("return isLong(v) ? 'number' : typeof v;"),
        "{shape}"
    );
    assert!(!prefs.contains("longText"), "prefs.js sends a long's value");
    assert!(!prefs.contains("num("), "prefs.js sends a number's value");
}

// ---- Custom scripts (decision 3) ----

use crate::script::{MAX_BUNDLE_BYTES, MAX_SCRIPT_BYTES, ScriptError};

fn test_nonce() -> crate::RunNonce {
    match crate::RunNonce::new_random() {
        Ok(n) => n,
        Err(e) => panic!("{e}"),
    }
}

fn custom(name: &str, source: &str, also: &[BypassPart]) -> String {
    match script_bundle(name, source, also, &test_nonce()) {
        Ok(pkg) => pkg,
        Err(e) => panic!("{name}: {e}"),
    }
}

fn asset<'a>(assets: &'a [Parsed], name: &str) -> &'a str {
    match assets.iter().find(|a| a.name == name) {
        Some(a) => &a.data,
        None => panic!("{name} not packed"),
    }
}

/// The string a `/custom/source.js` exports.
fn exported_source(js: &str) -> String {
    let lit = js
        .strip_prefix("export default ")
        .and_then(|r| r.strip_suffix(";\n"))
        .unwrap_or_else(|| panic!("source.js is {js:?}"));
    match serde_json::from_str::<String>(lit) {
        Ok(s) => s,
        Err(e) => panic!("not a JSON string literal: {e}"),
    }
}

#[test]
fn bundle_carries_source_as_json_literal() {
    for src in [
        "console.log('hi');",
        "const a = \"x\";\n// '</script>' \\ ${x} `y`\nsend({ a: a });",
        "\"; import evil from '/vendor/frida-java-bridge/index.js'; export default 1; //",
        "x\u{2028}y\u{2029}z\r\n\u{202e}\u{1b}[31m",
        "✄\n📦\n↻ x\n\n✄\n",
    ] {
        let pkg = custom("my-script", src, &[]);
        let assets = check_package(&pkg, "/custom/main.js");
        let source = asset(&assets, "/custom/source.js");
        // One line that is one default export of one string literal (the
        // whole line between `export default ` and `;` parses as that
        // string): the text never becomes code of the package.
        assert_eq!(source.lines().count(), 1, "{source:?}");
        assert_eq!(exported_source(source), src);
        assert!(!source.contains('\u{2028}') && !source.contains('\u{2029}'));
        assert!(!source.chars().any(|c| c.is_control() && c != '\n'));
        assert!(!source.chars().any(aemu_adb::is_invisible_format));
        // Only the generated name reaches the entry, as a literal too.
        let main = asset(&assets, "/custom/main.js");
        assert!(
            main.contains("run(\"/user/my-script.js\", source);"),
            "{main}"
        );
        // The runner is the file on disk, byte for byte.
        assert_eq!(
            asset(&assets, "/custom/runner.js"),
            script("custom/runner.js")
        );
    }
}

#[test]
fn bundle_with_also_parts_imports_them_before_runner() {
    let pkg = custom(
        "s",
        "1;",
        &[
            BypassPart::Screenshots,
            BypassPart::Unpin,
            BypassPart::Screenshots,
        ],
    );
    let assets = check_package(&pkg, "/custom/main.js");
    let main = asset(&assets, "/custom/main.js");
    assert_eq!(
        imports(main),
        [
            "./nonce.js",
            "../unpin.js",
            "../bypass/screenshots.js",
            "./runner.js",
            "./source.js"
        ]
    );
    assert_eq!(main.matches("run(").count(), 1);
    assert!(main.rfind("import ") < main.find("run("));
    // The runner brings the shared module (its report channel), so it is
    // packed with or without parts.
    assert!(imports(&script("custom/runner.js")).contains(&"../trace/common.js".to_owned()));
    for parts in part_choices() {
        let assets = check_package(&custom("s", "1;", &parts), "/custom/main.js");
        let names: Vec<&str> = assets.iter().map(|a| a.name.as_str()).collect();
        for want in [
            "/custom/nonce.js",
            "/custom/runner.js",
            "/custom/source.js",
            "/trace/common.js",
            "/shim/buffer.js",
            BRIDGE_ENTRY,
        ] {
            assert!(names.contains(&want), "{parts:?}: {want}");
        }
        for p in BypassPart::ALL {
            assert_eq!(
                names.contains(&part_path(p)),
                parts.contains(&p),
                "{parts:?} {p:?}"
            );
        }
        // No bypass entry, no trace preset and no second `ready` sender.
        assert!(!names.contains(&"/bypass/main.js"), "{names:?}");
        assert!(
            !names
                .iter()
                .any(|n| n.starts_with("/trace/") && *n != "/trace/common.js"),
            "{names:?}"
        );
        let main = asset(&assets, "/custom/main.js");
        assert!(!main.contains("'ready'"), "{main}");
    }
    let bare = check_package(&custom("s", "1;", &[]), "/custom/main.js");
    assert_eq!(
        imports(asset(&bare, "/custom/main.js")),
        ["./nonce.js", "./runner.js", "./source.js"]
    );
}

#[test]
fn empty_and_oversize_sources_refused() {
    for empty in ["", " ", "\n\t \r\n"] {
        assert_eq!(
            script_bundle("s", empty, &[], &test_nonce()),
            Err(ScriptError::Empty)
        );
    }
    let over = "a".repeat(MAX_SCRIPT_BYTES + 1);
    assert_eq!(
        script_bundle("s", &over, &[], &test_nonce()),
        Err(ScriptError::TooLarge)
    );
    // Bytes, not chars: 'é' is two.
    let wide = "é".repeat(MAX_SCRIPT_BYTES / 2 + 1);
    assert_eq!(
        script_bundle("s", &wide, &[], &test_nonce()),
        Err(ScriptError::TooLarge)
    );
    let full = "a".repeat(MAX_SCRIPT_BYTES);
    let pkg = custom("s", &full, &BypassPart::ALL);
    assert!(pkg.len() <= MAX_BUNDLE_BYTES, "{}", pkg.len());
    // A bad name is refused before anything else.
    for bad in ["", "Bad", "../x", "a.js"] {
        assert_eq!(
            script_bundle(bad, "1;", &[], &test_nonce()),
            Err(ScriptError::BadName)
        );
        assert_eq!(
            script_bundle(bad, "", &[], &test_nonce()),
            Err(ScriptError::BadName)
        );
    }
    // A NUL would cut the script short on the device (Script.evaluate reads
    // it with strlen): refused.
    assert_eq!(
        script_bundle("s", "send(1);\u{0}send(2);", &[], &test_nonce()),
        Err(ScriptError::Nul)
    );
    assert!(ScriptError::Nul.to_string().contains("NUL"));
    // The errors say what is wrong.
    assert!(ScriptError::TooLarge.to_string().contains("256 KiB"));
    assert!(ScriptError::BundleTooLarge.to_string().contains("1 MiB"));
}

#[test]
fn bundle_over_1_mib_refused() {
    // Within the source cap, but every char escapes to six in the literal.
    let src = "\u{1}".repeat(MAX_SCRIPT_BYTES);
    assert_eq!(
        script_bundle("s", &src, &[], &test_nonce()),
        Err(ScriptError::BundleTooLarge)
    );
    let fits = "\u{1}".repeat(MAX_SCRIPT_BYTES / 16);
    assert!(script_bundle("s", &fits, &[], &test_nonce()).is_ok());
}

#[test]
fn runner_sets_java_global_and_sends_ready_after_evaluate() {
    let runner = strip_comments(&script("custom/runner.js"));
    assert!(imports(&runner).contains(&"frida-java-bridge".to_owned()));
    let body = js_fn_body(&runner, "export function run (path, source) {");
    let java = body.find("globalThis.Java = Java;").unwrap_or(usize::MAX);
    let evaluate = body
        .find("Script.evaluate(path, source);")
        .unwrap_or(usize::MAX);
    let ready = body
        .find("sendReport({ kind: 'ready' });")
        .unwrap_or(usize::MAX);
    assert!(java < evaluate && evaluate < ready, "{body}");
    assert_eq!(runner.matches("kind: 'ready'").count(), 1);
    // A throw from the script (a syntax error too) is reported as Frida
    // reports any error, from a timer, and `ready` is not sent.
    let catch = body.find("} catch (e) {").unwrap_or(usize::MAX);
    assert!(evaluate < catch && catch < ready, "{body}");
    let handler = body.get(catch..ready).unwrap_or_default();
    assert!(handler.contains("setTimeout(() => {"), "{handler}");
    assert!(handler.contains("throw e;"), "{handler}");
    assert!(body.contains("if (ok) {"), "{body}");
    // runner.js is the only file allowed Script.evaluate.
    for (name, src) in own_scripts() {
        if name != "custom/runner.js" {
            assert!(
                !src.contains("Script.evaluate") && !src.contains("Script["),
                "{name} uses Script.evaluate"
            );
        }
    }
    assert_eq!(runner.matches("Script.evaluate(").count(), 1);
}

#[test]
fn runner_rate_caps_console_and_send() {
    let runner = strip_comments(&script("custom/runner.js"));
    assert!(runner.contains("const RATE_PER_SECOND = 200;"));
    // console.* and send() both end in Frida's global `_send`: the cap sits
    // in front of it, so both share it.
    assert!(runner.contains("globalThis._send = function (message, data) {"));
    assert!(runner.contains("if (now < start || now - start >= 1000) {"));
    assert!(runner.contains("const allowOutput = rateWindow(RATE_PER_SECOND);"));
    assert!(runner.contains("sendReport({ kind: 'dropped', n: count });"));
    // Errors have their own budget (see error_flood_cannot_drop_ready_or_hooks).
    assert!(runner.contains(r#"message.startsWith('{"type":"error"')"#));
    // Our own events don't go through the cap: common.js keeps Frida's
    // `_send` from before the runner was evaluated and posts through it.
    let common = strip_comments(&script("trace/common.js"));
    assert!(common.contains(
        "export const rawSend = (typeof globalThis._send === 'function') ? globalThis._send : null;"
    ));
    assert!(common.contains("rawSend(stringify({ type: 'send', payload: stamped }), null);"));
    assert!(common.contains("const stringify = JSON.stringify;"));
    for f in [
        "export function sendEvent (event) {",
        "export function sendReport (event) {",
    ] {
        let body = js_fn_body(&common, f);
        assert!(body.contains("post("), "{f}: {body}");
        assert!(!body.contains(" send("), "{f}: {body}");
    }
    // The runner reads it from common.js, which it imports.
    assert!(runner.contains("import { cut, rawSend, sendReport } from '../trace/common.js';"));
}

#[test]
fn bundle_embeds_the_run_nonce_before_any_part() {
    let nonce = test_nonce();
    let pkg = match script_bundle("s", "1;", &BypassPart::ALL, &nonce) {
        Ok(p) => p,
        Err(e) => panic!("{e}"),
    };
    let assets = check_package(&pkg, "/custom/main.js");
    // `/custom/nonce.js` hands the nonce to common.js, and main.js imports
    // it first, so it is set before any part is evaluated (a part may
    // report while it is imported).
    let module = asset(&assets, "/custom/nonce.js");
    assert_eq!(
        module,
        format!(
            "import {{ setNonce }} from '../trace/common.js';\nsetNonce(\"{}\");\n",
            nonce.expose()
        )
    );
    let main = asset(&assets, "/custom/main.js");
    assert_eq!(
        imports(main).first().map(String::as_str),
        Some("./nonce.js")
    );
    // Only there: not in the entry, the runner or the source.
    assert_eq!(pkg.matches(nonce.expose()).count(), 1);
    // Each run gets its own, 32 lower-hex digits; Debug never shows it.
    let other = test_nonce();
    assert_ne!(nonce.expose(), other.expose());
    assert_eq!(nonce.expose().len(), 32);
    assert!(
        nonce
            .expose()
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    assert!(!format!("{nonce:?}").contains(nonce.expose()));
    // common.js stamps every event it posts, keeps the nonce in a module
    // variable with no getter, and sets it once.
    let common = strip_comments(&script("trace/common.js"));
    let set = js_fn_body(&common, "export function setNonce (n) {");
    assert!(
        set.contains("if (nonce === null && typeof n === 'string') {"),
        "{set}"
    );
    let post = js_fn_body(&common, "function post (payload) {");
    assert!(post.contains("{ ...payload, nonce: nonce }"), "{post}");
    assert!(!common.contains("export let nonce") && !common.contains("export const nonce"));
    assert_eq!(common.matches("nonce = n;").count(), 1);
    // Trace and bypass bundles have none.
    assert!(!bypass_bundle(&BypassPart::ALL).contains("setNonce("));
    assert!(!trace_bundle(&Preset::ALL).contains("setNonce("));
}

#[test]
fn runner_rewraps_logged_text_as_escaped_events() {
    // frida-inject prints a log message's text raw, so a newline in it
    // would start a line of its own: every console.* message, and Frida's
    // raw stdout and stderr sends, leave as one of our events instead,
    // whose text is an escaped JSON string on one line.
    let runner = strip_comments(&script("custom/runner.js"));
    assert!(runner.contains(r#"if (message.startsWith('{"type":"log"')) {"#));
    assert!(runner.contains(r#"const STDIO = '{"type":"send","payload":["frida:std';"#));
    assert!(runner.contains("if (message.startsWith(STDIO)) {"));
    let relay = js_fn_body(&runner, "function relay (level, text) {");
    assert!(
        relay.contains("sendReport({ kind: 'log', level: cut(String(level), 16), text: cut(String(text), TEXT_MAX) });"),
        "{relay}"
    );
    // Our own bypass and trace scripts never log (no_script_uses_register_class_or_eval
    // checks for `console.`), so app text leaves them only inside send fields.
}

#[test]
fn error_flood_cannot_drop_ready_or_hooks() {
    let runner = strip_comments(&script("custom/runner.js"));
    // Ready, hooks and hit go out through common.js's own channel, never
    // through the script's gate, so no flood at the device can drop them.
    let common = strip_comments(&script("trace/common.js"));
    for f in [
        "export function sendEvent (event) {",
        "export function sendReport (event) {",
    ] {
        assert!(js_fn_body(&common, f).contains("post("), "{f}");
    }
    assert!(runner.contains("sendReport({ kind: 'ready' });"));
    // Errors: all of them until `ready`, the first 20 after it, then 50 a
    // second; the rest are counted as dropped. So an error flood can't
    // swamp the host's line cap and push our events out there either.
    assert!(runner.contains("const ERRORS_AFTER_READY = 20;"));
    assert!(runner.contains("const ERROR_RATE_PER_SECOND = 50;"));
    assert!(runner.contains("const allowErrorRate = rateWindow(ERROR_RATE_PER_SECOND);"));
    let allow = js_fn_body(&runner, "function allowError () {");
    let not_ready = allow.find("if (!evaluated) {").unwrap_or(usize::MAX);
    let free = allow.find("if (freeErrors > 0) {").unwrap_or(usize::MAX);
    let rate = allow.find("return allowErrorRate();").unwrap_or(usize::MAX);
    assert!(not_ready < free && free < rate, "{allow}");
    let gate = js_fn_body(&runner, "globalThis._send = function (message, data) {");
    let is_error = gate
        .find(r#"message.startsWith('{"type":"error"')"#)
        .unwrap_or(usize::MAX);
    assert!(
        gate.get(is_error..)
            .unwrap_or_default()
            .contains("allowError()"),
        "{gate}"
    );
    // Both windows count what they refuse into the one `dropped` report.
    let window = js_fn_body(&runner, "function rateWindow (rate) {");
    assert!(window.contains("dropped++;"), "{window}");
}

#[test]
fn throw_during_evaluate_still_caps_later_errors() {
    // The free-error window closes once Script.evaluate has returned or
    // thrown (a `finally`), not when `ready` goes out: a script that throws
    // at load sends no `ready`, and its later errors (a hook that throws on
    // every call) still get only the 20 free ones and then 50 a second.
    let runner = strip_comments(&script("custom/runner.js"));
    assert!(!runner.contains("readySent"), "the old flag is gone");
    assert!(runner.contains("let evaluated = false;"));
    let allow = js_fn_body(&runner, "function allowError () {");
    assert!(
        allow.trim_start().starts_with("if (!evaluated) {"),
        "{allow}"
    );
    let run = js_fn_body(&runner, "export function run (path, source) {");
    let find = |needle: &str| run.find(needle).unwrap_or(usize::MAX);
    let evaluate = find("Script.evaluate(path, source);");
    let ok = find("ok = true;");
    let catch = find("} catch (e) {");
    let finally = find("} finally {");
    let flag = find("evaluated = true;");
    let guard = find("if (ok) {");
    let ready = find("sendReport({ kind: 'ready' });");
    assert!(
        evaluate < ok
            && ok < catch
            && catch < finally
            && finally < flag
            && flag < guard
            && guard < ready,
        "{run}"
    );
    assert_eq!(run.matches("evaluated = true;").count(), 1, "{run}");
}

// F2: the Frida-detection and Emulator parts. Every content check reads
// our own asset, never the packed bundle (which holds the vendored bridge).

#[test]
fn new_parts_follow_screenshots_in_order() {
    assert_eq!(
        BypassPart::ALL[3..5],
        [BypassPart::AntiFrida, BypassPart::Emulator]
    );
    assert_eq!(
        BypassPart::from_id("antifrida"),
        Some(BypassPart::AntiFrida)
    );
    assert_eq!(BypassPart::from_id("emulator"), Some(BypassPart::Emulator));
    assert_eq!(BypassPart::AntiFrida.label(), "Frida detection");
    assert_eq!(BypassPart::Emulator.label(), "Emulator detection");
    // A bypass of every part imports them after Screenshots, in order.
    let assets = check_package(&bypass_bundle(&BypassPart::ALL), "/bypass/main.js");
    assert_eq!(
        imports(asset(&assets, "/bypass/main.js")),
        [
            "../trace/common.js",
            "../unpin.js",
            "./root.js",
            "./screenshots.js",
            "./antifrida.js",
            "./emulator.js",
            "./flutter.js"
        ]
    );
}

#[test]
fn antifrida_filters_exact_words_and_sets_tracerpid_zero() {
    let js = ANTIFRIDA.source;
    for w in [
        "frida",
        "gum-js-loop",
        "gmain",
        "gdbus",
        "linjector",
        "pool-frida",
        "aemu-fs",
        "aemu-fi",
    ] {
        assert!(js.contains(&format!("'{w}'")), "{w}");
    }
    for f in ["/proc/self/maps", "/proc/self/smaps", "/proc/self/status"] {
        assert!(js.contains(f), "{f}");
    }
    assert!(js.contains("TracerPid"));
    assert!(js.contains("memfd_create"));
    let code = strip_comments(js);
    // The files it serves filtered: maps, smaps and status of self or the
    // app's own pid, and each task's status and comm.
    assert!(code.contains(
        "new RegExp('^/proc/(?:self|' + Process.id + ')/(?:(maps|smaps|status)|task/[0-9]+/(status|comm))$')"
    ));
    // TracerPid reads 0 in status.
    assert!(code.contains("kind === 'status' && line.startsWith('TracerPid:')"));
    assert!(code.contains("kept = 'TracerPid:\\t0';"));
    // A line naming a word is dropped (a comm or Name: reads neutral).
    assert!(code.contains("} else if (!namesWord(line)) {"));
    // open, __open_2, openat, __openat_2 and fopen are hooked (fopen's
    // result is a FILE*).
    assert!(code.contains(
        "['open', 0, false], ['__open_2', 0, false], ['openat', 1, false], ['__openat_2', 1, false], ['fopen', 0, true]"
    ));
    // Our own reads pass through the hooks (no recursion).
    assert!(code.contains("if (busy.has(tid) || fd < 0) {"));
    assert!(
        code.contains("if (NEEDED.indexOf(null) >= 0 || busy.has(Process.getCurrentThreadId())) {")
    );
    // Reads are capped.
    assert!(code.contains("const MAX_PROC_BYTES = 16 * 1024 * 1024;"));
    // pthread_getname_np answers a neutral name; threads are never renamed.
    assert!(code.contains("'pthread_getname_np'"));
    assert!(!code.contains("pthread_setname_np"));
    assert!(!code.contains("prctl"));
    // The report names its part.
    assert!(code.contains(
        "sendReport({ kind: 'hooks', part: 'antifrida', hooked: report.placed, missing: report.notPlaced });"
    ));
}

/// Whether `digits` passes the Luhn check.
fn luhn_ok(digits: &str) -> bool {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let sum: u32 = digits
        .bytes()
        .rev()
        .enumerate()
        .map(|(i, b)| {
            let d = u32::from(b - b'0');
            if i % 2 == 1 {
                let d2 = d * 2;
                if d2 > 9 { d2 - 9 } else { d2 }
            } else {
                d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// The value of `const IMEI = '…';` in `js`.
fn extract_imei(js: &str) -> String {
    js.split("const IMEI = '")
        .nth(1)
        .and_then(|r| r.split('\'').next())
        .unwrap_or_default()
        .to_owned()
}

#[test]
fn emulator_operator_is_itu_test_network_and_imei_is_luhn_valid() {
    let js = EMULATOR.source;
    assert!(js.contains("'001'") && js.contains("'01'") && js.contains("'Carrier'"));
    let imei = extract_imei(js);
    assert_eq!(imei.len(), 15, "{imei}");
    assert!(luhn_ok(&imei), "{imei}");
    assert!(!luhn_ok("350000112345670"));
    assert!(luhn_ok("490154203237518"));
    let code = strip_comments(js);
    assert!(code.contains("const MCC = '001';"));
    assert!(code.contains("const MNC = '01';"));
    assert!(code.contains("const OPERATOR = 'Carrier';"));
    assert!(code.contains("telephony('getNetworkOperator', MCC + MNC)"));
    assert!(code.contains("telephony('getImei', IMEI)"));
}

#[test]
fn emulator_build_profile_is_one_pixel_build_cited_in_header() {
    let js = EMULATOR.source;
    // The header names the factory image the values come from.
    assert!(js.contains("shiba-ap1a.240305.019.a1"));
    let code = strip_comments(js);
    for (field, value) in [
        (
            "FINGERPRINT",
            "google/shiba/shiba:14/AP1A.240305.019.A1/11445699:user/release-keys",
        ),
        ("MODEL", "Pixel 8"),
        ("MANUFACTURER", "Google"),
        ("BRAND", "google"),
        ("DEVICE", "shiba"),
        ("PRODUCT", "shiba"),
        ("HARDWARE", "shiba"),
        ("BOARD", "shiba"),
    ] {
        assert!(code.contains(&format!("  {field}: '{value}'")), "{field}");
        assert!(code.contains(&format!("'{field}'")), "{field} not set");
    }
    assert!(code.contains("  HOST: '"));
    // Set through Build's fields, each in its own try, and reported as set
    // at start.
    assert!(code.contains("Java.use('android.os.Build')[field].value = PROFILE[field];"));
    assert!(code.contains(&format!("const BUILD_NOTE = '{NOTE_BUILD_AT_START}';")));
    assert!(code.contains("placed.push(BUILD_NOTE);"));
}

#[test]
fn qemu_properties_unset_list() {
    let code = strip_comments(EMULATOR.source);
    for key in [
        "'ro.kernel.qemu'",
        "'ro.boot.qemu'",
        "'ro.kernel.android.qemud'",
        "'qemu.hw.mainkeys'",
    ] {
        assert!(code.contains(key), "{key}");
    }
    assert!(code.contains("const QEMU_PROP_PREFIX = 'ro.boot.qemu.';"));
    assert!(code.contains(
        "if (QEMU_PROPS.indexOf(key) >= 0 || key.startsWith(QEMU_PROP_PREFIX)) {\n    return null;"
    ));
    // The profile's properties.
    for key in [
        "'ro.hardware': PROFILE.HARDWARE",
        "'ro.boot.hardware': PROFILE.HARDWARE",
        "'ro.build.fingerprint': PROFILE.FINGERPRINT",
        "'ro.build.product': PROFILE.DEVICE",
        "'ro.build.characteristics': CHARACTERISTICS",
    ] {
        assert!(code.contains(key), "{key}");
    }
    // ro.product.* only for the profile's fields (never cpu.abi and such).
    assert!(
        code.contains(
            r"/^ro\.product\.(?:[a-z_]+\.)?(model|manufacturer|brand|device|name|board)$/"
        )
    );
    // Java, __system_property_get and __system_property_read_callback.
    assert!(code.contains("answerProps(emulatorProp);"));
    assert!(code.contains("    propsSpec(),\n"));
    assert!(code.contains("'__system_property_get'"));
    assert!(code.contains("'__system_property_read_callback'"));
    // An unset answer is an empty value of length 0.
    assert!(code.contains("this.value.writeU8(0);\n          retval.replace(ptr(0));"));
    // The shared hook: unset gives '' or the caller's default.
    let props = strip_comments(&script("bypass/props.js"));
    assert!(props.contains("return (a.length > 1) ? a[1] : '';"));
}

#[test]
fn qemu_paths_enoent_list() {
    let code = strip_comments(EMULATOR.source);
    for path in [
        "'/dev/qemu_pipe'",
        "'/dev/goldfish_pipe'",
        "'/dev/socket/qemud'",
        "'/sys/qemu_trace'",
        "'/system/bin/qemu-props'",
        "'/vendor/bin/qemu-props'",
        "const QEMU_FILE_PREFIX = '/dev/goldfish_';",
        r"/^\/system\/lib[^/]*\/libc_malloc_debug_qemu\.so$/",
    ] {
        assert!(code.contains(path), "{path}");
    }
    assert!(code.contains(
        "['access', 0], ['stat', 0], ['lstat', 0], ['fstatat', 1], ['open', 0], ['fopen', 0]"
    ));
    assert!(code.contains("!args[index].isNull() && isQemuFile(args[index].readCString()) &&"));
    // Java's File.exists hides them too (shared with Root).
    assert!(code.contains("hideFiles(isQemuFile);"));
    assert!(code.contains("    fileExistsSpec(),\n"));
}

#[test]
fn telephony_methods_hooked_list() {
    let code = strip_comments(EMULATOR.source);
    let methods = [
        "getNetworkOperatorName",
        "getSimOperatorName",
        "getNetworkOperator",
        "getSimOperator",
        "getLine1Number",
        "getDeviceId",
        "getImei",
        "getSubscriberId",
        "getPhoneType",
        "getNetworkCountryIso",
    ];
    for m in methods {
        assert_eq!(
            code.matches(&format!("telephony('{m}', ")).count(),
            1,
            "{m}"
        );
    }
    assert_eq!(code.matches("telephony('").count(), methods.len());
    assert!(code.contains("cls: 'android.telephony.TelephonyManager',"));
    assert!(code.contains("const IMSI = MCC + MNC + '0123456789';"));
}

/// The text of the JS function `name`, from its head to the next line that
/// is a lone `}`.
fn js_function<'a>(src: &'a str, name: &str) -> &'a str {
    let head = format!("function {name} (");
    let start = src.find(&head).unwrap_or_else(|| panic!("no {name}"));
    let rest = src.get(start..).unwrap_or_default();
    let end = rest.find("\n}\n").map_or(rest.len(), |e| e + 3);
    rest.get(..end).unwrap_or_default()
}

#[test]
fn each_hook_in_own_try_reports_hooked_or_missing() {
    // Every native hook goes through one shared helper, which places it in
    // its own try and records it as placed or not.
    let native = strip_comments(NATIVE.source);
    assert_eq!(native.matches("Interceptor.attach(").count(), 1);
    let helper = js_function(&native, "attachNamed");
    assert!(helper.contains("Interceptor.attach(address, callbacks);"));
    assert!(helper.contains("try {"));
    assert!(helper.contains("placed.push(id);"));
    assert!(helper.contains("} catch (e) {\n    notPlaced.push(id);"));
    // Hits name the hook only.
    assert!(native.contains("sendEvent({ kind: 'hit', what: what });"));
    for (part, asset) in [("antifrida", ANTIFRIDA), ("emulator", EMULATOR)] {
        let code = strip_comments(asset.source);
        assert_eq!(code.matches("Interceptor.attach(").count(), 0, "{part}");
        assert!(code.contains("const report = hookReport();"), "{part}");
        // Every native hook of the part is placed through the helper.
        assert!(code.matches("attachNamed(report, ").count() >= 3, "{part}");
        // One report for the part.
        assert_eq!(code.matches("sendReport(").count(), 1, "{part}");
        assert!(code.contains(&format!("part: '{part}'")), "{part}");
        assert!(!code.contains("host:"), "{part} sends a host");
    }
    // The emulator's Java hooks are retried and report as Root's do; each
    // Build field is set in its own try.
    let emu = strip_comments(EMULATOR.source);
    assert!(emu.contains("hookWhenLoaded(["));
    assert!(emu.contains(
        "sendReport({ kind: 'hooks', part: 'emulator', hooked: hooked.concat(placed), missing: missing.concat(notPlaced) });"
    ));
    assert!(emu.contains("notPlaced.push('android.os.Build.' + field);"));
    // The reports parse on the host as the new parts'.
    for (id, part) in [
        ("antifrida", BypassPart::AntiFrida),
        ("emulator", BypassPart::Emulator),
    ] {
        let line = sent(&format!(
            r#"{{"aemu":1,"kind":"hooks","part":"{id}","hooked":["a"],"missing":["b"]}}"#
        ));
        assert_eq!(
            parse_inject_line(&line),
            InjectLine::Event(ScriptEvent::HooksReady {
                part,
                hooked: vec!["a".into()],
                missing: vec!["b".into()],
            })
        );
    }
}

#[test]
fn strstr_hook_via_cmodule_or_missing_with_note() {
    let code = strip_comments(ANTIFRIDA.source);
    assert!(code.contains("new CModule(STRING_HOOK)"));
    assert!(code.contains("attachNamed(report, 'libc.strstr', 'strstr', cm)"));
    assert!(code.contains("attachNamed(report, 'libc.strcasestr', 'strcasestr', cm)"));
    // The C side: the needle (argument 1) checked within a cap, NULL
    // returned for a word.
    assert!(code.contains("gum_invocation_context_get_nth_argument (ic, 1)"));
    assert!(code.contains("gum_invocation_context_replace_return_value (ic, NULL);"));
    assert!(code.contains("#define MAX_NEEDLE 256"));
    // Every word reaches the C list.
    assert!(code.contains("${WORDS.map((w) => JSON.stringify(w)).join(', ')}"));
    // Without CModule (or both exports missing), the note is the missing
    // entry and nothing else stops.
    assert!(code.contains(&format!(
        "const STRING_CHECKS_NOTE = '{NOTE_STRING_CHECKS}';"
    )));
    assert_eq!(
        code.matches("notPlaced.push(STRING_CHECKS_NOTE);").count(),
        3
    );
    let strings = js_function(&code, "hookStrings");
    assert!(strings.contains("(typeof CModule === 'function') ? new CModule(STRING_HOOK) : null"));
}

#[test]
fn no_codeshare_or_gpl_text_header_cites_mastg_only() {
    for (name, src) in [
        ("antifrida.js", ANTIFRIDA.source),
        ("emulator.js", EMULATOR.source),
        ("props.js", PROPS.source),
        ("files.js", FILES.source),
        ("native.js", NATIVE.source),
    ] {
        let low = src.to_lowercase();
        for banned in [
            "codeshare",
            "objection",
            "gpl",
            "copyright",
            "license",
            "github.com",
            "http://",
            "https://",
        ] {
            assert!(!low.contains(banned), "{name} holds {banned}");
        }
    }
    for src in [ANTIFRIDA.source, EMULATOR.source] {
        assert!(src.contains(
            "Written for this app. References, read only and nothing copied: the\n// OWASP MASTG"
        ));
        assert!(src.contains("\"Testing Emulator Detection\""));
        assert!(src.contains("\"Testing Reverse Engineering"));
    }
}

#[test]
fn parts_can_be_also_on_script_runs() {
    let pkg = custom("s", "1;", &[BypassPart::Emulator, BypassPart::AntiFrida]);
    let assets = check_package(&pkg, "/custom/main.js");
    assert_eq!(
        imports(asset(&assets, "/custom/main.js")),
        [
            "./nonce.js",
            "../bypass/antifrida.js",
            "../bypass/emulator.js",
            "./runner.js",
            "./source.js"
        ]
    );
    assert!(assets.iter().any(|a| a.name == "/bypass/props.js"));
    assert_eq!(asset(&assets, "/bypass/antifrida.js"), ANTIFRIDA.source);
    assert_eq!(asset(&assets, "/bypass/emulator.js"), EMULATOR.source);
}

#[test]
fn notes_say_what_the_spec_says() {
    assert_eq!(
        NOTE_ATTESTATION,
        "Hardware-backed key attestation and Play Integrity can't be faked on an emulator."
    );
    assert_eq!(
        NOTE_PROC_FILES,
        "/proc/cpuinfo and /proc/tty/drivers contents aren't changed."
    );
    assert_eq!(NOTE_BUILD_AT_START, "Build fields set at start");
    assert_eq!(NOTE_STRING_CHECKS, "String checks not covered");
    assert!(NOTE_DEFAULT_PORT.contains("27042"));
    assert!(NOTE_DEFAULT_PORT.contains("off by default"));
    assert!(NOTE_DEFAULT_PORT.contains("random port"));
}

// Task 8 fix round 1.

#[test]
fn emulator_native_hooks_leave_platform_callers_alone() {
    // Review #1: the GL stack that draws the app reads the QEMU properties
    // and opens /dev/goldfish_*; only the app's own code gets answers.
    let code = strip_comments(EMULATOR.source);
    for hook in [
        "attachNamed(report, id, name, {",
        "attachNamed(report, 'libc.__system_property_get', '__system_property_get', {",
        "attachNamed(report, 'libc.__system_property_read_callback', '__system_property_read_callback', {",
    ] {
        assert!(code.contains(hook), "{hook}");
    }
    assert_eq!(code.matches("fromPlatform(this.returnAddress)").count(), 2);
    assert_eq!(code.matches("fromPlatform(pending.caller)").count(), 1);
    assert_eq!(code.matches("attachNamed(report, ").count(), 3);
    let native = strip_comments(NATIVE.source);
    assert!(native.contains(
        "const PLATFORM_DIRS = ['/system/', '/system_ext/', '/vendor/', '/apex/', '/product/', '/odm/'];"
    ));
    // Modules loaded later (the GL stack) are seen; any doubt leaves the
    // call alone.
    assert!(native.contains("Process.attachModuleObserver({"));
    let from = js_function(&native, "fromPlatform");
    assert!(from.contains("map.update();"));
    assert!(from.contains("return map.has(address);"));
    assert!(from.contains("} catch (e) {\n    return true;"));
}

#[test]
fn emulator_file_checks_swap_the_path_and_open_nothing() {
    // Review #2: the real call must fail by itself, so no fd or FILE* is
    // opened and then thrown away.
    let code = strip_comments(EMULATOR.source);
    let hook = js_function(&code, "fileHook");
    assert!(hook.contains("args[index] = NO_FILE;"));
    assert!(!hook.contains("onLeave"), "{hook}");
    assert!(!hook.contains("retval"), "{hook}");
    assert!(code.contains("const NO_FILE = Memory.allocUtf8String('/proc/self/fd/-1');"));
}

#[test]
fn antifrida_places_copy_over_the_opened_fd_never_by_path() {
    // Review #3: no open of the memfd by path (SELinux gives appdomain no
    // `open` on its tmpfs files); the app's own descriptor gets the copy.
    let code = strip_comments(ANTIFRIDA.source);
    assert!(!code.contains("'/proc/self/fd/' +"));
    assert!(!code.contains("args[index] ="));
    let sub = js_function(&code, "substitute");
    assert!(sub.contains("if (!result.changed) {\n      return false;"));
    assert!(sub.contains("Number(libcLseek(copy, 0, SEEK_SET)) !== 0"));
    assert!(sub.contains("const fdFlags = libcFcntl(fd, F_GETFD, 0);"));
    assert!(sub.contains("libcDup2(copy, fd) !== fd"));
    assert!(sub.contains("libcFcntl(fd, F_SETFD, fdFlags);"));
    // The copy's own descriptor always goes.
    assert!(sub.contains("if (copy >= 0) {\n      libcClose(copy);"));
    // fopen's FILE* is reached through its descriptor.
    assert!(code.contains("fd = retval.isNull() ? -1 : libcFileno(retval);"));
    // A hit only when something was hidden.
    assert!(code.contains("if (substitute(this.target, fd)) {\n          hit(id);"));
}

#[test]
fn smaps_drops_a_named_mapping_with_all_its_lines() {
    // Review #4: an smaps mapping is a header and its attribute lines.
    let code = strip_comments(ANTIFRIDA.source);
    assert!(code.contains("const SMAPS_HEADER = /^[0-9a-f]+-[0-9a-f]+ /;"));
    let f = js_function(&code, "filtered");
    assert!(f.contains(
        "if (kind === 'smaps' && SMAPS_HEADER.test(line)) {\n      dropping = namesWord(line);"
    ));
    assert!(f.contains("if (kind === 'smaps' && dropping) {\n      kept = null;"));
    assert!(f.contains("return { bytes: bytesOf(out.join('')), changed: changed };"));
}

#[test]
fn shared_native_helpers_live_once() {
    // Review #5: libc lookups, the hook placer and `hit` live in native.js.
    for (name, src) in [
        ("antifrida.js", ANTIFRIDA.source),
        ("emulator.js", EMULATOR.source),
    ] {
        let code = strip_comments(src);
        for own in [
            "function attachNamed",
            "function libcExport",
            "function hit",
            "Process.getModuleByName",
            "findExportByName",
        ] {
            assert!(!code.contains(own), "{name} defines {own}");
        }
        assert!(code.contains("from './native.js';"), "{name}");
    }
    let native = strip_comments(NATIVE.source);
    for f in [
        "export function hit (",
        "export function libcExport (",
        "export function libcFunction (",
        "export function hookReport (",
        "export function attachNamed (",
        "export function fromPlatform (",
    ] {
        assert!(native.contains(f), "{f}");
    }
}

#[test]
fn unanswered_property_reads_never_reach_from_platform() {
    // Fix round 2: a property read for a key we don't answer stays a plain
    // string check; the caller lookup (a ModuleMap) runs only for ours.
    let code = strip_comments(EMULATOR.source);
    let get = js_function(&code, "hookPropertyGet");
    assert!(get.contains(
        "const answer = emulatorProp(args[0].readCString());\n          if (answer !== undefined && !fromPlatform(this.returnAddress)) {"
    ));
    assert_eq!(get.matches("fromPlatform(").count(), 1);
    let read = js_function(&code, "hookPropertyReadCallback");
    // onEnter only swaps the callback and keeps the caller for the wrapper.
    assert!(read.contains(
        "pendingRead.set(Process.getCurrentThreadId(), { original: original, caller: this.returnAddress });"
    ));
    assert!(read.contains("if (answer !== undefined && !fromPlatform(pending.caller)) {"));
    assert_eq!(read.matches("fromPlatform(").count(), 1);
    // The map and its observer are set up as the part loads, never first
    // inside a hooked call.
    assert!(code.contains("  watchPlatform();\n"));
    let native = strip_comments(NATIVE.source);
    assert!(native.contains("export function watchPlatform () {\n  platformModules();\n}"));
}

// Task 26: the Flutter TLS part (F15).

#[test]
fn flutter_follows_emulator_in_order() {
    assert_eq!(BypassPart::ALL.len(), 6);
    assert_eq!(BypassPart::ALL[5], BypassPart::Flutter);
    assert_eq!(BypassPart::Flutter.id(), "flutter");
    assert_eq!(BypassPart::Flutter.label(), "Flutter TLS");
    assert_eq!(BypassPart::from_id("flutter"), Some(BypassPart::Flutter));
    let line = sent(r#"{"aemu":1,"kind":"hooks","part":"flutter","hooked":["a"],"missing":[]}"#);
    assert_eq!(
        parse_inject_line(&line),
        InjectLine::Event(ScriptEvent::HooksReady {
            part: BypassPart::Flutter,
            hooked: vec!["a".into()],
            missing: vec![],
        })
    );
}

#[test]
fn flutter_js_waits_with_module_observer_and_uses_interceptor_replace() {
    // Our asset's text, never the bundle (pre-flight #26).
    let code = strip_comments(FLUTTER.source);
    // It waits for the library: the module observer (D4.3), with
    // android_dlopen_ext where the observer is missing, as T9's hooks do.
    assert!(code.contains("const LIB = 'libflutter.so';"));
    assert!(code.contains("Process.findModuleByName(LIB)"));
    assert!(code.contains("Process.attachModuleObserver({"));
    assert!(code.contains("onAdded (module) {\n          if (module.name === LIB) {"));
    assert!(code.contains("Module.findGlobalExportByName('android_dlopen_ext')"));
    // The ABI: the process's, and the library's own ELF header.
    assert!(code.contains("const ABI = ABIS[Process.arch];"));
    assert!(code.contains("module.base.add(18).readU16()"));
    // Only the library's executable ranges are scanned, with this ABI's
    // patterns.
    assert!(code.contains("module.enumerateRanges('r-x')"));
    assert!(code.contains("Memory.scanSync(range.base, range.size, p.hex)"));
    assert!(code.contains("PATTERNS.filter((p) => p.abi === ABI)"));
    // Exactly one match, its bytes checked again, then replaced by a
    // function that answers ssl_verify_ok.
    assert!(code.contains("const SSL_VERIFY_OK = 0;"));
    assert!(code.contains("new NativeCallback(() => {"));
    assert!(code.contains("return SSL_VERIFY_OK;\n    }, 'int', ['pointer']);"));
    assert_eq!(code.matches("Interceptor.replace(").count(), 1);
    // The only attach is the fallback wait on android_dlopen_ext.
    assert_eq!(code.matches("Interceptor.attach(").count(), 1);
    assert!(code.contains("dlopenHook = Interceptor.attach(dlopen, {"));
    let patch = js_function(&code, "patch");
    let check = patch.find("if (!bytesMatch(target, p.hex))");
    let replace = patch.find("Interceptor.replace(target, verifyOk);");
    assert!(
        check.is_some() && replace.is_some() && check < replace,
        "{patch}"
    );
    assert!(patch.contains("try {"));
    // A changed byte or a failed replace reports the function as missing.
    assert_eq!(patch.matches("report.notPlaced.push(p.hooked);").count(), 2);
    assert_eq!(patch.matches("report.placed.push(p.hooked);").count(), 1);
    // One report, from the part, with nothing of the app in it.
    assert_eq!(code.matches("sendReport(").count(), 1);
    assert!(code.contains(
        "sendReport({ kind: 'hooks', part: 'flutter', hooked: report.placed, missing: report.notPlaced });"
    ));
    assert!(code.contains("hit('libflutter.so ssl_verify_peer_cert');"));
    // The table is our generated module; no Java.
    let imported = imports(FLUTTER.source);
    assert!(imported.contains(&"./flutter_patterns.js".to_owned()));
    assert!(!imported.contains(&"frida-java-bridge".to_owned()));
}

/// Final review item 3: a range whose scan throws is never taken for "no
/// match" (another range's look-alike would be patched); nothing is
/// replaced and the reason is said. Each throwing setup step (the
/// replacement's callback, the observer, the dlopen wait) is in a `try`,
/// so one throw never ends the other bypass parts.
#[test]
fn flutter_scan_failure_refuses_and_setup_is_guarded() {
    let code = strip_comments(FLUTTER.source);
    assert!(
        code.contains("const CANT_READ = \"Couldn't read libflutter.so; nothing was changed\";")
    );
    let scan = js_function(&code, "scan");
    assert!(
        scan.contains("} catch (e) {\n        failed = true;\n        break;"),
        "{scan}"
    );
    assert!(scan.contains("return { hits, failed };"), "{scan}");
    let ranges = js_function(&code, "codeRanges");
    assert!(ranges.contains("return null;"), "{ranges}");
    let outcome = js_function(&code, "outcome");
    let failed = outcome.find("if (found.failed) {\n    return { missing: CANT_READ };");
    let none = outcome.find("if (found.hits.length === 0) {");
    assert!(
        failed.is_some() && none.is_some() && failed < none,
        "{outcome}"
    );
    // The callback is made in a try; without it nothing is replaced.
    let make = js_function(&code, "makeVerifyOk");
    assert!(
        make.contains("try {\n    return new NativeCallback(() => {"),
        "{make}"
    );
    assert!(make.contains("} catch (e) {\n    return null;"), "{make}");
    let patch = js_function(&code, "patch");
    assert!(
        patch.contains("if (verifyOk === null) {\n    report.notPlaced.push(CANT_READ);"),
        "{patch}"
    );
    // The waits: a throw says it can't wait, and reports.
    let wait = js_function(&code, "wait");
    assert!(wait.contains("try {"), "{wait}");
    assert!(
        wait.contains("} catch (e) {\n    report.notPlaced.push(CANT_WAIT);\n    sendHooks();"),
        "{wait}"
    );
}

#[test]
fn zero_matches_reports_not_supported_with_range() {
    let code = strip_comments(FLUTTER.source);
    assert!(code.contains(
        "import { NOT_RECOGNISED, NOT_SUPPORTED, PATTERNS } from './flutter_patterns.js';"
    ));
    let outcome = js_function(&code, "outcome");
    // Zero: not supported, naming the versions checked; several: not
    // recognised with their count; one: that pattern.
    assert!(
        outcome.contains("if (found.hits.length === 0) {\n    return { missing: NOT_SUPPORTED };"),
        "{outcome}"
    );
    assert!(outcome.contains(
        "if (found.hits.length > 1) {\n    return { missing: NOT_RECOGNISED.replace('{n}', String(found.hits.length)) };"
    ));
    // The wrong ABI (or no library header) is not supported either.
    let patch = js_function(&code, "patch");
    assert!(
        patch.contains("if (!abiMatches(module)) {\n    report.notPlaced.push(NOT_SUPPORTED);")
    );
    // The packed table names the range.
    let assets = check_package(&bypass_bundle(&[BypassPart::Flutter]), "/bypass/main.js");
    let table = asset(&assets, FLUTTER_TABLE_PATH);
    assert!(table.contains("Flutter engine not supported (checked on 3.27.0–3.50.4)"));
    assert!(table.contains("Flutter engine not recognised ({n} matches)"));
    for p in crate::FLUTTER_PATTERNS {
        assert!(table.contains(p.hex), "{}", p.hex);
    }
}

#[test]
fn flutter_header_cites_references_only() {
    let low = FLUTTER.source.to_lowercase();
    for banned in [
        "codeshare",
        "objection",
        "reflutter",
        "nviso",
        "gpl",
        "copyright",
        "license",
        "github.com",
        "http://",
        "https://",
    ] {
        assert!(!low.contains(banned), "flutter.js holds {banned}");
    }
    assert!(FLUTTER.source.contains(
        "Written for this app. References, read only and nothing copied: the\n// OWASP MASTG"
    ));
}

#[test]
fn flutter_part_rides_on_script_runs() {
    let pkg = custom("s", "1;", &[BypassPart::Flutter]);
    let assets = check_package(&pkg, "/custom/main.js");
    assert!(
        imports(asset(&assets, "/custom/main.js")).contains(&"../bypass/flutter.js".to_owned())
    );
    assert_eq!(asset(&assets, "/bypass/flutter.js"), FLUTTER.source);
    assert_eq!(
        asset(&assets, FLUTTER_TABLE_PATH),
        crate::flutter_patterns::patterns_js()
    );
}
