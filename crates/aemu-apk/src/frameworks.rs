//! Framework detection (F3): which cross-platform framework built an app,
//! told from entry names and at most 16 bytes of one entry
//! (`assets/index.android.bundle`, for the Hermes header). Names are
//! compared exactly, as their raw bytes; only `lib/<abi>/<file>`,
//! `assets/…` and `assemblies/…` names count. Nothing else is read, so a
//! "zip bomb" bundle costs 16 inflated bytes.

use crate::apk::Apk;

/// The Hermes bytecode file magic (u64, little-endian), as
/// `include/hermes/BCGen/HBC/BytecodeFileFormat.h` in facebook/hermes
/// states it; the bytecode version is the u32 (little-endian) right after.
pub const HERMES_MAGIC: u64 = 0x1F1903C103BC1FC6;

/// Bytes read from the start of the React Native bundle.
pub const FRAMEWORK_HEAD_BYTES: usize = 16;

const BUNDLE: &str = "assets/index.android.bundle";
const IL2CPP_METADATA: &str = "assets/bin/Data/Managed/Metadata/global-metadata.dat";
const MONO_MANAGED: &str = "assets/bin/Data/Managed/";
const CORDOVA: &str = "assets/www/cordova.js";
const CAPACITOR: &str = "assets/capacitor.config.json";
const ASSEMBLIES: &str = "assemblies/";
const BLOB_PREFIX: &str = "libassemblies.";
const BLOB_SUFFIX: &str = ".blob.so";

/// A framework an app was built with. The order of the variants is the
/// order `detect_frameworks` lists them in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Framework {
    Flutter,
    /// The bundle is Hermes bytecode of this version (a number from the
    /// file, shown as data).
    ReactNativeHermes {
        version: u32,
    },
    ReactNativeJs,
    Xamarin,
    UnityIl2cpp,
    UnityMono,
    Cordova,
    Capacitor,
}

/// The fixed note for a detected framework, in the app's own words.
pub fn framework_note(f: &Framework) -> String {
    match f {
        Framework::Flutter => "Flutter: app logic is Dart compiled to native code in libapp.so; \
             the DEX holds only the embedding. Flutter's HTTP client ignores the device proxy, \
             and generic Unpin doesn't reach its TLS."
            .to_owned(),
        Framework::ReactNativeHermes { version } => format!(
            "React Native (Hermes bytecode v{version}): JS logic is Hermes bytecode in \
             index.android.bundle; the workbench shows it only in hex."
        ),
        Framework::ReactNativeJs => "React Native (plain JS): JS logic is JavaScript source in \
             index.android.bundle; the DEX holds only the bridge."
            .to_owned(),
        Framework::Xamarin => "Xamarin / .NET MAUI: app logic is .NET code in the assemblies \
             (assemblies/ or libassemblies.*.blob.so); the DEX holds only Java stubs."
            .to_owned(),
        Framework::UnityIl2cpp => "Unity (IL2CPP): game logic is C# compiled to native code in \
             libil2cpp.so, its names in global-metadata.dat; the DEX holds only the player."
            .to_owned(),
        Framework::UnityMono => "Unity (Mono): game logic is .NET code in \
             assets/bin/Data/Managed/*.dll; the DEX holds only the player."
            .to_owned(),
        Framework::Cordova => "Cordova: app logic is web code under assets/www/, run in a \
             WebView; the DEX holds only the shell and its plugins."
            .to_owned(),
        Framework::Capacitor => "Capacitor: app logic is web code under assets/public/, run in \
             a WebView; the DEX holds only the shell and its plugins."
            .to_owned(),
    }
}

/// The frameworks `apk` was built with, in `Framework`'s order.
pub fn detect_frameworks(apk: &Apk) -> Vec<Framework> {
    detect_frameworks_in([apk])
}

/// The frameworks of one app's APKs taken together (a base and its
/// splits: native libraries often sit in an ABI split), in `Framework`'s
/// order.
pub fn detect_frameworks_in<'a>(apks: impl IntoIterator<Item = &'a Apk>) -> Vec<Framework> {
    let mut e = Evidence::default();
    for apk in apks {
        e.add(apk);
    }
    e.frameworks()
}

/// What the bundle's first bytes say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BundleHead {
    Hermes(u32),
    Plain,
}

/// Reads at most the first 16 bytes of the bundle: Hermes when the magic
/// and a whole version are there, plain JS otherwise.
fn read_bundle_head(head: &[u8]) -> BundleHead {
    let magic = head
        .get(..8)
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map(u64::from_le_bytes);
    let version = head
        .get(8..12)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(u32::from_le_bytes);
    match (magic, version) {
        (Some(HERMES_MAGIC), Some(v)) => BundleHead::Hermes(v),
        _ => BundleHead::Plain,
    }
}

/// `lib/<abi>/<file>`: the ABI folder and the file name, each one plain
/// non-empty segment.
fn lib_file(name: &str) -> Option<(&str, &str)> {
    let (abi, file) = name.strip_prefix("lib/")?.split_once('/')?;
    let plain = |s: &str| !s.is_empty() && s != "." && s != ".." && !s.contains('/');
    (plain(abi) && plain(file)).then_some((abi, file))
}

/// The evidence found so far, across one or more APKs of one app (a base
/// and its splits: native libraries often sit in an ABI split).
#[derive(Debug, Default)]
pub(crate) struct Evidence {
    flutter_abis: Vec<String>,
    app_abis: Vec<String>,
    /// The bundle's head, from the first APK holding a readable one.
    bundle: Option<BundleHead>,
    monodroid: bool,
    assemblies: bool,
    il2cpp: bool,
    il2cpp_metadata: bool,
    unity: bool,
    mono_dll: bool,
    cordova: bool,
    capacitor: bool,
}

/// Most ABI folders remembered per library kind (Android knows a handful).
const MAX_ABIS: usize = 64;

fn remember(list: &mut Vec<String>, abi: &str) {
    if list.len() < MAX_ABIS && !list.iter().any(|a| a == abi) {
        list.push(abi.to_owned());
    }
}

impl Evidence {
    /// Looks at `apk`'s entry names, and reads at most 16 bytes of its
    /// bundle when no earlier APK had a readable one. A bundle that can't
    /// be read is left out: Android couldn't load it either.
    pub(crate) fn add(&mut self, apk: &Apk) {
        for index in 0..apk.entries().len() {
            // Exact bytes: a name that isn't UTF-8 matches nothing here.
            let Some(name) = apk
                .raw_name(index)
                .and_then(|r| std::str::from_utf8(r).ok())
            else {
                continue;
            };
            if let Some((abi, file)) = lib_file(name) {
                match file {
                    "libflutter.so" => remember(&mut self.flutter_abis, abi),
                    "libapp.so" => remember(&mut self.app_abis, abi),
                    "libmonodroid.so" => self.monodroid = true,
                    "libil2cpp.so" => self.il2cpp = true,
                    "libunity.so" => self.unity = true,
                    _ => {
                        if file.len() >= BLOB_PREFIX.len() + BLOB_SUFFIX.len()
                            && file.starts_with(BLOB_PREFIX)
                            && file.ends_with(BLOB_SUFFIX)
                        {
                            self.assemblies = true;
                        }
                    }
                }
            } else if let Some(rest) = name.strip_prefix(ASSEMBLIES) {
                if !rest.is_empty() && !rest.ends_with('/') {
                    self.assemblies = true;
                }
            } else if name.starts_with("assets/") {
                match name {
                    BUNDLE if self.bundle.is_none() => {
                        self.bundle = apk
                            .entry_head(index, FRAMEWORK_HEAD_BYTES)
                            .ok()
                            .map(|h| read_bundle_head(&h));
                    }
                    IL2CPP_METADATA => self.il2cpp_metadata = true,
                    CORDOVA => self.cordova = true,
                    CAPACITOR => self.capacitor = true,
                    _ => {
                        if let Some(dll) = name.strip_prefix(MONO_MANAGED)
                            && dll.len() > ".dll".len()
                            && dll.ends_with(".dll")
                            && !dll.contains('/')
                        {
                            self.mono_dll = true;
                        }
                    }
                }
            }
        }
    }

    /// The frameworks the evidence shows, in `Framework`'s order. Flutter
    /// needs both of its libraries in one ABI folder.
    pub(crate) fn frameworks(&self) -> Vec<Framework> {
        let mut out = Vec::new();
        if self.flutter_abis.iter().any(|a| self.app_abis.contains(a)) {
            out.push(Framework::Flutter);
        }
        match self.bundle {
            Some(BundleHead::Hermes(version)) => out.push(Framework::ReactNativeHermes { version }),
            Some(BundleHead::Plain) => out.push(Framework::ReactNativeJs),
            None => {}
        }
        if self.monodroid && self.assemblies {
            out.push(Framework::Xamarin);
        }
        if self.il2cpp && self.il2cpp_metadata {
            out.push(Framework::UnityIl2cpp);
        }
        if self.unity && self.mono_dll {
            out.push(Framework::UnityMono);
        }
        if self.cordova {
            out.push(Framework::Cordova);
        }
        if self.capacitor {
            out.push(Framework::Capacitor);
        }
        out
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
pub(crate) mod tests {
    use std::io::{Cursor, Write};

    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    use super::*;
    use crate::apk::open_apk;

    fn zip_with(files: &[(&str, &[u8])], method: CompressionMethod) -> Vec<u8> {
        let mut w = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in files {
            let opts = SimpleFileOptions::default()
                .compression_method(method)
                .large_file(false);
            w.start_file(*name, opts).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn apk_of(bytes: &[u8]) -> Apk {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.apk");
        std::fs::write(&path, bytes).unwrap();
        // The open file stays readable once the folder is gone.
        open_apk(&path).unwrap()
    }

    /// An APK holding `files`, deflated.
    pub(crate) fn test_apk(files: &[(&str, &[u8])]) -> Apk {
        apk_of(&zip_with(files, CompressionMethod::Deflated))
    }

    fn hermes_head(version: u32) -> Vec<u8> {
        let mut head = HERMES_MAGIC.to_le_bytes().to_vec();
        head.extend_from_slice(&version.to_le_bytes());
        head
    }

    #[test]
    fn hermes_bundle_reads_version_96() {
        let mut head = 0x1F1903C103BC1FC6u64.to_le_bytes().to_vec();
        head.extend_from_slice(&96u32.to_le_bytes());
        let apk = test_apk(&[("assets/index.android.bundle", &head)]);
        assert_eq!(
            detect_frameworks(&apk),
            vec![Framework::ReactNativeHermes { version: 96 }]
        );
        assert_eq!(
            framework_note(&Framework::ReactNativeHermes { version: 96 }),
            "React Native (Hermes bytecode v96): JS logic is Hermes bytecode in index.android.bundle; the workbench shows it only in hex."
        );
    }

    #[test]
    fn flutter_needs_both_libs_in_one_abi() {
        assert_eq!(
            detect_frameworks(&test_apk(&[
                ("lib/arm64-v8a/libflutter.so", b""),
                ("lib/arm64-v8a/libapp.so", b"")
            ])),
            vec![Framework::Flutter]
        );
        assert!(detect_frameworks(&test_apk(&[("lib/arm64-v8a/libflutter.so", b"")])).is_empty());
        // Split across two ABIs: not one Flutter build.
        assert!(
            detect_frameworks(&test_apk(&[
                ("lib/arm64-v8a/libflutter.so", b""),
                ("lib/x86_64/libapp.so", b"")
            ]))
            .is_empty()
        );
        // Not under lib/<abi>/ exactly.
        assert!(
            detect_frameworks(&test_apk(&[
                ("assets/lib/arm64-v8a/libflutter.so", b""),
                ("assets/lib/arm64-v8a/libapp.so", b""),
                ("lib/libflutter.so", b""),
                ("lib/libapp.so", b""),
                ("lib/a/b/libflutter.so", b""),
                ("lib/a/b/libapp.so", b""),
            ]))
            .is_empty()
        );
    }

    #[test]
    fn plain_js_bundle_without_magic() {
        let apk = test_apk(&[(
            "assets/index.android.bundle",
            b"var __BUNDLE_START_TIME__=1;",
        )]);
        assert_eq!(detect_frameworks(&apk), vec![Framework::ReactNativeJs]);
        // An empty bundle and a magic without a whole version are plain too.
        let apk = test_apk(&[("assets/index.android.bundle", b"")]);
        assert_eq!(detect_frameworks(&apk), vec![Framework::ReactNativeJs]);
        let apk = test_apk(&[(
            "assets/index.android.bundle",
            &HERMES_MAGIC.to_le_bytes()[..],
        )]);
        assert_eq!(detect_frameworks(&apk), vec![Framework::ReactNativeJs]);
        // Another name, or another case, is no bundle.
        let apk = test_apk(&[
            ("assets/Index.android.bundle", &hermes_head(96)),
            ("index.android.bundle", &hermes_head(96)),
        ]);
        assert!(detect_frameworks(&apk).is_empty());
        assert!(framework_note(&Framework::ReactNativeJs).starts_with("React Native (plain JS)"));
    }

    #[test]
    fn xamarin_by_monodroid_and_assemblies_or_blob() {
        let mono = ("lib/arm64-v8a/libmonodroid.so", &b""[..]);
        assert_eq!(
            detect_frameworks(&test_apk(&[mono, ("assemblies/App.dll", b"MZ")])),
            vec![Framework::Xamarin]
        );
        assert_eq!(
            detect_frameworks(&test_apk(&[
                mono,
                ("lib/arm64-v8a/libassemblies.arm64-v8a.blob.so", b"")
            ])),
            vec![Framework::Xamarin]
        );
        assert!(detect_frameworks(&test_apk(&[mono])).is_empty());
        assert!(detect_frameworks(&test_apk(&[("assemblies/App.dll", b"MZ")])).is_empty());
        assert!(
            detect_frameworks(&test_apk(&[
                mono,
                ("lib/arm64-v8a/libassemblies.blob.so", b""),
                ("assemblies/", b""),
                ("assets/assemblies/App.dll", b""),
            ]))
            .is_empty()
        );
        assert!(framework_note(&Framework::Xamarin).starts_with("Xamarin / .NET MAUI:"));
    }

    #[test]
    fn unity_il2cpp_needs_metadata() {
        let lib = ("lib/arm64-v8a/libil2cpp.so", &b""[..]);
        let meta = (IL2CPP_METADATA, &b"\xAF\x1B\xB1\xFA"[..]);
        assert_eq!(
            detect_frameworks(&test_apk(&[lib, meta])),
            vec![Framework::UnityIl2cpp]
        );
        assert!(detect_frameworks(&test_apk(&[lib])).is_empty());
        assert!(detect_frameworks(&test_apk(&[meta])).is_empty());
        assert!(framework_note(&Framework::UnityIl2cpp).starts_with("Unity (IL2CPP):"));
    }

    #[test]
    fn unity_mono_needs_managed_dll() {
        let lib = ("lib/armeabi-v7a/libunity.so", &b""[..]);
        assert_eq!(
            detect_frameworks(&test_apk(&[
                lib,
                ("assets/bin/Data/Managed/Assembly-CSharp.dll", b"MZ")
            ])),
            vec![Framework::UnityMono]
        );
        assert!(detect_frameworks(&test_apk(&[lib])).is_empty());
        assert!(
            detect_frameworks(&test_apk(&[
                lib,
                ("assets/bin/Data/Managed/.dll", b""),
                ("assets/bin/Data/Managed/sub/A.dll", b""),
                ("assets/bin/Data/Managed/A.DLL", b""),
            ]))
            .is_empty()
        );
        // IL2CPP and Mono pieces together list both, in order.
        assert_eq!(
            detect_frameworks(&test_apk(&[
                lib,
                ("assets/bin/Data/Managed/A.dll", b""),
                ("lib/armeabi-v7a/libil2cpp.so", b""),
                (IL2CPP_METADATA, b""),
            ])),
            vec![Framework::UnityIl2cpp, Framework::UnityMono]
        );
    }

    #[test]
    fn cordova_and_capacitor_by_asset() {
        assert_eq!(
            detect_frameworks(&test_apk(&[("assets/www/cordova.js", b"")])),
            vec![Framework::Cordova]
        );
        assert_eq!(
            detect_frameworks(&test_apk(&[("assets/capacitor.config.json", b"{}")])),
            vec![Framework::Capacitor]
        );
        assert_eq!(
            detect_frameworks(&test_apk(&[
                ("assets/capacitor.config.json", b"{}"),
                ("assets/www/cordova.js", b""),
            ])),
            vec![Framework::Cordova, Framework::Capacitor]
        );
        assert!(
            detect_frameworks(&test_apk(&[
                ("www/cordova.js", b""),
                ("assets/public/capacitor.config.json", b""),
            ]))
            .is_empty()
        );
    }

    #[test]
    fn every_framework_in_table_order() {
        let head = hermes_head(94);
        let apk = test_apk(&[
            ("assets/capacitor.config.json", b"{}"),
            ("assets/www/cordova.js", b""),
            ("lib/x86/libunity.so", b""),
            ("assets/bin/Data/Managed/A.dll", b""),
            ("lib/x86/libil2cpp.so", b""),
            (IL2CPP_METADATA, b""),
            ("lib/x86/libmonodroid.so", b""),
            ("assemblies/A.dll", b""),
            ("assets/index.android.bundle", &head),
            ("lib/x86/libapp.so", b""),
            ("lib/x86/libflutter.so", b""),
        ]);
        assert_eq!(
            detect_frameworks(&apk),
            vec![
                Framework::Flutter,
                Framework::ReactNativeHermes { version: 94 },
                Framework::Xamarin,
                Framework::UnityIl2cpp,
                Framework::UnityMono,
                Framework::Cordova,
                Framework::Capacitor,
            ]
        );
    }

    #[test]
    fn evidence_spans_base_and_splits() {
        // Flutter's libraries in an ABI split, the IL2CPP metadata in the
        // base and its library in the split.
        let base = test_apk(&[(IL2CPP_METADATA, b""), ("lib/x86_64/libapp.so", b"")]);
        let split = test_apk(&[
            ("lib/arm64-v8a/libflutter.so", b""),
            ("lib/arm64-v8a/libapp.so", b""),
            ("lib/arm64-v8a/libil2cpp.so", b""),
        ]);
        let mut e = Evidence::default();
        e.add(&base);
        e.add(&split);
        assert_eq!(
            e.frameworks(),
            vec![Framework::Flutter, Framework::UnityIl2cpp]
        );
    }

    #[test]
    fn flutter_note_text_exact() {
        assert_eq!(
            framework_note(&Framework::Flutter),
            "Flutter: app logic is Dart compiled to native code in libapp.so; the DEX holds only the embedding. Flutter's HTTP client ignores the device proxy, and generic Unpin doesn't reach its TLS."
        );
    }

    #[test]
    fn deflated_bomb_bundle_reads_16_bytes_only() {
        // A Hermes header, then 64 MiB of zeros, deflated.
        let mut bundle = hermes_head(96);
        bundle.resize(64 << 20, 0);
        let mut zip = zip_with(
            &[("assets/index.android.bundle", &bundle)],
            CompressionMethod::Deflated,
        );
        drop(bundle);
        assert!(zip.len() < 1 << 20, "{} bytes", zip.len());
        // Damage the end of the deflated data: reading the whole entry now
        // fails, reading its head doesn't.
        let name_len = usize::from(u16::from_le_bytes([zip[26], zip[27]]));
        let extra_len = usize::from(u16::from_le_bytes([zip[28], zip[29]]));
        let compressed = u32::from_le_bytes([zip[18], zip[19], zip[20], zip[21]]) as usize;
        let data = 30 + name_len + extra_len;
        assert!(compressed > 40 << 10, "{compressed}");
        for b in &mut zip[data + compressed - 1024..data + compressed] {
            *b = 0xFF;
        }
        let mut apk = apk_of(&zip);
        assert!(
            apk.read_entry("assets/index.android.bundle", 128 << 20)
                .is_err()
        );
        assert_eq!(
            detect_frameworks(&apk),
            vec![Framework::ReactNativeHermes { version: 96 }]
        );
    }

    /// xorshift64, so the inputs are the same on every run.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    #[test]
    fn head_reader_mutations_never_panic() {
        let mut base = hermes_head(96);
        base.extend_from_slice(&[0xAB; 4]);
        assert_eq!(base.len(), FRAMEWORK_HEAD_BYTES);
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let mut hermes = 0;
        for i in 0..10_000 {
            let mut v = base.clone();
            match i % 3 {
                0 => v.truncate(rng.below(v.len() + 1)),
                1 => {
                    for _ in 0..1 + rng.below(4) {
                        let at = rng.below(v.len());
                        v[at] = rng.next() as u8;
                    }
                }
                _ => {
                    v = (0..rng.below(FRAMEWORK_HEAD_BYTES + 1))
                        .map(|_| rng.next() as u8)
                        .collect();
                }
            }
            let got = read_bundle_head(&v);
            let whole = v.len() >= 12 && v[..8] == HERMES_MAGIC.to_le_bytes();
            assert_eq!(matches!(got, BundleHead::Hermes(_)), whole, "{v:?}");
            if let BundleHead::Hermes(n) = got {
                assert_eq!(n.to_le_bytes(), v[8..12]);
                hermes += 1;
            }
        }
        assert!(hermes > 100, "{hermes}");
    }
}
