//! The native libraries of an app's APKs: every `lib/<abi>/<file>.so`
//! entry (exactly one folder under `lib/`; deeper paths are not libraries
//! Android installs), read and parsed one at a time so only one library's
//! bytes are in memory. A library over `MAX_SO_BYTES` is listed with the
//! reason and not read. At most `MAX_LIBS` are listed (the rest counted in a
//! note), and their parsed models share `MAX_NATIVE_MODEL_BYTES`, each
//! library always getting at least `MODEL_FLOOR` so early (attacker-named)
//! libraries can't starve the later ones.

use std::path::Path;

use crate::apk::open_apk;
use crate::elf::{ElfInfo, MAX_ELF_MODEL_BYTES, MAX_LIBS, parse_with};

/// Most bytes the parsed models of all listed libraries may take together,
/// beyond each one's floor (so at most twice this in all).
pub const MAX_NATIVE_MODEL_BYTES: usize = 64 << 20;
/// The model bytes every library gets, whatever the others took.
const MODEL_FLOOR: usize = MAX_NATIVE_MODEL_BYTES / MAX_LIBS;

/// One library: the APK (as the caller named it), its entry, the ABI folder
/// and file name, its stated size, and the parsed library or why it wasn't
/// read. Names come from the APK: show them as plain text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeLib {
    pub apk: String,
    pub entry: String,
    pub abi: String,
    pub file: String,
    pub size: u64,
    pub info: Result<ElfInfo, String>,
}

/// Caps, set lower by tests.
#[derive(Debug, Clone, Copy)]
struct Limits {
    so_bytes: usize,
    libs: usize,
}

/// The libraries of `apks` (name, path), in the given APK order and by ABI
/// then file name within each, plus notes (APKs that don't open, libraries
/// past the cap).
pub fn native_libs(apks: &[(String, &Path)]) -> (Vec<NativeLib>, Vec<String>) {
    libs_with(
        apks,
        Limits {
            so_bytes: crate::elf::MAX_SO_BYTES,
            libs: crate::elf::MAX_LIBS,
        },
    )
}

/// `(abi, file)` of a `lib/<abi>/<file>.so` entry name.
fn lib_path(name: &str) -> Option<(&str, &str)> {
    let (abi, file) = name.strip_prefix("lib/")?.split_once('/')?;
    let ok = !abi.is_empty() && !file.contains('/') && file.len() > 3 && file.ends_with(".so");
    ok.then_some((abi, file))
}

fn limit_text(n: usize) -> String {
    if n >= 1 << 20 && n.is_multiple_of(1 << 20) {
        format!("{} MiB", n >> 20)
    } else {
        format!("{n} bytes")
    }
}

fn libs_with(apks: &[(String, &Path)], limits: Limits) -> (Vec<NativeLib>, Vec<String>) {
    let mut libs = Vec::new();
    let mut notes = Vec::new();
    let mut more = 0usize;
    let mut model_left = MAX_NATIVE_MODEL_BYTES;
    for (label, path) in apks {
        let mut apk = match open_apk(path) {
            Ok(apk) => apk,
            Err(e) => {
                notes.push(format!("{label}: {e}"));
                continue;
            }
        };
        let mut found: Vec<(String, String, String, u64)> = apk
            .entries()
            .iter()
            .filter_map(|e| {
                let (abi, file) = lib_path(&e.name)?;
                Some((abi.to_string(), file.to_string(), e.name.clone(), e.size))
            })
            .collect();
        found.sort();
        for (abi, file, entry, size) in found {
            if libs.len() >= limits.libs {
                more += 1;
                continue;
            }
            let info = if size > limits.so_bytes as u64 {
                Err(format!(
                    "over the {} limit for a native library; not read",
                    limit_text(limits.so_bytes)
                ))
            } else {
                // Read, parsed and dropped here: one library in memory.
                match apk.read_entry(&entry, limits.so_bytes) {
                    Ok(bytes) => {
                        let (info, used) =
                            parse_with(&bytes, model_left.clamp(MODEL_FLOOR, MAX_ELF_MODEL_BYTES));
                        model_left = model_left.saturating_sub(used);
                        info.map_err(|e| e.to_string())
                    }
                    Err(e) => Err(e.to_string()),
                }
            };
            libs.push(NativeLib {
                apk: label.clone(),
                entry,
                abi,
                file,
                size,
                info,
            });
        }
    }
    if more > 0 {
        notes.push(format!(
            "{more} more native libraries weren't listed (at most {} are)",
            limits.libs
        ));
    }
    (libs, notes)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use std::io::{Cursor, Write};
    use std::path::PathBuf;

    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    use super::*;
    use crate::testelf::{Spec, TSym, build};

    fn zip_bytes(files: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut w = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in files {
            let opts = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .large_file(false);
            w.start_file(*name, opts).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    struct Apks {
        _dir: tempfile::TempDir,
        paths: Vec<(String, PathBuf)>,
    }

    type ApkSpec<'a> = (&'a str, Vec<(&'a str, Vec<u8>)>);

    impl Apks {
        fn new(apks: &[ApkSpec<'_>]) -> Apks {
            let dir = tempfile::tempdir().unwrap();
            let mut paths = Vec::new();
            for (name, files) in apks {
                let path = dir.path().join(name);
                std::fs::write(&path, zip_bytes(files)).unwrap();
                paths.push((name.to_string(), path));
            }
            Apks { _dir: dir, paths }
        }

        fn list(&self) -> Vec<(String, &Path)> {
            self.paths
                .iter()
                .map(|(n, p)| (n.clone(), p.as_path()))
                .collect()
        }
    }

    fn so(class64: bool, export: &str) -> Vec<u8> {
        build(&Spec {
            class64,
            dynsyms: vec![TSym::func(export, 0x100, 8)],
            ..Spec::default()
        })
        .bytes
    }

    #[test]
    fn libs_found_per_abi_in_base_and_splits() {
        let arm64 = so(true, "Java_a_B_c");
        let apks = Apks::new(&[
            (
                "base.apk",
                vec![
                    ("classes.dex", b"dex".to_vec()),
                    ("lib/x86_64/libfoo.so", so(true, "x86fn")),
                    ("lib/arm64-v8a/libfoo.so", arm64.clone()),
                    ("lib/arm64-v8a/libbroken.so", b"not an elf".to_vec()),
                ],
            ),
            (
                "split_config.armeabi_v7a.apk",
                vec![("lib/armeabi-v7a/libbar.so", so(false, "armfn"))],
            ),
            ("broken.apk", vec![]),
        ]);
        std::fs::write(&apks.paths[2].1, b"plain text").unwrap();
        let (libs, notes) = native_libs(&apks.list());
        let rows: Vec<(&str, &str, &str, &str)> = libs
            .iter()
            .map(|l| {
                (
                    l.apk.as_str(),
                    l.abi.as_str(),
                    l.file.as_str(),
                    l.entry.as_str(),
                )
            })
            .collect();
        assert_eq!(
            rows,
            [
                (
                    "base.apk",
                    "arm64-v8a",
                    "libbroken.so",
                    "lib/arm64-v8a/libbroken.so"
                ),
                (
                    "base.apk",
                    "arm64-v8a",
                    "libfoo.so",
                    "lib/arm64-v8a/libfoo.so"
                ),
                ("base.apk", "x86_64", "libfoo.so", "lib/x86_64/libfoo.so"),
                (
                    "split_config.armeabi_v7a.apk",
                    "armeabi-v7a",
                    "libbar.so",
                    "lib/armeabi-v7a/libbar.so"
                ),
            ]
        );
        assert!(libs[0].info.as_ref().unwrap_err().contains("ELF"));
        let foo = libs[1].info.as_ref().unwrap();
        assert_eq!(libs[1].size, arm64.len() as u64);
        assert!(foo.exports().any(|s| s.jni.is_some()));
        assert_eq!(
            libs[3].info.as_ref().unwrap().class,
            crate::elf::ElfClass::Elf32
        );
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].starts_with("broken.apk: "));
    }

    #[test]
    fn so_over_cap_is_listed_not_read() {
        let big = so(true, "f");
        let apks = Apks::new(&[(
            "base.apk",
            vec![
                ("lib/arm64-v8a/libbig.so", big.clone()),
                ("lib/arm64-v8a/libsmall.so", b"\x7fELF".to_vec()),
            ],
        )]);
        let (libs, _) = libs_with(
            &apks.list(),
            Limits {
                so_bytes: 100,
                libs: 256,
            },
        );
        assert_eq!(libs.len(), 2);
        assert_eq!(libs[0].file, "libbig.so");
        assert_eq!(libs[0].size, big.len() as u64);
        let err = libs[0].info.as_ref().unwrap_err();
        assert!(err.contains("limit"), "{err}");
        // The small one was read (and is damaged).
        assert!(libs[1].info.is_err());
        assert!(!libs[1].info.as_ref().unwrap_err().contains("limit"));
    }

    #[test]
    fn nested_lib_paths_are_ignored() {
        let lib = so(true, "f");
        let apks = Apks::new(&[(
            "base.apk",
            vec![
                ("lib/arm64-v8a/sub/libx.so", lib.clone()),
                ("lib/libtop.so", lib.clone()),
                ("lib//libx.so", lib.clone()),
                ("lib/arm64-v8a/.so", lib.clone()),
                ("assets/lib/arm64-v8a/liby.so", lib.clone()),
                ("lib/arm64-v8a/notes.txt", lib.clone()),
                ("lib/arm64-v8a/libok.so", lib),
            ],
        )]);
        let (libs, notes) = native_libs(&apks.list());
        let files: Vec<&str> = libs.iter().map(|l| l.entry.as_str()).collect();
        assert_eq!(files, ["lib/arm64-v8a/libok.so"]);
        assert!(notes.is_empty());
    }

    #[test]
    fn libs_over_cap_are_counted_in_a_note() {
        let lib = so(true, "f");
        let apks = Apks::new(&[(
            "base.apk",
            vec![
                ("lib/x86/liba.so", lib.clone()),
                ("lib/x86/libb.so", lib.clone()),
                ("lib/x86/libc.so", lib),
            ],
        )]);
        let (libs, notes) = libs_with(
            &apks.list(),
            Limits {
                so_bytes: 1 << 20,
                libs: 2,
            },
        );
        assert_eq!(libs.len(), 2);
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains("1 more"), "{notes:?}");
    }
}
