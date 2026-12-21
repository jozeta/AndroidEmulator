//! Generates `THIRD_PARTY_NOTICES.txt` at the repository root. Test-only: it
//! is never part of the app. Regenerate after `docs/third-party-crates.txt`
//! changes with:
//!
//! ```sh
//! cargo fetch    # once on a fresh machine: unpacks every crate's package
//! cargo test -p aemu-app regenerate_third_party_notices -- --ignored
//! ```
//!
//! Inputs: the crate list, each crate's package in Cargo's registry
//! (`$CARGO_HOME/registry/src/<index>/<name>-<version>`: its `AUTHORS*`, `LICENSE*`,
//! `LICENCE*`, `COPYING*`, `COPYRIGHT*`, `NOTICE*` and `UNLICENSE*` files and
//! a `LICENSES/` folder, verbatim), the standard texts in `docs/licenses/`
//! (for packages that ship no license file) and the vendored files named
//! below. The output is deterministic: crates sorted by name and version,
//! texts numbered in order of first use, and the only date is the crate
//! list's own.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Width of the generated prose (license texts stay as they are).
const WIDTH: usize = 96;
const RULE: &str = "==============================================================================";
const THIN: &str = "------------------------------------------------------------------------------";

/// The repository root.
fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// One crate of the list.
struct Listed {
    name: String,
    version: String,
    license: String,
}

/// The license texts, each kept once and numbered in order of first use.
#[derive(Default)]
struct Texts {
    index: HashMap<String, usize>,
    list: Vec<Text>,
}

struct Text {
    /// What the text is: a file name and where it was first found.
    title: String,
    /// Standard text used because a package ships none.
    standard: Option<String>,
    users: Vec<String>,
    body: String,
}

impl Texts {
    /// The text's number ("T1" is 1), adding it on first use.
    /// Texts that differ only in whitespace (line breaks, indentation) are
    /// the same text: the first one found is printed.
    fn add(&mut self, body: String, title: String, standard: Option<&str>, user: &str) -> usize {
        let key = body.split_whitespace().collect::<Vec<_>>().join(" ");
        let n = match self.index.get(&key) {
            Some(&n) => n,
            None => {
                self.list.push(Text {
                    title,
                    standard: standard.map(str::to_string),
                    users: Vec::new(),
                    body,
                });
                let n = self.list.len();
                self.index.insert(key, n);
                n
            }
        };
        let text = &mut self.list[n - 1];
        if text.users.last().map(String::as_str) != Some(user) {
            text.users.push(user.to_string());
        }
        n
    }
}

/// Line endings as `\n`, no BOM, no trailing spaces, no blank lines around.
fn normalize(text: &str) -> String {
    let text = text.trim_start_matches('\u{feff}');
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = text.lines().map(str::trim_end).collect();
    let start = lines.iter().position(|l| !l.is_empty()).unwrap_or(0);
    let end = lines
        .iter()
        .rposition(|l| !l.is_empty())
        .map_or(0, |e| e + 1);
    lines[start..end.max(start)].join("\n")
}

fn read_text(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("can't read {}: {e}", path.display()))?;
    let text =
        String::from_utf8(bytes).map_err(|_| format!("{} is not UTF-8 text", path.display()))?;
    Ok(normalize(&text))
}

/// Words wrapped at [`WIDTH`], every line starting with `indent`.
fn wrap(text: &str, indent: &str) -> String {
    wrap_units(text.split_whitespace(), indent)
}

/// "Used by: a v1, b v2" wrapped so that no entry is split.
fn used_by(users: &[String]) -> String {
    let last = users.len().saturating_sub(1);
    let units: Vec<String> = users
        .iter()
        .enumerate()
        .map(|(i, u)| {
            if i == last {
                u.clone()
            } else {
                format!("{u},")
            }
        })
        .collect();
    wrap_units(
        std::iter::once("Used by:").chain(units.iter().map(String::as_str)),
        "",
    )
}

/// Units (words, or entries kept whole) wrapped at [`WIDTH`].
fn wrap_units<'a>(units: impl Iterator<Item = &'a str>, indent: &str) -> String {
    let mut out = String::new();
    let mut line = String::new();
    for word in units {
        if !line.is_empty() && indent.len() + line.len() + 1 + word.len() > WIDTH {
            out.push_str(indent);
            out.push_str(&line);
            out.push('\n');
            line.clear();
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        out.push_str(indent);
        out.push_str(&line);
        out.push('\n');
    }
    out
}

/// The crate list's crates and its "Generated on" date.
fn read_list() -> Result<(Vec<Listed>, String), String> {
    let text = read_text(&repo().join("docs/third-party-crates.txt"))?;
    let mut date = None;
    let mut crates = Vec::new();
    for line in text.lines() {
        if let Some(comment) = line.strip_prefix('#') {
            if let Some(rest) = comment.split("Generated on ").nth(1) {
                date = rest.get(..10).map(str::to_string);
            }
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        let (head, license) = line
            .split_once(" | ")
            .ok_or_else(|| format!("crate list line without a license: {line}"))?;
        let head = head.trim_end_matches(" (proc-macro)");
        let (name, version) = head
            .split_once(" v")
            .ok_or_else(|| format!("crate list line without a version: {line}"))?;
        crates.push(Listed {
            name: name.to_string(),
            version: version.to_string(),
            license: license.trim().to_string(),
        });
    }
    crates.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    crates.dedup_by(|a, b| a.name == b.name && a.version == b.version);
    let date = date.ok_or("the crate list has no \"Generated on <date>\" line")?;
    Ok((crates, date))
}

/// Cargo's unpacked registry folders (`registry/src/<index>`), sorted.
fn registry_dirs() -> Result<Vec<PathBuf>, String> {
    let home = match std::env::var_os("CARGO_HOME") {
        Some(h) => PathBuf::from(h),
        None => {
            let user = std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .ok_or("neither CARGO_HOME nor HOME is set")?;
            PathBuf::from(user).join(".cargo")
        }
    };
    let src = home.join("registry/src");
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(&src)
        .map_err(|e| {
            format!(
                "can't read {} ({e}); run `cargo fetch` first",
                src.display()
            )
        })?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    Ok(dirs)
}

/// The package's license files, by name: `(name, text)`, sorted.
fn license_files(dir: &Path) -> Result<Vec<(String, String)>, String> {
    // AUTHORS: r-efi keeps its license grants and copyright holders there.
    // THIRD: uds_windows' THIRDPARTYNOTICES, security-framework's THIRD_PARTY.
    const PREFIXES: [&str; 8] = [
        "AUTHORS",
        "LICENSE",
        "LICENCE",
        "COPYING",
        "COPYRIGHT",
        "NOTICE",
        "THIRD",
        "UNLICENSE",
    ];
    let mut found = Vec::new();
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("can't read {}: {e}", dir.display()))?;
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name().to_string_lossy().into_owned();
        let upper = name.to_ascii_uppercase();
        if !PREFIXES.iter().any(|p| upper.starts_with(p)) {
            continue;
        }
        let path = entry.path();
        if path.is_file() {
            found.push((name, read_text(&path)?));
        } else if path.is_dir() && (upper == "LICENSES" || upper == "LICENSE") {
            let inner = std::fs::read_dir(&path)
                .map_err(|e| format!("can't read {}: {e}", path.display()))?;
            for file in inner.filter_map(Result::ok) {
                if file.path().is_file() {
                    let inner_name = file.file_name().to_string_lossy().into_owned();
                    found.push((format!("{name}/{inner_name}"), read_text(&file.path())?));
                }
            }
        }
    }
    found.retain(|(_, text)| !text.is_empty());
    found.sort();
    Ok(found)
}

/// The standard text of an SPDX license, for a package without its own.
fn standard_text(id: &str, crate_dir: &Path) -> Option<PathBuf> {
    if let Some(file) = font_text(id) {
        let path = crate_dir.join(file);
        return path.is_file().then_some(path);
    }
    matches!(id, "MIT" | "Apache-2.0" | "BSL-1.0" | "0BSD")
        .then(|| repo().join(format!("docs/licenses/{id}.txt")))
}

/// The font licenses epaint_default_fonts ships beside its fonts, not at
/// its root.
fn font_text(id: &str) -> Option<&'static str> {
    match id {
        "OFL-1.1" => Some("fonts/OFL.txt"),
        "Ubuntu-font-1.0" => Some("fonts/UFL.txt"),
        _ => None,
    }
}

/// "a", "a and b", "a, b and c".
fn and_list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// For a package without license files: the licenses whose standard texts
/// are used (every alternative there is a text for), and the alternatives
/// left out. `Err` when a required license has no text.
fn standard_choice(expr: &str, crate_dir: &Path) -> Result<(Vec<String>, Vec<String>), String> {
    let mut chosen = Vec::new();
    let mut left_out = Vec::new();
    let expr = expr.replace('/', " OR ");
    for part in expr.split(" AND ") {
        let part = part.replace(['(', ')'], " ");
        let alternatives: Vec<&str> = part.split(" OR ").map(str::trim).collect();
        let with_text: Vec<&str> = alternatives
            .iter()
            .copied()
            .filter(|id| standard_text(id, crate_dir).is_some())
            .collect();
        if with_text.is_empty() {
            return Err(format!(
                "no standard text for {part:?}; add it to docs/licenses/"
            ));
        }
        for id in alternatives {
            let list = if with_text.contains(&id) {
                &mut chosen
            } else {
                &mut left_out
            };
            if !list.iter().any(|c| c == id) {
                list.push(id.to_string());
            }
        }
    }
    Ok((chosen, left_out))
}

/// A `key = "value"` line of the package's `Cargo.toml`.
fn cargo_field(crate_dir: &Path, key: &str) -> Option<String> {
    let toml = std::fs::read_to_string(crate_dir.join("Cargo.toml")).ok()?;
    let prefix = format!("{key} = \"");
    toml.lines()
        .find_map(|l| l.strip_prefix(&prefix))
        .and_then(|v| v.split('"').next())
        .map(str::to_string)
}

/// For a choice that includes a GPL-family license: which options we use.
/// `None` when there is no such choice.
fn copyleft_choice(expr: &str) -> Option<String> {
    if expr.contains(" AND ") {
        return None;
    }
    let expr = expr.replace('/', " OR ");
    let ids: Vec<&str> = expr.split(" OR ").map(str::trim).collect();
    let (gpl, other): (Vec<&str>, Vec<&str>) = ids.iter().partition(|id| id.contains("GPL"));
    if gpl.is_empty() || other.is_empty() {
        return None;
    }
    Some(format!(
        "Used under its {} option; the {} alternative is not used.",
        other.join(" or "),
        gpl.join(" and ")
    ))
}

/// Where an MPL-licensed crate's source is.
fn mpl_source(c: &Listed, crate_dir: &Path) -> Option<String> {
    if !c.license.contains("MPL") {
        return None;
    }
    let mut n = format!(
        "{} source code is available at https://crates.io/crates/{}/{}",
        c.license, c.name, c.version
    );
    if let Some(repo) = cargo_field(crate_dir, "repository") {
        n.push_str(&format!(" and {repo}"));
    }
    n.push('.');
    Some(n)
}

/// The package's authors from its `Cargo.toml`, without e-mail addresses.
fn authors(crate_dir: &Path) -> Vec<String> {
    let Ok(toml) = std::fs::read_to_string(crate_dir.join("Cargo.toml")) else {
        return Vec::new();
    };
    let mut lines = toml.lines();
    let mut found = String::new();
    while let Some(line) = lines.next() {
        if line.trim_start().starts_with("authors = [") {
            found.push_str(line);
            if !line.contains(']') {
                for more in lines.by_ref() {
                    found.push_str(more);
                    if more.trim() == "]" {
                        break;
                    }
                }
            }
            break;
        }
    }
    found
        .split('"')
        .skip(1)
        .step_by(2)
        .map(|a| a.split(" <").next().unwrap_or(a).trim().to_string())
        .filter(|a| !a.is_empty())
        .collect()
}

/// " [T1, T2]".
fn refs(ids: &[usize]) -> String {
    let list: Vec<String> = ids.iter().map(|n| format!("T{n}")).collect();
    format!("[{}]", list.join(", "))
}

/// A crate's folder in the registry.
fn find_crate(registries: &[PathBuf], c: &Listed) -> Option<PathBuf> {
    registries
        .iter()
        .map(|r| r.join(format!("{}-{}", c.name, c.version)))
        .find(|p| p.is_dir())
}

/// The whole notices file.
pub(super) fn generate() -> Result<String, String> {
    let (crates, date) = read_list()?;
    let registries = registry_dirs()?;
    let missing: Vec<String> = crates
        .iter()
        .filter(|c| find_crate(&registries, c).is_none())
        .map(|c| format!("{} v{}", c.name, c.version))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "{} crates have no sources in Cargo's registry (run `cargo fetch`): {}",
            missing.len(),
            missing.join(", ")
        ));
    }

    let mut texts = Texts::default();
    let mut index = String::new();
    let mut no_files = 0usize;
    for c in &crates {
        let user = format!("{} v{}", c.name, c.version);
        let dir = find_crate(&registries, c).ok_or_else(|| format!("{user} vanished"))?;
        let files = license_files(&dir)?;
        let mut ids = Vec::new();
        let mut note = None;
        if files.is_empty() {
            no_files += 1;
            let (chosen, left_out) =
                standard_choice(&c.license, &dir).map_err(|e| format!("{user}: {e}"))?;
            let (fonts, standard): (Vec<String>, Vec<String>) =
                chosen.into_iter().partition(|id| font_text(id).is_some());
            for id in standard.iter().chain(&fonts) {
                let path = standard_text(id, &dir).ok_or_else(|| format!("{user}: {id}"))?;
                let body = read_text(&path)?;
                ids.push(match font_text(id) {
                    Some(file) => texts.add(body, format!("{file} of {user}"), None, &user),
                    None => texts.add(body, format!("{id} (standard text)"), Some(id), &user),
                });
            }
            let who = authors(&dir);
            let who = if who.is_empty() {
                format!("the {} authors", c.name)
            } else {
                who.join(", ")
            };
            let mut n = format!(
                "The package ships no license file at its root: the standard {} text{} for its \
                 declared license, copyright {who}.",
                and_list(&standard),
                if standard.len() == 1 { "" } else { "s" }
            );
            if !fonts.is_empty() {
                n.push_str(&format!(" {} from its fonts folder.", and_list(&fonts)));
            }
            if !left_out.is_empty() {
                n.push_str(&format!(" Alternative not used: {}.", left_out.join(", ")));
            }
            note = Some(n);
        } else {
            for (name, body) in files {
                ids.push(texts.add(body, format!("{name} of {user}"), None, &user));
            }
        }
        ids.sort_unstable();
        ids.dedup();
        index.push_str(&format!("  {user}  {}  {}\n", c.license, refs(&ids)));
        let extra = [copyleft_choice(&c.license), mpl_source(c, &dir)];
        let notes: Vec<String> = note
            .into_iter()
            .chain(extra.into_iter().flatten())
            .collect();
        if !notes.is_empty() {
            index.push_str(&wrap(&notes.join(" "), "      "));
        }
    }

    let mut out = String::new();
    out.push_str("THIRD-PARTY NOTICES FOR ANDROIDEMULATOR\n");
    out.push_str(RULE);
    out.push_str("\n\n");
    out.push_str(&wrap(
        &format!(
            "Generated from docs/third-party-crates.txt (crate list of {date}) and each \
             crate's own package by `cargo test -p aemu-app regenerate_third_party_notices -- \
             --ignored`. Do not edit by hand."
        ),
        "",
    ));
    out.push('\n');
    out.push_str(&wrap(
        "AndroidEmulator itself is licensed under the MIT License (see LICENSE). It contains \
         the third-party software listed below. Each entry names its license and the \
         numbered license texts ([T1], [T2], ...) printed in part 4; crates that ship an \
         identical text share one entry there. Where a crate is offered under a choice of \
         licenses, every text it ships is included.",
        "",
    ));
    out.push('\n');

    out.push_str(&format!("1. RUST CRATES\n{THIN}\n\n"));
    out.push_str(&format!("  Rust crates: {}\n", crates.len()));
    out.push_str(&format!(
        "  Crates whose package ships no license file: {no_files}\n\n"
    ));
    out.push_str(&index);
    out.push('\n');

    out.push_str(&format!("2. OTHER COMPONENTS IN THE APP\n{THIN}\n\n"));
    out.push_str(&other_components(&crates, &registries, &mut texts)?);

    out.push_str(&format!(
        "3. DOWNLOADED AT RUNTIME, NEVER BUNDLED\n{THIN}\n\n"
    ));
    out.push_str(&runtime_downloads()?);

    out.push_str(&format!("4. LICENSE TEXTS\n{THIN}\n\n"));
    out.push_str(&format!("  License texts: {}\n\n", texts.list.len()));
    for (i, t) in texts.list.iter().enumerate() {
        out.push_str(RULE);
        out.push('\n');
        out.push_str(&format!("[T{}] {}\n", i + 1, t.title));
        if let Some(id) = &t.standard {
            out.push_str(&wrap(
                &format!(
                    "The standard {id} text, used where a package declares {id} but ships \
                     no license file; the copyright holders are named with each entry in \
                     parts 1 and 2."
                ),
                "",
            ));
        }
        out.push_str(&used_by(&t.users));
        out.push_str(THIN);
        out.push('\n');
        out.push_str(&t.body);
        out.push_str("\n\n");
    }
    Ok(out)
}

/// A crate's registry folder by name (the list's version).
fn crate_dir_named(
    crates: &[Listed],
    registries: &[PathBuf],
    name: &str,
) -> Result<PathBuf, String> {
    let c = crates
        .iter()
        .find(|c| c.name == name)
        .ok_or_else(|| format!("{name} is not in the crate list"))?;
    find_crate(registries, c).ok_or_else(|| format!("{name} v{} has no sources", c.version))
}

/// Part 2: fonts, SQLite, frida-java-bridge, the AOSP table and the protos.
fn other_components(
    crates: &[Listed],
    registries: &[PathBuf],
    texts: &mut Texts,
) -> Result<String, String> {
    let repo = repo();
    let mut out = String::new();

    // egui's fonts.
    let fonts_crate = crates
        .iter()
        .find(|c| c.name == "epaint_default_fonts")
        .ok_or("epaint_default_fonts is not in the crate list")?;
    let fonts_dir = crate_dir_named(crates, registries, "epaint_default_fonts")?.join("fonts");
    let mut font_files: Vec<PathBuf> = std::fs::read_dir(&fonts_dir)
        .map_err(|e| format!("can't read {}: {e}", fonts_dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "txt"))
        .collect();
    font_files.sort();
    if font_files.is_empty() {
        return Err(format!("no font license texts in {}", fonts_dir.display()));
    }
    let user = format!("egui fonts (epaint_default_fonts v{})", fonts_crate.version);
    let mut ids = Vec::new();
    for path in &font_files {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        ids.push(texts.add(
            read_text(path)?,
            format!("fonts/{name} of {user}"),
            None,
            &user,
        ));
    }
    out.push_str(&format!(
        "2.1 egui's built-in fonts  OFL-1.1, Ubuntu-font-1.0, MIT  {}\n",
        refs(&ids)
    ));
    out.push_str(&wrap(
        "The fonts egui draws with (Ubuntu Light, Hack, Noto Emoji, the emoji icon font and \
         its egui-icons subset) are embedded in the app through the epaint_default_fonts \
         crate. Their license texts come from that crate's fonts folder: the SIL Open Font \
         License 1.1 (OFL.txt), the Ubuntu Font Licence 1.0 (UFL.txt) and the notes beside \
         each font.",
        "      ",
    ));
    out.push('\n');

    // SQLite.
    let sqlite = crates
        .iter()
        .find(|c| c.name == "libsqlite3-sys")
        .ok_or("libsqlite3-sys is not in the crate list")?;
    let header = crate_dir_named(crates, registries, "libsqlite3-sys")?.join("sqlite3/sqlite3.h");
    let header = std::fs::read_to_string(&header)
        .map_err(|e| format!("can't read {}: {e}", header.display()))?;
    let version = header
        .lines()
        .find_map(|l| l.strip_prefix("#define SQLITE_VERSION "))
        .map(|v| v.trim().trim_matches('"').to_string())
        .ok_or("no SQLITE_VERSION in sqlite3.h")?;
    out.push_str(&format!("2.2 SQLite {version}  public domain\n"));
    out.push_str(&wrap(
        &format!(
            "SQLite is compiled into the app from the amalgamation bundled with libsqlite3-sys \
             v{} (its own code is MIT, see part 1). SQLite's authors have dedicated it to the \
             public domain, so it needs no license text. Its authors ask instead: \"May you do \
             good and not evil. May you find forgiveness for yourself and forgive others. May \
             you share freely, never taking more than you give.\"",
            sqlite.version
        ),
        "      ",
    ));
    out.push('\n');

    // frida-java-bridge.
    let bridge = repo.join("crates/aemu-frida/js/vendor/frida-java-bridge");
    let package = std::fs::read_to_string(bridge.join("package.json"))
        .map_err(|e| format!("can't read frida-java-bridge's package.json: {e}"))?;
    let version = package
        .lines()
        .find_map(|l| l.trim().strip_prefix("\"version\": \""))
        .and_then(|v| v.split('"').next())
        .ok_or("no version in frida-java-bridge's package.json")?
        .to_string();
    let user = format!("frida-java-bridge {version}");
    let ids = vec![
        texts.add(
            read_text(&bridge.join("LICENSE"))?,
            format!("LICENSE of {user}"),
            None,
            &user,
        ),
        texts.add(
            read_text(&repo.join("docs/licenses/LGPL-2.0.txt"))?,
            "GNU Library General Public License, version 2 (LGPL-2.0), full text".to_string(),
            None,
            &user,
        ),
    ];
    out.push_str(&format!(
        "2.3 frida-java-bridge {version}  LGPL-2.0 WITH WxWindows-exception-3.1  {}\n",
        refs(&ids)
    ));
    out.push_str(&wrap(
        "Frida's Java bridge is packed, unmodified, into the scripts the app runs on a device \
         with frida-inject. It is licensed under the wxWindows Library Licence 3.1: the GNU \
         Library General Public License version 2 with the wxWindows exception. Its complete \
         source ships unmodified in this app's source repository, in \
         crates/aemu-frida/js/vendor/frida-java-bridge (with its VERSION file naming the \
         upstream tag, commit and file hashes); upstream is \
         https://github.com/frida/frida-java-bridge, tag v7.1.0. The full LGPL-2.0 text \
         follows the licence in part 4.",
        "      ",
    ));
    out.push('\n');

    // The AOSP permission table and the emulator protos.
    let apache = texts.add(
        read_text(&repo.join("docs/licenses/Apache-2.0.txt"))?,
        "Apache License 2.0 (standard text)".to_string(),
        None,
        "AOSP permission table",
    );
    out.push_str(&format!(
        "2.4 AOSP permission table  Apache-2.0  {}\n",
        refs(&[apache])
    ));
    out.push_str(&wrap(
        "The table of Android platform permissions and their protection levels \
         (crates/aemu-apk/src/permtable.rs) is generated from AOSP's \
         frameworks/base/core/res/AndroidManifest.xml at tag android-16.0.0_r1. Copyright (C) \
         The Android Open Source Project, licensed under the Apache License, Version 2.0.",
        "      ",
    ));
    out.push('\n');
    let proto = texts.add(
        read_text(&repo.join("proto/LICENSE-APACHE-2.0.txt"))?,
        "proto/LICENSE-APACHE-2.0.txt".to_string(),
        None,
        "Android Emulator gRPC protos",
    );
    out.push_str(&format!(
        "2.5 Android Emulator gRPC protos  Apache-2.0  {}\n",
        refs(&[proto])
    ));
    out.push_str(&wrap(
        "The app's emulator client is generated from emulator_controller.proto, \
         snapshot_service.proto and snapshot.proto, vendored in proto/ with their license. \
         Copyright (C) 2018 The Android Open Source Project, licensed under the Apache \
         License, Version 2.0.",
        "      ",
    ));
    out.push('\n');
    Ok(out)
}

/// Part 3: Google's SDK and Frida, downloaded at runtime.
fn runtime_downloads() -> Result<String, String> {
    let frida = std::fs::read_to_string(repo().join("crates/aemu-sdk/src/frida.rs"))
        .map_err(|e| format!("can't read aemu-sdk's frida.rs: {e}"))?;
    let version = frida
        .lines()
        .find_map(|l| l.strip_prefix("pub const FRIDA_VERSION: &str = \""))
        .and_then(|v| v.split('"').next())
        .ok_or("no FRIDA_VERSION in aemu-sdk's frida.rs")?
        .to_string();
    let mut out = String::new();
    out.push_str("3.1 Google's Android SDK components\n");
    out.push_str(&wrap(
        "The Android Emulator, platform-tools (adb) and system images are Google's software. \
         The app downloads them from Google at runtime, after you accept the Android Software \
         Development Kit License in the app; they are never bundled with it, and their \
         licenses are shown when you accept them.",
        "      ",
    ));
    out.push('\n');
    out.push_str(&format!(
        "3.2 Frida {version} (frida-server and frida-inject)\n"
    ));
    out.push_str(&wrap(
        "On Research devices the app can download Frida's official frida-server and \
         frida-inject from Frida's GitHub releases at runtime, after you accept Frida's \
         license (the wxWindows Library Licence 3.1), which the app shows in the Frida tab \
         before the download. They are never bundled with the app.",
        "      ",
    ));
    out.push('\n');
    Ok(out)
}

/// Writes the notices file. Ignored: it reads Cargo's registry.
#[test]
#[ignore = "regenerates THIRD_PARTY_NOTICES.txt from Cargo's registry"]
fn regenerate_third_party_notices() {
    let text = match generate() {
        Ok(text) => text,
        Err(e) => panic!("THIRD_PARTY_NOTICES.txt not generated: {e}"),
    };
    let path = repo().join("THIRD_PARTY_NOTICES.txt");
    std::fs::write(&path, text).unwrap();
}

#[test]
fn normalize_trims_line_ends_and_blank_edges() {
    assert_eq!(normalize("\u{feff}\r\n\nA  \r\nB\r\n\n"), "A\nB");
    assert_eq!(normalize(""), "");
}

#[test]
fn standard_choice_keeps_every_alternative_with_a_text() {
    let dir = Path::new("/nonexistent");
    let (chosen, left) = standard_choice("MIT OR Apache-2.0 OR LGPL-2.1-or-later", dir).unwrap();
    assert_eq!(chosen, ["MIT", "Apache-2.0"]);
    assert_eq!(left, ["LGPL-2.1-or-later"]);
    let (chosen, _) = standard_choice("MIT/Apache-2.0", dir).unwrap();
    assert_eq!(chosen, ["MIT", "Apache-2.0"]);
    assert!(standard_choice("MIT AND CDLA-Permissive-2.0", dir).is_err());
}

#[test]
fn wrap_keeps_lines_within_the_width() {
    let text = "word ".repeat(100);
    let wrapped = wrap(&text, "  ");
    assert!(
        wrapped
            .lines()
            .all(|l| l.len() <= WIDTH && l.starts_with("  "))
    );
}

#[test]
fn copyleft_choice_names_the_options_we_use() {
    assert_eq!(
        copyleft_choice("Apache-2.0 OR GPL-2.0-only").as_deref(),
        Some("Used under its Apache-2.0 option; the GPL-2.0-only alternative is not used.")
    );
    assert_eq!(
        copyleft_choice("MIT OR Apache-2.0 OR LGPL-2.1-or-later").as_deref(),
        Some(
            "Used under its MIT or Apache-2.0 option; the LGPL-2.1-or-later alternative is not \
             used."
        )
    );
    assert_eq!(copyleft_choice("MIT OR Apache-2.0"), None);
    assert_eq!(copyleft_choice("GPL-2.0-only"), None);
}
