//! The format of a text from its file name, then its first bytes (plan
//! decision 3). Only picks colours: a wrong guess colours wrongly, and the
//! user can pick another format.
#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "the file viewer (file viewer Task 16) picks the format"
    )
)]

use super::super::highlight::Lang;

/// How much of the text the content rules look at.
pub const DETECT_HEAD: usize = 8 * 1024;

/// The format of the file at `path` whose text starts with `head`: by the
/// last name's extension, else by how the text starts (after blanks and a
/// byte order mark), else plain.
pub fn detect_lang(path: &str, head: &str) -> Lang {
    by_extension(path).unwrap_or_else(|| by_content(head))
}

fn by_extension(path: &str) -> Option<Lang> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let (stem, ext) = name.rsplit_once('.')?;
    if stem.is_empty() {
        // A dot file (`.profile`) has no extension.
        return None;
    }
    Some(match ext.to_ascii_lowercase().as_str() {
        "json" => Lang::Json,
        "xml" | "plist" | "svg" => Lang::Xml,
        "html" | "htm" => Lang::Html,
        "js" | "mjs" => Lang::JavaScript,
        "ts" => Lang::TypeScript,
        "css" => Lang::Css,
        "sql" => Lang::Sql,
        "yml" | "yaml" => Lang::Yaml,
        "ini" | "properties" | "cfg" | "conf" => Lang::Ini,
        "sh" => Lang::Shell,
        "kt" | "kts" => Lang::Kotlin,
        "java" => Lang::Java,
        "smali" => Lang::Smali,
        "md" => Lang::Markdown,
        _ => return None,
    })
}

fn by_content(head: &str) -> Lang {
    let mut cut = head.len().min(DETECT_HEAD);
    while !head.is_char_boundary(cut) {
        cut -= 1;
    }
    let head = head.get(..cut).unwrap_or("");
    let t = head.trim_start_matches('\u{feff}').trim_start();
    let starts_no_case = |p: &str| t.get(..p.len()).is_some_and(|s| s.eq_ignore_ascii_case(p));
    if t.starts_with('{') || t.starts_with('[') {
        Lang::Json
    } else if starts_no_case("<!DOCTYPE html") {
        Lang::Html
    } else if t.starts_with('<') {
        Lang::Xml
    } else if t.starts_with("#!/") {
        Lang::Shell
    } else if t.starts_with(".class ") {
        Lang::Smali
    } else {
        Lang::Plain
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_by_extension_then_content() {
        assert_eq!(detect_lang("/data/a.conf", "{\"a\":1}"), Lang::Ini);
        assert_eq!(detect_lang("/sdcard/x", "{\"a\":1}"), Lang::Json);
        assert_eq!(
            detect_lang("/system/bin/run", "#!/bin/sh\necho"),
            Lang::Shell
        );
        let by_name = [
            ("a.json", Lang::Json),
            ("a.XML", Lang::Xml),
            ("Info.plist", Lang::Xml),
            ("i.svg", Lang::Xml),
            ("p.html", Lang::Html),
            ("p.htm", Lang::Html),
            ("a.js", Lang::JavaScript),
            ("a.mjs", Lang::JavaScript),
            ("a.ts", Lang::TypeScript),
            ("a.css", Lang::Css),
            ("a.sql", Lang::Sql),
            ("a.yml", Lang::Yaml),
            ("a.yaml", Lang::Yaml),
            ("a.ini", Lang::Ini),
            ("gradle.properties", Lang::Ini),
            ("a.cfg", Lang::Ini),
            ("a.sh", Lang::Shell),
            ("A.kt", Lang::Kotlin),
            ("b.gradle.kts", Lang::Kotlin),
            ("A.java", Lang::Java),
            ("A.smali", Lang::Smali),
            ("README.md", Lang::Markdown),
        ];
        for (name, lang) in by_name {
            assert_eq!(detect_lang(&format!("/d/{name}"), ""), lang, "{name}");
        }
        let by_content = [
            ("  [1, 2]", Lang::Json),
            ("<?xml version=\"1.0\"?><a/>", Lang::Xml),
            ("<map><int/></map>", Lang::Xml),
            ("<!DOCTYPE html><html>", Lang::Html),
            ("<!doctype HTML>", Lang::Html),
            ("\u{feff}{}", Lang::Json),
            (".class public Lcom/a/B;\n", Lang::Smali),
            ("hello", Lang::Plain),
            ("", Lang::Plain),
        ];
        for (head, lang) in by_content {
            assert_eq!(detect_lang("/d/file", head), lang, "{head:?}");
        }
        // The extension is the last name's: a dot in a folder is not one.
        assert_eq!(detect_lang("/d/x.json/file", "hello"), Lang::Plain);
    }
}
