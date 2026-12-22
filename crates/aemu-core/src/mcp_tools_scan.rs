//! The source scan of `mcp_tools.rs` (M7 D20.1, §8.1, D20.7; pre-flight
//! #6): the AI connection's tools can't send a command, change anything or
//! reach the memory-only and private data. It lives in its own file so its
//! word lists never appear in the file it scans. The scan reads the file
//! up to its top-level test module, as the other scans do.

/// The top-level test module's start (as T14's scan, pre-flight #6 as
/// amended in its fix round).
const TEST_MODULE: &str = "\n#[cfg(test)]\nmod tests {";

/// The tools' source before its test module; a missing file, a file the
/// scan can't cut, or code after the test module (which the cut would
/// skip) is a failure, and so is an import that hides a banned path.
fn scanned() -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/mcp_tools.rs");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{} must exist: {e}", path.display()));
    let cut = cut_checked(&text).unwrap_or_else(|e| panic!("mcp_tools.rs: {e}"));
    assert!(cut.len() > 10_000, "mcp_tools.rs is too short to scan");
    let hidden = use_violations(&cut);
    assert!(hidden.is_empty(), "mcp_tools.rs imports: {hidden:?}");
    cut
}

/// `text` before its top-level test module, which must be the file's last
/// item: every line after its start is indented, empty, or the one `}`
/// that closes it (rustfmt puts any later item at column 0).
fn cut_checked(text: &str) -> Result<String, String> {
    let at = text.find(TEST_MODULE).ok_or("no test module to cut at")?;
    let rest = text.get(at + TEST_MODULE.len()..).unwrap_or_default();
    let mut closes = 0;
    for line in rest.lines() {
        if line == "}" {
            closes += 1;
        } else if !(line.is_empty() || line.starts_with(char::is_whitespace)) || closes > 0 {
            return Err(format!("code after the test module: {line:?}"));
        }
    }
    if closes != 1 {
        return Err("the test module isn't the last item".into());
    }
    Ok(text.get(..at).unwrap_or_default().to_owned())
}

/// Module paths no import may reach, by their segments (a brace import such
/// as `use crate::tools::{target}` names them apart).
const BANNED_PATHS: &[&[&str]] = &[
    &["tools", "target"],
    &["proxy"],
    &["rules"],
    &["redirect"],
    &["netcond"],
    &["sim"],
    &["geo"],
    &["lab"],
    &["workspace"],
    &["frida"],
    &["intercept"],
    &["repeater"],
    &["intruder"],
    &["patch"],
    &["keystore"],
    &["highlights"],
    &["scripts"],
];

/// The `use` items of `src` that alias a name (`as`) or name a banned
/// path's segments.
fn use_violations(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = src;
    while let Some(at) = rest.find("use ") {
        let before = rest.get(..at).unwrap_or_default();
        let starts_item = before.is_empty() || before.ends_with(['\n', ' ', '(', ')']);
        let tail = rest.get(at..).unwrap_or_default();
        let end = tail.find(';').map_or(tail.len(), |e| e + 1);
        let item = tail.get(..end).unwrap_or_default();
        rest = tail.get(end..).unwrap_or_default();
        // Only items (`use`, `pub use`, `pub(crate) use` at a line start).
        let line_start = before.rsplit('\n').next().unwrap_or_default().trim();
        if !starts_item || !matches!(line_start, "" | "pub" | "pub(crate)" | "pub(super)") {
            continue;
        }
        let words: Vec<&str> = item
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .filter(|w| !w.is_empty())
            .collect();
        if words.contains(&"as") {
            out.push(item.to_owned());
            continue;
        }
        if BANNED_PATHS
            .iter()
            .any(|path| path.iter().all(|seg| words.contains(seg)))
        {
            out.push(item.to_owned());
        }
    }
    out
}

#[test]
fn the_scan_refuses_code_after_tests_and_hidden_imports() {
    let tests = "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\n";
    assert_eq!(cut_checked(tests).unwrap(), "fn a() {}");
    for bad in [
        format!("{tests}fn evil() {{}}\n"),
        format!("{tests}}}\n"),
        "fn a() {}\n#[cfg(test)]\nmod tests {\n}\nmod more {\n}\n".to_owned(),
        "fn a() {}\n".to_owned(),
    ] {
        assert!(cut_checked(&bad).is_err(), "{bad:?}");
    }
    for bad in [
        "use crate::tools::{self, target};",
        "use crate::{\n    tools::{plain_target, target},\n};",
        "use crate::secrets::redact_secrets as clean_it;",
        "pub(crate) use crate::proxy as p;",
        "use crate::rules::RuleSet;",
    ] {
        assert_eq!(use_violations(bad).len(), 1, "{bad}");
    }
    for fine in [
        "use crate::secrets::redact_secrets;",
        "use crate::{FlowId, FlowState};",
        "let x = c as u32; // not an import, and \"use these\" in text",
    ] {
        assert!(use_violations(fine).is_empty(), "{fine}");
    }
}

#[test]
fn mcp_tools_cannot_send_commands_or_reach_private_data() {
    let src = scanned();
    // Pre-flight #6's list: no way to send a command, no memory-only data.
    for banned in [
        "Sender<Command>",
        "CoreHandle",
        "SharedCore",
        "Command::",
        "WatchValue",
        "WatchCall",
        "MemHit",
        "KeyEntry",
        "OutputLine",
        "LabPack",
        "notes(",
    ] {
        assert!(!src.contains(banned), "mcp_tools.rs names {banned}");
    }
}

#[test]
fn mcp_tools_never_change_state() {
    let src = scanned();
    // Every command type, every way to emit or spawn, and every call that
    // starts, stops, installs, writes, sends, injects, switches the proxy
    // or a redirect, or edits rules or Intercept (D20.6: "Nothing changes,
    // runs or installs").
    for banned in [
        "Command",
        "Sender<",
        ".send(",
        "emit(",
        "Event::",
        "tokio::spawn(",
        "tools::target",
        "ensure_rooted",
        "adb root",
        "install(",
        "install_",
        "Install",
        "uninstall",
        "write",
        "Write",
        "remove",
        "delete",
        "kill",
        "inject",
        "launch",
        "Launch",
        "start_",
        "stop_",
        "set_",
        "enable_",
        "clear(",
        "update_meta",
        "report_for",
        "analyze",
        "pull_",
        "class_index(",
        "ensure(",
        "proxy::",
        "intercept",
        "Intercept",
        "rules::",
        "RuleSet",
        "repeater",
        "Repeater",
        "intruder",
        "Intruder",
        "redirect::",
        "Redirects",
        "sweep",
        "Sweep",
        "netcond",
        "sim::",
        "geo::",
        "patch",
        "Patch",
        "frida",
        "Frida",
        "spawn_run",
        "workspace::",
        "WorkspaceStore::",
        "suppress(",
        "unsuppress",
        // Changes through the core's own fields, and device commands.
        "get_mut",
        ".take()",
        ".replace(",
        "shell(",
        "exec_out",
        "exec_in",
        "Adb::",
    ] {
        assert!(!src.contains(banned), "mcp_tools.rs names {banned}");
    }
    // `ToolCommand::Launch` in particular, by its parts.
    assert!(!src.contains("ToolCommand") && !src.contains("Launch"));
    // The one live device read is the allowed `pm list packages` listing:
    // every adb call in the file is that one.
    let calls: Vec<&str> = src.split("adb.").skip(1).collect();
    assert!(!calls.is_empty(), "the listing call is gone");
    for rest in calls {
        assert!(
            rest.starts_with("packages_with_versions("),
            "mcp_tools.rs calls adb.{}",
            rest.chars().take(40).collect::<String>()
        );
    }
}

#[test]
fn mcp_tools_never_answer_private_or_memory_only_data() {
    let src = scanned();
    // §8.1 and D20.7: watched values, memory hits, script output, the key
    // store reads, dump lists, sweep sheets, Lab data, workspace notes,
    // keys and tokens, the connection's own activity and redirect state.
    for banned in [
        "WatchOutcome",
        "watch_calls",
        "MemorySearch",
        "memory_hits",
        "MemPattern",
        "run_output",
        "OutputProbe",
        "KeystoreRead",
        "KeyUse",
        "keystore",
        "Keystore",
        "DumpRow",
        "dumps(",
        "DumpMeta",
        "SweepRow",
        "lab::",
        "LabView",
        "LabProgress",
        "WorkspaceNotes",
        "NotesText",
        "notes_text",
        "KeyStore",
        "SecretBytes",
        "SecretText",
        "McpToken",
        "expose(",
        "core.keys",
        "signkey",
        "McpServer",
        "McpActivity",
        "aemu_mcp::Activity",
        "RedirectState",
        "redirects",
        "highlights",
        "HighlightWord",
        "CopySecret",
    ] {
        assert!(!src.contains(banned), "mcp_tools.rs names {banned}");
    }
}

#[test]
fn every_text_goes_through_redaction() {
    let src = scanned();
    // The answers are built by `finish`, `finish_text` and `failure`, which
    // clean every string and redact the text; nothing else makes one.
    assert_eq!(
        src.matches("\n    ToolResult {").count(),
        3,
        "a ToolResult made elsewhere"
    );
    assert!(src.contains(
        "fn clean(text: &str) -> String {\n    redact_secrets(&plain(text)).into_owned()"
    ));
}
