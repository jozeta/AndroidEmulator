//! The source scan of `mcp_tools.rs` (M7 D20.1, §8.1, D20.7; pre-flight
//! #6): the AI connection's tools can't send a command, change anything or
//! reach the memory-only and private data. It lives in its own file so its
//! word lists never appear in the file it scans. The scan reads the file
//! up to its top-level test module, as the other scans do.

/// The top-level test module's start (as T14's scan, pre-flight #6 as
/// amended in its fix round).
const TEST_MODULE: &str = "\n#[cfg(test)]\nmod tests {";

/// The tools' source before its test module; a missing file or a file the
/// scan can't cut is a failure.
fn scanned() -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/mcp_tools.rs");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{} must exist: {e}", path.display()));
    let at = text
        .find(TEST_MODULE)
        .unwrap_or_else(|| panic!("{} has no test module to cut at", path.display()));
    let cut = text.get(..at).unwrap_or_default().to_owned();
    assert!(cut.len() > 10_000, "mcp_tools.rs is too short to scan");
    cut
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
