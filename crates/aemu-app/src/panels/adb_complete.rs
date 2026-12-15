//! Completion and presets for the adb tab's input line. Candidates come from
//! fixed lists (what the tab may run) and the app list; nothing here runs
//! anything: a completion only edits the line, and every line, preset or not,
//! is checked by the core when it is sent.

use aemu_core::valid_package_name;

/// The adb commands the tab offers (the core refuses the rest, such as
/// `pull`, `backup` and `kill-server`).
pub const ADB_COMMANDS: &[&str] = &[
    "bugreport",
    "devices",
    "exec-out",
    "forward",
    "get-serialno",
    "get-state",
    "help",
    "install",
    "install-multiple",
    "logcat",
    "push",
    "reboot",
    "remount",
    "reverse",
    "root",
    "shell",
    "uninstall",
    "unroot",
    "version",
];

/// The device commands offered after `shell`.
pub const SHELL_COMMANDS: &[&str] = &[
    "am",
    "cat",
    "cmd",
    "content",
    "dumpsys",
    "getprop",
    "id",
    "logcat -d",
    "ls",
    "pm",
    "ps",
    "settings",
];

const PM_COMMANDS: &[&str] = &[
    "clear",
    "dump",
    "grant",
    "list",
    "path",
    "revoke",
    "uninstall",
];
const PM_LIST: &[&str] = &["features", "packages", "permissions"];
const AM_COMMANDS: &[&str] = &["broadcast", "force-stop", "kill", "start", "startservice"];
const DUMPSYS_SERVICES: &[&str] = &[
    "activity",
    "battery",
    "connectivity",
    "display",
    "meminfo",
    "notification",
    "package",
    "power",
    "wifi",
    "window",
];

/// The most candidates returned.
const MAX_CANDIDATES: usize = 50;

/// The candidates for the word at the end of `input` (the cursor is there),
/// each a replacement for that whole word, sorted, at most 50.
pub fn complete(input: &str, packages: &[String]) -> Vec<String> {
    let mut words: Vec<&str> = input.split_whitespace().collect();
    let current = if input.ends_with(char::is_whitespace) {
        ""
    } else {
        words.pop().unwrap_or("")
    };
    // `adb ...` typed out in full is fine.
    if words.first() == Some(&"adb") {
        words.remove(0);
    }
    let pick = |list: &[&str]| -> Vec<String> {
        list.iter()
            .filter(|c| c.starts_with(current))
            .map(|c| (*c).to_string())
            .collect()
    };
    let pick_package = || -> Vec<String> {
        if current.starts_with('-') {
            return vec![];
        }
        let mut found: Vec<String> = packages
            .iter()
            .filter(|p| p.starts_with(current) && valid_package_name(p))
            .cloned()
            .collect();
        found.sort();
        found.dedup();
        found.truncate(MAX_CANDIDATES);
        found
    };
    let mut out = match words.as_slice() {
        [] => pick(ADB_COMMANDS),
        ["uninstall"] => pick_package(),
        ["shell"] => pick(SHELL_COMMANDS),
        ["shell", "pm"] => pick(PM_COMMANDS),
        ["shell", "pm", "list"] => pick(PM_LIST),
        ["shell", "pm", "path" | "clear" | "dump"] => pick_package(),
        ["shell", "pm", "list", "packages", ..] => pick_package(),
        ["shell", "am"] => pick(AM_COMMANDS),
        ["shell", "am", "force-stop"] => pick_package(),
        ["shell", "am", "start", .., "-n"] => pick_package(),
        ["shell", "dumpsys"] => pick(DUMPSYS_SERVICES),
        ["shell", "dumpsys", "package"] => pick_package(),
        _ => vec![],
    };
    out.sort();
    out
}

/// The longest text all `items` start with.
pub fn common_prefix(items: &[String]) -> String {
    let Some(first) = items.first() else {
        return String::new();
    };
    let mut end = first.len();
    for s in &items[1..] {
        end = end.min(
            first
                .char_indices()
                .zip(s.chars())
                .take_while(|((_, a), b)| a == b)
                .last()
                .map_or(0, |((i, a), _)| i + a.len_utf8()),
        );
    }
    first[..end].to_string()
}

/// A ready-made command line.
pub struct Preset {
    pub label: &'static str,
    /// The line, with `{pkg}` where the app context goes.
    pub line: &'static str,
    pub needs_package: bool,
    /// Choosing it sends the line (it only reads); otherwise it only fills
    /// the input so it can be finished and sent with Enter.
    pub runs_immediately: bool,
}

/// The presets menu. The lines carry `shell ` like any line typed here, and
/// the core checks them like one.
pub const PRESETS: &[Preset] = &[
    Preset {
        label: "App info (dumpsys package)",
        line: "shell dumpsys package {pkg}",
        needs_package: true,
        runs_immediately: true,
    },
    Preset {
        label: "List packages with paths",
        line: "shell pm list packages -f",
        needs_package: false,
        runs_immediately: true,
    },
    Preset {
        label: "Start an activity",
        line: "shell am start -n {pkg}/<activity>",
        needs_package: true,
        runs_immediately: false,
    },
    Preset {
        label: "Read secure settings",
        line: "shell content query --uri content://settings/secure",
        needs_package: false,
        runs_immediately: true,
    },
    Preset {
        label: "Device properties",
        line: "shell getprop",
        needs_package: false,
        runs_immediately: true,
    },
    Preset {
        label: "Activity stack",
        line: "shell dumpsys activity activities",
        needs_package: false,
        runs_immediately: true,
    },
];

/// The reason a preset that needs an app is off without one.
pub const PICK_AN_APP: &str = "Pick an app first";

/// The preset's line for the app context; why not, when it needs an app and
/// none (or no valid package name) is picked.
pub fn fill_preset(p: &Preset, context: Option<&str>) -> Result<String, &'static str> {
    if !p.needs_package {
        return Ok(p.line.to_string());
    }
    match context {
        Some(pkg) if valid_package_name(pkg) => Ok(p.line.replace("{pkg}", pkg)),
        _ => Err(PICK_AN_APP),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pk(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn complete_first_word_lists_allowed_subcommands_only() {
        let all = complete("", &[]);
        assert!(all.contains(&"shell".to_string()) && all.contains(&"install".to_string()));
        for banned in ["backup", "pull", "kill-server", "connect", "emu", "sync"] {
            assert!(!all.contains(&banned.to_string()), "{banned}");
        }
        assert_eq!(complete("sh", &[]), ["shell"]);
        assert_eq!(complete("in", &[]), ["install", "install-multiple"]);
        assert!(complete("zzz", &[]).is_empty());
        // `adb` typed out in full is fine.
        assert_eq!(complete("adb sh", &[]), ["shell"]);
    }

    #[test]
    fn complete_after_shell_and_pm() {
        assert_eq!(complete("shell p", &[]), ["pm", "ps"]);
        assert_eq!(complete("shell log", &[]), ["logcat -d"]);
        assert!(complete("shell ", &[]).contains(&"dumpsys".to_string()));
        assert_eq!(complete("shell pm l", &[]), ["list"]);
        assert_eq!(
            complete("shell pm list ", &[]),
            ["features", "packages", "permissions"]
        );
        assert_eq!(complete("shell am f", &[]), ["force-stop"]);
        assert_eq!(complete("shell dumpsys pack", &[]), ["package"]);
        // Nothing is offered where the words are free text.
        assert!(complete("shell ls /sd", &[]).is_empty());
        assert!(complete("shell getprop ro", &[]).is_empty());
    }

    #[test]
    fn complete_package_names_after_pm_path() {
        let pkgs = pk(&[
            "com.android.chrome",
            "com.example.notes",
            "org.mozilla.fenix",
        ]);
        assert_eq!(
            complete("shell pm path com.", &pkgs),
            ["com.android.chrome", "com.example.notes"]
        );
        assert_eq!(complete("shell pm clear org", &pkgs), ["org.mozilla.fenix"]);
        assert_eq!(
            complete("shell am force-stop com.e", &pkgs),
            ["com.example.notes"]
        );
        assert_eq!(
            complete("shell am start -n org.m", &pkgs),
            ["org.mozilla.fenix"]
        );
        assert_eq!(
            complete("shell dumpsys package com.and", &pkgs),
            ["com.android.chrome"]
        );
        assert_eq!(
            complete("shell pm list packages com.e", &pkgs),
            ["com.example.notes"]
        );
        assert_eq!(complete("uninstall org", &pkgs), ["org.mozilla.fenix"]);
        // A flag is not a package, and a package list from the device is
        // trusted no further than its names being valid.
        assert!(complete("shell pm list packages -", &pkgs).is_empty());
        let odd = pk(&["a b", "x;rm", "ok.name"]);
        assert_eq!(complete("shell pm path ", &odd), ["ok.name"]);
        let many: Vec<String> = (0..200).map(|i| format!("com.example.a{i}")).collect();
        assert_eq!(complete("shell pm path com", &many).len(), MAX_CANDIDATES);
    }

    #[test]
    fn common_prefix_extends_the_input() {
        let c = pk(&["com.android.chrome", "com.android.settings"]);
        assert_eq!(common_prefix(&c), "com.android.");
        assert_eq!(common_prefix(&pk(&["shell"])), "shell");
        assert_eq!(common_prefix(&[]), "");
        assert_eq!(common_prefix(&pk(&["abc", "xyz"])), "");
        assert_eq!(common_prefix(&pk(&["é1", "é2"])), "é");
    }

    #[test]
    fn preset_needing_a_package_is_disabled_without_context() {
        let p = PRESETS
            .iter()
            .find(|p| p.line.contains("dumpsys package"))
            .unwrap();
        assert!(p.needs_package);
        assert_eq!(fill_preset(p, None), Err("Pick an app first"));
        assert_eq!(
            fill_preset(p, Some("com.example.notes")).as_deref(),
            Ok("shell dumpsys package com.example.notes")
        );
        // A name that isn't a package name is not put into a line.
        assert!(fill_preset(p, Some("a b; rm")).is_err());
    }

    #[test]
    fn read_only_presets_run_immediately_and_am_start_only_fills() {
        for p in PRESETS {
            assert!(p.line.starts_with("shell "), "{}", p.line);
            let line = fill_preset(p, Some("com.example.notes"));
            assert!(line.is_ok(), "{}", p.label);
            if p.line.contains("am start") {
                assert!(!p.runs_immediately, "am start only fills");
                assert!(line.unwrap().contains("com.example.notes/<activity>"));
            } else {
                assert!(p.runs_immediately, "{} only reads", p.label);
            }
        }
        assert_eq!(PRESETS.len(), 6);
        let secure = PRESETS
            .iter()
            .find(|p| p.line.contains("content://settings/secure"))
            .unwrap();
        assert_eq!(
            secure.line,
            "shell content query --uri content://settings/secure"
        );
        assert!(valid_package_name("com.example.notes"));
    }
}
