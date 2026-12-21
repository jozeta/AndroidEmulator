//! Frida on the device: the fixed shell scripts that start, stop and check
//! `frida-server` (`aemu-fs`) and run `frida-inject` (`aemu-fi`), the
//! argument lists for them, and parsers for what comes back (the health
//! report, `/proc/net/tcp`, `frida-inject`'s output lines and saved trace
//! lines). UI-free and I/O-free: the core sends the arguments over adb and
//! hands the output to the parsers here.
//!
//! Everything from the device is hostile: every parser is bounded (line and
//! field caps, `MAX_LINE` before any JSON parse), never panics and never
//! indexes. The server token is a secret: [`ServerToken`] prints `[token]`
//! in `Debug` and `Display` and is only reachable through `expose`. Nothing
//! here logs.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod bundle;
mod device;
mod output;
mod text;
mod trace;

pub use bundle::{
    BRIDGE_VERSION, BypassPart, JsAsset, bypass_bundle, pack, trace_bundle, unpin_bundle,
};
pub use device::{
    DEVICE_ROOT, INJECT_RUN_SH, INSTALL_CHECK_SH, InjectTarget, InstalledFile, PlanError,
    RUN_LIST_SH, RUN_SECURE_SH, RUN_STOP_SH, RUN_UNLINK_SH, RunId, SECURE_SH, SERVER_ENDED,
    SERVER_HEALTH_SH, SERVER_START_SH, SERVER_STOP_SH, ServerHealth, ServerPlan, ServerToken,
    StartFailure, StopOutcome, inject_args, inject_refusal, install_check_args, parse_health,
    parse_install_check, parse_listening_ports, parse_run_file, parse_run_list, parse_secure,
    parse_start, parse_stop, run_list_args, run_script_path, run_secure_args, run_stop_args,
    run_unlink_args, secure_args, server_health_args, server_start_args, server_start_stdin,
    server_stop_args, start_failure, version_dir,
};
pub use output::{
    ERROR_MAX_BYTES, InjectLine, LOG_MAX_BYTES, MAX_LINE, ScriptEvent, parse_inject_line,
};
pub use trace::{
    API_MAX_CHARS, ARG_MAX_CHARS, MAX_ARGS, Preset, TraceEvent, parse_trace_line, trace_line,
};
