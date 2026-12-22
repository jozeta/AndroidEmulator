//! Frida on the device: the fixed shell scripts that start, stop and check
//! `frida-server` (`aemu-fs`) and run `frida-inject` (`aemu-fi`), the
//! argument lists for them, and parsers for what comes back (the health
//! report, `/proc/net/tcp`, `frida-inject`'s output lines and saved trace
//! lines). M6 adds custom scripts: [`script_bundle`] packs the user's
//! source (as a JSON string literal) with our runner, [`parse_script_line`]
//! reads a script run's output, and the hook templates fill their inputs in
//! as literals only. UI-free and I/O-free: the core sends the arguments over adb and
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
mod flutter_patterns;
mod inspect;
mod output;
mod script;
mod text;
mod trace;

pub use bundle::{
    BRIDGE_VERSION, BypassPart, JsAsset, NOTE_ATTESTATION, NOTE_BUILD_AT_START, NOTE_DEFAULT_PORT,
    NOTE_PROC_FILES, NOTE_STRING_CHECKS, bypass_bundle, pack, script_bundle, trace_bundle,
    unpin_bundle,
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
pub use flutter_patterns::{
    FLUTTER_ABIS, FLUTTER_PATTERNS, FlutterPattern, NOT_RECOGNISED, NOT_SUPPORTED,
    NOTE_FLUTTER_PROXY, checked_range, not_supported, pattern_matches,
};
pub use inspect::{
    CLASS_BATCH, DUMP_STACK_FRAMES, EXCERPT_AFTER, EXCERPT_BEFORE, InspectKind, InspectLine,
    KEYSTORE_LIMIT, KEYSTORE_SCRIPT, KEYSTORE_WATCH_LIMIT, MAX_ALIASES, MAX_CLASS_NAMES,
    MAX_CLASSES_WITH_METHODS, MAX_CONFIG_BYTES, MAX_DUMP_BYTES_PER_RUN, MAX_DUMPS_PER_RUN,
    MAX_METHODS_PER_CLASS, MAX_METHODS_TOTAL, MAX_WATCHED, MEM_HITS_MAX, MEM_LIMIT, MEM_RANGE_MAX,
    MEM_TOTAL_MAX, MEMORY_SCRIPT, WATCH_CALL_BYTES, WATCH_CALLS_KEPT, WATCH_CALLS_PER_SECOND,
    WATCH_DEVICE_BYTES, inspect_bundle, parse_inspect_line,
};
pub use output::{
    ERROR_MAX_BYTES, InjectLine, LOG_MAX_BYTES, MAX_LINE, OUTPUT_MAX_BYTES, OutputKind,
    ScriptEvent, ScriptLine, parse_inject_line, parse_script_line,
};
pub use script::{
    EMPTY_TEMPLATE, MAX_BUNDLE_BYTES, MAX_CALL_INSTANCES, MAX_SCRIPT_BYTES, MAX_SCRIPT_NAME,
    MAX_TEMPLATE_INPUT, MAX_TEMPLATE_PARAMS, MAX_TRY_LINES, MAX_TRY_VALUES, Overload, RunNonce,
    ScriptError, StopWhen, TRY_CALLS_PER_SECOND, TemplateFacts, TryValues, call_instance_template,
    call_static_template, frida_arch, java_hook_template, java_params, native_offset_template,
    parse_overload, try_every_template, valid_script_name,
};
pub use trace::{
    API_MAX_CHARS, ARG_MAX_CHARS, JNI_API, MAX_ARGS, MODULE_MAX_CHARS, Preset, TraceEvent,
    jni_target, parse_trace_line, trace_line,
};
