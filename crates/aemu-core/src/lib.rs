//! Orchestration between the UI and the lower crates: components, devices,
//! the per-device emulator supervisor, the private adb server and settings.
//!
//! The UI talks to the core only through [`Command`]s and [`Event`]s
//! ([`start`] returns the channels). Screen frames are not events: they go
//! into [`CoreHandle::frames`] and `Event::FrameReady(id)` says a new one is
//! there.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod analysis;
mod annotations;
mod apkscan;
mod assessment;
mod backup_format;
mod capture;
mod capture_record;
mod certs;
mod chrome_fix;
mod commands;
mod components;
mod content;
mod deeplinks;
mod devices;
mod diff;
mod endpoints;
mod filebackup;
mod filesearch;
mod findings;
mod flowquery;
mod flowsearch;
mod frames;
mod frida;
mod geo;
mod h2view;
mod hexdata;
mod highlights;
mod history;
mod hsts;
mod intercept;
mod intruder;
mod lab;
mod launcher;
mod logevents;
mod logquery;
mod masvs;
mod mcp;
mod mcp_tools;
#[cfg(test)]
mod mcp_tools_scan;
mod media;
mod netcond;
mod patch;
mod proxy;
mod redirect;
mod repeater;
mod rules;
mod scripts;
mod secrets;
mod settings;
mod sim;
mod state;
mod supervisor;
mod sweep;
mod sweep_activities;
mod technology;
#[cfg(test)]
mod test_log;
mod textcodec;
mod textfind;
mod timeline;
mod tlsreject;
mod tools;
mod traces;
mod transform;
mod ui_state;
mod uidmap;
mod uitree;
mod view;
mod workbench;
mod workspace;

pub use aemu_adb::{
    AppLinkState, FIRST_VERIFIER_CODE, MAX_APP_LINK_DOMAINS, get_app_links_argv, parse_app_links,
    reverify_argv,
};
pub use aemu_adb::{AppVersionRow, MAX_APP_ROWS};
pub use aemu_adb::{
    LINE_LIMIT, LogBufferKind, escape_invisible, is_invisible_format, sanitize_line, sanitize_text,
};
pub use aemu_adb::{MAX_DUMPSYS_BYTES, WindowFacts};
pub use aemu_apk::{
    ANNOTATE_WORK, MAX_MAPPING_BYTES, MAX_MAPPING_ENTRIES, MAX_MAPPING_KEPT_BYTES,
    MAX_MAPPING_LINE, MAX_MAPPING_LINES, MAX_RENAME_CHARS, NOTE_LEAD, RENAMES_STOPPED,
    valid_rename,
};
/// The app analysis types (from `aemu-apk`): the UI reaches the crate only
/// through here.
pub use aemu_apk::{
    Apk, ApkEntry, ApkError, AppFlags, AppReport, AttrValue, ClassifiedPermission, Component,
    ComponentKind, DefinedPermission, DomainConfig, DomainRules, EffectiveDomain, EffectiveNsc,
    EffectiveRules, Exported, ExportedComponent, FLAG_PRIVILEGED, Framework, MAX_ACTIONS,
    MAX_APK_BYTES, MAX_ARSC_BYTES, MAX_ATTRS, MAX_COMPONENTS, MAX_DEFINED_PERMISSIONS, MAX_DEPTH,
    MAX_DOMAIN_CONFIGS, MAX_DOMAINS_PER_CONFIG, MAX_EFFECTIVE_DOMAINS, MAX_ELEMENT_TEXT,
    MAX_ELEMENTS, MAX_HOST_LEN, MAX_INTENT_FILTERS, MAX_MANIFEST_BYTES, MAX_MANIFEST_TEXT,
    MAX_NOTES, MAX_NSC_CANDIDATES, MAX_PATH_PERMISSIONS, MAX_SPLITS, MAX_STRING_CHARS, MAX_STRINGS,
    MAX_USES_PERMISSIONS, MAX_XML_RES_BYTES, MAX_ZIP_ENTRIES, Manifest, NOTE_BACKUP,
    NOTE_BOTH_OPEN, NOTE_CLEARTEXT, NOTE_CLEARTEXT_SOME, NOTE_CONFIG, NOTE_DEBUGGABLE, NOTE_FLAG,
    NOTE_INCOMPLETE, NOTE_NO_ID, NOTE_NSC_DIFFERS, NOTE_NSC_INCOMPLETE, NOTE_NSC_UNREADABLE,
    NOTE_ORDER, NOTE_READS_OPEN, NOTE_UNKNOWN_PERMISSION, NOTE_USER_TRUST, NOTE_WRITES_OPEN,
    NetworkSecurityConfig, Note, NoteLevel, PackageFacts, PathPermission, PermissionClass, PinSet,
    Protection, ProtectionBase, ResourceTable, SigningSchemes, UsesPermission, XmlAttr, XmlElement,
    analyze_apks, classify, classify_permissions, framework_note, manifest_from_xml, open_apk,
    package_facts, parse_arsc, parse_axml, parse_nsc, platform_protection, render_xml,
};
/// The intent-filter model the launcher's "Open link…" is prefilled from.
pub use aemu_apk::{
    DataSpec, IntentFilterInfo, MAX_LINK_EXAMPLES, PathKind, PathSpec, link_examples,
};
/// What a patch build answers (M7 F19): an assembler error and the
/// rebuild's summary.
pub use aemu_apk::{ReplaceSummary, SmaliError, WriteError};
pub use aemu_avd::{
    AvdSpec, DeviceKind, DeviceProfile, FormFactor, SnapshotInfo, builtin_profiles,
};
pub use aemu_capture::{CaptureError, Conversation, DnsQuery, Endpoint, Proto, Summary};
pub use aemu_certs::{
    CertCurrency, CertStatus, ExportPassword, IdentityStatus, PKCS12_WARNING, PublicFormat,
    TrustStore,
};
/// The typed console values of the network controls (F7).
pub use aemu_emulator::{DelayPreset, GsmState, NetDelay, NetSpeed, SpeedPreset};
pub use aemu_emulator::{Frame, KeyPress, Orientation, RunState, map_view_to_device};
/// Where a line of a custom script's output came from (from `aemu-frida`).
pub use aemu_frida::OutputKind;
/// Frida's device side as the UI sees it (from `aemu-frida`).
pub use aemu_frida::{
    BypassPart, InjectTarget, Preset, RunId, SERVER_ENDED, ServerHealth, TraceEvent, jni_target,
};
/// Custom scripts' templates (M6 decision 2), filled in by the workbench's
/// "Hook this" (from `aemu-frida`).
pub use aemu_frida::{EMPTY_TEMPLATE, java_hook_template};
/// The Frida-detection and Emulator parts' notes (F2, from `aemu-frida`).
pub use aemu_frida::{
    NOTE_ATTESTATION, NOTE_BUILD_AT_START, NOTE_DEFAULT_PORT, NOTE_PROC_FILES, NOTE_STRING_CHECKS,
};
/// The Flutter TLS part's proxy note and the releases its patterns were
/// checked on (F15, from `aemu-frida`).
pub use aemu_frida::{NOTE_FLUTTER_PROXY, checked_range as flutter_checked_range};
/// The AI connection (F20): the transport and the read-only tools.
pub use aemu_mcp::{
    Activity as McpActivity, BoxFuture, CALL_LIMIT, MAX_RESPONSE, McpError, McpHandler, McpServer,
    McpToken, ToolDef, ToolResult,
};
pub use aemu_platform::{AccelStatus, AppPaths, create_owner_only_file, ensure_owner_only_dir};
/// What stands in for a secret-looking name or value (the app's word).
pub use aemu_proxy::REDACTED;
/// Whether a query or form field name carries a token, key or password.
pub use aemu_proxy::is_token_param;
pub use aemu_proxy::{
    AppSource, BodyForm, BodyInfo, CHECK_HOST, CredentialCheck, CredentialMode,
    DEFAULT_AUTO_FORWARD, DecideError, EditError, EditMark, FlowDetail, FlowId, FlowState,
    FlowStore, FlowSummary, HOP_BY_HOP, Header, HeldBody, HeldId, HeldKind, HeldView, HoldOutcome,
    MAX_AUTO_FORWARD, MAX_CURL_BODY, MAX_EDIT_BODY, MAX_EDIT_HEAD, MAX_EDIT_HEADERS, MAX_HELD,
    MAX_TARGET, MIN_AUTO_FORWARD, NO_SNI_ROW, NewFlow, Origin, Original, Protocol,
    REMOVE_HSTS_RULE, RequestHead, ResponseHead, Side, StoreLimits, Transport, editable_text,
    fix_framing, fix_request_framing, flow_credential_check, flow_has_credentials,
    flows_credential_check, flows_have_credentials, has_credentials, is_credential_header,
    parse_request_head, parse_response_head, render_request_head, render_response_head,
    shell_quote, tls_rejected_label, to_curl, to_curl_checked, validate_headers,
};
pub use aemu_proxy::{
    BodySkip, EditableMessage, MAX_PATTERN_CHARS, MAX_REPLACEMENT_CHARS, MAX_RULE_NAME,
    MAX_RULE_OUTPUT, MAX_RULES, MatchMode, RULES_TIMED_OUT, Rule, RuleError, RuleOutcome, RuleSet,
    RuleSide, RuleTarget, ScopeFn, presets, rule_body,
};
/// Session files, for the UI's tests (a read-only store); the app itself
/// saves and loads them through `ProxyCommand`.
pub use aemu_proxy::{LoadReport, SessionError, load_session, save_session};
pub use aemu_proxy::{MAX_SEND_TIMEOUT, SendTarget};
/// Recorded WebSocket messages (the Messages view reads them with
/// `FlowStore::ws_page`).
pub use aemu_proxy::{
    MAX_WS_KEPT, MAX_WS_MESSAGE_KEPT, MAX_WS_MESSAGES, WS_MAX_MESSAGE, WsDir, WsKind, WsMessage,
    WsPage,
};
/// The URL as the HAR "Export without credentials" writes it (for reports).
pub use aemu_proxy::{
    is_one_url, redacted_form_body, redacted_header_value, redacted_path, redacted_path_with,
    redacted_url, strip_user_info,
};
pub use aemu_sdk::{
    Channel, ComponentEvent, ComponentSource, FRIDA_LICENSE_ID, FRIDA_LICENSE_TEXT, FRIDA_VERSION,
    FridaAbi, FridaTool, InstalledComponent, License, Phase, Revision, UserError,
    frida_package_path,
};
pub use analysis::{ANALYSIS_BODY, AnalysisBody};
pub use annotations::{
    ANNOTATIONS_VERSION, AnnotationError, AnnotationStore, Annotations, Installed,
    MAX_ANNOTATION_BYTES, MAX_BOOKMARK_CHARS, MAX_BOOKMARKS, MAX_COMMENT_BYTES, MAX_COMMENTS,
    MAX_RENAMES, MergeReport,
};
pub use assessment::{
    ASSESSMENT_FILE, ASSESSMENT_VERSION, Assessment, MAX_ASSESSMENT_BYTES, MAX_KEY_TEXT,
    MAX_REASON_CHARS, MAX_REPORT_ITEMS, MAX_SUPPRESSIONS, NO_WORKSPACE, NOT_ANALYSED, REASON_EMPTY,
    REASON_NOT_KNOWN, REASON_TOO_LONG, REPORT_EXAMPLES, ReportInput, ReportItem, ReportPreview,
    SuppressKey, Suppression, TOO_MANY_SUPPRESSIONS, assessment_report, check_reason, local_time,
    reject_reason_id, report_preview, suppress_disabled_reason, with_suppressions,
};
pub use backup_format::{BackupError, BackupHeader, inflate_to_tar, read_header};
pub use capture::{CaptureCommand, CaptureFile, capture_path};
pub use capture_record::PcapRecording;
pub use certs::{CERT_CHECK_FAILED, CertCommand, IdentityView, identity_for};
pub use chrome_fix::{CHROME_FIX_FOREIGN, CHROME_FIX_NEEDS_ROOT, CHROME_FIX_RESTART};
pub use commands::Command;
pub use content::Content;
pub use deeplinks::{
    D17_REVERIFY_NOTE, DeepLinkRow, MAX_DEEP_LINKS, NEEDS_ANDROID_12, PATTERN_NOTE,
    app_links_answer, app_links_supported, catalogue, catalogue_complete, path_kind_name, try_link,
};
pub use diff::{
    Diff, DiffLine, DiffOp, MAX_DIFF_EDITS, MAX_DIFF_LINES, NO_NEWLINE_AT_END, flow_text,
    line_diff, response_text, stored_flow_text,
};
pub use endpoints::{
    APPS_KEPT, EndpointMap, FlatEndpoint, MAX_HOSTS, MAX_TEMPLATES, MapGrouping, MapNode,
    MethodNode, NodeKind, PathNode, build_map, build_map_where, is_id_segment, map_list,
    map_markdown, method_facts, template_path, top_word,
};
pub use filebackup::{
    BACKUP_TOO_BIG, BackupId, BackupInfo, BackupPart, BackupStore, BackupsCommand, DbPart,
    MAX_BACKUP_BYTES, MAX_BACKUPS, PruneNote,
};
pub use filesearch::{
    DEFAULT_ENCODINGS, FileMatch, FileSearchSpec, MAX_GLOB_CHARS, MAX_GLOBS, MAX_SEARCH_DEPTH,
    SKIP_CEILING, SearchEncoding, SearchKind, SearchLimits, SearchStats, scan_tar,
};
pub use findings::{
    Finding, FindingKind, FindingsSnapshot, MAX_FINDINGS_PER_FLOW, REPORT_GROUP_FLOWS, Severity,
    TechRow, Where, findings_report, technology_rows,
};
pub use flowquery::{
    BodyText, COMMON_METHODS, ContentQuery, FLOW_IS_VALUES, FLOW_QUERY_KEYS, FindingTag,
    FlowContent, FlowFacts, FlowKind, FlowQuery, FlowToken, MAX_SEARCH_BYTES, NoFacts, SortKey,
    flow_kind, flow_query_help, flow_token, is_websocket, request_kind, sort_flows,
};
pub use flowsearch::SearchSnapshot;
pub use frames::FrameStore;
pub use frida::{
    CLASS_BATCH, ClassListing, ConsentFacts, FRIDA_NEEDS_ROOT, FRIDA_NO_BUILD, FridaCommand,
    FridaView, HOST_LINES_PER_SECOND, Inspect, InspectUpdate, LiveClass, LiveOverload,
    MAX_CLASS_NAMES, MAX_CLASSES_WITH_METHODS, MAX_METHODS_PER_CLASS, MAX_METHODS_TOTAL,
    MAX_OUTPUT_LINES, MAX_RUNS_PER_DEVICE, OUTPUT_SAVE_FAILED, OutputFilter, OutputLine,
    RUN_COULDNT_START, RunKind, RunState as FridaRunState, RunUpdate, RunView, SAVED_OUTPUT,
    SCRIPT_FAILED, SERVER_ACCESS_COPIED, SecretText, consent_text, default_class_prefix,
    output_clock, output_kind_word, output_line_text, output_matches, output_text,
};
pub use frida::{
    CertSummary, KEYSTORE_LIMIT, KEYSTORE_WATCH_LIMIT, KeyEntry, KeyUse, KeystoreRead, MAX_ALIASES,
    MAX_KEY_USES, UNKNOWN_ALIAS, keys_markdown,
};
pub use frida::{
    DUMP_HOOKS, DUMP_OUTSIDE, DUMP_OVER_RUN, DUMP_STACK_FRAMES, DUMP_TOO_BIG, DumpMeta, DumpRow,
    DumpSource, DumpState, MAX_DUMP_BYTES_PER_RUN, MAX_DUMPS_PER_RUN, is_memory_dump_path,
    memory_dump_path, pullable_path,
};
pub use frida::{
    EXCERPT_AFTER, EXCERPT_BEFORE, MAX_REGEX_BYTES, MEM_HITS_MAX, MEM_LIMIT, MEM_RANGE_MAX,
    MEM_TOTAL_MAX, MIN_PREFIX_BYTES, MemHit, MemPattern, MemorySearch, REGEX_SIZE_LIMIT,
    is_app_process, uid_of_user,
};
pub use frida::{
    MAX_WATCHED, OLDER_CALLS_REMOVED, TO_STRING_NOTE, WATCH_CALL_BYTES, WATCH_CALLS_KEPT,
    WATCH_CALLS_PER_SECOND, WATCH_DEVICE_BYTES, WatchCall, WatchMeta, WatchOutcome, WatchValue,
};
pub use geo::{
    DEFAULT_KMH, KMH_RANGE, MAX_ATTR_BYTES, MAX_COORD_TEXT, MAX_INTERVAL, MAX_ROUTE_BYTES,
    MAX_ROUTE_POINTS, MAX_TRACK_NAME, MAX_TRACKS, MAX_XML_DEPTH, MIN_INTERVAL, MULTIPLIERS,
    PlayPlan, Repeat, RouteError, RouteKind, RoutePoint, Track, bearing_deg, check_play_plan,
    fixes, great_circle_m, open_route, parse_route, sends,
};
pub use h2view::{
    MAX_STREAMS, StreamRow, connection_streams, grpc_status, peak_concurrency, pseudo_headers,
};
pub use hexdata::{
    ByteDiff, CopyForm, CopyTooLarge, HexFile, HexNeedle, Inspected, MAX_COPY, MAX_DIFF_RANGES,
    MAX_HEX_HITS, MAX_STRING_RUNS, NeedleScan, StringRun, byte_diff, copy_as, find_in, inspect,
    needle_problem, strings_in,
};
pub use highlights::{
    FlowPart, HIGHLIGHTS_VERSION, HighlightColor, HighlightSettings, HighlightSource,
    HighlightWord, Highlighter, HighlightsState, JumpTarget, MAX_COPY_BYTES, MAX_COPY_LINES,
    MAX_HIGHLIGHT_DEVICES, MAX_KEPT, MAX_MARKS_PER_WORD, MAX_MATCH_TEXT, MAX_WORD_CHARS, MAX_WORDS,
    Mark, MatchBucket, MatchEntry, MatchList, NEWER_VERSION_KEPT, PresetColor, ReportSection,
    SNIPPET_CHARS, ShownSnippet, Snippet, TrafficHighlights, WordHit, WordKey, copy_text,
    looks_secret, paint_runs, with_flag_format, word_problem,
};
pub use history::{History, HistoryKind, HistoryOp};
pub use hsts::{CHROME_HSTS_FORGOTTEN, CHROME_HSTS_NEEDS_ROOT, CHROME_HSTS_NONE};
pub use intercept::InterceptCommand;
pub use intruder::{
    Attack, DEFAULT_CONCURRENCY, DEFAULT_RATE, ERRORS_IN_A_ROW, IntruderCommand, IntruderConsent,
    IntruderPlan, MARK, MAX_CONCURRENCY, MAX_PAYLOAD_CHARS, MAX_PAYLOADS, MAX_POSITIONS, MAX_RATE,
    MAX_REQUESTS, MAX_RUNS, PAYLOAD_FILE_MAX, PREVIEW_BYTES, PayloadFile, Payloads, RUN_STOPPED,
    ResultRow, TARGET_STOPPED, anomaly_scores, check_plan, clamp_concurrency, clamp_rate,
    count_payload_file, expand, host_port, load_payloads, positions, request_count,
};
pub use intruder::{COUNT_CHANGED, FILE_CHANGED};
pub use lab::{
    Challenge, ChallengeProgress, DraftChallenge, FLAG_ADVICE, FLAG_CHECK_FAILED, FlagCheck,
    HINT_FAILED, LAB_EXT, LAB_FILE, LAB_FORMAT, LAB_LOAD_FAILED, LAB_NOTES_FAILED, LOOKS_LIKE_FLAG,
    LabApp, LabError, LabPack, LabProgress, LabUpdate, LabView, MAX_APPS as MAX_LAB_APPS,
    MAX_CHALLENGE_NOTES, MAX_CHALLENGES, MAX_DESCRIPTION, MAX_FLAG, MAX_FLAG_FORMAT, MAX_HINT,
    MAX_HINTS, MAX_LINK, MAX_PACK_BYTES, PACK_SAVE_FAILED, PackDraft, WRITE_UP_FAILED,
    WriteUpPreview, build_pack, check_flag, flag_hash, parse_pack, valid_challenge_id, write_up,
    write_up_preview, write_up_with,
};
pub use launcher::{
    BindType, Binding, COMMAND_TOO_LONG, DEFAULT_TRAVERSAL_TARGET, Extra, ExtraType,
    LAUNCH_TIMEOUT, LaunchAction, LaunchError, LaunchSpec, LaunchText, MAX_BINDINGS,
    MAX_CATEGORIES, MAX_COLUMN_NAME, MAX_COMPONENT_NAME, MAX_EXTRA_KEY, MAX_EXTRAS, MAX_FIELD_TEXT,
    MAX_INTENT_NAME, MAX_LAUNCH_LINE, MAX_LAUNCH_OUTPUT, MAX_PROVIDER_PATH, MAX_TRAVERSAL_DEPTH,
    NOTE_BINARY, NOTE_READ_NO_EXIT, NOTE_SENT_AS_TYPED, NOTE_SHELL_USER, NOTE_TIMED_OUT,
    ProviderQuery, TRAVERSAL_STEPS, launch_argv, launches_as_shell_user, preview_line,
    provider_consent, traversal_paths, traversal_uris,
};
pub use logevents::{Annotation, Annotator, LineKind, PidTracker};
pub use logquery::{
    IsKey, LOG_IS_VALUES, LOG_QUERY_KEYS, LineFacts, LogQuery, MAX_QUERY_CHARS, QueryError,
    TokenMeaning, log_query_help, parse_log_time_ms, query_tokens, token_meaning,
};
pub use masvs::{MASTG_CHECKED, Masvs, MasvsRow, MasvsSource, mastg_id, masvs_for};
/// The AI connection's switch, token and port (F20, D20.2 and D20.3).
pub use mcp::{
    COPY_CONFIRM, DETAILS_COPIED as MCP_DETAILS_COPIED, MAX_ACTIVITY as MCP_MAX_ACTIVITY,
    MCP_TOKEN_ACCOUNT, McpCommand, PORT_WHILE_ON as MCP_PORT_WHILE_ON, TOKEN_REPLACED,
};
pub use mcp_tools::{
    BodyBytes, CLASS_PAGE, CachedReport, CoreMcp, CoreReader, DeviceRow, FindingsData, FlowText,
    FlowsSnapshot, LogSnapshot, MAX_BODY_TEXT, MAX_LOG_LINES, MAX_METHOD_TEXT, MAX_PAGE_SIZE,
    McpQuery, NO_LOG_LINES, NOT_ANALYSED as MCP_NOT_ANALYSED, RejectionsData, STRINGS_PAGE,
    StringHit, TOOL_NAMES, UNTRUSTED, WorkbenchRow, XrefUseRow,
};
pub use netcond::{
    MAX_MARKERS, MAX_NET_REPLY, Marker, MarkerKind, NOTE_WIFI, NetCommand, NetReply, doze_argv,
    get_inactive_argv, marker_for, parse_inactive, standby_argv,
};
pub use patch::{
    APK_SIGNING_ACCOUNT, APP_CHANGED, BUILD_FIRST, BuildPreview, CERT_FILE, CERT_YEARS,
    CREATE_KEY_CONFIRM, EditSource, INSTALLED_NEWER, InstallFacts, Installed as InstalledBuild,
    MAX_LISTED as MAX_PATCHED_LISTED, MAX_PATCHED_SPLITS, MIN_INSTALL_API, NEEDS_ANDROID_7, NO_KEY,
    NOT_LOCAL_KEY, OLDER_TICK, PatchCommand, PatchError, PatchUpdate, REPLACE_KEY_CONFIRM,
    SET_CHANGED, SIGNING_CN, UNINSTALLED_NOTE, api_supported, create_confirm, create_signing_key,
    install_confirm, install_failure, parse_installed, patched_name, replace_signing_key,
    signing_cert_der,
};
pub use proxy::{
    CREDENTIALS_LEFT_OUT, DECODE_FAILED, ENDPOINTS_SAVE_FAILED, FINDINGS_SAVE_FAILED,
    HAR_EXPORT_FAILED, HarCredentials, HostIsolation, ProxyCommand, QUIC_NEEDS_ROOT,
    SAVED_ENDPOINTS, SAVED_FINDINGS, SAVED_HAR, SAVED_HAR_LEFT_OUT, SAVED_SESSION,
    SESSION_OPEN_FAILED, SESSION_SAVE_FAILED, TRAFFIC_CHANGED_EXPORT, TRAFFIC_CHANGED_SAVE,
    is_our_proxy_value,
};
pub use redirect::{
    MAX_REDIRECTS, PairPorts, PortsFuture, REDIRECT_NEEDS_PROXY, REDIRECT_NEEDS_ROOT,
    REDIRECT_OFF_FAILED, REDIRECT_ON_FAILED, REDIRECT_PARTIAL, RedirectCommand, RedirectPorts,
    RedirectRow, redirect_consent,
};
pub use repeater::{
    BodyDecoding, CUT_NOT_DECODED, MAX_REPEATER_BODY, MAX_WINDOW_SENDS, MIN_SEND_GAP,
    REPEATER_SEND_FAILED, RepeaterBody, RepeaterCommand, RepeaterRequest, RepeaterResponse,
    WAIT_BETWEEN_SENDS, curl_parts, parse_target,
};
pub use rules::{MAX_RULE_TEST_TEXT, MatchReplaceSettings, RuleTestResult, RulesCommand};
pub use scripts::{
    MAX_CALL_INSTANCES, MAX_SCRIPT_BYTES, MAX_SCRIPTS, MAX_TEMPLATE_INPUT, MAX_TRY_LINES,
    MAX_TRY_VALUES, Overload, ScriptCommand, ScriptInfo, ScriptSource, ScriptStore,
    ScriptStoreError, StopWhen, TemplateError, TemplateFacts, TryValues, call_instance_template,
    call_static_template, parse_overload, try_every_template, valid_store_name,
};
pub use secrets::*;
pub use settings::{
    DEFAULT_ADB_PORT, DEFAULT_PANEL_WIDTH, InterceptSettings, MAX_PANEL_WIDTH, MAX_SAVED_FILTERS,
    MAX_TRAFFIC_COLUMNS, MCP_PORT_RANGE, MIN_MCP_PORT, MIN_PANEL_WIDTH, McpSettings, ProxySettings,
    SavedFilter, Settings, TrafficPrefs, clamp_panel_width, mcp_port_problem,
};
pub use sim::{
    BatteryHealth, BatteryState, BatteryStatus, Charger, FINGER_HOLD, PhoneOp, PhoneResult,
    Posture, SensorTarget, SimCommand, SimCommandKind, SimUpdate, check_finger, check_location,
    check_number, check_sensor, check_sms_sender, check_sms_text,
};
pub use sweep::sweep_stale;
pub use sweep_activities::{
    MAX_SWEEP, SWEEP_RUNNING, SWEEP_SETTLE, SWEEP_TOO_MANY, SweepCommand, SweepResult, SweepUpdate,
    crash_in, sweep_consent,
};
pub use technology::{TECH_SIGNATURES, TechCategory};
pub use textcodec::{
    DecodedText, EncodeError, LineEnding, TextEncoding, decode_latin1, decode_text, encode_text,
};
pub use textfind::{
    FindError, FindQuery, FindResult, MAX_FIND_MATCHES, MAX_FIND_PATTERN, find_all, replace_all,
    replace_one,
};
/// Flow times (`FlowSummary::started`), for the UI and its tests.
pub use time::OffsetDateTime;
pub use timeline::{
    AFTER_CRASH, AROUND, BEFORE_CRASH, DeviceClock, MAX_TIMELINE, TimelineItem, host_time_of,
    log_time_of, merge_timeline, parse_device_clock, query_time,
};
pub use tlsreject::{
    MAX_GROUP_FLOWS, MAX_GROUP_HOSTS, MAX_GROUPS, OUTCOME_GRACE, OUTCOME_WINDOW, ReasonFacts,
    RejectGroup, RejectReason, UnpinOutcome, group_rejections, likely_reason, report_host_rules,
    unpin_outcome, unpin_run,
};
pub use tools::{
    AccessKind, CHANGED_ON_DEVICE, EDIT_CAP, FileFacts, FileProperties, FileType, FolderTotals,
    HEX_PAGE, Hashes, MAX_FACT_BYTES, MAX_PAGES_PER_READ, MAX_TOTAL_ITEMS, STAGING_PREFIX,
    SaveRequest, VIEW_CAP, access_kind, file_type, is_database_file, is_db_companion,
    save_needs_root, valid_package_name, valid_permission,
};
pub use tools::{
    AdbExit, AppAction, AppDetail, AppInfo, AppOp, AppOpMode, BACKUP_CAP, BACKUP_KEY_PREFIX,
    CLEAR_LOG_KEY, CLIPBOARD_NOT_CONFIRMED, CLIPBOARD_TOO_LARGE, CLIPBOARD_UNAVAILABLE, ClipText,
    ClipboardState, Credit, DB_COPY_CAP, DevicePath, DirListing, DownloadDest, DownloadItem,
    FIND_RECENT_KEY, FileEntry, FileKind, FileOpRequest, LIKELY_RULE, LogLevel, LogLine,
    MAX_CLIPBOARD_SHOWN, MAX_FINDINGS, MAX_ITEMS, MAX_PASTE_ITEMS, MAX_RECENT_MINUTES,
    MAX_SAVED_LOG_BYTES, MAX_SAVED_TEXT_BYTES, MAX_SHELLS, NO_ROOT, NOT_INCLUDED, OpenPort,
    PUSH_KEY, PackageInfo, PasteMode, PermKind, Permission, ProcessDetail, ProcessInfo,
    ProcessProperties, RecentEntry, RecentListing, SAVE_LOG_KEY, SCRIPT_CAP, SEARCH_KEY,
    SEARCH_STOPPED, SecretFinding, ShellId, ToolCommand, ToolUpdate, backup_key, format_threadtime,
    keys, log_too_big, parse_grep_hits, protected_path, same_place, valid_app_op, valid_entry_name,
};
pub use tools::{BACKUP_GONE, TOO_LARGE_TO_RESTORE, TOO_LARGE_TO_SAVE};
pub use tools::{
    CHECK_AGAIN, DATABASE_BACKUP_ELSEWHERE, DB_EDIT_ELSEWHERE, DbEditCopy, DbHashes, DbOwner,
    DbSaveOutcome, DbSaveRequest, EDIT_NEEDS_ROOT, MAYBE_WRITTEN_CHECKED, MAYBE_WRITTEN_UNCHECKED,
    NO_OWNER, OwnerFacts, RESTORE_FAILED, RESTORE_MAYBE_CHECKED, RESTORE_MAYBE_UNCHECKED,
    RESTORE_NOT_UNDONE, RESTORE_UNCERTAIN, RESTORE_UNDONE_CHECKED, RESTORE_UNDONE_UNCHECKED,
    RESTORE_UNSETTLED, RESTORED_CHECKED, RESTORED_UNCHECKED, SAVE_RUNNING, TEXT_BACKUP_ELSEWHERE,
    UNSETTLED, db_edit_block, db_owner, saved_text,
};
pub use tools::{LogRing, RING_BYTES, RING_LINES};
pub use traces::{
    LoadedTraces, MAX_TRACE_BYTES, MAX_TRACE_EVENTS, MAX_TRACES, ORIGIN_MAX, TRACE_NAME_MAX,
    TraceMeta, TraceStore, left_out_note, trace_query,
};
pub use transform::{DecodeKind, Decoded, MAX_DECODED, decode};
pub use ui_state::{
    AppsUi, DeviceTabUi, DeviceUiState, FilesSearchUi, FilesUi, FridaUi, LogcatUi, MAX_POINT_NAME,
    MAX_SAVED_POINTS, MAX_SENDERS, MAX_UI_STATE_BYTES, ProcessesUi, SavedPoint, TrafficUi,
    UI_SAVE_DELAY, UI_STATE_VERSION, UiStateError, UiStateSaver, UiStateStore, WindowUi,
};
pub use uidmap::{Assignment, UidCorrelator, package_for};
pub use uitree::{
    DUMPSYS_TIMEOUT, INSPECT_NOTE, MAX_UI_ATTR, MAX_UI_DEPTH, MAX_UI_NODES, MAX_UI_XML,
    NOT_SECURE_LABEL, NOTHING_BACK, NOTHING_BACK_SU, OVERLAY_APPS_UNKNOWN, OVERLAY_LABEL,
    OVERLAY_UNKNOWN, PASSWORD_HIDDEN, SECURE_LABEL, SECURE_UNKNOWN, TAMPERED_NOTE, TOO_DEEP,
    TOO_LARGE_XML, TOO_MANY_NODES, UI_DUMP_TIMEOUT, UNKNOWN_PACKAGE, UiNode, UiTreeError,
    WindowCut, WindowNote, WindowReport, map_bounds, parse_ui_tree, window_label,
};
pub use view::*;
pub use workbench::{
    ARM32_REFUSED, AnnotationSummary, Arch, BUILD_LIMIT as WORKBENCH_BUILD_LIMIT, Bookmark,
    ClassRow, CodeHit, CodeKind, CodeQuery, CodeResults, CodeSearch, CodeView, DUMP_ENTRY, Disasm,
    DisasmLine, DisasmStart, DumpKind, HEX_SEARCH_LIMIT, HookRefusal, HookTemplate, LineInfo,
    LineMark, LinkTarget, MAX_CACHED_LIBS, MAX_CODE_HITS, MAX_CODE_ROWS, MAX_DUMPED_FILES,
    MAX_HEX_ENTRY, MAX_HIT_KEY_BYTES, MAX_INDEXED_CLASSES, MAX_METHODS_PER_REQUEST,
    MAX_NATIVE_ROWS, MAX_PATTERN_BYTES, MAX_RESIDENT_DEX, MAX_RESOURCE_ROWS, MAX_SNIPPET_CHARS,
    MAX_TREE_ROWS, MAX_WORKBENCHES, MAX_XREF_INPUT, MAX_XREF_RESULTS, MappingSummary, NOT_A_DEX,
    NativeLibRow, NativeRow, NativeRows, NativeViewKind, NoteTarget, PrintOptions,
    REQUEST_LIMIT as WORKBENCH_REQUEST_LIMIT, RenameOrigin, RenameTarget, ResourceRow, SearchKinds,
    SmaliText, TreeRow, WORKBENCH_APP_CHANGED, WORKBENCH_MEMORY_BUDGET, WorkbenchCommand,
    WorkbenchId, WorkbenchSource, WorkbenchSummary, WorkbenchUpdate, XrefRow, XrefTarget, XrefUse,
    call_this, check_dump, entry_key, function_bytes, hook_offset, java_method_hook,
    native_address_hook, split_entry_key, vaddr_of_offset, xref_target,
};
pub use workspace::{
    AnnotationApp, AvdFacts, BUNDLE_EXT, CaVariants, CapturePart, DeviceMatch, DeviceRef,
    EXPORT_FAILED, EXPORT_LOOKS_SECRET, EXPORT_PREVIEW_FAILED, ExportOptions, ExportPreview,
    FridaPlanEntry, IDENTITY_INSTALLS_CA, IMPORT_FAILED, IMPORT_LOOKS_SECRET, IdentityRef,
    ImportReport, MAX_BUNDLE_ANNOTATIONS, MAX_CAPTURE_BYTES, MAX_CAPTURE_PARTS, MAX_FRIDA_PLAN,
    MAX_IMPORT_ENTRIES, MAX_MANIFEST_BYTES as MAX_WORKSPACE_MANIFEST_BYTES, MAX_NOTES_BYTES,
    MAX_SCRIPTS_BYTES, MAX_TRAFFIC_PARTS, MAX_WORKSPACE_NAME, MAX_WORKSPACES, NewWorkspace,
    NotesText, PROXY_INSTALLS_CA, REOPEN_BOOT_LIMIT, REOPEN_FAILED, REOPEN_PLAN_FAILED,
    REPLACE_NOTES_FAILED, REPORT_FAILED, REPORT_SAVED, ReopenDetails, ReopenFacts, ReopenPlan,
    ReopenStep, SaveReport, StepKind, StepState, StoredWorkspace, TrafficPart, UnsavedCounts,
    WORKSPACE_FORMAT, WORKSPACE_VERSION, WorkspaceCommand, WorkspaceDetails, WorkspaceError,
    WorkspaceId, WorkspaceManifest, WorkspaceOrigin, WorkspaceProxy, WorkspaceScripts,
    WorkspaceStore, WorkspaceSummary, build_plan, check_name as check_workspace_name,
    install_step_for, is_part_name, is_snapshot_name, proxy_step_for,
};

/// The SQLite browser's and editor's types (from `aemu-sqlite`): the UI
/// opens a copy made by `ToolCommand::PullDatabase` with a
/// [`sqlite::DbWorker`] (or the edit copy of `ToolCommand::EditDatabase` with
/// [`sqlite::DbWorker::spawn_edit`]) and talks to it by requests and polled
/// answers, so it never waits for SQLite.
pub mod sqlite {
    pub use crate::tools::copy_state_unknown;
    pub use aemu_sqlite::{
        ABANDONED_MESSAGE, ANSWER_DEADLINE, BLOB_PREVIEW, BROWSE_ONLY, CANT_UNDO, CELL_EDIT_CAP,
        CELL_FILE_CAP, Cell, Change, ChangeSource, ChangeValue, CheckResult, ColumnDetail,
        ColumnFilter, DbHit, DbInfo, DbReply, DbRequest, DbResponse, DbWorker, EDIT_SQL_LENGTH,
        EDIT_VDBE_OP, EXCERPT_CHARS, EditPaths, EditValue, Editable, FILE_TOO_LARGE, FilterOp,
        FkViolation, ForeignKey, FreeSpace, FullValue, GridEdit, INLINE_VALUE_MAX, IndexDetail,
        MAINT_TIMEOUT, MAX_ABANDONED, MAX_CHANGES, MAX_CREATE_SQL, MAX_DB_HITS, MAX_DELETE_ROWS,
        MAX_FK_SHOWN, MAX_PAGE_ROWS, MAX_QUERY_ROWS, MAX_RESULT_BYTES, MAX_SEARCH_TEXT,
        MAX_SQL_LEN, MAX_TABLES, MAX_TEXT, NO_ROOM_TO_UNDO, ObjectKind, OpenMode, QUERY_TIMEOUT,
        QueryResult, READ_ONLY_NO_KEY, READ_ONLY_VIEW, READ_ONLY_VIRTUAL, REOPEN_FAILED, ROW_GONE,
        RebuildOutcome, RowKey, RowsPage, RowsQuery, SCHEMA_TOO_LONG, SEARCH_CELL_SCAN,
        SEARCH_TOTAL_LIMIT, SECRET_MARGIN, STOPPED_MESSAGE, SUPER_JOURNAL, SWAP_FAILED, SavePrep,
        SchemaObject, SearchOutcome, SearchSpec, SecretCheck, SqlError, SqlOutcome, SqlValue,
        TableKind, TableStructure, UNDO_MIN_FREE, USE_RUN, WORKER_STOPPED, android_only,
        android_only_query, csv_len, csv_text, filter_value, leading_keyword, like_pattern, to_csv,
    };
}

use aemu_platform::{Host, KeyStore, RefusingKeyStore};
use aemu_sdk::{ComponentManager, FridaSource, GoogleRepoSource};
use state::{Core, Emitter, Knobs, uerr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// One device in the library list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSummary {
    pub id: String,
    pub display_name: String,
    pub kind: DeviceKind,
    pub form_factor: FormFactor,
    pub android_version: String,
    pub api_level: String,
    pub abi: String,
    pub resolution: (u32, u32),
    pub state: RunState,
    pub last_used: Option<String>,
    pub disk_bytes: u64,
    pub snapshots: Vec<SnapshotInfo>,
    /// A screen recording is in progress.
    pub recording: bool,
    /// Hardware settings from the device's config (`None` if missing or odd).
    pub ram_mb: Option<u32>,
    pub cores: Option<u32>,
    pub storage_gb: Option<u32>,
    /// Whether the screen is on (`None` until known, and while the device
    /// isn't running). Power turns the screen off; the device keeps running.
    pub screen_on: Option<bool>,
    /// The Chrome graphics fix is on (Research devices only; see
    /// `Command::SetChromeFix`).
    pub chrome_fix: bool,
}

/// What the components screen and the new-device wizard show.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ComponentsView {
    /// Licenses the user still has to accept for the base components and
    /// the offered system images.
    pub licenses_pending: Vec<License>,
    pub installed: Vec<InstalledComponent>,
    /// Base components (emulator, platform-tools) that are not installed.
    pub missing_base: Vec<String>,
    /// `(path, installed revision, newest stable revision)`.
    pub updates: Vec<(String, Revision, Revision)>,
    pub images: Vec<ImageChoice>,
}

/// A system image the wizard can offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageChoice {
    pub kind: DeviceKind,
    pub api_level: String,
    pub android_version: String,
    pub package_path: String,
    /// The image's ABI (`arm64-v8a`, `x86_64`), from the repository data.
    pub abi: String,
    pub installed: bool,
    /// Download size in bytes.
    pub size: u64,
    pub channel: Channel,
    pub tablet_image: bool,
}

#[derive(Debug, Clone)]
pub enum Event {
    Components(ComponentsView),
    /// Answer to `RefreshComponents`, after the new `Components` view.
    ComponentsRefreshed(Result<(), UserError>),
    /// The settings in use: sent at startup and after `UpdateSettings`.
    /// `restart_required`: saved values that only apply after a restart.
    Settings {
        settings: Settings,
        restart_required: bool,
    },
    /// The saved log filters after a `SaveFilter` or `DeleteFilter`.
    SavedFilters(Vec<SavedFilter>),
    /// The highlight words, their problems and the compiled matcher: sent at
    /// start and after every `SetHighlights`.
    Highlights(HighlightsState),
    /// The Traffic matches moved since the last time (at most every 500 ms):
    /// pull them with [`CoreHandle::traffic_highlights`].
    HighlightsChanged,
    /// The Traffic tab's choices after a `SetTrafficPrefs` was saved.
    TrafficPrefs(TrafficPrefs),
    ComponentProgress(ComponentEvent),
    /// `InstallComponent` was refused before it started (for example the
    /// package is already being installed). Nothing else follows for it.
    InstallRejected {
        path: String,
        error: UserError,
    },
    /// Answer to `CreateDevice`: the new device's id, or why it failed. Sent
    /// before the new `Devices` list.
    DeviceCreated(Result<String, UserError>),
    Devices(Vec<DeviceSummary>),
    /// A new frame for this device is in [`CoreHandle::frames`]. Sent at most
    /// once until the UI has read the frame: the UI must call
    /// `frames.latest(id)` for every `FrameReady(id)` it receives, or no
    /// further `FrameReady` for that device arrives.
    FrameReady(String),
    /// The screen stream of this device ended (the emulator closed it). The
    /// core opens it again on its own while the device runs; until the next
    /// `FrameReady` the screen shown is stale.
    StreamEnded(String),
    /// The screen of a running device went on or off (also sent for the
    /// first reading after the device starts).
    ScreenOn {
        id: String,
        on: bool,
    },
    /// A screenshot or recording was saved.
    Saved {
        what: String,
        path: PathBuf,
    },
    /// Text for the clipboard.
    Clipboard(String),
    /// Text for the clipboard only, never shown or logged (a Frida server
    /// token, the AI connection's details); the app shows `note` instead.
    CopySecret {
        text: SecretText,
        note: String,
    },
    /// The AI connection (F20): whether it listens, its kept port (0: none
    /// picked yet) and why the last command failed. Sent at start (off)
    /// and after every `Command::Mcp` (a Replace token's failure is in
    /// `McpTokenReplaced`, not here).
    McpState {
        on: bool,
        port: u16,
        error: Option<String>,
    },
    /// The answer to `McpCommand::ReplaceToken` (sent just before its
    /// `McpState`): `None` when the new token is kept and in use, else why
    /// it isn't. No other command sends it.
    McpTokenReplaced {
        error: Option<String>,
    },
    /// The AI connection's last calls, oldest first (at most
    /// `MCP_MAX_ACTIVITY`, memory only), after each new one.
    McpActivity(Vec<McpActivity>),
    /// The answer to `Command::DeviceClock`.
    DeviceClock {
        device: String,
        clock: Result<DeviceClock, UserError>,
    },
    /// A device's Timeline markers (our own actions, D7.5), oldest first,
    /// all of them (at most `MAX_MARKERS`), after each new one.
    TimelineMarkers {
        device: String,
        markers: Vec<Marker>,
    },
    /// The answer to (or output of) a developer tool command for a device;
    /// also an error the core can pin on one device (its rotation, input or
    /// screen), as `ToolUpdate::Failed`, so the device's window shows it.
    Tool {
        id: String,
        update: ToolUpdate,
        /// Held until the UI is done with the update (see [`Credit`]).
        credit: Credit,
    },
    Error(UserError),
    /// The certificate identities, after `CertCommand::List` and after
    /// every change (also a failed one: the list is read again). Holds no
    /// key material.
    Identities(Vec<IdentityView>),
    /// Whether device `device` trusts its certificate identity (after a
    /// check, an install, the device coming up, or `Verify`). `identity` is
    /// the identity the device uses; `detail` a note for the user.
    DeviceCert {
        device: String,
        status: CertStatus,
        currency: CertCurrency,
        identity: Option<String>,
        detail: Option<String>,
    },
    /// A certificate command failed (`device`: the device it was for).
    CertFailed {
        device: Option<String>,
        error: UserError,
    },
    /// Whether device `device` is on the proxy, on which loopback port,
    /// and whether QUIC is blocked (`None`: not available, a Play Store
    /// device or the proxy off). Sent after every proxy command and change
    /// (an identity change restarting the listener, the device exiting);
    /// `error` says what failed, if anything.
    ProxyState {
        device: String,
        on: bool,
        port: Option<u16>,
        quic_blocked: Option<bool>,
        error: Option<UserError>,
    },
    /// The decoded copy of a body asked for with `ProxyCommand::DecodeBody`
    /// is in the store.
    BodyDecoded {
        id: FlowId,
        side: Side,
    },
    /// The flows in [`CoreHandle::flows`] changed (at most every 100 ms):
    /// pull them again.
    FlowsChanged,
    /// A traffic session file is shown (read-only, a new epoch in
    /// [`CoreHandle::flows`]): its file name (plain text from a path the
    /// user chose), the flows loaded and what was left out (lines or
    /// records that weren't valid or didn't fit, bodies that couldn't be
    /// kept, entries that aren't ours, traces that weren't valid or had no
    /// room); `traces` Frida traces added as read-only "From <file>" traces
    /// and `trace_lines_skipped` of their lines that weren't events.
    SessionLoaded {
        file: String,
        flows: usize,
        skipped: usize,
        traces: usize,
        trace_lines_skipped: usize,
    },
    /// Something about device `device`'s proxy the user should know (for
    /// example a proxy set outside the app that was left alone).
    ProxyNotice {
        device: String,
        message: String,
    },
    /// Whether Intercept is on for device `device` (after `On`, `Off`, and
    /// when it goes off with the proxy, the window, a stop, the device
    /// exiting or quit); `error` says why `On` was refused.
    InterceptState {
        device: String,
        on: bool,
        error: Option<UserError>,
    },
    /// Device `device`'s held items changed (at most every 100 ms): pull
    /// them again with [`CoreHandle::intercept_held`].
    InterceptChanged {
        device: String,
    },
    /// Window `window`'s body search (`ProxyCommand::Search`) has news (at
    /// most every 100 ms, and when it is stopped): pull it with
    /// [`CoreHandle::flow_search`].
    SearchProgress {
        window: String,
    },
    /// The passive findings of the store shown changed (at most every
    /// 500 ms): pull them with [`CoreHandle::findings`].
    FindingsChanged,
    /// A verdict on held item `id` wasn't taken: the item is gone, or the
    /// edit was refused (then it stays held). `reason` names the line,
    /// never the edited text.
    InterceptRefused {
        device: String,
        id: HeldId,
        reason: String,
    },
    /// The Intercept settings after an `InterceptCommand::SetSettings` was
    /// saved.
    InterceptSettings(InterceptSettings),
    /// The Match & Replace rules after a `RulesCommand::SetRules` was
    /// saved (refused rules are not announced).
    MatchReplaceSettings(MatchReplaceSettings),
    /// Whether Match & Replace is on and how many of the saved rules are
    /// enabled (after `RulesCommand::SetRules` and `SetOn`); `error` says
    /// why rules or the switch were refused.
    RulesState {
        on: bool,
        count: usize,
        error: Option<UserError>,
    },
    /// The answer to `RulesCommand::Test` with its `token`: the flow before
    /// and after the rules, or why they can't be tried on it.
    RuleTest {
        token: u64,
        result: Result<RuleTestResult, String>,
    },
    /// Whether Remove HSTS is on for device `device` (after
    /// `ProxyCommand::SetStripHsts`, and when it goes off with the proxy,
    /// the window or a stop); `error` says why `On` was refused.
    RemoveHsts {
        device: String,
        on: bool,
        error: Option<UserError>,
    },
    /// The outcome of `ProxyCommand::ForgetChromeHsts` for device `device`:
    /// a note for the user, or why it failed or was refused.
    ChromeHsts {
        device: String,
        result: Result<String, UserError>,
    },
    /// What the device's apps can reach on this computer through
    /// `10.0.2.2` (sent when a device comes up and when its proxy changes).
    HostIsolation {
        device: String,
        state: HostIsolation,
    },
    /// Device `device`'s per-app redirects (M7 F21), by uid: after a
    /// `RedirectCommand`, when one ends (the app stopped, the proxy went
    /// off, the device stopped) and when a counter changed. Memory only.
    Redirect {
        device: String,
        rows: Vec<RedirectRow>,
    },
    /// Device `device`'s raw capture files, newest first (after
    /// `CaptureCommand::List`, a delete, and a start with capture).
    Captures {
        device: String,
        files: Vec<CaptureFile>,
    },
    /// Device `device`'s pcap recording in progress (`None`: none), sent
    /// before every `Captures` of the device (so also on start and stop).
    CaptureRecorder {
        device: String,
        recording: Option<PcapRecording>,
    },
    /// The summary of the capture file at `path` (as the UI named it).
    CaptureSummary {
        path: PathBuf,
        summary: Summary,
    },
    /// A capture command for `path` was refused or failed.
    CaptureFailed {
        path: PathBuf,
        error: UserError,
    },
    /// The answer to `RepeaterCommand::Send` for tab `tab` of window
    /// `window`: the server's response, or why it wasn't sent or failed.
    /// A cancelled send has none. `send_id` is the send's own token.
    RepeaterResult {
        window: String,
        tab: u64,
        send_id: u64,
        result: Result<RepeaterResponse, UserError>,
    },
    /// Progress of window `window`'s Intruder run `run` (at most every
    /// 200 ms): the rows new since the last event, the requests done
    /// (sent or skipped) of `total`, and at the end `done` with why it
    /// stopped early, if it did. A refused start is one `done` event of
    /// run 0 with the reason.
    IntruderProgress {
        window: String,
        run: u64,
        rows: Vec<ResultRow>,
        sent: usize,
        total: usize,
        done: bool,
        stopped: Option<String>,
    },
    /// The answer to `IntruderCommand::CountFile`: the payloads in the
    /// file, or why it can't be used.
    IntruderFileCounted {
        window: String,
        path: PayloadFile,
        result: Result<usize, String>,
    },
    /// Frida on device `device` (after every `FridaCommand`, and when the
    /// device's server or runs end with its window, its stop or its exit).
    /// Holds no token.
    Frida {
        device: String,
        view: FridaView,
    },
    /// What injection run `run` on device `device` reported: its state, the
    /// unpin report, hits, trace batches and its drop count. Plain, capped
    /// text only.
    FridaRun {
        device: String,
        run: RunId,
        update: RunUpdate,
    },
    /// The user's saved Frida scripts, by name (after `ScriptCommand::List`
    /// and every change).
    Scripts(Vec<ScriptInfo>),
    /// Script `name`'s text as saved, and its SHA-256 (after
    /// `ScriptCommand::Load`). `Debug` shows the text's length only.
    ScriptText {
        name: String,
        text: ScriptSource,
        sha256: String,
    },
    /// The outcome of `Command::ScriptsRequest` number `request`: the saved,
    /// created, imported or renamed script's facts, the name the store chose
    /// included (`Event::Scripts` follows), or why the store refused (never
    /// the text).
    ScriptDone {
        request: u64,
        result: Result<ScriptInfo, UserError>,
    },
    /// Script `from` is now `to` (sent to every window before the asking
    /// window's `ScriptDone`): each follows it.
    ScriptRenamed {
        from: String,
        to: String,
    },
    /// Every workspace (at start and after every change).
    Workspaces(Vec<WorkspaceSummary>),
    /// Workspace `id`'s notes as saved (after `WorkspaceCommand::SetNotes`);
    /// `cut`: they were cut at `MAX_NOTES_BYTES`.
    WorkspaceNotes {
        id: String,
        text: NotesText,
        cut: bool,
    },
    /// What a Save of device `device`'s workspace wrote (after
    /// `WorkspaceCommand::Save`).
    WorkspaceSaved {
        device: String,
        report: SaveReport,
    },
    /// A `WorkspaceCommand::Save` of device `device`'s workspace failed;
    /// nothing was saved.
    WorkspaceSaveFailed {
        device: String,
        error: UserError,
    },
    /// What workspace `id` holds (after `WorkspaceCommand::Details`).
    WorkspaceDetails {
        id: String,
        details: Box<WorkspaceDetails>,
    },
    /// A lab answer for workspace `id` (M7 F18; empty for a lab pack saved
    /// by the author tool, which has no workspace).
    Lab {
        id: String,
        update: LabUpdate,
    },
    /// Workspace `id`'s suppressions (M7 F10), in the order recorded:
    /// after `WorkspaceCommand::Suppress`, `Unsuppress` and `Details`.
    Suppressions {
        id: String,
        list: Vec<Suppression>,
    },
    /// What device `device` has that its workspace doesn't hold yet (after
    /// `FlowsChanged`, at most once a second per device, and after a Save).
    WorkspaceUnsaved {
        device: String,
        counts: UnsavedCounts,
    },
    /// What an export of workspace `id` would hold (after
    /// `WorkspaceCommand::ExportPreview`).
    WorkspaceExportPreview {
        id: String,
        preview: ExportPreview,
    },
    /// How far an export of workspace `id` has got, in bytes (every 64 MiB
    /// and at the end).
    WorkspaceProgress {
        id: String,
        /// The export's number (`WorkspaceCommand::Export`'s `seq`).
        seq: u64,
        done: u64,
        total: u64,
    },
    /// Export `seq` of workspace `id` failed (titled `EXPORT_FAILED`).
    WorkspaceExportFailed {
        id: String,
        seq: u64,
        error: UserError,
    },
    /// What `WorkspaceCommand::Import` made (`Event::Workspaces` follows).
    WorkspaceImported(ImportReport),
    /// What opening workspace `id` would do, or why that couldn't be
    /// worked out (titled `REOPEN_PLAN_FAILED`): the reply to the
    /// `WorkspaceCommand::Plan` numbered `seq`.
    WorkspacePlan {
        id: String,
        seq: u64,
        plan: Result<ReopenPlan, UserError>,
    },
    /// A `WorkspaceCommand::Reopen` of workspace `id` is over, by whatever
    /// way: `error` (titled `REOPEN_FAILED`) when it was refused or failed
    /// before its steps. Sent once per reopen, after its steps.
    WorkspaceReopenEnded {
        id: String,
        error: Option<UserError>,
    },
    /// How step `step` of a reopen of workspace `id` went (after
    /// `WorkspaceCommand::Reopen`, in plan order).
    WorkspaceStep {
        id: String,
        step: StepKind,
        state: StepState,
    },
    /// Workspace `id` (named `name`) is open on device `device` now.
    WorkspaceOpened {
        device: String,
        id: String,
        name: String,
    },
    /// The workspace open on device `device` is no longer open on it.
    WorkspaceClosed {
        device: String,
    },
    /// Something about a workspace command the user should know that is
    /// not an error (plain text).
    WorkspaceNotice(String),
    /// Workbench `id`'s answer to its `request` (see
    /// [`WorkbenchCommand`]).
    Workbench {
        id: WorkbenchId,
        request: u64,
        update: WorkbenchUpdate,
    },
    /// A patch answer (M7 F19) to the command with `request` (0 for
    /// commands without one; see [`PatchCommand`]).
    Patch {
        request: u64,
        update: PatchUpdate,
    },
    /// The total size and count of the host backups of edited device
    /// files (after `Command::FileBackups`).
    FileBackups {
        bytes: u64,
        files: u64,
    },
    Accel(AccelStatus),
    /// Quit is done; the UI may close.
    QuitReady,
}

/// Reads a device's unsaved counts directly from the core (the close and
/// quit prompts: the last `Event::WorkspaceUnsaved` may be a second old,
/// and it goes stale while a session file is shown). It never keeps the
/// core alive.
#[derive(Clone)]
pub struct UnsavedProbe(std::sync::Weak<Core>);

/// Reads a custom script run's kept output for a window's Output panel
/// (see [`CoreHandle::run_output`]); it keeps the core only weakly.
#[derive(Clone)]
pub struct OutputProbe(std::sync::Weak<Core>);

impl OutputProbe {
    /// Run `run`'s kept output on `device`, oldest first (empty for an
    /// unknown run, or once the core is gone). Untrusted text: plain only.
    pub fn run_output(&self, device: &str, run: RunId) -> Vec<OutputLine> {
        match self.0.upgrade() {
            Some(core) => frida::run_output(&core, device, run),
            None => Vec::new(),
        }
    }
}

/// The reader of the memory-only inspection stores (class listings and
/// watched calls) for a device window; clones of it are cheap. It holds the
/// core weakly, so it answers nothing once the core is gone.
#[derive(Clone)]
pub struct InspectProbe(std::sync::Weak<Core>);

impl InspectProbe {
    /// As [`CoreHandle::class_listing`].
    pub fn class_listing(&self, device: &str, package: &str) -> Option<ClassListing> {
        frida::class_listing(&self.0.upgrade()?, device, package)
    }

    /// As [`CoreHandle::watch_calls`]: the values are the app's, shown in
    /// full and never logged, saved or exported (§8.1).
    pub fn watch_calls(
        &self,
        device: &str,
        run: RunId,
        from: u64,
        n: usize,
    ) -> (Vec<WatchCall>, WatchMeta) {
        match self.0.upgrade() {
            Some(core) => frida::watch_calls(&core, device, run, from, n),
            None => (Vec::new(), WatchMeta::default()),
        }
    }

    /// As [`CoreHandle::dumps`].
    pub fn dumps(&self, device: &str, run: RunId) -> Vec<DumpRow> {
        match self.0.upgrade() {
            Some(core) => frida::dumps(&core, device, run),
            None => Vec::new(),
        }
    }

    /// As [`CoreHandle::dump_meta`].
    pub fn dump_meta(&self, device: &str, run: RunId) -> DumpMeta {
        match self.0.upgrade() {
            Some(core) => frida::dump_meta(&core, device, run),
            None => DumpMeta::default(),
        }
    }

    /// As [`CoreHandle::memory_hits`].
    pub fn memory_hits(&self, device: &str, run: RunId) -> Option<MemorySearch> {
        frida::memory_hits(&self.0.upgrade()?, device, run)
    }

    /// As [`CoreHandle::keystore`].
    pub fn keystore(&self, device: &str, run: RunId) -> Option<KeystoreRead> {
        frida::keystore(&self.0.upgrade()?, device, run)
    }
}

impl std::fmt::Debug for InspectProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InspectProbe")
    }
}

impl std::fmt::Debug for OutputProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OutputProbe")
    }
}

impl UnsavedProbe {
    /// What device `device` has that the workspace open on it doesn't hold
    /// yet, counted now; `None` without a workspace open on it (or once
    /// the core is gone). Blocking: it reads the workspace's manifest and
    /// the captures folder.
    pub fn counts(&self, device: &str) -> Option<UnsavedCounts> {
        workspace::unsaved_now(&self.0.upgrade()?, device)
    }
}

/// Options for [`start_with`]. `Default` is what the app uses; tests point
/// the binaries, discovery folders and output folders at temporary ones.
pub struct CoreOptions {
    /// Don't connect over gRPC: a device counts as running as soon as its
    /// discovery file appears (tests with a fake emulator).
    pub skip_grpc: bool,
    /// Emulator binary (default `<sdk>/emulator/emulator`).
    pub emulator_bin: Option<PathBuf>,
    /// adb binary (default `<sdk>/platform-tools/adb`).
    pub adb_bin: Option<PathBuf>,
    /// Where emulators write discovery files (default: the real locations).
    pub discovery_dirs: Option<Vec<PathBuf>>,
    /// Time for a device to boot (default 180 s).
    pub boot_timeout: Duration,
    /// Time a device gets to shut down cleanly before it is killed (default 20 s).
    pub stop_grace: Duration,
    /// Folder that gets an `AndroidEmulator` subfolder for screenshots and
    /// recordings (default: the user's Pictures folder).
    pub pictures_dir: Option<PathBuf>,
    /// Folder holding `.emulator_console_auth_token` (default: home folder).
    pub console_token_home: Option<PathBuf>,
    /// Run `emulator -accel-check` at startup (default true).
    pub check_accel: bool,
    /// Component sources (default: [`default_component_sources`]).
    pub sources: Option<Vec<Box<dyn ComponentSource>>>,
    /// Picks a device's console and gRPC ports, given the ports already in
    /// use (default: the first free pair from 5554/8554). Tests use it to
    /// start a fake emulator on the ports of their in-process fakes.
    pub pick_ports: Option<PortPicker>,
    /// How often a running device is asked whether its screen is on
    /// (default 2 s; tests make it shorter).
    pub screen_poll_interval: Duration,
    /// Folder that gets an `AndroidEmulator` subfolder for exported APKs,
    /// app data and logs (default: the user's Downloads folder).
    pub exports_dir: Option<PathBuf>,
    /// Where certificate identities keep their private keys. `None` (the
    /// default) is a store that refuses every call ("No key store
    /// configured"): only the app passes its file store (which reads the OS
    /// keystore once, to move old keys), tests pass a `MemoryKeyStore`, so a
    /// test can never reach the real Keychain.
    pub keystore: Option<Arc<dyn KeyStore>>,
    /// How long Verify waits for the device's browser (default 20 s).
    pub verify_timeout: Duration,
    /// Set host isolation rules on Research devices (default true). Only
    /// tests that count a device's adb calls turn it off; the app never does.
    pub host_isolation: bool,
    /// How long the Frida server's start script may take (default 15 s;
    /// tests make it shorter).
    pub frida_start_timeout: Duration,
}

/// See [`CoreOptions::pick_ports`]: `in_use` -> `(console, grpc)`.
pub type PortPicker = Box<dyn Fn(&[u16]) -> Option<(u16, u16)> + Send + Sync>;

impl Default for CoreOptions {
    fn default() -> Self {
        CoreOptions {
            skip_grpc: false,
            emulator_bin: None,
            adb_bin: None,
            discovery_dirs: None,
            boot_timeout: Duration::from_secs(180),
            stop_grace: Duration::from_secs(20),
            pictures_dir: None,
            console_token_home: None,
            check_accel: true,
            sources: None,
            pick_ports: None,
            screen_poll_interval: Duration::from_secs(2),
            exports_dir: None,
            keystore: None,
            verify_timeout: Duration::from_secs(20),
            host_isolation: true,
            frida_start_timeout: Duration::from_secs(15),
        }
    }
}

/// The UI's end of the core.
pub struct CoreHandle {
    pub commands: std::sync::mpsc::Sender<Command>,
    pub events: std::sync::mpsc::Receiver<Event>,
    /// Latest screen frame per device.
    pub frames: FrameStore,
    flows: proxy::Shown,
    proxy_ports: aemu_proxy::BoundPorts,
    intercept: Arc<aemu_proxy::InterceptHub>,
    hsts: aemu_proxy::HstsSwitches,
    searches: Arc<flowsearch::Searches>,
    findings: Arc<findings::Findings>,
    traffic_highlights: Arc<highlights::TrafficMatcher>,
    traces: Arc<TraceStore>,
    /// The core itself, for the few reads the UI makes directly; it never
    /// keeps the core alive.
    core: std::sync::Weak<state::Core>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl CoreHandle {
    /// The flows to show and the store's epoch: a new epoch means another
    /// store (start the view over). Pull rows with
    /// `FlowStore::summaries_since` after each `Event::FlowsChanged`.
    pub fn flows(&self) -> (Arc<FlowStore>, u64) {
        let shown = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        (Arc::clone(&shown.0), shown.1)
    }

    /// A read-only view of the loopback ports the traffic proxy holds now
    /// (listeners, standbys, inner and dial ports); it stays valid after
    /// the core has quit.
    pub fn proxy_ports(&self) -> aemu_proxy::BoundPorts {
        self.proxy_ports.clone()
    }

    /// Device `device`'s held Intercept items, oldest first, as light
    /// views (a text body only as its length; pull them after
    /// `Event::InterceptChanged`; their countdown can tick from
    /// `forwards_in`). Their heads are untrusted text.
    pub fn intercept_held(&self, device: &str) -> Vec<HeldView> {
        self.intercept.held(device)
    }

    /// Device `device`'s held item `id` with its body text (for the
    /// editor; the list from [`intercept_held`](Self::intercept_held)
    /// gives a text body only as its length); `None` once it is gone.
    pub fn intercept_held_body(&self, device: &str, id: HeldId) -> Option<HeldView> {
        self.intercept.held_body(device, id)
    }

    /// How many items device `device` holds (cheap: no text).
    pub fn intercept_held_count(&self, device: &str) -> usize {
        self.intercept.held_count(device)
    }

    /// Window `window`'s body search as it stands (after
    /// `Event::SearchProgress`), if it has one.
    pub fn flow_search(&self, window: &str) -> Option<SearchSnapshot> {
        self.searches.snapshot(window)
    }

    /// The passive findings of the store shown (after
    /// `Event::FindingsChanged`): use them only while their `epoch` is the
    /// one [`flows`](Self::flows) gives.
    pub fn findings(&self) -> Arc<FindingsSnapshot> {
        self.findings.snapshot()
    }

    /// The highlight words' matches in the store shown, per device (after
    /// `Event::HighlightsChanged`): use them only while their `epoch` is the
    /// one [`flows`](Self::flows) gives. Entries name their word by key, so
    /// a snapshot of an older generation is still right for every word
    /// whose key is in use (a colour or order change keeps them); list only
    /// those. Their snippets are untrusted text.
    pub fn traffic_highlights(&self) -> Arc<TrafficHighlights> {
        self.traffic_highlights.snapshot()
    }

    /// The Frida trace runs' recorded calls, per device (pull them after
    /// `RunUpdate::Trace` events). Their text is untrusted: plain text only.
    pub fn traces(&self) -> Arc<TraceStore> {
        Arc::clone(&self.traces)
    }

    /// Custom script run `run`'s kept output on device `device`, oldest
    /// first: at most `MAX_OUTPUT_LINES` (empty for an unknown run, or once
    /// the core is gone). Pull it after `RunUpdate::Output` events; its
    /// text is untrusted: plain text only.
    pub fn run_output(&self, device: &str, run: RunId) -> Vec<OutputLine> {
        match self.core.upgrade() {
            Some(core) => frida::run_output(&core, device, run),
            None => Vec::new(),
        }
    }

    /// `package`'s last class listing on device `device` (memory only;
    /// `None` before one completed, after the window closed or the device
    /// stopped, or once the core is gone). Pull it after
    /// `RunUpdate::Inspect(InspectUpdate::Classes)`; its names are plain.
    pub fn class_listing(&self, device: &str, package: &str) -> Option<ClassListing> {
        frida::class_listing(&self.core.upgrade()?, device, package)
    }

    /// Up to `n` of watch run `run`'s calls on device `device` from call
    /// number `from` on (`WatchMeta::first` is the oldest kept), and the
    /// run's state. Memory only: an ended run keeps them until it leaves
    /// the run list; empty after that, once its window closed, the device
    /// stopped, or the core is gone. Pull after
    /// `RunUpdate::Inspect(InspectUpdate::Watched)`. The values are the
    /// app's, shown in full and never logged, saved or exported (§8.1).
    pub fn watch_calls(
        &self,
        device: &str,
        run: RunId,
        from: u64,
        n: usize,
    ) -> (Vec<WatchCall>, WatchMeta) {
        match self.core.upgrade() {
            Some(core) => frida::watch_calls(&core, device, run, from, n),
            None => (Vec::new(), WatchMeta::default()),
        }
    }

    /// DEX dump run `run`'s list on device `device` (D6.4): path or "in
    /// memory", size, SHA-256, time, stack and where its copy stands.
    /// Memory only, with the copies on this computer: an ended run keeps
    /// them until it leaves the run list; empty after that, once its window
    /// closed, the device stopped, or the core is gone. Pull after
    /// `RunUpdate::Inspect(InspectUpdate::Dumped)`.
    pub fn dumps(&self, device: &str, run: RunId) -> Vec<DumpRow> {
        match self.core.upgrade() {
            Some(core) => frida::dumps(&core, device, run),
            None => Vec::new(),
        }
    }

    /// Memory search run `run`'s result on device `device` (D9.4): its
    /// hits, what was left out ("Partial: …") and notes. Memory only: an
    /// ended run keeps it until it leaves the run list; `None` before the
    /// search ended, after that, once its window closed, the device
    /// stopped, or the core is gone. Pull after
    /// `RunUpdate::Inspect(InspectUpdate::Memory)`. The excerpts are the
    /// app's memory: never logged, saved or exported (§8.2).
    pub fn memory_hits(&self, device: &str, run: RunId) -> Option<MemorySearch> {
        frida::memory_hits(&self.core.upgrade()?, device, run)
    }

    /// Keystore run `run`'s result on device `device` (D11.2–D11.4): its
    /// entries, a watch's key uses, what was left out ("Partial: …") and
    /// notes. Memory only: an ended run keeps it until it leaves the run
    /// list; `None` before its listing came, after that, once its window
    /// closed, the device stopped, or the core is gone. Pull after
    /// `RunUpdate::Inspect(InspectUpdate::Keystore)`. Never logged, saved,
    /// exported or answered over MCP.
    pub fn keystore(&self, device: &str, run: RunId) -> Option<KeystoreRead> {
        frida::keystore(&self.core.upgrade()?, device, run)
    }

    /// DEX dump run `run`'s counts on device `device` (refused and lost
    /// dumps make it Partial, the hooks placed).
    pub fn dump_meta(&self, device: &str, run: RunId) -> DumpMeta {
        match self.core.upgrade() {
            Some(core) => frida::dump_meta(&core, device, run),
            None => DumpMeta::default(),
        }
    }

    /// Counts what a device has that the workspace open on it doesn't
    /// hold yet, at the moment it is asked (see [`UnsavedProbe`]).
    pub fn unsaved_probe(&self) -> UnsavedProbe {
        UnsavedProbe(self.core.clone())
    }

    /// The reader of custom script runs' kept output (see [`OutputProbe`]).
    pub fn output_probe(&self) -> OutputProbe {
        OutputProbe(self.core.clone())
    }

    /// The reader of class listings and watched calls (see
    /// [`InspectProbe`]).
    pub fn inspect_probe(&self) -> InspectProbe {
        InspectProbe(self.core.clone())
    }

    /// The AI connection's read-only tools (F20) over this core, held
    /// weakly: they can read what the app holds and never send a command.
    pub fn mcp(&self) -> CoreMcp {
        CoreMcp::new(std::sync::Arc::new(CoreReader::new(self.core.clone())))
    }

    /// Whether Remove HSTS is on for device `device` now.
    pub fn removes_hsts(&self, device: &str) -> bool {
        self.hsts.contains(device)
    }

    /// Waits for the core thread to end (after `QuitReady`, or after the
    /// command sender is dropped). If the core couldn't start, an
    /// `Event::Error` says so; `Quit` is still answered with `QuitReady` when
    /// at least the core thread is running.
    pub fn join(mut self) {
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Wakes the UI after an event: with `Some(id)` for a new frame of device
/// `id` (its window can fetch it from the frame store itself), with `None`
/// for every other event. Called from the core's threads.
pub type Waker = Box<dyn Fn(Option<&str>) + Send + Sync>;

/// The component sources the app uses: Google's repository indexes, then Frida's pinned
/// device binaries (listed without any network request).
pub fn default_component_sources() -> Vec<Box<dyn ComponentSource>> {
    let mut sources = GoogleRepoSource::default_sources();
    sources.push(Box::new(FridaSource));
    sources
}

/// Starts the core with default options. `repaint` is called after every
/// event so the UI wakes up.
pub fn start(paths: AppPaths, repaint: Waker) -> CoreHandle {
    start_with(paths, repaint, CoreOptions::default())
}

/// Starts the core on its own thread with a multi-thread tokio runtime.
pub fn start_with(paths: AppPaths, repaint: Waker, opts: CoreOptions) -> CoreHandle {
    let (cmd_tx, cmd_rx) = std::sync::mpsc::channel::<Command>();
    let (ev_tx, ev_rx) = std::sync::mpsc::channel::<Event>();
    let (core, devices_rx, certs_rx, warning) =
        build_core(paths, Emitter::new(ev_tx, repaint), opts);
    let frames = core.frames.clone();
    let flows = core.proxy.shown();
    let proxy_ports = core.proxy.bound_ports();
    let intercept = core.proxy.hub();
    let hsts = core.proxy.hsts_switches();
    let searches = Arc::clone(&core.proxy.searches);
    let findings = Arc::clone(&core.proxy.findings);
    let traffic_highlights = Arc::clone(&core.proxy.highlights);
    let traces = Arc::clone(&core.traces);
    let thread_core = core.clone();
    let thread = match std::thread::Builder::new()
        .name("aemu-core".into())
        .spawn(move || run_thread(thread_core, cmd_rx, devices_rx, certs_rx, warning))
    {
        Ok(t) => Some(t),
        Err(e) => {
            // Nothing can answer commands now; the UI shows the error.
            core.error(startup_error(e.to_string()));
            None
        }
    };
    CoreHandle {
        commands: cmd_tx,
        events: ev_rx,
        frames,
        flows,
        proxy_ports,
        intercept,
        hsts,
        searches,
        findings,
        traffic_highlights,
        traces,
        core: Arc::downgrade(&core),
        thread,
    }
}

/// The core's state and the receivers of its device and certificate
/// workers, and the settings' load warning (nothing runs yet).
fn build_core(
    paths: AppPaths,
    emitter: Emitter,
    mut opts: CoreOptions,
) -> (
    Arc<Core>,
    tokio::sync::mpsc::UnboundedReceiver<state::DevMsg>,
    tokio::sync::mpsc::UnboundedReceiver<CertCommand>,
    Option<String>,
) {
    let host = Host::current();
    let (settings, warning) = Settings::load(&paths.settings_file);
    let knobs = Knobs::from_options(&mut opts);
    let keys: Arc<dyn KeyStore> = opts
        .keystore
        .take()
        .unwrap_or_else(|| Arc::new(RefusingKeyStore));
    let sources = opts
        .sources
        .take()
        .unwrap_or_else(default_component_sources);
    let manager =
        ComponentManager::new(paths.clone(), host, sources).with_channel_max(settings.channel);
    let (devices_tx, devices_rx) = tokio::sync::mpsc::unbounded_channel();
    let (certs_tx, certs_rx) = tokio::sync::mpsc::unbounded_channel();
    let proxy = proxy::Proxy::new(&paths.tmp, paths.root.join("proxy"));
    let traces = Arc::new(TraceStore::default());
    let workspaces = WorkspaceStore::new(&paths);
    let core = Arc::new(Core {
        paths,
        host,
        knobs,
        settings: Mutex::new(settings.clone()),
        settings_write: tokio::sync::Mutex::new(()),
        history_write: tokio::sync::Mutex::new(()),
        history_queue: Mutex::default(),
        adb_port_setting: settings.adb_port,
        adb_port: std::sync::atomic::AtomicU16::new(settings.adb_port),
        emitter,
        frames: FrameStore::default(),
        live: Mutex::default(),
        components: tokio::sync::RwLock::new(manager),
        installs: Mutex::default(),
        adb: tokio::sync::Mutex::new(None),
        devices_tx,
        busy: Mutex::default(),
        root_lock: tokio::sync::Mutex::new(()),
        edit_sweeps: Default::default(),
        kept_db_copies: Default::default(),
        keys,
        certs: Mutex::new(None),
        certs_tx,
        cert_ops: Mutex::default(),
        chrome_fix: chrome_fix::ChromeFixState::default(),
        clocks: timeline::ClockCache::default(),
        apk_cache: Mutex::default(),
        apk_running: apkscan::run_slots(),
        proxy,
        capture_job: Mutex::default(),
        capture_moving: capture_record::CaptureMoves::default(),
        frida: frida::Frida::default(),
        traces,
        highlights: Mutex::default(),
        #[cfg(test)]
        highlight_compile_hook: Mutex::default(),
        workspaces,
        open_workspaces: workspace::OpenWorkspaces::default(),
        workbenches: workbench::Workbenches::default(),
        routes: geo::play::Playbacks::default(),
        sweeps: sweep_activities::Sweeps::default(),
        markers: netcond::Markers::default(),
        mcp: mcp::McpConn::default(),
    });
    proxy::wire_redirects(&core);
    (core, devices_rx, certs_rx, warning)
}

/// A core for unit tests: nothing runs, no component source, a memory key
/// store; its events arrive on the receiver.
#[cfg(test)]
pub(crate) fn test_core(paths: AppPaths) -> (state::SharedCore, std::sync::mpsc::Receiver<Event>) {
    let (tx, rx) = std::sync::mpsc::channel();
    let opts = CoreOptions {
        sources: Some(Vec::new()),
        check_accel: false,
        keystore: Some(Arc::new(aemu_platform::MemoryKeyStore::default())),
        ..CoreOptions::default()
    };
    let (core, _, _, _) = build_core(paths, Emitter::new(tx, Box::new(|_| {})), opts);
    (core, rx)
}

fn startup_error(details: String) -> UserError {
    uerr(
        "The app couldn't start its background service",
        "Restart the app.",
        details,
    )
}

type SharedCommands = Arc<Mutex<std::sync::mpsc::Receiver<Command>>>;

/// After a startup failure: report it, then only answer `Quit`.
fn fail_and_answer_quit(core: &Core, commands: &SharedCommands, details: String) {
    core.error(startup_error(details));
    let rx = commands.lock().unwrap_or_else(|e| e.into_inner());
    while let Ok(cmd) = rx.recv() {
        if matches!(cmd, Command::Quit) {
            core.emit(Event::QuitReady);
            return;
        }
    }
}

fn run_thread(
    core: Arc<Core>,
    commands: std::sync::mpsc::Receiver<Command>,
    devices_rx: tokio::sync::mpsc::UnboundedReceiver<state::DevMsg>,
    certs_rx: tokio::sync::mpsc::UnboundedReceiver<CertCommand>,
    settings_warning: Option<String>,
) {
    let commands: SharedCommands = Arc::new(Mutex::new(commands));
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("aemu-core-rt")
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return fail_and_answer_quit(&core, &commands, e.to_string()),
    };
    // Forward the UI's blocking channel into the runtime. A plain thread, so
    // a UI that keeps its sender open never blocks runtime shutdown.
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let shared = commands.clone();
    let forwarder = std::thread::Builder::new()
        .name("aemu-core-commands".into())
        .spawn(move || {
            let commands = shared.lock().unwrap_or_else(|e| e.into_inner());
            while let Ok(cmd) = commands.recv() {
                if tx.send(cmd).is_err() {
                    break;
                }
            }
        });
    if let Err(e) = forwarder {
        return fail_and_answer_quit(&core, &commands, e.to_string());
    }
    rt.block_on(run(core, rx, devices_rx, certs_rx, settings_warning));
    // Don't hang on a stuck task at quit.
    rt.shutdown_timeout(Duration::from_secs(5));
}

async fn run(
    core: Arc<Core>,
    mut rx: tokio::sync::mpsc::UnboundedReceiver<Command>,
    devices_rx: tokio::sync::mpsc::UnboundedReceiver<state::DevMsg>,
    certs_rx: tokio::sync::mpsc::UnboundedReceiver<CertCommand>,
    settings_warning: Option<String>,
) {
    tokio::spawn(state::devices_worker(core.clone(), devices_rx));
    tokio::spawn(certs::worker(core.clone(), certs_rx));
    tokio::spawn(proxy::flows_worker(core.clone()));
    tokio::spawn(proxy::accept_worker(core.clone()));
    tokio::spawn(intercept::changes_worker(core.clone()));
    {
        let weak = Arc::downgrade(&core);
        let emit: findings::FindingsEmit = Arc::new(move || {
            if let Some(core) = weak.upgrade() {
                core.emit(Event::FindingsChanged);
            }
        });
        core.proxy.findings.start(core.proxy.shown(), emit);
    }
    highlights::start_traffic(&core);
    if let Err(e) = core.paths.ensure_dirs() {
        core.error(uerr(
            "Couldn't create the app's data folder",
            "Check that your user folder is writable.",
            format!("{}: {e}", core.paths.root.display()),
        ));
    }
    if let Some(w) = settings_warning {
        core.error(uerr(
            "Some settings couldn't be used",
            "Default values are used for them.",
            w,
        ));
    }
    core.emit(Event::Settings {
        settings: core.settings(),
        restart_required: false,
    });
    // The AI connection is off at every start (D20.2).
    mcp::emit_initial(&core);
    highlights::publish_initial(&core).await;
    // The upstream (its CA file read off the runtime) before any listener.
    proxy::apply_upstream(&core).await;
    supervisor::rediscover(&core).await;
    core.emit_devices();
    components::emit_view(&core).await;
    tokio::spawn(components::check_accel(core.clone(), false));
    // Temporary pull folders left by an app that was killed during a pull.
    if let Ok(exports) = media::exports_dir(&core) {
        tokio::task::spawn_blocking(move || {
            sweep::sweep_stale(&exports, &[tools::PULL_TEMP], tools::STALE_PULL_AGE);
        });
    }
    // Database copies, flow and loaded-session spill folders left by an app that ended
    // without removing them (this run's folder is new).
    let tmp = tools::copies_dir(&core.paths.root);
    tokio::task::spawn_blocking(move || {
        sweep::sweep_stale(&tmp, &sweep::swept_prefixes(), tools::STALE_DB_AGE);
    });
    // Half-made and half-deleted workspace folders, old temporary files
    // in workspaces and parts whose file is missing, then the list.
    {
        let c = core.clone();
        tokio::spawn(async move {
            let c2 = c.clone();
            let _ = tokio::task::spawn_blocking(move || {
                sweep::sweep_workspaces(&c2.paths);
                c2.workspaces.drop_missing_parts();
                // Only our own `.tmp` leftovers: patched APKs are never
                // cleaned automatically (M7 D19.1).
                sweep::sweep_patched(&c2.paths);
            })
            .await;
            workspace::emit_list(&c).await;
        });
    }

    loop {
        match rx.recv().await {
            Some(Command::Quit) => {
                shutdown(&core).await;
                core.flush_devices().await;
                // An adb client that ignored its hangup still gets its kill.
                let _ = tokio::task::spawn_blocking(|| {
                    aemu_adb::wait_for_reapers(Duration::from_millis(2500));
                })
                .await;
                core.emit(Event::QuitReady);
                return;
            }
            Some(cmd) => commands::handle(&core, cmd),
            // The UI is gone without a Quit: follow the setting.
            None => {
                shutdown(&core).await;
                return;
            }
        }
    }
}

/// Quit's steps (a Quit, or the UI gone without one).
pub(crate) async fn shutdown(core: &state::SharedCore) {
    // The AI connection stops listening first: no answer reads what the
    // steps below take away (it is stopped again, harmlessly, in
    // `supervisor::quit`).
    mcp::quit(core).await;
    // A reopen still running does nothing more.
    workspace::quit(core);
    // Workbench folders go with their windows.
    workbench::quit(core).await;
    // Devices are switched off the proxy, and their Frida servers stopped,
    // before they stop (each within 3 s). A route playing stops sending.
    geo::play::quit(core);
    sweep_activities::quit(core);
    tokio::join!(proxy::quit(core), frida::quit(core));
    supervisor::quit(core, core.settings().stop_devices_on_quit).await;
    proxy::shutdown_store(core).await;
}

#[cfg(test)]
mod tests {
    /// aemu-sqlite and aemu-proxy (Copy as cURL) keep their own copies of
    /// the invisible-character rule (they don't depend on aemu-adb): all
    /// must take the same characters.
    #[test]
    fn device_and_database_text_drop_the_same_invisible_characters() {
        for c in (0..=0x10ffff_u32).filter_map(char::from_u32) {
            let device = aemu_adb::is_invisible_format(c);
            assert_eq!(
                device,
                aemu_sqlite::is_invisible_format(c),
                "U+{:04X}",
                c as u32
            );
            assert_eq!(
                device,
                aemu_proxy::is_invisible_format(c),
                "U+{:04X}",
                c as u32
            );
        }
    }
}
