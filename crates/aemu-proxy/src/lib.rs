//! The traffic proxy: a loopback MITM engine (one listener per device) and
//! the flow model with its bounded store.
//!
//! All traffic content (URLs, headers, bodies) is untrusted. The store keeps
//! it within fixed caps (flows, memory, disk per body, headers, URL length),
//! spills large bodies to owner-only files written off the async path, and
//! never puts header values or body bytes into `Debug` output or logs. The
//! engine forwards bodies unchanged (a compressed body stays compressed)
//! unless the owner edited one at an Intercept breakpoint or an enabled rule
//! changed it; then the flow stores the version sent on (the wire version)
//! and keeps the original. It stores the raw bytes and logs hosts and
//! statuses only. Recorded flows go
//! out as HAR or a cURL command, with credentials masked on request, and
//! are saved and loaded as session files (a loaded file is hostile input:
//! read by exact entry names, capped, into a read-only store). WebSockets
//! are relayed by the proxy itself (see `ws`): connected to checked
//! addresses, their messages recorded within per-flow caps. A redirected
//! app (M7 F21) reaches its uid's own pair of transparent listeners (see
//! `transparent`), whose flows name the app with certainty.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod body;
mod ca;
mod check;
mod collect;
mod credentials;
mod curl;
mod dest;
mod dial;
mod engine;
mod flow;
mod handler;
mod har;
mod intercept;
mod raw;
mod rules;
mod sender;
mod session;
mod sni;
mod spill;
mod store;
mod tee;
mod transparent;
mod upstream;
mod ws;

pub use body::BodySink;
pub use check::CHECK_HOST;
pub use credentials::{
    CredentialMode, REDACTED, has_credentials, is_credential_header, is_one_url, is_password_param,
    is_token_param, redacted_form_body, redacted_header_value, redacted_path, redacted_path_with,
    redacted_url, strip_user_info,
};
pub use curl::{MAX_CURL_BODY, is_invisible_format, shell_quote, to_curl, to_curl_checked};
pub use engine::{
    AcceptEvent, BlindSince, BoundPorts, HstsSwitches, ProxyEngine, ProxyError, Standby,
};
pub use flow::{
    AppSource, BodyForm, BodyInfo, EditMark, FlowDetail, FlowId, FlowState, FlowSummary, Header,
    HoldOutcome, NewFlow, Origin, Original, Protocol, Pull, Side, StoreLimits, Transport,
};
pub use handler::{REMOVE_HSTS_RULE, RULES_TIMED_OUT, tls_rejected_label};
pub use har::{
    CredentialCheck, ExportError, MAX_HAR_BYTES, flow_credential_check, flow_has_credentials,
    flows_credential_check, flows_have_credentials, write_har, write_har_checked,
};
pub use intercept::{
    DEFAULT_AUTO_FORWARD, DecideError, HeldBody, HeldId, HeldKind, HeldView, InterceptConfig,
    InterceptHub, MAX_AUTO_FORWARD, MAX_BUFFERED_PER_DEVICE, MAX_HELD, MIN_AUTO_FORWARD,
    PauseFacts, PauseWhen, Verdict,
};
pub use raw::{
    EditError, HOP_BY_HOP, MAX_EDIT_BODY, MAX_EDIT_HEAD, MAX_EDIT_HEADERS, MAX_TARGET, RequestHead,
    ResponseHead, canonical_reason, editable_text, fix_framing, fix_request_framing,
    parse_request_head, parse_response_head, render_request_head, render_response_head,
    validate_headers,
};
pub use rules::{
    BODY_RULES_SKIPPED_BR, BODY_RULES_SKIPPED_BROKEN, BODY_RULES_SKIPPED_BUFFER,
    BODY_RULES_SKIPPED_ENCODING, BODY_RULES_SKIPPED_LARGE, BODY_RULES_SKIPPED_SLOW,
    BODY_RULES_SKIPPED_SLOW_UNSIZED, BODY_RULES_SKIPPED_STREAMING,
    BODY_RULES_SKIPPED_STREAMING_REQUEST, BODY_RULES_SKIPPED_ZSTD, BodySkip, EditableMessage,
    MAX_PATTERN_CHARS, MAX_REPLACEMENT_CHARS, MAX_RULE_NAME, MAX_RULE_OUTPUT, MAX_RULES, MatchMode,
    Rule, RuleError, RuleOutcome, RuleSet, RuleSide, RuleTarget, ScopeFn, presets, rule_body,
};
pub use sender::{
    DEFAULT_SEND_TIMEOUT, MAX_SEND_BODY, MAX_SEND_TIMEOUT, MAX_SENDS_IN_FLIGHT, SendError,
    SendRequest, SendResult, SendTarget,
};
pub use session::{
    Attachment, FlowRecord, LoadReport, MAX_ATTACHMENT_BYTES, MAX_ATTACHMENT_LINE,
    MAX_ATTACHMENT_META, MAX_ATTACHMENTS, MAX_ATTACHMENTS_TOTAL, MAX_SESSION_FILE, SESSION_FORMAT,
    SESSION_VERSION, SessionError, check_zip_end_records, is_attachment_name, load_session,
    save_session, save_session_with,
};
pub use sni::{HeadParse, HelloParse, MAX_HEAD, MAX_HELLO, client_hello_sni, request_host};
pub use store::{FlowStore, StoreError};
pub use tee::tee_body;
pub use transparent::{NO_SNI_ROW, PeerCheck, TransparentPair, redirect_label};
pub use upstream::{MAX_ROOTS_PEM, UpstreamConfig, check_roots_pem};
pub use ws::{
    MAX_WS_KEPT, MAX_WS_MESSAGE_KEPT, MAX_WS_MESSAGES, WS_MAX_MESSAGE, WsDir, WsKind, WsMessage,
    WsPage,
};
