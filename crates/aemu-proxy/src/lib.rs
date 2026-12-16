//! The traffic proxy: a loopback MITM engine (one listener per device) and
//! the flow model with its bounded store.
//!
//! All traffic content (URLs, headers, bodies) is untrusted. The store keeps
//! it within fixed caps (flows, memory, disk per body, headers, URL length),
//! spills large bodies to owner-only files written off the async path, and
//! never puts header values or body bytes into `Debug` output or logs. The
//! engine forwards bodies unchanged (a compressed body stays compressed) and
//! stores the raw bytes; it logs hosts and statuses only.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod body;
mod ca;
mod check;
mod dest;
mod dial;
mod engine;
mod flow;
mod handler;
mod spill;
mod store;
mod tee;
mod upstream;

pub use body::BodySink;
pub use check::CHECK_HOST;
pub use engine::{AcceptEvent, BlindSince, BoundPorts, ProxyEngine, ProxyError, Standby};
pub use flow::{
    BodyForm, BodyInfo, FlowDetail, FlowId, FlowState, FlowSummary, Header, NewFlow, Protocol,
    Pull, Side, StoreLimits, Transport,
};
pub use handler::tls_rejected_label;
pub use store::{FlowStore, StoreError};
pub use tee::tee_body;
pub use upstream::{MAX_ROOTS_PEM, UpstreamConfig, check_roots_pem};
