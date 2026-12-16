//! The traffic proxy's data side: the flow model and a bounded flow store.
//!
//! All traffic content (URLs, headers, bodies) is untrusted. The store keeps
//! it within fixed caps (flows, memory, disk per body, headers, URL length),
//! spills large bodies to owner-only files written off the async path, and
//! never puts header values or body bytes into `Debug` output or logs.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod body;
mod flow;
mod spill;
mod store;

pub use body::BodySink;
pub use flow::{
    BodyForm, BodyInfo, FlowDetail, FlowId, FlowState, FlowSummary, Header, NewFlow, Protocol,
    Pull, Side, StoreLimits, Transport,
};
pub use store::{FlowStore, StoreError};
