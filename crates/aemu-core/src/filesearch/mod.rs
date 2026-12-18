//! Search in files: a device folder streamed as `tar` is scanned on the host
//! for text, a regex or bytes, in several encodings, without unpacking it.
//!
//! The stream is hostile input: every header field is untrusted, sizes are
//! charged to a byte budget before anything is read, names are shown plain,
//! and the work is bounded by counters (bytes, entries, files, matches),
//! never the clock. File contents, excerpts and patterns stay out of
//! `tracing`, and the `Debug` of the types that carry them shows lengths.
#![deny(clippy::indexing_slicing)]

mod engine;
mod glob;
pub(crate) mod tarwalk;

pub(crate) use engine::STOP_CUT;
pub use engine::{
    DEFAULT_ENCODINGS, FileMatch, FileSearchSpec, MAX_SEARCH_DEPTH, SKIP_CEILING, SearchEncoding,
    SearchKind, SearchLimits, SearchStats, scan_tar,
};
pub use glob::{MAX_GLOB_CHARS, MAX_GLOBS};
