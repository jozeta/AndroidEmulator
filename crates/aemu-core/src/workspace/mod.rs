//! Assessment workspaces: one folder per assessment holding a device's
//! manifest, its traffic, captures, scripts and notes, and a bundle form to
//! move one between machines. This module is the data model; the store and
//! the commands build on it.

mod model;

pub use model::*;
