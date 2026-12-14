//! Emulator launch options, environment, port picking, discovery files and
//! process supervision.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod discovery;
pub mod launch;
pub mod ports;
pub mod process;

pub use discovery::{DiscoveryInfo, discovery_dirs, parse_discovery, pid_alive, scan_running};
pub use launch::{LaunchOptions, emulator_env};
pub use ports::pick_ports;
pub use process::{EmuError, EmulatorProcess, RunState};
