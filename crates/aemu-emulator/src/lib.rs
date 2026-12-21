//! Emulator launch options, environment, port picking, discovery files and
//! process supervision.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod console;
pub mod discovery;
pub mod grpc;
pub mod input;
pub mod launch;
pub mod log;
pub mod netcmd;
pub mod ports;
pub mod process;
pub mod secret;
pub mod sim;

/// Generated protobuf and gRPC types (client; plus server with the `test-fakes` feature).
#[doc(hidden)]
#[allow(clippy::all, clippy::pedantic, clippy::nursery, missing_docs)]
#[allow(non_camel_case_types)]
pub mod pb {
    // The generated code refers to `emulator_snapshot` relative to the package
    // path, so the module tree mirrors the proto packages.
    pub mod android {
        pub mod emulation {
            pub mod control {
                tonic::include_proto!("android.emulation.control");
            }
        }
    }
    pub mod emulator_snapshot {
        tonic::include_proto!("emulator_snapshot");
    }
    pub use android::emulation::control::*;
}

pub use console::{ConsoleClient, ConsoleCommand, bare_name_required, console_token_path};
pub use grpc::{EmulatorClient, Frame, MAX_CLIPBOARD_GET, MAX_CLIPBOARD_SET};
pub use input::{KeyPress, Orientation, map_view_to_device};
pub use netcmd::{DelayPreset, GsmState, NetDelay, NetSpeed, SpeedPreset};
pub use secret::Secret;
pub use sim::{
    BatteryHealth, BatteryState, BatteryStatus, Charger, GpsFix, PhoneOp, PhoneResult, Posture,
    SensorTarget,
};

pub use discovery::{DiscoveryInfo, discovery_dirs, parse_discovery, pid_alive, scan_running};
pub use launch::{LaunchOptions, emulator_env};
pub use ports::{CONSOLE_PORT_RANGE, GRPC_PORT_RANGE, pick_ports, ports_free};
pub use process::{EmuError, EmulatorProcess, RunState};
