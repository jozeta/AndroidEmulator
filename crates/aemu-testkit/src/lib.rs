//! Test fakes shared by the crates' tests: an in-process fake emulator gRPC
//! server and writers for fake `emulator` and `adb` executables. Used only as a
//! dev-dependency; nothing here ships in the app.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod fake_console;
pub mod fake_grpc;
pub mod fixtures;
pub mod scripts;
