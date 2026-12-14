//! Generates the gRPC client code from the vendored emulator protos in `proto/`;
//! the server half only with the `test-fakes` feature (test fakes in aemu-testkit).

use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let proto_dir = manifest.join("../../proto");
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    let include = protoc_bin_vendored::include_path()?;

    // `snapshot.proto` is only imported by `snapshot_service.proto`, but it must
    // be a real proto file: fail early with a clear message if it is not.
    let snapshot = std::fs::read_to_string(proto_dir.join("snapshot.proto")).map_err(|e| {
        format!("proto/snapshot.proto is missing or unreadable ({e}); vendor the real file")
    })?;
    if !snapshot.contains("syntax") {
        return Err(
            "proto/snapshot.proto has no `syntax` line (a link placeholder?); \
                    vendor the real file"
                .into(),
        );
    }
    let includes = vec![proto_dir.clone(), include];

    let files = ["emulator_controller.proto", "snapshot_service.proto"];
    let paths: Vec<PathBuf> = files.iter().map(|f| proto_dir.join(f)).collect();
    for f in files.iter().chain(&["snapshot.proto"]) {
        println!("cargo:rerun-if-changed={}", proto_dir.join(f).display());
    }
    println!("cargo:rerun-if-changed=build.rs");

    // The server half is only used by the in-process fake emulator in tests,
    // so release builds stay client-only.
    let build_server = std::env::var_os("CARGO_FEATURE_TEST_FAKES").is_some();
    let mut config = tonic_prost_build::Config::new();
    config.protoc_executable(protoc);
    tonic_prost_build::configure()
        .build_client(true)
        .build_server(build_server)
        .compile_with_config(config, &paths, &includes)?;
    Ok(())
}
