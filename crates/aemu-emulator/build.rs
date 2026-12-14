//! Generates the gRPC client (and, for tests, server) code from the vendored
//! emulator protos in `proto/`.

use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let proto_dir = manifest.join("../../proto");
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    // SAFETY: the build script is single-threaded when it sets this.
    unsafe { std::env::set_var("PROTOC", protoc) };
    let include = protoc_bin_vendored::include_path()?;

    // `snapshot.proto` is imported by `snapshot_service.proto` and not compiled
    // on its own. The vendored copy is currently a one-line link target instead
    // of the real file; until it is replaced, a stub with the one message the
    // service refers to (`Snapshot`, whose fields we never read) is used.
    let out_dir = PathBuf::from(std::env::var("OUT_DIR")?);
    let mut includes = Vec::new();
    let vendored = std::fs::read_to_string(proto_dir.join("snapshot.proto")).unwrap_or_default();
    if !vendored.contains("syntax") {
        let stub_dir = out_dir.join("proto-stub");
        std::fs::create_dir_all(&stub_dir)?;
        std::fs::write(
            stub_dir.join("snapshot.proto"),
            "syntax = \"proto3\";\npackage emulator_snapshot;\nmessage Snapshot {}\n",
        )?;
        includes.push(stub_dir);
    }
    includes.push(proto_dir.clone());
    includes.push(include);

    let files = ["emulator_controller.proto", "snapshot_service.proto"];
    let paths: Vec<PathBuf> = files.iter().map(|f| proto_dir.join(f)).collect();
    for f in files.iter().chain(&["snapshot.proto"]) {
        println!("cargo:rerun-if-changed={}", proto_dir.join(f).display());
    }
    println!("cargo:rerun-if-changed=build.rs");

    // The server half is only used by the in-process fake emulator in tests.
    tonic_prost_build::configure()
        .build_client(true)
        .build_server(true)
        .compile_protos(&paths, &includes)?;
    Ok(())
}
