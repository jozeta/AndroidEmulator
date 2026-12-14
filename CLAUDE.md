# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A self-contained Rust desktop app (macOS Apple Silicon + Windows x64) that runs **Google's official
Android Emulator** with a minimal UI (device screen + small right-hand toolbar) and a security
toolbox for developers and security researchers. The approved design is
`docs/superpowers/specs/2026-12-14-androidemulator-design.md`; read it before planning any work.
The research behind it is in `reports/Android emulator wrapper research.md` (local, gitignored).

Status: design approved 2026-12-14; implementation of milestone M1 not started yet.

## Decisions (don't reopen without the owner)

- Wrap Google's official emulator (QEMU-based) + adb + emulator gRPC/console. No own virtualization.
- **No Java:** `sdkmanager`/`avdmanager` jobs are reimplemented in Rust (parse Google's repository
  XML, download, verify, write AVD `.ini` files). Google's binaries are **downloaded at runtime,
  never bundled** (SDK license §3.4); the user clicks to accept each license; license hashes are
  computed from the XML, never hard-coded.
- **Own SDK only** in the app's data folder; never read or write an existing Android SDK.
- Wizard offers two device kinds: **Play Store** (google_apis_playstore, no root) and **Research**
  (google_apis, rootable). Unsupported features are disabled with a reason.
- **egui/eframe** UI; emulator runs with `-qt-hide-window -grpc-use-token`, frames via gRPC
  `streamScreenshot` at display size. Several devices at once, one window each.
- **Private adb server** (own port, own `ANDROID_USER_HOME`) plus a "Use with my tools" handoff.
- M1 shells out to the downloaded `adb` binary on the private port (`-P <port>`) instead of using the
  `adb_client` crate (revisit for M2 logcat streaming).
- Public open source (MIT) eventually; legal read of SDK license §3.1 before the first public release.
- Signing/notarization set up in M1; CA private keys in the OS keystore.
- Milestones: M1 emulator manager · M2 developer tools · M3a traffic + certificates (= v1.0) ·
  M3b traffic power tools (1.1) · M4 app analysis + Frida (1.2) · M5 assessment workspace (1.3).

## Principles (owner's, binding)

Minimalist, clean UI · simple everyday workflows · advanced features in expandable panels ·
native-feeling · modular, clearly separated components · cross-platform without duplicated business
logic (platform code only in `aemu-platform`) · reliable emulator lifecycle · security-first · no
unnecessary dependencies · professional quality.

## Commands

Not yet: the Cargo workspace is created in the first M1 task. Planned:

```sh
cargo run -p aemu-app            # run the app
cargo test --workspace           # tests
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
cargo deny check                 # licenses and advisories
```

Tests needing a real emulator are `#[ignore]`d; run them with `cargo test -- --ignored`.

## Layout

Planned (design §7):

```
crates/aemu-platform  paths, acceleration checks, OS keystore, process helpers (macOS/Windows)
crates/aemu-sdk       component manager: repository XML, licenses, download, verify, install/update
crates/aemu-avd       device profiles, AVD .ini files, snapshots, clone/delete
crates/aemu-emulator  launch, lifecycle, discovery files, gRPC client (tonic), console
crates/aemu-adb       private adb server, shell, install, logcat, files, root
crates/aemu-certs     CA identities, keystore, device injection, status
crates/aemu-proxy     MITM proxy, flow model and store, HAR/cURL export
crates/aemu-capture   pcap reading, TCP/UDP/DNS summaries
crates/aemu-core      orchestration API the UI calls (commands + events over channels)
crates/aemu-app       egui UI
crates/aemu-testkit   test fakes (fake emulator/adb scripts, fake gRPC server); dev-dependency only
proto/                emulator_controller.proto (Apache-2.0, vendored with its license)
docs/superpowers/     design specs and implementation plans
```

## Working agreements

- This repo follows the app standards in `~/Desktop/code/tools/standards/STANDARDS.md` (rule IDs,
  severities). `claude-check --repo .` checks it; decisions and reasoned waivers go in `.claude-standards`.
- Plan before building; implement in small, tested steps (failing test first).
- Never commit secrets. `.env` files are gitignored; commit only `.env.example` with placeholders.
- **Private keys** never in logs, settings, exports or crash reports: use redacting newtypes, and
  `tracing` with a redaction layer.
- **Untrusted data** (device output, APK contents, network bodies, repository XML, downloads) is
  shown as plain text only, size-limited, never rendered as HTML or executed. Zip paths are checked
  for traversal; downloads are checksum-verified before unpacking.
- Local services (proxy, gRPC, adb) bind to `127.0.0.1` only; gRPC always authenticated.
- No third-party network requests other than Google's SDK host (and Frida releases from M4); no telemetry.
- Run `/security-review` on changes to certificates, proxy, downloads or parsers.
- Keep CI (`.github/workflows/ci.yml`) green; record user-visible changes under "Unreleased" in
  `CHANGELOG.md`.
- Version 0.1.0 (in `VERSION`). Show it in the app (library footer and About window, read from that
  file). Bump it on every push that changes the app (patch: fixes, minor: features, major: breaking
  changes), and in the same commit move "Unreleased" under the new version and update the README's
  version and "What's new".
- The README stays detailed: what it is, installation, configuration and settings, how-tos, and
  screenshots in a grid with a caption under each.
- There is no GitHub remote yet. Don't push or create repos unless asked.
