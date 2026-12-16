# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A self-contained Rust desktop app (macOS Apple Silicon + Windows x64) that runs **Google's official
Android Emulator** with a minimal UI (device screen + small right-hand toolbar) and a security
toolbox for developers and security researchers. The approved design is
`docs/superpowers/specs/2026-12-14-androidemulator-design.md`; read it before planning any work.
The research behind it is in `reports/Android emulator wrapper research.md` (local, gitignored).

Status: milestone M2b (researcher tools, version 0.3.0) is implemented on branch
`m2b-researcher-tools` (on top of M2, developer tools, 0.2.0, branch `m2-developer-tools`) and was
reviewed per task; the live run of M2 and M2b on macOS (Research and Play Store devices, panels,
new screenshots) is still pending. Not pushed or merged yet. Milestone M1 (emulator manager) is merged and passed
a live end-to-end run on macOS 2026-12-15 (emulator 37.3.10, Android 16 Research image: boot
~40 s, stream, touch, rotate, keys, snapshots, screenshot, recording, stop, quit; gRPC/console/adb
on loopback only; `~/.android` untouched). Windows is untested. Automating the egui UI with macOS
accessibility needs the app frontmost and CGEvent mouse-move + click.

**Open release blockers:** (1) third-party license notices (egui fonts OFL-1.1/Ubuntu-font-1.0 and all
crate licenses, now also `egui_extras`, `rusqlite` with bundled SQLite (public domain), `regex`,
`flate2`, `quick-xml`, `rcgen`, `x509-parser`, `md-5`, `time`, `aws-lc-rs`, `image` (MIT/Apache-2.0),
`zune-jpeg` and `zune-core` (MIT/Apache-2.0/Zlib)) must ship with any distributed binary. Generate a notices file and link it from
About before the first release. (2) Windows is untested.

## Decisions (don't reopen without the owner)

- Wrap Google's official emulator (QEMU-based) + adb + emulator gRPC/console. No own virtualization.
- **No Java:** `sdkmanager`/`avdmanager` jobs are reimplemented in Rust (parse Google's repository
  XML, download, verify, write AVD `.ini` files). Google's binaries are **downloaded at runtime,
  never bundled** (SDK license §3.4); the user clicks to accept each license; license hashes are
  computed from the XML, never hard-coded.
- **Own SDK only** in the app's data folder; never read or write an existing Android SDK.
- Wizard offers two device kinds: **Play Store** (google_apis_playstore, no root) and **Research**
  (google_apis, rootable). Unsupported features are disabled with a reason.
- **egui/eframe** UI; emulator runs with `-qt-hide-window -grpc-use-token -no-metrics
  -crash-report-mode never` (no telemetry), frames via gRPC
  `streamScreenshot` at display size. Several devices at once, one window each.
- **Private adb server** (own port, own `ANDROID_USER_HOME`) plus a "Use with my tools" handoff.
- M1 shells out to the downloaded `adb` binary on the private port (`-P <port>`) instead of using the
  `adb_client` crate. M2 keeps the adb CLI: logcat and the adb tab are streamed from `adb` child
  processes (`aemu-adb` `stream.rs`), and the Shell tab runs `adb shell -t -t` under a local PTY
  (`aemu-adb` `pty.rs`, `portable-pty`; adb only forwards a window size from a real tty) into a
  `vt100` screen in the app (`panels/terminal.rs`); no `adb_client` crate.
- Secret rules live once in `aemu-core` `secrets.rs` (host regexes and the matching device `grep -E`
  rules; matches are ranges, never text); command history (`history.rs`) is written only under one
  strict fail-closed rule; app backups go through our own parser (`backup_format.rs`, never
  `adb backup`, no restore); the clipboard uses the emulator's gRPC only.
- SQLite via rusqlite bundled, only in aemu-sqlite, read-only on a pulled copy (authorizer, time
  limit, row and cell caps; the app reaches it only through aemu-core re-exports).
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

Prefix with `PATH="/opt/homebrew/opt/rustup/bin:/opt/homebrew/bin:$PATH"` (Homebrew rustup; `cargo deny` is a Homebrew install).

```sh
cargo run -p aemu-app            # run the app (AEMU_DATA_DIR=<dir> uses another data folder)
cargo test --workspace           # tests
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
cargo deny check                 # licenses and advisories
cargo install cargo-packager --locked                              # once
cd crates/aemu-app && cargo packager --release --formats app,dmg   # macOS bundle -> target/packager
```

Tests needing a real emulator are `#[ignore]`d; run them with `cargo test -- --ignored`.
The release workflow (`.github/workflows/release.yml`, manual) builds unsigned or signed installers
and uploads them as artifacts; it never publishes a release.

## Layout

```
crates/aemu-platform  paths (AppPaths, AEMU_DATA_DIR), acceleration checks, process helpers, app version
crates/aemu-sdk       component manager: repository XML, licenses, download, verify, install/update
crates/aemu-avd       device profiles, AVD .ini files, snapshots, clone/delete; per-device `aemu.toml` (`update_meta`: `ca_installed` the user's CA choice, `chrome_fix`)
crates/aemu-emulator  launch, lifecycle, discovery files, gRPC client (tonic), logs; feature `test-fakes`
crates/aemu-adb       private adb server (CLI wrapper around the downloaded adb), shell PTY session (`pty.rs`), install, logcat/adb streams, packages, processes, files; `tests/live_adb.rs` (ignored live check)
crates/aemu-core      orchestration API the UI calls (commands + events), settings, media files; `logquery` (Logcat query language), `logevents` (process and crash markers), `secrets` (shared secret rules), `history` (command history store), `backup_format` (backup header and inflation), `chrome_fix` (Chrome's command line without Vulkan on Research devices, after each boot); `certs` installs the CA again after boot only where `ca_installed`; `tools/` (apps, `backup`, logcat, processes, files, `dbcopy` private database copies, `search`, `access`, `clipboard`, shell, adb tab: `adbline` checks the typed line, `adbcmd` runs it), `sqlite` re-exports for the UI
crates/aemu-sqlite    read-only, capped SQLite access to a pulled database copy (`Database`, `DbWorker` thread, CSV export)
crates/aemu-certs     certificate identities (M3a): `CertStore` (create, rename, rotate, revoke, remove, `issuer`), CA generation with `rcgen`, keys only in the `KeyStore` (`put_new`), `subject_hash_old`
crates/aemu-capture   pcap and pcapng summaries (M3a): conversations and DNS queries (`summarize`, `parse_packet`, `parse_dns`); hostile input, capped, no indexing (`clippy::indexing_slicing` denied)
crates/aemu-testkit   dev-only fake emulator/adb helpers for tests (never shipped)
crates/aemu-app       egui UI (first run, library, wizard, device window, toolbar, shortcuts, dialogs, `panels/` developer and researcher tabs (app detail, logcat and `logquery_bar.rs`, processes, files, `viewer.rs`, `find.rs`, `database.rs` the SQLite browser, shell and terminal, adb, `clipboard.rs`, traffic with `traffic_filters.rs` (the Filters panel's query edits) and `highlight.rs` (body syntax colours)), `pickers.rs` file dialogs)
proto/                emulator_controller.proto (Apache-2.0, vendored with its license)
docs/superpowers/     design specs and implementation plans
```

M3a adds `aemu-proxy` and `aemu-capture` next to `aemu-certs` (design §7). In M1 adb is a plain
CLI wrapper around Google's `adb` binary (no `adb_client` crate).

## Working agreements

- This repo follows the app standards in `~/Desktop/code/tools/standards/STANDARDS.md` (rule IDs,
  severities). `claude-check --repo .` checks it; decisions and reasoned waivers go in `.claude-standards`.
- Plan before building; implement in small, tested steps (failing test first).
- Never commit secrets. `.env` files are gitignored; commit only `.env.example` with placeholders.
- **Private keys** never in logs, settings, exports or crash reports: use redacting newtypes, and
  `tracing` with a redaction layer. Secrets are kept out by the redacting types (`Secret`,
  `DiscoveryInfo`'s `Debug`) first; the app logs to `<data>/logs/app.log` (aemu-app `logging.rs`, INFO
  for our crates, WARN for dependencies) through `RedactingMakeWriter` (`logging/redact.rs`), which buffers each whole event
  (1 MiB cap), runs `aemu_core::redact_secrets` on it (every `SECRET_RULES` match, no scan window,
  plus the host-only PEM private-key block rule, which stays out of `SECRET_RULES`), then cuts the
  redacted text to 64 KiB (`…[cut]`) and only then takes the file lock (`Locked`, poison-tolerant).
  Redaction is pattern-based: key types must never derive `Debug` over raw key bytes. Emulator log
  files are not redacted. A new crate that logs goes into `OWN_CRATES`.
- **Untrusted data** (device output, APK contents, network bodies, repository XML, downloads) is
  shown as plain text only, size-limited, never rendered as HTML or executed. Zip paths are checked
  for traversal; downloads are checksum-verified before unpacking.
- Local services (proxy, gRPC, adb) bind to `127.0.0.1` only; gRPC always authenticated.
- No third-party network requests other than Google's SDK host (and Frida releases from M4); no telemetry.
- Run `/security-review` on changes to certificates, proxy, downloads or parsers.
- Keep CI (`.github/workflows/ci.yml`) green; record user-visible changes under "Unreleased" in
  `CHANGELOG.md`.
- Version 0.3.0 (in `VERSION`). Show it in the app (library footer and About window, read from that
  file). Bump it on every push that changes the app (patch: fixes, minor: features, major: breaking
  changes), and in the same commit move "Unreleased" under the new version and update the README's
  version and "What's new". Also keep `version` in `[package.metadata.packager]` of
  `crates/aemu-app/Cargo.toml` equal to `VERSION`.
- The README stays detailed: what it is, installation, configuration and settings, how-tos, and
  screenshots in a grid with a caption under each.
- There is no GitHub remote yet. Don't push or create repos unless asked.
