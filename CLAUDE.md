# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A self-contained Rust desktop app (macOS Apple Silicon + Windows x64) that runs **Google's official
Android Emulator** with a minimal UI (device screen + small right-hand toolbar) and a security
toolbox for developers and security researchers. The approved design is
`docs/superpowers/specs/2026-12-14-androidemulator-design.md`; read it before planning any work.
The research behind it is in `reports/Android emulator wrapper research.md` (local, gitignored).

Status: milestone M7 (research toolkit, version 1.5.0, spec
`docs/superpowers/specs/2026-12-21-m7-research-toolkit-design.md`, plan
`docs/superpowers/plans/2026-12-21-m7-research-toolkit.md`) is implemented on branch
`m7-research-toolkit`, built in 41 tasks and reviewed per task; its live run on macOS (the plan's
"Live checks the owner must do", spec §12's L1 to L21) and the screenshots of its views are pending,
and Windows is untested. It sits on top of M6 (app-testing toolkit and APK workbench, version 1.4.0, plan
`docs/superpowers/plans/2026-12-18-m6-app-testing-toolkit.md`), implemented on branch
`m6-app-testing-toolkit`, built in 22 tasks and reviewed per task. 1.4.0 also ships the file browser,
viewer and editor (spec `docs/superpowers/specs/2026-12-18-file-viewer-design.md`, plan
`docs/superpowers/plans/2026-12-18-file-viewer.md`), the SQLite editor (spec
`docs/superpowers/specs/2026-12-20-sqlite-editor-design.md`, plan
`docs/superpowers/plans/2026-12-20-sqlite-editor.md`) and the Highlights fix (only phone text is
marked). It sits on top of M5 (assessment workspace, 1.3.0, branch `m5-assessment-workspace`, with
Highlights and the owner's requests of 2026-12-17 and 2026-12-18: the Frida tab's How to use Frida
and live output through a pty, dropdowns with a text field that stay open while typing, the
Processes tab's right-click menu, Properties window and redesigned tree), M4 (app analysis and
Frida, 1.2.0, branch `m4-app-analysis-frida`), M3b (traffic power tools, 1.1.0, branch
`m3b-traffic-power-tools`), M3a (traffic and certificates, 1.0.0, branch `m3a-traffic-certs`), M2b
(researcher tools, 0.3.0, branch `m2b-researcher-tools`) and M2 (developer tools, 0.2.0, branch
`m2-developer-tools`). All of them are merged into `main` and public at
https://github.com/jozeta/AndroidEmulator since 2026-12-23. The live run on macOS of M2, M2b, M3a, M3b, M4, M5,
Highlights, the file browser and editor, the SQLite editor and M6 (Research and Play Store devices,
panels, proxy, certificate injection, captures, the M3b views, Frida, App analysis, TLS rejections,
workspaces, Files, the viewer and the Database view, scripts, bypasses, the launcher, the workbench
and the Allsafe walkthrough) is still pending, and so are the screenshots of the views added since
0.1.0 (the README shows "Screenshot pending"). The owner's live checks are at the end of
`docs/superpowers/plans/2026-12-16-m3a-traffic-certs.md` Task 18, in
`docs/superpowers/plans/2026-12-16-m3b-traffic-power-tools.md`, under "Live checks the owner must do"
in `docs/superpowers/plans/2026-12-17-m4-app-analysis-frida.md` and
`docs/superpowers/plans/2026-12-18-m6-app-testing-toolkit.md` (the Allsafe challenges, the
workbench views, a large APK, limits and exits, Play Store and shell-user checks), for M5 in
`docs/superpowers/plans/2026-12-17-m5-assessment-workspace.md`, for Highlights in
`docs/superpowers/plans/2026-12-18-highlights.md`, and for the file viewer and the SQLite editor in
their plans' known soft spots (toybox `dd`, `stat` and hashes on each image, `exec-in` on adb 37,
the edit-copy save with the app stopped). No milestone is planned after M7 yet.
Milestone M1 (emulator manager) is merged and passed
a live end-to-end run on macOS 2026-12-15 (emulator 37.3.10, Android 16 Research image: boot
~40 s, stream, touch, rotate, keys, snapshots, screenshot, recording, stop, quit; gRPC/console/adb
on loopback only; `~/.android` untouched). Windows is untested. Automating the egui UI with macOS
accessibility needs the app frontmost and CGEvent mouse-move + click.

**Release blockers:** (1) **Done (2026-12-21):** the third-party license notices are
`THIRD_PARTY_NOTICES.txt` at the repo root, generated (never hand-edited) by the ignored test
`regenerate_third_party_notices` (`crates/aemu-app/src/notices/generate.rs`; command under
Commands) from `docs/third-party-crates.txt` and each crate's package in Cargo's registry (its
license files verbatim, identical texts grouped; packages without a license file get the standard
text from `docs/licenses/` and a note naming their authors), plus the egui fonts, SQLite, the
vendored `frida-java-bridge` with the full LGPL-2.0, the AOSP permission table, the emulator protos
and notes on Google's SDK and Frida (downloaded at runtime, never bundled). The app embeds it
(`include_str!`) and shows it from About → **Third-party licenses…**; `cargo packager` puts it in
the macOS bundle's Resources and beside the Windows exe (`resources` in `aemu-app`'s
`[package.metadata.packager]`); the test `notices_name_every_listed_crate` fails when the file and
the list drift apart, and the release workflow's `notices` job fails when either is stale.
Regenerate both whenever a dependency changes. History of the list (crate list
`docs/third-party-crates.txt`, 593 crates
from `cargo tree -p aemu-app -e normal --target all`, command in its header; it includes hudsucker, tokio-tungstenite/tungstenite, moka, rcgen, time, x509-parser,
p12-keystore and its RustCrypto stack, pcap-parser with nom/circular, md-5, image/zune-jpeg,
serde_json, base64, aws-lc-rs, rusqlite, lzma-rust2; M3b added one new direct dependency, `tokio-tungstenite` (already in the list through hudsucker; the upgrade uses hyper's own, so `hyper-tungstenite` is not a dependency), and made `regex`, `futures`, `flate2` and `tokio-rustls` direct in `aemu-proxy`, all already listed: the 1.1.0 list was 584 crates; M4 added `lzma-rust2` (Apache-2.0, the only new crate): the 1.2.0 list is 585 crates; M5 added no crate: the 1.3.0 list is still 585; M6 added `iced-x86` (MIT) and `yaxpeax-arm` with `yaxpeax-arch` (0BSD) and `bitvec`, `funty`, `radium`, `tap` and `wyz` (MIT), 8 crates: the 1.4.0 list is 593; `deny.toml` allows 0BSD, which needs no attribution, but the notices list these crates too; M7 added no crate (`aemu-mcp` is ours, regenerated 2026-12-23 to confirm): the 1.5.0 list is still 593). (2) Windows is untested. (3) Legal read of SDK license §3.1 before the first public release.
(4) Legal read of shipping the vendored LGPL `frida-java-bridge` (unmodified, inside our packed
scripts) before the first public release. (5) Legal read of shipping a feature that re-signs
third-party APKs (M7 F19: smali patching, our own v2/v3 signer, install over the original after an
uninstall) before the first public release. (6) Legal read of the AI connection exposing device data
(devices, apps, logcat, traffic, findings, workbench code; read-only and redacted, as the README's
"AI connection: what it exposes" states) to third-party assistants before the first public
release. (7) Legal read of the byte patterns of compiled BoringSSL code inside Flutter's engine
(`aemu-frida` `flutter_patterns.rs`, made from a survey of public engine builds; the engine is never
downloaded or bundled) used by the Flutter TLS bypass (M7 F15, T26) before the first public
release. **Owner decision 2026-12-23:** the repo went public and 1.5.0 was released (a signed and
notarized macOS dmg built and notarized locally, no Windows installer) before the legal reads (3) to
(7) were done; they stay open and must still be done.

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
- SQLite via rusqlite bundled, only in aemu-sqlite, read-only on a pulled copy for browsing (authorizer,
  time limit, row and cell caps; the app reaches it only through aemu-core re-exports). **Editing
  (owner decision 2026-12-20, this feature only)** works on a copy taken with the owning app stopped
  (main, `-wal`, `-journal` and a baseline), under the write authorizer, and is saved back only after
  a confirm, with the app stopped, a backup record per save, the write order of spec call 10 and
  auto-restore; an Android-only collation makes a table read-only; database files are never written
  by the text or hex save (the hex view of a database is read-only).
- SQLite editor (spec `docs/superpowers/specs/2026-12-20-sqlite-editor-design.md`, plan
  `docs/superpowers/plans/2026-12-20-sqlite-editor.md`): caps `CELL_EDIT_CAP` 4 MiB, `CELL_FILE_CAP`
  64 MiB, `MAX_DB_HITS` 2 000, `MAX_CHANGES` 1 000, `MAINT_TIMEOUT` 120 s, `SEARCH_TOTAL_LIMIT` 60 s.
  Decision 13 was amended in build: the companions (`-wal`, hot `-journal`) are pre-checked, code 79
  removes nothing and code 81 means partly removed and restored. **The database's owner is proven on
  the device** (uid), and every device read and write checks the folder, link and uid in the same
  run; the browse copy also refuses a database reached through a file link. `checked_sha` ties the
  integrity check to the bytes written. A write that times out waits for a stable file before the
  auto-restore. A save or restore is refused when any current device part is over the 256 MiB staging
  cap; a restore whose write-back never answers says "The restore may not have finished...". **The core
  refuses Close and Discard while a save runs**; Back, window close, device stop and quit wait for it,
  and the Saving dialog has Hide. Search hides secret hits, keys too, until Show secret text; filter
  typing is debounced (300 ms). The separate "Open in Database browser" is gone: the viewer's
  Database view replaces it (Open as hex stays). **A device stop keeps a Database view with unsaved
  changes** (owner decision 2026-12-21, as the text editor): the core keeps its edit copy past the
  device's runtime entry (`tools::KeptCopies`; browse copies still go, and `CloseDatabase`, `CloseAll`
  and a device delete drop kept ones), the next run takes it back, and Save is off with "The device
  stopped. Start it again to save." until the device runs; the save's usual owner, uid and hash
  checks then run. **Back, opening another file, the window close and quit ask about a Database
  view's unsaved changes** with the text editor's prompt (`Viewer::edits_prompt` with
  `EditsPrompt::database`; `unsaved_name` and `edit_save` count `db_unsaved`): Save hands over to the
  database's own Save flow (`db_ask_save`), and what waited (`FilesView::db_then`) goes on once the
  changes are saved (dropped when that flow closes unsaved), Save is off with `DEVICE_DOWN` while
  the device is stopped; Close workspace leaves the open file alone.
- Public open source (MIT) eventually; legal read of SDK license §3.1 before the first public release.
- Signing/notarization set up in M1. **CA private keys (every secret the app keeps) are owner-only
  files** in the data folder, `keys/<account>.key` (0700 folder, 0600 files; on Windows a
  protected DACL with one ACE for the current user, set by `keystore/winacl.rs` for any data
  folder, and checked on read; `aemu-platform` `FileKeyStore`), owner decision 2026-12-16 (the Keychain prompted again for every new unsigned
  build). There is no Keychain option. The OS keystore (Keychain, Credential Manager) is only the
  source of a one-time move (`MigratingKeyStore`: read, write the file, read back, compare, then
  delete the OS entry); nothing is ever written to it. No `keyring` crate.
- M3a (traffic and certificates): **one proxy listener per device** on 127.0.0.1 (the emulator's
  NAT hides which device connects), all sharing one engine and flow store; listeners end with
  their device on every exit path. **aws-lc-rs is the only rustls provider**; hudsucker without its
  rustls client and its `decoder` (`br`/`zstd` bodies stay encoded). The old OS keystore
  (read only for the one-time move) through `security-framework` and `windows-sys` Credential
  Manager directly, **no `keyring` crate**; `MemoryKeyStore` only in tests and debug
  `AEMU_KEYSTORE=memory`. Traffic
  sessions are a **versioned zip** (`.aemutraffic`: `manifest.json`, `flows.jsonl`, `bodies/`), not
  SQLite. The app reaches `aemu-certs`, `aemu-proxy` and `aemu-capture` **only through `aemu-core`
  re-exports**. QUIC is blocked (iptables `AEMU_QUIC`), never decrypted. Research devices (and
  every start with capture) launch with `-feature -WiFiPacketStream` so Wi-Fi stays on slirp, where
  captures and host isolation see it. The CA is re-applied after boot only where the device's
  `aemu.toml` has `ca_installed`.
- Device commands go to adb as **one quoted line** after `shell`/`exec-out` (`aemu-adb`
  `device_argv`): adb 37 re-quotes `exec-out` arguments after the first, so never pass several.
- M3b (traffic power tools): **one hold-and-rewrite path** in `FlowHandler` (capped body buffer, then
  Match & Replace rules, then the Intercept hold, then forward; on responses the same after the
  server answers). **Sends (Repeater, Intruder-lite) go only through the engine's own connector**
  (`ProxyEngine::send`: the destination policy, checked addresses, the upstream proxy; no other
  resolver, no `reqwest`). **Repeater tabs live in memory only.** **Intercept and the Match &
  Replace switch start off every run**. **Forward all** and switching Intercept off send each held
  item with the edits the user made to it (each checked as Forward checks it: the head-injection
  refusal and the 1 MiB cap; a refused one goes on unchanged and a note counts it), owner decision
  2026-12-17; every other way out releases everything held unchanged: proxy off, window close,
  device stop, quit. Editable bodies are capped at 1 MiB;
  Intercept never changes the destination; WebSocket messages are relayed, never held or edited;
  every Intruder run asks for consent and names `host:port`, the count and the rate. Chrome
  trusts the CA through the user store.
- M4 (app analysis and Frida): **no host Frida library**; the device side uses Frida's official
  standalone `frida-server` and `frida-inject`, stored on the device as `aemu-fs` and `aemu-fi`
  under `/data/local/tmp/aemu-frida/<version>/` (root-owned 0700). **One pinned Frida version
  (17.32.1) with each asset's size and SHA-256 pinned in code** (`aemu-sdk` `frida.rs`; no
  published checksums exist, so the digests come from GitHub's release metadata at pin time, never
  from `api.github.com` at runtime); downloads go through the component pipeline (`FridaSource`,
  SHA-256, xz with `lzma-rust2`, ELF and ABI check) only after the user's license click in the Frida
  tab, never in first run. **`frida-inject` runs our scripts; the server is only for health and the
  user's own tools**, off by default, on a random device-loopback port, always with a token
  (`ServerToken`, never shown or logged; only "Use with my tools" copies it, after a confirm);
  nothing is forwarded to the host by us. **Our scripts only**, packed by our Rust code
  (`aemu-frida` `bundle.rs`) into Frida's bundle format with the vendored, unmodified
  `frida-java-bridge` 7.1.0; nothing downloaded or `eval`'d; trace scripts send no secret values.
  **Traces are saved in `.aemutraffic` format 3** as `traces/` attachments (format 2 when there are
  none; 1.1.0 can't open format 3). Root features on Research devices only; every Frida process
  ends with its device, window or the app, and stale ones are cleaned at the next device-up. APKs
  are hostile input (`aemu-apk`, own bounded zip reader with Android's semantics), and every
  uncertain reading fails toward the most exposed one; TLS rejections' likely reason never claims a
  safer reading than Android enforces.
- M5 (assessment workspace): a workspace is **a folder** under `<data>/workspaces/<id>/` plus a
  `.aemuworkspace` zip (format 1) to move it; no SQLite. **The start snapshot is kept by reference
  only** (its name; never exported, since a snapshot folder has no disk state). **Reopen** is a plan
  of ticked steps in a fixed order, made again from fresh facts when Open is clicked; nothing runs
  without the user's click, and **an imported workspace ticks nothing that changes state** (only the
  start and the saved traffic). **No private key is in any workspace file**: the identity is the
  public certificate, matched by hash. **Scripts** are Match & Replace rules, Intercept settings and
  a Frida plan; Repeater tabs and Intruder plans stay memory-only, and the rules switch, Intercept
  and Remove HSTS stay off after a reopen. **Traffic is saved only on an explicit Save**, as parts;
  notes autosave. The close, quit and Close workspace prompts ask about unsaved flows, traces and
  captures (owner ruling 2026-12-18: any unsaved recording), and stop after a Save only for items
  still streaming, recording or being written; what can't fit a cap is information only. A new
  workspace made from a device's own menu opens on it at once (it records the device as it is).
- Traffic Flows filters (owner decision 2026-12-18): **an unchecked method box hides every row of
  that method**, CONNECT included (failed and TLS-rejected CONNECT rows too; it writes
  `-method:connect`, never `-tunnel:plain`). CONNECT starts unchecked, so the default query is
  `-method:connect` and counts as no filter; a saved `-tunnel:plain` (the earlier default) is
  rewritten to it on load (`traffic_filters::migrate_query`; dropped instead when another token
  names only CONNECT rows, such as `is:tls-rejected`), and `tunnel:plain` stays a typed key.
  A control whose every row is a CONNECT (Scheme tunnel, TLS rejected) checks CONNECT when turned
  on, and unchecks it again when the last such control goes off, unless the user checked it
  (`traffic_filters::ConnectAuto`); such typed tokens get a note while CONNECT is unchecked (`connect_conflicts`).
  The TLS rejections view is never narrowed by the Flows filter. **Nothing in the Filters panel is
  hover-only**: meanings and reasons are small text (a failed row's Status cell shows its reason
  too). The App and Device pickers and the "Show flows" jumps write the exact forms
  `package:=<app>` (`traffic_filters::package_token`) and `device:=<name>`; typed
  `package:`/`device:` stay substrings.
- Highlights (one app-wide word list): **one global list** (`HighlightWord`: pattern, regex, case,
  colour, on), kept in `settings.toml` under `[highlights]` (at most 32 words of 1 to 500 characters),
  applying to every window; the matcher is the `regex` crate only (linear time, size limits, no
  look-around), a pattern that matches empty text is refused, and every text is matched up to 1 MiB
  with at most 256 marks, a step limit and a 150 ms limit per word. **Traffic is matched in the core**
  (`highlights/traffic.rs`, blocking workers, never on the command loop or the proxy path, at most 16
  devices kept); every other source is matched **in the app** over the text it already holds, with the
  same `Highlighter` the core compiled. **Only text from the phone or its traffic is marked or listed,
  never the app's own wording** (owner ruling 2026-12-21): a label that mixes both marks only the
  phone's ranges (`TextMarks::of_parts`; Findings' `Explained::from_traffic`, the Frida tab's
  `RunLine`, a trace call's `detail_marks`, App analysis's `from_apk` and
  `component_detail_parts`, the Raw view's `LineLimit`s for its placeholder lines and its rebuilt
  first line, whose `HTTP/1.1`/`HTTP/2` token is ours). Names from our own tables are the
  app's even when the phone picks which apply: technology names, `Where::Missing` header names,
  Frida's hooked and not found methods, a trace's API name (and our `threw`). **Words that look like secrets are for this run only** (never
  written, dropped from a hand-edited file); **snippets are redacted by default** (`Show secret text`
  is per window and never saved); **the first word in list order wins the colour** and the secret
  look wins over any highlight; **one entry per text and word** (500 kept per word and source); a
  match's time is when it was listed, not the flow's or run's start. A Jump to a gone item shows
  "Gone: ...", never a dead click. **Nothing is logged**: `Debug` of words, matches and snippets
  shows lengths only. Parked for the owner: a trace's API name is treated as the app's wording (it
  comes from our hook list), so Highlights never marks or lists it, even though the phone's call
  picked it.
- Traffic filter (owner decision 2026-12-18): **an unchecked method hides all of its rows, CONNECT
  included, and CONNECT starts unchecked** (`-method:connect`, which counts as no filter; TLS
  rejections stay in their own view); the **App and Device pickers match the whole name**
  (`package:=`, `device:=`).
- Map grouping (owner decision 2026-12-18, spec `docs/superpowers/specs/2026-12-18-map-grouping-design.md`):
  **four groupings only**, App › Site (default), Site › App, Site and Flat list (Domain, Status and
  Device were offered and not chosen). **One builder** (`build_map_where` with a `MapGrouping`, one
  pass, the same caps: `MAX_HOSTS` counts innermost groups, `MAX_TEMPLATES` templates; an outer group
  with no kept inner group gets no node, only a count in `more_nodes`, so the top level is bounded
  too), never a
  regroup in the UI; the Markdown export and Copy list follow the grouping shown. The `unknown` app
  is its own group (or its own Apps entry), never merged or guessed. "Show flows" writes
  `package:=` only where an app is named (none in Site and Flat list). The choice is kept per device
  window in `ui_state` as its fixed name (`map_grouping`; an unknown name loads as none), and each
  grouping keeps its own open and closed groups.
- **App attribution** (the App (inferred) column): an accepted connection is **tied to this device's
  emulator process before an app is named** (macOS `proc_pidfdinfo`, Windows
  `GetExtendedTcpTable`, in `aemu-platform` `net.rs`); a connection that can't be proven stays
  `unknown`, never guessed. macOS is the verified path, Windows is compiled but unverified, and
  Linux can't tell, so bursts there stay unknown.
- File browser, viewer and editor (owner request 2026-12-18, spec
  `docs/superpowers/specs/2026-12-18-file-viewer-design.md`, plan `docs/superpowers/plans/2026-12-18-file-viewer.md`,
  ships in 1.4.0 with M6): **writes only after a confirm that names the file and the device**, only to the file
  that was opened (links refused, checked again at write time), **verified by SHA-256 through a staging copy and
  `cat >` in place** (owner, mode and label stay); **owner-only host backups** under
  `<data>/backups/files/<device>/` (0700/0600, Windows protected DACL, 200 files and 1 GiB per device, the newest
  backup of an open file kept), **never in a workspace export**; **no syntect**: our own bounded, linear
  tokenizers (a step budget per pass, colours stop after 1 MiB); **4 MiB edit cap**, larger files open read-only
  and paged (64 KiB pages by `dd`); **Search in files streams `tar` and never unpacks it**, scanned in 4 MiB
  windows with a 4 KiB overlap, with skipped files on their own 16 GiB allowance that never counts toward the
  bytes read, each search with its own Stop, secret findings and excerpts hidden until "Show secret text" (per
  window, never saved); **Paste goes through one checked script and has no undo**, replaces only the names the
  user confirmed (compared without case), and any other existing name is a conflict that removes nothing;
  the item's folder is held open as fd 4 right after its check and `mv`/`cp` reach the item only through
  `/proc/$$/fd/4/<name>` (never its path again: a folder swapped for a link mid-paste changes nothing; 66
  before any `rm` when that can't be reached);
  **shared storage is always changed as the shell user** (owner decision 2026-12-21: the save, Restore,
  Upload, Delete, Rename, New file and folder and Paste all go by `DataAccess::for_change`; on Research
  devices through `su 2000` behind the uid guard, `aemu_adb::shell_user_prefix`, and a failed drop
  refuses, never root); `/data/media/<n>/…` is refused as root with the way round (`MEDIA_BACKING`,
  `DataAccess::change_refusal`); **every root write script refuses a resolved path in shared storage**
  (`aemu_adb::root_shared_fn!`'s `aemu_rs`: `/storage`, `/sdcard`, `/data/media`, `/mnt`, fail-closed
  when `id -u` gives no number; exempt, so root's, is only what lies below `Android/data/` or
  `Android/obb/` right at a volume root (`/storage/emulated/<n>`, `/storage/self/primary`, `/sdcard`,
  `/data/media/<n>`, `/storage/<volume id>`), never those folders themselves or a deeper `Android/data`;
  the host's `save::app_owned` reads it the same way: exit 73 in `FS_SCRIPT`/`PASTE_SCRIPT`/the conflict
  check as `AdbError::SharedStorageAsRoot`, 82 in the save's root write, the Upload claim's `:shared`;
  all `SHARED_AS_ROOT`); **Upload never pushes into the destination** (fix round 2): the claim
  (`UPLOAD_NAME_SCRIPT`, `cd -P`, the area check, `aemu_rs`, a file claimed with `set -C`, a folder by
  `mkdir`, its inode answered as the claim's id) runs as the upload's user, the item is pushed by adbd
  into a new owner-only `/data/local/tmp/aemu-upload-<hex>/` (handed to uid 2000 with `chown -hR` for
  shared storage on Research devices; swept at device-up after a day untouched), and ONE run as the
  upload's user moves it into place (`UPLOAD_PLACE_SCRIPT`: `cd -P`, the checks again, the claim proven
  by id; a file written to `./.aemu-upload-<marker>` under `set -C` and hard-linked to the name, or
  `mv -n` where links don't work; a folder (claimed under `umask 077`) entered, checked to be the claim
  and empty, and as root owner-only and root's (`ls -ldn`), then `cp -R` into it and `chmod` to the mode
  adbd's umask gives (fix round 3); refusals `aemu-place:<code>`,
  `PlaceFailure`; limit `upload_copy_limit`, 600 s plus 1 s per MiB, at most 12 h);
  `UPLOAD_UNDO_SCRIPT` removes the claim on a failure or cancel only while it is still the claim; Upload
  is refused outside the user areas (`UPLOAD_OUTSIDE`); one Paste runs as one user, so on Research devices
  a paste between shared storage and a root place is refused with its reason (`SHARED_STORAGE_SPLIT`);
  **Upload never overwrites** (a free `name (N).ext`, up to 99), Download never overwrites on the host, and
  Download, Pull and a multi-split Export APK add `.txt` to auto-run file names (`untar::host_file_name`);
  **the Files toolbar has no Back, Forward or Up** (history by keys, mouse and the `⋯` menu; a `..` row goes
  up); **⌘C copies the selection's paths and marks them for Paste, and so does ⌘X** (Cut marks a move);
  ⌘⌫ deletes after the naming confirm only while the Files list has the keyboard, otherwise it is Back; a
  device that stops by itself keeps the editor's edits with Save off; hashes and folder totals are computed only
  when asked; Compare needs each side under 4 MiB; ABX is shown in hex, never decoded.
- M6 (app-testing toolkit and APK workbench, plan `docs/superpowers/plans/2026-12-18-m6-app-testing-toolkit.md`,
  whose numbered decisions 1 to 25 hold the details):
  - **Scripts (decisions 1 to 6):** the user's scripts are owner-only `<data>/scripts/s-<name>.js`
    (`[a-z0-9-]{1,48}`, at most 200 of 256 KiB UTF-8, atomic writes, never through a link); Import
    copies a plain local file; **no URL import, no codeshare**, templates compiled in, every template
    input a JSON string literal. Packed by our code (`script_bundle`: the source as a JSON literal,
    run by `js/custom/runner.js` through `Script.evaluate`, strict; at most 1 MiB; `registerClass`
    unsupported). **Consent on every run** ("Run “<name>” in <package> as root?", no "don't ask
    again"), and the command carries the SHA-256 shown, which the core checks against the saved file
    again. Output (`log`, `send`, `error`, 4 KiB a line, 200 a second) keeps the last 2 000 lines
    per run in memory, **never logged or saved** (no session, workspace or window state); only events
    with the run's `RunNonce` are events. Research devices only; one of the 4 runs per device and one
    per app; a Script run is never replaced silently.
  - **Bypass presets (7 to 9):** our own generic JS (`js/bypass/root.js`, `screenshots.js`), each
    hook in its own `try`, reported `hooked`/`missing`; **one click means restart** with the union of
    the app's parts (Unpin is one part, `RunKind::Bypass`). **Workspaces don't hold scripts, output or
    the new presets** (a shared script runs as root; needs its own design).
  - **Launcher (10 to 12):** commands only from the cached report's exported components plus typed
    fields checked against their rules, each one quoted argument through `device_argv`; the exact
    line shown before Run; 20 s and 256 KiB; **runs as the shell user (`su 2000`) on Research
    devices, refused (never root) when su can't switch.**
  - **No Java and no jadx:** our own DEX model, Dalvik decoder, smali printer (baksmali/apktool
    syntax) and Java-like printer; **the Java-like view is a reading aid, never claimed compilable**
    (first line says so; anything not rebuilt stays as `// smali:` lines, nothing dropped or guessed).
    Annotations and local-variable entries aren't shown.
  - **Xrefs from our own decoder** with caps (8 000 000 references, 262 144 code units per method,
    120 s; "Partial: …" past a cap; 2 000 results).
  - **Workbench sessions:** one per window, `<data>/tmp/apk-<hex>/` (owner-only), **removed with the
    window**, at quit, on an app update, swept at start; at most 4; the hex view paged (64 KiB) from
    the session's copy, an entry inflated once (1 GiB, free space checked); one memory budget for all
    workbenches.
  - **ELF with a `PT_DYNAMIC` fallback** when section headers are missing; little-endian only.
  - **`iced-x86` and `yaxpeax-arm` are the only disassemblers** (pure Rust, decoding only, only in
    `aemu-apk` `disasm.rs`); `deny.toml` allows 0BSD for them. ARM32 isn't disassembled.
- M7 (research toolkit, 1.5.0; spec `docs/superpowers/specs/2026-12-21-m7-research-toolkit-design.md`,
  whose decisions D1.1 to D21.9 hold the details, and plan `docs/superpowers/plans/2026-12-21-m7-research-toolkit.md`):
  - **Owner's decisions (2026-12-21, spec §2):** one milestone for all 21 features (F1 to F21).
    **Watched calls show full values** (no "Show secret text" gating in watch views, Copy copies the
    full value), memory only, never logged, saved, exported, put in a workspace or sent through the
    AI connection: the one exception to "trace scripts send no secret values". **Patching is full
    smali editing** of one class: our own assembler, DEX writer, repack and APK v2/v3 signer over
    aws-lc-rs with a local key in `keys/apk-signing.key` (no Java, no apksigner, no apktool); every
    patch shows a diff and asks, the original is kept, the result is a new owner-only file under
    `<data>/patched/`, and an install needs a confirm and an uninstall of the original (never over a
    newer version without the tick). **The AI connection is read-only MCP** (streamable HTTP on
    127.0.0.1, a bearer token copied only after a confirm, off at every start and never on by itself,
    read tools with secrets redacted, logcat included and `list_apps` running the read-only `pm list
    packages` live). **Build on existing parts:** no new endpoints and no new crate (`aemu-mcp` is
    ours; the crate list is still 593), simulation through the vendored proto's gRPC, network
    speed and delay through the console, runtime features as our own packed Frida scripts with
    `RunNonce`, the run caps and consent per run, lab mode and MASVS as workspace data. **A per-app
    transparent redirect (F21)** on Research devices: firewall rules send one app's TCP 80 and 443
    to the proxy, switched on per app with a consent, removed on every way out, its flows attributed
    with certainty.
  - **Calls kept (spec):** an internal-waves branch, version 1.5.0 at the end; no AXML writer (no
    manifest patching), one class per patch, no v1 signing, installs on Android 7.0+ only; no map
    tiles; the AI connection's port picked at random from 49152–65535 on first use and kept
    (`[mcp] port`), a port in use is an error, the token kept (not per run) in
    `keys/mcp-token.key`, sessions `MCP-Session-Id`, `Origin` always 403, no SSE, tools only;
    workspace notes stay out of MCP; the core's log ring (`tools/logring.rs`, 5 000 lines or 4 MiB
    per device, fed by the Logcat stream; with no stream the `logcat` tool says so and starts
    nothing); "Use toString() on other objects" opt-in; short Inspect runs may run beside an app's
    long run (one per app); redirect ports other than 80 and 443 pass through counted, IPv6 to them
    rejected, user 0 only; `<data>/patched/` never cleaned automatically; Lab flags only as salted
    hashes, never saved or logged; MASVS/MASTG ids compiled in (`MASTG_CHECKED` 2026-12-21).
  - **Plan calls kept:** (5) **JNI traces keep `.aemutraffic` format 3**: 1.4.0 opens a 1.5.0
    session and leaves out only the traces that include JNI registrations; `Preset::Jni` is never
    written to `FridaPlanEntry` (workspaces don't hold the new presets, and 1.4.0 would refuse the
    whole `scripts.json`). (8) **"The app stopping" for the redirect:** the check counts the
    processes running as the redirected uid (`aemu-adb` `REDIR_ALIVE_SH`: every
    `/proc/<pid>/status` whose `Uid:` line's real uid is the app's, so `:remote` processes and the
    other packages of a shared uid count too; `redirect::check_alive`), every 10 s as the backstop
    and at once (at most once a second) after a process-death marker of one of the uid's packages
    seen at the Logcat feed point; the rules go only when the count is 0 after a process was seen
    (0 with none ever seen reads the packages again and removes them only when the package no
    longer has the uid; an unreadable answer removes nothing), and our own restarts hold the
    redirect until the count drops to 0 and a new process shows (at most 30 s). (10) **DEX writer edges:** unchanged
    methods' debug info is re-encoded with remapped indexes (byte-equal when no index moved); an
    unchanged non-jumbo `const-string` pushed past 65 535 refuses the build ("This DEX has too many
    strings to add more"); a new superclass or interface defined later in the same DEX is refused,
    so class order never changes. Writer limits: 255 parameters per proto, 65 536 call sites,
    65 535 method handles, 512 MiB out; `hiddenapi_class_data` and `041` containers refused. (12)
    **Signing key:** RSA 3072 from aws-lc-rs as PKCS#8 DER (fits `MAX_SECRET`), its self-signed
    certificate made by rcgen through our own `SigningKey` over aws-lc-rs, so rcgen never holds the
    private key; public certificate `<data>/signing/cert.der`. (18) **One transparent listener pair
    per redirected uid** (TLS and HTTP, 127.0.0.1), not per device, so the listener names the uid
    for D21.8's certain attribution (`AppSource::Redirect`; spec D21.7 amended 2026-12-22); the
    internal hop to the normal listener is ours, never counted as an accept; at most 8 per device.
  - **Rulings in build (ledger):** the watch store keeps an ended run's calls (memory only) until
    the run leaves the run list (window close, device stop or gone, quit, the user's clear); an
    `Intent` shows `cloneFilter().toUri(0)` plus extras by key only unless toString() is opted in;
    the sweep sheet is never written automatically but **Save sheet…** writes it owner-only on the
    user's click; the workspace export lists workbench notes per app, none ticked; **MCP bodies are
    closed-world**: shown only as strict JSON (tree walk, secret-named values masked) or a strict
    form, otherwise only their size when they could name a secret; `pin`, `otp`, `cvv` and `code`
    are masked in URLs in MCP answers only (HAR export unchanged); secret-named headers are masked.
  - **Release blockers added:** legal reads of re-signing third-party APKs, of the AI connection
    exposing device data to third-party assistants, and of the BoringSSL byte patterns in the
    Flutter bypass (see Release blockers).
- Milestones: M1 emulator manager · M2 developer tools · M3a traffic + certificates (= v1.0) ·
  M3b traffic power tools (1.1) · M4 app analysis + Frida (1.2) · M5 assessment workspace (1.3) ·
  M6 app-testing toolkit and APK workbench (1.4) · M7 research toolkit (1.5).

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
# Third-party notices: after a dependency change, regenerate docs/third-party-crates.txt (command
# in its header), then (cargo fetch once on a fresh machine):
cargo test -p aemu-app regenerate_third_party_notices -- --ignored   # writes THIRD_PARTY_NOTICES.txt
cargo install cargo-packager --locked                              # once
cd crates/aemu-app && cargo packager --release --formats app,dmg   # macOS bundle -> target/packager
```

Tests needing a real emulator are `#[ignore]`d; run them with `cargo test -- --ignored`.
The release workflow (`.github/workflows/release.yml`, manual) builds unsigned or signed installers
and uploads them as artifacts; it never publishes a release.

## Layout

```
crates/aemu-platform  paths (AppPaths, AEMU_DATA_DIR), acceleration checks, process helpers, app version; `keystore` (`KeyStore` trait, `FileKeyStore` (owner-only key files, the app's store), `MigratingKeyStore` (moves old keys out of the OS store once), `OsKeyStore` (macOS Keychain and Windows Credential Manager, read only for that move), `SecretBytes`, `RefusingKeyStore`, `MemoryKeyStore` for tests); `AppPaths::keys`, `AppPaths::workspaces` (0700, M5); file viewer: `private.rs` (public owner-only folder and file helpers, the Windows protected DACL as for keys) and `AppPaths::backups` (`<data>/backups/files/<device id>/`, 0700); M6: `AppPaths::scripts` (`<data>/scripts/`, owner-only, the user's Frida scripts); `net::tcp_handle` (a second handle to a socket, for the proxy's device-side probe), `net::loopback_peer_owned_by` (whether a process holds a loopback TCP connection: macOS `proc_pidinfo`/`proc_pidfdinfo` with `#[repr(C)]` `socket_fdinfo` checked against the SDK's sizes, Windows `GetExtendedTcpTable`; any doubt is an `Err`); M7: `AppPaths::annotations`, `patched` and `signing` (owner-only)
crates/aemu-sdk       component manager: repository XML, licenses, download, verify, install/update; `Checksum` (SHA-1 or SHA-256) and `ArchiveFormat` (zip or xz, `unpack_xz` with `lzma-rust2`), the GitHub redirect allowance for Frida's release URLs; M4: `frida.rs` (`FridaSource`: Frida's pinned version, assets, sizes and SHA-256, `FRIDA_LICENSE_TEXT` from the vendored `frida/COPYING`, `check_elf`; `frida;` package paths only from this source)
crates/aemu-avd       device profiles, AVD .ini files, snapshots, clone/delete; per-device `aemu.toml` (`update_meta`: `ca_installed` the user's CA choice, `chrome_fix`)
crates/aemu-emulator  launch, lifecycle, discovery files, gRPC client (tonic), logs; feature `test-fakes`; M7: `sim.rs` (typed simulation values: `GpsFix`, phone operations and results, `BatteryState`, sensors, `Posture`, checked and mapped to the proto; typed gRPC calls in `grpc.rs`) and `netcmd.rs` (`NetSpeed`, `NetDelay`, `GsmState`: console `network`/`gsm` lines from fixed words and checked numbers only, speeds 1 to 1 000 000 kbps, delays 0 to 60 000 ms)
crates/aemu-adb       private adb server (CLI wrapper around the downloaded adb), shell PTY session (`pty.rs`), install, logcat/adb streams, packages, processes, files; `procdetail.rs` (one process's open files and ports) and `procprops.rs` (its Properties: one fixed `/proc` script with the pid and a per-call marker as arguments, the executable read through `stat -L` of `/proc/<pid>/exe` so no device path is ever put on a command line, bounded parsers, `DevicePath` exact only when plain text wouldn't change it); `tests/live_adb.rs` (ignored live check); file viewer: `execio.rs` (`exec_in`: bytes on stdin to one quoted `exec-in` line, at most `EXEC_IN_CAP` 4 MiB, refused before spawn past it; `ExecOutStream`: a streamed `exec-out` reader that kills adb when dropped, `finish` reports the exit code), `FsOp::NewFile` and `FsOp::Paste` with `PASTE_SCRIPT` in `ops.rs` (one checked script per item: both folders resolved with `cd -P`, the item's folder then held as fd 4 and the item reached only through `/proc/$$/fd/4`, inside the user areas, never into itself or its own folder, one `DataAccess` for both sides, names compared without case, exit codes 64 to 72) and `paste_conflicts`; `force_stop_user` (stops an app for one user); M7: `netredir.rs` (the per-app redirect's fixed root scripts: `AEMU_REDIR` in nat `OUTPUT` with DNAT to `10.0.2.2:<uid's port>` per uid, `AEMU_REDIR6` rejecting IPv6 80/443, the probe, sweep and counter scripts, numeric arguments only, `-C` before `-I`), `uidump.rs` (the `uiautomator dump` script run as the shell user, file removed in the same line, and a bounded `dumpsys window windows` parser with title-tamper detection), `applinks.rs` (`pm get-app-links` parser, `pm verify-app-links --re-verify`)
crates/aemu-core      orchestration API the UI calls (commands + events), settings, media files; `logquery` (Logcat query language), `logevents` (process and crash markers), `secrets` (shared secret rules, now with `github-token`, `gh[pousr]_[A-Za-z0-9]{36}`, one ERE shared by the host and the device `grep`; `scan_all`: every secret range in a whole text, merged like `scan`, at most `max_hits` of them with a flag when the cap cut, which the editor sets to 10 000 and says "Secret marking stopped after N matches"), `history` (command history store), `backup_format` (backup header and inflation), `chrome_fix` (Chrome's command line without Vulkan on Research devices, after each boot); `hsts` (Remove HSTS per device, never saved, and Forget HSTS in Chrome on Research devices); `certs` (certificate commands, device trust status, installs the CA again after boot only where `ca_installed`), `proxy` (per-device proxy toggle, stale-proxy cleanup, QUIC block, listener lifecycle, exports), `uidmap` (connection to app, Research devices; an open connection is also proven past an ownerless socket through `ProxyEngine::device_side_open` and `CLOSE_LAG`; each accept is tied to the device's emulator process (`Live::emulator_pid`, the discovery file's pid) through `loopback_peer_owned_by` on a blocking worker: tied, the proof needs no window count; not found while still open, `unknown`; can't tell, the window count as before; rows to the listener port at any address are read, those off the host alias block every rule and account for no accept; sockets are told apart by inode), `flowquery` (traffic filter language), `capture` and `capture_record` (pcap list, summary, Record via the console), `sweep` (leftover temporary folders at start); `ui_state` (each device window's view settings in `<data>/ui/<avd id>.json`, the Frida tab's choices and the Map grouping (as its fixed name) included: plain values, capped, debounced writes by `UiStateSaver`; never Intercept, the rules switch, HSTS, Repeater tabs or anything secret: `bounded()` drops every free text (the filters, Map find, the Logcat query, the Files path, the trace filter) that `redact_secrets` would change, on save and on load); M3b: `intercept` (Intercept per device, built from `InterceptSettings`, released on every way out), `rules` (Match & Replace: saved rules, master switch, tester), `repeater` (one edited request per tab through `ProxyEngine::send`), `flowsearch` and `analysis` (body and header search, bodies read for search and findings), `findings` (passive checks and the Markdown report), `endpoints` (the endpoint map: `MapGrouping` (App › Site, Site › App, Site, Flat list; `name`/`from_name` its stored word), `MapNode` trees at most two levels deep with `NodeKind`, `FlatEndpoint` rows with their apps (`APPS_KEPT`), exports per grouping), `timeline` (device clock, Traffic and Logcat conversions), `diff` (line diff and the text form of a flow), `h2view` (the HTTP/2 tab's data), `intruder` (Intruder-lite plans, consent, rates); M4: `frida/` (`mod.rs`: `FridaCommand` and `FridaView`, install through the component pipeline (`AcceptAndInstall` records the user's license click first), push and verify, our frida-server's start, health, stop and the exit hooks, "Copy server access" as `Event::CopySecret`; `runs.rs`: injection runs (Unpin, Trace), `RunView`/`RunUpdate`, rate caps, at most 4 per device; M6: Script runs (`run_script`: the saved file re-read and its SHA-256 checked against the consent's, one `RunNonce` per run kept only in the `Pump`, output as `OutputLine`s kept per run (last `MAX_OUTPUT_LINES` 2 000, `CoreHandle::run_output`) and sent as `RunUpdate::Output` batches, never logged; the first error before `ready` ends the run as `SCRIPT_FAILED`)), `launcher` (M6: the exported component launcher: `LaunchSpec` (`LaunchAction`, typed `Extra`s, `ProviderQuery`) checked against the cached report by `launch_argv` (only the report's exported component of the action's kind, the provider's own authority, decision 10's field rules, every field one quoted argument), `preview_line` the exact device line, `ToolCommand::Launch` → `LaunchResult`/`LaunchFailed`, run as the shell user through a `su 2000` guard on Research devices (refused, never rooted, when it can't switch), `LAUNCH_TIMEOUT` 20 s, output plain and capped at `MAX_LAUNCH_OUTPUT` 256 KiB, `Debug` lengths only), `scripts` (M6: `ScriptStore`, the user's Frida scripts as owner-only `s-<name>.js` files, at most `MAX_SCRIPTS` 200 of 256 KiB UTF-8 without NUL, atomic writes (a temporary file renamed; new names claimed by hard link), never through a link, Import a plain file read with `take(cap + 1)`; `ScriptCommand`, `Event::Scripts`/`ScriptText`, `Event::ScriptDone` answering a `ScriptsRequest` (a Rename with the new name's facts, which the Frida tab's Rename… dialog follows); `Command::ScriptsRequest` with a pane's own request number is answered by `Event::ScriptDone` (the saved, created or imported script's facts, or the refusal), so each window takes only its own answer; text lengths only in `Debug`), `frida/output.rs` (M6: a run's output as plain text, `FridaCommand::SaveOutput` writes it owner-only through a temporary file beside the destination: renamed over a plain name (a link there is replaced, never followed), hard-linked to an auto-run name with `.txt` added (never over anything); `proxy::write_replacing`/`write_new`), `traces` (`TraceStore`: recorded traces per device, at most 8, and the open session's read-only ones; pages, `trace_query`, session attachments); `workbench/` (M6: one session per workbench window, `MAX_WORKBENCHES` 4; `session.rs`: the owner-only `<data>/tmp/apk-<hex>/` with `apk/<n>.apk` copies and `entries/e-<index>.bin`, the file tree, entry names never used as paths, removed on Close, at quit and on an app update; `hex.rs`: 64 KiB pages, an entry inflated once (`MAX_HEX_ENTRY` 1 GiB, free space checked before and while writing), the streamed byte and text search (`HEX_SEARCH_LIMIT` 30 s, 10 000 hits); `code.rs`: the DEX browser, manifest, resources and xrefs over the session's copies (`BUILD_LIMIT` 120 s, `REQUEST_LIMIT` 30 s, `MAX_RESIDENT_DEX` 256 MiB); `search.rs`: Strings search and "Find likely secrets" (`MAX_CODE_HITS` 2 000, patterns 1 KiB, `regex` with 1 MiB size limits); `native.rs`: the library list, paged tables and one function's disassembly; `hook.rs`: "Hook this" templates from exact names only; `memory.rs`: `WORKBENCH_MEMORY_BUDGET` across every workbench; every answer an `Event::Workbench` with its request id, `Debug` lengths only), `apkscan` (App analysis: `pm path` pull into `<data>/tmp/apk-<hex>/`, or a local file, `analyze_apks` on a blocking worker with a time limit, at most 2 at once (a third waits up to 60 s for a slot; the TLS view asks again 10 s after a failed or busy reply), `ApkCache` keyed by device, package, version code, update time and code path); `technology` (the technologies Findings lists, from `TECH_SIGNATURES`); `tlsreject` (TLS rejections grouped by device and app with caps, `likely_reason` in Decision 13's order, `unpin_outcome` over `[spawned, ended)`, `report_host_rules`; `ToolCommand::RejectionFacts` answered from `apkscan`); `tools/` (apps, `backup`, logcat, processes, files, `dbcopy` private database copies, `dbowner.rs` (the owner proven on the device), `dbstage.rs` (the stopped edit copy and staging), `dbsave.rs` (the confirmed, verified save, auto-restore and restore; database records in `filebackup`), `search`, `access`, `clipboard`, shell, adb tab: `adbline` checks the typed line, `adbcmd` runs it), `sqlite` re-exports for the UI (`csv_text`, the CSV formula guard, is exported from `aemu-sqlite` and re-exported here; the search export reuses it); file viewer: `tools/fileread.rs` (`EDIT_CAP` 4 MiB, `HEX_PAGE` 64 KiB, `MAX_PAGES_PER_READ` 16; `FileFacts`, `FileType` and `file_type`, `AccessKind`/`access_kind`, `ReadFile` and `ReadPages` by `dd`, the SHA-256 of a whole file), `tools/props.rs` (`FileProperties`: facts, head type, MD5, SHA-1 and SHA-256 and folder totals only on request, `MAX_TOTAL_ITEMS`; each answer carries its request id), `tools/save.rs` (the confirmed, verified save: staging `aemu-edit-<hex>` folders swept lazily before the first save after device-up (and an app's cache ones before its next save), only those untouched for over an hour (`-mmin +60`) so a sweep never removes a live save's folder (a chunked staging touches its folder and the other live ones after each chunk, a restore its staged parts' folders after each part: `dbstage::APPEND_SCRIPT`, `touch_staging`), `CHANGED_ON_DEVICE`, root writes only through a pinned parent and its owner, shared storage always as the shell user (where adbd runs as root through `su 2000` behind a uid guard, `DataAccess::ShellUser` from `DataAccess::for_change`, which every file change, Upload and Paste use too; a failed drop refuses, never root), links refused at write time, Restore), `tools/searchcmd.rs` (the Search in files and Strings commands, `SearchFiles`: each search with its own cancel key (`keys::search_files_for(request)`), answered in `FileSearch` batches whose last has `done`, always ending, with "Stopped" when cancelled or refused), `tools/streamread.rs` (the streamed `tar` and strings reads: refusals in band, a stream must end with the end-of-archive blocks or it reports "stream ended early"); `textcodec` (UTF-8, BOM, UTF-16, Latin-1 and line endings, a no-edit round trip is byte-identical), `textfind` (one linear regex engine for plain and regex find and replace), `hexdata` (needle search with `??`, the inspector, copy forms, strings, byte diff), `transform` (the decoders, Format and Minify), `filebackup` (host backups: stamp `YYYYMMDDTHHMMSSmmmZ`, sidecar `{path,size,sha256}`, `MAX_BACKUPS` 200, `MAX_BACKUP_BYTES` 1 GiB, the newest backup of an open file pinned; `ToolUpdate::BackupReadFailed` answers a failed backup read), `filesearch/` (`engine.rs`: `scan_tar` over a streamed `tar`, windows of 4 MiB with 4 KiB overlap, `SearchLimits` with `DEFAULT` and `CEILING`, `SKIP_CEILING` 16 GiB for files skipped as large, filtered or too deep, which are read through and never count toward `max_bytes`; `glob.rs`: name filters; `tarwalk.rs`: the bounded tar reader); Download and Upload (`tools/untar.rs` `host_file_name` adds `.txt` to an auto-run file name for Download, Pull and a multi-split Export APK; Upload claims a free `name (N).ext` up to 99 on the device just before each push); Highlights: `highlights/` (`mod.rs`: `HighlightWord`, `WordKey`, colours, `word_problem`, `looks_secret`, `HighlightSettings` and the `[highlights]` file form (a newer version kept verbatim), `Command::SetHighlights`, `Event::Highlights` and `Event::HighlightsChanged`; `matcher.rs`: `Highlighter` (one `RegexSet` per case mode, then each word's `Regex`), `Mark`, `paint_runs`; `matches.rs`: `MatchList` (buckets per word and source, a ring of `MAX_KEPT` with a `more` count), `MatchEntry`, `JumpTarget`, `HighlightSource`, `copy_text`; `traffic.rs`: the background Traffic matcher and its `TrafficHighlights` snapshot per device); M5: `workspace/` (`model.rs`: `WorkspaceId`, `WorkspaceManifest` (read with caps and refused as `LooksSecret` when its text matches a secret rule: only the manifest) and `WorkspaceScripts` (read with caps, validated and compiled; secret-looking rules are not refused but left out of an export unless ticked), `WorkspaceError`, `is_part_name`, `is_snapshot_name`; Intercept settings saved through a private mirror; `store.rs`: `WorkspaceStore`, one owner-only folder per workspace under `<data>/workspaces/<id>/` (`workspace.json`, `scripts.json`, `notes.md`, `identity.pem` the public certificate only), atomic writes never through a link, made in `.creating-<id>` and deleted through `.deleting-<id>` (both swept at start, as is `tmp/wsimport-`, and `*.tmp` files older than `WORKSPACE_LEFTOVER_AGE` inside `<id>/`, `<id>/traffic` and `<id>/captures`; `drop_missing_parts` then takes parts whose file is missing off each manifest, keeping `updated`, and `missing_parts` counts them for the card, this run only; renames sync their folder (`sync_dir`, Unix)), one change at a time per workspace (`Busy`), list capped at `MAX_WORKSPACES`, a notes save moves `updated`; `OpenWorkspaces`, the in-memory device to workspace links (`open` takes the workspace's turn; each link's "saved through" mark belongs to one live-store epoch; `close` keeps the mark per (workspace, device) and `open` resumes it in the same epoch, a cleared store starting fresh; a Delete forgets them); `parts.rs`: Save writes a device's new finished flows (`ids_of_device` past the mark and its saved-above set; a flow still streaming waits) and its ended traces in no part yet (`TraceStore::attachments_except`; a running one waits) as `traffic/t-<stamp>.aemutraffic` through `save_session_with`, and copies its finished captures made since `created` (an import sets `created` to the import time; a manifest's `created` ahead of now reads as now) (not while one of its captures is being reserved or filled: `create_capture_file` marks the device in `capture_record::CaptureMoves`, a per-device counter, until its guard drops; never one in `removed_captures`) to `captures/c-<stamp>.pcap`, oldest first up to `MAX_CAPTURE_PARTS` (the rest counted in `captures_left_out`, never blocking the traffic part); files written under `.tmp` names without the turn, then renamed and the manifest (read again) saved under it; free space and part caps checked first, everything new removed and the mark unchanged on an error; `add_traffic_file` (copied in, then checked with `load_session`), `remove_part`, `open_traffic`, `unsaved` counts (captures only as many as still fit; `Event::WorkspaceUnsaved` at most once a second per device); `bundle.rs`: Export as `.aemuworkspace` (`export_preview`: parts, notes secret kinds by rule id, secret-looking rule count, the start snapshot named and sized but never exported; `export_workspace`: the manifest, small files and opened parts snapshotted under the turn, which is released before the zip is written into an owner-only `.tmp` beside the destination, then hard-linked into place, never over an existing file; only the exported parts listed, `removed_captures` dropped; rules (and an Intercept pause condition) that look secret left out unless ticked; `identity.pem` from the workspace folder only, refused if it holds a private key; traffic Stored byte-equal, captures Deflated); `plan.rs`: the reopen plan (`build_plan`, pure: decision 5's step order, settings steps only when they differ, Local ticks the record, Imported ticks only Boot and Show traffic; the identity found only by the SHA-256 of the kept `identity.pem` (`kept_pem_sha256`, passed in `ReopenFacts`), never by the manifest's name or fingerprint; `StepKind::InstallCa` carries the identity it installs, and when that is the workspace's it `depends_on` the Identity step, with `install_step_for` giving the step for Identity ticked or not; `gather_facts` on a blocking worker for `WorkspaceCommand::Plan` → `Event::WorkspacePlan`); `reopen.rs`: `WorkspaceCommand::Reopen` (the plan made again from fresh facts; a step runs only when ticked and enabled in it, in its order, a CA install only for the identity the fresh plan names (`certs::install_for_reopen` checks it again under the device's certificate lock and records the install only after it); `Event::WorkspaceStep` with `StepState`; the link made first, with the live store's epoch, `Busy` when either side is taken; Boot never starts a device that is starting, and waits for Running up to `REOPEN_BOOT_LIMIT`; any failure (a refused CA change too) skips the device steps after it, the traffic step still runs; one reopen per device at a time (`Reopens` slot, held for the run, `Busy` otherwise), cancelled by Close, the window's close, Stop, Delete and quit (`workspace::quit`): a `ReopenTicket` taken before anything else makes a cancel during the plan's making stick, quit refuses new reopens and Boot never starts an emulator after it; checked before every step and in the Boot wait, the rest is skipped ("The workspace was closed"), and each cancel has a `CancelReason` (`Unlinked` for a workspace Close, `DeviceGone` for a window close, Stop, Delete or quit), and only a ProxyOn that itself switched the proxy on (`proxy::enable_now` returns whether it did) is turned off again, and only for `DeviceGone`; the ticket is taken in `workspace::handle` before the task is spawned, and quit also skips a device-less reopen; the plan's Rules text follows the live switch, ProxyOn on a Research device notes that it installs the device's certificate when the CA install won't run (`proxy_step_for`), Identity on a device with `ca_installed` notes that the new certificate is installed too; the upstream step changes only the upstream fields through `UpdateSettings`; the rules switch, Intercept and Remove HSTS are never turned on), the link ends on `WorkspaceCommand::Close`, the window's `CloseStream` (first, before the proxy and Frida close, so a reopen is cancelled before the proxy looks) and `DeleteDevice` (`device_closed`, `Event::WorkspaceClosed`); a cancel landing just before `WorkspaceOpened` gets `WorkspaceClosed` after it; `capture::checked` also takes a `.pcap` directly in `<workspaces>/<id>/captures/` (Summarize, Reveal; Delete refused); `mod.rs`: `WorkspaceCommand` (lengths only in `Debug`; `Create { open }` from a device's own menu links the new workspace to that device at once, with no reopen steps, only while its window is open (`Live::stream`) and no workspace is open there, else `Event::WorkspaceNotice` says it was only created), `Event::Workspaces`, `Event::WorkspaceNotes` (`NotesText`, length only in `Debug`), `Event::WorkspaceSaved`, `Event::WorkspaceExportPreview` and `Event::WorkspaceProgress`; `import.rs`: Import of a `.aemuworkspace` (`import_bundle`) or an older `.aemutraffic` (`import_session_file`) as a new workspace, both hostile input: a plain file only, the zip's central directory read within a budget (`MAX_IMPORT_ENTRIES` 128, `MAX_IMPORT_DIRECTORY`, `MAX_IMPORT_TOTAL` 32 GiB, `MAX_CAPTURE_BYTES` 2 GiB), entries matched by exact name and never used as paths (others skipped and counted), every read `take(cap + 1)`, free space checked, staged under `<data>/tmp/wsimport-<hex>/` and moved in through `.creating-<id>` with a new id and `origin: Imported` set by us; an `ImportReport` of what was made and left out; traffic parts are checked lazily when opened; `plan.rs` also has `ReopenDetails` for the dialog's Details (an imported part's flow count said as recorded); `Plan` carries a `seq` that `Event::WorkspacePlan` echoes, with a failure as its `Err`); M7: `sim.rs` (`ToolCommand::Sim(SimCommand)` → `ToolUpdate::Sim(SimUpdate)`, every refusal `SimUpdate::Failed` naming its kind; the battery's first-change baseline for Reset; phone numbers and SMS text `Debug` lengths only), `geo/` (`route.rs` GPX/KML with `quick-xml`'s pull reader, no DOCTYPE or entities, 8 MiB, 20 000 points, 64 tracks, refused whole naming the line; `play.rs` one playback task per device, at most one fix a second, ends with stop, window close and quit), `netcond.rs` (network speed, delay and cellular state through the console, Doze, App Standby, and the Timeline markers of our own actions, memory only, 1 000 per device, `Event::TimelineMarkers`), `deeplinks.rs` (the browsable VIEW catalogue, 2 000 rows, and App Links state), `frida/inspect.rs` with `frida/inspect/` (`RunKind::{Watch, DexDump, Inspect}` with `Inspect::{Classes, Memory, Keystore}`; short Inspect runs beside an app's long run, one per app; `watch.rs` the memory-only `WatchStore` (5 000 calls per run, 16 KiB each, 64 MiB per device; `WatchValue` without `Serialize`, `Debug` lengths only; kept until the run leaves the list); `dexdump.rs` loaded DEX copies (16 a run, 512 MiB, 128 MiB each, app folders only, owner-only, removed with the list, window, stop and quit); `memory.rs` the attach-only search in exactly the consented pid (plan call 14's uid rule); `keystore.rs` entries and key use, never key material), `masvs.rs` (the compiled-in MASVS/MASTG table, `masvs_for`, plan call 6), `assessment.rs` (suppressions in `<workspace>/assessment.json`, reasons 1 to 500 characters, at most 5 000, and the Markdown report with its secret-piece preview), `annotations.rs` (`AnnotationStore`, `<data>/annotations/a-<sha256>.json` per base APK: renames, comments, bookmarks, `mapping.txt` names; exported per app only when ticked), `uitree.rs` (the uiautomator XML parser: 8 MiB, 20 000 nodes, 128 levels, 8 KiB per value; password and secret text hidden until Show secret text), `redirect.rs` (the per-app redirect's lifecycle: consent, the probe, one listener pair per uid (plan call 18), at most 8 per device, every way out (plan call 8), the "not captured" count every 5 s, `RedirectRow`; not a Frida run), `sweep_activities.rs` (the exported activity sweep through `launch_argv` as the shell user, 200 at a time, 20 s each, a screenshot after 2 s sent once and never kept, crashes by the launch's pid; plan call 9), `lab.rs` (`.aemulab` packs of 1 MiB, typed JSON with a `flag` key refused, salted SHA-256 flag hashes, the flag never kept, progress and notes in `<workspace>/lab.json`, the write-up), `patch/` (`mod.rs` the patch flow: `PatchCommand`/`PatchUpdate`, Build (assemble, `rebuild_with_class`, self-check, diff), Create (repack, sign, verify, `.tmp` then rename into `<data>/patched/`), the patched list; `signkey.rs` the RSA 3072 key in `KeyStore` account `apk-signing` and `<data>/signing/cert.der` (plan call 12); `install.rs` `dumpsys package` facts, the confirm bound to the installed state, `pm uninstall` then `adb install`/`install-multiple` without `-r`/`-d`, API 24+), `tools/logring.rs` (the per-device log ring for MCP's `logcat`: 5 000 lines or 4 MiB, fed by the Logcat stream, never written), `mcp_tools.rs` (`CoreMcp`, the AI connection's 13 read-only tools over `McpQuery`, every text through `redact_secrets`, closed-world bodies (strict JSON or form with secret-named values masked, else size only), secret names masked in URLs, never the memory-only stores, notes, keys or tokens; answers capped at 256 KiB), `mcp_tools_scan.rs` (test only: the source scan that keeps commands and the memory-only and private types out of `mcp_tools.rs`), `mcp.rs` (the AI connection's switch (memory only, off at every start), `[mcp] port`, the token in `KeyStore` account `mcp-token`, Copy connection details through `Event::CopySecret` after `COPY_CONFIRM`, Replace token, `Activity` of the last 200 calls in memory); `ui_state` gains the Device tab's saved points (50), SMS senders (10) and group open states; `.aemuworkspace` stays format 1 with the optional `assessment.json`, `lab.json` and `annotations/` entries)
crates/aemu-sqlite    capped SQLite access to a pulled database copy, read-only for browsing and under the write authorizer for an edit copy (`Database`, `DbWorker` thread, CSV export; `schema.rs` (objects, structure, info), `authz.rs` (the authorizer and keyword gate), `rows.rs` (pages, keys, full values), `edit.rs` (edits, checks, rebuild), `search.rs` (search all tables), `replay.rs` (the Changes list, Undo, `MAX_CHANGES`); `csv_text`, the CSV formula guard, is public and re-exported through `aemu-core`)
crates/aemu-certs     certificate identities (M3a): `CertStore` (create, rename, rotate, revoke, remove, `issuer`), CA generation with `rcgen`, keys only in the `KeyStore` (`put_new`), `subject_hash_old`, PEM/DER/PKCS#12 export, device install and status scripts (`scripts/`)
crates/aemu-proxy     the proxy (M3a): hudsucker engine with one loopback listener per device, `AcceptEvent::local` (the proxy's end, for the owner lookup), `device_side_open` (a nonblocking peek on a second handle to each relayed connection's device-side socket, dropped before the relay drops the socket), flow model and bounded `FlowStore` with spill files (`ids_of_device`: one device's flows in id order), HAR, cURL, credentials check, `.aemutraffic` sessions (at most `MAX_SESSION_FILE` read), upstream proxy and TLS; `ws.rs` WebSocket relay (M3b: the proxy answers upgrades itself, connects to checked addresses, records messages within per-flow caps); M3b: `raw.rs` (editable text form of a head, with injection refusal), `collect.rs` (a body collected up to a cap without losing the rest), `intercept.rs` (the hold hub), `rules.rs` (the Match & Replace engine, `regex` crate), `sender.rs` (outbound sends for the Repeater and Intruder through the engine's own connector); M7: `sni.rs` (bounded parsers of a redirected client's first bytes: the ClientHello's server name, at most 16 KiB, and a request head's `Host`, at most 64 KiB) and `transparent.rs` (one TLS and one HTTP transparent listener per redirected uid on 127.0.0.1, accepts tied to the emulator process, forwarded to the device's normal listener as `CONNECT <host>:<port>` through an internal hop tagged by its local port; flows carry `AppSource::Redirect`)
crates/aemu-capture   pcap and pcapng summaries (M3a): conversations and DNS queries (`summarize`, `parse_packet`, `parse_dns`); hostile input, capped, no indexing (`clippy::indexing_slicing` denied)
crates/aemu-frida     Frida's device side (M4), UI-free and I/O-free: the fixed device scripts (`scripts/`: server start, health and stop, install check, secure, inject run, run list, stop, secure and unlink) and their argument lists, the JS (`js/`: unpin, trace presets, the `buffer` shim, the vendored bridge with its `LICENSE` and `VERSION` hash list) and `bundle.rs` (`pack` into Frida's ESM bundle format, `unpin_bundle`, `trace_bundle`), `ServerToken` (redacted), and bounded parsers for health, `/proc/net/tcp`, `frida-inject` output and saved trace lines (`TraceEvent`, `Preset`); M6: `script.rs` (`MAX_SCRIPT_BYTES`, `valid_script_name`, `ScriptError`, `RunNonce` (one per custom script run, stamped on our events by `common.js` `setNonce`), the hook templates with inputs as JSON literals only), `script_bundle` (the source as a JSON literal in `/custom/source.js`, `js/custom/runner.js` the only `Script.evaluate`, a gate on Frida's `_send`: console lines re-sent as escaped `log` events, output 200/s, errors free until `Script.evaluate` returns or throws plus 20 then 50/s), `parse_script_line` (events only with the run's nonce); `js/bypass/` (`root.js`, `screenshots.js`) packed with Unpin by `bypass_bundle` over `BypassPart`s (Unpin, Root, Screenshots); hostile input, no indexing; M7: more bypass parts (`js/bypass/antifrida.js`, `emulator.js` with `props.js`, `files.js` and `native.js`, `flutter.js`; `BypassPart::{AntiFrida, Emulator, Flutter}`), `flutter_patterns.rs` (BoringSSL `ssl_verify_peer_cert` byte patterns per ABI with `??`, for stable Flutter 3.27.0 to 3.50.4, arm64-v8a and x86_64, and their `checked_on` versions; a patch only on exactly one match), `js/trace/jni.js` (the JNI registrations preset, `Preset::Jni`, never in a `FridaPlanEntry`), `js/inspect/` (`classes.js`, `watch.js`, `dexdump.js`, `memory.js`, `keystore.js`, `runtime.js`) and `inspect.rs` (`inspect_bundle` and the nonce-checked `parse_inspect_line`; every payload line kept under adb's 4 096-byte line cut); the native offset hook template that waits for the library and checks ABI and bytes; the method caller and Try every value templates (inputs JSON literals only)
crates/aemu-apk       APK analysis (M4): `apk.rs` (`open_apk`: own bounded central-directory and local-header reader with Android's semantics, duplicate names refused, odd names counted; signing schemes from the signing block; `PackageFacts`); `permissions.rs` (`classify_permissions`, `PermissionClass`, `Protection`) over `permtable.rs` (generated from AOSP android-16.0.0_r1, Apache-2.0; regenerate with its ignored test); `report.rs` (`analyze_apks` → `AppReport`: notes, exported components, `nsc_effective` the merged most-exposed network security verdict, `complete`; split resources are not merged: a split with its own `resources.arsc` marks the manifest model and the network security config incomplete, `NOTE_SPLIT_RESOURCES`); bounded `Reader`, `StringPool`, binary XML (`parse_axml`, `render_xml`; each `XmlAttr` keeps its namespace URI and raw string; display names `android:<name>`, `<prefix>:<name>` or `?:<name>`, lookups by namespace and `local()`, never by display name); hostile input, capped (`MAX_STRINGS`, `MAX_ELEMENTS`, `MAX_DEPTH`, `MAX_ATTRS`), explicit-stack tree, no indexing, element text (CDATA) kept up to `MAX_ELEMENT_TEXT`; `arsc.rs` (`ResourceTable`: default configuration first, `string_values_disagree`, `entry_info` reads an entry's every configuration once, with its type-spec configuration flags ORed over every package chunk with its id; a shared package id makes reads incomplete); `resolve.rs` (`Resolver::outcomes`, the only resolution: references as `AssetManager2` follows them, 21 lookups, `@null` unset, the union of outcomes over every configuration at every hop (entries without a default configuration may be missing), `complete` false for no table, foreign packages, dynamic references, caps and the per-read and per-manifest work budgets, `changing` from type-spec flags on any chain; memoized per (id, lookup)); `attrs.rs` (framework attribute ids; `attr` is `RetrieveAttributes`' ordered walk by resource id only, no name fallback; `xml_attr`/`xml_value` are `XmlBlock.getAttributeValue(ns, name)`); `manifest.rs` (`manifest_from_xml`: the `Manifest` model read as AOSP 16's package parser reads it; every framework attribute value goes through `Reader::read` (all configurations' `Candidates` with unset as a candidate, `complete` false on any cap, budget, unknown or unparsable value), and each consumer picks the exposed candidate by a documented rule (a test checks nothing else calls the `Resolver`); every parse loop visits descendants as AOSP's do, feature-flagged elements kept and marked `conditional_on_flag`, values that differ by device configuration shown at their most exposed and flagged, every cap failing toward the exposed reading with a note, `exposure_target_sdk` (the lowest targetSdk any reading gives; apply targetSdk defaults with it), `AppFlags.cleartext_allowed` (the effective cleartext flag, unset taking the targetSdk default at `<application>`), `AppFlags.nsc_complete` (false: T4 shows `NOTE_NSC_INCOMPLETE` and treats trust as the most permissive; also when a candidate file can't be read), an uncertain component permission shown as none (never the inherited one), an empty permission as none, `notes` (cap, budget and incomplete-read notes always kept and first; element notes cut at `MAX_NOTES` with "… N more notes"), `Manifest.complete` (false when a list cap, the walk limit or several package chunks with one id left something unchecked; T4 shows it); export rules of Decision 16, capped lists); `nsc.rs` (`parse_nsc`, `NetworkSecurityConfig::rules_for`, as `XmlConfigSource` reads it, raw values; `truncated` when a cap dropped a domain, which T4 treats like an incomplete NSC); test-only AXML writer `testxml.rs`; M6: intent-filter `<data>` and categories in the manifest model, named string resources from the type and key pools (`arsc.rs`, `MAX_RES_STRINGS`); `dex/` (`model.rs`: the DEX model, versions 035 to 041 (041 containers walked header by header), id tables, class data, static values, code items and debug lines on request, `MAX_DEX_BYTES` 128 MiB, `MAX_DEX_FILES` 64; `mutf8.rs`; `opcodes.rs`: the 256 opcode slots with name, format and index kind; `insn.rs`: the Dalvik decoder (`Insn`, payloads, `MAX_INSNS_PER_METHOD`); `smali.rs`: the baksmali/apktool printer (`# annotations not shown`, `MAX_METHODS_PER_REQUEST`); `javalike.rs` over `cfg.rs` basic blocks: the Java-like view, `JAVALIKE_HEADER`, everything not rebuilt as `// smali:` lines; `xref.rs`: `build_xrefs`, `XrefIndex`, canonical keys across multidex, `MAX_XREF_EDGES`, `XREF_UNITS_PER_METHOD`, partial notes; test-only `testdex.rs`); `codeindex.rs` (every DEX string, class and method and every resource string value for the Strings search; no searching here); `elf.rs` (ELF32/ELF64 little-endian: sections, `.dynsym`/`.symtab`, imports, `DT_NEEDED`, exports, strings, JNI names, the `PT_DYNAMIC` fallback, PLT slots; test-only `testelf.rs`); `native.rs` (every `lib/<abi>/*.so`, one library in memory at a time, `MAX_SO_BYTES`, `MAX_LIBS`, a shared model budget); `disasm.rs` (one function: AArch64 through `yaxpeax-arm`, x86-64 and x86 through `iced-x86`, ARM32 refused, `MAX_DISASM_BYTES` 64 KiB, `MAX_DISASM_INSNS`, symbol and PLT annotations); seeded random, mutation and truncation tests for every parser; M7: `frameworks.rs` (framework detection from entry names and the first 16 bytes of the React Native bundle: Flutter, React Native/Hermes with its version, Xamarin/.NET MAUI, Unity IL2CPP/Mono, Cordova, Capacitor), `mapping.rs` (`RenameMap`, the comment map, the rename rule and the R8/ProGuard `mapping.txt` reader: 32 MiB, 64 KiB lines), `smali/` (the smali assembler: `lexer.rs`, `parser.rs` (a state machine with an explicit stack, at most 200 errors, 4 MiB of text), `asm.rs` (one `MethodAst` into code units, tries, handlers and debug lines); `parse_class` → `ClassAst`, `SmaliError`), `dex/write/` (the DEX IR reader and writer: `ir.rs` a whole DEX read into owned values, `intern.rs` sorted tables, `encode.rs` remapping and the replaced class, `layout.rs` the sections in map order; `rebuild_with_class`, `ReplaceSummary`, self-check by reading it back; limits of plan call 10), `zipwrite.rs` (our repack: unchanged entries byte-equal, stored entries aligned (4, `.so` 16 KiB), zip64 refused) and `sign/` (`mod.rs`, `block.rs`, `verify.rs`: APK Signature Scheme v2 and v3 signing and verifying over aws-lc-rs, RSA PKCS#1 SHA-256 (`0x0103`), the stripping-protection attribute; `sign_apk`, `verify_apk` fail closed on any cut or unknown part)
crates/aemu-testkit   dev-only fake emulator/adb helpers for tests (never shipped); M7: `fake_grpc.rs` answers the simulation RPCs and records each request, `fake_console.rs` records the `network`/`gsm` lines, `scripts.rs` holds canned device output (`uiautomator`, `dumpsys window`, `pm get-app-links`, `content`, `am get-inactive`, `dumpsys package`)
crates/aemu-mcp       the AI connection's transport (M7 F20), UI-free, depends on no crate of ours: `lib.rs` (`McpServer`, `McpToken` (32 random bytes as hex, redacted `Debug`, zeroized), `McpHandler` (`tools()`, `call()`), `ToolDef`, `ToolResult`, `Activity`), `http.rs` (MCP streamable HTTP on `127.0.0.1` at `/mcp`, JSON answers only, no SSE; the checks before the body: bearer token in constant time (401), any `Origin` 403, `Host` allow-list 403; GET 405, DELETE ends the session; logs only on/off and refusals by class), `jsonrpc.rs` (JSON-RPC 2.0 as hostile input: `initialize`, `ping`, `tools/list`, `tools/call`, else -32601), `session.rs` (`MCP-Session-Id` of 128 random bits, 8 sessions, 30 min idle), `limits.rs` (protocol versions 2025-11-25 and 2025-06-18, 64 KiB bodies, 16 KiB headers, 10 requests a second and 4 at once per session, 10 s per call, 256 KiB answers)
crates/aemu-app       egui UI (first run, library, wizard, device window, toolbar, shortcuts, dialogs, M6: `workbench/` (the workbench window: `mod.rs` the window and tabs, `nav.rs` Back/Forward (`MAX_NAV` 100) and the breadcrumb, `files.rs` the virtualised file tree and Hex tab, `code.rs` the Code tab (packages, classes in pages of 2 000, Smali, Java-like and Hex, links, Who calls this, Hook this, Copy as smali), `strings.rs` the Manifest, Resources and Strings tabs, `xrefs.rs` the Xrefs tab, `native.rs` the Native tab (paged tables of 5 000 rows, Disassembly, Hook this); every text through `clean`), `panels/` developer and researcher tabs (app detail, logcat and `logquery_bar.rs`, processes (the tree drawn with `guide_lines` and lit by `accent_level`, the row menu (a disabled item's reason as small text under it), the Properties window (a "—" field's reason as small text under its group) and Go to through `FilesJump`, which `context.rs` `apply_requested_folder` hands to the Files tab's `go_select`), files (`panels/files/`: `list.rs`, `keys.rs`, `menus.rs`, `pathbar.rs`, `places.rs`, `status.rs`, `kinds.rs`, `clipboard.rs` (Cut, Copy, Paste), `dnd.rs`, `props.rs`, `search.rs`, `recent.rs`; the toolbar has no Back, Forward or Up: history by keys, mouse and the `⋯` menu, the `..` row goes up; ⌘C and ⌘X copy paths and mark for Paste), the viewer (`panels/viewer/`: `open.rs`, `source.rs`, `save.rs`, `decode.rs`, `facts.rs`, `diffview.rs`) with `panels/editor.rs` (the text editor, our own undo, `MAX_SECRET_MARKS` 10 000), `panels/hexview.rs` and `panels/hexbuf.rs` (the hex widget in M6 Task 16's interface, editing optional), `panels/menu.rs` (shared menu items with a disabled item's reason as small text) and `panels/syntax/` (our bounded tokenizers, one pass each with a step budget, no syntect), `find.rs`, `panels/viewer/db/` the viewer's Database view (sidebar, Rows, Structure, Info, SQL, search, cell panel, Changes, the save dialog; `panels/database.rs` is gone), shell and terminal, adb, `clipboard.rs`, traffic with `traffic_filters.rs` (the Filters panel's query edits) and `highlight.rs` (body syntax colours), `intercept.rs` (the Intercept view; held items pulled light, the open one's body by id) and `rawedit.rs` (the raw head and body editor), `rules.rs` (the Match & Replace section), `repeater.rs` (the Repeater view and its tabs), `intruder.rs` (a Repeater tab's attack mode and consent dialog), `findings.rs` (the Findings view and report), `endpoints.rs` (the Map view: the Group by menu, the trees through `outer_ui`/`leaf_ui`, the Flat list on `table` with `FlatSort`, `group_query` for a group's Show flows), `compare.rs` (the Compare view), `wsview.rs` (the inspector's Messages tab), `timeline.rs` (the Timeline view, the Traffic and Logcat jumps and the log year rule), `h2tab.rs` (the inspector's HTTP/2 tab), `finding_explain.rs` (why a flow is a finding: the ⚑ column's hover and the Overview), M4: `app_report.rs` (the App analysis sections in the app detail view and the "Analyze an APK file..." window; every string through `clean`; M6: the component rows' launch buttons and one `LauncherForm`, and the collapsed Workbench section, whose counts come from a short summary session of its own (`WorkbenchProbe`: Open, `Summary`, then `Close`; a report that goes leaves a `Leftover` that `AppsView` closes, at once or when the open's id comes; answers no workbench window claims reach it through `DeviceWindow::workbench_update`), and "Open in workbench" (`WorkbenchSource::App` with the device window's key, opened by the app through `DeviceWindow::take_workbench`)), `launcher.rs` (M6: `LauncherForm`, `action_buttons`, `show_launcher`: decision 10's fields (Extras and "Projection, selection, sort" collapsed, provider fields marked sent as typed), the preview exactly as `preview_line` gives it, a field error naming its field with Run off, `NOTE_SHELL_USER` on Research devices, one `ToolCommand::Launch` per Run, the output through `sanitize_text` with a 24-hour time; off with `NO_DEVICE` in a file's report; `Debug` lengths only), `frida.rs` (the Frida tab: status and the license-gated download, the server switch and "Use with my tools", Unpin and Trace…, the run rows; state in `FridaTab`, never a token; M6: the bypass buttons beside Unpin with their reasons as text, a script run's Output panel (`traces.rs` `OutputView`, pulled once through `OutputSource` (`aemu_core::OutputProbe`) then fed by `RunUpdate::Output` batches) and `scripts.rs` (`ScriptsPane`: the list, the editor, Run saves then opens the consent once the store lists the SHA-256 of the text sent, `consent_text`, the ABI note of a native "Hook this"; only the selected name goes to `ui_state`)) and `traces.rs` (the trace view over a `TraceSource`: the device's traces and "From <file>" ones, 500-row pages, the filter, the selected call as plain text), `tlsreject.rs` (the Traffic tab's TLS rejections view: one card per group from `group_rejections`, rebuilt only when the rows or scope change and at most once a second; the app's facts asked once per app while its card shows and again for a new host; "Unpin and restart this app" with its outcome from the run's `spawned`/`ended`, frozen once it ends; not narrowed by the Flows filter)), `pickers.rs` file dialogs; Highlights: `panels/marks.rs` (`marked_job`, `marked_text`, `MarkCache`: text plus marks into an egui `LayoutJob`, the palette's backgrounds and contrast-safe text) and `panels/highlights.rs` (the Highlights tab: word editor, matches by word and source, Jump and gone rows, Show secret text, Copy matches, the badge); M5: `workspaces.rs` (the library's Workspaces section, New and Rename dialogs, a card's Open…), `reopen_dialog.rs` (the reopen dialog: a check box per step over the unfiltered plan, the CA and proxy rows through `install_step_for`/`proxy_step_for`, only the reply to its latest numbered `Plan` taken, the run's end from `Event::WorkspaceReopenEnded`, never from an error title), `export_dialog.rs` (the export dialog and the import report; every part name and report text through `plain`) and `panels/workspace.rs` (the Workspace tab, the header line above the tabs and the prompts before a close, a quit or Close workspace leaves flows, traces or captures unsaved; `ClosePrompt::workspace_only` for Close workspace, which `device_window.rs` handles as `TabRequest::CloseWorkspace`; `ViewState::begin_reopen` refuses Open… while a reopen's steps run)); M7: `panels/device/` (the Device tab after Processes, both kinds of device while running: `mod.rs` collapsible groups (only Location open at first), `location.rs` (points, saved points, routes played back, no map), `phone.rs` (calls, SMS, own number), `power.rs` (battery, Reset, Doze), `sensors.rs` (fingerprint, sensors, posture when there is a hinge), `network.rs` (speed, delay, cellular state, the Wi-Fi note), `screen.rs` (Inspect screen: the UI tree, the node outline mapped through the rotation, secure and overlay windows)), `panels/classes.rs` and `panels/watch.rs` (the Frida tab's Classes and Watched calls: values in full, never hidden, only Copy call), `panels/memsearch.rs` (Search memory… from the Processes row menu), `panels/keystore.rs` (the app detail's Keystore section), `panels/deeplinks.rs` (Deep links with Try, Check verification, Re-verify…), `panels/sweep.rs` (Sweep N activities…, the contact sheet, 360 px thumbnails made here with `image`, Save sheet…), `panels/assessment.rs` (MASVS tags, Not an issue…, Show suppressed, the Assessment report… preview), `panels/lab.rs` (the Workspace tab's Lab section and the pack author form), `panels/redirect.rs` (the Proxy redirect section's texts and consent; the Traffic tab's App column shows "(inferred)" except for `AppSource::Redirect`), `panels/patch.rs` (Edit smali…, Build with errors by line and the diff, Create patched APK…, Patched APKs, Install… with its confirm, Replace signing key…, Export signing certificate…), `mcp_settings.rs` (Settings › AI connection: the switch, Port, Copy connection details… behind its confirm, Replace token…, Activity); the workbench's Code tab gains Rename…, Comment…, Bookmark… (the Bookmarks menu in `nav.rs`), Import mapping.txt…, Call this… and Edit smali…; Copy all on Strings and Xrefs
proto/                emulator_controller.proto (Apache-2.0, vendored with its license)
docs/superpowers/     design specs and implementation plans
```

In M1 adb is a plain CLI wrapper around Google's `adb` binary (no `adb_client` crate).

## Working agreements

- This repo follows the app standards in `~/Desktop/code/tools/standards/STANDARDS.md` (rule IDs,
  severities). `claude-check --repo .` checks it; decisions and reasoned waivers go in `.claude-standards`.
- Plan before building; implement in small, tested steps (failing test first).
- Never commit secrets. `.env` files are gitignored; commit only `.env.example` with placeholders.
- **Private keys** (the CA identities' and, from M7, `apk-signing`; the AI connection's
  `mcp-token` too) live only in their owner-only files under `<data>/keys/` (read into the zeroizing
  `SecretBytes`); never in logs, MCP answers, settings, exports or crash reports: use redacting newtypes, and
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
- Local services (proxy and its transparent listeners, gRPC, adb, the AI connection) bind to
  `127.0.0.1` only; gRPC and the AI connection always authenticated. The app never contacts an AI
  service.
- No third-party network requests other than Google's SDK host and, from M4, Frida's pinned
  release files at `https://github.com/frida/frida/releases/download/<FRIDA_VERSION>/` with their
  redirects to `release-assets.githubusercontent.com` or `objects.githubusercontent.com` (never
  `api.github.com`); no telemetry.
- Run `/security-review` on changes to certificates, proxy, downloads or parsers.
- Keep CI (`.github/workflows/ci.yml`) green; record user-visible changes under "Unreleased" in
  `CHANGELOG.md`.
- Version 1.5.0 (in `VERSION`). Show it in the app (library footer and About window, read from that
  file). Bump it on every push that changes the app (patch: fixes, minor: features, major: breaking
  changes), and in the same commit move "Unreleased" under the new version and update the README's
  version and "What's new". Also keep `version` in `[package.metadata.packager]` of
  `crates/aemu-app/Cargo.toml` equal to `VERSION`.
- The README stays detailed: what it is, installation, configuration and settings, how-tos, and
  screenshots in a grid with a caption under each.
- The repo is public on GitHub (`jozeta/AndroidEmulator`, `main` protected). Push only when asked.
