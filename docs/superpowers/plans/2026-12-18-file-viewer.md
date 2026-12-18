# File Viewer, Editor and File Browser Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The Files tab becomes a traditional file browser (places sidebar, breadcrumb, status bar, sortable columns with icons, multi-select, keyboard, type-to-select, inline rename, Cut/Copy/Paste on the device, drag and drop, row and folder menus, Properties, Upload/Download, Search in files), and its viewer becomes an editor: syntax-coloured text with find and replace, a hex view and editor with inspector and strings, decode, compare, file facts, and a confirmed, verified, backed-up Save to the same device file.

**Architecture:**
- **`aemu-adb`** gets two bounded transports: `exec_in` (bytes on stdin to one quoted device line) and `exec_out_stream` (a streamed stdout reader that kills adb when dropped), plus `FsOp::{NewFile, Paste}` in its checked device script.
- **`aemu-platform`** gets `AppPaths::backups` and public owner-only folder and file helpers that use the Windows protected DACL (the key store's `winacl`).
- **`aemu-core`** gets UI-free logic: page reads (`dd`), file facts and properties, the text codec, find and replace, hex data (needle search, inspector, copy forms, strings, byte diff), decoders, the backup store, the save path (staging, `cat >`, SHA-256 checks), the Search-in-files engine over a streamed `tar`, Download to a chosen place, and Paste. The app reaches all of it through `aemu-core` re-exports.
- **`aemu-app`** gets the hex view widget (built to M6 Task 16's interface, editing optional), the syntax tokenizers, the text editor widget, the viewer (`panels/viewer/`), and the rebuilt Files tab (`panels/files/`).

**Tech Stack:** Rust 1.100, edition 2024, eframe/egui 0.38, tokio 1.54, `regex` 1, `flate2`, `base64` 0.22, `aws-lc-rs` (SHA-256), `tar` 0.4, `time`, all already in the workspace. **No new crate.** (syntect was rejected by the spec; `tokio-util`'s `io-util` feature is not needed: the stream bridge is our own.)

**Spec:** `docs/superpowers/specs/2026-12-18-file-viewer-design.md` (binding, every section through "a traditional file browser"). `CLAUDE.md` is binding (Decisions, Principles, working agreements). House style follows `docs/superpowers/plans/2026-12-18-m6-app-testing-toolkit.md`.

**Version:** none of these tasks bumps it. This feature ships in **1.4.0** together with M6, whose release task (M6 Task 22) sets the version; until then every user-visible change goes under "Unreleased" in `CHANGELOG.md`.

## Starting state and order

- Branch `m6-app-testing-toolkit` at 6a44da8 plus the spec commits after it (fa41778 is the last at writing). M6 is paused after its Task 2; this plan runs next, then M6 resumes at its Task 3.
- **Read the current code of every file a task modifies first.** Names written here as existing come from that commit: `device_argv`, `device_quote` (private in `aemu-adb` `lib.rs`), `validate_remote_path`, `protected_path`, `checked_target`, `checked_prefix`, `split_path`, `FS_SCRIPT`, `FsOp`, `Adb::{fs_op, exec_out_bytes, exec_out_to_file_counted, push, shell_with, shell_exec}`, `CappedOutput`, `TransferLimits`, `DataAccess::{for_path, prefix, wrap}`, `target`, `Target`, `fresh_marker`, `read_marked`, `pull_private`, `pull_private_with`, `publish`, `RemoveOnDrop`, `new_private_dir`, `FILE_HEAD_SCRIPT`, `FOLDER_TAR_SCRIPT`, `folder_tar_args`, `pull_folder`, `untar::{walk, read_extension, pax_path, MAX_ENTRIES}`, `cancel_signal`, `keys`, `ToolCommand`, `ToolUpdate`, `FileOpRequest`, `uerr`, `Content`, `view::{detect, ViewKind, pretty_json, pretty_xml, sha256_hex, plain_lines}`, `secrets::{scan, has_secret, redact_secrets, SCAN_LIMIT}`, `line_diff`, `Diff`, `MAX_DIFF_LINES`, `parse_axml`, `render_xml`, `FilesUi`, `DeviceUiState::bounded`, `without_secret`, `Highlighter`, `Mark`, `TextMarks`, `highlight::{Lang, Role, Span, spans, by_line, line_job, MAX_HIGHLIGHT}`, `ListNav`, `table::{show, Spec, TableOut, fit}`, `widgets::{TEXT_POPUP_CLOSE, text_menu_button, muted, truncate}`, processes' private `menu_item`/`small_note`/`PropsWindow`/`properties_window`, `Pick::Push`, `FilesView::{drop_folder, push_folder}`, `find::{FindView, find_access}`, `prepare_key_dir`, `create_key_file`, `winacl::{create_dir, protect_dir, create_file}`, `supervisor` and `commands.rs` `on_device_up` call sites, `devices::delete`. Where a name differs, use the real one and keep this plan's meaning.
- **Execution order is the task order; never in parallel.** T1 edits `aemu-adb`; T2–T11 edit `aemu-core` (`tools/mod.rs`, `lib.rs` each time); T12–T27 edit `aemu-app` (`panels/mod.rs`, `panels/files*`, `device_window.rs`).

## Decisions (the builder's calls the spec leaves open; each reversible)

1. **Reads.** The viewer's open answers the file's facts with its bytes: up to `EDIT_CAP` = 4 MiB (today's `VIEW_CAP`) in memory; a larger file opens read-only and paged. Pages are `HEX_PAGE` = 64 KiB, read with `dd if="$1" bs=65536 skip="$2" count="$3"` (page-aligned, no `iflag`), at most `MAX_PAGES_PER_READ` = 16 per request. The UI keeps at most 16 pages (1 MiB), least recently used out.
2. **Text or hex** (spec call 6). Text when the bytes decode without loss as UTF-8 (BOM or not), or as UTF-16 LE/BE with a BOM; Latin-1 only when the user picks it. Line endings: `Lf`, `CrLf` (every break is CRLF: edited as LF, written back as CRLF) or `Mixed` (left exactly as they are, no conversion). The BOM is kept. A save without edits writes identical bytes (tested for every encoding and ending).
3. **Syntax colours** come from our tokenizers over the first `MAX_EDITOR_SYNTAX` = 1 MiB of a text (the rest plain, with the note "Colours stop after the first 1 MiB"). Each tokenizer is one forward pass with a step counter of at most 4 steps per byte; past it the rest is plain. The format comes from the extension, then the content (first 8 KiB), and the user can change it.
4. **Undo** is ours, not egui's (Replace all and Format must be undoable): each change is stored as `(range, old, new)` from a common-prefix/suffix comparison, at most `MAX_UNDO_STEPS` = 1 000 steps and `MAX_UNDO_BYTES` = 64 MiB; the oldest go first. The keys Cmd/Ctrl+Z, Shift+Cmd+Z and Ctrl+Y are taken before the `TextEdit` sees them.
5. **Find** runs one engine: a plain needle is escaped into a `regex::Regex` (`(?i)` unless Case, `\b…\b` for Whole word), so plain and regex share the linear engine: pattern at most 1 KiB, `size_limit` and `dfa_size_limit` 1 MiB, at most `MAX_FIND_MATCHES` = 100 000 matches ("100 000+ matches"). Replace all is refused when the result would pass `EDIT_CAP`. Regex replacement uses `$1`-style groups.
6. **Shortcuts** (Cmd on macOS, Ctrl on Windows): S Save, F Find, Alt+F Replace, G / Shift+G next / previous, L Go to line (Go to offset in hex), Z / Shift+Z undo / redo (also Ctrl+Y). Hex: a visible Insert/Overwrite switch (the Insert key toggles it where there is one). Files: Cmd+[ / Cmd+] and Alt+Left / Alt+Right history, mouse back/forward (`PointerButton::Extra1`/`Extra2`), F5 / Cmd+R refresh, Cmd+L edit the path, Cmd+A all, Cmd+X/C/V, F2 rename, Delete or Cmd+Backspace delete, Backspace up, Menu key or Shift+F10 the menu, Enter open.
7. **Cmd+C in the list** does both things the spec names: it puts the selection's paths on the host clipboard as text (one per line) and marks the items for a device Paste (Copy). Cut marks for a move only.
8. **Paste** goes through one checked device script (`PASTE_SCRIPT`): both folders resolved with `cd -P`, both inside the user areas of `protected_path`, never into the item itself or below it, never into the folder the items came from ("Paste into another folder"), and source and destination must be reached the same way (one `DataAccess`; "Copying between two apps' folders needs root"). A replace removes the existing item first (`rm -rf`), then `cp -a` or `mv`. A Plan step asks the device which names exist before the confirm.
9. **Save** (spec call 1): staging folder `/data/local/tmp/aemu-edit-<16 hex>/` for root and for the shell user, `/data/data/<pkg>/cache/aemu-edit-<16 hex>/` for `run-as` (a leftover there is removed before that app's next save); write with `exec-in`; SHA-256 of staging, then a script that checks `test -L`/`test -f` again and does `cat -- staging > file`; SHA-256 of the file. The staging folder is removed on every way out and `/data/local/tmp/aemu-edit-*` is swept at the next device-up.
10. **Backups** (spec call 7): `<data>/backups/files/<device id>/<stamp>-<safe path>-<8 hex>.bak` with a sidecar `.json` (`{ path, size, sha256 }`; `made` is read from the stamp in the name), owner-only (0700/0600, the Windows protected DACL). `<stamp>` is UTC `YYYYMMDDTHHMMSSmmmZ` (19 characters, no dot); `<safe path>` keeps `[A-Za-z0-9._-]` (others `_`), cut to 96 bytes; `<8 hex>` is the first 8 hex of the path's SHA-256. Caps per device: `MAX_BACKUPS` = 200 and `MAX_BACKUP_BYTES` = 1 GiB, oldest out first, never the newest backup of a file open in a viewer (pinned), each removal counted in a note. A Restore first backs up what it replaces.
11. **Search in files** (spec Part 2): the folder streams as `tar` through `exec_out_stream` into a blocking scanner; nothing is unpacked. Each file is scanned in windows of 4 MiB with 4 KiB overlap (matches deduplicated by offset), so memory is bounded whatever the file size; a regex match longer than 4 KiB that crosses a window edge may be missed, and the results say "Searched in 4 MiB parts" when a file needed more than one. Depth, name globs, the largest-file limit and "skip binary files" (a NUL in the first 8 KiB) are applied on the host, so skipped files still count toward the bytes read; the results say so. Globs: at most 16, each at most 256 characters, `*` and `?` only, `!` excludes; matched on the name. Limits: total 1 GiB (ceiling 16 GiB), files 50 000 (ceiling 1 000 000), matches 2 000 and 50 per file (`MAX_FINDINGS`; a single-file hex search may ask up to `MAX_HEX_HITS` = 10 000), largest file 16 MiB (ceiling 16 GiB), depth unlimited up to 64.
12. **Excerpts** are at most 120 characters around the match, plain (`sanitize_line`), with the match as a char range; one that `has_secret` is drawn redacted until "Show secret text" (per window, never saved).
13. **Download** asks a file picker for one file and a folder picker otherwise; nothing is ever overwritten on the Mac (`publish` picks a free name and the notice names it). One download runs at a time (`keys::download()`), with progress and Cancel through `CancelTransfer`. "Pull" and "Save to Mac" and the old Pull confirm go; a folder's size stays unknown, so its row says "stops at 2 GiB".
14. **The ".." row** is drawn by the list, not stored in the listing; it is row 0 when the folder isn't `/`, never sorted or filtered, can be selected (for Enter) but offers no Rename, Delete, Download, Cut or Copy, and its right-click opens the folder menu.
15. **Kind** comes from the name only in the list (no reads): folder, link (with its target), and by extension text, code, image, archive/APK, database, binary/ELF, unknown. Icons are drawn with egui shapes (`kind_icon`), no image assets.
16. **The name filter** in the toolbar is new (the spec says "as today", but there is none today): case-insensitive substring on the shown name, never applied to "..".
17. **Highlights** words are marked in the viewer's text and hex ASCII (the same `Highlighter`, secret look first); the viewer adds no entries to the Highlights match list.
18. **Hashes and folder totals** are on request. Folder totals count with `find … | head -n 1000001 | wc -l` (capped at "1 000 000 or more") and run `du -sk` only below that cap.

## Global Constraints

- No new crate. `regex` stays in `aemu-core`; `aemu-app` depends only on `aemu-core` and `aemu-platform` among our crates and reaches every new type through `aemu-core` re-exports.
- Device file content, names, `ls`/`stat` output and `tar` streams are hostile input: plain text only (`sanitize_line`/`sanitize_text`), size-limited, never rendered (HTML and SVG show as source) or executed. Parser modules in `aemu-core` have `#![deny(clippy::indexing_slicing)]` at module level (`#[deny]` on the module) and seeded random-input tests that never panic.
- **Work is bounded by counters, not the clock:** every host-side scan, tokenizer, decode, diff and search has a byte budget and a step or match cap, and every cap that cuts says so in visible text. Device I/O keeps its existing timeouts.
- Nothing is hover-only: reasons and meanings are small text under what they explain (the Processes menu's pattern). Popups with a text field use `widgets::TEXT_POPUP_CLOSE` (`text_menu_button`).
- Device commands are one quoted line through `device_argv` (`shell`, `exec-out`, `exec-in`); every path and name is its own argument after `--`; a name with a control character is refused.
- Focus in the Files list or the viewer never sends keys to the device.
- Backups and every file we write on the host are owner-only (0700 folders, 0600 files; on Windows the protected DACL), never in a workspace export, never logged. File contents, excerpts, find patterns and decoded output stay out of `tracing`; `Debug` of new types that carry them shows lengths only.
- Writes happen only after a confirm naming the file and the device, only to the file that was opened (never through a link), and are verified by SHA-256.
- TDD in every task: failing tests first, with the names and exact values given. Every command runs with `PATH="/opt/homebrew/opt/rustup/bin:/opt/homebrew/bin:$PATH"`. Before every commit: `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`.
- Commit author `25682725+jozeta@users.noreply.github.com`, no AI attribution; stage only the files the task touched; keep `.gitignore` current.
- `/security-review` runs after T1, T2, T6, T7, T8, T9 and T11 (device commands, writes, hostile streams). `/code-review high` runs before the branch leaves the machine.
- Docs (README how-tos, CHANGELOG, CLAUDE.md Layout and Decisions, SECURITY.md) are written in T27, not per task.

## Review Focus

1. **Line endings and odd text** (a file with mixed CRLF and LF, a lone CR, a UTF-8 BOM, a UTF-16 BOM with an odd byte count, a NUL inside UTF-8): opening and saving with no edits must write identical bytes; mixed endings stay mixed. Tests: T4 `no_edit_roundtrip_is_identical_for_every_form`, `lone_cr_is_mixed`, `odd_utf16_length_is_not_text`.
2. **Hostile names through device lines** (`a b`, `it's`, `$(reboot)`, `-rf`, a trailing space, a newline, U+202E): Save, Paste, Properties and Search must treat each as one argument, refuse control characters, and draw them plain. Tests: T1 `exec_in_line_keeps_quotes`, `paste_names_are_one_argument`; T3 `properties_of_hostile_names`; T7 `save_refuses_newline_path`; T8 `tar_names_with_control_chars_reported_not_openable`.
3. **Hostile or broken tar streams** (a 50 GB size header, 100 000 empty files, PAX/GNU long names, a FIFO or device node, a stream cut mid-file): the scan stops at its caps with a note and reports skipped items; nothing is written to disk. Tests: T8 `huge_size_header_is_skipped_by_budget`, `entry_cap_stops_with_note`, `cut_stream_keeps_matches_so_far`, `special_files_counted_skipped`.
4. **The device fails mid-save** (storage full during `cat >`, the file becomes a link, adbd restarts): the error says what happened, the edits stay open, Restore backup is offered when the file was touched, and the staging folder is gone. Tests: T7 `disk_full_in_place_keeps_edits_and_offers_restore`, `became_link_at_write_time_is_refused`, `staging_removed_on_every_failure`, `device_up_sweeps_staging`.
5. **A 4 MiB minified JSON on one line** and a 100 000-line log in the editor: one layout per change, colours capped with the note, wrap and go to line still work. Tests: T15 `one_line_4_mib_lays_out_once_per_change`, `colours_stop_after_1_mib_with_note`, `go_to_line_100000`.

---

### Task 1: adb transports and device file operations

**Files:** Create `crates/aemu-adb/src/execio.rs`. Modify `crates/aemu-adb/src/{lib.rs,ops.rs}`.

**Interfaces:**
- Produces:
  - `pub const EXEC_IN_CAP: usize = 4 * 1024 * 1024;`
  - `impl Adb { pub async fn exec_in(&self, serial: &str, args: &[&str], bytes: &[u8], timeout: Duration) -> Result<CappedOutput, AdbError> }`: `device_argv(serial, "exec-in", args)`, stdin piped and closed after the bytes, stdout kept up to 64 KiB, `TooLarge { limit }` past `EXEC_IN_CAP` before spawning.
  - `pub struct ExecOutStream` (`tokio::io::AsyncRead`; owns the child with `kill_on_drop`; `pub async fn finish(self) -> Result<(), AdbError>` waits and reports a non-zero exit with stderr cut to 2 KiB); `impl Adb { pub async fn exec_out_stream(&self, serial: &str, args: &[&str]) -> Result<ExecOutStream, AdbError> }`.
  - `FsOp::NewFile(String)` (`: > "./$2"` after the existing exists check, exit 68), and `FsOp::Paste { items: Vec<String>, dest: String, mode: PasteMode, replace: bool }` with `pub enum PasteMode { Copy, Move }`, run as one `PASTE_SCRIPT` per item (decision 8): `$1` source folder, `$2` name, `$3` destination folder, `$4` `copy|move`, `$5` `0|1`. Exit codes: 64 bad name, 66 folder can't be entered, 67 outside user storage, 68 exists (replace 0), 69 into itself or its own folder, 72 `cp`/`mv` failed.
  - `impl Adb { pub async fn paste_conflicts(&self, serial, prefix: &[String], items: &[String], dest: &str) -> Result<Vec<String>, AdbError> }`: the item names that already exist in `dest` (one script, NUL-separated answer, at most `MAX_ITEMS`).

- [ ] **Step 1: Failing tests** (`aemu-testkit` fake adb recording argv and stdin):
  - `exec_in_sends_one_line_and_the_bytes`: argv is `-s emulator-5554 exec-in "'sh' '-c' 'cat > \"$1\"' 'sh' '/data/local/tmp/x'"` and the fake's stdin equals the 3 bytes `[0, 255, 10]`;
  - `exec_in_line_keeps_quotes`: the path `/sdcard/it's $(reboot)` arrives as the one device argument `it's $(reboot)` (the fake runs the line through `sh`);
  - `exec_in_over_cap_is_refused_before_spawn` (4 MiB + 1 → `TooLarge { limit: 4194304 }`, no spawn recorded);
  - `exec_out_stream_reads_all_bytes` (1 MiB from the fake arrives intact), `dropping_the_stream_kills_adb` (the fake's pid is gone within 2 s), `finish_reports_exit_code`;
  - `new_file_refuses_existing_name` (exit 68 → `DeviceRefused`), `new_file_outside_user_area_is_protected`;
  - `paste_names_are_one_argument` (`-rf`, `a b`, `x;reboot`), `paste_into_itself_refused` (exit 69), `paste_same_folder_refused`, `paste_replace_removes_then_copies`, `paste_conflicts_lists_existing_names`, `paste_control_char_name_refused_before_sending`.
- [ ] **Step 2: Run** `cargo test -p aemu-adb execio paste new_file` → FAIL.
- [ ] **Step 3: Implement** `exec_in`, `ExecOutStream`, `FsOp::NewFile`, `FsOp::Paste`, `PASTE_SCRIPT` and `paste_conflicts` (the source and destination folders checked in Rust with `checked_target` first, then resolved and checked again in the script as `FS_SCRIPT` does).
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Add exec-in, streamed exec-out, new file and paste to adb`.

### Task 2: Page reads and file facts in the core

**Files:** Create `crates/aemu-core/src/tools/fileread.rs`. Modify `crates/aemu-core/src/{tools/files.rs,tools/mod.rs,tools/access.rs,view.rs,lib.rs}`.

**Interfaces:**
- Consumes: T1 nothing new; `exec_out_bytes`, `fresh_marker`, `read_marked`, `DataAccess`.
- Produces:
  - `pub const EDIT_CAP: usize = 4 * 1024 * 1024; pub const HEX_PAGE: u64 = 64 * 1024; pub const MAX_PAGES_PER_READ: u32 = 16;` (`VIEW_CAP` becomes an alias of `EDIT_CAP`).
  - `pub enum FileType { Elf, Dex, Png, Jpeg, Gif, Webp, Sqlite, Zip, Gzip, Axml, Abx, Text, Unknown }` with `pub fn file_type(head: &[u8]) -> FileType` (magics: `\x7fELF`, `dex\n`, `\x89PNG`, `\xff\xd8\xff`, `GIF8`, `RIFF....WEBP`, `SQLite format 3\0`, `PK\x03\x04`, `\x1f\x8b`, AXML `03 00 08 00`, ABX `ABX\0`; Text when the first 8 KiB has no NUL and decodes as UTF-8) and `label()`.
  - `pub struct FileFacts { pub size: u64, pub link_target: Option<String>, pub regular: bool, pub mode: String, pub owner: String, pub group: String, pub label: Option<String>, pub modified: String, pub file_type: FileType }` (`Debug` plain; values sanitized and cut to 4 096 bytes).
  - `pub enum AccessKind { Root, Shell, RunAs(String) }` and `pub fn access_kind(root: bool, path: &str) -> AccessKind` (the same rule as `DataAccess::for_path`, which now calls it).
  - `ToolCommand::ReadFile { path }` now answers `ToolUpdate::FileContent { path, facts: FileFacts, bytes, truncated, sha256: Option<String> }` (`sha256` only when the whole file arrived); `ToolCommand::ReadPages { path, first: u64, count: u32 }` → `ToolUpdate::FilePages { path, first, bytes: Content<Vec<u8>>, total: u64 }` or `FileReadFailed`; `FileOpRequest::NewFile { parent, name }`.
  - The stat script `FACTS_SCRIPT` (one `sh -c`, marker last): `stat -c '%s/%F/%a/%U/%G/%Y' -- "$1"`, `stat -c %C` (empty when unsupported), `[ -L "$1" ] && readlink -- "$1"`, NUL-separated.

- [ ] **Step 1: Failing tests:** `file_type_magics` (each magic above, plus `b"hello"` → `Text`, `[0, 1]` → `Unknown`), `abx_is_not_axml`, `facts_parse_regular_file` (size `1234`, mode `660`, owner `u0_a123`, label `u:object_r:app_data_file:s0:c123`), `facts_parse_link_keeps_target_plain` (target with U+202E drawn escaped), `facts_missing_label_is_none`, `facts_garbage_is_an_error_not_a_panic` (seeded random 2 000 inputs), `read_pages_uses_dd_with_page_numbers` (argv holds `'dd' 'if=…'`-free form: `sh -c FILE_PAGES_SCRIPT sh <path> 3 2 <marker>` for `first 3, count 2`), `read_pages_over_16_refused`, `read_pages_last_page_short`, `read_file_sends_sha256_only_when_whole` (a 10-byte file → `Some("…")` equal to `sha256_hex`; 4 MiB + 1 → `None`, `truncated: true`), `access_kind_matches_data_access` (the four existing `access.rs` tables), `new_file_request_checks_name`.
- [ ] **Step 2: Run** `cargo test -p aemu-core fileread access` → FAIL.
- [ ] **Step 3: Implement** in `fileread.rs`; `read_file` runs the facts script first, then reads up to `EDIT_CAP + 1` bytes.
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Read device files by page and with their facts`.

### Task 3: Properties in the core

**Files:** Create `crates/aemu-core/src/tools/props.rs`. Modify `crates/aemu-core/src/{tools/mod.rs,lib.rs}`.

**Interfaces:**
- Consumes: T2 `FileFacts`, `FACTS_SCRIPT`, `file_type`, `access_kind`.
- Produces:
  - `ToolCommand::FileProperties { path, hashes: bool, totals: bool }` → `ToolUpdate::FileProperties(Box<FileProperties>)` or `ToolUpdate::FilePropertiesFailed { path, error }`.
  - `pub struct FileProperties { pub path: String, pub facts: FileFacts, pub head_type: FileType, pub hashes: Option<Hashes>, pub hashes_error: Option<String>, pub totals: Option<FolderTotals>, pub totals_error: Option<String>, pub access: AccessKind }`, `pub struct Hashes { pub md5: String, pub sha1: String, pub sha256: String }`, `pub struct FolderTotals { pub items: u64, pub items_capped: bool, pub kib: Option<u64> }`, `pub const MAX_TOTAL_ITEMS: u64 = 1_000_000;`.
  - Hashes: toybox `md5sum`, `sha1sum`, `sha256sum` over the file through the same access; each answer's first token must be exactly 32, 40, 64 lowercase hex digits, else `hashes_error` names the tool. Type from the first 4 KiB (`FILE_HEAD_SCRIPT`). Totals (decision 18).

- [ ] **Step 1: Failing tests:** `hashes_parsed_by_length` (`d41d8cd98f00b204e9800998ecf8427e  /x` → md5 ok; a 31-digit token → `hashes_error: Some("md5sum gave no hash")`), `hash_line_with_hostile_path_reads_only_first_token`, `totals_capped_at_one_million` (fake prints `1000001` → `items: 1000000, items_capped: true, kib: None`), `totals_run_du_below_cap` (`42` and `du` `128\t.` → `kib: Some(128)`), `properties_of_hostile_names` (`-x`, `a\nb` refused, `it's` one argument), `folder_has_no_hashes`, `play_store_app_data_uses_run_as` (argv starts `run-as com.x`).
- [ ] **Step 2: Run** `cargo test -p aemu-core props` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Read file and folder properties with hashes and totals`.

### Task 4: Text codec, find and replace, format and minify

**Files:** Create `crates/aemu-core/src/{textcodec.rs,textfind.rs}`. Modify `crates/aemu-core/src/{view.rs,lib.rs}`.

**Interfaces:**
- Produces:
  - `pub enum TextEncoding { Utf8, Utf8Bom, Utf16LeBom, Utf16BeBom, Latin1 }`, `pub enum LineEnding { Lf, CrLf, Mixed, None }`, `pub struct DecodedText { pub text: String, pub encoding: TextEncoding, pub ending: LineEnding }`.
  - `pub fn decode_text(bytes: &[u8]) -> Option<DecodedText>` (decision 2; `None` when not lossless), `pub fn decode_latin1(bytes: &[u8]) -> DecodedText`, `pub fn encode_text(text: &str, encoding: TextEncoding, ending: LineEnding) -> Result<Vec<u8>, EncodeError>` (`EncodeError::NotLatin1 { at: usize }` for a char above U+00FF).
  - `pub struct FindQuery { pub pattern: String, pub case: bool, pub whole_word: bool, pub regex: bool }`, `pub struct FindResult { pub ranges: Vec<Range<usize>>, pub more: bool }`, `pub enum FindError { TooLong, Invalid(String), TooBig }`, `pub fn find_all(text: &str, q: &FindQuery) -> Result<FindResult, FindError>`, `pub fn replace_all(text: &str, q: &FindQuery, with: &str) -> Result<(String, usize), FindError>`, `pub fn replace_one(text: &str, at: Range<usize>, q: &FindQuery, with: &str) -> Result<String, FindError>`; constants `MAX_FIND_PATTERN` = 1 024, `MAX_FIND_MATCHES` = 100 000 (decision 5).
  - `view.rs`: `pub fn minify_json(text: &str) -> Option<String>`, `pub fn minify_xml(text: &str) -> Option<String>` (whitespace-only text between tags dropped; comments, CDATA and text kept), within `MAX_PRETTY_INPUT`.

- [ ] **Step 1: Failing tests:**
  - codec: `no_edit_roundtrip_is_identical_for_every_form` (UTF-8, UTF-8 BOM, UTF-16 LE/BE BOM, Latin-1 × LF, CRLF, mixed, none, each `encode_text(decode(b)) == b`), `crlf_edits_as_lf_and_saves_as_crlf` (`"a\r\nb\r\n"` → text `"a\nb\n"`, re-encoded equal), `lone_cr_is_mixed`, `invalid_utf8_is_not_text`, `utf16_without_bom_is_not_text`, `odd_utf16_length_is_not_text`, `latin1_refuses_euro_sign` (`NotLatin1 { at: 1 }` for `"a€"`), `random_bytes_never_panic`;
  - find: `plain_is_case_insensitive_by_default` (`"Ab ab AB"`, `ab` → 3 ranges `[0..2, 3..5, 6..8]`), `whole_word` (`"cat concat"` → `[0..3]`), `regex_groups_in_replace` (`(\w+)=(\w+)` → `$2=$1` on `"a=b"` → `"b=a"`, count 1), `matches_capped_at_100000` (`"a".repeat(100_001)` → 100 000 and `more`), `pattern_over_1_kib_refused`, `replace_all_over_edit_cap_refused` (`TooBig`), `empty_matches_skipped`;
  - minify: `minify_json` (`"{\n  \"a\": [1, 2]\n}"` → `{"a":[1,2]}`), `minify_xml_keeps_text_and_comments`.
- [ ] **Step 2: Run** `cargo test -p aemu-core textcodec textfind minify` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Decode, find, replace, format and minify text`.

### Task 5: Hex data: needles, inspector, copy forms, strings, byte diff and decoders

**Files:** Create `crates/aemu-core/src/{hexdata.rs,transform.rs}`. Modify `crates/aemu-core/src/lib.rs`.

**Interfaces:**
- Produces (these are M6 Task 10's shared pieces too):
  - `pub enum HexFile { Device { path: String } }` (M6 T10 adds `Apk(String)` and `Entry(String)`); `pub enum HexNeedle { Bytes(Vec<Option<u8>>), Utf8(String), Utf16le(String) }` (at most 256 bytes or characters); `pub const MAX_HEX_HITS: usize = 10_000;`.
  - `pub struct NeedleScan` (a streaming matcher: `new(&HexNeedle)`, `feed(&mut self, offset: u64, chunk: &[u8], out: &mut Vec<u64>, cap: usize)`, carrying `len − 1` bytes across chunks) and `pub fn find_in(bytes: &[u8], needle: &HexNeedle, cap: usize) -> (Vec<u64>, bool)`.
  - `pub struct Inspected { pub rows: Vec<(&'static str, String)> }`, `pub fn inspect(bytes: &[u8]) -> Inspected` for the bytes at the cursor: int8/uint8, int16/uint16/int32/uint32/int64/uint64 each LE and BE, float32 and float64 LE/BE, Unix time seconds and milliseconds (UTC, `time`; out of range → "—"); a type that needs more bytes than are left shows "—".
  - `pub enum CopyForm { Hex, Base64, CArray, PythonBytes }`, `pub const MAX_COPY: usize = 1024 * 1024;`, `pub fn copy_as(bytes: &[u8], form: CopyForm) -> Result<String, CopyTooLarge>`.
  - `pub struct StringRun { pub offset: u64, pub utf16: bool, pub text: String, pub cut: bool }`, `pub fn strings_in(bytes: &[u8], base: u64, min_len: usize, out: &mut Vec<StringRun>, cap: usize)` (printable ASCII `0x20–0x7e` plus tab; UTF-16 LE runs of those; `min_len` 2..=64, default 4; text cut at 256 characters; `MAX_STRING_RUNS` = 50 000).
  - `pub struct ByteDiff { pub ranges: Vec<(u64, u64)>, pub len_a: u64, pub len_b: u64, pub more: bool }`, `pub fn byte_diff(a: &[u8], b: &[u8], max_ranges: usize) -> ByteDiff` (positionwise; differing runs as `(offset, len)`; `MAX_DIFF_RANGES` = 10 000).
  - `transform.rs`: `pub enum DecodeKind { Base64, Hex, Url, Gzip, Zlib }`, `pub struct Decoded { pub bytes: Vec<u8>, pub cut: bool, pub text: Option<String> }`, `pub fn decode(input: &[u8], kind: DecodeKind) -> Result<Decoded, String>` (input at most 4 MiB, output at most `MAX_DECODED` = 4 MiB, inflate stopped at the cap with `cut`; `text` when the output decodes as UTF-8).

- [ ] **Step 1: Failing tests:** `needle_wildcards` (`[0xde, ?, 0xef]` in `de ad ef de 00 ef` → `[0, 3]`), `needle_across_chunks` (needle split by a 1-byte chunk boundary found once), `utf16le_needle`, `hits_capped` (cap 3 → 3 hits and `more`), `inspect_values` (`01 00 00 00 00 00 00 00`: uint32 LE `1`, BE `16777216`; time seconds of `00 00 00 00` → `1970-01-01 00:00:00 UTC`), `inspect_short_tail_shows_dash`, `copy_forms` (`[0xde, 0xad]`: Hex `de ad`, Base64 `3q0=`, C `{ 0xde, 0xad }`, Python `b'\xde\xad'`), `copy_over_1_mib_refused`, `strings_ascii_and_utf16` (`"\0hello\0"` and `h\0i\0!\0!\0` with min 4 → `hello` at 1, `hi!!` utf16), `strings_capped_and_cut`, `byte_diff_ranges` (`abcd` vs `abXdY` → ranges `[(2, 1)]`, `len_b 5`), `decode_each_kind` (`aGk=` → `hi`; `6869`; `a%20b`; a gzip and a zlib of `hi`), `gzip_bomb_stops_at_cap` (10 MiB of zeros compressed → 4 MiB, `cut`), `random_inputs_never_panic` (all functions, seeded).
- [ ] **Step 2: Run** `cargo test -p aemu-core hexdata transform` → FAIL.
- [ ] **Step 3: Implement.** Module-level `#![deny(clippy::indexing_slicing)]` on both.
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Add hex needles, the data inspector, copy forms, strings, byte diff and decoders`.

### Task 6: The backup store

**Files:** Create `crates/aemu-core/src/filebackup.rs`, `crates/aemu-platform/src/private.rs`. Modify `crates/aemu-platform/src/{paths.rs,lib.rs,keystore/file.rs}`, `crates/aemu-core/src/{devices.rs,commands.rs,lib.rs}`.

**Interfaces:**
- Produces:
  - `aemu_platform::{ensure_owner_only_dir, create_owner_only_file}` (Unix: `ensure_private_dir`/`create_private_file`; Windows: `winacl::create_dir` + `protect_dir`, `winacl::create_file`); `prepare_key_dir` and `create_key_file` call them. `AppPaths::backups` = `<root>/backups`, made by `ensure_dirs` with `ensure_owner_only_dir`.
  - `pub struct BackupStore` (`new(root: PathBuf)`), `pub struct BackupInfo { pub id: BackupId, pub path: String, pub size: u64, pub sha256: String, pub made: OffsetDateTime }`, `pub struct BackupId(String)` (the file stem; validated `[0-9TZ.]{19}-[A-Za-z0-9._-]{1,96}-[0-9a-f]{8}` on use).
  - `fn put(&self, device: &str, path: &str, bytes: &[u8], pinned: &[String]) -> Result<(BackupInfo, PruneNote), io::Error>`, `fn list(&self, device: &str, path: &str) -> Vec<BackupInfo>` (newest first), `fn read(&self, device: &str, id: &BackupId) -> io::Result<Vec<u8>>` (size checked against the sidecar, at most `EDIT_CAP`), `fn delete_device(&self, device: &str)`, `fn usage(&self) -> (u64 /* bytes */, u64 /* files */)`, `fn delete_all(&self)`. `pub struct PruneNote { pub removed: u32 }`; constants `MAX_BACKUPS` = 200, `MAX_BACKUP_BYTES` = 1 GiB.
  - `Command::FileBackups(BackupsCommand)` with `BackupsCommand::{Usage, DeleteAll}` → `Event::FileBackups { bytes: u64, files: u64 }`.
  - `devices::delete` calls `delete_device`.

- [ ] **Step 1: Failing tests:** `backup_file_and_sidecar_are_owner_only` (Unix modes 0700/0600), `name_is_stamp_safe_path_and_hash` (`/data/data/com.x/shared_prefs/a b.xml` → ends `-_data_data_com.x_shared_prefs_a_b.xml-<8 hex>.bak`), `list_is_newest_first_for_that_path_only`, `prune_oldest_past_200` (201 puts → 200 left, note `removed: 1`), `prune_past_1_gib`, `pinned_newest_never_pruned`, `read_refuses_size_mismatch`, `bad_backup_id_refused` (`../x`), `delete_device_removes_folder`, `usage_and_delete_all`, `link_in_backup_folder_is_not_followed` (a symlink named like a backup is skipped by `list` and refused by `read`), `backups_are_outside_workspaces` (`AppPaths::backups` isn't under `workspaces`); Windows-only `backup_dir_has_protected_dacl` (`#[cfg(windows)]`).
- [ ] **Step 2: Run** `cargo test -p aemu-core filebackup && cargo test -p aemu-platform private` → FAIL.
- [ ] **Step 3: Implement.** Sidecars are written atomically (`.tmp` then rename).
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Keep owner-only backups of edited device files`.

### Task 7: Save, conflict and restore

**Files:** Create `crates/aemu-core/src/tools/save.rs`. Modify `crates/aemu-core/src/{tools/mod.rs,supervisor.rs,commands.rs,lib.rs}`.

**Interfaces:**
- Consumes: T1 `exec_in`; T2 `FACTS_SCRIPT`, `EDIT_CAP`; T6 `BackupStore`.
- Produces:
  - `ToolCommand::SaveFile(SaveRequest)` with `pub struct SaveRequest { pub path: String, pub bytes: Content<Vec<u8>>, pub opened_sha256: String, pub overwrite_changed: bool, pub backup: bool, pub pinned: Vec<String>, pub request: u64 }` (`Debug` shows lengths only).
  - `ToolCommand::ListBackups { path }` → `ToolUpdate::Backups { path, list: Vec<BackupInfo> }`; `ToolCommand::RestoreBackup { path, id: BackupId, request }`; `ToolCommand::ReadBackup { path, id }` → `ToolUpdate::BackupContent { path, id, bytes }`.
  - Answers: `ToolUpdate::FileSaved { path, request, sha256: String, backup: Option<BackupInfo>, pruned: u32 }`; `ToolUpdate::SaveConflict { path, request }` ("This file changed on the device since you opened it"); `ToolUpdate::SaveFailed { path, request, error: UserError, touched: bool }` (`touched`: the in-place write started, so Restore backup is offered).
  - `pub(crate) fn on_device_up(core, id)` sweeps `/data/local/tmp/aemu-edit-*` (one fixed script), called beside `frida::on_device_up` at all three sites.
  - Steps (decision 9), in order: path checks (`validate_remote_path`, no control characters); facts: a link → refused "This is a link to <target>; open the target to edit it", not regular → refused; device SHA-256 vs `opened_sha256` (unless `overwrite_changed`); the backup (when `backup`, from a read of at most `EDIT_CAP + 1` bytes; a longer file counts as changed); staging made (`umask 077; mkdir -- "$1"`); `exec_in` `cat > "$1"`; staging SHA-256; the in-place script (exit 70 link, 71 not regular, 72 write failed); file SHA-256; staging removed by a guard that spawns the `rm -rf` on drop.

- [ ] **Step 1: Failing tests** (fake adb scripting each step's answer): `save_happy_path_order` (the recorded command kinds in order: facts, sha, read, mkdir, exec-in, sha, write, sha, rm), `no_backup_when_not_first_write`, `changed_on_device_answers_conflict`, `overwrite_anyway_skips_conflict_and_backs_up_device_version`, `link_is_refused_with_target`, `became_link_at_write_time_is_refused` (exit 70, `touched: false`), `staging_hash_mismatch_fails_before_touching_file`, `disk_full_in_place_keeps_edits_and_offers_restore` (exit 72 → `SaveFailed { touched: true }`), `final_hash_mismatch_says_so` (title "The file on the device doesn't match what was saved"), `staging_removed_on_every_failure` (each failure above records the `rm -rf`), `run_as_stages_in_app_cache` (`/data/data/com.x/cache/aemu-edit-<16 hex>`, and the `rm -rf cache/aemu-edit-*` before it), `save_refuses_newline_path`, `restore_backs_up_current_then_writes_backup_bytes`, `device_up_sweeps_staging`, `debug_of_save_request_shows_lengths`.
- [ ] **Step 2: Run** `cargo test -p aemu-core save` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Save device files through a verified staging copy with backups`.

### Task 8: The Search-in-files engine

**Files:** Create `crates/aemu-core/src/filesearch/{mod.rs,engine.rs,glob.rs,tarwalk.rs}`. Modify `crates/aemu-core/src/{tools/untar.rs,lib.rs}`.

**Interfaces:**
- Consumes: T4 `FindQuery` escaping rules; T5 `NeedleScan`, `HexNeedle`; `untar`'s raw entry header reading.
- Produces:
  - `tarwalk.rs`: `pub(crate) fn walk_entries<R: Read>(r: R, max_entries: u64, budget: &mut ByteBudget, cancel: &AtomicBool, f: impl FnMut(EntryHead, &mut dyn Read) -> Result<(), WalkError>) -> Result<WalkStats, WalkError>`, sharing `read_extension`/`pax_path` with `untar::walk` (factored, `untar` tests unchanged). `EntryHead { pub name: Vec<u8>, pub size: u64, pub kind: EntryKind }`.
  - `pub enum SearchKind { Text, Regex, Hex }`, `pub enum SearchEncoding { Utf8, Utf16Le, Utf16Be, Latin1 }`, `pub struct FileSearchSpec { pub root: String, pub pattern: String, pub kind: SearchKind, pub case: bool, pub whole_word: bool, pub encodings: Vec<SearchEncoding>, pub include: Vec<String>, pub exclude: Vec<String>, pub max_depth: Option<u32>, pub skip_binary: bool, pub limits: SearchLimits }`, `pub struct SearchLimits { pub max_bytes: u64, pub max_files: u64, pub max_matches: usize, pub max_per_file: usize, pub largest_file: u64 }` with `DEFAULT` (decision 11) and `pub fn check(&self) -> Result<(), &'static str>` against the ceilings.
  - `pub struct FileMatch { pub path: String, pub openable: bool, pub offset: u64, pub line: Option<u32>, pub encoding: SearchEncoding, pub excerpt: String, pub hit: Range<usize> /* chars of excerpt */, pub secret: bool }` (`Debug` without the excerpt); `pub struct SearchStats { pub files: u64, pub bytes: u64, pub skipped_large: u64, pub skipped_binary: u64, pub skipped_filtered: u64, pub skipped_special: u64, pub parts: bool, pub stopped: Option<&'static str> }`.
  - `pub fn scan_tar<R: Read>(r: R, spec: &FileSearchSpec, cancel: &AtomicBool, emit: impl FnMut(Vec<FileMatch>)) -> SearchStats` (matches emitted in batches of at most 200). Paths are `<root>/<tar name without ./<top>>`.

- [ ] **Step 1: Failing tests** (tar archives built in memory with the `tar` crate's `Builder`):
  - `text_case_and_whole_word`, `regex_over_bytes_utf8` (`tok[a-z]+=\w+` finds `token=abc` at offset 6, line 2), `hex_with_wildcards`;
  - `utf16le_and_be_and_latin1_each_once` (a file holding `secret` in UTF-16 LE: found only with UTF-16 LE chosen, encoding reported), `default_encodings_are_utf8_and_utf16le`;
  - `glob_include_exclude` (`*.xml`, `!*.so`), `depth_limit` (depth 1 skips `a/b/c.txt`), `largest_file_skipped_and_counted`, `skip_binary_off_by_default`;
  - `caps` (`max_per_file` 50, total 2 000 with `stopped: Some("2 000 matches")`, files 50 000, bytes 1 GiB checked with a counting reader), `window_overlap_finds_match_across_4_mib_edge` and `parts_flag_set`;
  - `cancel_stops_at_once`, `excerpt_120_chars_and_hit_range`, `secret_excerpt_flagged`;
  - Review Focus 3: `huge_size_header_is_skipped_by_budget`, `entry_cap_stops_with_note`, `cut_stream_keeps_matches_so_far`, `special_files_counted_skipped`, `tar_names_with_control_chars_reported_not_openable`, `random_streams_never_panic`.
- [ ] **Step 2: Run** `cargo test -p aemu-core filesearch untar` → FAIL.
- [ ] **Step 3: Implement.** Module-level `#![deny(clippy::indexing_slicing)]`.
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Search streamed folders for text, regex and bytes in several encodings`.

### Task 9: Search, strings and file-search commands

**Files:** Create `crates/aemu-core/src/tools/{searchcmd.rs,streamread.rs}`. Modify `crates/aemu-core/src/{tools/mod.rs,ui_state.rs,lib.rs}`.

**Interfaces:**
- Consumes: T1 `exec_out_stream`; T8 `scan_tar`; T5 `strings_in`, `NeedleScan`.
- Produces:
  - `streamread.rs`: `pub(crate) fn blocking_reader(stream: ExecOutStream) -> (ChannelReader, JoinHandle<()>)` (an async pump sends 64 KiB chunks through `std::sync::mpsc::sync_channel(16)`; `ChannelReader: std::io::Read`; dropping the reader stops the pump, which drops the stream and so kills adb).
  - `ToolCommand::SearchFiles { spec: FileSearchSpec, request: u64 }` (`tar -cf - -C <parent> -- ./<name>` through `DataAccess`, scanned on `spawn_blocking`; `search_root_refused` applies) → `ToolUpdate::FileSearch { request, matches: Content<Vec<FileMatch>>, done: Option<SearchStats> }`; action key `keys::search_files()` = `"search-files"`, stopped by `CancelAction`.
  - `ToolCommand::FileStrings { path, min_len: usize, request }` (`cat` streamed; `MAX_STRING_RUNS`) → `ToolUpdate::FileStrings { request, runs: Content<Vec<StringRun>>, done: bool, more: bool }`; key `keys::file_strings()`.
  - `FilesUi` gains `search: Option<FilesSearchUi>` (`pattern`, `kind`, `case`, `whole_word`, `encodings`, `include`, `exclude`, `max_depth`, `largest_file`, `skip_binary`; `pattern`, `include` and `exclude` pass `without_secret`, each cut to `MAX_TEXT`) and `columns: Option<Vec<String>>` (the optional columns shown).

- [ ] **Step 1: Failing tests:** `search_streams_tar_and_answers_in_batches` (fake adb serving a tar: two `FileSearch` updates, the last with `done`), `search_play_store_app_folder_uses_run_as`, `search_root_refused` (`/proc`), `limits_over_ceiling_refused` ("The total can be at most 16 GiB"), `cancel_kills_the_stream` (the fake's pid gone), `strings_of_a_large_file_stream`, `reader_drop_stops_pump`, `ui_state_search_drops_secret_pattern` (a pattern `ghp_` + 36 letters is dropped on save and on load), `ui_state_search_roundtrip`.
- [ ] **Step 2: Run** `cargo test -p aemu-core searchcmd streamread ui_state` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Run file searches and string scans as streamed device commands`.

### Task 10: Download to a chosen place

**Files:** Modify `crates/aemu-core/src/tools/{files.rs,mod.rs}`, `crates/aemu-core/src/lib.rs`.

**Interfaces:**
- Consumes: `pull_private`, `pull_folder`'s body, `publish`.
- Produces:
  - `ToolCommand::Download { items: Vec<DownloadItem>, dest: DownloadDest }` with `pub struct DownloadItem { pub path: String, pub folder: bool }` and `pub enum DownloadDest { File(PathBuf) /* one file, saved under this name in its folder */, Folder(PathBuf) }`; key `keys::download()` = `"download"` (a transfer: progress, `CancelTransfer`); answers one `Saved` per item, then `Done("Downloaded N items to <folder>")`; an item that fails is reported and the rest go on.
  - `pull_folder` takes the destination folder instead of always the exports folder (`pull_folder_to`); `Pull`, `PullFolder` stay as wrappers to the exports folder for their other callers.
  - Rules: the destination must be a plain existing folder (not a link) the user picked; names are never overwritten (decision 13).

- [ ] **Step 1: Failing tests:** `download_one_file_to_chosen_name` (`DownloadDest::File(<tmp>/notes.txt)` → saved there), `download_never_overwrites` (an existing `notes.txt` → saved as `notes (2).txt`, the `Saved` path says so), `download_several_into_folder`, `download_folder_uses_untar`, `failed_item_reported_rest_go_on`, `cancel_removes_partial_files`, `destination_link_refused`, `download_is_one_transfer_key`.
- [ ] **Step 2: Run** `cargo test -p aemu-core download` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Download files and folders to a place the user picks`.

### Task 11: Paste and new file in the core

**Files:** Modify `crates/aemu-core/src/tools/{files.rs,mod.rs}`, `crates/aemu-core/src/lib.rs`.

**Interfaces:**
- Consumes: T1 `FsOp::{NewFile, Paste}`, `paste_conflicts`; T2 `FileOpRequest::NewFile`.
- Produces:
  - `ToolCommand::PastePlan { items: Vec<String>, dest: String, mode: PasteMode }` → `ToolUpdate::PastePlan { dest, mode, items, existing: Vec<String>, refusal: Option<String> }` (refusal texts from decision 8, also when items have different `DataAccess`, at most `MAX_PASTE_ITEMS` = 1 000).
  - `ToolCommand::Paste { items, dest, mode, replace: bool }` (key `keys::paste(dest)`) → `FileOpDone` for the destination and, on Move, a second `FileOpDone` for the source folder; a failed item stops the rest and says which.
  - `FileOpRequest::NewFile` runs `FsOp::NewFile` → `FileOpDone`.

- [ ] **Step 1: Failing tests:** `plan_lists_existing_names`, `plan_refuses_into_itself` ("You can't paste a folder into itself"), `plan_refuses_same_folder` ("Paste into another folder"), `plan_refuses_two_apps` ("Copying between two apps' folders needs root" on Play Store), `paste_copy_then_refresh_dest`, `paste_move_refreshes_both`, `paste_stops_at_first_failure_and_names_it`, `new_file_answers_file_op_done`, `protected_destination_refused`.
- [ ] **Step 2: Run** `cargo test -p aemu-core paste new_file` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Copy, move and create items on the device`.

### Task 12: The hex view widget (M6 Task 16)

**Files:** Create `crates/aemu-app/src/panels/hexview.rs`. Modify `crates/aemu-app/src/panels/mod.rs`.

**Interfaces:**
- Consumes: T5 `HexFile`, `HexNeedle`, `MAX_HEX_HITS`, `find_in`, `copy_as`, `MAX_COPY`; T2 `HEX_PAGE`.
- Produces (M6 Task 16's interface, with the source as a trait):
  - `pub trait HexSource { fn request_page(&mut self, file: &HexFile, page: u64); fn search(&mut self, file: &HexFile, needle: &HexNeedle, from: u64); fn cancel_search(&mut self, file: &HexFile); }`, and `pub struct NoSource;` for in-memory views.
  - `pub struct HexView { file: HexFile, total: u64, pages: PageCache /* ≤ 16 pages, LRU */, cursor: u64, selection: Option<Range<u64>>, goto_text: String, search: SearchState, edit: Option<HexBuf> }` with `pub fn paged(file, total) -> HexView`, `pub fn in_memory(file, bytes: Vec<u8>) -> HexView`, `pub fn page_arrived(&mut self, page: u64, bytes: Vec<u8>)`, `pub fn search_hits(&mut self, hits: &[u64], done: bool, more: bool)`.
  - `pub fn show(&mut self, ui: &mut Ui, id: Id, src: &mut dyn HexSource) -> Option<HexAction>`, `pub enum HexAction { Selected(Range<u64>), Changed }`, `pub fn jump_to(&mut self, offset: u64, len: u64)`, `pub fn parse_goto(text: &str, total: u64) -> Result<u64, &'static str>`, `pub enum NeedleMode { Hex, Text, Utf16 }`, `pub fn parse_needle(text: &str, mode: NeedleMode) -> Result<HexNeedle, &'static str>`.
  - **Layout:** rows of 16 bytes (offset `0x00000000`, hex in two groups of 8, ASCII with `.` outside `0x20–0x7e`) through `ScrollArea::show_rows`; only visible rows request pages; a missing page shows `··`. **Toolbar:** Go to, Find (Hex/Text/UTF-16), Next/Previous, the hit count ("10 000+ hits" past the cap), Copy selection as hex or text (1 MiB cap, "Selection is over 1 MiB" as small text). **Keys:** arrows, Page Up/Down, Home/End, Shift to extend, Cmd/Ctrl+L Go to.

- [ ] **Step 1: Failing tests** (egui harness): `only_visible_pages_requested`, `hex_view_keeps_at_most_16_pages`, `goto_hex_and_decimal_and_clamp` (`0x10` → 16, `20` → 20, `0xffffffff` on 100 bytes → 99, `zz` → `Err("Type an offset like 0x1f or 31")`), `needle_parse_with_wildcards_and_errors` (`de ad ?? ef` → `[Some(0xde), Some(0xad), None, Some(0xef)]`; `d` → `Err("Use whole bytes like 0a")`; 257 bytes → `Err("At most 256 bytes")`), `ascii_column_dots_non_printable`, `search_next_jumps_to_hit`, `in_memory_search_is_local` (no `HexSource` call), `copy_selection_capped`, `jump_to_selects_range`, `missing_page_draws_dots`.
- [ ] **Step 2: Run** `cargo test -p aemu-app hexview` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Add a paged hex view`.

### Task 13: Hex editing, inspector, copy forms and strings

**Files:** Create `crates/aemu-app/src/panels/hexbuf.rs`. Modify `crates/aemu-app/src/panels/hexview.rs`.

**Interfaces:**
- Consumes: T12 `HexView`; T5 `inspect`, `CopyForm`, `copy_as`, `strings_in`, `StringRun`.
- Produces:
  - `pub struct HexBuf { bytes: Vec<u8>, undo: Vec<HexEdit>, redo: Vec<HexEdit>, dirty: bool }` with `overwrite_nibble(at, high: bool, nibble: u8)`, `insert(at, &[u8])`, `delete(range)`, `undo()`, `redo()`, `bytes()`, `is_dirty()`; capped at `EDIT_CAP` total size ("Files over 4 MiB can't grow here" as small text) and `MAX_UNDO_STEPS`/`MAX_UNDO_BYTES` (decision 4).
  - `HexView::enable_editing(&mut self)` (in-memory views only; M6's workbench never calls it), the Insert/Overwrite switch, typing hex digits in the hex column and characters in the ASCII column, Delete/Backspace, Cmd+Z / Shift+Cmd+Z.
  - A collapsible **Inspector** (T5 `inspect` at the cursor), **Copy as…** menu (Hex, Base64, C array, Python bytes), and a **Strings** panel (minimum length field 2–64, ASCII and UTF-16 runs with offsets, a click jumps; in-memory: `strings_in` over the buffer; paged: `HexSource`'s owner asks `FileStrings`, so `HexView::strings_arrived(runs, done, more)`).

- [ ] **Step 1: Failing tests:** `overwrite_nibbles_then_undo_redo` (`00` → type `a`,`b` → `ab`; undo → `a0`; undo → `00`; redo twice → `ab`), `insert_and_delete_shift_offsets`, `growth_past_4_mib_refused_with_note`, `undo_capped_at_1000`, `paged_view_cannot_edit`, `edit_marks_changed_action`, `inspector_shows_cursor_values`, `copy_as_python`, `strings_jump_on_click`, `strings_min_length_bounds` (1 → 2, 99 → 64).
- [ ] **Step 2: Run** `cargo test -p aemu-app hexbuf hexview` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Edit bytes in the hex view, with inspector, copy forms and strings`.

### Task 14: Tokenizers for code and data formats

**Files:** Create `crates/aemu-app/src/panels/syntax/{mod.rs,clike.rs,css.rs,sql.rs,shell.rs}`. Modify `crates/aemu-app/src/panels/{highlight.rs,mod.rs}`.

**Interfaces:**
- Consumes: `highlight::{Lang, Role, Span, Out}`.
- Produces:
  - `Lang` gains `JavaScript, TypeScript, Css, Sql, Yaml, Ini, Shell, Kotlin, Java, Smali, Markdown, Plain`; `Role` gains `Keyword`, `Type`, `Punct` (colours added to `role_color`: Keyword → `p.accent`, Type → `p.warn_text`, Punct → text).
  - `pub fn spans_capped(text: &str, lang: Lang, max_bytes: usize) -> (Vec<Span>, bool /* cut */)` (decision 3; `spans` stays the 256 KiB form for Traffic); a `Steps` counter (4 per byte) passed to every tokenizer.
  - `clike.rs`: one table-driven scanner (`CLike { keywords: &[&str], types: &[&str], line_comment: &str, block: Option<(&str, &str)>, strings: &[char], template: bool, annotations: bool }`) for JavaScript/TypeScript (template literals with `${}` as plain), Kotlin (raw `"""` strings) and Java; `css.rs` (selectors, properties, values, comments, at-rules); `sql.rs` (keywords case-insensitive, strings, `--` and `/* */`); `shell.rs` (comments, single/double quotes, `$VAR`/`${…}`, keywords).

- [ ] **Step 1: Failing tests:** for each language a snippet with expected `(text, Role)` pieces (e.g. JS `const a = "x"; // c` → `const` Keyword, `"x"` Str, `// c` Comment; SQL `select 'a' -- c` → `select` Keyword; shell `echo "$HOME"` → `$HOME` inside Str); `spans_cover_text_in_order` (every language, random text, ranges touch and cover); `unterminated_block_comment_runs_to_end`; `step_budget_cuts_to_plain`; `cap_reports_cut`; `random_text_never_panics` (seeded, every `Lang`).
- [ ] **Step 2: Run** `cargo test -p aemu-app syntax highlight` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Colour JavaScript, TypeScript, Kotlin, Java, CSS, SQL and shell`.

### Task 15: More tokenizers, format detection and the text editor widget

**Files:** Create `crates/aemu-app/src/panels/syntax/{yaml.rs,ini.rs,smali.rs,markdown.rs,detect.rs}`, `crates/aemu-app/src/panels/editor.rs`. Modify `crates/aemu-app/src/panels/{syntax/mod.rs,mod.rs}`.

**Interfaces:**
- Consumes: T14 `spans_capped`; T4 `find_all`, `replace_all`, `replace_one`, `FindQuery`; `secrets::scan`, `Highlighter`, `TextMarks`, `line_job`.
- Produces:
  - Tokenizers YAML (keys, scalars, comments, anchors), INI/.properties (sections, keys, `=`/`:` values, `#`/`;`/`!` comments), smali (directives `.method`, registers `v0`/`p1`, labels `:cond_0`, strings, comments), Markdown (headings, emphasis markers, code spans and fences, links as text).
  - `pub fn detect_lang(path: &str, head: &str) -> Lang` (extensions: `.json`, `.xml`/`.plist`/`.svg`, `.html`/`.htm`, `.js`/`.mjs`, `.ts`, `.css`, `.sql`, `.yml`/`.yaml`, `.ini`/`.properties`/`.cfg`/`.conf`, `.sh`, `.kt`/`.kts`, `.java`, `.smali`, `.md`; content: `{`/`[` JSON, `<?xml` or `<` XML, `<!DOCTYPE html` HTML, `#!/` shell, `.class ` smali; else Plain).
  - `pub struct TextEditor` with `pub fn new(text: String, lang: Lang, read_only: bool) -> TextEditor`, `pub fn show(&mut self, ui: &mut Ui, id: Id, hl: &Highlighter) -> EditorOut` (`EditorOut { pub changed: bool, pub selection: Option<Range<usize>> }`), `pub fn text(&self) -> &str`, `pub fn is_dirty(&self) -> bool`, `pub fn go_to_line(&mut self, line: u32)`, `pub fn go_to_offset(&mut self, byte: usize)`, `pub fn set_lang(&mut self, lang: Lang)`, `pub fn replace_text(&mut self, text: String)` (undoable: Format, Minify).
  - Inside: a `TextEdit::multiline` with `.code_editor()` and a layouter that reuses a cached `LayoutJob` keyed by (text version, wrap width, lang, highlighter version), built with `line_job` (secret look first, then Highlights marks, then syntax colours); a line-number gutter in the same `ScrollArea`; Wrap toggle; Go to line (a `text_menu_button` with a number field); the Find bar (Case, Whole word, Regex, "N matches", Previous/Next, Replace, Replace all; errors as small text); our undo (decision 4); the shortcuts of decision 6.

- [ ] **Step 1: Failing tests:** tokenizer pieces for each new language; `detect_by_extension_then_content` (`a.conf` → Ini, `x` with `{"a":1}` → Json, `run` with `#!/bin/sh` → Shell); `typing_marks_dirty_and_undo_restores` (type `x`, Cmd+Z → text equal, not dirty); `replace_all_is_one_undo_step`; `find_counts_and_next_selects` (`"a a a"`, `a` → "3 matches", Next twice selects `4..5`); `invalid_regex_shows_reason`; `read_only_ignores_typing`; `secret_look_wins_over_syntax` (a line with a GitHub token: the token's run has the secret look); Review Focus 5: `one_line_4_mib_lays_out_once_per_change` (a counter on the layouter: two frames with no change → 1 layout), `colours_stop_after_1_mib_with_note`, `go_to_line_100000`; `editor_keys_never_reach_device` (with the editor focused, typed text yields no `Command::Key`).
- [ ] **Step 2: Run** `cargo test -p aemu-app syntax editor` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Add YAML, INI, smali and Markdown colours and the text editor`.

### Task 16: The viewer: open, views, facts and tools

**Files:** Create `crates/aemu-app/src/panels/viewer/{mod.rs,open.rs,facts.rs,decode.rs,paged.rs}` (from today's `panels/viewer.rs`, which is removed). Modify `crates/aemu-app/src/panels/{files.rs,mod.rs}`, `crates/aemu-app/src/pickers.rs`.

**Interfaces:**
- Consumes: T2 `FileContent` (with facts), `ReadPages`/`FilePages`, `FileType`; T4 `decode_text`, `decode_latin1`, `pretty_json`, `pretty_xml`, `minify_json`, `minify_xml`; T5 `decode`, `DecodeKind`; T9 `FileStrings`; T10 `Download`; T12–T13 `HexView`, `HexSource`; T15 `TextEditor`, `detect_lang`; `parse_axml`, `render_xml`; the existing `BuildSlot`, `parse_shared_prefs_partial`.
- Produces:
  - `pub struct Viewer` (one per Files tab) with `pub fn open(id: &str, path: String, how: OpenAs, at: Option<GoTo>, slot: &BuildSlot, out: &mut Vec<Command>) -> Viewer`, `pub enum OpenAs { Auto, Hex }`, `pub enum GoTo { Line(u32), Offset(u64) }`, `pub fn content(&mut self, update: FileContentParts)`, `pub fn pages(&mut self, first: u64, bytes: Vec<u8>, total: u64)`, `pub fn is_dirty(&self) -> bool`, `pub fn ui(&mut self, ui, id, device: DeviceKind, hl, out) -> ViewerOut` (`ViewerOut { pub back: bool, pub database: Option<String>, pub pick: Option<Pick> }`).
  - **Opening** (decisions 1–2; spec calls 3, 6, 9): ≤ 4 MiB and lossless text → the editor (encoding and line ending shown, "Reopen as Latin-1" offered when not text); not text → the hex view, editable, with the text view read-only and the note "Not text: shown as hex. Pick Latin-1 to read it as text."; AXML → read-only rendered XML (`render_xml(root, EDIT_CAP)`) with the note "Compiled Android XML: decoded read-only. Edit its bytes in Hex."; ABX → hex with the note "Android binary XML (ABX) isn't decoded; shown as hex."; over 4 MiB → read-only paged hex and a paged text view ("Read-only: files over 4 MiB open in pages") through `ReadPages`; `shared_prefs` keeps its Table view (read-only); SQLite → "Open in Database browser".
  - **Toolbar:** view switch (Text / Hex / Table / Rendered), Format and Minify (JSON, XML), Language picker, Encoding picker (Latin-1 reopen), Wrap, Find, Go to; a "⋯" menu: Download…, Compare with…, Properties, Restore backup…, Open in Database browser. **Facts** strip (collapsible): size, owner, group, mode, label, type, and Hashes on request (T3). **Decode** side panel: the selection decoded as Base64, Hex, URL, gzip or zlib, shown as text or hex (a read-only `HexView`), "cut at 4 MiB" when cut.
  - `Pick::Download { items: Vec<DownloadItem>, single: bool }` in `pickers.rs` (file picker for `single`, folder picker otherwise; the result sends `ToolCommand::Download`).

- [ ] **Step 1: Failing tests:** `utf8_opens_in_editor_with_encoding_shown`, `crlf_shown_and_kept`, `binary_opens_editable_hex_with_note`, `latin1_reopen_shows_text`, `axml_opens_rendered_read_only`, `abx_opens_hex_with_note`, `over_4_mib_is_paged_read_only` (`ReadPages { first: 0, count: 16 }` asked; typing changes nothing), `prefs_table_kept`, `sqlite_offers_database_browser`, `format_and_minify_json_undoable`, `decode_panel_shows_base64_text`, `goto_line_from_search_result`, `goto_offset_opens_hex_at_offset`, `download_from_menu_opens_file_picker`, `hostile_text_is_drawn_plain` (U+202E and ESC shown escaped), `answers_for_another_file_change_nothing`, plus today's `viewer.rs` tests moved and kept green.
- [ ] **Step 2: Run** `cargo test -p aemu-app viewer` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Grow the file viewer into an editor with hex, decode and file facts`.

### Task 17: Save, restore and unsaved-edit prompts in the app

**Files:** Create `crates/aemu-app/src/panels/viewer/save.rs`. Modify `crates/aemu-app/src/panels/viewer/mod.rs`, `crates/aemu-app/src/{device_window.rs,app.rs,library.rs,dialogs.rs}`, `crates/aemu-app/src/panels/{files.rs,mod.rs}`.

**Interfaces:**
- Consumes: T7 `SaveFile`, `SaveRequest`, `FileSaved`, `SaveConflict`, `SaveFailed`, `ListBackups`, `Backups`, `RestoreBackup`; T6 `Command::FileBackups`, `Event::FileBackups`; T4 `encode_text`.
- Produces:
  - **Save:** Save (Cmd/Ctrl+S) opens the confirm "Save <name> on <device>?" naming the full path, with "The original is kept as a backup first." on the first write; buttons Save / Cancel. Save is disabled with its reason as small text: a link ("This is a link to <target>; open the target to edit it"), read-only views, a Play Store path outside shared storage and a debuggable app's data ("Only root can write here: use a Research device"), a Latin-1 text with a character above U+00FF (the T4 error, naming the line).
  - **Conflict:** "This file changed on the device since you opened it" with Overwrite anyway, Reload (its own confirm: "Discard your edits and load the device's version?") and Cancel.
  - **Failure:** the error and, when `touched`, "Restore backup…"; the edits stay open.
  - **Restore backup…**: a window listing this file's backups newest first (time, size), Restore asks "Write this backup over <name> on <device>?".
  - **Unsaved edits:** `pub struct EditsPrompt` (Save, Discard, Cancel) before closing the file, opening another, leaving the Files tab, closing the window, Stop, Delete and quit; `pub fn unsaved_edit(&self) -> Option<String>` on `ToolsState` (the file name), read by the device window, the library's Stop and Delete, and `QuitGate`.
  - **Settings:** a "Backups of edited files" row: total size and count (asked with `BackupsCommand::Usage` when Settings opens) and "Delete all…" with a confirm.

- [ ] **Step 1: Failing tests:** `save_confirm_names_file_and_device`, `first_save_mentions_backup_later_not`, `save_sends_request_with_opened_hash_and_bytes` (no-edit text → bytes equal to the opened ones), `save_disabled_reasons_are_visible_text` (link, Play Store system path, read-only), `conflict_offers_three_choices`, `reload_needs_its_own_confirm`, `failure_keeps_edits_and_offers_restore`, `restore_lists_newest_first_and_confirms`, `closing_dirty_file_asks`, `opening_another_file_asks`, `leaving_files_tab_asks`, `window_close_asks_before_workspace_prompt`, `stop_and_delete_ask`, `quit_gate_counts_unsaved_edit`, `discard_closes_without_saving`, `settings_shows_backup_usage_and_delete_all_confirms`.
- [ ] **Step 2: Run** `cargo test -p aemu-app save prompt settings` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Save edited files after a confirm, with restore and unsaved-edit prompts`.

### Task 18: Compare

**Files:** Create `crates/aemu-app/src/panels/viewer/diffview.rs`. Modify `crates/aemu-app/src/panels/viewer/mod.rs`.

**Interfaces:**
- Consumes: `line_diff`, `Diff`, `MAX_DIFF_LINES`; T5 `byte_diff`; T7 `ReadBackup`/`BackupContent`; T2 `ReadFile`.
- Produces: "Compare with…" offers the newest backup (or any listed), or another file on the same device typed as a path or chosen in the Files browser (`CompareTarget::{Backup(BackupId), Device(String)}`); the other side is read at most `EDIT_CAP`. Text: the line diff with `+`/`−` gutters and the existing "too many lines" message past `MAX_DIFF_LINES`; binary: the differing byte ranges listed ("N ranges differ; lengths A and B"), a click jumps the hex view (`jump_to`). "Compare" leaves with Back.

- [ ] **Step 1: Failing tests:** `compare_with_backup_reads_backup`, `compare_with_typed_path_reads_device_file`, `text_diff_shows_changed_lines`, `binary_diff_lists_ranges_and_jumps`, `other_side_over_4_mib_says_so`, `compare_from_files_menu_sets_left_and_right`.
- [ ] **Step 2: Run** `cargo test -p aemu-app diffview` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Compare a file with its backup or another device file`.

### Task 19: Files layout: sidebar, breadcrumb, toolbar, status bar and history keys

**Files:** Create `crates/aemu-app/src/panels/files/{mod.rs,places.rs,pathbar.rs,status.rs}` (today's `panels/files.rs` moves to `files/mod.rs`). Modify `crates/aemu-app/src/panels/{find.rs,mod.rs,context.rs}`.

**Interfaces:**
- Consumes: T2 `access_kind`; `QUICK_LINKS`, `context::context_links`.
- Produces:
  - **Sidebar** (`places.rs`): the quick links and the app's folder links as a vertical list; a disabled place shows its reason as small text under it (no hover).
  - **Path bar** (`pathbar.rs`): a breadcrumb, one button per segment; a click on its empty end or Cmd/Ctrl+L turns it into the path field (Enter goes, Escape returns); refusals as today.
  - **Toolbar:** the path bar, a Refresh button, the name filter field (decision 16), and the "⋯" folder-menu button (wired in T21). Gone: Back, Forward, Up, New folder, Push files…, the Columns toggle, the Find section.
  - **Status bar** (`status.rs`): "N items", "M selected, X MB" (files only; "M selected" alone when no file has a size) and the access in use ("Read as root", "Read as the shell user", "Read as <package> (run-as)").
  - **History:** Cmd+[ / Cmd+] (macOS), Alt+Left / Alt+Right (Windows), mouse `Extra1`/`Extra2`; F5 and Cmd/Ctrl+R refresh. The database-copy wait line's "Back" is "Cancel".

- [ ] **Step 1: Failing tests:** `toolbar_has_no_back_forward_up_or_new_folder` (labels drawn don't include them), `history_keys_and_mouse_buttons_walk_back_and_forward`, `refresh_keys_reload`, `breadcrumb_click_goes_and_end_click_edits`, `cmd_l_focuses_path_field`, `places_show_disabled_reason_as_text`, `status_counts_items_and_selected_size` (3 items, 2 files of 1 MiB selected → "2 selected, 2.0 MB"), `status_names_access_run_as`, `name_filter_hides_rows_but_not_dotdot`, `database_wait_button_says_cancel`, `list_keys_never_reach_device`; today's files tests updated for the removed buttons.
- [ ] **Step 2: Run** `cargo test -p aemu-app files` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Lay out the Files tab with places, a breadcrumb and a status bar`.

### Task 20: The list: columns, icons, "..", selection, keys and inline rename

**Files:** Create `crates/aemu-app/src/panels/files/{list.rs,kinds.rs,keys.rs}`. Modify `crates/aemu-app/src/panels/files/mod.rs`, `crates/aemu-app/src/panels/{listnav.rs,table.rs (only if the header menu needs a hook)}`.

**Interfaces:**
- Consumes: `table::show`, `ListNav`, `FileEntry`.
- Produces:
  - Columns Name, Size, Kind, Modified; optional Permissions, Owner, Group, SELinux from the header's right-click menu (and a "⋯" button on the header row), kept in `FilesUi.columns`. Sort by a header click, again to reverse, with an arrow; folders first.
  - `pub enum KindIcon { Folder, Link, Text, Code, Image, Archive, Database, Binary, Unknown }`, `pub fn kind_of(entry: &FileEntry) -> (KindIcon, String /* Kind column text */)` (decision 15; a link's text is "Link to <target>"), `pub fn kind_icon(ui: &mut Ui, icon: KindIcon)` drawn with egui shapes.
  - The ".." row (decision 14).
  - Selection: click, Shift-click range, Cmd/Ctrl-click toggle, Cmd/Ctrl+A; arrows, Home/End, Page Up/Down; type-to-select (letters typed within 1 s jump to the first name starting with them, case-insensitive); Enter or double-click opens; Backspace goes up; F2 or a slow second click (between 0.5 and 1.5 s after the first, no movement) renames in place; Delete or Cmd+Backspace asks to delete (the confirm names every selected item, "and N more" past 5).
  - `pub fn selected_entries(&self) -> Vec<&FileEntry>` (never ".."), used by T21–T23.

- [ ] **Step 1: Failing tests:** `dotdot_is_first_except_at_root`, `dotdot_never_sorted_or_filtered`, `dotdot_enter_opens_parent`, `dotdot_cannot_be_renamed_or_deleted`, `header_click_sorts_and_reverses_with_arrow`, `folders_first_in_both_directions`, `optional_columns_from_header_menu_are_kept`, `kind_of_extensions_and_link` (`a.apk` → Archive, `x.db` → Database, `lib.so` → Binary, link → "Link to /sdcard"), `shift_and_cmd_click_select`, `cmd_a_selects_all_but_dotdot`, `type_to_select_jumps`, `slow_second_click_renames_in_place`, `f2_renames`, `delete_and_cmd_backspace_ask_for_all_selected`, `backspace_goes_up`.
- [ ] **Step 2: Run** `cargo test -p aemu-app files::list files::kinds files::keys` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Make the Files list sortable, selectable and keyboard-driven with a .. row`.

### Task 21: Row and folder menus, Upload and Download

**Files:** Create `crates/aemu-app/src/panels/menu.rs`, `crates/aemu-app/src/panels/files/menus.rs`. Modify `crates/aemu-app/src/panels/{processes.rs,files/mod.rs,mod.rs}`, `crates/aemu-app/src/pickers.rs`.

**Interfaces:**
- Consumes: T16 `Pick::Download`, `Viewer::open`; T10 `Download`; T11 `FileOpRequest::NewFile`; `Pick::Push`.
- Produces:
  - `panels/menu.rs`: `pub fn menu_item(ui, label, allowed: Result<(), &'static str>, items: &mut MenuLog) -> bool` and `pub fn small_note(ui, text)` moved from `processes.rs` (which now uses them; its tests unchanged).
  - **File menu:** Open in viewer, Open as hex, Properties, Copy path, Download…, Cut, Copy, Rename…, Delete…, Compare with…, Search in this file…. **Folder row menu:** Open, Properties, Copy path, Download…, Upload… (into that folder), Cut, Copy, Paste (into it), Rename…, Delete…, New file…, New folder…, Search in this folder…, Recently modified…. **Folder menu** (right-click on the empty list, on "..", or the "⋯" beside the path bar): Refresh, Paste, Upload…, New file…, New folder…, Search in this folder…, Recently modified…, Properties, Copy path. Each menu also opens from the row's visible "⋯" button and from the Menu key or Shift+F10 on the selected row.
  - Several selected rows: Download…, Cut, Copy and Delete… act on all; single-item entries are disabled with "Select one item".
  - Disabled items show their reason under them (`small_note`): unusable names (`UNUSABLE_NAME`), protected paths (`PROTECTED`), busy, "Open a folder first.", "Select one item".
  - **Upload…** is today's `Pick::Push` (label and notices "Upload"); **Download…** sends `Pick::Download` (decision 13). "Pull", "Save to Mac" and the folder Pull confirm are gone.
  - New file… and New folder… use the inline name row (`NameEdit`).

- [ ] **Step 1: Failing tests:** `right_click_selects_and_opens_file_menu`, `dots_button_opens_same_menu`, `menu_key_and_shift_f10_open_menu`, `empty_area_and_dotdot_open_folder_menu`, `disabled_items_show_reason_text` (a protected item's Delete… has `PROTECTED` drawn under it), `multi_select_disables_single_item_entries`, `download_one_file_uses_file_picker_many_use_folder_picker`, `upload_into_folder_row_targets_it`, `new_file_inline_name_sends_new_file`, `open_as_hex_opens_viewer_in_hex`, `processes_menu_still_works` (its existing tests).
- [ ] **Step 2: Run** `cargo test -p aemu-app files::menus processes` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Move file actions into row and folder menus with Upload and Download`.

### Task 22: Cut, Copy and Paste on the device, and drag and drop

**Files:** Create `crates/aemu-app/src/panels/files/clipboard.rs`, `crates/aemu-app/src/panels/files/dnd.rs`. Modify `crates/aemu-app/src/panels/files/{mod.rs,menus.rs,keys.rs}`, `crates/aemu-app/src/device_window.rs` (dropped files over the list).

**Interfaces:**
- Consumes: T11 `PastePlan`, `Paste`, `PasteMode`; `Pick::Push`/`ToolCommand::Push`; `FilesView::drop_folder`.
- Produces:
  - `pub struct FileClipboard { device: String, mode: PasteMode, items: Vec<String> }` per device window (never across devices; cleared after a Move's Paste and when the device stops).
  - Cmd/Ctrl+X/C/V when the list has focus and no text field does (decision 7: Cmd+C also puts the paths on the host clipboard, one per line); the menus' Cut, Copy, Paste.
  - Paste asks `PastePlan` first; the confirm: "Copy N items to <folder>?" or "Move …", plus "These will be replaced: a, b" when `existing` is not empty, and always "This can't be undone."; a `refusal` is shown instead, with only Close.
  - **Drag and drop:** files dropped from Finder or Explorer (egui `dropped_files` with `path`) upload into the folder row under the pointer, else the folder on show; a drop without paths says "Drop files from Finder or Explorer"; dragging selected rows onto a folder row asks the Move confirm (the same `PastePlan`), with the target row highlighted while dragging.

- [ ] **Step 1: Failing tests:** `cut_then_paste_moves_after_plan_and_confirm`, `copy_shortcut_also_copies_paths_text`, `paste_confirm_lists_replacements_and_no_undo`, `paste_refusal_shows_reason_only`, `shortcuts_ignored_while_text_field_focused`, `clipboard_cleared_after_move_and_on_stop`, `drop_on_folder_row_uploads_there`, `drop_on_list_uploads_to_folder_on_show`, `drop_without_paths_says_so`, `drag_rows_to_folder_asks_move`.
- [ ] **Step 2: Run** `cargo test -p aemu-app files::clipboard files::dnd` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Cut, copy and paste device files, and drag to upload or move`.

### Task 23: The Properties window

**Files:** Create `crates/aemu-app/src/panels/files/props.rs`. Modify `crates/aemu-app/src/panels/files/mod.rs`, `crates/aemu-app/src/device_window.rs` (draws the window like the Processes one).

**Interfaces:**
- Consumes: T3 `FileProperties`, `FilePropertiesFailed`; T21 `small_note`.
- Produces: `pub struct FilePropsWindow { path: String, props: Option<FileProperties>, failed: bool, asked_hashes: bool, asked_totals: bool }` and `FilesView::properties_window(ctx, id, out)`, as `ProcessesView::properties_window`: title "<name> · Properties"; groups General (name, full path, type from content, size), Access (owner, group, mode as text and octal, SELinux label, the access used), Times (modified), Link (target) for a link, Folder (items, total size: "Count items" button, "1 000 000 or more" when capped), Hashes ("Compute hashes" button: MD5, SHA-1, SHA-256, each selectable with a Copy button). A "—" field's reason is small text under its group ("The device didn't give a label", "Not computed yet"). Refresh reads again. Values are plain and cut at 4 096 characters.

- [ ] **Step 1: Failing tests:** `properties_opens_and_asks_device`, `hashes_only_on_request`, `folder_totals_only_on_request_and_capped_text`, `dash_fields_have_reason_text`, `link_group_shows_target_plain`, `refresh_asks_again`, `failure_shows_reason`.
- [ ] **Step 2: Run** `cargo test -p aemu-app files::props` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Show file and folder properties`.

### Task 24: Search in files and Recently modified

**Files:** Create `crates/aemu-app/src/panels/files/{search.rs,recent.rs}`. Modify `crates/aemu-app/src/panels/{find.rs,files/mod.rs,files/menus.rs,mod.rs}`.

**Interfaces:**
- Consumes: T8 `FileSearchSpec`, `SearchLimits`, `FileMatch`, `SearchStats`; T9 `SearchFiles`, `FileSearch`, `FilesSearchUi`; `SearchSecrets`, `SecretFindings`, `RecentFiles`; T16 `Viewer::open` with `GoTo`.
- Produces:
  - **Search window** ("Search in <name>"): pattern field; kind Plain text / Regex / Hex bytes / Secrets (the existing secret search as a preset: the other fields disabled with "Secrets uses the shared rules"); Case, Whole word; encodings UTF-8, UTF-16 LE, UTF-16 BE, Latin-1 (default first two); collapsed "Options": include and exclude globs, depth (empty = unlimited, up to 64), largest file (default 16 MiB), Skip binary files; errors as small text; Search / Stop. The last query is restored from `FilesUi.search`.
  - **Results panel** below the list (as Find's today): one row per match: path, offset (hex), line, encoding, the excerpt with the hit marked; redacted when `secret` unless "Show secret text" (per window, never saved); a row opens the file in the viewer at its line (text) or offset (hex); "Copy results" (text) and "Save as CSV" (`SaveText` with `ext: "csv"`, columns `path,offset,line,encoding,excerpt`, excerpts redacted unless shown); the stats line ("N files, X MB searched; M skipped (larger than 16 MiB) …", "Stopped at 2 000 matches", "Searched in 4 MiB parts", "Skipped files still count toward the bytes read").
  - **Recently modified…**: a small window with the presets 5 min, 1 h, 1 day and a minutes field (`TEXT_POPUP_CLOSE`), results in the same panel as today. `find.rs` keeps only the result lists it shares; its old section UI is removed.
  - **Search in this file…** runs the same search with the file as root.

- [ ] **Step 1: Failing tests:** `search_window_restores_last_query`, `secrets_preset_sends_search_secrets`, `plain_search_sends_spec_with_defaults` (encodings `[Utf8, Utf16Le]`, limits `DEFAULT`), `bad_regex_and_bad_hex_show_reason`, `results_arrive_in_batches_and_stats_show`, `secret_excerpt_redacted_until_show`, `result_row_opens_viewer_at_line`, `hex_result_opens_hex_at_offset`, `csv_redacts_by_default`, `stop_sends_cancel_action`, `recent_presets_and_field`, `search_in_this_file_scopes_to_file`.
- [ ] **Step 2: Run** `cargo test -p aemu-app files::search files::recent find` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Search files and folders by text, regex or bytes in several encodings`.

### Task 25: The hex view's device source and search in large files

**Files:** Create `crates/aemu-app/src/panels/viewer/source.rs`. Modify `crates/aemu-app/src/panels/viewer/{mod.rs,paged.rs}`, `crates/aemu-app/src/panels/mod.rs` (routing updates).

**Interfaces:**
- Consumes: T12 `HexSource`; T2 `ReadPages`; T9 `SearchFiles` (single-file hex or text spec with `max_matches` and `max_per_file` = `MAX_HEX_HITS`), `FileStrings`.
- Produces: `pub struct DeviceHexSource<'a> { id: &'a str, out: &'a mut Vec<Command>, request: u64 }` implementing `HexSource` (pages through `ReadPages` in groups of up to 16, never asking a page twice while one is on its way; search through `SearchFiles` with the file as root; cancel through `CancelAction(keys::search_files())`); the panel routes `FilePages`, `FileSearch` (offsets of the matching request) and `FileStrings` to the open viewer. Paged text view: the decoded text of the pages on show, with "Page N of M" and Previous/Next.

- [ ] **Step 1: Failing tests:** `pages_asked_in_groups_once`, `late_pages_for_another_file_ignored`, `hex_search_in_large_file_uses_search_files_with_10000_cap`, `strings_of_large_file_use_file_strings`, `paged_text_moves_by_page`.
- [ ] **Step 2: Run** `cargo test -p aemu-app viewer::source viewer::paged` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Page and search large device files in the hex view`.

### Task 26: Whole-feature checks

**Files:** Modify only what the checks find (each fix with its failing test first); `.gitignore` only if something new appeared.

- [ ] **Step 1:** Run the full check and `cargo deny check` (no new crate: the list must be unchanged). Confirm `docs/third-party-crates.txt` regenerated with its header command is identical (585 crates).
- [ ] **Step 2:** `cargo run -p aemu-app` with `AEMU_DATA_DIR=<tmp>` against a Research device if one is available; otherwise say so in the report. Check by hand: browse, the ".." row, menus by right-click, "⋯", Menu key; open a prefs XML, edit, Save, verify the confirm and backup; hex edit a small file; Search in `/data/data/<pkg>`; Download two files; Cut/Paste between two `/sdcard` folders; drag a file from Finder.
- [ ] **Step 3:** Run `/security-review` on the branch's diff since 6a44da8 and act on its findings with `superpowers:receiving-code-review`.
- [ ] **Step 4: Commit** fixes, if any: `Fix findings from the file viewer checks`.

### Task 27: Docs

**Files:** Modify `README.md`, `CHANGELOG.md`, `CLAUDE.md`, `SECURITY.md`.

- [ ] **Step 1: README:** how-tos "Browse files" (places, breadcrumb, "..", keys, type-to-select, columns, status bar), "Open, edit and save a file" (confirm, backup, Restore, link and Play Store limits), "Read and edit bytes in hex" (inspector, copy forms, strings), "Find and replace", "Decode a selection", "Compare a file", "Search in files" (kinds, encodings, options, caps), "Cut, copy and paste on the device", "Upload and download", "File properties"; the configuration rows for every cap (decisions 1–5, 10–13, 18); Known limits (no image preview, ABX not decoded, 4 MiB edit cap, regex matches over 4 KiB across a part edge, skipped files count toward the bytes read, no undo for Paste). The version stays 1.3.0 in the README; "What's new" is written by M6 Task 22 for 1.4.0.
- [ ] **Step 2: CHANGELOG** "Unreleased": the Files browser, the viewer and editor, Search in files, Upload/Download, Cut/Copy/Paste, Properties, backups (one line each).
- [ ] **Step 3: CLAUDE.md:** the status (this feature on `m6-app-testing-toolkit`, shipping in 1.4.0, live run pending; M6 resumes at Task 3); Layout lines for `aemu-adb` `execio.rs` and `PASTE_SCRIPT`, `aemu-platform` `private.rs` and `AppPaths::backups`, `aemu-core` `tools/{fileread,props,save,searchcmd,streamread}.rs`, `textcodec`, `textfind`, `hexdata`, `transform`, `filebackup`, `filesearch/`, and `aemu-app` `panels/{hexview,hexbuf,editor,menu}.rs`, `panels/syntax/`, `panels/viewer/`, `panels/files/`; Decisions not to reopen: writes only after a confirm, verified by SHA-256 through a staging copy and `cat >` in place; owner-only host backups with caps, never exported; no syntect (our tokenizers, bounded); 4 MiB edit cap, larger files paged read-only; Search in files streams `tar`, never unpacks; Paste through one checked script, no undo; the Files toolbar without Back, Forward or Up (history by keys and mouse, ".." row); Cmd+C copies paths and marks for Paste.
- [ ] **Step 4: SECURITY.md:** threat-model lines for device writes (staging, links refused, verification), backups (owner-only, Windows DACL), the tar scanner and decoders as hostile input, Paste.
- [ ] **Step 5:** Run all checks → PASS. Run `/code-review medium` on the docs diff. **Commit** `Document the file browser, viewer and editor`.

### Task 28: Hand over the hex view to M6

**Files:** Modify `docs/superpowers/plans/2026-12-18-m6-app-testing-toolkit.md`.

- [ ] **Step 1:** In M6's "Starting state", add: "The file viewer plan (`docs/superpowers/plans/2026-12-18-file-viewer.md`) ran after Task 2; resume at Task 3."
- [ ] **Step 2:** Replace Task 16's steps with: "**Done in the file viewer plan (its Task 12 and Task 13).** The widget is `crates/aemu-app/src/panels/hexview.rs` (`HexView`, `PageCache`, `HexAction`, `jump_to`, `parse_goto`, `parse_needle`, the 1 MiB copy cap), editing in `panels/hexbuf.rs` behind `HexView::enable_editing`, which the workbench never calls. It reads through the `HexSource` trait (`request_page`, `search`, `cancel_search`); the workbench supplies its own source over `WorkbenchCommand::{HexPage, HexSearch, CancelSearch}`."
- [ ] **Step 3:** In Task 10, change `HexFile` and `HexNeedle` to "the existing `aemu_core::hexdata::{HexFile, HexNeedle}`; add the variants `HexFile::Apk(String)` and `HexFile::Entry(String)`", `HEX_PAGE` and `MAX_HEX_HITS` to "reuse `aemu_core::{HEX_PAGE, MAX_HEX_HITS}`", and the search to "streams with `hexdata::NeedleScan`".
- [ ] **Step 4:** In Tasks 17 and 18, change "T16 `HexView`" to "the file viewer plan's `HexView` (`panels/hexview.rs`) with a workbench `HexSource`", and add to T17's Produces "`WorkbenchHexSource` implementing `HexSource`". In Task 22's CLAUDE.md step, drop "the hex view" from the app layout list (already documented).
- [ ] **Step 5: Commit** `Note in the M6 plan that the hex view is built`.

---

## Self-review notes

- **Spec coverage:**
  - Text: colours for every listed format → T14, T15 (Android XML/plist/SVG through the XML tokenizer); line numbers, wrap, go to line, undo/redo → T15; find, replace, replace all → T4, T15; Format/Minify → T4, T16; encodings and line endings → T4, T16; secrets and Highlights marks → T15 (decision 17).
  - Hex: columns, virtualised, go to, byte and text search → T5, T12, T25; overwrite, insert, delete, select, undo/redo → T13; inspector → T5, T13; copy forms → T5, T13; strings → T5, T9, T13, T25.
  - Tools: file facts and hashes → T2, T3, T16, T23; decode panel → T5, T16; Database browser → T16; Download (was "Save to Mac") → T10, T16, T21; compare → T5, T7, T18.
  - Saving: confirm, backup, restore, owner/mode/label kept, SHA-256 verification, access rules, disabled reasons → T6, T7, T17. Builder calls 1–11 → T1, T7 (1, 2, 5), T2, T25 (3), T12, T28 (4), T6 (7), T17 (8), T16 (9), T18 (10), T3 (11).
  - Part 2: row menus, folder menus, "⋯", keyboard, reasons → T21; Properties → T3, T23; Search in files → T8, T9, T24; Secrets preset and Recently modified → T24.
  - Owner's changes: toolbar trimmed → T19; Upload/Download → T10, T21, T22; no Back/Forward with keys and mouse → T19; database "Cancel" → T19; ".." row → T20; traditional browser: sidebar, breadcrumb, status bar → T19; columns, icons, selection, keys, type-to-select, inline rename → T20; Cut/Copy/Paste → T1, T11, T22; drag and drop → T22; refresh keys → T19.
  - Non-goals: nothing rendered (T16 tests), no edits over 4 MiB (T16), no image preview, no write without confirm (T17), no syntect (Global Constraints), no search across devices, no replace across files.
- **Type consistency:** T1 `exec_in`, `ExecOutStream`, `FsOp::{NewFile, Paste}`, `PasteMode` → T7, T9, T11; T2 `FileFacts`, `FileType`, `AccessKind`, `EDIT_CAP`, `HEX_PAGE` → T3, T7, T16, T19, T25; T4 `DecodedText`, `FindQuery` → T8, T15, T16, T17; T5 `HexFile`, `HexNeedle`, `NeedleScan`, `inspect`, `CopyForm`, `StringRun`, `byte_diff`, `decode` → T8, T9, T12, T13, T16, T18, M6 T10; T6 `BackupStore`, `BackupInfo`, `BackupId` → T7, T17, T18; T7 `SaveRequest` and its updates → T17; T8 `FileSearchSpec`, `SearchLimits`, `FileMatch`, `SearchStats` → T9, T24, T25; T10 `DownloadItem`, `DownloadDest` → T16, T21; T11 `PastePlan`/`Paste` → T22; T12 `HexView`, `HexSource` → T13, T16, T25, M6 T17–T18; T15 `TextEditor`, `detect_lang` → T16; T16 `Viewer`, `OpenAs`, `GoTo`, `Pick::Download` → T17, T18, T21, T24, T25; T21 `menu_item`, `small_note` → T23.
- **Spec gaps found and settled here:** the spec's "search field that filters the folder on show by name (as today)" has no counterpart today (decision 16 adds it); "Cmd+C copies paths as text" and "Cmd+C copies for Paste" collide (decision 7 does both); the staging place for a shell-user write on a Play Store device isn't named (decision 9: `/data/local/tmp`); Paste into the same folder and between two apps' folders aren't covered (decision 8 refuses both); whether a Restore keeps a backup of what it replaces isn't said (decision 10: it does); host-side filtering means skipped files still cost bytes read (decision 11, said in the results); Highlights matches from the viewer aren't said to join the match list (decision 17: marks only).
- **Known soft spots:** egui 0.38's `TextEdit::layouter` signature and `dropped_files` paths per platform (check docs.rs at T15 and T22); toybox `dd`, `stat -c %C` and `sha1sum` on every image (live run); `exec-in` behaviour on adb 37 (T1's fake mirrors it, the live run confirms).
