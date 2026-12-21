# SQLite Editor in the File Viewer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A SQLite file opens in the file viewer as a database that can be browsed, filtered, searched and queried, and edited on a private copy that is written back to the device after a confirm, with the app stopped, a backup kept and the result verified.

**Architecture:**
- **`aemu-sqlite`** gets a second open mode (`Database::open_edit`) with a write authorizer, schema, structure and info reads, rows with keys and filters, full cell reads, grid edits and SQL that produce `Change` records, search of all tables, Undo by rebuilding from a baseline, and the save preparation (checkpoint, journal mode, integrity and foreign-key checks). All of it runs on the existing `DbWorker` thread.
- **`aemu-core`** gets the owner rules and the stopped edit copy (main file, `-wal`, `-journal` and a baseline copy), streamed database backups in `filebackup`, large-file staging (`adb push` as root, chunked `exec_in` through `run-as`), the database save with auto-restore, Restore, and the refusal of database files on the text save path. The app reaches all of it through `aemu-core` re-exports.
- **`aemu-app`** absorbs `panels/database.rs` into a Database view inside the viewer (`panels/viewer/db/`): sidebar, Rows with a filter row, Structure, Info, SQL, cell detail and editor, Changes, the Save dialog, Restore and Search all tables.

**Tech Stack:** Rust 1.100, edition 2024, eframe/egui 0.38, tokio, rusqlite 0.44 (bundled), `regex` 1, `aws-lc-rs` (SHA-256), `base64` 0.22, `serde_json`, all already in the workspace. **No new crate.** Two changes to existing ones: rusqlite gains its `functions` feature (no new crate; for the `regexp` function), and `aemu-sqlite` gains `regex = { workspace = true }`. `docs/third-party-crates.txt` must come out unchanged when regenerated (T14 checks it).

**Spec:** `docs/superpowers/specs/2026-12-20-sqlite-editor-design.md` (approved 2026-12-20; binding, "Settled after the builder check" included). `CLAUDE.md` is binding: its decision "SQLite … read-only on a pulled copy" is reopened by the owner for this feature only, and T14 records that. Patterns follow `docs/superpowers/plans/2026-12-18-file-viewer.md`.

**Version:** none of these tasks bumps `VERSION`. This ships in **1.4.0** with M6; user-visible changes go under "Unreleased" in `CHANGELOG.md` (T14).

## Starting state and order

- Branch `m6-app-testing-toolkit` at `bb3f1cf` (the spec commit). Another session edits `crates/aemu-core/src/workbench/` and `crates/aemu-core/src/lib.rs`; **before T1, check `git status` and rebase on its commits; never stage its files.** Each task touches `lib.rs` only to add re-exports.
- **Read the current code of every file a task modifies first.** Names used as existing: `Database::{open, open_with_timeout, run, map_error, tables, page, count, query}`, `Guard`, `authorize`, `UNSAFE_FUNCTIONS`, `check_file`, `collect`, `cell_of`, `plain`, `plain_bytes`, `plain_name`, `plain_message`, `quote_ident`, `raw_tables`, `raw_columns`, `find_table`, `DbWorker::{spawn, spawn_with_options, send, poll, cancel}`, `ANSWER_DEADLINE`, `WorkerOptions`; `dbcopy::{copy_database, fetch, Part, DbCopy, DB_COPY_CAP, DB_IDLE, DB_MAIN_SCRIPT, DB_WAL_SCRIPT}`; `save::{save_on, restore_on, step, Step, device_sha, Staging, staging_dir, WriteSlot, Answer, read_facts, resolve, plain_path, shared_storage, save_needs_root, SHA_SCRIPT, MKDIR_SCRIPT, STAGE_SCRIPT, INPLACE_SCRIPT, WRITE_SCRIPT, ROOT_WRITE_SCRIPT, RM_SCRIPT, CACHE_SWEEP_SCRIPT, Sweeps}`; `filebackup::{BackupStore, BackupInfo, BackupId, PruneNote, Sidecar, scan_backups, sweep_leftovers, prune, write_atomic, open_plain}`; `access::{DataAccess, access_kind, app_data_package}`; `fileread::{file_head_args, parse_facts, FileFacts, FileType}`; `fresh_marker`, `read_marked`, `keys`, `uerr`, `sha256_hex`, `media::free_path`, `aemu_platform::{free_space, MIN_FREE_DISK}`, `Adb::{push, exec_in, exec_out_bytes, exec_out_to_file_counted, force_stop}`, `EXEC_IN_CAP`; in the app `DbView`, `FilesView::{open_database, database_copied, close_database, database_ui}`, `HexView::in_memory`, `TextEditor`, `pretty_json`, `panels/menu.rs` items, `files/search.rs` `SHOW_SECRET` and `excerpt_text`, `viewer::local_time_text`, `pickers::Pick`. Where a name differs, use the real one and keep this plan's meaning.
- Tests use `aemu_testkit::scripts::{AdbRule, argv_words, scripted_adb}` and `tempfile` data folders, as `dbcopy.rs` and `save.rs` do. Never `--ignored`.
- **Execution order is the task order; never in parallel.** T1–T4 `aemu-sqlite`; T5–T9 `aemu-core` (T9 also the viewer); T10–T13 `aemu-app`; T14 docs.

## Decisions (the builder's calls the spec leaves open; each reversible)

1. **Two modes, one worker type.** Browsing opens today's read-only copy (`DbWorker::spawn`). The first edit asks the spec's question; on Yes the core makes the stopped edit copy and the view swaps to `DbWorker::spawn_edit` on it. Edit mode = `Database::open_edit`: read-write without create, triggers on (`SQLITE_DBCONFIG_ENABLE_TRIGGER`), `PRAGMA recursive_triggers=OFF`, `trusted_schema` off, defensive on, writable_schema off, `PRAGMA foreign_keys` from the switch (off by default), the read mode's limits except `SQLITE_LIMIT_LENGTH` = `CELL_FILE_CAP` (64 MiB, so a from-file value fits) and `SQLITE_LIMIT_TRIGGER_DEPTH` = `EDIT_TRIGGER_DEPTH` = 32.
2. **Write authorizer** (`authorize_edit`): the read rules, plus `Insert`/`Update`/`Delete` and `Create`/`Drop` of tables, indexes, triggers and views, `AlterTable`, `Reindex` and `Analyze`, each only when the database is `main`. Pragmas: a read list (`table_info`, `table_xinfo`, `index_list`, `index_info`, `index_xinfo`, `foreign_key_list`, `data_version`) and `user_version`/`application_id` with or without a value. Denied with a reason: `Attach`, `Detach`, `Transaction`, `Savepoint`, anything on `temp`, `CreateVtable`/`DropVtable`, every other pragma, `UNSAFE_FUNCTIONS`. Because the authorizer doesn't see every statement, a keyword gate (`leading_keyword`, skipping whitespace, `--` and `/* */` comments) refuses `VACUUM`, `ATTACH`, `DETACH`, `BEGIN`, `COMMIT`, `END`, `ROLLBACK`, `SAVEPOINT` and `RELEASE` first. One statement per run (today's `MultipleStatement` check).
3. **Android-only collations and functions** (spec call 1): a table is read-only with `android_only(name)` when preparing (never running) `INSERT INTO main.t DEFAULT VALUES`, `UPDATE main.t SET c = c` (each column) or `DELETE FROM main.t` fails with `no such collation sequence: X` or `no such function: X`, or when a view that fails to prepare with one of those errors names the table as an identifier token. `LOCALIZED` and `UNICODE` in a `COLLATE` clause of any index or trigger on the table also count, even if preparing passed. Read errors that need one say `android_only_query(X)`.
4. **Keys.** A table is keyed by `rowid`, `_rowid_` or `oid`, whichever is first not shadowed by a declared column; a `WITHOUT ROWID` table by its primary key (key values over 4 KiB make that row read-only); otherwise read-only (`READ_ONLY_NO_KEY`). Views and virtual tables are read-only (`READ_ONLY_VIEW`, `READ_ONLY_VIRTUAL`).
5. **Changes** (spec call 7): each successful edit returns a `Change` (the SQL as run, its parameters, rows changed, the inserted rowid, the foreign-key switch, Grid or Sql). Values over `INLINE_VALUE_MAX` = 1 MiB are kept as owner-only files `values/<n>` in the edit folder, referred to by name. At most `MAX_CHANGES` = 1 000 ("Save or discard your changes before making more"). Undo rebuilds a scratch copy from the baseline and swaps it in only when every replayed change matched (rows changed and, for inserts, the rowid); otherwise the working copy is untouched and the dialog says "Can't undo past this change. Discard all changes instead?". Free space for the scratch copy (baseline size + `MIN_FREE_DISK`) is checked first.
6. **Time limits.** Edits and reads keep `QUERY_TIMEOUT` (5 s). Checkpoint, integrity, foreign-key and quick checks, Undo's rebuild and Export database use `MAINT_TIMEOUT` = 120 s. Search all tables gives each table `QUERY_TIMEOUT` and the whole search `SEARCH_TOTAL_LIMIT` = 60 s. Each request's answer deadline follows its limit (`DbRequest::answer_deadline`), so a long check isn't abandoned.
7. **Integrity with Android collations.** `prepare_save` runs `PRAGMA integrity_check`. If that fails only because a collation is missing, it runs `PRAGMA integrity_check(t)` for every table that isn't read-only under decision 3, plus `PRAGMA quick_check`, and reports the skipped tables as `unchecked` ("Not checked here: uses Android-only collations"). They were never editable, so the save may go on.
8. **Edit copy layout:** `<data>/tmp/db-<16 hex>/` (owner-only) with `work/<name>`, `base/<name>` (each with the `-wal`/`-journal` copied, if any) and `values/`. `DbCopy` owns the whole folder; `CloseDatabase(work)` removes it. Baseline hashes are the host SHA-256 of the copied files (`None` = absent on the device).
9. **The running check** (spec call 4): `RUNNING_SCRIPT` reports `running` when `pidof -- "$1"` finds a process or any `ps -A -o NAME=` name equals `<pkg>` or starts with `<pkg>:` (compared with a quoted `case` pattern, never a regex). `pidof` alone misses `<pkg>:service` processes.
10. **Who can be stopped:** `db_owner(path)` takes `/data/data/<pkg>/…`, `/data/user/<n>/<pkg>/…` and `/data/user_de/<n>/<pkg>/…`. On the device, `dumpsys package <pkg>` (at most 512 KiB) must show the package installed, without `PERSISTENT` in `flags=`/`pkgFlags=`, without `sharedUser=` and with an app id ≥ 10000. Saving needs root, or `run-as` with today's access rule (`/data/data` and `/data/user/0`). Every other case is browse-only, with the reason as small text.
11. **Transport** (spec call 5): as root, `adb push` to `/data/local/tmp/aemu-edit-<16 hex>/f`; through `run-as`, the first chunk goes in with `STAGE_SCRIPT` and the rest with `APPEND_SCRIPT` (`umask 077; cat >> "$1"`), in `EXEC_IN_CAP` (4 MiB) chunks into the app's `cache/aemu-edit-<16 hex>/f`. Each staged file is then checked by SHA-256 against the host file's streamed SHA-256.
12. **Database backups** (spec call 6): one record `<stem>.bak` (main), `<stem>.wal` and `<stem>.journal` (when present), with a sidecar version 2: `{version, path, size (all parts), sha256 (main), parts: [{part, size, sha256}]}`. Files are written as owner-only `.tmp` files, streamed from the device, hashed on the host, then renamed. `scan_backups` counts a record's parts together toward `MAX_BACKUP_BYTES`. Pruning removes all of a record's parts and runs oldest first, as for text backups. `read` refuses a database record and `read_database` refuses a text one.
13. **Write script codes** (new): 78 the app is running (nothing removed, nothing written); 79 a `-wal`, `-shm` or `-journal` that is neither absent, a link nor a regular file, found by a check before anything is removed (nothing removed, nothing written); 81 a companion still there after the removal ("companions partly removed": some may be gone, nothing written), which takes the restore path through `write_parts` like 72 (amended in T7 fix round 1). 70–77 keep their meaning. `WRITE_SCRIPT` and `ROOT_WRITE_SCRIPT` forward an optional `$5` to the inner script as its `$3` (empty for text saves).
14. **Row counts:** the sidebar counts every table at open when the file is at most `AUTO_COUNT_MAX` = 16 MiB; above that each table has a Count button, and a selected table is counted when it opens.
15. **Export database…:** the worker checkpoints (`PASSIVE`) and copies the main file to `<edit or copy folder>/export-<n>.db` (create-new); then `ToolCommand::ExportDatabaseFile { local, dest }` publishes it to the picked place without overwriting (`media::free_path`). The core takes only a `local` inside one of this device's copy folders.

## Global Constraints

- No new crate (only the rusqlite `functions` feature and `regex` in `aemu-sqlite`, both noted above). `aemu-app` reaches new types only through `aemu-core` re-exports (`aemu_core::sqlite::*`) and `aemu-platform`.
- **Hostile text:** every database name, cell, schema SQL, error message and device output is untrusted. It is bounded as it is built (`plain`, `plain_name`, `plain_message`, the caps here), shown as plain text only, with control and bidi characters drawn visibly (the editor widget, `sanitize_line`), and never logged. `Debug` of every new type that carries SQL, values, paths or excerpts shows lengths only. Parsers of device output get `#![deny(clippy::indexing_slicing)]` and a seeded random-input test that never panics.
- Device commands are one quoted line through `device_argv`, with each path and the package as their own arguments after `--`. Only in-band markers, codes and hashes are read; never adb's exit status.
- Writes only after a confirm that names the file, the device and the app; only the file that was opened (links refused at write time); every staged and written file verified by SHA-256; never a save without a backup.
- Nothing hover-only: reasons as small text under what they explain (`panels/menu.rs` pattern). Times local, 24-hour (`local_time_text`).
- Exact copy from the spec: "Editing needs a copy taken while <app> is stopped. Stop <app> and copy again?"; "<app> will be stopped so it can't write to the database while it's replaced. Its current file is kept as a backup."; "<app> started again; nothing was written"; "Can't undo past this change. Discard all changes instead?"; "Databases are edited in the Database view, which stops the app and handles its journal."; "Not a plain SQLite database"; "Enforce foreign keys"; "Show secret text"; "Open the app"; "Overwrite anyway"; "Open as hex"; "Export database…"; "Save cell to file…"; "Discard changes".
- TDD in every task: failing tests first, with the names and values given. Every command runs with `PATH="/opt/homebrew/opt/rustup/bin:/opt/homebrew/bin:$PATH"`. Before every commit: `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`.
- Commit author `25682725+jozeta@users.noreply.github.com`, no AI attribution; stage only the files the task touched; keep `.gitignore` current.
- `/security-review` after T1, T2, T5, T6, T7, T8 and T9. `/code-review high` before the branch leaves the machine.

## Review Focus

1. **The app restarts during a save** (a broadcast, a content-provider query or a job wakes it between the stop and the write). Expected: it is stopped once more; if it still runs, "<app> started again; nothing was written", with no file removed or changed. The write script checks again on the device. Tests: T7 `app_started_again_is_stopped_once_more`, `app_that_keeps_running_refuses_and_writes_nothing`, `db_inplace_script_refuses_while_app_runs_78` (host run).
2. **A WAL-mode database with an uncheckpointed `-wal`.** Expected: the edit copy takes the `-wal`, rows that are only in it show and stay, the saved main file holds them after the checkpoint, and the device's `-wal` and `-shm` are gone before `cat >`. Tests: T4 `prepare_save_folds_the_wal_into_the_main_file`; T5 `edit_copy_takes_the_wal_and_hashes_it`; T7 `save_removes_wal_shm_and_journal_before_writing`.
3. **A hot `-journal`** (the app was killed mid-transaction in rollback mode). Expected: it is copied, hashed, backed up and rolled back on the host when the copy opens; Save removes the device's `-journal` before writing; Restore writes it back as recorded. Tests: T1 `hot_journal_is_rolled_back_when_opened_for_edit`; T5 `edit_copy_takes_the_journal_and_hashes_it`; T6 `database_backup_keeps_main_wal_and_journal`; T8 `restore_writes_the_recorded_journal`.
4. **Android-only collations** (`COLLATE LOCALIZED` or `UNICODE` indexes, triggers calling Android's functions). Expected: browsing works, the table is read-only with the reason, a sort on such a column fails with a plain message, and Save isn't blocked by an integrity check the host can't run. Tests: T1 `localized_index_makes_its_table_read_only`, `browsing_a_localized_table_works`, `sorting_by_a_localized_column_says_android_only`; T4 `integrity_with_an_untouched_localized_index_is_ok_with_a_note`.
5. **A cell over 4 MiB.** Expected: it is never loaded whole into the grid or the editor; editing offers only "From file…" (up to 64 MiB) and NULL; "Save cell to file…" writes it whole. Tests: T2 `cell_over_4_mib_reads_as_too_large`, `set_from_a_64_mib_file_and_save_it_back_out`; T11 `a_large_cell_offers_only_file_and_null`.
6. **A save that fails after the `-wal` is removed** (`cat >` stops part-way, or the result's hash is wrong). Expected: the backup (main and `-wal`) is restored automatically and the dialog says whether that restore was verified; if the restore also fails, the dialog says the backup is kept on this computer and names Restore. Tests: T7 `failure_after_wal_removed_restores_main_and_wal_verified`, `a_failed_auto_restore_says_so`.

---

### Task 1: aemu-sqlite edit mode, write authorizer, schema, structure and info

**Files:** Modify `Cargo.toml` (rusqlite `functions` feature), `crates/aemu-sqlite/{Cargo.toml,src/lib.rs}`. Create `crates/aemu-sqlite/src/{schema.rs,authz.rs}`.

**Interfaces:**
- Produces:
  - `pub const CELL_EDIT_CAP: usize = 4 << 20; pub const CELL_FILE_CAP: usize = 64 << 20; pub const MAINT_TIMEOUT: Duration = Duration::from_secs(120); const EDIT_TRIGGER_DEPTH: i32 = 32; pub const MAX_CREATE_SQL: usize = 64 << 10;`
  - `pub enum OpenMode { ReadOnly, Edit }`; `impl Database { pub fn open_edit(path: &Path, timeout: Duration) -> Result<Database, SqlError>; pub fn mode(&self) -> OpenMode; pub fn set_foreign_keys(&self, on: bool) -> Result<(), SqlError> }` (decision 1). `check_file` also refuses a `-journal` beside the file that isn't a regular file.
  - `fn authorize_edit(ctx: &AuthContext<'_>) -> Authorization` (decision 2); `pub fn leading_keyword(sql: &str) -> Option<String>` (upper-cased, at most 16 characters).
  - `pub enum ObjectKind { Table, WithoutRowid, Virtual, View, Index, Trigger }`; `pub enum Editable { Rowid { alias: &'static str }, PrimaryKey { columns: Vec<String> }, ReadOnly(String) }`; `pub struct SchemaObject { pub name: String, pub kind: ObjectKind, pub table: String, pub count: Option<u64>, pub edit: Editable }`; `pub const READ_ONLY_VIEW: &str = "Views can't be edited; change the tables they read.";` `pub const READ_ONLY_VIRTUAL: &str = "Virtual tables (full-text search, R-tree) are read-only here.";` `pub const READ_ONLY_NO_KEY: &str = "This table has no rowid or primary key to find a row by.";` `pub const BROWSE_ONLY: &str = "Browsing a copy: start editing to change it.";` `pub fn android_only(name: &str) -> String` = `"Uses {name}, which only Android has, so editing it here could leave its index out of order on the device."`; `pub fn android_only_query(name: &str) -> String` = `"This needs {name}, which only Android has. Browse without sorting or filtering by that column."`
  - `impl Database { pub fn schema(&self, count_rows: bool) -> Result<Vec<SchemaObject>, SqlError>; pub fn structure(&self, table: &str) -> Result<TableStructure, SqlError>; pub fn info(&self) -> Result<DbInfo, SqlError>; pub fn quick_check(&self) -> Result<CheckResult, SqlError> }` (decisions 3, 4; in `ReadOnly` mode every table is `ReadOnly(BROWSE_ONLY)` unless a stronger reason applies).
  - `pub struct TableStructure { pub columns: Vec<ColumnDetail>, pub indexes: Vec<IndexDetail>, pub foreign_keys: Vec<ForeignKey>, pub triggers: Vec<String>, pub create_sql: String }`, `pub struct ColumnDetail { pub name: String, pub decl_type: String, pub not_null: bool, pub default: Option<String>, pub pk: u32 }`, `pub struct IndexDetail { pub name: String, pub unique: bool, pub columns: Vec<String> }`, `pub struct ForeignKey { pub from: String, pub table: String, pub to: String, pub on_update: String, pub on_delete: String }`; `pub struct DbInfo { pub page_size: u64, pub page_count: u64, pub file_size: u64, pub encoding: String, pub user_version: i64, pub application_id: i64, pub journal_mode: String }`; `pub struct CheckResult { pub ok: bool, pub problems: Vec<String>, pub unchecked: Vec<String> }` (at most 20 problems, each `plain_message`).
  - `map_error`: `no such collation sequence: X` and `no such function: X` become `SqlError::Other(android_only_query(X))`.
  - Worker: `DbWorker::spawn_edit(paths: EditPaths, free_space: fn(&Path) -> std::io::Result<u64>) -> DbWorker` (opens `paths.work` with `open_edit`); `pub struct EditPaths { pub work: PathBuf, pub baseline: PathBuf, pub values: PathBuf }` (`Debug` lengths only); `DbRequest::{Schema { ticket, count_rows }, Structure { ticket, table }, Info { ticket }, QuickCheck { ticket }, SetForeignKeys { ticket, on }}` with `DbReply::{Schema(..), Structure(..), Info(..), Check(..), Done(Result<(), SqlError>)}`; `pub fn answer_deadline(&self) -> Duration` on `DbRequest` (decision 6; `QuickCheck` gets `2 * MAINT_TIMEOUT + 2 s`). `Tables`/`Page` stay until T10.

- [ ] **Step 1: Failing tests** (`crates/aemu-sqlite/src/schema.rs` and `authz.rs` test modules; fixtures built by a separate writable connection, as `fixture()` does):
  - `edit_mode_writes_and_read_mode_still_refuses`: `open_edit` + `UPDATE t SET a = 2` changes one row; `open` + the same is `SqlError::Denied(_)`.
  - `edit_mode_runs_triggers_but_not_recursively`: an AFTER INSERT trigger that inserts into `log` runs once; `PRAGMA recursive_triggers` reads `0`.
  - `foreign_keys_follow_the_switch`: default reads `0`; after `set_foreign_keys(true)` reads `1`.
  - `write_authorizer_refusals`: each of `ATTACH 'x' AS y`, `DETACH y`, `VACUUM`, `VACUUM INTO '/tmp/x.db'`, `BEGIN`, `SAVEPOINT s`, `PRAGMA writable_schema=ON`, `PRAGMA journal_mode=OFF`, `CREATE TEMP TABLE x(a)`, `CREATE VIRTUAL TABLE v USING fts5(a)`, `SELECT load_extension('x')` is `SqlError::Denied(_)`, and no file `x.db` exists next to the database afterwards.
  - `pragma_read_list_and_user_version_are_allowed`: `PRAGMA table_info(t)` returns rows; `PRAGMA user_version = 7` then reads `7`.
  - `leading_keyword_skips_comments`: `"  -- c\n/* x */ vacuum"` → `Some("VACUUM")`; `""` → `None`.
  - `hot_journal_is_rolled_back_when_opened_for_edit`: a fixture copied mid-transaction (writer with `PRAGMA cache_size=1`, `BEGIN`, 500 inserts, then the main file and `-journal` copied) opens with `open_edit` and shows the row count from before the transaction; `quick_check` gives `ok: true`.
  - `localized_index_makes_its_table_read_only`: a fixture whose index is made with `COLLATE NOCASE` and then renamed to `LOCALIZED` through `PRAGMA writable_schema=ON` in the fixture writer → `schema(false)` gives that table `Editable::ReadOnly(r)` with `r.contains("LOCALIZED")`; another table is `Rowid { alias: "rowid" }`.
  - `a_trigger_calling_an_android_function_makes_its_table_read_only` (trigger body `SELECT _TOKENIZE('a', 1, 'b', ' ')`).
  - `browsing_a_localized_table_works`: `page` without sort returns its rows.
  - `sorting_by_a_localized_column_says_android_only`: `page` sorted by that column is `Err(SqlError::Other(m))` with `m == android_only_query("LOCALIZED")`.
  - `keys_follow_the_rowid_aliases_and_primary_keys`: a column named `rowid` gives `Rowid { alias: "_rowid_" }`; columns `rowid`, `_rowid_` and `oid` with no primary key give `ReadOnly(READ_ONLY_NO_KEY)`; `WITHOUT ROWID` with `PRIMARY KEY (a, b)` gives `PrimaryKey { columns: ["a", "b"] }`; a view gives `READ_ONLY_VIEW`; an fts5 table gives `READ_ONLY_VIRTUAL`.
  - `read_mode_tables_are_browse_only`: in `open`, a plain table is `ReadOnly(BROWSE_ONLY)`.
  - `structure_lists_columns_indexes_keys_and_triggers` (a `NOT NULL DEFAULT 'x'` column, a unique index, `REFERENCES p(id) ON DELETE CASCADE`, one trigger; `create_sql` starts `CREATE TABLE`).
  - `info_reads_the_header_values` (`page_size` 4096, `user_version` 3, `application_id` 42, `journal_mode` `"wal"` for a WAL fixture).
  - `hostile_names_and_sql_are_plain_and_capped`: a table named `"a\u{202e}b\n"` lists as one plain line; a 100 KiB `CREATE` statement comes back cut to `MAX_CREATE_SQL` bytes plus `…`.
  - `edit_mode_length_limit_is_64_mib`: `SELECT zeroblob(64 << 20)` succeeds in edit mode, and `zeroblob((64 << 20) + 1)` is "too big to show".
  - `a_linked_journal_is_refused` (Unix).
  - `quick_check_has_its_own_deadline`: `DbRequest::QuickCheck{..}.answer_deadline() == Duration::from_secs(242)`.
- [ ] **Step 2: Run** `cargo test -p aemu-sqlite` → the new tests FAIL.
- [ ] **Step 3: Implement** `open_edit` (sharing one private `open_inner(path, timeout, mode)` with `open_with_timeout`), `authorize_edit`, `leading_keyword` (applied in `query`/`execute` before preparing), `schema`, `structure`, `info`, `quick_check` (under `MAINT_TIMEOUT`), the error mapping and the worker requests. The editability probe prepares statements only inside `run(false, …)` and never steps them.
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Open SQLite copies for editing under a write authorizer and read their schema`.

### Task 2: Rows with keys and filters, full cells and edits

**Files:** Create `crates/aemu-sqlite/src/{rows.rs,edit.rs}`. Modify `crates/aemu-sqlite/src/{lib.rs,worker.rs}`.

**Interfaces:**
- Consumes: T1 `OpenMode`, `Editable`, `EditPaths`, `CELL_EDIT_CAP`, `CELL_FILE_CAP`.
- Produces:
  - `pub enum SqlValue { Null, Int(i64), Real(f64), Text(String), Blob(Vec<u8>) }`; `pub enum RowKey { Rowid(i64), Pk(Vec<SqlValue>) }`; `pub enum FilterOp { Contains, Eq, Lt, Gt, IsNull, NotNull }`; `pub struct ColumnFilter { pub column: String, pub op: FilterOp, pub value: String }`; `pub fn filter_value(text: &str) -> SqlValue` (an `i64`, else a finite `f64`, else text); `pub fn like_pattern(text: &str) -> String` (`%` + `\`, `%`, `_` escaped with `\` + `%`, used with `ESCAPE '\'`).
  - `pub struct RowsQuery { pub table: String, pub order: Option<(String, bool)>, pub filters: Vec<ColumnFilter>, pub offset: u64, pub limit: u32 }`; `pub struct RowsPage { pub result: QueryResult, pub keys: Vec<Option<RowKey>> }`; `impl Database { pub fn rows(&self, q: &RowsQuery) -> Result<RowsPage, SqlError> }` (the key is selected as extra hidden columns; only parameters carry values, names only through `quote_ident` of names matched back with `find_table`/`raw_columns`).
  - `pub enum FullValue { Null, Int(i64), Real(f64), Text(Vec<u8>), Blob(Vec<u8>), TooLarge { len: u64, text: bool } }` (`Debug` lengths); `impl Database { pub fn cell(&self, table: &str, key: &RowKey, column: &str) -> Result<FullValue, SqlError>; pub fn cell_to_file(&self, table: &str, key: &RowKey, column: &str, dest: &Path) -> Result<u64, SqlError> }`. `cell` reads `typeof` and the byte length first, so a value over `CELL_EDIT_CAP` is never loaded; `cell_to_file` writes create-new, up to `CELL_FILE_CAP`.
  - `pub enum EditValue { Value(SqlValue), FromFile(PathBuf) }`; `pub enum GridEdit { Set { table: String, key: RowKey, column: String, value: EditValue }, Insert { table: String, values: Vec<(String, EditValue)> }, Delete { table: String, keys: Vec<RowKey> } }` (at most `MAX_DELETE_ROWS` = 1 000 keys).
  - `pub enum ChangeValue { Inline(SqlValue), Stored { name: String, len: u64, blob: bool } }`; `pub enum ChangeSource { Grid, Sql }`; `pub struct Change { pub sql: String, pub params: Vec<ChangeValue>, pub rows: u64, pub inserted: Option<i64>, pub fk: bool, pub source: ChangeSource }` (`Debug` lengths only); `impl Change { pub fn display(&self) -> String }` (parameters shown inline: text quoted and cut to 200 characters, `BLOB (n bytes)`, `NULL`; whole line plain, at most 2 000 characters).
  - `pub enum SqlOutcome { Rows(QueryResult), Changed(Change) }`; `impl Database { pub fn apply(&self, edit: GridEdit, values_dir: &Path) -> Result<Change, SqlError>; pub fn execute(&self, sql: &str, values_dir: &Path) -> Result<SqlOutcome, SqlError> }` (in `ReadOnly` mode `execute` is today's `query` and `apply` is `Denied(BROWSE_ONLY)`; `fk` is recorded from the connection's switch). `pub const MAX_DELETE_ROWS: usize = 1_000; pub const INLINE_VALUE_MAX: usize = 1 << 20;`
  - `apply` refuses a table that isn't editable with its reason; a `Set` or `Delete` whose row count differs from its keys is rolled back (one savepoint per `apply`) with `"The row is gone or changed; reload the page."`
  - `impl Database { pub fn snapshot_to(&self, dest: &Path) -> Result<u64, SqlError> }` (decision 15).
  - Worker: `DbRequest::{Rows { ticket, query }, Cell { ticket, table, key, column }, CellToFile { ticket, table, key, column, dest }, Apply { ticket, edit }, Execute { ticket, sql }, Snapshot { ticket, dest }}` → `DbReply::{RowsPage(..), Cell(..), Written(Result<u64, SqlError>), Changed(Result<Change, SqlError>), Executed(Result<SqlOutcome, SqlError>)}`.

- [ ] **Step 1: Failing tests:**
  - `rows_carry_their_keys`: a rowid table's page has `keys[i] == Some(RowKey::Rowid(id))`; a `WITHOUT ROWID` table's has `Some(Pk([Text("a"), Int(1)]))`; a view's are `None`.
  - `filters_are_parameters`: `Contains` with `50%_\` finds only the row holding that literal text; `Eq "7"` matches the integer 7; `Lt "2.5"`; `IsNull`; and the value `'); DROP TABLE t; --` finds nothing and leaves `t` intact.
  - `filters_and_sort_combine_with_paging` (offset 100, limit 100, sorted descending).
  - `cell_reads_full_text_by_key`: a 300 KiB text cell comes back whole as `Text` with the same bytes; text that isn't UTF-8 keeps its bytes.
  - `cell_over_4_mib_reads_as_too_large`: a `(4 << 20) + 1` byte blob → `TooLarge { len: 4194305, text: false }`.
  - `set_from_a_64_mib_file_and_save_it_back_out`: `apply(Set{ value: FromFile(64 MiB file) })` → `Change` with `params[0] == Stored { len: 67108864, blob: true, .. }` and a `values/` file of that size; `cell_to_file` writes identical bytes; a 64 MiB + 1 file is refused before reading it whole.
  - `grid_edits_record_their_keys`: `Set` gives `sql == "UPDATE main.\"t\" SET \"a\" = ?1 WHERE rowid = ?2"` and `rows == 1`; `Insert` gives `inserted == Some(n)`; `Delete` of 3 keys gives `rows == 3`.
  - `a_set_on_a_gone_row_changes_nothing` (the error text above, and the table unchanged).
  - `read_only_tables_refuse_edits_with_their_reason` (a view, a `LOCALIZED` table).
  - `sql_box_changes_are_recorded`: `execute("DELETE FROM t WHERE a > 5")` → `Changed(Change { rows: 4, source: Sql, .. })`; a `SELECT` → `Rows`; `"SELECT 1; SELECT 2"` → "Run one statement at a time."
  - `change_display_shows_values_plain_and_capped` (a 10 000-character text shows 200 characters and `…`; a blob shows `BLOB (3 bytes)`; a newline shows as one plain line).
  - `debug_of_changes_and_values_shows_lengths` (`format!("{:?}", change)` holds no value text).
  - `snapshot_is_a_checkpointed_copy_and_never_overwrites` (a WAL fixture's snapshot holds its rows with no `-wal` beside it; an existing `dest` → error, the file untouched).
- [ ] **Step 2: Run** `cargo test -p aemu-sqlite rows edit` → FAIL.
- [ ] **Step 3: Implement** `rows.rs` (query building from matched raw names and `?n` parameters only) and `edit.rs`; values over `INLINE_VALUE_MAX` go to `values_dir/<n>` (create-new, owner-only through `std::os::unix::fs::OpenOptionsExt::mode(0o600)` on Unix; the folder itself is made owner-only by the core in T5).
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Page rows by key with filters, read whole cells and record edits`.

### Task 3: Search all tables

**Files:** Create `crates/aemu-sqlite/src/search.rs`. Modify `crates/aemu-sqlite/src/{lib.rs,worker.rs}`.

**Interfaces:**
- Consumes: T2 `RowKey`, `like_pattern`.
- Produces:
  - `pub const MAX_DB_HITS: usize = 2_000; pub const SEARCH_TOTAL_LIMIT: Duration = Duration::from_secs(60); pub const EXCERPT_CHARS: usize = 120; pub const MAX_SEARCH_TEXT: usize = 1_000;`
  - `pub struct SearchSpec { pub text: String, pub case: bool, pub regex: bool }`; `pub struct DbHit { pub table: String, pub key: RowKey, pub column: String, pub excerpt: String, pub at: Range<usize> }` (`at` a char range inside `excerpt`); `pub struct SearchOutcome { pub hits: Vec<DbHit>, pub tables_searched: u32, pub skipped: Vec<(String, String)>, pub capped: bool, pub stopped: bool, pub timed_out: bool }`.
  - `impl Database { pub fn search(&self, spec: &SearchSpec, stop: &AtomicBool) -> Result<SearchOutcome, SqlError>; pub fn locate(&self, table: &str, key: &RowKey) -> Result<u64, SqlError> }`. Only an empty or too-long text or an invalid regex is an `Err`. A stop, a time limit or the cap ends with `Ok` and the hits so far.
  - `regexp(pattern, text)` registered on every connection with `SQLITE_UTF8 | SQLITE_DETERMINISTIC | SQLITE_DIRECTONLY` (so a schema can't call it). It caches one compiled `regex::RegexBuilder` result (`size_limit` and `dfa_size_limit` 1 MiB, `(?i)` unless `case`).
  - Each table and column: `typeof(c) = 'text' AND c LIKE ?1 ESCAPE '\'` (case-insensitive), `instr(c, ?1) > 0` (case), or `c REGEXP ?1`. Each table runs under `QUERY_TIMEOUT` (one that times out is listed in `skipped` as `"took too long"`), and the whole search under `SEARCH_TOTAL_LIMIT`. Virtual tables are skipped (`"virtual table"`).
  - Worker: `DbRequest::Search { ticket, spec }` → `DbReply::Search(Result<SearchOutcome, SqlError>)`; `DbRequest::Locate { ticket, table, key }` → `DbReply::Located(Result<u64, SqlError>)`. `DbWorker::cancel` sets the search's stop flag as well as interrupting, so a stopped search **always** answers once with `stopped: true`. `answer_deadline` for `Search` is `SEARCH_TOTAL_LIMIT + 2 * QUERY_TIMEOUT + 2 s`.

- [ ] **Step 1: Failing tests:**
  - `search_finds_text_in_every_text_column` (3 tables, a hit in each; an integer column holding 42 isn't searched for `"42"`).
  - `like_is_case_insensitive_and_escapes_wildcards` (`"a_b"` doesn't match `"axb"`).
  - `case_sensitive_uses_exact_text`.
  - `regex_search_uses_the_registered_function` and `an_invalid_regex_is_an_error`.
  - `regexp_cannot_be_called_from_the_schema`: a view using `regexp` fails to read.
  - `hits_are_capped_at_2000_and_flagged` (3 000 matching rows → 2 000 hits, `capped: true`).
  - `excerpt_is_120_chars_around_the_match_and_plain` (a match at character 5 000 of a 10 000-character value; the excerpt has at most 120 characters, `at` covers the match, and a `\u{202e}` inside is made plain).
  - `a_stopped_search_answers_with_what_it_found`: through `DbWorker`, `cancel()` during a search over a 200 000-row table → one `Search(Ok(o))` with `o.stopped`.
  - `a_slow_table_is_skipped_not_fatal` (worker options with a 50 ms timeout).
  - `locate_gives_the_row_offset` (rowid 150 after 3 deleted earlier rows → offset 146).
- [ ] **Step 2: Run** `cargo test -p aemu-sqlite search` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Search every table of a database copy`.

### Task 4: Undo by replay, and the save preparation

**Files:** Create `crates/aemu-sqlite/src/replay.rs`. Modify `crates/aemu-sqlite/src/{lib.rs,worker.rs,edit.rs}`.

**Interfaces:**
- Consumes: T1 `EditPaths`, `CheckResult`; T2 `Change`, `ChangeValue::Stored`.
- Produces:
  - `pub const MAX_CHANGES: usize = 1_000; pub const NO_ROOM_TO_UNDO: &str = "There isn't enough free disk space to undo. Free some space, or discard all changes.";` `pub const CANT_UNDO: &str = "Can't undo past this change. Discard all changes instead?";`
  - `pub enum RebuildOutcome { Done, Stopped { at: usize, reason: String } }`; the worker's `DbRequest::Rebuild { ticket, changes: Vec<Change> }` → `DbReply::Rebuilt(Result<RebuildOutcome, SqlError>)` (decision 5: scratch `work/../undo/` from `baseline` and its `-wal`/`-journal`, replay with each change's `fk`, swap only on `Done`; the free-space check through the `fn` given to `spawn_edit`; total limit `MAINT_TIMEOUT`).
  - `pub struct FkViolation { pub table: String, pub rowid: Option<i64>, pub parent: String }`; `pub struct SavePrep { pub integrity: CheckResult, pub fk: Vec<FkViolation>, pub fk_more: bool, pub size: u64 }`; `impl Database { pub fn prepare_save(&self) -> Result<SavePrep, SqlError> }`: `PRAGMA wal_checkpoint(TRUNCATE)` (busy → `Other("The copy is busy; try again.")`), `PRAGMA journal_mode=DELETE` (must answer `delete`), integrity per decision 7, `PRAGMA foreign_key_check` (at most `MAX_FK_SHOWN` = 100), then no `-wal` or `-journal` may be left beside the file. All under `MAINT_TIMEOUT`.
  - Worker: `DbRequest::PrepareSave { ticket }` → `DbReply::Prepared(Result<SavePrep, SqlError>)`; `answer_deadline` for `Rebuild` and `PrepareSave` is `2 * MAINT_TIMEOUT + 2 s`.

- [ ] **Step 1: Failing tests:**
  - `undo_rebuilds_without_the_last_change` (3 grid changes; rebuild with the first 2 → the third's value is gone, the first two stay).
  - `undo_replays_stored_values` (a `Stored` 2 MiB blob change replays from `values/`).
  - `undo_stops_when_a_replay_changes_other_rows_and_leaves_the_copy_alone`: change 1 is `DELETE FROM t WHERE a > random()`-style (the fixture makes replay count differ: the recorded `rows` edited to 99) → `Stopped { at: 0, .. }`, and the working copy still holds all 3 changes; no `undo/` folder is left.
  - `undo_refuses_without_free_space` (the `fn` returns 0 → `Err(Other(NO_ROOM_TO_UNDO))`, working copy unchanged).
  - `undo_keeps_each_changes_foreign_key_switch` (a change made with `fk: true` that cascades replays with the cascade).
  - `prepare_save_folds_the_wal_into_the_main_file`: a WAL fixture whose last 10 rows are only in the `-wal` (writer kept open with `wal_autocheckpoint=0`, files copied) → after `prepare_save`, no `-wal` beside the copy, `journal_mode` reads `delete`, and a fresh read-only `Database::open` of the main file alone shows those 10 rows.
  - `prepare_save_reports_the_first_integrity_problem` (a fixture with a page overwritten by zeros → `integrity.ok == false`, `problems[0]` non-empty and plain).
  - `integrity_with_an_untouched_localized_index_is_ok_with_a_note` (`ok: true`, `unchecked == ["<table>"]`).
  - `foreign_key_violations_are_listed_not_fatal` (2 orphan rows → `fk.len() == 2`, `fk_more == false`).
  - `long_requests_have_long_deadlines` (`Rebuild` and `PrepareSave` → 242 s).
- [ ] **Step 2: Run** `cargo test -p aemu-sqlite replay prepare` → FAIL.
- [ ] **Step 3: Implement.** The swap: close the working connection, remove working `-wal`/`-shm`/`-journal`, rename the scratch main over the working main, rename its `-wal`/`-journal` if any, reopen with `open_edit`.
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Undo by replaying changes on a baseline, and prepare a copy for saving`.

### Task 5: Owner rules and the stopped edit copy

**Files:** Create `crates/aemu-core/src/tools/dbowner.rs`. Modify `crates/aemu-core/src/tools/{dbcopy.rs,mod.rs}`, `crates/aemu-adb/src/ops.rs`, `crates/aemu-core/src/lib.rs` (re-exports only).

**Interfaces:**
- Consumes: T1 `EditPaths`; `copy_database`, `fetch`, `Part`, `DbCopy`, `DataAccess`, `step`, `fresh_marker`.
- Produces:
  - `aemu-adb`: `impl Adb { pub async fn force_stop_user(&self, serial: &str, pkg: &str, user: u32) -> Result<(), AdbError> }` (`am force-stop --user <n> <pkg>`; the package checked by `valid_package_name`).
  - `pub struct DbOwner { pub package: String, pub user: u32 }`; `pub fn db_owner(path: &str) -> Option<DbOwner>` (decision 10; `n` up to 6 digits; a path with an empty, `.` or `..` part, or ending at the package folder, is `None`).
  - `pub fn db_edit_block(root: bool, path: &str) -> Option<&'static str>` with `pub const NO_OWNER: &str = "Only databases in an app's data folder can be edited, since that app is stopped while it's written. This one can be browsed.";` and `pub const EDIT_NEEDS_ROOT: &str = "Editing this database needs root. Use a Research device.";` (`None` = editable as far as the path tells).
  - `pub struct OwnerFacts { pub installed: bool, pub persistent: bool, pub shared_user: bool }`; `pub(crate) fn parse_owner_facts(dumpsys: &[u8], package: &str) -> OwnerFacts` (only the `Package [<pkg>]` block; bounded; `indexing_slicing` denied).
  - `pub(crate) const RUNNING_SCRIPT: &str` (decision 9; `$1` package, `$2` marker; prints `running` or `stopped`, then the marker); `pub(crate) async fn app_running(t: &Target, owner: &DbOwner) -> Result<bool, String>`; `pub(crate) async fn stop_owner(t: &Target, owner: &DbOwner) -> Result<(), UserError>` (stop, check; if running, stop once more and check; still running → `uerr(format!("{app} keeps running"), "Close it on the device and try again.", "")`).
  - `pub struct DbHashes { pub main: String, pub wal: Option<String>, pub journal: Option<String> }`; `pub struct DbEditCopy { pub request: u64, pub remote: String, pub owner: DbOwner, pub paths: EditPaths, pub baseline: DbHashes, pub note: Option<String> }` (`Debug` lengths).
  - `ToolCommand::EditDatabase { path: String, request: u64 }` with `keys::db_edit(path)` (a transfer: `CancelTransfer` stops it) → `ToolUpdate::DatabaseEditCopy(Box<DbEditCopy>)` or `ToolUpdate::DatabaseEditFailed { path, request, error }`. The order: `db_edit_block`; owner facts (not installed, persistent or shared each refused with its own reason); `stop_owner`; copy `work/` (main, `-wal`, `-journal` through `Part::Journal`, a third use of `DB_WAL_SCRIPT`'s form); `app_running` again (running → the copy is dropped, `"{app} started again while it was copied. Try again."`); free space ≥ the copy's size + `MIN_FREE_DISK`, then `base/` = host copies; `values/` made owner-only; host SHA-256 of `base/` files. The `DbCopy` joins `live.db_copies` as `pull_database` does.

- [ ] **Step 1: Failing tests:**
  - `db_owner_reads_the_three_app_folders`: `/data/data/com.x/databases/a.db` → `com.x`, 0; `/data/user/10/com.x/databases/a.db` → 10; `/data/user_de/0/com.x/databases/a.db` → 0; `None` for `/sdcard/a.db`, `/data/system/x.db`, `/data/data/com.x`, `/data/data/com.x/../com.y/a.db`, `/data/user/1234567/com.x/a.db`.
  - `edit_block_reasons`: `/sdcard/a.db` → `NO_OWNER`; `/data/user_de/0/com.x/databases/a.db` without root → `EDIT_NEEDS_ROOT`; with root → `None`; `/data/data/com.x/databases/a.db` without root → `None`.
  - `owner_facts_parse` (a `dumpsys` excerpt with `pkgFlags=[ SYSTEM PERSISTENT ]` → `persistent`; `sharedUser=SharedUserSetting{… android.uid.system/1000}` → `shared_user`; `userId=1000` → `shared_user`; another package's block doesn't count; seeded random 2 000 inputs never panic).
  - `running_script_matches_process_names_literally` (host run with fake `pidof`/`ps` on `PATH`: names `com.x:remote` → `running`; `com.xy` and `com.x.y` → `stopped`; package `com.x` with `.` never acting as a wildcard).
  - `edit_copy_stops_the_app_first` (the argv log shows `am force-stop com.x` before the first `exec-out`).
  - `edit_copy_takes_the_wal_and_hashes_it` and `edit_copy_takes_the_journal_and_hashes_it`: `work/` and `base/` each hold `a.db`, `a.db-wal` (or `-journal`); `baseline.wal == Some(sha256_hex(bytes))`; an absent `-journal` is `None`; the device's `-shm` is never read.
  - `an_app_that_starts_during_the_copy_discards_it` (fake `ps` says running after the copy → `DatabaseEditFailed`, no `db-*` folder left).
  - `persistent_or_shared_apps_are_refused` (no force-stop sent).
  - `too_little_space_for_the_baseline_refuses` (no `base/` left behind).
  - `edit_copy_folders_are_owner_only` (Unix modes 0700 / 0600).
- [ ] **Step 2: Run** `cargo test -p aemu-core dbowner dbcopy` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Copy a database for editing with its app stopped, its journal and a baseline`.

### Task 6: Streamed database backups and large-file staging

**Files:** Modify `crates/aemu-core/src/filebackup.rs`, `crates/aemu-core/src/tools/save.rs`. Create `crates/aemu-core/src/tools/dbstage.rs`.

**Interfaces:**
- Consumes: T5 `DbOwner`; `fetch`, `staging_dir`, `Staging`, `device_sha`, `STAGE_SCRIPT`, `exec_in`, `push`.
- Produces:
  - `pub enum DbPart { Main, Wal, Journal }` (`suffix()`: `""`, `"-wal"`, `"-journal"`; `backup_ext()`: `.bak`, `.wal`, `.journal`); `pub struct BackupPart { pub part: DbPart, pub size: u64, pub sha256: String }`; `BackupInfo` gains `pub parts: Vec<BackupPart>` (empty for text) and `pub fn is_database(&self) -> bool`.
  - `impl BackupStore { pub fn begin_database(&self, device: &str, path: &str) -> io::Result<DbBackupDraft>; pub fn read_database(&self, device: &str, id: &BackupId) -> io::Result<Vec<(DbPart, PathBuf, String)>> }`; `pub struct DbBackupDraft` with `pub fn part_file(&self, part: DbPart) -> &Path` (an owner-only `.tmp` in the device folder) and `pub fn commit(self, present: &[DbPart], pinned: &[String]) -> io::Result<(BackupInfo, PruneNote)>` (hashes streamed in 1 MiB reads, sidecar version 2, renames, prunes; a record over `MAX_BACKUP_BYTES` → `Err` with `BACKUP_TOO_BIG` = `"This database's backup would be over 1 GiB, so it can't be kept and nothing was written."`); `Drop` removes its `.tmp` files. `read_database` checks every part is a plain file with the size and SHA-256 its sidecar names (streamed).
  - `read` refuses a version-2 record (`"This is a database backup"`); `scan_backups` adds `<stem>.wal`/`<stem>.journal` sizes to their record; `sweep_leftovers` removes a `.wal`/`.journal` without its `.bak`; prune removes all of a record's parts.
  - `pub(crate) const APPEND_SCRIPT: &str = r#"umask 077; cat >> "$1""#;` `pub(crate) async fn stage_file(t: &Target, access: &DataAccess, local: &Path, dir: &str, name: &str) -> Result<String, String>` (decision 11; returns the staged path after its SHA-256 matched `sha256_file(local)`); `pub(crate) fn sha256_file(path: &Path) -> io::Result<String>` (streamed).
  - `pub(crate) async fn backup_database(t: &Target, access: &DataAccess, store: &BackupStore, device: &str, path: &str, present: &[DbPart], pinned: &[String]) -> Result<(BackupInfo, PruneNote), UserError>` (each present part fetched with `fetch` into `part_file`, given up after `DB_IDLE` without data).

- [ ] **Step 1: Failing tests:**
  - `database_backup_keeps_main_wal_and_journal` (three part files, sidecar version 2 with three parts; `list` shows one record with `size` = the sum; files 0600).
  - `database_backup_size_counts_toward_1_gib_and_prunes_oldest_first` (`with_limits(…, 200, 100)`: two 40-byte text backups and a 50-byte database record → the oldest text backup is pruned; each pruned record loses all its parts).
  - `a_record_over_the_byte_cap_refuses` (`BACKUP_TOO_BIG`; no `.tmp` left).
  - `read_database_checks_every_part` (a flipped byte in `.wal` → `Err`; a `.journal` replaced by a link → `Err`).
  - `text_and_database_reads_refuse_each_other`.
  - `leftover_parts_without_a_record_are_swept`.
  - `dropping_a_draft_removes_its_temp_files`.
  - `root_stages_by_push_and_checks_the_hash` (argv log: `push <local> /data/local/tmp/aemu-edit-<16 hex>/f`, then `SHA_SCRIPT`).
  - `run_as_stages_in_4_mib_chunks_into_the_app_cache` (a 9 MiB file → 3 `exec-in`s, the first `STAGE_SCRIPT`, then `APPEND_SCRIPT`, all prefixed `run-as com.x`, into `/data/data/com.x/cache/aemu-edit-…/f`; the fake's stdin byte counts are 4 MiB, 4 MiB, 1 MiB).
  - `a_staged_hash_mismatch_is_an_error_and_the_folder_goes`.
- [ ] **Step 2: Run** `cargo test -p aemu-core filebackup dbstage` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Keep database backups as streamed records and stage large files`.

### Task 7: Save a database, with auto-restore

**Files:** Create `crates/aemu-core/src/tools/dbsave.rs`. Modify `crates/aemu-core/src/tools/{save.rs,mod.rs}`, `crates/aemu-core/src/lib.rs` (re-exports only).

**Interfaces:**
- Consumes: T5 `DbOwner`, `DbHashes`, `stop_owner`, `app_running`; T6 `backup_database`, `stage_file`, `sha256_file`, `DbPart`; `WRITE_SCRIPT`, `ROOT_WRITE_SCRIPT`, `WriteSlot`, `resolve`, `read_facts`.
- Produces:
  - `WRITE_SCRIPT` and `ROOT_WRITE_SCRIPT` pass `"$5"` on as the inner script's `$3` (decision 13); the text save passes `""`, and its tests stay green.
  - `pub(crate) const DB_INPLACE_SCRIPT: &str`: `$1` file, `$2` marker, `$3` package. It checks 70/71/77 as `INPLACE_SCRIPT` does, then 78 when the app runs (the `RUNNING_SCRIPT` test inlined), then `rm -f -- "$1-wal" "$1-shm" "$1-journal"`, then 79 if any of them still exists, then `cat > "$1"` → 0 or 72. It prints `<code> <marker>`.
  - `pub(crate) const DB_HASHES_SCRIPT: &str`: for `$1`, `$1-wal`, `$1-journal` it prints one line each, `main|wal|journal` plus `absent`, `link`, `other` or the SHA-256, then the marker `$2`. `pub(crate) fn parse_db_hashes(out: &[u8]) -> Result<DeviceDbState, BadFacts>`; `pub(crate) struct DeviceDbState { pub main: PartState, pub wal: PartState, pub journal: PartState }`; `pub(crate) enum PartState { Absent, Sha(String), NotRegular }`.
  - `pub struct DbSaveRequest { pub path: String, pub local: PathBuf, pub baseline: DbHashes, pub overwrite_changed: bool, pub pinned: Vec<String>, pub request: u64 }` (`Debug` lengths).
  - `pub enum DbSaveOutcome { Untouched, Restored { verified: bool }, RestoreFailed }`.
  - `ToolCommand::SaveDatabase(DbSaveRequest)` (`keys::save(path)`, one `WriteSlot`) → `ToolUpdate::DatabaseSaved { path, request, baseline: DbHashes, backup: BackupInfo, pruned: u32 }` | `ToolUpdate::DatabaseConflict { path, request, changed: Vec<DbPart> }` | `ToolUpdate::DatabaseSaveFailed { path, request, error: UserError, outcome: DbSaveOutcome }`.
  - The order (spec call 10): check the path, that `local` is the `work/` main of one of this device's edit copies, and that no `-wal`/`-journal` is beside it (else "Check the database again, then save."); `db_owner`, then `stop_owner`; `DB_HASHES_SCRIPT` against the baseline unless `overwrite_changed` (a `NotRegular` part always refuses); `backup_database` of the present parts; `stage_file`; `app_running` (running → stop once more; still running → `"{app} started again; nothing was written"`, `Untouched`); the write script; `DB_HASHES_SCRIPT` again: main must be the staged SHA-256, with `-wal` and `-journal` absent. Codes 70, 71, 73–79 are `Untouched`. Code 72, an unreadable answer or a failed verify leads to `write_parts`. After success, `base/` is replaced with copies of `work/` (no `-wal`/`-journal`) and the new `baseline` is `{ main: sha, wal: None, journal: None }`.
  - `pub(crate) async fn write_parts(t: &Target, access: &DataAccess, owner: &DbOwner, path: &str, parts: &[(DbPart, PathBuf, String)]) -> Result<(), UserError>`: stop the owner; stage every part; write the main file with `DB_INPLACE_SCRIPT` (which removes `-wal`, `-shm` and `-journal`); create each recorded `-wal`/`-journal` with `DB_CREATE_SCRIPT` (`$1` must not exist, else 70/80; `cat > "$1"` as the folder's owner through the same outer scripts); verify every part's SHA-256 and that unrecorded parts are absent. Used by auto-restore here and by Restore in T8.
  - User texts: success → `format!("Saved. {app} was not restarted.")`; `Restored { verified: true }` → `"The save failed, so the backup was written back and checked."`; `Restored { verified: false }` → `"The save failed. The backup was written back but couldn't be checked; open the database again to see what it holds."`; `RestoreFailed` → `"The save failed and the backup couldn't be written back. It is kept on this computer: use Restore… to try again."`

- [ ] **Step 1: Failing tests** (fake adb with the `save.rs` `Fake` pattern; host runs of the scripts as `the_write_script_runs_on_the_host` does):
  - `save_order_is_stop_compare_backup_stage_check_write_verify` (the argv log's kinds in exactly that order).
  - `save_removes_wal_shm_and_journal_before_writing` (host run of `DB_INPLACE_SCRIPT` in a temp folder: afterwards `a.db` holds the new bytes and the three companions are gone).
  - `a_removal_that_fails_writes_nothing_79` (host run: `a.db-wal` is a non-empty folder → code 79, `a.db` unchanged).
  - `db_inplace_script_refuses_while_app_runs_78` (fake `pidof` on `PATH` → 78; nothing removed).
  - `app_started_again_is_stopped_once_more` (the first running check says `running`, the second `stopped` → two `force-stop`s, then saved).
  - `app_that_keeps_running_refuses_and_writes_nothing` (error title contains "started again; nothing was written", `Untouched`, no write step in the log).
  - `a_changed_wal_is_a_conflict_naming_it` (`changed == [DbPart::Wal]`, no backup taken); `overwrite_anyway_skips_the_compare_and_backs_up`.
  - `a_wal_that_became_a_link_refuses_even_with_overwrite`.
  - `failure_after_wal_removed_restores_main_and_wal_verified`: the write answers 72 → `write_parts` stages the backup's main and `-wal`; the final hashes match → `Restored { verified: true }`.
  - `a_failed_auto_restore_says_so` (the restore's staging hash mismatches → `RestoreFailed` with the text above).
  - `a_wrong_result_hash_restores_the_backup`.
  - `saving_makes_the_copy_the_new_baseline` (`base/a.db` equals `work/a.db`; `baseline.wal == None`).
  - `a_local_path_outside_the_edit_copies_is_refused` (`/tmp/x.db`, a `base/` path, a browse copy).
  - `text_save_is_unchanged_by_the_fifth_argument` (the existing `save_happy_path_order` and `the_write_script_runs_on_the_host` still pass).
  - `parse_db_hashes_is_bounded` (seeded random 2 000 inputs never panic; a hash that isn't 64 lower-case hex is `BadFacts`).
- [ ] **Step 2: Run** `cargo test -p aemu-core dbsave save` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Save an edited database with its app stopped, and restore the backup if it fails`.

### Task 8: Restore a database backup

**Files:** Modify `crates/aemu-core/src/tools/{dbsave.rs,save.rs,mod.rs}`.

**Interfaces:**
- Consumes: T6 `read_database`, `backup_database`; T7 `write_parts`, the T7 answers.
- Produces: `ToolCommand::RestoreDatabase { path: String, id: BackupId, pinned: Vec<String>, request: u64 }` (`keys::save(path)`, one `WriteSlot`), answered like `SaveDatabase`. The order: `read_database` (only a database record of this path on this device); stop the owner; back up the device's current state (one more record); `write_parts`; `DatabaseSaved` with `baseline` from the restored parts' hashes. `ListBackups` already lists both kinds (`is_database` tells them apart); `RestoreBackup` and `ReadBackup` of a database record answer `SaveFailed` / `BackupReadFailed` with `"This is a database backup: restore it from the Database view."`

- [ ] **Step 1: Failing tests:**
  - `restore_backs_up_current_then_writes_every_part` (log: force-stop, the backup reads, staging of main and `-wal`, `DB_INPLACE_SCRIPT`, `DB_CREATE_SCRIPT` for `-wal`, `DB_HASHES_SCRIPT`).
  - `restore_writes_the_recorded_journal` (a record with a `-journal` creates it; one without removes the device's).
  - `restore_removes_the_shm`.
  - `restore_of_a_tampered_backup_writes_nothing` (`read_database` fails → no device step after the read).
  - `text_restore_of_a_database_record_is_refused` and `database_restore_of_a_text_record_is_refused`.
  - `restore_refuses_while_the_app_keeps_running`.
- [ ] **Step 2: Run** `cargo test -p aemu-core restore` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Restore database backups with every part they recorded`.

### Task 9: Database files are never written by the text or hex save

**Files:** Modify `crates/aemu-core/src/tools/save.rs`, `crates/aemu-core/src/tools/fileread.rs`, `crates/aemu-app/src/panels/viewer/{mod.rs,save.rs,open.rs}`, `crates/aemu-app/src/panels/viewer/{tests.rs,save_tests.rs}`.

**Interfaces:**
- Produces: `pub const DB_EDIT_ELSEWHERE: &str = "Databases are edited in the Database view, which stops the app and handles its journal.";` `pub fn is_db_companion(path: &str) -> bool` (the name ends in `-wal`, `-shm` or `-journal`); `pub fn is_database_file(path: &str, head: &[u8]) -> bool` (a companion, or `head` starting `SQLite format 3\0`). `save_on` refuses with `DB_EDIT_ELSEWHERE` when `req.bytes` or the device file's first 16 bytes (one `file_head_args` read after the facts) make `is_database_file` true, or the path is a companion. In the viewer, a file where `is_database_file` holds opens its hex view without `enable_editing`, the note is `DB_EDIT_ELSEWHERE`, and Save's disabled reason (small text) is the same.

- [ ] **Step 1: Failing tests:**
  - core `text_save_refuses_sqlite_bytes`, `text_save_refuses_a_device_file_that_became_sqlite` (the bytes sent are plain text, the device head is the magic), `text_save_refuses_companions` (`a.db-wal`, `a.db-shm`, `a.db-journal`), each answering `SaveFailed { touched: false }` with `DB_EDIT_ELSEWHERE` and no staging step in the log.
  - app `hex_of_a_database_is_read_only_with_the_reason` (`Open as hex` on a SQLite file: `!hex.is_editable()`, the note equals `DB_EDIT_ELSEWHERE`), `hex_of_a_wal_is_read_only`, `save_is_off_for_database_files_with_the_reason`.
- [ ] **Step 2: Run** `cargo test -p aemu-core save` and `cargo test -p aemu-app viewer` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Keep database files out of the text and hex save`.

### Task 10: The Database view in the viewer

**Files:** Create `crates/aemu-app/src/panels/viewer/db/{mod.rs,sidebar.rs,rows.rs,structure.rs,info.rs,sql.rs,tests.rs}`. Modify `crates/aemu-app/src/panels/viewer/{mod.rs,open.rs}`, `crates/aemu-app/src/panels/files/mod.rs`, `crates/aemu-app/src/panels/mod.rs`, `crates/aemu-core/src/lib.rs` (`sqlite` re-exports), `crates/aemu-sqlite/src/{lib.rs,worker.rs}` (remove `Tables`/`Page`/`tables`/`page` once unused). Delete `crates/aemu-app/src/panels/database.rs` (its CSV helpers, `FORMULA_NOTE` and `cell_text` move to `db/rows.rs`, and its tests move to `db/tests.rs`).

**Interfaces:**
- Consumes: T1 `schema`, `structure`, `info`, `quick_check`; T2 `rows`, `RowsQuery`, `ColumnFilter`, `FilterOp`, `RowKey`, `Execute`, `Snapshot`; decision 14 and decision 15 (`ToolCommand::ExportDatabaseFile { local, dest }` → `ToolUpdate::Saved`, added to the core here).
- Produces:
  - `pub struct DbPane` (in `db/mod.rs`) with `pub fn open(remote: String, local: PathBuf, size: u64, root: bool) -> DbPane`, `pub fn poll(&mut self) -> bool`, `pub fn ui(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>)`, `pub fn local(&self) -> &Path`, `pub fn owner(&self) -> Option<&DbOwner>`; `pub enum DbTab { Rows, Structure, Info, Sql }`.
  - The viewer opens a file whose facts say `FileType::Sqlite` and whose size is at most `DB_COPY_CAP` as a database: it sends `PullDatabase` and shows `DbPane` when `DatabaseCopy` arrives (a spinner with Cancel until then, as `database_ui` did). Over the cap: hex, with the note `"Databases over 256 MiB open as hex only."`. A name ending `.db`, `.sqlite` or `.sqlite3` whose header isn't SQLite's gets the note `"Not a plain SQLite database (it may be encrypted); shown as hex."`. A copy that fails to open shows the error and an "Open as hex" button. The ⋯ menu keeps "Open as hex" and loses "Open in Database browser". `FilesView::{database, db_wait, open_database, database_copied, database_ui}` go; `DatabaseCopy` is routed to the viewer.
  - Sidebar: groups Tables, Views, Indexes, Triggers, each item one plain line; a table's count (or a Count button, decision 14); the selected table's read-only reason as small text under it.
  - Rows: 100 per page, a row-number column (`offset + i + 1`), click a header to sort (again: descending; a third time: off), draggable column widths, NULL as muted `NULL`, BLOB as `BLOB (n bytes)`, and a filter row under the headers: per column an operator picker (contains, `=`, `<`, `>`, `IS NULL`, `IS NOT NULL`) and a value field. A change sends `Rows` with page 0. The page line says `"Rows 101–200 of 1 234"`, or `"of 200+"` when uncounted.
  - Structure: the T1 `TableStructure` as four small tables and the `CREATE` statement read-only in the editor widget. Info: the `DbInfo` fields, file size in bytes and MiB, and "Run quick check" showing `ok` or the problems.
  - SQL: today's box, Run and Stop; in browse mode the note `"Read-only: runs on a copy."`. Export: "Export CSV" (today's, of what the grid shows) and "Export database…" (decision 15, through the save picker).

- [ ] **Step 1: Failing tests** (`db/tests.rs`, the `pass()` harness and fixtures of the old `database.rs` tests):
  - `a_sqlite_file_opens_as_a_database_not_hex` (the viewer's commands include `PullDatabase("/x/a.db")`; after `DatabaseCopy` the pane shows the sidebar with the fixture's 2 tables, 1 view, 1 index, 1 trigger).
  - `a_database_over_256_mib_opens_as_hex_with_the_reason`, `an_encrypted_looking_db_is_hex_with_the_note`.
  - `the_menu_has_open_as_hex_and_no_database_browser`.
  - `small_files_count_every_table_and_large_ones_offer_count`.
  - `filter_row_sends_parameterised_filters` (picking `=` and typing `7` sends `Rows` whose `filters == [ColumnFilter { column: "a", op: Eq, value: "7" }]` and `offset == 0`).
  - `header_clicks_cycle_sort_asc_desc_off`.
  - `row_numbers_follow_the_page` (page 2's first row shows `101`).
  - `null_and_blob_cells_are_labelled`.
  - `structure_and_info_tabs_show_their_facts`.
  - `read_only_reason_shows_as_small_text_not_hover` (a view selected: `READ_ONLY_VIEW` is drawn as a label).
  - `hostile_names_draw_plain` (a table named `a\u{202e}b` draws as one escaped line).
  - `closing_the_viewer_drops_the_worker_and_closes_the_copy` (`CloseDatabase(local)` sent).
  - `export_database_sends_a_snapshot_then_publishes` and the moved CSV tests (`export_is_enabled_only_with_a_result_and_states_the_formula_note`, `the_export_size_is_measured_once_when_a_result_arrives`).
  - core `export_database_file_only_takes_a_copy_folder_file` and `export_database_file_never_overwrites`.
- [ ] **Step 2: Run** `cargo test -p aemu-app db` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS (the old `database.rs` tests are moved, not dropped).
- [ ] **Step 5: Commit** `Show SQLite files as databases in the viewer with rows, structure and info`.

### Task 11: Edit mode, cell detail and the cell editor

**Files:** Create `crates/aemu-app/src/panels/viewer/db/{cell.rs,editgate.rs}`. Modify `crates/aemu-app/src/panels/viewer/db/{mod.rs,rows.rs,tests.rs}`, `crates/aemu-app/src/panels/mod.rs` (routing `DatabaseEditCopy`/`DatabaseEditFailed`).

**Interfaces:**
- Consumes: T2 `Cell`, `CellToFile`, `Apply`, `GridEdit`, `EditValue`, `FullValue`; T5 `EditDatabase`, `DbEditCopy`, `db_owner`, `db_edit_block`; `DbWorker::spawn_edit` with `aemu_platform::free_space`; `HexView::in_memory`, `TextEditor`, `pretty_json`, `Pick`.
- Produces:
  - `editgate.rs`: `pub fn edit_question(app: &str) -> String` = the spec's question; `pub enum EditState { Browse { block: Option<&'static str> }, Asking, Copying { request: u64 }, Editing(Box<DbEditCopy>) }`. Any edit (double-click a cell, Add row, Delete rows, a write in the SQL box, the header's "Edit…") in `Browse` asks; Yes sends `EditDatabase`; the answer swaps the worker; a failure shows its error and stays in Browse. `block` shows as small text beside a disabled "Edit…".
  - `cell.rs`: `pub struct CellDetail` (one selected cell: table, key, column, `Option<FullValue>`, pending ticket). Selecting a cell sends `Cell`. The panel below the grid shows text in the read-only editor widget (control and bidi characters drawn visibly), JSON pretty-printed when `pretty_json` takes it (a "Raw" switch shows the stored text), BLOBs in `HexView::in_memory`, and `TooLarge` as `"BLOB (n bytes): too large to show here. Save cell to file… writes it whole."`. Copy: text, hex, Base64 (each up to 4 MiB). "Save cell to file…" (save picker → `CellToFile`).
  - The editor: `pub enum CellInput { Text(String), Integer(String), Real(String), Null, Hex(String), File(PathBuf) }` with `pub fn to_edit_value(&self) -> Result<EditValue, String>` (an integer that doesn't parse: `"Not a whole number"`; hex with an odd count or a non-hex character: `"Not hex: use pairs of 0–9 and a–f"`). It is enabled only when the table is editable **and** the `FullValue` for exactly this (table, key, column) has arrived; until then the reason `"Reading the whole value…"` shows as small text. For `TooLarge`, only "From file…" (up to 64 MiB) and NULL. For text that isn't valid UTF-8, Text is off with `"This text isn't valid UTF-8; editing it as text would change its bytes."`. Apply sends `Apply(Set)`. "Add row" opens a form with one field per column (blank = the default); "Delete rows" asks `"Delete N rows from <table>?"` (at most 1 000).

- [ ] **Step 1: Failing tests:**
  - `first_edit_asks_to_stop_and_copy` (double-click in Browse → the dialog text equals `edit_question("com.x")`; Yes → `EditDatabase { path: "/data/data/com.x/databases/a.db", .. }`; No → nothing sent).
  - `browse_only_paths_say_why` (`/sdcard/a.db` → "Edit…" disabled with `NO_OWNER` as small text).
  - `edit_copy_swaps_the_worker_to_edit_mode` (after `DatabaseEditCopy`, the table's `Editable` is `Rowid`).
  - `editing_waits_for_the_full_value` (before the `Cell` answer the editor is disabled with the reason; after it, enabled).
  - `a_large_cell_offers_only_file_and_null`.
  - `invalid_utf8_text_cannot_be_edited_as_text`.
  - `cell_input_parsing` (`"12"` → `Int(12)`, `"1e3"` as Real → `Real(1000.0)`, `"0aff"` → `Blob([10, 255])`, `"0g"` → the hex error).
  - `json_is_pretty_with_a_raw_switch`.
  - `blob_shows_in_the_hex_view_read_only`.
  - `copy_forms_text_hex_base64` (`"hi"` → `hi`, `68 69`, `aGk=`).
  - `delete_rows_names_the_count_and_table`.
- [ ] **Step 2: Run** `cargo test -p aemu-app db::` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Edit database cells after a stopped copy, with the whole value read first`.

### Task 12: Changes, Undo, the Save dialog and Restore

**Files:** Create `crates/aemu-app/src/panels/viewer/db/{changes.rs,savedlg.rs}`. Modify `crates/aemu-app/src/panels/viewer/db/{mod.rs,tests.rs}`, `crates/aemu-app/src/panels/viewer/save.rs` (Restore lists database records for a database), `crates/aemu-app/src/panels/mod.rs` (routing the T7 and T8 answers).

**Interfaces:**
- Consumes: T2 `Change::display`; T4 `Rebuild`, `RebuildOutcome`, `CANT_UNDO`, `PrepareSave`, `SavePrep`, `MAX_CHANGES`; T7 `SaveDatabase`, `DbSaveRequest`, the answers and texts; T8 `RestoreDatabase`; `ToolCommand::App { package, action: AppAction::Launch }`.
- Produces:
  - `changes.rs`: `pub struct ChangeLog { changes: Vec<Change> }` with `push`, `len`, `undo_request(&self) -> Option<Vec<Change>>` (all but the last), and `applied_undo`. The Changes panel lists each `display()` in order (numbered). Undo sends `Rebuild`; `Stopped` shows `CANT_UNDO` with "Discard changes" and "Cancel". "Discard changes" asks `"Discard N changes? A fresh copy is taken from the device, which stops <app> again."` and sends `EditDatabase`. The "Enforce foreign keys" switch (off at each edit start) sends `SetForeignKeys`. Past `MAX_CHANGES`, edits are off with `"Save or discard your changes before making more"`.
  - `savedlg.rs`: `pub enum SaveStage { Preparing, Ready(SavePrep), Refused(String), Saving, Conflict(Vec<DbPart>), Done(String), Failed { text: String, outcome: DbSaveOutcome } }`. Save (off with the reason when there are no changes, during a request, in Browse or with the device down) first sends `PrepareSave`. Then the dialog names the device file, its size (`SavePrep.size`), the device, the number of changes with the list, and the app; says `"<app> will be stopped so it can't write to the database while it's replaced. Its current file is kept as a backup."`; lists foreign-key violations as a warning (`"N rows break foreign keys; the save isn't blocked."`, up to 100, then `"and more"`) and `unchecked` tables. When `!integrity.ok` the Save button is off with `"The copy fails its integrity check: <first problem>"`. Confirm sends `SaveDatabase`; `DatabaseConflict` offers "Overwrite anyway" / "Cancel", naming the changed parts. Success shows the T7 text, an "Open the app" button and the backup's local 24-hour time, clears the Changes list and keeps the new baseline. Failures show the T7 outcome texts.
  - Restore for a database: the viewer's Restore… lists only `is_database` backups (local 24-hour time, size, parts), confirms `"Restore the backup from <time> to <file> on <device>? <app> will be stopped; what is there now is backed up first."`, and sends `RestoreDatabase`; on success the pane reopens on a fresh browse copy.

- [ ] **Step 1: Failing tests:**
  - `every_change_is_listed_in_order_with_its_values`.
  - `undo_sends_all_but_the_last_change` and `undo_that_cannot_replay_offers_discard` (a `Rebuilt(Ok(Stopped{..}))` answer → `CANT_UNDO` and the list unchanged).
  - `discard_names_the_count_and_stops_the_app_again`.
  - `foreign_key_switch_starts_off_and_sends_its_state`.
  - `save_prepares_first_then_shows_the_dialog` (the dialog text contains the device path, `"3 changes"`, `com.x` and the spec sentence).
  - `integrity_problems_block_save_with_the_first_one`.
  - `foreign_key_violations_warn_but_allow_save`.
  - `a_conflict_offers_overwrite_anyway_naming_the_wal`.
  - `saved_says_not_restarted_and_offers_open_the_app` (the button sends `App { package: "com.x", action: Launch }`; the Changes list is empty).
  - `each_failure_outcome_has_its_text` (`Restored { verified: true }`, `Restored { verified: false }`, `RestoreFailed`).
  - `restore_lists_only_database_backups_in_24_hour_time` (a backup made at 14:05 local shows `14:05`).
- [ ] **Step 2: Run** `cargo test -p aemu-app db::` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `List, undo and save database changes, and restore database backups`.

### Task 13: Search all tables in the Database view

**Files:** Create `crates/aemu-app/src/panels/viewer/db/search.rs`. Modify `crates/aemu-app/src/panels/viewer/db/{mod.rs,tests.rs}`.

**Interfaces:**
- Consumes: T3 `SearchSpec`, `SearchOutcome`, `DbHit`, `Search`, `Locate`, `MAX_DB_HITS`; `aemu_core::has_secret`; `files/search.rs` `SHOW_SECRET`.
- Produces: `pub struct DbSearch { pub show_secret: bool, .. }` (`show_secret` per window, never saved; `Debug` lengths). A "Search all tables" field with Case and Regex switches, Search and Stop. Stop calls `DbWorker::cancel` and waits for the final answer. Results are a table (table, key, column, excerpt with the match marked); an excerpt where `has_secret` holds shows `"Secret hidden"` until "Show secret text". Notes as small text: `"Stopped: showing what was found so far."`, `"2 000 matches shown; there are more."`, `"Took too long; stopped after 60 s."`, `"Skipped: <table> (<reason>)"`. A row click sends `Locate`, then opens that table unsorted and unfiltered at the page that holds the row, with the row and cell selected.

- [ ] **Step 1: Failing tests:** `search_sends_its_spec`, `stop_waits_for_the_final_answer` (after Stop the field shows "Stopping…" until the `Search(Ok(stopped))` answer), `secret_excerpts_are_hidden_until_show_secret_text` (an excerpt holding `ghp_` + 36 characters → `"Secret hidden"`; after the switch, the excerpt), `show_secret_text_is_never_saved` (not in `ui_state`), `capped_stopped_and_skipped_notes_are_small_text`, `a_hit_opens_its_table_at_the_row` (`Located(Ok(146))` → `Rows { offset: 100, .. }` and row 47 selected), `hostile_excerpts_draw_plain`.
- [ ] **Step 2: Run** `cargo test -p aemu-app db::search` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Search every table from the Database view`.

### Task 14: Docs

**Files:** Modify `CLAUDE.md`, `CHANGELOG.md`, `README.md`, `SECURITY.md` (if it has a threat model section on the viewer).

- [ ] **Step 1:** In `CLAUDE.md` Decisions, change the SQLite decision to: read-only on a pulled copy for browsing; **editing (owner decision 2026-12-20, this feature only)** on a copy taken with the owning app stopped (main, `-wal`, `-journal` and a baseline), under the write authorizer (decisions 1–3 of this plan), saved back only after a confirm, with the app stopped, a backup record per save, the order of spec call 10 and auto-restore; Android-only collations make a table read-only; database files are never written by the text or hex save. Add a "SQLite editor" decision paragraph with the caps (`CELL_EDIT_CAP` 4 MiB, `CELL_FILE_CAP` 64 MiB, `MAX_DB_HITS` 2 000, `MAX_CHANGES` 1 000, `MAINT_TIMEOUT` 120 s, `SEARCH_TOTAL_LIMIT` 60 s). Update Layout for `aemu-sqlite` (`schema.rs`, `authz.rs`, `rows.rs`, `edit.rs`, `search.rs`, `replay.rs`), `aemu-core` (`tools/dbowner.rs`, `tools/dbstage.rs`, `tools/dbsave.rs`, database records in `filebackup`), `aemu-adb` (`force_stop_user`) and `aemu-app` (`panels/viewer/db/`, `panels/database.rs` gone), and the Status line (the SQLite editor's live run on macOS is pending).
- [ ] **Step 2:** `CHANGELOG.md` under "Unreleased": SQLite files open as databases in the viewer (tables, views, indexes, triggers, structure, info, filter row, search all tables); edit cells, add and delete rows, run any SQL on a copy, with a Changes list and Undo; save back to the device after a confirm, with the app stopped, a backup and a verified write; restore database backups; Export database…; the hex view of database files is read-only. No `VERSION` change.
- [ ] **Step 3:** `README.md`: replace the "Open a database" how-to with browsing, editing, saving and restoring a database (every option with its default: Enforce foreign keys off, Case off, Regex off), and the limits. Screenshots are the owner's (listed as pending, as the file viewer's are).
- [ ] **Step 4:** Run `cargo tree -p aemu-app -e normal --target all` with the command in the header of `docs/third-party-crates.txt`, and check the list is unchanged; run all checks → PASS; `cargo deny check` → PASS.
- [ ] **Step 5: Commit** `Document the SQLite editor`.

---

## Self-review

- **Spec coverage:** Goal 1 → T10 (open in place, Open as hex kept, Database browser gone). Goal 2 → T1 and T10 (sidebar, counts per decision 14; Rows, Structure, Info, quick check). Goal 3 → T2 and T10 (filter row), T3 and T13 (search, caps, Stop, Show secret text, jump to row). Goal 4 → T2 (full reads) and T11 (detail, JSON, hex, Copy, Save cell to file). Goal 5 → T2 (`execute`) and T10 (the SQL box). Goal 6 → T2 (keys, edits, read-only reasons), T4 (Undo), T11 (editor) and T12 (Changes, Discard). Goal 7 → T5 (owner, stopped copy), T6 (backup, transport), T7 (order, auto-restore, baseline) and T12 (dialog, "Open the app"). Goal 8 → T8 and T12. Goal 9 → T2 (snapshot), T10 (CSV, Export database…). Anti-goals: corruption → T7 order and scripts; backup → T6/T7 (no save without one; backups outside workspaces, never logged); host reach → T1 authorizer and keyword gate; plain text → Global Constraints and T1/T2/T10/T13 tests. Settled calls 1–10 → decisions 3, 1–2, T5, decision 10, decision 11, decision 12, decision 5, T2/T11, T9 and T7. Constraints: `DB_COPY_CAP`, access rules, `device_argv`, 24-hour times, no new crate → Global Constraints and T14 Step 4.
- **Gaps the spec left, closed here and flagged for the owner:** whole-file `integrity_check` needs the missing collations (decision 7); the 16 MiB value limit is below the 64 MiB file replacement (decision 1); the 5 s limit and the worker's answer deadline are too short for checks and search on 256 MiB (decision 6); a failed Undo needs a scratch copy (decision 5); `pidof` misses `<pkg>:service` processes (decision 9); `user_de` and other users need root (decision 10); text that isn't UTF-8 can't be edited as text (T11); large changed values are kept as files (decision 5); Discard stops the app again (T12).
- **Type consistency:** `EditPaths`, `RowKey`, `SqlValue`, `Change`, `ChangeValue`, `FullValue`, `GridEdit`, `EditValue`, `SavePrep`, `CheckResult`, `RebuildOutcome`, `SearchSpec`/`SearchOutcome`/`DbHit` (T1–T4) are used by name in T10–T13; `DbOwner`, `DbHashes`, `DbEditCopy` (T5), `DbPart`, `BackupPart` (T6) and `DbSaveRequest`, `DbSaveOutcome` (T7) are used by T8, T11 and T12 with the same fields.
- **Proportion:** no function bodies; scripts are given by their codes and order, the one place an exact device behaviour can't be inferred.
