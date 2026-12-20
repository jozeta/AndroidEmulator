# SQLite files in the file viewer: browse, search, edit, save back

Date 2026-12-20. Owner request: "in the file viewer add support for SQLite files, it should support
browsing, searching and other common SQLite features"; then "read and write, with confirm and
backup"; then approach A ("edit a copy, write the whole file back").

## Intent

A researcher or developer opens an app's database from the Files tab and works with it the way
they would in a desktop SQLite browser: see its tables and schema, page and sort rows, filter and
search, read any cell in full, run SQL, and change data. Changes are made on a private copy and
written back to the device only after a confirm, with the app stopped, the result verified and a
backup of the original kept. This reopens the CLAUDE.md decision "SQLite … read-only on a pulled
copy" for this feature only, by the owner, on 2026-12-20.

## Today

- The viewer opens a SQLite file as hex ("A SQLite database, shown as hex.") and offers "Open in
  Database browser" in its ⋯ menu.
- The Database browser (`aemu-app` `panels/database.rs`, `aemu-sqlite`) works on a private copy
  made by `aemu-core` `tools/dbcopy.rs` (the file and its `-wal`, never the device's `-shm`, up to
  `DB_COPY_CAP` 256 MiB, in `<data>/tmp/db-<random>/`, owner-only). It opens the copy read-only
  with an authorizer, `load_extension` off, a 5 s time limit, row and cell caps, on its own
  `DbWorker` thread. It lists tables and views, pages rows (100), sorts by a column, runs a
  SELECT, and exports CSV through `csv_text`'s formula guard.
- Text files are saved by `tools/save.rs` (decision 9 of the file viewer): facts checked, SHA-256
  compared with the opened one, a host backup on the first write (`filebackup`, owner-only,
  `MAX_BACKUPS` 200, `MAX_BACKUP_BYTES` 1 GiB in total), a staging copy checked by SHA-256, `cat >`
  in place (owner, mode and label kept), the result checked by SHA-256. It holds the bytes in
  memory and is capped at `EDIT_CAP` 4 MiB.

## Goals

1. **Open in place.** A file that starts with the SQLite header opens in the viewer as a database,
   not hex. "Open as hex" stays in the ⋯ menu; "Open in Database browser" goes (the viewer is the
   browser now).
2. **Browse.** A sidebar lists tables, views, indexes and triggers with row counts (tables only,
   counted on request for large ones). The main area shows:
   - **Rows**: paged (100), sort by clicking a column, column widths, a row number column, NULL
     shown as a muted `NULL`, BLOBs as `BLOB (n bytes)`.
   - **Structure**: columns (name, type, not null, default, primary key), indexes, foreign keys,
     triggers, and the `CREATE` statement as text.
   - **Info**: page size, page count, file size, encoding, `user_version`, `application_id`,
     journal mode, the result of `PRAGMA quick_check` on request.
3. **Search and filter.**
   - A filter row under the column headers (per column: contains, `=`, `<`, `>`, `IS NULL`,
     `IS NOT NULL`), applied as a parameterised `WHERE`, never string-built SQL.
   - "Search all tables": text across every text column of every table (`LIKE` with escapes,
     case-insensitive by default, a regex option through a Rust `regex` function registered on the
     connection), results as table, rowid, column and a match excerpt; capped (`MAX_DB_HITS`
     2 000, the query time limit per table, a total time limit), stoppable, a row opens the table
     at that row.
   - Excerpts that look like secrets are redacted until "Show secret text" (per window, never
     saved), the same rule as Search in files.
4. **Cell detail.** Selecting a cell shows it in full below the grid: text (up to 4 MiB), JSON
   pretty-printed when it parses, a BLOB in the existing hex view (`HexView` over a memory
   source), with Copy (text, hex, Base64) and "Save cell to file…". Hostile text is plain, bidi and
   control characters escaped.
5. **SQL.** The SQL box runs any statement against the working copy: SELECT shows rows; INSERT,
   UPDATE, DELETE and DDL change the copy and report rows changed. One statement per run.
6. **Edit.**
   - Double-click a cell to edit it (text, integer, real, NULL, or a BLOB from hex or a file); add
     a row; delete selected rows; each an `UPDATE`/`INSERT`/`DELETE` keyed by `rowid`, or by the
     primary key for `WITHOUT ROWID` tables. A table or view that has neither (a view, a virtual
     table) is read-only with the reason as small text.
   - Every change, from the grid or the SQL box, is recorded in a **Changes** list (the SQL with
     its values shown, in order). Undo removes the last change by reopening the copy and replaying
     the rest (no SQLite savepoint juggling). "Discard changes" makes a fresh copy from the device.
7. **Save to device** (approach A).
   1. The Save dialog names the device file, its size, the number of changes (with the list), the
      app that owns it (from `/data/data/<pkg>`, `/data/user/<n>/<pkg>`,
      `/data/user_de/<n>/<pkg>`; none for shared storage) and says: "<app> will be stopped so it
      can't write to the database while it's replaced. Its current file is kept as a backup."
   2. On confirm: stop the app (`am force-stop`); re-read the device file's and `-wal`'s SHA-256
      and compare them with the ones the copy was made from (a conflict offers "Overwrite anyway"
      or "Cancel", as text saves do); keep the device's current database and `-wal` as one
      backup; on the copy run `PRAGMA wal_checkpoint(TRUNCATE)`, `PRAGMA journal_mode=DELETE` and
      `PRAGMA integrity_check` (anything but `ok` refuses the save with the first problem shown);
      write the copy through the save path (staging, SHA-256, `cat >` in place); then remove the
      device's `-wal` and `-shm` (the app is stopped, and the old `-wal` would replay stale pages
      over the new file); check the result's SHA-256.
   3. The app is not restarted. The dialog's result says so, with an "Open the app" button.
   4. After a save the copy becomes the new baseline (Changes empty, hashes updated).
8. **Restore.** The viewer's Restore lists database backups like text backups, and restores one
   through the same steps 2 to 4 (stop, backup current, write, remove `-wal`/`-shm`, verify).
9. **Export.** CSV of a table, a filtered view or a query (as today), and "Export database…"
   (the working copy, checkpointed, to a file the user picks).

## Non-goals

- Running anything on the device's own `sqlite3` (approach B), or writing while the app runs.
- Encrypted databases (SQLCipher and the like): shown as "Not a plain SQLite database" with the
  hex view.
- A schema designer: tables, columns and indexes change only through SQL.
- CSV import, attaching other databases, extensions, `VACUUM INTO`.
- Files over `DB_COPY_CAP` (256 MiB): listed with the reason, hex only.
- Undo after a save (the backup is the way back).

## Anti-goals (a failure even if it works)

- A save that leaves the app with a database that doesn't match its `-wal` (corruption).
- A save without a backup of what it replaced, or a backup that ends up in a log or an export.
- SQL in the box reaching the host: `ATTACH` (creates host files), `load_extension`,
  `VACUUM INTO`, `PRAGMA` that changes file locations or `writable_schema`, are refused by the
  authorizer with a reason.
- Untrusted cell text rendered as anything but plain text; secrets in cells logged.

## Constraints

- The working copy stays in `<data>/tmp/db-<random>/` (owner-only), is opened read-write by a
  second connection mode in `aemu-sqlite` with the same authorizer widened only for DML and DDL on
  `main`, the same time limit, caps and worker thread. The read-only mode stays for every other
  caller.
- Saving reuses `tools/save.rs`'s order and checks, extended to stream from a host file instead of
  memory for databases (up to 256 MiB), and its access rules: root on Research devices, `run-as`
  for debuggable apps, otherwise Save is off with the reason as small text (nothing hover-only).
- Backups use `filebackup` (owner-only, never exported). A database backup counts toward
  `MAX_BACKUP_BYTES`; one that can't fit refuses the save with the reason, never a save without a
  backup.
- Every device command is one quoted line through `device_argv`; no reliance on exec-out exit
  status (in-band markers and hashes only).
- Times shown in local 24-hour form.
- No new crate (rusqlite, regex, egui already used).

## Approaches considered

- **A. Edit a copy, write the whole file back (chosen by the owner).** Works wherever the viewer
  can already write, reuses save, backup and verify, and makes every save checkable. Costs a
  stopped app per save.
- **B. Run SQL on the device's `sqlite3`.** No copy and the app may keep running, but `sqlite3` is
  missing on many images (Play Store ones included) and a running app can still race the write.
- **C. B where possible, else A.** Two paths to build and explain.

## Left to the builder

The exact layout of the sidebar and tabs within the existing viewer style, the column-filter
widget, how row counts are fetched lazily, the cell editor's controls, and the names of the new
core commands and updates, following the file viewer's patterns (every answer carries its request;
a stopped search always ends with a final answer; per-request cancel keys).

## Settled after the builder check (the designer's calls, 2026-12-20)

These close the builder check's ten questions. Each is a call made for the owner to check.

1. **Android-only collations and functions.** A table is read-only, with the reason shown, when any
   index, trigger or view that touches it uses a collation or function the host doesn't have:
   `LOCALIZED`, `UNICODE`, or Android's own SQL functions. Nothing is faked, since a faked
   collation would leave the index on the device out of order. Browsing still works. A query that
   needs one of these fails with a plain message.
2. **Edits behave like the app's own connection, as far as we can tell.**
   - In write mode, triggers are on and `recursive_triggers` is off.
   - `trusted_schema` stays off, so a trigger that calls a missing function falls under call 1.
   - Foreign keys follow a switch, "Enforce foreign keys", which is off by default because
     SQLite's default is off and we can't know the app's setting.
   - Save runs `PRAGMA foreign_key_check` and lists any violations in the Save dialog as a
     warning. They don't block the save.
3. **A consistent copy and `-journal`.**
   - Browsing works on today's copy, taken while the app runs.
   - The first edit asks: "Editing needs a copy taken while <app> is stopped. Stop <app> and copy
     again?" The edit copy is then made with the app stopped. It takes the main file, `-wal` and
     `-journal`; a hot journal is rolled back on the host when the copy is opened.
   - The SHA-256 of each of the three files (or "absent") is the baseline that Save compares
     against.
4. **Who can be stopped.** Save is on only when the database's folder names one app package, and
   that app is not persistent and has no shared system UID. Shared storage, `/data/system` and
   other paths are browse-only, with the reason shown. Right before the write, the save script
   checks with `pidof` that the app isn't running again. If it is, the app is stopped once more;
   if it still runs, the save is refused ("<app> started again; nothing was written").
5. **Transport, up to 256 MiB.** Text saves keep their 4 MiB path.
   - **As root:** `adb push` to a fresh `/data/local/tmp/aemu-edit-<hex>/` staging folder.
   - **Through `run-as`:** `exec-in` in 4 MiB chunks appended into the app's `cache/` staging
     file, since the shell's `/data/local/tmp` can't be read by the app's user.
   - Either way, the whole staging file is checked by SHA-256 before anything is replaced.
   - `filebackup` gets file-streamed put and read for databases, so nothing large is held in
     memory.
6. **A database backup** is one record holding the main file plus whichever of `-wal` and
   `-journal` existed, with each file's SHA-256 in the sidecar. One is made on every save, not
   only the first, because each save replaces a different state.
   - It counts toward the 1 GiB and 200-file limits, pruned oldest first as text backups are.
   - A single backup larger than 1 GiB refuses the save.
   - Restore stops the app, writes the main file, writes or removes `-wal` and `-journal` to match
     the record, removes `-shm`, and verifies every file.
7. **Undo.** A second host copy is kept as the pristine baseline; free space is checked for both
   copies. Undo rebuilds from that baseline by replaying the Changes list.
   - Grid edits are recorded with the rowids or keys they resolved to.
   - SQL-box statements are replayed as typed. If a replayed statement changes a different number
     of rows than it did the first time, Undo stops: "Can't undo past this change. Discard all
     changes instead?"
8. **Full values.** Before a cell can be edited, it is read in full by its key, and editing stays
   off until that read is done, so a cut value is never written back. A cell over 4 MiB can only
   be replaced from a file (up to 64 MiB) or set to NULL.
9. **Hex view on database files.** A SQLite file, and its `-wal`, `-shm` and `-journal`, opens
   read-only in hex, with the reason shown: "Databases are edited in the Database view, which
   stops the app and handles its journal." The text save path refuses these files too, in case
   another route reaches it.
10. **Order of a save.**
    1. Stop the app.
    2. Compare all three files' hashes with the baseline.
    3. Take the backup.
    4. Stage the new file and verify it.
    5. Run one device script that checks the app is still stopped, removes `-wal`, `-shm` and
       `-journal`, and then runs `cat > main`. If a removal fails, the script stops before
       writing.
    6. Verify the result.

    If verifying fails, the backup is restored automatically, and the dialog says what happened
    and whether the restore was verified.
