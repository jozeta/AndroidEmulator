# File viewer and editor: design

Date: 2026-12-18. Status: approved by the owner in conversation (2026-12-18).

## Intent

The owner asked, verbatim: "add a file viewer to the Files tab, when browsing files, add a open file
in viewer, the viewer should support text files in diffrent formats, it should support code
highlingting, like json, xml, html and other common formats. it should support search, search and
replace, edit files. if the file is a binary file it should support hexview and other common ways to
view/edit/manipulate binaryfiles. add other features to the viewer that a developer or a security
researcher could use".

Who it's for: a developer or security researcher who browses an app's files on the device (shared
preferences, databases, configs, native libraries, caches) and wants to read, search, decode, and
change them in place without leaving the app, for example to flip a feature flag in a prefs XML or
patch a byte in a file.

## Owner's decisions (2026-12-18)

- **Saving** writes back to the same file on the device, after a confirm that names the file and the
  device. The original is kept first as a backup that "Restore backup…" brings back. Files only root
  can write work on Research devices only.
- **Order:** built now, before M6 continues (M6 pauses after its Task 2). The viewer builds the hex
  view; M6's workbench (its Task 16 "hex view widget") reuses it instead of building its own.
- The feature list below was shown to the owner and approved as is.

## Goals

**Text files**
- Syntax colours for JSON, XML (Android XML, plist, SVG), HTML, JavaScript/TypeScript, CSS, SQL,
  YAML, INI/.properties, shell, Kotlin/Java, smali and Markdown; the format is chosen from the
  extension and the content, and the user can change it.
- Line numbers, word wrap, go to line, undo/redo.
- Find (case, whole word, regex) with a match count, next/previous, Replace and Replace all.
- Format (indent) and Minify for JSON and XML.
- The encoding (UTF-8, UTF-16 LE/BE with BOM, Latin-1) and line endings (LF, CRLF) are detected,
  shown, and kept on save unless the user changes them.
- Secret matches (the shared rules in `aemu-core` `secrets.rs`) and the owner's Highlights words are
  marked, with the same rules as elsewhere (secret look wins).

**Binary files: the hex view**
- Offset, hex and ASCII columns, virtualised, go to offset, byte-pattern and text search.
- Edit by overwriting bytes, insert and delete, select a range, undo/redo.
- Data inspector at the cursor: int8/16/32/64 signed and unsigned, little and big endian, float,
  double, Unix time (seconds and milliseconds).
- Copy a selection as hex, base64, a C array or a Python bytes literal.
- Strings: the printable ASCII and UTF-16 runs, with offsets, a minimum length, and a jump to each.

**Tools for both**
- File facts: size, owner, group, mode, SELinux label, MD5, SHA-1, SHA-256, and the type from its
  content (ELF, DEX, PNG/JPEG/GIF/WebP, SQLite, zip/APK, gzip, XML binary (AXML), plain text).
- Decode the selection as base64, hex, URL encoding, gzip or zlib, shown as text or hex in a side
  panel. Decoded output is data, never run.
- "Open in Database browser" for SQLite files (the existing browser), "Save to Mac".
- Compare: a line diff (text) or byte diff (binary) against the backup or against another device file.

**Saving**
- The confirm names the file and the device. Before the first write of a session, the original is
  copied to a backup; Restore backup… brings it back (also a confirmed write).
- Owner, group, mode and SELinux label are kept; the write is verified by reading the file back and
  comparing SHA-256. A mismatch is an error that says so and keeps the edits open.
- Access follows the Files tab's existing rules (`DataAccess::for_path`: `run-as` inside a
  debuggable app's data on Play Store devices, root on Research devices). Where a write isn't
  possible, Save is disabled with the reason as visible small text under it.

## Non-goals and anti-goals

- Nothing is rendered or run: HTML and SVG show as source, never as pages; decoded data is shown,
  never executed.
- No editing of files over the edit cap (below); they open read-only, paged.
- No image editor or image preview beyond the file facts.
- No writes without the confirm, and never a write to a file other than the one opened (no
  following a link the user didn't choose).
- No new third-party crate for highlighting (no syntect): the colouring extends our own tokenizers.

## Constraints

- Device file content is hostile input: plain text only, size-limited, every parser bounded, no
  indexing where the crates deny it, control and bidi characters made visible as today's viewer does.
- `CLAUDE.md` binding rules: nothing hover-only (reasons and meanings as small text), popups with a
  text field use `widgets::TEXT_POPUP_CLOSE`, focus in the viewer never sends keys to the device,
  device commands as one quoted line (`device_argv`), private files owner-only, no secrets in logs.
- Backups are host-side, owner-only files under `<data>/backups/files/<device id>/` (0700 folder,
  0600 files; the Windows protected DACL as for keys), named by time and a safe form of the path,
  capped (at most 200 files and 1 GiB per device, oldest removed first with a note). They are never
  in a workspace export.
- The viewer is a sub-view of the Files tab (today's `panels/viewer.rs` grows into it); it stays
  inside the device window.

## Approaches

1. **Text editor**
   - Chosen: egui's `TextEdit` with our own layouter (cached `LayoutJob`s), for files up to the edit
     cap of 4 MiB; larger files open read-only and paged. Simple, native-feeling, fast enough at
     that size.
   - Considered: a fully custom virtualised editor that edits any size. Much more work for a rare
     need on device files.
2. **Syntax colours**
   - Chosen: extend our own small tokenizers (today's `panels/highlight.rs` for Traffic bodies) into
     one module with a tokenizer per format, each bounded and linear.
   - Considered: syntect. Broad language coverage, but a large dependency with its own regex engine,
     against "no unnecessary dependencies".
3. **Hex view**
   - Chosen: one reusable widget (offset/hex/ASCII, virtualised, selection, editing, inspector) in
     `aemu-app`, built here and reused by M6's workbench.

## What's left to the builder

- Module split, names, the exact tokenizer rules per language, keyboard shortcuts (follow the
  platform: Cmd on macOS, Ctrl on Windows), the paging size for read-only large files, and the
  diff algorithm (reuse `aemu-core` `diff` where it fits).
- The wording of every label, note and error, in the app's existing voice.

## Builder check: calls made (2026-12-18)

A builder check raised 11 questions. None changes what the owner approved; each is settled here as
the designer's call, and the owner can reverse any of them.

1. **How Save writes.** The new bytes are first written to a staging file (Research: under
   `/data/local/tmp/aemu-edit-<hex>/`, root-owned 0700; Play Store `run-as`: under the app's own
   `cache/`), and checked by SHA-256. Then they are copied into the opened file in place
   (`cat staging > file`), so its owner, mode and SELinux label stay, and checked again by SHA-256.
   The staging file is removed on every way out and swept at the next device-up. A failure while
   writing in place says so, keeps the edits open and offers Restore backup. Writing bytes to a
   device command needs a new stdin-fed exec in `aemu-adb` (bounded, one quoted line).
2. **A file changed on the device since it was opened.** Save reads its SHA-256 first. If it
   differs from the one opened, the confirm says "This file changed on the device since you opened
   it", with Overwrite anyway, Reload (drops the edits after its own confirm) and Cancel. The backup
   is what is on the device at save time.
3. **Binary edit cap and paging.** Text and hex editing are both for files up to 4 MiB, held in
   memory. Larger files open read-only in both views, paged from the device with a new read by
   offset and length (bounded, `dd`), so the whole file can be viewed and searched page by page.
4. **M6 Task 16.** The hex widget is built to Task 16's interface (`HexFile`, the page cache,
   `HexAction`, `jump_to`, `parse_goto`, `parse_needle` with wildcards, the 1 MiB copy cap), with
   editing as an option the workbench leaves off. The M6 plan gets a note that Task 16 is done here
   and that Tasks 17–18 reuse the widget; its search goes through a trait so the workbench and the
   viewer each supply their own source.
5. **Links.** Save is refused for a symbolic link, with the reason as small text ("This is a link
   to <target>; open the target to edit it"). At write time the path is checked again (`test -L`,
   regular file); one that became a link is refused.
6. **Text or not, and lossy decodes.** A file opens as text when it decodes without loss as UTF-8,
   UTF-16 with a BOM, or when the user picks Latin-1 explicitly. Otherwise it opens in hex, and the
   text view is read-only with a note saying why. A test rule: opening and saving with no edits
   writes identical bytes.
7. **Backups.** Kept across restarts. Restore lists this file's backups, newest first, with time and
   size. The newest backup of a file open in a viewer is never pruned. Backups are deleted with the
   device, and Settings shows their total size with a Delete all.
8. **Unsaved edits.** Closing the file, opening another, leaving the Files tab, closing the window,
   Stop, Delete and quit ask first (Save, Discard, Cancel), like the workspace prompts.
9. **Android binary XML.** AXML is decoded read-only into readable XML through `aemu-apk`'s
   `parse_axml`/`render_xml`, with a note that it can't be edited as text (hex still can). ABX
   (Android 12+ binary XML in `/data/system`) shows in hex with a note; decoding it is left out.
10. **Compare.** Against the backup, or another file on the same device, picked in the Files
    browser or typed as a path.
11. **Hashes.** Computed on the device with toybox `md5sum`, `sha1sum` and `sha256sum` over the
    whole file, through the same access as the read.
