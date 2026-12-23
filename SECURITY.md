# Security Policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

If this project is hosted on GitHub, report it privately through the repository's **Security** tab
→ **Report a vulnerability**. Include what you found, how to reproduce it, and the impact you expect.

This is a personal project maintained in spare time. You can expect an acknowledgement within a
week, and fixes as soon as practical.

## Supported versions

Only the latest version on the `main` branch receives security fixes.

## Threat model

### Assets

- The user's devices and their app data (disk images, snapshots, screenshots and recordings).
- The adb key in `android-user-home` inside the app's data folder. Whoever holds it can talk to
  devices that trust it.
- The private keys of the certificate identities (local CAs), kept in owner-only files in the
  data folder's `keys/` folder. Whoever holds one can intercept the TLS traffic of every device
  that trusts that CA, which means only this user's emulators.
- Exported PKCS#12 files: a CA private key encrypted with the user's password, written only on an
  explicit export behind a warning, as a new owner-only file. Once written it is the user's to guard.
- Recorded traffic: the flows in memory, the bodies spilled to owner-only files under `tmp/`
  (removed when flows are dropped or cleared, when the store closes, and at the next start after a
  crash), and saved sessions (`.aemutraffic`) and HAR exports, which can hold credentials unless
  the user exported them without (the default when any are found).
- Packet captures (`captures/*.pcap`, owner-only): a device's raw traffic, unencrypted where the
  traffic was. They stay until the user deletes them. While a recording runs on an emulator that
  takes only a bare file name, the emulator writes it into the device's own `console_out/`
  (owner-only) and it is moved into `captures/` when it stops; one left there by a crash, a killed
  app or a failed save (the error names its path) is removed when the device next starts, and
  Clone never copies `console_out/`. The same holds for screen recordings written there.
- The proxy notes under `proxy/` (owner-only): the `http_proxy` value the app set on each device,
  so a crash can be cleaned up without touching a proxy the user set.
- Frida's server token (1.2.0): whoever holds it, and can reach the device's loopback, can inject
  code as root into every app on that device. It lives in memory only (a fresh one per server
  start) and leaves the app only through **Use with my tools** (see below).
- Frida traces (1.2.0): the API calls recorded from an app, in memory and, when the user chooses,
  in saved sessions. They hold no secret values by design (see below), but their arguments (file
  paths, URLs, preference keys, intent actions) can still be personal data.
- The APK signing key (1.5.0, `keys/apk-signing.key`, owner-only): whoever holds it can sign an
  update that a device with one of the user's patched apps installed accepts in place of it. Made
  only after a confirm; its public certificate is `signing/cert.der`.
- The AI connection's token (1.5.0, `keys/mcp-token.key`, owner-only): whoever holds it can read,
  while the connection is on, what the AI connection exposes (devices, apps, logcat held in
  memory, traffic, findings and workbench code, redacted; see "Research toolkit" below).
- Watched calls, memory-search hits, keystore results and loaded-code lists (1.5.0): often secret
  (tokens, keys, personal data) and shown on purpose; kept in memory only.
- Patched APKs (1.5.0, `patched/`, owner-only) and workbench notes (`annotations/`, owner-only):
  the user's own work, never cleaned or shared automatically.

### Private keys in the key folder

Owner decision 2026-12-16: every secret the app keeps (today the CA private keys) is a file in the
data folder, not an entry in the macOS Keychain or Windows Credential Manager. An unsigned build is
a new app to the Keychain each time it is rebuilt, so the Keychain asked for the user's password
again and again; the key only protects the user's own emulators, so a private file is enough.

**What the key allows.** Anyone who can read a key file can impersonate any website to the devices
that trust that identity's CA: those are only this user's emulators (a Research device that had
the CA installed, a Play Store device where the user installed it by hand). It gives no power over
the host's own browsers or other computers, which never trust this CA.

**Where and how.** A CA private key (ECDSA P-256, PKCS#8 DER) is the file
`<data folder>/keys/ca-<identity id>.key` (the id is 16 hex digits from the OS's cryptographic
random generator; the data folder is `~/Library/Application Support/AndroidEmulator` on macOS and
`%LOCALAPPDATA%\AndroidEmulator` on Windows, or `AEMU_DATA_DIR`). On macOS the `keys` folder is
0700 and each file 0600, both created with that mode (the folder's mode is checked and set again
at every start). A key file is refused when read if it is a link, can be read or written by the
group or others, or belongs to another user; a link or a file in place of the `keys` folder is
refused too. On Windows the `keys` folder and every key file are created with an explicit,
protected access list (nothing inherited from the folder above) holding one entry: full access for
the current user; the folder's list is set again at every start. This holds wherever the data
folder is, `AEMU_DATA_DIR` included, so a data folder under, say, `C:\data` (where `Users` may
read by default) doesn't open the keys to other users. A key file is refused when read if it
doesn't belong to the current user, has no access list, or its list grants anyone else anything
(SYSTEM and Administrators included), and a link (reparse point) under a key's name is refused.
Programs running as the same user can still read the files, as they can read the rest of the data
folder, and an administrator can take them over; backups of the data folder include them. Account names are 1 to 128 of `A-Z a-z 0-9 . _ -`, never `.`, `..` or a
Windows device name, so they can't leave the folder.

- **New keys are add-only.** A new key is written in full to an owner-only temporary file and then
  hard-linked to its name; an existing file (or a link) under the name makes the link fail, so a
  file another program planted in advance is never overwritten or adopted.
- **Deleting** (rotation, revocation, removal) overwrites the file with zeros and then removes it.
  Zeros are written only when the file has a single name and belongs to the current user: a key
  name hard-linked to another file is only unlinked, so the other file is never overwritten.
- **Leftovers of a crash:** a key is first written to `keys/.<account>.<pid>.<n>.tmp`. A crash
  before it is linked into place leaves that file; at the next start, while the app holds its
  one-instance lock and before any key is written, such files are zeroed (same rule as above) and
  removed.
- **Zeroing is best effort:** on an SSD or a copy-on-write file system (APFS) old blocks may survive; full-disk encryption
  (FileVault, BitLocker) is the protection for those.
- **Moving old keys out of the OS keystore.** Earlier versions kept the keys in the Keychain
  (service `io.github.jozeta.androidemulator`, account `ca-<identity id>`, labelled "AndroidEmulator
  CA private key") or Credential Manager. The app never writes there any more. The first time a key
  is needed and has no file, the app reads it from the OS keystore once (macOS may ask for the
  password one last time; refusing leaves everything as it was and the action fails with "The
  Keychain didn't hand over this key for its one-time move to a private file" and the advice to
  click Allow or Always Allow when macOS asks, after which the key is in its file and macOS won't ask
  again), writes it to a new key file, reads the file back, compares it, and
  only then deletes the OS entry. Deleting an identity's key also deletes a leftover OS entry. There
  is no setting to keep keys in the Keychain.
- **Copies in memory:** the key is read into a buffer that is wiped when dropped and prints only its
  length in debug output. The app cannot wipe the OS keystore's own copies during the one-time move,
  or memory that `rcgen` and the crypto library use while signing; this residue in process memory
  is accepted.

The `certs` folder (0700) holds the public certificates (`<id>.pem`, 0600) and `identities.toml`
(0600: names, dates, fingerprints, status); on Windows these (unlike `keys`) inherit the data
folder's ACL, which is owner-only only under the default `%LOCALAPPDATA%` location. The
`certs`, `captures`, `tmp` and `keys` folders are refused when a link or a file stands under their
name. Names read back from `identities.toml` are checked again (visible characters only, at most 128).
Key bytes in the app are wiped when dropped and print as `[private key]` in debug output; errors
never carry them, and a failed clean-up logs only the key's account name. An expired identity
can't sign. A name longer than 34 characters is shortened with `…` in the certificate's common
name (kept within 64 characters); the full name stays in the list.

- **The PKCS#12 export password** is typed into two fields whose strings are wiped whenever the
  private key dialog is left, whichever way (Cancel, Export, Close, Escape, a click outside the
  dialog, another row or another action), and on drop; the checked password is wiped after the
  export. egui keeps each field's state, with an undo history of what was typed, in the UI's memory:
  at the end of every pass the state of every password field that is no longer shown is dropped,
  and each opening of the dialog uses new field ids, so a later dialog can never load an old one's
  history (Undo in it can't bring a password back). That state is dropped, not wiped, and egui
  also lays out the (masked) text for the frame; this residue in process memory is accepted, like
  the key copies above.
- **Rotation and revocation** delete the key file once the new state is saved; a
  rotated or revoked identity can never sign again. A key that has gone missing is reported, never
  regenerated under the same identity. A stored certificate is checked against its recorded
  SHA-256 fingerprint before use, and the key against the certificate's public key, so a swapped
  certificate or key file is refused.

### Untrusted input

- Device output: logs, shell output, adb command output, file names and package lists.
- APKs and other files the user installs or opens.
- Google's repository XML.
- Downloads from Google's host.
- Everything the proxy sees: requests from the device's apps and responses from servers (headers,
  bodies, URLs, TLS handshakes), and the upstream servers and upstream proxy themselves.
- Pcap and pcapng files (`aemu-capture` reads them as hostile: capped, no indexing).
- Traffic session files (`.aemutraffic`) a user opens, which may come from anyone, including
  their `traces/` attachments (1.2.0).
- APKs pulled from a device or picked on this computer for **App analysis** (1.2.0): the zip, its
  signing block, the binary XML manifest, `resources.arsc` and network security config files.
- Frida downloads from GitHub's release hosts (1.2.0), and everything `frida-inject` prints: the
  traced app controls the arguments and return values, and can print anything to the console.
- The APK workbench's input (1.4.0): DEX files, Dalvik instructions, ELF libraries, resource names
  and everything built from them (smali, the Java-like view, disassembly text), and the output of
  the user's own Frida scripts and of launched components.

Streamed output (Logcat, shell) is flow-controlled: above 20,000 lines waiting for the window, new lines are dropped and counted.
Device strings (process names, file names, link targets, log text, error details) are made plain when they arrive: control characters become visible symbols, and invisible direction marks, zero-width characters, soft hyphens, tag characters and the Unicode line and paragraph separators are dropped. Folder listings are requested with `ls -lab`, which escapes line breaks in names.
A file name is kept exact for the commands that act on it, but drawn only as plain text, also in the path buttons and the "Opening…" line; **Copy path** is off for a path that holds characters that don't show (two paths must not look alike on the clipboard). The Traffic tab follows the same rule: **Copy URL** and **Copy as cURL** refuse a URL, method or header with control characters or invisible format characters (direction overrides and isolates, zero-width characters), and such a request body becomes a comment in the cURL command, so a pasted command reads as what it runs. Find recent and the secret search never run on `/`, `/proc`, `/sys` or `/dev`.
Text that may hold secrets (file contents, shell input and output, adb output, typed commands, command history, clipboard text) prints only its size in debug output, so it can't reach a log or a crash report that way.
As a second line of defence, the app's log file (`logs/app.log`, 0600) is redacted: each event is buffered whole (up to 1 MiB, backed up to the last whitespace when longer), every match of the secret rules over the whole event (no scan window or hit cap, escaped forms such as `\"password\":\"…\"` included) and every PEM private-key block, up to its END line or to the end of a cut event, is replaced by `[redacted]`, and only then is the event cut to 64 KiB and marked, so a cut can't leave the start of a secret. The file's lock is taken only for the write, and a panic while it is held doesn't stop later logging. The rules are patterns, so a secret that matches none of them (a bare random string, key material without its PEM header) is not caught; keeping secrets out of events in the first place remains the rule, and key types never derive `Debug` over raw key bytes. Not covered: the emulator's own output files (`logs/emulator-<device>-<time>.log`) are written by the emulator process directly and are not redacted; they hold Google's emulator output, not the app's events.
All of it is shown as plain text, size-limited, never rendered as HTML or run on the computer.
Downloads are checksum-verified before they are unpacked, and zip paths are checked for traversal.
Folder pulls from a device land in a private temporary folder first. Every pull and export is size-watched while it runs and stopped past 2 GiB or when less than 1 GiB of disk is free. A folder comes as a tar stream (`exec-out tar`, capped at 2 GiB) that the app
extracts with its own code, never with `tar`'s `unpack` or Google's `adb pull`: only regular files and
folders are written, every path part must be a plain name (no `..`, `.`, empty, `/`, `\`, `:`, NUL or
control characters; Windows device names are mapped), links and special files are skipped and counted,
at most 2 GiB and 100,000 entries are extracted, and files are 0600 and folders 0700. Single files and APKs are read as one capped stream (`exec-out sh -c 'cat -- "$1" && printf %s "$2"' sh <path> <marker>`; every device script takes its values as arguments from `$1` on, after a placeholder `$0`) into a private temporary folder, must end with a per-call random marker (exec-out has no exit status, so an error message from a failed `cat` would otherwise be saved as the file; remote paths must start with `/`), and are moved into place under a name made safe by the app, so Google's `adb pull`, which would create whatever tree of names the device describes, is not used for device data anywhere. The folder's tar is requested as `tar -cf - -C <parent> -- ./<name>` (the name can't be read as an option, and tar's errors go to `/dev/null`, not into the stream); GNU long-name and PAX headers are limited to 64 KiB and PAX size or sparse records are refused; each file needs its size on top of the 1 GiB free-space floor (looked at again every 64 MiB), free space that can't be read stops the copy, and an archive that ends early (also at an entry boundary: the end marker is checked) keeps what was extracted and says so. A stream with no entry at all is an error, not an empty folder. An entry below a name that is already a file is skipped. The emulator is never started without the private adb server.

The Shell tab is a terminal, so its output is parsed as terminal escape sequences, and the parser is where the device meets the app. The screen is kept by the `vt100` crate and the device can cause only what the app allows: output sequences that would write to the clipboard (OSC 52), set a window title or icon (OSC 0, 1, 2), start a hyperlink (OSC 8; only the visible text is drawn), report a working directory (OSC 7), draw graphics (DCS, sixel, kitty) or ask the window to resize (`CSI 8 ; r ; c t`) are ignored, and mouse reporting is not offered. The only answers sent back to the device are the cursor position (`CSI 6 n`), the status (`CSI 5 n`) and the primary device attributes (`CSI c`), made of fixed text and numbers from the app's own screen, never of anything the device chose, at most 256 bytes per parse and 1 KiB per second over time; every other query gets no answer. A string the device opens and never ends (OSC, DCS, APC) can't grow the parser's memory: `vt100` is built without its `std` feature, so the parser keeps a fixed-size buffer for it (a test feeds 50 MB into one string and checks that memory stays flat). Drawn text never holds a control or invisible character (they become visible symbols), and copied text is made plain the same way (control, direction, zero-width, soft-hyphen and tag characters are dropped, so the clipboard can't carry them; variation selectors stay, as they can't hide text); the grid is at most 500 x 200 and 5000 lines of scrollback, at most 256 KiB of output is parsed per frame, at most 2 MiB waits to be parsed and at most 4 MiB between the core and the window (the excess is dropped and counted, and a CAN and a colour reset keep a cut sequence from lingering). What you type is sent only to the `adb shell -t -t` child as bytes: typed and pasted text has its control characters (ESC included) removed, so pasted text can't end a bracketed paste early, and a single write is at most 64 KiB. The adb client runs under a local pseudo-terminal with the same argument and environment limits as every adb call (private server port, routing variables cleared, `TERM=xterm-256color`, `-e none` so adb's own `~.` escape is off). A shell that stops reading input has what is typed dropped (the tab says so) and is ended if it stays stuck for 10 seconds; when a session ends, its adb client gets a hangup and then a kill after 2 seconds, so a client that ignores the hangup can't linger. Output is tagged with the session it came from, so a closed session's last bytes never reach its replacement. A shell the device has made hostile is still a shell the user chose to open: root on Research devices. Up to 4 sessions run per device, each with its own adb child, epoch and caps; every command and update names its session, and closing one ends only its child. A search reads the scrollback as text and only draws boxes over it; a saved transcript is the same plain text as copied text (no escape sequences, control or invisible characters), written as a private file the app names itself. The Shell tab's history keeps a line only when it was typed with plain text, Backspace and Ctrl-U, not on the alternate screen, and the screen echoed it (a password typed with echo off is not kept); it is pasted, never run, with control characters removed, and is written to `history/shell.txt` only with "Remember command history" on, through the same filter as the adb tab's history (secret-looking lines never, risky commands cut to the verb).

The adb tab runs commands the user types, so its limits are part of the model. The line is split by our own parser into arguments and run as `adb -P <private port> -s <this device> <arguments>`: never through a shell of the computer, with the adb routing variables cleared as for every adb call. It cannot leave this device or the private server: adb's global options, server and other-device commands (`kill-server`, `connect`, `pair`, `wait-for-*`, `host-*`, `usb`, `tcpip`), and the commands that read or write arbitrary host files (`backup`, `restore`, `sideload`, `keygen`, `emu`) and create device-named files (`pull`, `sync`) are refused before adb starts, as are an interactive `shell` and a streaming `logcat`. Forwards bind only `tcp:<port>` or `localabstract:` on 127.0.0.1. What it can do is what adb can do to this device: install and push files, run any command in `adb shell` (as root on Research devices), forward ports, `reverse` a device port to a loopback port on the computer (so apps on the device can reach that service), reboot it, and read its bug report. Files from the device land only in the exports folder as private files (0600) the app names itself; a typed bugreport destination is only checked (refused when it points outside the exports folder), and relative local paths cannot use `..`. Installs and pushes may read any absolute path the user types. One command runs at a time, output is lossy UTF-8, plain text and flow-controlled like the shell's, and a command is killed after 10 minutes or on Stop. `pull` is refused here for the same reason (use the Files tab, which checks every name). `bugreport` is not run through adb's own command (which names its output file after what the device reports): the app streams `bugreportz -s` through the same capped exec-out path into a new private `bugreport-<time>.zip` and checks it is a zip, so no name comes from the device; an image without `-s` gets a message, never the other way. Not limited: a forward stays open for any program on this computer while it exists, the output of a command isn't size-capped beyond the 10-minute limit (pull is refused; a bug report is capped at 2 GiB like the other exports), and Windows UNC paths typed into `install` or `push` are the user's own action. The host end of `reverse` is a `tcp:` port only, and `ANDROID_ADB_SERVER_ADDRESS`, `ADB_TRACE` and `ADB_VENDOR_KEYS` are cleared like the other adb variables.

Log process events (`logevents.rs`): logd sets each line's pid from the writer, so the pid is trusted and the tag and message are not. Process start, death and ANR markers count only from the pid of `system_server`, which must come from `pidof system_server` run on the device, never from log lines; other markers are shown dimmed and change no state. A native crash group learns its dumper only from a `crash_dump*` line from another pid that names the crashing pid (and, when known, whose process is `crash_dump*`); `tombstoned` lines join only when they name the crashing pid. Up to 4 crash or ANR groups are open at once (one per pid, each with its own limits), so a forged crash line from another pid cannot cut a real group short; a fifth group closes the oldest. Residual risk: an app that forges a `crash_dump*` tag, process name and message together can only cause cosmetic mis-grouping of at most 200 lines.

Databases (Files, a SQLite file's Database view): a SQLite file from the device is hostile input. It is never opened where it is on the device or through `adb pull`. One device script per file checks that it is a regular file and reads it in the same run (the `-wal`'s script also refuses a link; the device's `-shm` is never read), with a marker-checked `cat` stream like a pull's (through `run-as` inside a debuggable app's data on Play Store devices), into a new folder `<app data>/tmp/db-<random>/` (0700, files 0600) under the file's own name made safe. Both together are capped at 256 MiB (a bigger copy is refused and removed), a read that gets no data for 30 seconds is given up and removed, an error message is never kept as the file, and a `-wal` that is a link or not a regular file is left out (the notice says so). Under `run-as` the inspected app owns its data, so it can influence what is copied (swap the file, grow it, link it elsewhere within what it may read); the host-side caps and the `aemu-sqlite` hardening below hold whatever arrives. SQLite opens only that copy, read-only, through `aemu-sqlite` on a worker thread (authorizer, time limit, layered limits, row and cell caps, no extensions, no `ATTACH`, plain-text names and cells), so the UI never waits for it; CSV export adds a leading `'` to text that starts like a formula (`=`, `+`, `-`, `@`, tab, carriage return) and quotes any field with a quote, comma, semicolon, tab or line break, so a spreadsheet that splits on `;` or tabs can't start a formula cell inside one; the size is measured when a result arrives and the CSV is built only on a click. Editing (1.4.0): an edit copy is taken with the owning app stopped, opened under a write authorizer (no `ATTACH`, no settings `PRAGMA`s, no extensions), and saved back only after a confirm naming the file and the device, with the owner proven on the device (uid) and the folder and link checked in the same run as every read and write, a backup kept first (owner-only, never in a workspace export), the write checked by SHA-256 and the integrity check tied to the bytes written, and an automatic restore if a step after the removal of `-wal` or `-journal` fails. Caps: 4 MiB a cell by hand, 64 MiB from a file, 1,000 changes, 120 seconds for maintenance, 60 seconds and 2,000 hits for a search; search hides secret hits until Show secret text. The copy is deleted when the database is closed, when the device window closes, when the device stops, and folders older than a day are swept at the next start; a copy finished after its copy was cancelled is deleted at once. On Windows the folder relies on the user profile's permissions.

App backups (Apps, detail view, **Back up data**): the backup stream is hostile input from the guest. The device command is `exec-out bu backup -noapk <package>` (the package is validated and passed as one quoted argument); Google's `adb backup` client, which writes a file wherever it is told, is never used, and there is no restore path at all: no code writes an archive to a device, and the adb tab still refuses `backup` and `restore`. The stream goes into a private temporary folder in the exports folder (0700, file 0600) through the capped exec-out path: at most 2 GiB, stopped below 1 GiB free disk, given up after 30 seconds without data once the first byte arrived (the wait for the user's tap on the device's confirmation is bounded only by the 10-minute transfer limit), and stopped by **Stop** (its own action, not the transfers' Cancel), by closing the window and by stopping the device; the adb child is killed in each case. Our own parser (`backup_format.rs`) reads the header one byte at a time, at most 32 bytes a line: the magic `ANDROID BACKUP`, a decimal version from 1 to 5 (others are refused with the version named), compression `0` or `1`, and encryption, which must be `none` (an `AES-256` backup is refused, never decrypted). The data after the header is inflated with `flate2`'s zlib decoder (or copied when uncompressed) behind `Read::take(cap + 1)` into a new 0600 file created with `create_new`: more than 2 GiB stops the inflation and removes the partial file, so a zlib bomb ends at the cap; free space is checked every 64 MiB; a cut or damaged zlib stream keeps what inflated before it, and one that inflates to nothing is refused. The tar is then unpacked only by the validating extractor described above (top folder `apps`; only regular files and folders below it, every path part a plain name, links and special files skipped and counted, 2 GiB and 100,000 entries at most, an early end kept and reported), into a new private folder that is moved into the exports folder as `backup-<package>-<time>` under a name nobody else holds. The stream and the tar are deleted as soon as they are used, and the temporary folder goes on success, failure and stop (after the extraction thread has stopped writing). Error details shown from the device (the first line of a stream that isn't a backup) are made plain and cut short.

Bounded buffers (every untrusted stream or result has a cap; past it the data is cut and the cut is told):

- Traffic (M3a): at most 50,000 flows; bodies 256 KiB each in memory and 128 MiB together, larger
  ones spilled to files of at most 64 MiB each and 4 GiB together (at most 64 written at once,
  nothing spilled below 1 GiB free disk); 256 MiB for everything but bodies; a decoded copy 64 MiB;
  the inspector reads 1 MiB a page; 200 headers and 64 KiB of headers per side; URLs 16 KiB; HAR and
  session files 4 GiB; an opened session 110,000 entries, a 64 KiB manifest, a 256 MiB flow list,
  1 MiB per line and 64 MiB per body; an upstream CA file 1 MiB; syntax colours only up to 256 KiB;
  image preview 16 MiB in, 4096 × 4096 pixels, 64 MiB while decoding; filters 500 characters; the
  app picker 200 entries; 1,000 cached leaf certificates per listener; 1,024 accept events waiting.
- Device reads for traffic: the TCP tables at most four times a second per device and 2 MiB; the
  TLS-rejected timer 10 seconds; Verify 20 seconds.
- Captures: 2 GiB read, 5 million packets, 50,000 conversations, 20,000 DNS names of at most 255
  bytes, 128 compression jumps, a record or block of at most 1 MiB.
- Keystore and log: a keystore secret at most 2,048 bytes; a log event buffered up to 1 MiB and
  written at most 64 KiB.

- Streams from the device: Logcat and adb output 20,000 lines waiting; Shell 256 KiB parsed per frame, 2 MiB waiting, 4 MiB between core and window; clipboard 1 MiB read (64 KiB accepted from the emulator, 16 KiB shown).
- Transfers: pulls, exports and bug reports 2 GiB, stopped below 1 GiB free disk; backups 2 GiB as sent and 2 GiB inflated, 100,000 entries; tar long-name and PAX headers 64 KiB.
- Parsers: `dumpsys package` 2 MiB; file viewer 4 MiB read, JSON 16 MiB in, 128 deep, 32 MiB out; secret search 2,000 findings, 1 MiB output, 60 seconds; processes 500 open files and 200 ports per detail, 5000 tree rows, 64 levels.
- SQLite: a copy of at most 256 MiB, 30 seconds without data, a 5-second statement limit, 100 rows a page, row and cell caps; editing: 4 MiB a cell, 64 MiB from a file, 1,000 changes, 120 seconds for maintenance, 60 seconds and 2,000 hits for a search.
- Text and history: transcripts 16 MiB; saved text 64 MiB; command history 500 lines of 4 KiB, 256 KiB in all; Shell search 5000 matches and 50 million comparisons.
- App analysis (1.2.0): an APK 1 GiB, at most 32 APK files and 1 GiB together per app, 2 analyses at once, 120 seconds each; a zip directory 16 MiB and 100,000 entries; the manifest 8 MiB, `resources.arsc` 64 MiB, a network security config 1 MiB; 500,000 strings of at most 65,536 characters, 200,000 elements, 64 levels, 256 attributes per element; 2,000 uses-permissions, 500 defined permissions, 10,000 components, 64 intent-filters per component, 500 domain configs; the manifest text 2 MiB; 32 cached reports.
- Frida (1.2.0): a download's size and SHA-256 pinned, an unpacked binary 256 MiB (the xz decoder limited to 64 MiB of memory); output lines 64 KiB, 500 lines a second per run on the host, 200 events a second from the script; trace arguments 256 characters, 8 per call; 20,000 calls and 16 MiB per trace, 8 traces per device; 4 runs per device; error texts 1 KiB, log lines 4 KiB.
- Sessions with traces (1.2.0): 32 attachments, 16 MiB each, 256 MiB together, lines 64 KiB, metadata 4 KiB.

### Trust boundaries

- Device and app: whatever runs inside the emulated device can produce any output, so the app
  never trusts it.
- Google's host and app: only Google's SDK host is contacted for Google's components; its files
  are verified before use.
- GitHub and app (1.2.0): Frida's two device binaries come from
  `https://github.com/frida/frida/releases/download/<pinned version>/`, redirected only to
  `release-assets.githubusercontent.com` or `objects.githubusercontent.com`. The app trusts the
  SHA-256 pinned in its own code, not GitHub: a changed file is refused. The app never calls
  `api.github.com`.
- Apps on a Research device and Frida's server: every app on the device can reach the device's own
  127.0.0.1, so the server always needs the token (see below).
- Proxy listeners and other local users: each listener is on 127.0.0.1, but on a shared computer
  any other local user can connect to it while it runs, and it is then an **open forward proxy**
  for them (it fetches any public address and records the flow in this user's store). This is an
  accepted residual risk; turn the proxy off on shared computers when not in use. Listeners end
  with their device (proxy off, stop, restart, window closed, device lost, quit).
- A device and our CA: a device that trusts an identity's CA trusts whoever holds that key. The
  key stays in an owner-only file in the data folder; rotation and revocation delete it and take the CA off running
  Research devices.
- Upstream: with an upstream proxy set, every recorded request goes on to that host; one that
  isn't this computer is shown as "Traffic will go to another computer".
- The AI connection and the assistant (1.5.0): the app answers a local MCP client that holds the
  token and never contacts an AI service itself. What the assistant does with the answers (keep
  them, send them to its provider) is outside the app's control; the answers are read-only,
  redacted and capped (see "Research toolkit" below).

The private adb server listens on 127.0.0.1 only, on a free port picked at every start (a port that already answers is never used, so another local user can't pass off a server of their own as ours, apart from a race between checking the port and adb binding it), but on a shared computer other local users can connect to it, the same as with the standard adb server on port 5037.

### Traffic proxy

The proxy (one listener per device) is a man-in-the-middle by design: it decrypts the device's TLS
with leaf certificates signed by the device's CA.

- **Loopback only.** Each listener binds `127.0.0.1` on a free port (a test asserts the bound
  address). It relays every connection to its own hudsucker instance on a second loopback port;
  that inner port answers 403 to any request on a connection that didn't come through the relay,
  and closes an HTTP/1 connection after it. hudsucker accepts on the inner port itself, so such a
  connection isn't dropped before its first request, an h2 one stays open until its client closes
  it, and neither counts against the connection limits below. Like the listeners, the inner port
  binds loopback only, but the emulator's guests reach the host's loopback through `10.0.2.2`, so
  a running device can connect to it unless host isolation (below) refuses it, as it does on
  Research devices; Play Store devices can reach it. A listener is
  stopped, and its live connections are cut, when the device's proxy is turned off or the engine is
  dropped. Like the adb server, other local users on a shared computer can connect to a running
  listener, and device A can use device B's listener (listeners don't check which device connects).
- **The 10.0.2.2 exposure and host isolation.** Inside the emulator, slirp maps the guest's host
  aliases to this computer's loopback. The aliases are 10.0.2.2, the IPv6 alias fec0::2 when the
  emulator's IPv6 is on, and the DNS aliases 10.0.2.3–10.0.2.6 (and fec0::3) when the host's
  resolver is a loopback address. Through them, an app on the device (including a hostile app under analysis)
  can connect directly, without the proxy, to:
  - the private adb server, which has no authentication and gives a shell (and root) on every
    running device;
  - the user's own adb server on 5037, if one is running;
  - the emulator consoles and gRPC ports;
  - every proxy port of ours: listeners, inner ports and one-shot dial ports.

  **Research devices.** As root, the app installs an iptables chain `AEMU_HOST` in `OUTPUT` (and
  the same chain with ip6tables).
  - **Proxy off:**
    - TCP and UDP to 10.0.2.2 and fec0::2 are refused on the private adb server's port, on 5037,
      on the console/adb range (5554–5683) and gRPC range (8554–8682) the app hands out, and on
      the OS ephemeral range 49152–65535. Every port the proxy engine binds is OS-assigned and lies
      in that range (the macOS and Windows default; a changed system range is not covered).
    - Other host ports stay reachable, so a developer's own backend on 8080 or 3000 still works.
  - **Proxy on:** everything to 10.0.2.2 and fec0::2 is refused except the device's own listener
    port. Nothing is lost, because the proxy already refuses loopback destinations.
    - Enable allows the listener before the device is pointed at it.
    - When the listener moves, both ports are allowed until the device has moved.
  - **The DNS aliases 10.0.2.3–10.0.2.6 and fec0::3** are refused everything but port 53 (UDP and
    TCP), in both modes.
  - **No gap between rule sets:** a new set is hooked in before the old one is removed.

  **When the rules arrive.** The first set is applied as soon as adbd answers with root, before
  `sys.boot_completed`. The set is applied again after boot completes; that is the authoritative
  set.
  - Between the guest network coming up and that first set there is a window of a few seconds on a
    cold boot. An app that runs that early (a direct-boot receiver, an early job) can reach host
    loopback until then.
  - The device shows "Not set yet: the device is starting" until the rules are in.
  - **Snapshot loads:** whether a snapshot brings back the kernel rules it was saved with is not
    verified yet (see the live-run check below). The rules are applied again after every snapshot
    load either way.

  **Failures are never silent.** If adb isn't available, root or iptables fails, or the device
  doesn't finish starting while no rule was set, the device reports
  `Unavailable("could not apply: <reason>")` through `Event::HostIsolation`, logged once at WARN.
  The IPv4 table is set first. If only the IPv6 one fails (an image without `ip6tables`), the
  state is `Unavailable("IPv6 rules could not be applied: <reason>; IPv4 rules are active")`,
  never full protection: fec0::2 and fec0::3 stay open on such a device if its IPv6 is on. The proxy still works, and turning the proxy on or
  restarting the device tries again.

  **Play Store devices have no root, so no rule can be set.** Any app on them can reach the private
  adb server and the other loopback services above. This is reported as unavailable ("no root").
  Analyse untrusted apps on Research devices.

  The refusal rule below is defense in depth, not the boundary.

  **Live-run checks:**
  - On a Research device, from `adb shell`, send a raw `host:version` request to
    `10.0.2.2:<adb port>` (for example `printf '000chost:version' | nc 10.0.2.2 <port>`). It must be
    refused. On a Play Store device it is answered: the documented residual.
  - Run the same check against 5037 and a console port, against `fec0::2` (if the image has IPv6),
    and against `10.0.2.3:<adb port>` on a host whose resolver is 127.0.0.1.
  - Time the gap between boot and the first rules.
  - Load a snapshot saved with isolation on, and check with `iptables -S AEMU_HOST` right away
    whether its rules came back before the app re-applies them.
- **The refusal rule.** Requests, CONNECTs and WebSocket upgrades to loopback (127.0.0.0/8, ::1,
  `localhost`), the unspecified addresses (0.0.0.0/8, ::), link-local addresses (169.254.0.0/16,
  fe80::/10, which includes cloud metadata services), their IPv4-mapped forms, and numeric hosts
  in any form other than a canonical a.b.c.d (`127.1`, `2130706433`, `0x7f.1`, `0177.0.0.1`) are
  refused with 403 and recorded as refused. Without an upstream proxy, names are resolved by the
  proxy itself, a failed or slow lookup is refused (fail closed), and every address is checked
  before it connects. Every CONNECT and every WebSocket upgrade is resolved and checked by the
  proxy before it is answered, with or without an upstream proxy. hudsucker connects raw
  tunnels (neither TLS nor HTTP inside) itself, so a CONNECT is pointed at a
  one-shot loopback port of the proxy instead of the server, which connects to the checked
  addresses (at most four, IPv4 first, the next one when one fails, each checked again, 20 seconds
  in all) and never looks the name up again. That port is open only while needed, at most 10
  seconds: it closes once it is used, when the tunnel turns out to be TLS or HTTP, when the
  connection closes, or when the wait runs out; it counts as one of the proxy's own while it is
  open. It serves whichever local client connects first: another local process, or the guest
  through 10.0.2.2, could take it, but would only get a connection to an address already checked
  for that request, never the device's bytes (hudsucker's own connection is then refused, and the
  device's tunnel fails). The proxy can't tell this apart from a normal tunnel, so such a flow is
  recorded as Complete. Once one side of a relayed dial has finished, it is cut when no byte has
  moved either way for 30 seconds; any relayed dial is cut after 5 minutes without a byte. At
  most 512 dials are open over the whole engine (256 per listener), and one connection holds at
  most 16 tunnels; beyond that the request gets 503 and an error flow. A raw tunnel to the check host is refused. Raw tunnels are recorded as
  "Tunnel (not inspected)" flows when they end or their connection closes, and as errors when no
  address could be reached, the port wasn't used in time, the client closed before the server was
  reached, or the tunnel closed without carrying any data.
- **WebSockets** (`ws://` and `wss://`, plain or inside a tunnel) are answered by the proxy <!-- nosemgrep: javascript.lang.security.detect-insecure-websocket.detect-insecure-websocket -- names the protocol, no connection -->
  itself, never by hudsucker's WebSocket code: only valid upgrades (HTTP/1.1, a key, version 13;
  otherwise 400) for `http`, `https`, `ws` or `wss` URLs (any other scheme gets 501). The name is
  resolved and checked like a CONNECT's, the proxy connects to those addresses itself (the next
  one when one fails), and `wss` uses the same server certificate checks as HTTPS (OS trust, the
  upstream CA, or "accept invalid"), with ALPN `http/1.1`; an untrusted server is an error flow
  and the device gets 502. Each open WebSocket holds one of the listener's server connections
  (503 when none is free in 10 seconds) until it ends. `Sec-WebSocket-Extensions` is removed
  from the device's request, so no compression is negotiated; the key and the subprotocol pass
  unchanged, so the device checks the server's answer itself, and a server that refuses the
  upgrade has its answer passed on. Messages and frames are limited to 16 MiB (a larger one ends
  the socket as an error flow). Every message is recorded (direction, time, kind, size and its
  first 64 KiB), at most 10,000 messages and 16 MiB per flow and within the store's metadata
  budget; beyond that messages are counted, not kept. Message data is never logged and never in
  `Debug` output. When one side fails the other is closed with it; after a close the other side
  has 5 seconds to answer; stopping the listener ends its WebSockets. Messages are never held or
  rewritten (Intercept and Match & Replace skip them). WebSockets over HTTP/2 (RFC 8441) are never
  offered (clients then use HTTP/1.1); one that arrives anyway is refused with 501 and a reason.
- **With an upstream proxy**, plain HTTP and intercepted HTTPS requests go through it and their
  names are resolved by it (the literal and numeric checks still apply), but the CONNECT that
  carries HTTPS is still resolved and checked locally first, so a name that doesn't resolve on
  this computer is refused. Raw tunnels and WebSockets don't use the upstream proxy: they
  connect directly to the locally checked addresses.
- **Host LAN addresses are not refused.** Services the host exposes on its LAN addresses (for
  example 192.168.x.y) are reachable through the proxy like any other server.
- **Leaf certificates.** Each listener has its own leaf key (P-256, in memory only; never the
  CA's key). Leaves carry the Authority Key Identifier, `serverAuth`, the host as a DNS or IP
  name, and never outlive the CA (at most a year). At most 1,000 are cached per listener.
- **Connection limits.** 128 client connections per listener and 256 over all listeners (more are
  closed at accept; connections made straight to an inner port aren't counted, see above); the app raises its open-file limit to 10,240 (or the hard limit) at start; 30 seconds
  to send request headers; 128 KiB and 200 headers per HTTP/1.1 request head; 128 KiB header lists
  and 128 streams per h2 connection, with a ping every 30 seconds that must be answered within 20;
  a connection idle for 5 minutes is closed; after an accept error (out of files) the listener
  pauses 50 ms (hudsucker's inner accept loop doesn't pause). Connections to servers are capped
  at 1,024 over the engine (512 per listener); a request that finds none free within 10 seconds
  gets 503 and an error flow. A server that sends nothing for 3 minutes after the proxy last
  wrote to it is cut, and the request gets 504 and an error flow. Worst case for open files:
  three descriptors per relayed connection (client, relay socket, hudsucker's end), three per
  dial (its port or accepted socket, hudsucker's socket to it, the socket to the server) and one
  per server connection, so 256 × 3 + 512 × 3 + 1,024 = 3,328, under the 10,240 soft limit.
  **Not in this bound:** connections made straight to a listener's inner port, by a local process
  or by the guest through 10.0.2.2. hudsucker accepts those itself, so a guest app can open them
  without limit. This is a known residual, to be closed by the planned guest-side block of
  10.0.2.2.
- **Bodies are forwarded unchanged** (a gzip body stays compressed for the app) and stored raw
  within the flow store's caps; nothing is decoded on the forward path, so a compression bomb
  costs nothing there.
- **Upstream TLS** uses rustls with aws-lc-rs and the OS trust store, plus an imported upstream CA
  (at most 1 MiB of PEM; a file that can't be used makes every request fail with the reason rather
  than fall back). "Accept invalid upstream certificates" turns certificate checks off for servers
  (handshake signatures are still checked); it is off by default. A changed upstream setting
  applies to new upstream connections; idle pooled ones close within 30 seconds, but busy pooled
  connections keep the setting they were opened with until they close.
- **The check host** `check.androidemulator.invalid` is answered by the proxy itself and never
  resolved or forwarded.
- **Remove HSTS changes traffic.** While it is on for a device, the proxy deletes every
  `Strict-Transport-Security` header from the responses that device gets, which weakens the
  device's protection against downgrades on networks other than this one for the sites it visits
  meanwhile. It is per device, off by default and never saved (it starts off every run), on only
  while the device's proxy is on, and goes off with the proxy, the device's stop and its window's
  close. While it is on the Traffic tab shows "Removing HSTS", and every response it changed is
  marked as edited, with the server's original head kept.
- **Logs** carry hosts and statuses only, never paths, headers or bodies; refusals are logged at
  debug level. hudsucker's own events and spans hold full URIs, so the app's log filter turns the
  `hudsucker` target off at every level.

### Traffic power tools (1.1.0)

Intercept, Match & Replace, the Repeater, Intruder-lite, search, findings and the WebSocket relay
add ways to hold, change and send traffic. The rules below hold for all of them.

- **Held traffic and how it leaves.** Intercept is per device, off at every start and never saved
  on. A held request or response (after the destination policy has passed it, never a CONNECT, a
  check host or a raw tunnel) leaves in one of four ways: your **Forward** (with your edits),
  **Forward all** or switching Intercept off (from 1.2.0 each item with the edits made to it,
  checked as Forward checks them; one that fails the check goes on unchanged and is counted),
  **Drop** (the device gets a 502), or by itself unchanged after 1 to 4 minutes
  (default 2). Turning the proxy off, closing the device window, stopping the device and quitting
  the app each forward everything held unchanged first, so a device never keeps waiting on a held
  item. At most 64 items are held per device; beyond that requests go on without pausing and are
  counted. A body is buffered only up to 1 MiB: a larger one is held head-only and the rest streams
  through unchanged, and a body that takes longer than 30 seconds to arrive is not held.
- **Edited heads are untrusted input.** What you type in Intercept or the Repeater is parsed
  strictly before anything is sent: a CR, LF or NUL in a value, an invalid header or start line,
  or an absolute target in Intercept is refused with the line named; `Content-Length` is
  recomputed and `Transfer-Encoding` dropped. In Intercept an edited `Host` header never changes
  where the request goes.
- **Match & Replace** runs rules in order before Intercept, on request and response start lines,
  header lines and text bodies. Patterns use the `regex` crate (linear time, no look-around or
  back-references); a literal is an escaped pattern. Limits: 100 rules, a pattern of 1,000 and a
  replacement of 4,096 characters, 1 MiB of compiled size per pattern, a body of 1 MiB, one rule's
  output 2 MiB, 100 ms per rule and 250 ms per message. A change past a limit, or one that would
  give an invalid head, is dropped and the message goes on as it came. gzip and deflate bodies are
  decoded within the cap; `br` and `zstd` bodies are left alone. The switch is never saved on, and
  an edited flow keeps the original and names the rules that changed it.
- **Outbound sends** (Repeater and Intruder-lite) go only through the proxy engine's own
  connector: the same destination policy as a proxied request (this computer, link-local
  addresses and the app's own ports are refused), names resolved and checked once and connected
  to the checked addresses, or the configured upstream proxy. The target is named only in the
  Target field, never in the head or a payload. At most 8 sends are in flight in the engine, a
  Repeater tab has one at a time and a window waits 250 ms between sends, and a response body is
  read up to 64 MiB. Intruder sends are not recorded as flows, and no send goes to a
  third party.
- **Intruder-lite consent.** Every run asks in a dialog that names the target `host:port`, the
  request count and the rate, with "I own this system or have permission to test it"; nothing is
  remembered. A payload file is counted when picked and again at Start, and the core refuses a run
  whose confirmed host isn't exactly the target or whose confirmed count differs from the plan
  (also if the file changed). Limits: 10,000 payloads and requests, 2 requests a second by default
  (at most 10), 1 request at once by default (at most 4), one run per device window and two in the
  app, and a run stops after 20 errors in a row.
- **WebSocket relay.** The proxy answers a valid HTTP/1.1 upgrade itself, resolves and checks the
  server and connects to the checked addresses (also in upstream mode), removes
  `Sec-WebSocket-Extensions`, and refuses WebSockets over HTTP/2. Messages are recorded up to
  10,000 and 16 MiB kept per flow, 64 KiB per message kept; frames and messages are capped at
  16 MiB. They are never held or rewritten.
- **Findings and reports hold no secret values.** A finding names the kind, severity, side and
  where (URL, parameter, header or cookie name, body), never the matched text; at most 32 per flow.
  The Markdown report masks URLs with the HAR redaction rules and quotes no value. Findings are
  read-only and change no traffic.
- **Search, compare and the map are bounded.** `body:`, `header:`, `req:` and `res:` read the first
  1 MiB of a body (gzip and deflate decoded in memory, never written back) on a worker thread, and
  an unreadable body never matches. Compare reads at most 20,000 lines per side; the endpoint map
  keeps 2,000 hosts and 20,000 path templates. All of it is shown as plain text.

### App analysis and Frida (1.2.0)

**APKs are hostile input.** `aemu-apk` reads the zip, the signing block, the binary XML, the
resource table and network security configs itself, with `#![forbid(unsafe_code)]` and
`clippy::indexing_slicing` denied: every offset and count is checked against the bytes left before
anything is allocated, the element tree is built with an explicit stack (no recursion over input),
and the caps under "Bounded buffers" hold. Its zip reader follows Android's own rules (an entry
Android would inflate is inflated, CRC and sizes checked, duplicate names refused, the local header
must match the directory), so the report reads the file Android installs; odd names are counted,
never used as paths. Tests feed seeded random bytes, every truncation of a valid file and random
element trees to the parsers, and none may panic. The report errs toward exposure: when a cap, an
unresolvable reference or a damaged part leaves something unchecked, it says **Incomplete** and
shows the most exposed reading (a value that differs by device configuration shows its most
exposed form; a network security config that can't be read fully counts as trusting user
certificates, allowing cleartext and pinning nothing). APKs from a device are pulled (paths from
`pm path` must lie under the known app and system folders) into `<data>/tmp/apk-<random>/` (0700),
parsed on a worker and removed afterwards, also after a time-out; leftovers are swept at the next
start. Everything shown is plain text with control and direction characters made visible; a copied
name is the made-plain form.

**Frida downloads.** Frida is offered only from the Frida tab, after the user has read and accepted
its license (wxWindows Library Licence 3.1, shown in full). The version, each file's size and its
SHA-256 are pinned in code (`aemu-sdk` `frida.rs`; Frida publishes no checksums or signatures, so
the digests were copied from GitHub's release metadata when the version was pinned). The download
is HTTPS only, from the pinned release folder, with redirects only to GitHub's two asset hosts
(plain HTTPS, no port or user info, at most 5); the SHA-256 of the `.xz` is checked before it is
unpacked, the output name is fixed by the app, the decoder's memory and output are capped, and the
result must be a 64-bit little-endian ELF executable for the device's CPU (AArch64 or x86-64)
before it reaches the SDK folder. A Frida package path can come only from the app's own Frida
source, compared without regard to case. Nothing from Frida is bundled.

**Root processes on the device.** Research devices only. The binaries go to
`/data/local/tmp/aemu-frida/<version>/` as `aemu-fs` (frida-server) and `aemu-fi` (frida-inject),
names apps don't commonly look for. Before every use a fixed script refuses links, makes the
folders root's own with mode 0700 and checks owner and mode with `stat`; after a push the file's
SHA-256 on the device must match the host's (pushed once more, then refused). Every value reaches
the device scripts as an argument after a placeholder `$0`, never inside the script text. Each run
of our scripts pushes its script to `run/<id>.js`, makes it root's own with mode 0600 and checks it
(`run_secure.sh`) before `frida-inject` reads it, and removes it when the run ends (`run_unlink.sh`
when the run's pid file names another process; the pid file then stays for the next clean-up).
Residual risk: `/data/local/tmp` itself belongs to the shell user, who could rename our root-owned
folder and put one of their own in its place between our check and a later script's use; the
scripts check for links at use time, not ownership again. Only the device's shell user (adb shell)
can do this, not apps. Every Frida process ends with its device: the server's switch, **Stop** on a
run, closing the window, stopping, restarting or losing the device and quitting the app each kill
the device-side pid (`kill`, then `kill -9` after 3 seconds; at quit bounded to 3 seconds per
device), and a start that a window close overtakes stops its own server. After a crash of the app,
the next start of a Research device with Frida installed reads the stale pid files and stops our
server and runs. Nothing restarts by itself. **Unpin and restart** and **Start the app** force-stop
the app first; both are explicit clicks.

**The server token.** Every app on the device can reach its 127.0.0.1, so a server without a token
would let any app inject code as root. The server always runs with `--token` (32 hex digits from
the OS's cryptographic generator, new for every start) on a random port of the device's
127.0.0.1, and the app forwards nothing to the computer. The token goes to the device on adb's
standard input, never on the computer's adb command line; on the device it is on frida-server's own
command line (it takes it nowhere else), which root and the shell user can read but apps can't
(`/proc` is mounted `hidepid` for apps). It is held in a redacting, zeroizing type and is never
shown on screen, in an event's `Debug` output or in a log (a test searches every event and the
captured log for it). It leaves the app only through **Use with my tools…**: after a confirmation
("Anyone with this token and access to this device can control every app on it.") the `adb
forward` command and the token are copied to the clipboard. From there any program of the user's
can read them, as with any clipboard text.

**What injected scripts may send.** The scripts are the app's own (`aemu-frida/js/`), packed into
Frida's bundle format by our code with the vendored, unmodified `frida-java-bridge` 7.1.0 (its files
are checked against a SHA-256 list); nothing is downloaded or `eval`'d, and no script registers
classes. They send names, sizes and shapes, never secret values: Crypto sends algorithms, modes and
lengths, never key, IV or data bytes; Prefs sends keys and the type and length of values; Intents
send the action, component, data scheme and host and the extra keys, never extra values; the
bypass reports which check it bypassed and the host. Other string arguments are cut to 256
characters. Static tests check that `crypto.js` sends only names and lengths and that no script
uses `registerClass`, `eval(` or `Function(`. The traced app still controls what it passes, so an
argument can hold a secret or personal data it chose to put there (a file path, a URL with a
token). Only a JSON `send` object carrying our marker is an event; anything printed to the console
is a log line, even when it looks like an event. Lines are capped and rate-limited, the drops
counted, and everything is shown as plain text.

**Traces in session files.** Traces are saved in a session (`.aemutraffic` format 3, `traces/`)
only when **Include Frida traces** is ticked, and they are saved as recorded: there is no "without
credentials" mode for sessions (only HAR exports have one). Treat a session file with traces as
sensitive, like the flows in it. Opening a session reads its traces as hostile input: entry names
must be `[a-z0-9-]` of at most 64 characters, the caps under "Bounded buffers" hold (an attachment
over a cap is refused, a long or damaged line is skipped and counted), and they are shown read-only
under **From <file>** until the session is closed. Formats 1 and 2 still open; format 4 and later
are refused with the version named. A session without traces is still written as format 2.

**TLS rejections' likely reason.** The reason is a guess from the device's trust status and the
app's manifest, and it never claims a safer reading than Android enforces: it is read from the
merged, most exposed network security config with Android's targetSdk defaults, and an incomplete
report counts as trusting user certificates and pinning nothing. Unpinning changes the app on the
device only while its run lasts.

### Assessment workspaces (1.3.0)

Assets. A workspace is one folder, `<data>/workspaces/<id>/` (0700; files 0600), holding the
manifest (`workspace.json`: device, start snapshot name, certificate identity reference, proxy
settings), `scripts.json` (Match & Replace rules, Intercept settings, Frida plan), `notes.md`, the
public certificate `identity.pem`, `traffic/*.aemutraffic` and `captures/*.pcap`. It can hold
everything a traffic session or a capture can: credentials in recorded requests, session cookies,
personal data in traces and captures, and whatever the user wrote in the notes. Nothing is encrypted
at rest; the protection is the owner-only folder, like `captures/`. Every file is written atomically
under a new owner-only name and never through a link; a link where a folder or file of ours should
be is refused, on read and delete too.

Hostile import. A `.aemuworkspace` file (and a `.aemutraffic` file imported as a workspace) comes
from someone else. It must be a plain file; the zip's central directory is read within a budget
before anything else (at most 128 entries, 1 MiB of directory, 32 GiB in all, 2 GiB per capture).
Entries are matched by their exact names (`workspace.json`, `scripts.json`, `notes.md`,
`identity.pem`, `traffic/t-<stamp>.aemutraffic`, `captures/c-<stamp>.pcap`) and never used as paths;
anything else is skipped and counted. Every read is capped (`take(cap + 1)`); the manifest must be
format 1 (a newer version is refused by number), within 256 KiB and must not look like it holds a
secret. Everything is staged under `<data>/tmp/wsimport-<hex>/`, free disk space is checked before
and while writing, and the result is moved into the store under a new id with `origin: Imported`,
set by us and never read from the file. The names on disk are ours. Traffic parts are checked
lazily: a recording is read through the session loader (version and size limits) when it is opened,
not at import. On any error the staging folder is removed. Names and counts from the file reach the
screen only as plain, cut text without control or bidi characters.

Export. An export holds only the parts the user ticked, under the exact names above. No private key
is in it by construction: a workspace never stores one (it keeps the public certificate and a
fingerprint), and export never reads `keys/`. Rules and an Intercept pause condition that match the
secret rules are left out unless the user ticks the box that says how many there are. Notes are
included only when ticked, and secret-looking notes are named by kind, never quoted. A workspace
whose details look like they hold a secret is refused, with a hint to rename it or fix its rules.
Traffic, traces and captures go out as recorded (they can hold credentials); the dialog always says
so, and that the start snapshot stays with the device. The file is always new (an existing one is
refused).

Reopen is a trust boundary. A workspace can ask the app to change things on this computer and
device: the upstream proxy (where every recorded request goes next, so a workspace from someone else
could point it at their server; the step shows the host and port and says so when it would accept
any server certificate), Match & Replace rules, Intercept settings, the certificate identity,
loading a snapshot, installing the CA and turning the proxy on. The plan shows one check box per
step and nothing runs before the user clicks Open; an imported workspace ticks nothing that changes
state (only the start and the saved traffic). On Open a fresh plan is made from the current facts and
only the ticked steps it still allows run, in order; a failed step makes the later device steps
skip. The identity is matched by the public certificate the workspace keeps, not by a name or
fingerprint in the manifest. Match & Replace, Intercept and Remove HSTS stay off after a reopen.

What never enters a workspace: private keys, the Frida server token, the upstream CA file's path,
Repeater tabs, Intruder plans, and the states of the Match & Replace switch, Intercept and Remove
HSTS. Traffic, traces and captures are written only on an explicit Save; the Workspace tab's notes
autosave a second after the last edit.

### Highlights (1.3.0)

The highlight words are the user's own text, but the texts they run over (device output, network
bodies, APK contents) are hostile, and a regex is code of a kind. User regexes are bounded: the
`regex` crate runs in linear time (no backtracking, no look-around), compile and automaton sizes are
capped, a pattern matches only if it can't match empty text, a word is at most 500 characters and
there are at most 32, and each word is matched in at most 1 MiB of a text with a step limit, a
150 ms limit and 256 marks. Matched text stays in memory: snippets are made plain, shown and copied
redacted unless the window's **Show secret text** is on (never saved), and neither patterns nor
snippets are logged (`Debug` shows lengths only). A word that looks like a secret is never written
to `settings.toml`, and a hand-edited one is dropped at load. Traffic is matched on blocking workers,
not on the proxy path.

### File browser, viewer and editor (1.4.0)

The Files tab can change files on the device (Save, Rename, Delete, New file, New folder, Upload,
Paste) and host files (Download, backups, CSV). Everything the device returns is hostile input.

- **Reads for the viewer** (the start of a file and its pages) open only regular files: the facts
  refuse anything else, and the device scripts check `[ -f ]` again through links before `head` or
  `dd` runs, answering in band (never through adb's exit status), so a pipe, socket or device node
  is never opened, can't hold a read for its time limit, and loses no data another reader waits
  for. A file's modified time is the owner's to set; one past what can be shown reads as unknown
  ("—") instead of failing the facts.

- **Writes to a device file** happen only after a confirm that names the file and the device, and
  only to the file that was opened. The new bytes go to a staging folder
  (`/data/local/tmp/aemu-edit-<hex>/`, or the app's own `cache/` under `run-as`) and are checked by
  SHA-256; then one script checks again that the target is a regular file and not a link, and writes
  into it in place (`cat staging > file`, so owner, mode and SELinux label stay); the file is read back
  and its SHA-256 compared. A mismatch is reported and the edits stay open. Links are refused at
  open and again at write time. Root writes go only through a pinned parent folder (`cd -P`, the
  write to `./name`); when an ancestor is not root-owned or is group or other writable, the write
  runs as that folder's owner instead (`su <uid>`) or is refused, so an app can only redirect a
  write to files it could already write. Shared storage is always written as the shell user. The
  staging folder is removed on every way out and swept before the next save. Only the file bytes
  cross `exec-in` (one quoted command line, at most 4 MiB, every path its own argument after `--`,
  a control character in a path refused). If the file changed on the device since it was opened, the
  confirm says so and offers Overwrite anyway, Reload or Cancel.
- **Backups on the host.** The original is copied before the first write to
  `<data>/backups/files/<device id>/` as an owner-only file (0700 folder, 0600 files; on Windows the
  protected DACL with one entry for the current user, as for keys), named from the time and a safe
  form of the path, with a sidecar of path, size and SHA-256. At most 200 files and 1 GiB per device
  (oldest removed first, with a note), the newest backup of an open file kept. They hold file
  contents, so they are never put in a workspace export, never logged, and removed with the
  device; Settings shows their size and deletes them all. Restore is itself a confirmed write that
  backs up what it replaces. The file path in a backup's name is never trusted: it is rebuilt from
  characters `[A-Za-z0-9._-]`.
- **Paste** (Cut, Copy, Paste on the device) runs one checked script per item: both folders are
  resolved with `cd -P` and must be in the places the Files tab may change, never into the item or
  below it, never into the folder it came from, and both sides must be reached the same way (one
  `DataAccess`). The `/data/media` and `/storage/emulated` views of shared storage are treated as
  the same place. Names are compared **without regard to case** and a duplicate name in one paste is
  refused, so one item can't remove another. **Replace** removes only the names the user confirmed
  in the question; any other existing name is a conflict that removes nothing. There is no undo,
  and the question says so. Cut and Copy also put the paths on the host clipboard as plain text.
- **Auto-run guard on the host.** A file saved by **Download**, **Pull** or **Export APK** whose
  name Windows or macOS acts on by itself (`.scf`, `.url`, `.lnk`, `.library-ms`,
  `.searchConnector-ms`, `.terminal`, `.command`, `desktop.ini` and the rest of the list in
  `untar::host_file_name`) gets `.txt` added, whatever the device called it, as files inside a downloaded
  folder do. A name the user types in a save dialog is kept as typed. Nothing on the host is ever
  overwritten (a free name is picked), and Upload never overwrites a device file (a free
  `name (N).ext` up to 99, a cancel removes only what it created).
- **The tar scanner and decoders are hostile-input parsers.** Search in files reads the folder as a
  `tar` stream from the device and never unpacks it: a 50 GB size header, 100 000 empty files, long
  PAX or GNU names, special files, names with control characters and a stream cut in the middle are
  all bounded or reported (caps on files, bytes read, matches and per file; skipped files read
  through against their own 16 GiB allowance; a stream that doesn't end with the end-of-archive blocks
  is reported as ended early). Regex search uses the `regex` crate (linear time, size limits);
  every tokenizer, decoder, diff and strings scan has a byte budget and a step or match cap, and
  a cap that cuts says so. Decoded data (base64, hex, URL, gzip, zlib) is shown, never run, and
  HTML and SVG show as source. Seeded random-input tests check that none panics. Excerpts and
  contents stay out of logs (`Debug` shows lengths only).
- **Secrets in results.** Secrets findings and any excerpt matching the shared secret rules (now
  including GitHub tokens) are hidden until **Show secret text**, which is per window and never
  saved; Copy and the CSV export are redacted by default. The CSV export uses the database
  export's formula guard. The editor marks every secret (a total cap of 10 000 with a note).

### App-testing toolkit and APK workbench (1.4.0)

- **DEX, instructions, ELF and resource names are hostile input.** `aemu-apk` parses them itself
  (`dex/`, `elf.rs`, the `resources.arsc` type and key pools), under the same rules as the manifest:
  `#![forbid(unsafe_code)]`, `clippy::indexing_slicing` denied, every count and offset checked
  before anything is allocated, MUTF-8 decoded by hand, and no recursion over input. Caps: 128 MiB
  per DEX file, 64 DEX files per APK or `041` container, 1 000 000 strings and 65 536 types,
  protos, fields, methods and class definitions per file, 65 536 instructions shown per method and 64 methods per request; payloads must lie inside their method,
  aligned, and are bounded by the units left; a bad index prints a comment and decoding goes on.
  Libraries: 128 MiB each, 256 libraries, 100 000 symbols, names cut at 1 024 bytes, 50 000 strings,
  little-endian only, and a `PT_DYNAMIC` fallback that walks `DT_GNU_HASH` within the same caps.
  Cross-references stop at 8 000 000 references and 120 seconds and say "Partial: …". Seeded
  random-input, mutation and truncation tests feed every parser, and none may panic.
- **Disassembly crates.** `iced-x86` (MIT) and `yaxpeax-arm` (0BSD) are pure Rust and only decode:
  one function per request, at most 64 KiB and 16 384 instructions, undecodable bytes printed as
  `.byte`. Nothing from an APK is run on this computer, and every text built from it (smali,
  Java-like, disassembly, strings) is shown as plain capped text, never rendered.
- **Workbench sessions.** Each workbench window owns a private folder `<data>/tmp/apk-<hex>/` (0700,
  files 0600) with the pulled APKs or a copy of the chosen file (never read in place). An entry
  opened in hex is inflated once into that folder, at most 1 GiB, with the free disk checked first
  and again while it is written. The folder is removed when the window closes, when the app it came
  from is updated, and at quit; one left by a crash is swept at the next start. At most 4 are open,
  and parsed code kept in memory is capped at 256 MiB per workbench. Entry names are never used as
  paths (the app names its files `e-<index>.bin`), and nothing from a workbench is logged.
- **The launcher.** Commands come only from the cached manifest report (an exported component of
  the right kind; a provider's own authority) plus typed fields checked against their rules (no
  control or invisible characters, lengths and character sets). Every field reaches the device as
  one quoted argument of one command line, so the device's shell never parses typed text. The
  exact command is shown before **Run**. On a Research device it runs as the shell user through
  `su 2000`, behind a check of the uid; if su can't switch, nothing runs (never as root). Output is
  capped at 256 KiB and 20 seconds, shown as plain text and never logged. A launched component is
  the app's own code: what it does with the fields is up to the app.
- **Your own scripts run as root inside an app.** They are kept only in `<data>/scripts/`
  (owner-only, `s-<name>.js`, at most 200 of 256 KiB, written atomically and never through a link;
  import copies a plain local file and never runs it from elsewhere). Nothing is fetched: no URL
  import, no codeshare, templates compiled in. Every run asks "Run “<name>” in <app> as root?" with
  the SHA-256 of the saved text; the command carries that hash and the core reads the file again and
  refuses a mismatch, so an edit after the question never runs. The source is packed by our code as
  a JSON string literal and run by our runner through `Script.evaluate` (strict mode); hook
  templates take their inputs as JSON literals only. Output (`console`, `send` and errors) is capped
  at 200 lines a second and 4 KiB a line, kept in memory (last 2 000 per run), shown as plain text,
  and never logged or saved in a session or workspace; only events carrying the run's own random
  marker are read as events. Research devices only; a script run counts toward the 4 runs per
  device and one per app, and ends with its device, window or the app like every Frida run.
  **Save as text…** writes an owner-only file that replaces a link instead of writing through it.
- **The bypass presets** are our own scripts (`aemu-frida/js/bypass/`), packed like Unpin, Research
  devices only, and run only on a click that restarts the app. They change only what the app sees
  while the run lasts (root checks answer "not rooted", the secure flag is cleared); a script running
  in the app makes them wait rather than replacing it silently.

### Research toolkit (1.5.0)

The numbers follow §8 of the M7 design
(`docs/superpowers/specs/2026-12-21-m7-research-toolkit-design.md`).

#### 8.1 Watched calls

Watched calls show an app's arguments and return values in full, because that is what the user
asked for, and they are often secrets. The rule is that they **leave the screen only through the
user's own Copy of one row**.

- **Device side:** the watch script sends only events stamped with the run's random nonce; the
  `frida-inject` output is read from a pipe and never written to a file. A value is cut in the
  script (text 4 KiB, `byte[]` 1 KiB as hex, other arrays 16 elements), and objects show as
  `ClassName@hash` unless the user ticks "Use toString() on other objects", which runs the app's
  code. An `Intent`'s extras are listed by key only, and an app's own classes are never unparcelled
  without that tick.
- **Host side:** the values live in a per-device store in memory (5 000 calls per run, 16 KiB each,
  64 MiB per device), in a type with no serialisation and a `Debug` that shows lengths only. They
  are dropped when the run leaves the list, the window closes, the device stops or the app quits,
  and never reach the log, `ui_state`, traces, `.aemutraffic`, workspaces or the AI connection; a
  source-scan test enforces that. There is no Save, Export or Copy all. Panic messages never format
  a value. Each watch asks first, naming the count and the app.

#### 8.2 Memory search

A root action inside another process: a question every run naming the process and its pid,
Research devices only, app processes only (uid 10000 or more), and run in exactly the process the
user confirmed (its pid and app checked again on the device). No regex runs on the device: text
and hex use Frida's `Memory.scanSync`, and a page that can't be read ends that range, not the app.
Ranges over 512 MiB, 4 GiB in all, 1 000 hits and 60 s are the limits; what they skip is said as
"Partial: …". Hits follow 8.1's rules: memory only, never in a file or the AI connection, and those
that look like secrets stay hidden until "Show secret text".

The Keystore view and loaded-code dumps follow the same run rules: a question each run, Research
devices only, memory-only results. The Keystore view never reads key material, and watching key
use records the operation and alias, never data, IVs or output. Loaded DEX files are copied only
from the app's own folders, `/data/app/` or `/data/local/tmp/`, as owner-only files removed with the
run's list, the window, the device's stop and quit; the device's copies are removed with the run and
at the next device start.

#### 8.3 The smali assembler and DEX writer

Both the original APK and the smali text (possibly pasted from anywhere) are hostile input. The
lexer, parser, assembler, DEX IR reader and writer in `aemu-apk` are bounded (4 MiB of smali, lines
of 64 KiB, 200 errors; a DEX of at most 128 MiB in and 512 MiB out), use no recursion on input
depth, deny `clippy::indexing_slicing` and forbid `unsafe`, and return errors, never panics; seeded
random, mutation and truncation tests feed each of them. The writer writes only the IR it built,
sizes are computed before allocation, and the output is checked by reading it back (the model, the
checksum and the signature) before it gets its final name. DEX files the writer can't carry over
correctly (`hiddenapi_class_data`, `041` containers, a merge that would move an unchanged
`const-string` past index 65 535 or a table past 65 535) are refused. Writes go to a `.tmp` file in
the owner-only `patched/` folder and are then renamed.

#### 8.4 The signer and its key

Our own APK Signature Scheme v2 and v3 signer and verifier over aws-lc-rs (no Java, no apksigner).
The RSA 3072 key is made only after a confirm, stored only in the owner-only key folder, read into a
zeroizing buffer for each signing and dropped after; it is never in settings, logs, workspaces,
exports or the AI connection, and rcgen never holds it (the self-signed certificate is made through
a signer over aws-lc-rs). The certificate is public and may be exported. Our verifier checks every
patched APK before it exists under its final name, and a wrong signature is also caught by the
device's verifier. A patched APK is installed only after a confirm that says the installed app and
its data are removed first; it never replaces a newer version without the explicit tick, and the
install is refused when the device's state changed since the confirm.

#### 8.5 The AI connection (MCP)

1. **Another local user or process:** loopback only, a bearer token of 32 random bytes compared in
   constant time (401 otherwise).
2. **A web page through DNS rebinding:** any `Origin` header gets 403, the `Host` must be
   `127.0.0.1:<port>` or `localhost:<port>`, and no CORS header is ever sent.
3. **Data theft by a compromised assistant:** read-only tools; a source-scan test keeps commands and
   the memory-only stores out of the tools' file. Every text field goes through the secret rules
   with no way to show secrets; bodies are shown only as parsed JSON or a strict form with
   secret-named fields masked, otherwise only as their size when they could name a secret; secret
   names are masked in URLs and headers; private keys are never shown. Watched-call values, memory
   hits, script output, keystore data, lab flags and hashes, workspace notes, secret-looking
   Highlight words, keys and tokens are never returned. Each answer is capped at 256 KiB.
4. **Prompt injection through device text:** the app can't stop an assistant from obeying text it
   reads. Nothing a tool does can act on a device or the app, and each tool's description says its
   output is untrusted.
5. **Resource exhaustion:** 64 KiB bodies, 16 KiB headers, 8 sessions idle-closed after 30 minutes,
   10 requests a second and 4 at once per session (429), and 10 s per call. The listener runs on its
   own task, so a flood can't starve the app's command loop.
6. **Token leakage:** an owner-only file, never shown, copied only after a confirm, never logged;
   the log records only on/off and refusals by class. The connection is off at every start and
   never turned on by itself.

#### 8.6 Other new inputs

GPX and KML routes (8 MiB, no DOCTYPE or entities), `uiautomator` XML, `dumpsys window` text (a
window list an app's title could have altered is not trusted), `pm get-app-links` output, `content`
output, `mapping.txt`, `.aemulab` packs (a pack with a plain `flag` key is refused; flags are stored
only as salted hashes), the Hermes header, pulled DEX dumps, Frida event payloads, TLS ClientHellos
and HTTP request heads on the transparent listeners, and `iptables` counters are all untrusted. Each
has stated caps, a bounded parser with seeded mutation tests, and plain-text display. Commands built
from user input (content provider probes, the activity sweep, the UI dump) reach the device as
quoted arguments through the launcher's checks, and run as the shell user on Research devices,
never as root. Provider authorities are limited to letters, digits, `.`, `_` and `-`, because the
device decodes `%` escapes.

#### 8.7 The per-app redirect

- **Rules that outlive their purpose** would send an app's traffic to a closed port or a later
  listener. Every way out removes them (switch off, the app's stop, proxy off, device stop, window
  close, quit), each removal is checked with `-C`, the device-start sweep removes leftovers, and the
  rules match one uid only.
- **Script injection:** the uid and ports are numbers checked before they reach a fixed script as
  arguments; no text from the device or the user is put in it.
- **Hostile ClientHello or request head:** bounded parsers (16 KiB and 64 KiB) with seeded mutation
  tests; a parse failure closes that one connection.
- **The transparent listeners** bind 127.0.0.1 only, one pair per redirected uid, and accept only
  connections the emulator process owns (the same ownership check as the normal listener); the
  internal hop to the normal listener is ours and never counted as an accept.
- **Scope:** only TCP ports 80 and 443 of one uid of user 0; IPv6 to those ports is refused so
  nothing slips past on IPv6; other ports pass through and are counted, never silently captured.
  The proxy resolves the host name the app sent (the original IP isn't known), under the same
  destination policy as every proxied request.

### What the app changes inside a device

Research devices only (Play Store devices have no root and are never changed this way):

- **The CA as a system CA.** The install script copies the system CA folder into a new `tmpfs`
  with the identity's certificate added (SELinux context kept), mounts it over
  `/system/etc/security/cacerts`, and on Android 14 and later also bind-mounts it (recursively from
  Android 15) over the APEX `com.android.conscrypt` cacerts folder in the shell's, the zygote
  processes' and their children's (the running apps') mount namespaces (`nsenter`). Each step is
  named when it fails, and a failure before the new `tmpfs` is complete unmounts it again. Nothing is written to the system image: all of it **vanishes on a cold boot**, but a
  quick boot or a snapshot load restores the RAM state of the run it was saved in, mounts
  included, so the app checks every device after each start and snapshot load. It is put back
  after boot **only** on a device whose `aemu.toml` holds `ca_installed = true`, which only
  Install certificate, Re-apply or turning the proxy on sets (an identity change while the proxy
  is on doesn't), and which **Stop trusting on this device** and revoking the identity clear. A
  device without that record keeps none of our certificates: any the check finds, its own
  identity's included, are removed. A Play Store device gets a user CA only through the user's own steps in Android's
  settings.
- **The CA as a user CA (Research devices, for Chrome).** Chrome checks certificates against its
  own root store and ignores the system store, but honours CAs the user added, so the same
  certificate is also written to `/data/misc/user/0/cacerts-added/<subject_hash_old>.<n>` (PEM,
  `system:system` 0644, folder 0755, labelled with `restorecon`), and Android shows its "Network
  may be monitored" notice. Unlike the `tmpfs` this copy is in `/data` and **persists across cold
  boots** (it is part of the device's data, so snapshots keep it). The script enters
  `/data/misc/user/0` and `cacerts-added` with `cd -P` and checks each with `pwd -P`, so nothing is
  written or removed through a link; it copies the hash-checked staged certificate to a temporary
  name in the same folder, checks it, moves it into place and checks the result is a regular file
  with those bytes. It never replaces or removes a file it didn't write: a file is ours only when
  its name has the subject hash of one of the app's identities and its SHA-256 is that identity's
  certificate; a CA the user added under the same name is left alone (ours then takes the next
  free suffix). It is removed by **Stop trusting on this device**, by revoking or rotating the
  identity (the old certificate) and by choosing another identity for a running device, and at
  every check after a device starts (start, attach, snapshot load) on a device without the
  `ca_installed` record. A device that was stopped while its identity was revoked or rotated has
  the copy removed at its next start, as long as the identity is still listed (revoked or
  rotated); after **Remove** of that identity the app no longer knows its certificate, so a copy
  left on a stopped device stays until it is removed in Android's settings (Encryption &
  credentials → User credentials); its private key was already deleted by the revoke or rotate.
  Chrome is force-stopped after the copy was added or removed, so it reads the store again.
- **iptables chains.** `AEMU_HOST` (host isolation, see above) and `AEMU_QUIC` (rejects outgoing UDP
  443 while the proxy is on and Block QUIC is set), both for IPv4 and IPv6, hooked into `OUTPUT`;
  rules are checked before they are added, so nothing stacks. They live in the kernel only and go
  on reboot; `AEMU_QUIC` is removed when the proxy goes off.
- **The per-app redirect** (1.5.0, only after the user's confirm for one app): `AEMU_REDIR` in the
  nat table (hooked into nat `OUTPUT`) sends that app's uid's TCP ports 80 and 443 to its own
  listener pair on this computer (`10.0.2.2`), and `AEMU_REDIR6` in the IPv6 filter table rejects
  them on IPv6; `AEMU_HOST` also lets the pair's ports through. Kernel only, removed on every way
  out and swept at every device start (see 8.7).
- **Simulation and power state** (1.5.0, only on the user's action): the emulator's location,
  battery, sensors, posture, phone and network state through its own gRPC and console, Doze
  (`dumpsys deviceidle`) and App Standby (`am set-inactive`). They last until changed, reset or the
  device's next cold boot.
- **Short-lived files** (1.5.0): the UI dump file under `/data/local/tmp` (removed in the same
  command, a leftover at the next sweep) and loaded-code copies in Frida's run folder (removed with
  the run and at the next device start).
- **Patched apps** (1.5.0, only after the install confirm): `pm uninstall` of the installed app,
  which removes its data, then `adb install` of the patched build.
- **Android's global proxy.** `http_proxy` is set to `10.0.2.2:<port>` while the proxy is on and
  cleared (`:0`, then deleted with the `global_http_proxy_*` keys) when it goes off; a value the
  app didn't set is left alone.
- **Chrome's command line** (the Chrome graphics fix, on by default, per device): the line
  `_ --disable-features=Vulkan` in `/data/local/tmp/chrome-command-line`, written as the shell user
  (never as root, so no other shell process can turn a root write elsewhere through a link), and
  in `/data/local/chrome-command-line`, written as root through a `mktemp` file next to it that is
  checked, filled and moved into place only while the name is still free. Nothing is ever written,
  changed or removed through a link; a file that holds anything else is left alone; turning the
  fix off removes a file only when it holds exactly that line. Chrome is never stopped. These
  files survive a reboot (they are in `/data`), and are made to match the setting after every
  boot.
- **Chrome's learned HSTS list**, only when the user asks (**Forget HSTS in Chrome…**, after a
  confirmation): Chrome is force-stopped, then `TransportSecurity` and `TransportSecurity-journal`
  in `/data/data/com.android.chrome/app_chrome/Default` are removed as root. The path is fixed; only
  it and a random marker reach the script. The script changes into that folder and goes on only
  when its real path is exactly that path, then removes the two files by relative name: when any
  part of the way is a link (Chrome's own user owns the folders) nothing is removed, and nothing
  is removed through a link.
- **Files you edit, create, paste or upload** (1.4.0, only on the user's action, after the confirms described in File browser, viewer and editor above): the opened file in place, a staging folder under `/data/local/tmp/aemu-edit-*` (or the app's `cache/`) removed afterwards, and new or moved items in the places the Files tab may change. Nothing is written through a link.
- **Frida's files and processes** (1.2.0, only after the user downloads Frida and uses it on that
  device): `/data/local/tmp/aemu-frida/` (root-owned, 0700) with the binaries, the server's working
  folder `srv/` and `run/` (pid files and each run's script, 0600, removed when the run ends). The
  binaries stay in the device's data (they survive reboots and snapshots keep them) until the
  device is deleted or wiped; the server and runs never outlive the device's run (see App analysis
  and Frida above).

### Network path and captures

The emulator offers two network paths for Wi-Fi: its own QEMU user network (slirp), where
`10.0.2.2` is this computer's loopback and where `-tcpdump` and the console's `network capture`
see the packets, and, from emulator 36.5, a separate network simulator (netsim) that neither
capture sees. Research devices, and every start with capture, launch with `-feature
-WiFiPacketStream` so Wi-Fi stays on slirp: the host-isolation rules and captures then cover the
same path the proxy uses, at the cost of Wi-Fi Direct and nearby discovery between emulators. Play
Store devices started normally keep netsim, so **Record** is off there. Pcap files are written by
the emulator into a private temporary folder without spaces, or, on emulators that take only a
bare file name (recognised by the console's error text), into the device's own `console_out/`
folder made owner-only first; the file is then moved into `captures/` (0600). Only regular `.pcap`
files directly inside `captures/` are listed, summarised or deleted.

### Residue in memory

egui keeps laid-out text (galleys) and widget state in its own caches. Text shown on screen
(traffic, bodies, device output, the masked password fields) can stay in those caches and in freed
memory until it is overwritten; the app doesn't wipe them. Only the secret types (keys, passwords)
are wiped on drop.

### Top risks

- Untrusted device or download data handled as trusted: validate it where it comes in.
- Other local users reaching the loopback services (adb, emulator gRPC, proxy listeners) on a
  shared computer. The emulator's gRPC always needs a token; adb and the proxy have none.
- A CA private key leaving its file (a PKCS#12 export, a backup of the data folder, or any program
  running as the user).
- Frida's server on a device: root code injection for whoever has the token and reaches the
  device's loopback; the token stays off screen and out of logs, and the server runs only while the
  user keeps it on.
- A user's own Frida script runs as root inside the app it targets: only after a question bound to
  the SHA-256 of the saved text, on Research devices, and never from anywhere but the owner-only
  store.
- The AI connection (1.5.0): while it is on, anyone with its token can read the devices, apps,
  traffic and code it exposes, and an assistant may pass what it reads to its provider. It is
  read-only, off at every start, redacted by names and patterns (a secret with an ordinary name in
  an unusual form can still get through), and the token never leaves the app except by the
  confirmed copy.
- Watched calls (1.5.0) show secrets on screen on purpose; they are memory only, but a screen
  recording, screenshot or the user's own Copy takes them wherever it goes.
- The APK signing key (1.5.0): whoever copies it can sign updates for the user's patched apps.
