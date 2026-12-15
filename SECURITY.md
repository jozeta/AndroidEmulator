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

### Untrusted input

- Device output: logs, shell output, adb command output, file names and package lists.
- APKs and other files the user installs or opens.
- Google's repository XML.
- Downloads from Google's host.

Streamed output (Logcat, shell) is flow-controlled: above 20,000 lines waiting for the window, new lines are dropped and counted.
Device strings (process names, file names, link targets, log text, error details) are made plain when they arrive: control characters become visible symbols, and invisible direction marks, zero-width characters, soft hyphens, tag characters and the Unicode line and paragraph separators are dropped. Folder listings are requested with `ls -lab`, which escapes line breaks in names.
All of it is shown as plain text, size-limited, never rendered as HTML or run on the computer.
Downloads are checksum-verified before they are unpacked, and zip paths are checked for traversal.
Folder pulls from a device land in a private temporary folder first. Every pull and export is size-watched while it runs and stopped past 2 GiB or when less than 1 GiB of disk is free. A folder comes as a tar stream (`exec-out tar`, capped at 2 GiB) that the app
extracts with its own code, never with `tar`'s `unpack` or Google's `adb pull`: only regular files and
folders are written, every path part must be a plain name (no `..`, `.`, empty, `/`, `\`, `:`, NUL or
control characters; Windows device names are mapped), links and special files are skipped and counted,
at most 2 GiB and 100,000 entries are extracted, and files are 0600 and folders 0700. Single files and APKs are read as one capped stream (`exec-out sh -c 'cat -- "$0" && printf %s "$1"'`) into a private temporary folder, must end with a per-call random marker (exec-out has no exit status, so an error message from a failed `cat` would otherwise be saved as the file; remote paths must start with `/`), and are moved into place under a name made safe by the app, so Google's `adb pull`, which would create whatever tree of names the device describes, is not used for device data anywhere. The folder's tar is requested as `tar -cf - -C <parent> -- ./<name>` (the name can't be read as an option, and tar's errors go to `/dev/null`, not into the stream); GNU long-name and PAX headers are limited to 64 KiB and PAX size or sparse records are refused; each file needs its size on top of the 1 GiB free-space floor (looked at again every 64 MiB), free space that can't be read stops the copy, and an archive that ends early (also at an entry boundary: the end marker is checked) keeps what was extracted and says so. A stream with no entry at all is an error, not an empty folder. An entry below a name that is already a file is skipped. The emulator is never started without the private adb server.

The Shell tab is a terminal, so its output is parsed as terminal escape sequences, and the parser is where the device meets the app. The screen is kept by the `vt100` crate and the device can cause only what the app allows: output sequences that would write to the clipboard (OSC 52), set a window title or icon (OSC 0, 1, 2), start a hyperlink (OSC 8; only the visible text is drawn), report a working directory (OSC 7), draw graphics (DCS, sixel, kitty) or ask the window to resize (`CSI 8 ; r ; c t`) are ignored, and mouse reporting is not offered. The only answers sent back to the device are the cursor position (`CSI 6 n`), the status (`CSI 5 n`) and the primary device attributes (`CSI c`), made of fixed text and numbers from the app's own screen, never of anything the device chose, at most 256 bytes per parse and 1 KiB per second over time; every other query gets no answer. A string the device opens and never ends (OSC, DCS, APC) can't grow the parser's memory: `vt100` is built without its `std` feature, so the parser keeps a fixed-size buffer for it (a test feeds 50 MB into one string and checks that memory stays flat). Drawn text never holds a control or invisible character (they become visible symbols), and copied text is made plain the same way (control, direction, zero-width, soft-hyphen and tag characters are dropped, so the clipboard can't carry them; variation selectors stay, as they can't hide text); the grid is at most 500 x 200 and 5000 lines of scrollback, at most 256 KiB of output is parsed per frame, at most 2 MiB waits to be parsed and at most 4 MiB between the core and the window (the excess is dropped and counted, and a CAN and a colour reset keep a cut sequence from lingering). What you type is sent only to the `adb shell -t -t` child as bytes: typed and pasted text has its control characters (ESC included) removed, so pasted text can't end a bracketed paste early, and a single write is at most 64 KiB. The adb client runs under a local pseudo-terminal with the same argument and environment limits as every adb call (private server port, routing variables cleared, `TERM=xterm-256color`, `-e none` so adb's own `~.` escape is off). A shell that stops reading input has what is typed dropped (the tab says so) and is ended if it stays stuck for 10 seconds; when a session ends, its adb client gets a hangup and then a kill after 2 seconds, so a client that ignores the hangup can't linger. Output is tagged with the session it came from, so a closed session's last bytes never reach its replacement. A shell the device has made hostile is still a shell the user chose to open: root on Research devices.

The adb tab runs commands the user types, so its limits are part of the model. The line is split by our own parser into arguments and run as `adb -P <private port> -s <this device> <arguments>`: never through a shell of the computer, with the adb routing variables cleared as for every adb call. It cannot leave this device or the private server: adb's global options, server and other-device commands (`kill-server`, `connect`, `pair`, `wait-for-*`, `host-*`, `usb`, `tcpip`), and the commands that read or write arbitrary host files (`backup`, `restore`, `sideload`, `keygen`, `emu`) and create device-named files (`pull`, `sync`) are refused before adb starts, as are an interactive `shell` and a streaming `logcat`. Forwards bind only `tcp:<port>` or `localabstract:` on 127.0.0.1. What it can do is what adb can do to this device: install and push files, run any command in `adb shell` (as root on Research devices), forward ports, `reverse` a device port to a loopback port on the computer (so apps on the device can reach that service), reboot it, and read its bug report. Files from the device land only in the exports folder as private files (0600) the app names itself; a typed bugreport destination is only checked (refused when it points outside the exports folder), and relative local paths cannot use `..`. Installs and pushes may read any absolute path the user types. One command runs at a time, output is lossy UTF-8, plain text and flow-controlled like the shell's, and a command is killed after 10 minutes or on Stop. `pull` is refused here for the same reason (use the Files tab, which checks every name). `bugreport` is not run through adb's own command (which names its output file after what the device reports): the app streams `bugreportz -s` through the same capped exec-out path into a new private `bugreport-<time>.zip` and checks it is a zip, so no name comes from the device; an image without `-s` gets a message, never the other way. Not limited: a forward stays open for any program on this computer while it exists, the output of a command isn't size-capped beyond the 10-minute limit (pull is refused; a bug report is capped at 2 GiB like the other exports), and Windows UNC paths typed into `install` or `push` are the user's own action. The host end of `reverse` is a `tcp:` port only, and `ANDROID_ADB_SERVER_ADDRESS`, `ADB_TRACE` and `ADB_VENDOR_KEYS` are cleared like the other adb variables.

Log process events (`logevents.rs`): logd sets each line's pid from the writer, so the pid is trusted and the tag and message are not. Process start, death and ANR markers count only from the pid of `system_server`, which must come from `pidof system_server` run on the device, never from log lines; other markers are shown dimmed and change no state. A native crash group learns its dumper only from a `crash_dump*` line from another pid that names the crashing pid (and, when known, whose process is `crash_dump*`); `tombstoned` lines join only when they name the crashing pid. Up to 4 crash or ANR groups are open at once (one per pid, each with its own limits), so a forged crash line from another pid cannot cut a real group short; a fifth group closes the oldest. Residual risk: an app that forges a `crash_dump*` tag, process name and message together can only cause cosmetic mis-grouping of at most 200 lines.

Databases (Files, **Open as database**): a SQLite file from the device is hostile input. It is never opened where it is on the device or through `adb pull`. One device script per file checks that it is a regular file and reads it in the same run (the `-wal`'s script also refuses a link; the device's `-shm` is never read), with a marker-checked `cat` stream like a pull's (through `run-as` inside a debuggable app's data on Play Store devices), into a new folder `<app data>/tmp/db-<random>/` (0700, files 0600) under the file's own name made safe. Both together are capped at 256 MiB (a bigger copy is refused and removed), a read that gets no data for 30 seconds is given up and removed, an error message is never kept as the file, and a `-wal` that is a link or not a regular file is left out (the notice says so). Under `run-as` the inspected app owns its data, so it can influence what is copied (swap the file, grow it, link it elsewhere within what it may read); the host-side caps and the `aemu-sqlite` hardening below hold whatever arrives. SQLite opens only that copy, read-only, through `aemu-sqlite` on a worker thread (authorizer, time limit, layered limits, row and cell caps, no extensions, no `ATTACH`, plain-text names and cells), so the UI never waits for it; CSV export adds a leading `'` to text that starts like a formula (`=`, `+`, `-`, `@`, tab, carriage return) and quotes any field with a quote, comma, semicolon, tab or line break, so a spreadsheet that splits on `;` or tabs can't start a formula cell inside one; the size is measured when a result arrives and the CSV is built only on a click. The copy is deleted when the database is closed, when the device window closes, when the device stops, and folders older than a day are swept at the next start; a copy finished after its copy was cancelled is deleted at once. On Windows the folder relies on the user profile's permissions.

### Trust boundaries

- Device and app: whatever runs inside the emulated device can produce any output, so the app
  never trusts it.
- Google's host and app: only Google's SDK host is contacted; its files are verified before use.

The private adb server listens on 127.0.0.1 only, on a free port picked at every start (a port that already answers is never used, so another local user can't pass off a server of their own as ours, apart from a race between checking the port and adb binding it), but on a shared computer other local users can connect to it, the same as with the standard adb server on port 5037.

### Top risks

- Untrusted device or download data handled as trusted: validate it where it comes in.
- Other local users reaching the loopback services (adb, emulator gRPC) on a shared computer. The
  emulator's gRPC always needs a token.
