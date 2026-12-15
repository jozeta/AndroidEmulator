# Changelog

All notable changes to AndroidEmulator are listed here, newest first.

## Unreleased

- Logcat query bar: one field replaces the App, Tag and Text fields (`tag:Foo -message:noise level:warn age:5m is:crash`, regular expressions, `package:mine` for the app context), with inline hints for bad tokens, saved queries (a Saved menu, stored in `settings.toml`, which is now readable only by you) and a Syntax help. Process starts and ends that `system_server` logged show as marker rows, crashes and ANRs are grouped with a coloured bar, a badge and dimmed stack lines, and Previous/Next crash jump between them. The app asks the device for the `system_server` process id when the log starts; process and ANR lines from other processes are dimmed and ignored. The app context now also scopes Logcat (its processes are followed by pid) and is cleared when a snapshot is loaded; the app picker ignores names that are not package names; the Files error for an app's data folder on a Play Store device says the app must be debuggable. Settings saved from the dialog keep the saved queries and the panel width.
- Logcat secrets, buffers and copy: lines that match the secret rules get the matched part highlighted (the hover names the rule, never the text), a badge beside Save counts them and shows only them on click (`is:secret`), a Buffers menu switches between main, system, crash and events (the stream restarts from the newest line with a "buffers changed" marker; `logcat -b` takes names from a fixed list: main, system, crash, events, radio, kernel, all), and rows can be selected (click, Shift-click, arrow keys) and copied as plain text (at most 5000 lines).
- Logcat and settings fixes: writes to `settings.toml` are serialised (saving queries quickly in a row no longer fails or loses one) and the file is owner-only from the moment it is created; the query is applied after a short pause in typing (problems are shown at once); a query with problems can't be saved and the name stays in the field until the app confirms the save; the selection is cleared when the query changes or the log is cleared.
- App context: choose Use as app context in an app's menu in the Apps tab to scope the other tabs to it. A chip next to the tabs shows the app and clears it, and the Files tab gets quick links to the app's data and storage folders. The context is per device window and ends when the device stops.
- Local secret detection rules (JWT, bearer tokens, password and key assignments, AWS and Google keys, private key blocks, email addresses) for the researcher tools. Matches are reported as ranges, never as text, and the rules also run on the device as `grep -E`. New runtime dependency: `regex` (MIT or Apache-2.0).

## 0.2.0 (2026-12-15), milestone M2: developer tools

Developer tools:

- Developer tools panel, opened right of the toolbar with the Developer tools button (⌘D / Ctrl+D); the window grows to the right for it while the phone and the toolbar stay exactly where they are and keep their size. On macOS the system animates the window's width itself; elsewhere the window gets its final size once and the panel's contents slide in (and, closing, out) over about 0.18 s; the window is never resized every frame. If the system doesn't follow the window's new width, the panel shows in the room there is (never over the screen) after one more request, and nothing animates when the system's reduced-motion setting is on.
- The panel can be made wider or narrower (320 to 1000 points, what fits the monitor) by dragging the window's right edge or the grip on the panel's left edge; the window is resizable in width only while the panel is open, the screen and toolbar never move, the width is remembered for all devices (`panel_width` in `settings.toml`), and closing the panel restores the exact device size. The lists in the Logcat, Shell and adb tabs show their full extent with a background. The keyboard stays with the device while it is open: Tab, Enter and Space never press the panel's buttons, and Escape in a panel text field only leaves the field.
- Apps tab: filter, show system apps, launch, stop and restart apps, and export an app's APK or data to `Downloads/AndroidEmulator`.
- Install APKs by dropping them on a running device's window or with the Install APK button (⌘I / Ctrl+I); results and errors show in the developer panel, as a slim strip over the screen that touches pass through, or in the library if the window is closed.
- Logcat tab: live device log with level, package, tag and text filters, pause and resume, clear, and save of the filtered lines to `Downloads/AndroidEmulator` (a log over 64 MiB is refused before it is built); the newest 20 000 lines are kept. Tags and messages are shown as plain text, like shell output.
- Processes tab: the device's processes, refreshed every 3 seconds while it shows, with sort, filter, Stop app and Kill (confirmed; Research devices only).
- Files tab: browse the device's folders with sizes, Pull to `Downloads/AndroidEmulator`, and Push by button or by dropping files while the tab shows.
- Shell tab: a real terminal on every device. The adb client runs under a pseudo-terminal of our own (`adb shell -t -t -e none`; a PTY on the Mac and Linux, ConPTY on Windows via `portable-pty`), so the device shell gets a PTY and adb forwards every size change: the grid fills the panel and the shell is resized once the size has settled, so `top`, `vi`, `less` and `htop` work, with colours (16, 256 and true colour), bold, underline, inverse, the alternate screen, 5000 lines of scrollback (mouse wheel), mouse selection, ⌘C copy, ⌘V bracketed paste and ⌘K clear. Keys go to the shell as the bytes an xterm sends while the terminal has the keyboard: text, Enter, Backspace, Tab (completion), arrows, Home/End, Page keys, F1-F12, Ctrl+letter (Ctrl-C interrupts, Ctrl-D, Ctrl-Z), and Escape; click the device screen or a toolbar button to leave it, and the app's other ⌘ shortcuts still work. Restart shell and the session-ended state stay. The screen is parsed with `vt100` (MIT): the device can't set the clipboard (OSC 52), titles, links, working directory or the grid size, graphics strings draw nothing, and only the cursor-position, status and device-attributes queries are answered, with numbers from our own state. Output is parsed at most 256 KiB per frame, at most 4 MiB waits between the core and the window (more is dropped and the next update says how many bytes), the grid is at most 500 x 200, and control and invisible characters are shown as plain symbols (copied text is made plain too, and answers to the shell's queries are limited to 1 KiB a second). A string the shell opens and never ends can't grow the parser's memory. A shell that stops reading input has what is typed dropped, with a notice, and ends if it stays stuck; an adb client that ignores the hangup is killed after 2 seconds. Where Ctrl is the command key (Windows and Linux) the terminal has every Ctrl+letter, Ctrl+C copies a selection and otherwise interrupts, and Alt+Backspace deletes a word. A notice never resizes the terminal, and Restart and Clear leave the keyboard in it. On Research devices it is a root shell; on Play Store devices it runs as the shell user, with no root. The header says which, after the app checks `id -u` once the session is open. Other actions that need root are disabled on Play Store devices with the reason.

- adb tab, after Shell: type adb arguments (`devices`, `install app.apk`, `shell dumpsys battery`, `forward tcp:8080 tcp:8080`, `bugreport`) and run them on this device. The line is split with POSIX-like quoting by our own parser and run as arguments (`adb -s <this device> ...`), never through a shell of the computer, against the app's own adb server. Options that would leave this device or server (`-s`, `-t`, `-d`, `-e`, `-P`, `-H`, `-L`, `-a`), server and other-device commands (`kill-server`, `connect`, `pair`, `wait-for-*`, ...), commands that touch other files on the computer (`backup`, `sideload`, `emu`, ...), `pull` and `sync` (use the Files tab, which checks every name), an interactive `shell` and a streaming `logcat` are refused with a one-line reason. Forwards only listen on `tcp:<port>` or `localabstract:` on 127.0.0.1 (`reverse` only `tcp:<port>`). Relative file names start in `Downloads/AndroidEmulator`; `bugreport` is taken by the app itself (`bugreportz -s` streamed into a private `bugreport-<time>.zip` there, checked to be a zip; adb's own `bugreport` never runs, and an old image without `-s` gets a message). Output (stdout and stderr) is plain text, the newest 2000 lines are kept, and the tab shows the exit code. One command at a time, Stop ends it, and a command is stopped after 10 minutes. `root`, `unroot` and `reboot` tell the app that adbd restarted.

Developer panel usability (the fix wave after the first live use):

- Logcat rows are columns (time, level badge, tag, message) with the message getting the rest of the width, sideways scrolling or a Wrap toggle, and the whole line on hover. Clear asks whether to clear the device's log too (`logcat -c`). The App filter matches part of a package name in any case, with a picker of apps seen in the log, and lines of an app that just started wait up to two seconds for its name instead of being hidden. The log is kept when the panel closes and reopens or the stream ends, and goes on from its newest line with a marker (no duplicates); after a snapshot load it reconnects by itself.
- Files: click a folder's name or double-click its row to open it, selection and Enter, breadcrumbs, Back/Forward/Up, quick links, both kinds of device start at `/sdcard`, and the old listing is dimmed and disabled while a folder loads.
- Processes: PPID and state columns, reversible sorting with a stable order, the list doesn't change under the pointer, Stop app asks first, and Kill sends SIGKILL after SIGTERM if the process is still there after two seconds and says what happened.
- Apps: a useful empty state with an Install APK button, a count, a search field that fits narrow panels, and no second refresh while one runs.
- Notices are a slim strip over the bottom of the panel (no layout shift), belong to their tab, errors stay until dismissed and a result never replaces one; saved and pulled files get Show in Finder / Explorer (in `aemu-platform`). Long actions show a spinner and can't be started twice; copies show their bytes so far and can be cancelled.
- Keyboard: clicking the adb tab focuses its input and clicking the Shell tab focuses the terminal; clicking a list row gives the list the keyboard (arrows, Page keys, Home/End, Enter, Escape returns it to the screen, with a focus ring); the app's ⌘ shortcuts work while a text field has focus; after a snapshot load the open tab refreshes by itself.
- Review fixes: lines of an app whose name isn't known yet wait on their own, so other apps' lines are no longer held up behind them (a pid that never gets a name goes through unnamed for 10 seconds; names of ended processes are kept for a minute). Cancelling a folder pull stops the extraction between files and every 64 MiB and removes the temporary folder after it has stopped; cancelling a push removes the partly written file on the device. A log that continues from a time passes the time to the device as one quoted argument, gives up skipping replayed lines after 5 seconds and after a snapshot load, and process names in the log are made plain and shortened. Stopping a process says so only when `kill -0` reports "No such process", other failures are shown as errors. The Apps empty state shows the shortcut for the platform (Ctrl+I on Windows). Show in Finder / Explorer refuses relative paths and passes Explorer a quoted `/select,"<path>"` (paths with commas work).
- The bug report is stopped after 10 minutes like other adb commands. Closing the panel natively on macOS no longer stalls: the window's size limits cover both widths during the animation, which now runs after the window state is unlocked.

Device window and toolbar:

- New toolbar: Library alone at the top, then Install APK and Developer tools; at the bottom Rotate and Screenshot, Record, Snapshots, Android settings and Power. Back, Home and Recents moved to a bar under the screen; the volume buttons are gone from the toolbar (the shortcuts stay). The buttons and gaps get smaller in short (landscape) windows so every button fits.
- Keyboard shortcuts for every button and for volume up/down (⌘ on macOS, Ctrl on Windows), shown in the tooltips; they never reach the device as typing. A Shortcuts link in the library footer, and ⌘/ in any window, opens a window listing them.
- The device window always has the device's size, so no black bars appear; the developer panel widens it (and while it is open the window can be resized in width to change the panel's width).
- Rotate switches between portrait and landscape (never upside down) and Android follows, including the home screen. Android's rotation is pinned only while landscape, so apps choose their own orientation again in portrait. A device already in landscape stays so when the app attaches, loading a snapshot or a device that is still starting gets the right orientation, and if Android can't be turned a notice in the device window says so (in the library while no window is open). Touches and keys are no longer held up while Android turns. Landscape frames turn the window, keeping the phone's on-screen size (shrinking only if it wouldn't fit the monitor), and portrait frames restore it exactly.
- Two-finger trackpad scrolling and the mouse wheel scroll the device; touch input is smoother and faster.
- Power turns the screen off and the app shows it: the window says "Screen off" (a click wakes it) and the library card shows "Running · Screen off".
- Closing the library while a device window is open hides it instead of quitting; Library (⌘L) shows it again, and it returns when the last device window closes.

Library and settings:

- "Use with my tools" shows the copied line in a popup under the link, with a Copy again button.
- Removed the Medium Phone profile (Pixel 9 covers it); existing devices keep working.
- Device cards always show their disk use; the "Show/Hide disk use" menu item is gone.
- Faster development builds.

Fixes:

- Pulling a file no longer saves the device's error text (a failed `cat`, a folder) as the file: the read must end with a per-call marker. A folder that can't be read (empty stream) or an archive cut at an entry boundary is reported, not published as saved or complete.
- The nav bar swipe starts only when the pointer moves up into the screen, not on sideways jitter.
- A device window's picture could freeze for good (often right after Rotate) while the device kept running.
- Landscape showed apps upside down.
- Turning back and forth no longer shrinks the window.
- Stopping a recording while its device stops no longer reports a lost recording.
- The emulator console token is only sent after checking that the device's emulator is still running on that port.
- After a snapshot is loaded, a Research device is made root again before the next tool runs (the snapshot's adb daemon isn't root), and a running Logcat stream or shell shows that it ended; one that was still opening when the snapshot loaded is refused with "The device was reset" instead of opening without root.
- Errors about one device (Rotate, touch and key input, its screen) show in that device's window instead of the library, which may be hidden. A tab's own failure (its list, log or shell) no longer shows up in the library after its window closed.
- Saving never falls back to a folder under the working directory when the Downloads or Pictures folder can't be found; it says so instead. Temporary pull folders left by an app killed during a pull are removed at the next start.

Security (a hostile app on the device can't harm the computer through the tools):

- Exported APK and app data files are named from the package name made a safe file name, so a package such as `com1.evil` can't name a Windows device.
- Everything the device tells the app (process names and users, file names and link targets, log tags and messages, error details) is made plain text when it arrives: control characters become visible symbols and invisible text-direction characters are dropped. Folder listings use `ls -lab`, so a file name holding a line break can't fake an extra entry; file names keep their raw form for Open, Pull and Push and are made plain only for drawing; names that `ls` escaped can be seen but not opened or pulled.
- The private adb server runs on a free loopback port picked each time the app starts it (setting `adb_port`, default automatic); a port that already answers is never used, so another local user can't stand in for the server. "Use with my tools" shows the port in use.
- A flood of Logcat output can't pile up without limit between the core and the window: above 20,000 lines waiting, new lines are dropped and the next update starts with a line saying how many (the terminal counts 4 MiB of bytes the same way).
- Pulling a folder no longer trusts the file names adb brings: the folder is fetched as a tar stream and extracted by the app, which writes only regular files and folders under plain names, skips links and special files (and says how many), and stops past 2 GiB or 100,000 items.
- Pulls (files, folders, APKs) and app data exports stop when they would write more than 2 GiB or leave less than 1 GiB free on the computer, so a device offering a huge file can't fill the disk.
- No part of the app uses `adb pull` for device data any more: single files and APKs are read as one capped `cat` stream, folders as a tar stream, so the device can't choose names. A file named like a `tar` option can't change the folder copy's command, name headers in the tar (GNU long names, PAX) are limited to 64 KiB and checked like every other name, and each file needs room for itself on top of the 1 GiB floor (checked again every 64 MiB). A folder copy that ends early keeps what arrived. Free space that can't be read stops a transfer instead of letting it go on.
- The emulator is never launched without the app's own adb server (it would look for the normal one on port 5037); the window says why. A stored `adb_port` of 5137 (the old default) is read as automatic.
- Windows: the superscript digits COM¹ COM² COM³ and LPT¹ LPT² LPT³ count as device names; an entry under a name that is already a file is skipped instead of stopping the copy. File names with leading spaces keep them, and a link whose name can't be separated from its target can't be opened or pulled.
- adb tab: `pull` and `sync` are refused (use the Files tab); the host end of `reverse` is a `tcp:` port only; `ANDROID_ADB_SERVER_ADDRESS`, `ADB_TRACE` and `ADB_VENDOR_KEYS` are cleared for every adb call.

Touch input:

- A press within 12 points of the screen's top or bottom edge starts the touch at the exact edge row, and a press on the blank part of the nav bar under the screen starts a swipe-up from the bottom edge (a click without movement there does nothing), so Android's swipe-down and swipe-up gestures start where they expect.
- Reopening the developer panel while it slides closed no longer leaves the window at a wrong width after the next close.

## 0.1.0 (2026-12-14), milestone M1: emulator manager

- Project created.
- First run: shows the Android SDK license (accepted by a deliberate click), checks hardware acceleration, and downloads the emulator and platform-tools from Google with progress and checksum verification. Nothing from Google is bundled.
- Component manager: see what is installed, install and update components, never replacing one a running device uses.
- New-device wizard: Play Store or Research kind, phone or tablet, Android version, device and name, with hardware under Advanced; downloads the system image first if needed.
- Device library: start, stop, restart, edit, clone and delete devices, show disk use, open Android settings; unavailable actions are greyed out with the reason.
- Device window: the device's screen with a narrow toolbar on the right. Click and drag to touch, type to enter text; closing asks whether to stop the device or keep it running. Starting a device opens its window once it runs.
- Snapshots: save, restore and delete named snapshots, also boot a stopped device into one.
- "Last used" in the library shows local time.
- Screenshots and recordings are saved in the Pictures folder (`AndroidEmulator`), named with a UTC timestamp.
- Private adb server with its own port and key (setting `adb_port`), plus "Use with my tools" to copy the line that points your own adb at it.
- Settings: component channel, adb port, stop devices on quit.
- Packaging configuration (cargo-packager) and a manual release workflow that builds macOS and Windows installers and signs them when signing secrets exist.
- Review fixes before the M1 merge:
  - The toolbar's Home button now goes to Android's home screen (it sent the keyboard's Home key).
  - A still screen no longer shows "Waiting for the screen…"; the overlay shows only until the first frame, and when the emulator ends the screen stream the app reopens it by itself.
  - Installing a large component no longer blocks refreshing the component list, the license view or saving settings.
  - Devices started at the same moment always get different ports; a start whose ports were just taken by another program is retried with other ports.
  - Stopping a device (or quitting) while it records saves the recording first, or says it couldn't.
  - "Stop devices when the app quits" also stops devices still running from an earlier session.
  - "Use with my tools" starts the app's adb server first, so your own adb never starts one on its port.
  - The hardware acceleration check reads the emulator's real answer (it showed a wrong result before).
  - Emulators start with `-no-metrics -crash-report-mode never`: no usage statistics or crash reports to Google.
  - Only one copy of the app runs at a time.
  - The app writes its own log, `logs/app.log` (the four previous ones are kept).
  - Windows: no console windows for the app, the emulator, adb or the acceleration check.
  - Downloads that stall for 60 seconds fail (and can be resumed) instead of hanging.
- Approved the v1.0 design: Rust + egui app wrapping Google's official Android Emulator, milestones M1-M5 (`docs/superpowers/specs/2026-12-14-androidemulator-design.md`).
