# Changelog

All notable changes to AndroidEmulator are listed here, newest first.

## Unreleased

Milestone M2, developer tools:

- Developer tools panel with an Apps tab: filter, show system apps, launch, stop and restart apps, and export an app's APK or data to `Downloads/AndroidEmulator`. The panel opens beside the screen from the new Developer tools button (⌘D / Ctrl+D); the window widens for it and the phone keeps its size.
- Install APKs by dropping them on a running device's window or with the new Install APK button (⌘I / Ctrl+I); results and errors show in the developer panel or as a slim strip over the screen that touches pass through, or in the library if the window is closed.
- The keyboard stays with the device while the developer panel is open: Tab, Enter and Space never move to or press the panel's buttons; click the filter to type in it and the screen to type on the device again.
- Logcat tab: live device log with level, package, tag and text filters, pause and resume, clear, and save of the filtered lines to `Downloads/AndroidEmulator`; the newest 20 000 lines are kept.
- Processes tab: the device's processes, refreshed every 3 seconds while it shows, with sort, filter, Stop app and Kill (confirmed; Research devices only).
- Files tab: browse the device's folders with sizes, Pull to `Downloads/AndroidEmulator`, and Push by button or by dropping files while the tab shows.
- Shell tab: a line-based root shell on Research devices (Up/Down history, Restart shell, Clear); it opens with the tab and closes with the panel.
- Escape in a panel text field only leaves the field instead of also pressing Back on the device.
- The toolbar's buttons and gaps get smaller in short (landscape) windows so every button fits.
- "Use with my tools" now shows the copied line in a popup under the link, with a Copy again button.
- A Shortcuts link beside it (and ⌘/ in any window) opens a window listing all keyboard shortcuts.
- Removed the Medium Phone profile (Pixel 9 covers it); existing devices keep working.
- Device cards always show their disk use; the "Show/Hide disk use" menu item is gone.
- Smoother touch input; faster development builds.
- Two-finger trackpad scrolling and the mouse wheel scroll the device.
- Reorganised device toolbar: Library at the top; Rotate, Screenshot and Record, Snapshots, Android settings and Power at the bottom. Back, Home and Recents moved to a new bar under the screen; the volume buttons are gone.
- Keyboard shortcuts for every button and for volume up/down (⌘ on macOS, Ctrl on Windows), shown in the tooltips; they never reach the device as typing.
- Power turns the screen off and the app now shows it: the window says "Screen off" (a click wakes it) and the library card shows "Running · Screen off".
- Rotate switches between portrait and landscape (never upside down), and Android now follows: the home screen and apps lay out in landscape instead of showing sideways. A device already in landscape stays so when the app attaches; if Android can't be turned, a notice says so.
- Fixed: a device window's picture could freeze for good (often right after Rotate) while the device kept running.
- Fixed: landscape showed apps upside down. Back in portrait Android gets its own rotation settings again (apps can choose their orientation); loading a snapshot and a device that is still starting up now get the right orientation too. Turning back and forth no longer shrinks the window.
- The device window follows the device's picture: landscape frames turn it, keeping the phone's on-screen size (shrinking only if it wouldn't fit the monitor), and portrait frames restore it exactly.
- The device window has the phone's size and can't be resized, so no black bars appear beside the screen.
- Closing the library while a device window is open hides it instead of quitting; Library (⌘L) shows it again, and it returns when the last device window closes.
- Stopping a recording while its device stops no longer reports a lost recording.
- The emulator console token is only sent after checking that the device's emulator is still running on that port.

Milestone M1, emulator manager:

- First run: shows the Android SDK license (accepted by a deliberate click), checks hardware acceleration, and downloads the emulator and platform-tools from Google with progress and checksum verification. Nothing from Google is bundled.
- Component manager: see what is installed, install and update components, never replacing one a running device uses.
- New-device wizard: Play Store or Research kind, phone or tablet, Android version, device and name, with hardware under Advanced; downloads the system image first if needed.
- Device library: start, stop, restart, edit, clone and delete devices, show disk use, open Android settings; unavailable actions are greyed out with the reason.
- Device window: the device's screen with a narrow toolbar on the right (power, volume, rotate, back, home, recents, screenshot, record, snapshots, Android settings, library). Click and drag to touch, type to enter text; closing asks whether to stop the device or keep it running. Starting a device opens its window once it runs.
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

## 0.1.0 (2026-12-14)

- Project created.
