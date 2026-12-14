# Changelog

All notable changes to AndroidEmulator are listed here, newest first.

## Unreleased

Milestone M1, emulator manager:

- First run: shows the Android SDK license (accepted by a deliberate click), checks hardware acceleration, and downloads the emulator and platform-tools from Google with progress and checksum verification. Nothing from Google is bundled.
- Component manager: see what is installed, install and update components, never replacing one a running device uses.
- New-device wizard: Play Store or Research kind, phone or tablet, Android version, device and name, with hardware under Advanced; downloads the system image first if needed.
- Device library: start, stop, restart, edit, clone and delete devices, show disk use, open Android settings; unavailable actions are greyed out with the reason.
- Device window: the device's screen with a narrow toolbar on the right (power, volume, rotate, back, home, recents, screenshot, record, snapshots, Android settings, library). Click and drag to touch, type to enter text; closing asks whether to stop the device or keep it running. Starting a device opens its window once it runs.
- Snapshots: save, restore and delete named snapshots, also boot a stopped device into one.
- Screenshots and recordings are saved in the Pictures folder (`AndroidEmulator`), named with a UTC timestamp.
- Private adb server with its own port and key (setting `adb_port`), plus "Use with my tools" to copy the line that points your own adb at it.
- Settings: component channel, adb port, stop devices on quit.
- Packaging configuration (cargo-packager) and a manual release workflow that builds macOS and Windows installers and signs them when signing secrets exist.
- Approved the v1.0 design: Rust + egui app wrapping Google's official Android Emulator, milestones M1-M5 (`docs/superpowers/specs/2026-12-14-androidemulator-design.md`).

## 0.1.0 (2026-12-14)

- Project created.
