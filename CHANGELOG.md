# Changelog

All notable changes to AndroidEmulator are listed here, newest first.

## Unreleased

- Device window: the device's screen with a narrow toolbar on the right (power, volume, rotate, back, home, recents, screenshot, record, snapshots, Android settings, library). Click and drag to touch, type to enter text; closing asks whether to stop the device or keep it running. Starting a device from the library opens its window once it runs.
- New-device wizard: device type, phone or tablet, Android version, device and name, with hardware under Advanced; downloads the system image first if needed.
- Approved the v1.0 design: Rust + egui app wrapping Google's official Android Emulator, milestones M1–M5 (`docs/superpowers/specs/2026-12-14-androidemulator-design.md`).

## 0.1.0 (2026-12-14)

- Project created.
