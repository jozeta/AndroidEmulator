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

- Device output: logs, shell output, file names and package lists.
- APKs and other files the user installs or opens.
- Google's repository XML.
- Downloads from Google's host.

All of it is shown as plain text, size-limited, never rendered as HTML or run on the computer.
Downloads are checksum-verified before they are unpacked, and zip paths are checked for traversal.
Folder pulls from a device land in a private temporary folder first. Every pull and export is size-watched while it runs and stopped past 2 GiB or when less than 1 GiB of disk is free. The app relies on Google's adb
client to reject path traversal in the device-supplied names inside a pulled folder, and does not
check them itself.

### Trust boundaries

- Device and app: whatever runs inside the emulated device can produce any output, so the app
  never trusts it.
- Google's host and app: only Google's SDK host is contacted; its files are verified before use.

The private adb server listens on 127.0.0.1 only, but on a shared computer other local users can connect to it, the same as with the standard adb server on port 5037.

### Top risks

- Untrusted device or download data handled as trusted: validate it where it comes in.
- Other local users reaching the loopback services (adb, emulator gRPC) on a shared computer. The
  emulator's gRPC always needs a token.
