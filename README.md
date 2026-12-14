# AndroidEmulator

A self-contained desktop app that runs **Google's official Android Emulator** for developers and
security researchers, on **macOS (Apple Silicon)** and **Windows (x64)**. It sets itself up (no
Android Studio, no Java), creates phone and tablet devices with or without Google Play, and adds a
security toolbox: HTTPS interception with certificate management, a traffic inspector, packet
capture, root shell, Frida and API call recording.

**Version:** 0.1.0 · **Status:** design approved, implementation starting (milestone M1). Started 2026-12-14.

> Nothing below "Planned features" works yet. This README describes the approved design
> ([docs/superpowers/specs/2026-12-14-androidemulator-design.md](docs/superpowers/specs/2026-12-14-androidemulator-design.md))
> and will be updated as each milestone lands.

## What's new

### 0.1.0

- Project created; design approved. Older versions are listed in [CHANGELOG.md](CHANGELOG.md).

## Who it's for

- **Developers** who want to run emulators without Android Studio's weight.
- **Security researchers and pentesters** who want a rootable device with HTTPS decryption,
  traffic inspection and Frida ready in one place, instead of wiring emulator, root, certificates,
  proxy and Frida together by hand.

## Planned features

| Milestone | Release | What you get |
|---|---|---|
| **M1 Emulator manager** | 1.0 | First-run setup (license, acceleration check, downloads), component manager, new-device wizard, device library, device windows with a small right-hand toolbar, snapshots, screenshots, screen recording |
| **M2 Developer tools** | 1.0 | APK install by drag and drop, app launch/stop, Logcat with filters, process viewer, file browser, root shell, export APK and app data |
| **M3a Traffic and certificates** | 1.0 | Built-in HTTPS proxy, CA identities (generate, install, verify, export, rotate, revoke), traffic list and request/response inspectors, filters, HAR and cURL export, packet capture |
| **M3b Traffic power tools** | 1.1 | Replay, modify and resend, breakpoints, compare flows, WebSockets, HTTP/2 detail |
| **M4 App analysis and Frida** | 1.2 | Manifest and permission analysis, package inspection, frida-server management, pinning bypass, API call recording |
| **M5 Assessment workspace** | 1.3 | Saved test sessions: device, snapshot, certificate, proxy, scripts, traffic, traces and notes |

### Two kinds of device

| | Play Store | Research |
|---|---|---|
| System image | Google Play | Google APIs |
| Play Store app | ✓ | — |
| Root, root shell, system CA, frida-server | — (Google signs these images for release) | ✓ |
| HTTPS decryption | only apps that trust user certificates | most apps (Android 14–16; Android 17 apps requiring Certificate Transparency are flagged) |

Features a device can't support are shown greyed out with the reason. Google Play support means the
Play Store and Play services work; apps that check device integrity (some banking apps, games)
don't run on any emulator.

## Installation

Not yet available. Planned: signed installers for macOS (Apple Silicon, notarized) and Windows (x64).

On first run the app shows the Android SDK license, checks hardware acceleration, and downloads the
emulator, platform-tools and the system images you choose from Google (they may not be bundled).

**Requirements (planned):**

- macOS on Apple Silicon, or Windows 10/11 x64.
- Windows: Windows Hypervisor Platform enabled (needs admin and a reboot; the app explains how).
- Not inside another virtual machine.
- Disk space: about 1 GB for the tools plus 1–3 GB per Android version.

## Configuration

Planned settings (documented with defaults as they are built):

- **Data folder:** `~/Library/Application Support/AndroidEmulator` (macOS),
  `%LOCALAPPDATA%\AndroidEmulator` (Windows). Holds the app's own SDK, devices and sessions. The app
  never touches an existing Android SDK.
- **Update channel** for components: stable (default), beta, canary.
- **Proxy:** listens on `127.0.0.1` only; upstream proxy (e.g. Burp) optional.
- **"Use with my tools":** gives your terminal adb, Frida and objection access to the app's private adb server.

## How to

More how-tos are coming with M1 (create a device, snapshots, recording).

**Use a device window.** Start a device in the library; its window opens once Android is running
(or click **Open** on a running device). Click and drag on the screen to touch, type to enter
text; Backspace, Enter, Tab, Escape and the arrow keys are passed on. The toolbar on the right has,
top to bottom: Power, Volume up/down, Rotate, Back, Home, Recents, Screenshot (saved to your
Pictures folder), Record (shows a red REC while recording; click again to stop), Snapshots (save
with a name, restore), Android settings and Library. Closing the window asks whether to **Stop**
the device or **Keep running in background**; open it again from the library.

## Development

Rust (Cargo workspace), egui UI, tokio. Build and test commands will be listed here once the
workspace exists. See [CLAUDE.md](CLAUDE.md) for the layout and working rules.

## Screenshots

Coming with M1.

## Security

See [SECURITY.md](SECURITY.md). Private CA keys stay in the OS keystore and never appear in logs or
exports; all local services listen on `127.0.0.1` only; downloads are checksum-verified.

## License

MIT. See [LICENSE](LICENSE). The Android Emulator, platform-tools and system images are Google's and
are downloaded under the Android SDK License Agreement, which you accept in the app.
