# AndroidEmulator: design

Date: 2026-12-14 · Status: draft for approval · Research: `reports/Android emulator wrapper research.md`
(local, not committed; the four source notes are in `research_notes/`).

## 1. Intent and why

A self-contained desktop app, written in Rust, that runs **Google's official Android Emulator** for
developers and security researchers on **macOS (Apple Silicon)** and **Windows (x64)**.

The why, from the research: no existing tool combines *managing the official emulator* with a
*security toolbox*. Emulator managers (Android Studio, AvdBuddy, CoreDeck) have no security features;
security tools (HTTP Toolkit, Burp, mitmproxy, Frida/Objection, rootAVD) expect you to bring and
prepare the emulator yourself; Genymotion, Corellium and Appetize are paid. Recurring pain points:
heavy Android Studio setup, Play images that can't be rooted, system-CA injection that is lost on
every reboot since Android 14, Frida versions that must match the image, and no tool that keeps a
test session (snapshot, certificate, proxy, scripts, traffic) together.

## 2. Principles (from the owner, binding)

Minimalist, clean UI · simple everyday workflows · advanced functionality in expandable panels ·
native-feeling desktop experience · modular architecture with clearly separated components ·
cross-platform without duplicating business logic · reliable emulator lifecycle management ·
security-first · no unnecessary dependencies · professional quality for daily development and
security research.

## 3. Goals, non-goals, anti-goals

**Goals:** everything in §6, delivered as milestones M1–M5; v1.0 = M1 + M2 + M3a.

**Non-goals:** writing our own emulator or virtualization; Linux, Windows on ARM or Intel Macs (may
come later; the core stays portable); showing Android Studio's own emulators; running inside another VM (the emulator can't accelerate
there); competing with HTTP Toolkit/Burp on every proxy feature (we hand traffic off to them);
cloud/remote devices; rooting Google Play images (possible later as an advanced, warned action).

**Anti-goals (failure even if it works):** needing Android Studio, Java or a manual SDK setup;
touching or breaking an existing Android SDK; private keys ending up in logs, exports or crash
reports; a UI that shows every panel at once; a security tool that is itself an easy local attack
target (open gRPC, proxy on 0.0.0.0, unverified downloads).

## 4. Constraints (verified in research)

- **License (Android SDK License Agreement):** the emulator, adb and system images may **not** be
  bundled (§3.4); the app downloads them from Google at runtime. The user must see the full license
  text and click to accept (§2.1–2.2); arm64 Google images need the extra
  `android-sdk-arm-dbt-license`. Acceptance is recorded as `<sdk>/licenses/<id>` containing the SHA-1
  of the trimmed license text, **computed from the repository XML, never hard-coded**.
  ⚠️ §3.1 grants use "solely to develop applications": get a legal read before a public release.
- **Images:** Apple Silicon uses `arm64-v8a`, Windows uses `x86_64`. Play images: API 28–37.2.
  Google APIs images: API 21–37.2. Dedicated tablet images: API 34–36 only (other tablets = tablet
  hardware profile on a phone image). Google's public device-profile file lacks current Pixels, so we
  ship our own profiles.
- **Play images are release-signed: no `adb root`, read-only system** (Google docs).
- **Acceleration:** macOS Hypervisor.framework (no setup). Windows: WHPX only (admin + reboot to
  enable); AEHD is retired 2026-12-31, HAXM unused since emulator 36.2. Detect with
  `emulator -accel-check`.
- **Emulator CLI:** `-http-proxy` and `-tcpdump` only work at launch. The `emulator` binary is marked
  deprecated in favour of the new `android` CLI; we call the binary directly and watch for changes.
- **System CA on Android 14+** lives in the Conscrypt APEX; injection = root + tmpfs + bind mounts
  into zygote and app mount namespaces (`--rbind` on Android 15+), lost on reboot.
  **Android 17 / API 37 targets** require Certificate Transparency by default, so an injected CA alone
  is rejected for those apps.
- **Display embedding:** emulator launched with `-qt-hide-window -grpc-use-token` (as Android Studio
  does); frames via gRPC `streamScreenshot` (RGB888/RGBA8888 at the displayed size); shared-memory
  transport only on emulator ≥ 37.2.12 (Apple Silicon crash fix), with plain gRPC as fallback.

## 5. Approaches considered (decided)

| Decision | Options | Chosen and why |
|---|---|---|
| Emulator | write our own · wrap Google's official emulator | **Google's emulator** (QEMU-based), with adb, console and gRPC. Compatibility and updates come free. |
| SDK/AVD tooling | bundle Java + call `sdkmanager`/`avdmanager` · reimplement their jobs in Rust | **Rust reimplementation** (owner's pick): parse Google's repository XML, download, verify checksums, write AVD `.ini` files. No Java, full control of progress and errors. Cost: follow Google's (rare, additive) format changes. |
| SDK location | own SDK only · reuse existing SDK · read existing, download to own | **Own SDK only** (owner's pick). Predictable; never touches Android Studio. Cost: duplicate disk use. |
| Play vs root | separate device kinds · auto-root Play with Magisk · separate now, root later | **Two kinds in the wizard: "Play Store" and "Research"** (owner's pick). Unavailable features are greyed out with the reason. |
| Display | gRPC frames in our window · WebRTC · reparent Qt window · dock toolbar beside emulator window | **gRPC frames in our own window** (what Android Studio does). One unified window; WebRTC needs a gateway, reparenting is fragile. |
| UI framework | egui/eframe · Tauri 2 · Slint/Iced/GPUI | **egui** (owner's pick): GPU texture for the live screen, pure Rust, AccessKit. Tauri's IPC is not built for frame throughput; Slint needs a license choice; GPUI is days old. Native feel comes from system fonts, native menus and dialogs, OS light/dark, standard shortcuts. |

## 5a. Runtime model (decided after design review)

- **Release:** public open source (MIT), public repo when the owner says so. A legal read of SDK
  license §3.1 happens before the first public release. `cargo deny` allows only licenses compatible
  with MIT distribution.
- **Several devices at once,** each in its own minimal window (egui multi-viewport), each with its own
  frame stream and gRPC session. One shared proxy tags every flow with its source device; certificate
  identities are assigned per device or per session.
- **adb: private, with handoff.** The app runs its own adb server on a private port with its own
  `ANDROID_USER_HOME` (adb keys, console token, emulator settings), so it never restarts or breaks
  Android Studio's adb on 5037. A toolbar/library action "Use with my tools" opens a terminal, or
  copies an environment line (`ADB_SERVER_SOCKET=tcp:127.0.0.1:<port>`), so terminal adb, Frida,
  objection and Burp workflows reach the app's devices. "Devices started outside the app" means the
  app's own AVDs started another way; Android Studio's emulators are not shown.
- **Quit and crash (builder's call, owner to check):** quitting asks "Stop N running devices?"
  (default Stop). After a crash, the next launch rediscovers running devices from the emulator's
  discovery files, reconnects gRPC and re-applies certificates. A device that reboots while the app
  is closed loses the injected CA until the app runs again; its certificate status shows this.
- **Signing:** the owner has or will get an Apple Developer ID and a Windows code-signing
  certificate. Signing and notarization are set up in M1 (CI-signed builds), so M3a uses the Keychain
  directly. Unsigned local dev builds use a development key store (a file protected by the OS:
  DPAPI on Windows, a Keychain generic item on macOS), clearly labelled as dev-only.

## 6. What it does (by milestone)

### M1 Emulator manager

- **First run:** license screen(s) → acceleration check (Windows: explain and link to enabling WHPX;
  never silently elevate) → download emulator + platform-tools with progress, SHA-1 verify, unzip to
  the app's SDK folder → device wizard.
- **New-device wizard:** kind (Play Store / Research) → form factor (phone / tablet / foldable later)
  → Android version (only versions with images for this CPU and kind; newest stable preselected;
  betas behind "Show previews") → device profile → name, RAM, storage (defaults from profile) →
  download image → create.
- **Device library** (own window, shown when no device is open). Each device shows: name, kind,
  device type, Android version, API level, architecture, resolution, running/stopped (text + dot),
  last used. Actions: Start, Stop (clean shutdown, kill after timeout), Restart, Edit (stopped only;
  hardware settings), Clone (stopped only; shows disk space needed), Delete (stopped only; confirm),
  Create snapshot, Restore snapshot (running: load now; stopped: boot into it), Open device settings
  (Android's Settings app in the running device). Unavailable actions are disabled with a reason.
- **Device window:** the screen plus a narrow right toolbar (power, volume, rotate, back/home/
  recents, screenshot, record, snapshot, install APK, proxy on/off, panels). Mouse/keyboard input,
  orientation control, screenshots (PNG), screen recording (emulator's own recorder, no 3-min cap).
- **Lifecycle and monitoring:** discovery of the app's own binaries and versions; status from the
  emulator's `avd/running/pid_*.ini` discovery files + adb + gRPC; crash detection and a clear
  message; devices started outside the app are still shown correctly.
- **Component manager** (a "Components" view in settings, also driving first run). One pipeline for
  every external piece: emulator, platform-tools (adb), system images, and later frida-server (M4).
  Host prerequisites (Windows WHPX, free disk space) appear as components that can only be checked,
  never installed silently. It can:
  - detect installed components (its own folder only) and read their versions;
  - detect what is missing for a given device (e.g. the image for a device being created);
  - list available versions per channel (stable by default; beta/canary only if enabled);
  - download over HTTPS with progress (bytes, speed, ETA) and resume/cancel;
  - verify against the published checksum before anything is unpacked;
  - install atomically (unpack to a temp folder, then rename into place; a failed install leaves the
    old version working);
  - update: offer updates, never replace a component that a running device uses, keep the previous
    version until the new one has started a device once;
  - report errors in plain words with the cause and a next step (network, checksum mismatch, disk
    full, license not accepted, acceleration missing), with technical detail behind "Details".
  Each source (Google's repository XML, Frida releases) is a `ComponentSource` behind one trait, so new
  component kinds don't change the pipeline.

### M2 Developer tools (panels)

APK install (drag onto the screen or toolbar button), app launch/restart/stop, Logcat (live,
filters by level, package, tag, text; pause; save), process viewer, file browser (pull/push; root
paths on Research devices), root shell (Research devices), export APK and app data.

### M3a Traffic and certificates (completes v1.0)

**Certificate management**
- CA generation (rcgen): per **identity**; each research environment can have its own identity, and
  a default identity exists. Identities have a name, fingerprint, created/expiry dates, status
  (active / rotated / revoked).
- Private keys are stored in the OS keystore (macOS Keychain; Windows DPAPI-protected via Credential
  Manager); only the public certificate is on disk. Keys never appear in logs, settings, session
  exports or crash reports; export of a private key is a separate, explicit, warned action
  (encrypted PKCS#12 with a user password).
- Installation assistance per device: Research devices get the CA injected automatically as a system
  CA on every boot (Android 14+ Conscrypt technique, `--rbind` on 15+, classic path ≤ 13); Play
  devices get a guided user-CA install with an honest note that most apps won't trust it.
- Status verification: on each device, check whether the active identity is trusted (system / user /
  not), and whether it is current or rotated.
- Export of the public certificate (PEM, DER).
- Rotation: create a new identity, re-inject on devices, keep the old one as "rotated" until removed.
- Revocation: mark revoked, remove from all devices, refuse to sign with it. (No CRL/OCSP: this is a
  local MITM CA.)

**Proxy:** built-in MITM proxy (hudsucker on rustls) on `127.0.0.1` only, a random port, per-device
toggle at runtime via Android's global proxy setting over adb. Upstream proxy chaining and "send to
Burp / mitmproxy / HTTP Toolkit" hand-off. Option to block UDP 443 so apps fall back from QUIC to TCP.
Android 17 CT: detect and label "blocked by Certificate Transparency"; full support is a later task.

**Traffic list** (native egui table, virtualised for large sessions): timestamp, source device,
app/package (where available: on Research devices, map the connection's UID to a package; otherwise
"unknown"), method, host, path, status, content type, request size, response size, duration.

**Request inspector:** headers, query parameters, cookies, body, form data, JSON, raw.
**Response inspector:** status, headers, body with JSON / HTML / XML formatting, image preview,
binary metadata (type, size, hash), raw. All bodies are untrusted: shown as text only, never
rendered as HTML or executed; size limits with "load more".

**Operations in M3a:** search, filter (host, method, status, device, package), sort, save traffic
session, export HAR, export selected flows, copy as cURL.

**Raw capture:** "capture this boot" option at start (`-tcpdump`), saved `.pcap`, summary of TCP/UDP
conversations and DNS queries in a panel.

### M3b Traffic power tools (1.1)

Replay requests, modify and resend, breakpoints (pause a matching request/response, edit, continue),
compare two flows (side-by-side diff), WebSocket messages, HTTP/2 detail view.

Added by the owner on 2026-12-16, after feature research on ZProxy, Burp Suite, OWASP ZAP, HTTP
Toolkit and mitmproxy:
- **Intercept.** Pause requests, edit the method, URL, headers and body, then Forward or Drop. This
  merges with the breakpoints above: "pause only when" rules on URL, method, body or app; requests
  by default, responses opt-in; static file kinds skipped; a queue with Forward all; everything is
  released when the proxy or intercept turns off.
- **Body and header search** in the traffic filter (`body:`, `header:`, `req:`/`res:`), run on a
  worker thread.
- **Passive findings per app.** Read-only checks on each flow: secrets via `secrets.rs`, cleartext
  HTTP, tokens in URLs, JWT `alg:none`, verbose errors, cookie flags, permissive CORS, GraphQL
  introspection. Grouped by kind and app, with an `is:finding` filter and a Markdown report.
- **Match & Replace.** Ordered header and body rules (literal or regex), with presets and a live
  tester; the original and the edited version are both kept.
- **Traffic and Logcat on one timeline.** "Show Logcat around this request" and "traffic before
  this crash".
- **Endpoint map per app.** Host → path (IDs folded to `{id}`) → method, with counts, statuses and
  findings; exportable.
- **Intruder-lite.** Marked positions, payload lists, low default concurrency and rate, and sorting
  of results for anomalies. Explicit opt-in per run, naming the target hosts; the user's own targets
  only.

### M4 App analysis and Frida (1.2)

Manifest viewer, permission analysis (dangerous / signature / custom, exported components),
package inspection, frida-server lifecycle (download the build matching the image's CPU and the
bundled host Frida version, start/stop, health), certificate-pinning bypass script, API call
recording per app (Frida-based traces, saved with the session). APK contents are untrusted input.
Added by the owner on 2026-12-16: **from TLS rejection to unpinning**. TLS-rejected flows are grouped
by app with the likely reason, and the user is offered "Unpin and restart this app"; the app then
shows whether the next connection succeeds.

### M5 Assessment workspace (1.3)

Saved test sessions bundling device, start snapshot, certificate identity, proxy settings, scripts,
traffic, captures, traces and notes; reopen to the same state; export (never including private keys).

## 7. Architecture

A Cargo workspace. All logic lives in UI-free library crates; the app crate only draws and dispatches.
Platform differences sit behind small traits in one crate, so no business logic is duplicated.

```
crates/
  aemu-platform   paths, acceleration checks, OS keystore, process helpers (macOS / Windows impls)
  aemu-sdk        component manager: sources (Google repository XML; Frida later), licenses,
                  inventory, download, verify, atomic install/update, progress and error events
  aemu-avd        device profiles (ours), AVD .ini read/write, snapshots on disk, clone/delete
  aemu-emulator   launch flags, process lifecycle, discovery files, gRPC client (tonic), console
  aemu-adb        adb server + device ops (adb_client crate), shell, install, logcat, files, root
  aemu-certs      identities, CA generation, keystore use, device injection plans, status checks
  aemu-proxy      MITM proxy, flow model, flow store, HAR/cURL export, (M3b) replay/breakpoints
  aemu-capture    pcap reading (pcap-parser), TCP/UDP/DNS summaries
  aemu-core       orchestration: devices, sessions, settings, events; the API the UI calls
  aemu-app        egui/eframe UI: library window, device window, panels, wizard
proto/            emulator_controller.proto (Apache-2.0, vendored with its license)
```

- **Async:** tokio in the core; the UI talks to `aemu-core` through command and event channels, so a
  slow download or device never blocks drawing.
- **Flow model for extensibility:** a protocol-neutral `Flow` (id, device, package, timing, transport
  TCP/UDP, protocol, request/response or message list) with per-protocol decoders. HTTP/1.1, HTTPS
  and HTTP/2 first; WebSockets as message flows; DNS, TCP and UDP visibility from captures; HTTP/3 and
  QUIC as diagnostics (connection metadata from pcap, no decryption) unless a later design changes it.
- **Storage:** app data under `~/Library/Application Support/AndroidEmulator` (macOS) and
  `%LOCALAPPDATA%\AndroidEmulator` (Windows): `sdk/`, `avd/`, `sessions/`, `settings.toml`. Flows
  and their metadata in SQLite per session (rusqlite, bundled); large bodies as files beside it.
- **Our own `ANDROID_AVD_HOME` / `ANDROID_SDK_ROOT`** are set only on processes we launch.

## 8. Security design

- Downloads only over HTTPS from `dl.google.com` (and Frida's GitHub releases from M4), verified
  against the published checksum before unpacking; zip paths checked against traversal.
- gRPC always with `-grpc-use-token` (JWT + allowlist where the emulator supports it); the proxy and
  any local services bind to `127.0.0.1` only.
- Private keys only in the OS keystore; logging through `tracing` with a redaction layer and no
  secrets in `Debug` output (newtypes with redacted `Debug`).
- All device, APK and network data is untrusted: no HTML rendering of bodies, size limits,
  parsers fuzzed where practical (repository XML, AVD ini, HAR import, pcap).
- No telemetry, no third-party network requests beyond Google's SDK host (and Frida from M4).
- `/security-review` on every change to certs, proxy, downloads or parsing.

## 9. Testing and CI

- TDD; unit tests per crate with recorded fixtures (a saved repository XML, sample AVD folders, pcap
  and HAR files); the proxy tested end-to-end against a local test server.
- Integration tests that need a real emulator are marked `#[ignore]` and run locally / on demand.
- CI: `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, `cargo deny` (licenses,
  advisories) on `macos-14` (arm64) and `windows-latest` (x64).
- Version from `VERSION`, shown in the library footer and an About window.

## 10. Risks to check early

The research left these unconfirmed. Each gets a short hands-on check (no product code) at the start
of the milestone that depends on it, and the design is adjusted if a check fails:

| Risk | Check | Before |
|---|---|---|
| `adb root` on Google APIs images for API 35–37 | boot one image per level on both platforms, run `adb root` | M1 wizard (defines "Research" kind) |
| gRPC frame rate and latency at display size | measure fps/latency with RGB888 over gRPC and shared memory | M1 device window |
| Running-instance discovery file path on macOS | inspect a running emulator | M1 status monitoring |
| `-tcpdump` sees traffic on the emulated Wi-Fi stack (API 33+) | capture while browsing | M3a raw capture |
| Snapshots keep or lose the injected CA | inject, snapshot, restore, check | M3a certificate install |
| Frida on x86_64 emulator images (Windows) | frida-server + a trace on API 34–36 | M4 |
| SCT embedding for Android 17 targets | spike with rcgen / a test CT log | Android 17 follow-up |
| License §3.1 ("solely to develop applications") | legal read | public release |

Verified in the M1 spike (live emulator, macOS): the emulator's discovery files are
`~/Library/Caches/TemporaryItems/avd/running/pid_<pid>.ini` (Windows: `%TEMP%\avd\running`), not under
`ANDROID_USER_HOME`; `ANDROID_USER_HOME` is respected for the adb key (`adbkey`); the console auth
token is `~/.emulator_console_auth_token` in the real home folder (read-only use); and the emulator's
stdout does not print the gRPC token (it is read from the discovery file).

Also known: Play Integrity fails on every emulator, so "Google Play support" means the Play Store and
Play services work, not that integrity-gated apps (some banking, games) run. The wizard says so.

## 11. Left to the builder

Exact egui layout details and theme mapping from Låda Glass tokens; crate-level APIs; which Pixel /
tablet profiles ship first; SQLite schema; how the frame pipeline is tuned (RGB888 vs RGBA8888,
when to use shared memory); packaging tool (`cargo-packager` or similar) and the CI signing setup
(signing itself is in M1, see §5a); emulator port allocation for several devices.
