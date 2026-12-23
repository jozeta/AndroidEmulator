# AndroidEmulator

A self-contained desktop app that runs **Google's official Android Emulator** for developers and
security researchers, on **macOS (Apple Silicon)** and **Windows (x64)**. It sets itself up (no
Android Studio, no Java), creates phone and tablet devices with or without Google Play, and adds a
security toolbox: HTTPS interception with certificate management, a traffic inspector, packet
capture, root shell, Frida with your own scripts and API call recording, live runtime inspection,
device simulation, a file browser and editor, an APK analysis workbench with smali patching, and a
read-only AI connection for an assistant on this computer.

**Version:** 1.5.0 · **Status:** milestones M1 (emulator manager), M2 (developer tools), M2b
(researcher tools), M3a (traffic and certificates), M3b (traffic power tools), M4 (app analysis
and Frida), M5 (assessment workspace), Highlights, the file browser and editor, the SQLite editor,
M6 (app-testing toolkit and APK workbench) and M7 (research toolkit) are implemented. Started
2026-12-14.

> M1 passed a live end-to-end run on macOS (Apple Silicon, Android 16 Research device); the live
> run of M2, M2b, M3a, M3b, M4, M5, Highlights, the file browser and editor, the SQLite editor, M6
> and M7 on macOS is still to be done. Windows is untested; the macOS download is signed and notarized. Design:
> [docs/superpowers/specs/2026-12-14-androidemulator-design.md](docs/superpowers/specs/2026-12-14-androidemulator-design.md).

## What's new

### 1.5.0 (2026-12-23, milestone M7: research toolkit)

**Simulate the device** (new **Device** tab, both kinds of device): a location point or a GPX or
KML route played back, incoming calls and SMS, the device's number, a fingerprint touch, battery
and charger, Doze, sensors, a foldable's posture, network speed, delay and the cellular state, and
App Standby per app. See "Simulate location, calls and sensors".

**Look inside a running app** (Research devices, each run after a question): **Classes** lists the
classes an app has loaded and **Watch ticked methods** records each call with its full arguments
and return value (memory only); **Search memory…** in the Processes tab; the app's **Keystore**
entries and which key each encrypt or sign uses; **Record loaded code** copies every DEX the app
loads into the workbench; a **JNI registrations** trace preset.

**Get past an app's defences:** **Bypass Frida detection**, **Bypass emulator detection** and
**Bypass Flutter TLS checks** beside the other bypasses; **Send all web traffic through the proxy**
for an app that ignores the proxy setting (its flows are then named for certain); native **Hook
this** by offset, which waits for the library and checks it; a method caller and **Try every
value** template; content provider **Probe…** (insert, update, delete, read file, path traversal);
**Sweep N activities…** into a contact sheet; a **Deep links** catalogue with App Links state; the
app's framework (Flutter, React Native, Xamarin, Unity, Cordova, Capacitor) named in App analysis.

**Report and practise:** MASVS tags and MASTG ids on findings, **Not an issue…** with a reason,
and an **Assessment report…** in Markdown; **Lab** mode for CTF-style exercises with flag checks
that never keep the flag; **Inspect screen** shows any app's UI tree with secure and overlay
windows marked.

**Workbench:** **Rename…**, **Comment…** and **Bookmark…** on code, **Import mapping.txt…**, and
**Edit smali…**: build one class with our own assembler and DEX writer, then **Create patched
APK…** signed with a local key and **Install…** it after a confirm (no Java, no apksigner).

**AI connection** (Settings): a read-only MCP server on `127.0.0.1` for an assistant on this
computer, off at every start, behind a token. See [AI connection: what it exposes](#ai-connection-what-it-exposes).

**Changed:** the Traffic tab's column is now **App**; a guessed name carries "(inferred)" in its
cell. **Unchanged:** `.aemutraffic` stays format 3 (1.4.0 opens a 1.5.0 session and leaves out
only traces that include JNI registrations) and `.aemuworkspace` stays format 1 (the new optional
entries `assessment.json`, `lab.json` and `annotations/` are skipped by 1.4.0). No new third-party
crate. Screenshots of the new views come with the owner's live run on macOS.

### 1.4.0 (2026-12-21, milestone M6: app-testing toolkit and APK workbench)

**App testing (Research devices for the Frida parts):**

- **Your own Frida scripts:** a **Scripts** section in the Frida tab with an editor, **Start the
  app** or **Attach to it**, and a question before every run that names the app and the script's
  SHA-256, because the script runs as root inside the app. The run's **Output** shows its last 2 000
  lines. See "Write and run your own Frida script".
- **Bypass root detection** and **Allow screenshots**, one click each beside **Unpin and restart**.
  An Unpin run's row now reads "Bypass: Unpin".
- **Launch exported components** from App analysis: **Launch**, **Open link…**, **Send broadcast**,
  **Start service** and **Query provider**, with the exact command shown before you run it. See
  "Launch an exported component".

**APK workbench** (read-only, our own code, no Java): **Open APK in workbench…** in the library's
footer, or **Open in workbench** in App analysis. One window per APK with the entry list, a paged
**Hex** view, the **Manifest** and **Resources**, a **Code** browser (exact smali and a Java-like
reading view), **Strings** search with likely secrets, **Xrefs** (who calls a method, who uses a
string) and **Native** libraries (symbols, imports, exports, strings, ARM64 and x86 disassembly).
**Hook this** turns a method or a native function into a script. See "Open an APK in the
workbench" and the [Allsafe walkthrough](#solve-allsafe-a-walkthrough).

**Files** (from the file viewer work, first released here):

- **A file browser** in the Files tab: places, a path bar, sortable columns, multi-select, **Cut**,
  **Copy**, **Paste**, **Upload…**, **Download…** and **Properties** (hashes on request).
- **A viewer and editor:** text with colours, find and replace and undo; a hex view with a data
  inspector; **Decode selection** and **Compare with…**. **Save** asks first, checks the write by
  SHA-256 and keeps a backup on your computer. See "Open, edit and save a file".
- **Search in files:** text, regex or hex bytes across a folder, with secret findings hidden until
  you ask. See "Search in files".
- **SQLite editor:** a database opens in the viewer's Database view: browse, search all tables, edit
  cells, add and delete rows or run SQL on a copy, then **Save…** back with the app stopped, verified,
  with a backup. See "Open a database".
- **GitHub tokens** (`ghp_…` and the like) are now marked and redacted like the other secrets.

**Fixed:** Highlights marked the app's own wording (such as a Findings heading that contains your
word); now only text from the phone or its traffic is marked and listed.

**Unchanged:** traffic sessions and workspace files keep their formats; scripts, their output and the
new bypasses are not saved in workspaces. Screenshots of the new views come with the owner's live
run on macOS (see [Screenshots](#screenshots)); known limits are under [Known limits](#known-limits).

Older versions (1.3.0 and before) are listed in [CHANGELOG.md](CHANGELOG.md).


## Who it's for

- **Developers** who want to run emulators without Android Studio's weight.
- **Security researchers and pentesters** who want a rootable device with HTTPS decryption,
  traffic inspection and Frida ready in one place, instead of wiring emulator, root, certificates,
  proxy and Frida together by hand.

## Planned features

| Milestone | Release | What you get |
|---|---|---|
| **M1 Emulator manager** | 0.1.0 | First-run setup (license, acceleration check, downloads), component manager, new-device wizard, device library, device windows with a small right-hand toolbar, snapshots, screenshots, screen recording |
| **M2 Developer tools** | 0.2.0 | APK install by drag and drop, app launch/stop, Logcat with filters, process viewer, file browser, shell on every device (root on Research), export APK and app data |
| **M2b Researcher tools** | 0.3.0 | Logcat query bar with crash and secret detection, app details with permissions, app ops and backups, file viewer, secret search, SQLite browser, process details, Shell sessions with search, adb history and clipboard |
| **M3a Traffic and certificates** | 1.0 | Built-in HTTPS proxy, CA identities (generate, install, verify, export, rotate, revoke), traffic list and request/response inspectors, filters, HAR and cURL export, packet capture |
| **M3b Traffic power tools** | 1.1.0 (done) | Intercept, Match & Replace, Repeater and Intruder-lite, body search, findings, endpoint map, timeline, compare flows, WebSockets, HTTP/2 detail |
| **M4 App analysis and Frida** | 1.2.0 (done) | Manifest and permission analysis, package inspection, frida-server management, pinning bypass, API call recording |
| **M5 Assessment workspace** | 1.3.0 (done) | Saved test sessions: device, snapshot, certificate, proxy, scripts, traffic, traces and notes |
| **Highlights** | 1.3.0 (done) | One list of words (text or regex, with colours) marked everywhere the app shows text, and a tab that lists the matches with Jump |
| **Files and SQLite editor** | 1.4.0 (done) | File browser, text and hex viewer and editor with verified saves and backups, Search in files, and editing SQLite databases on a copy |
| **M6 App-testing toolkit and APK workbench** | 1.4.0 (done) | Your own Frida scripts, root-detection and screenshot bypasses, an exported-component launcher, and a read-only APK workbench: hex, manifest, resources, smali and Java-like code, strings, cross-references, native symbols and disassembly |
| **M7 Research toolkit** | 1.5.0 (done) | Device simulation (location and routes, calls, SMS, fingerprint, battery, sensors, network conditions, Doze, App Standby), live classes with watched calls, memory search, the Keystore, loaded-DEX dumps, Frida, emulator and Flutter TLS bypasses, a per-app proxy redirect, provider probes, an activity sweep, deep links, framework detection, MASVS tags and an assessment report, lab mode, workbench notes, a UI tree, smali patching with re-signing, and a read-only AI connection |

### Two kinds of device

| | Play Store | Research |
|---|---|---|
| System image | Google Play | Google APIs |
| Play Store app | ✓ | — |
| Root, root shell (Play Store devices get a normal shell as the shell user), system CA, frida-server | — (Google signs these images for release) | ✓ |
| HTTPS decryption | only apps that trust user certificates | most apps (Android 14–16; Android 17 apps requiring Certificate Transparency are flagged) |

Features a device can't support are shown greyed out with the reason. Google Play support means the
Play Store and Play services work; apps that check device integrity (some banking apps, games)
don't run on any emulator.

## Installation

**macOS (Apple Silicon):** download `AndroidEmulator_1.5.0_aarch64.dmg` from the
[Releases](https://github.com/jozeta/AndroidEmulator/releases) page, open it and drag
AndroidEmulator to Applications. The app is signed with a Developer ID and notarized by Apple, so
it opens without a warning.

**Windows (x64):** there is no installer yet (Windows is untested). Build from source.

Build from source:

```sh
# Rust via rustup (stable, see rust-toolchain.toml)
git clone https://github.com/jozeta/AndroidEmulator.git && cd AndroidEmulator
cargo run --release -p aemu-app
```

The build compiles SQLite from source (bundled with `rusqlite`), so it needs a C compiler: on macOS
the Xcode Command Line Tools (`xcode-select --install`), on Windows the MSVC build tools that Rust
already uses.

To build an installable bundle, install [cargo-packager](https://crates.io/crates/cargo-packager)
(`cargo install cargo-packager --locked`) and run
`cd crates/aemu-app && cargo packager --release --formats app,dmg` (macOS) or `--formats nsis`
(Windows). Output goes to `target/packager`. The manual workflow `.github/workflows/release.yml`
does the same on both platforms and signs when signing secrets exist.

On first run the app shows the Android SDK license, checks hardware acceleration, and downloads the
emulator, platform-tools and the system images you choose from Google. Nothing from Google is
bundled.

**Requirements:**

- macOS on Apple Silicon, or Windows 10/11 x64.
- Windows: Windows Hypervisor Platform enabled (needs admin and a reboot; the app explains how).
- Not inside another virtual machine.
- Disk space: about 1 GB for the tools plus 1-3 GB per Android version.

## Configuration

Open **Settings** in the library footer. Settings are stored in `settings.toml` in the data folder
(every key optional; unknown keys are ignored; an invalid file falls back to the defaults with a warning).

| Setting (key) | Default | What it does |
|---|---|---|
| Component channel (`channel`) | `stable` | Newest release channel offered for components: `stable`, `beta`, `dev`, `canary`. Applies at once. |
| adb port (`adb_port`) | `0` (automatic) | Port of the app's private adb server. Automatic picks a free loopback port every time the app starts it; "Use with my tools" shows the one in use. A port you set is only a preference: if something already answers on it, another free port is used, since the app never uses a server it didn't start. 5037 (your normal adb) and ports below 1024 are rejected. Applies the next time the app starts. |
| Stop devices when the app quits (`stop_devices_on_quit`) | `true` | Stops all of this app's running devices when you quit, also those still running from an earlier session. Off: they keep running and the app finds them again at its next start. |
| Remember command history, adb and Shell tabs (`remember_history`) | `false` | Keeps the adb tab's typed lines in `history/adb.txt` and the Shell tab's in `history/shell.txt` (owner-only; lines that look like secrets are never written) so they are there after a restart. Off: the histories live in memory only, and turning it off deletes both files. |
| Saved log queries (`saved_filters`) | none | Named Logcat queries (at most 50; name up to 40 characters, query up to 500). Saved and deleted from the Logcat tab's **Saved** menu, not in the dialog; the file is readable only by you. |
| Default certificate identity (`default_identity`) | none | Settings → Certificates → **Set as default**. The identity the proxy signs with for every device that didn't choose its own. The first identity made becomes the default. |
| Per-device identity (`device_identities`) | none | The **Identity** choice in a device's Traffic tab → Certificate section. **Default** follows the default identity. |
| Intercept (`[intercept]`: `auto_forward_secs`, `responses`, `requests`, `skip_static`, `pause_when`) | `120`, `false`, `true`, `true`, empty | Set from the Intercept view of the Traffic tab, not the dialog; see **Pause and edit requests**. Whether Intercept is on is never saved: it starts off every run. |
| Highlight words (`[highlights]`: `version`, `[[highlights.words]]` with `pattern`, `regex`, `case`, `color`, `on`) | none | Edited in the Highlights tab, not the dialog (see **Highlight words everywhere**). At most 32 words of 1 to 500 characters; `color` is a preset name or `#rrggbb`. Words that look like secrets are never written, and a hand-edited secret-looking word is dropped at load. A file from a newer version is kept as it is and not shown. |
| Highlight limits | fixed | Not settings: at most 256 marks per word in a text, one list entry per word and text, 500 entries kept per word and source (the rest counted as "more"), text matched up to 1 MiB, a step limit and a 150 ms limit per word and text, and traffic matches kept for at most 16 devices. |
| Match & Replace (`[match_replace]` `rules`) | none | Edited in the Match & Replace row of the Traffic tab (at most 100 rules; see **Rewrite traffic**). Each rule is read on its own. Whether the rules apply is never saved: it starts off every run. |
| Developer panel width (`panel_width`) | `440` | Set by dragging the window edge while the panel is open, not in the dialog. 320 to 1000 points, the same for all devices. |
| Upstream proxy (`[proxy]` `upstream_host`, `upstream_port`) | none | Settings → Proxy. Where the app's proxy sends the traffic it records: **None** (straight to the servers), the presets **Burp Suite** and **mitmproxy** (both `127.0.0.1:8080`) and **HTTP Toolkit** (`127.0.0.1:8000`), or **Custom** (a host name or IP address and a port, 1 to 65535). A host that isn't this computer shows "Traffic will go to another computer". Applies at once to devices on the proxy. |
| Upstream CA file (`[proxy]` `upstream_ca`) | none | Settings → Proxy. The path of a PEM file with extra CA certificates the proxy trusts for servers (for example your upstream proxy's own CA). At most 1 MiB; a file that can't be read or holds no PEM certificate can't be saved, and the reason is shown. |
| Accept invalid upstream certificates (`[proxy]` `accept_invalid_upstream`) | `false` | Settings → Proxy. Accepts any server certificate. Switching it on asks first and shows a warning while on: anyone between this computer and a server could read and change the traffic. |
| Block QUIC when the proxy goes on (`[proxy]` `block_quic`) | `true` | Settings → Proxy. Research devices only (it needs root): blocks UDP 443 while the proxy is on, so apps use HTTPS through the proxy instead of QUIC. Each device's Traffic tab can switch it too. |
| Traffic columns (`[traffic]` `columns`) | all columns | **Columns** in the Traffic tab's **Filters and tools** section (or a right-click on a column title). Saved as the columns you hid (`no` and the name, such as `nokind`), so a column added in a later version shows by default; a list from an earlier version (the columns that were on) still works, with the new columns on. This is the shared choice, which every device follows until you change the columns in its own window (then they are that device's, see below). At least one stays on. **Reset columns** goes back to all; **Reset this device's view** forgets the device's own view settings. |
| Traffic Filters and tools open (`[traffic]` `filters_open`) | `false` | Whether the Traffic tab's **Filters and tools** section is open; remembered from the tab. |
| Per-device view settings (`ui/<device>.json`) | none | Not in the dialog: each device window remembers what you changed in it, also after a restart or a reboot of the computer. Only what you changed is saved: opening a window writes nothing, and everything you never touched follows the shared settings and the tabs' defaults. Kept once changed: the open tab; in Traffic the view (Flows, Intercept, Repeater, Findings, Map, Timeline, TLS rejections), the filter, **Filters and tools** open or shut, the columns you hid, the sort, **All devices**, the list and inspector split, **Auto scroll**, the inspector's tab and side, the Technologies sort, the Map's **Find a path** and **Group by**, and the Timeline's app; in Logcat the query, level, wrap and buffers; in Apps the filter and **Show system apps**; in Processes the filter, sort, Tree, This app only and Hide root; in Files the folder (checked again when used; if it is gone the tab starts in `/sdcard`), the sort and Columns; in Frida the trace filter, the presets and Start the app or Attach to it. Written a second after a change, and at once when the window closes or the app quits (owner-only, written whole or not at all). The columns and **Filters and tools** open or shut follow `[traffic]` until you change them in that device's window; from then on they are the device's own (the change also becomes the shared choice for devices that have none). **Reset this device's view**, in the **Columns** menu, deletes the device's file and makes its columns and Filters panel follow `[traffic]` again; the rest stays as it is on screen for this run. A save that keeps failing is logged once. **Never saved:** whether Intercept or the Match & Replace rules are on (both start off every run), Remove HSTS, the Repeater tabs, flows, bodies, selections, device output or anything secret: a filter, find text, query or folder that holds a secret (anything the secret rules match, such as a pasted token) is not saved, and the rest of the view still is; Shell and adb only keep the command history above. Block QUIC is not a view setting (it is `[proxy]` `block_quic` and the device's live state). A damaged file or one over 256 KiB loads as the defaults and is kept as `<device>.json.bad`; deleting a device deletes its file, and cloning copies it. Column widths are not kept (egui keeps them only for the session). |
| Trust the proxy certificate after boot (`ca_installed` in the device's `aemu.toml`) | `false` | Set by **Install certificate**, **Re-apply** or turning the proxy on for a Research device; cleared by **Stop trusting on this device** and by revoking the identity it used. While set, the certificate is installed again after every boot of that device. Not copied by Clone. |
| Where CA private keys are kept | the `keys/` folder | Not a setting: every private key is a file only your user can read (0600 in a 0700 folder on macOS; on Windows an access list that allows only your user, wherever the data folder is) in the data folder's `keys/` folder, so no Keychain password prompt appears. Version 1.0.0 kept them in the macOS Keychain or Windows Credential Manager: the first time such a key is needed the app moves it into `keys/` and deletes it from the Keychain (macOS may ask for your password that one last time: click **Allow** or **Always Allow**; if you deny it, nothing changes and the app asks again next time). Nothing is written to the Keychain any more. See [SECURITY.md](SECURITY.md). |
| Chrome graphics fix (`chrome_fix` in the device's `aemu.toml`) | on (Research devices) | The library's **⋯** menu → **Chrome graphics fix (turn off Vulkan in Chrome)**, per device, also while it runs. Writes Chrome's command line `_ --disable-features=Vulkan` after every boot; off removes it again if unchanged. Play Store devices: off, "Needs root (Research devices)". See Troubleshooting. |
| Frida version | 17.32.1, pinned | Not a setting: the app offers exactly this Frida release, with the size and SHA-256 of each file fixed in the app, and refuses anything else. A later version of the app may pin a newer one, which then shows as an update in Components. Downloaded only from the Frida tab after you accept its license; kept in the app's own SDK folder (`sdk/frida/…`) and copied to a device (root-owned, under `/data/local/tmp/aemu-frida/`) only when you use it. |
| Frida's server | off | Not saved: **Run the server** in the Frida tab starts it for that device run only, on a random port of the device's own 127.0.0.1 with a fresh token. It stops with the switch, the window, the device or the app, and never starts by itself. Its health is checked every 10 seconds while it runs and the tab shows. |
| Frida runs and traces | at most 4 runs per device, one per app | Not settings. A trace keeps at most 20,000 calls and 16 MiB; each device keeps its last 8 traces until the app quits (the oldest ended one goes first). Arguments are cut to 256 characters, at most 8 per call. Lines over the rate (500 a second from the device) or too long are dropped and counted. **Save session…** can include them (all attachments together at most 256 MiB). |
| Unpinning outcome window (TLS rejections) | 60 seconds | Not a setting: after **Unpin and restart this app**, the card waits up to 60 seconds for the app's next connection before saying "No new connection yet. Use the app to make one."; "Unpinning didn't start" shows when no run appears within 10 seconds. |
| Workspaces (`workspaces/` in the data folder) | none | Not a setting: one owner-only folder per workspace (`workspace.json`, `scripts.json`, `notes.md`, the public `identity.pem`, `traffic/`, `captures/`). At most 500 workspaces, 32 traffic recordings and 64 captures in one, notes up to 256 KiB, a name up to 80 characters. |
| Workspace import limits | fixed | Not settings: a `.aemuworkspace` file may hold at most 128 entries, 32 GiB in all and 2 GiB per capture; a workspace's own folder is never read from the file's names. |
| Reopen wait for a device | 180 seconds | Not a setting: how long **Open…** waits for the device to finish starting before a step is marked as failed. |
| Your Frida scripts (`scripts/` in the data folder) | none | Not a setting: the Frida tab's **Scripts** keeps each script as an owner-only file `s-<name>.js` (name: lower-case letters, digits and `-`, 1 to 48 characters). At most 200 scripts of 256 KiB of UTF-8 each, written whole or not at all. Never fetched from the internet, never in a session or workspace. |
| Script runs | fixed | Not settings: a script run counts toward the 4 runs per device and one per app; Research devices only; a question before every run with the SHA-256 of the saved text; the packed script at most 1 MiB; `console` and `send` at most 200 lines a second (the rest counted as dropped); each output line at most 4 KiB; the last 2 000 lines kept per run, never saved or logged. |
| Exported-component launcher | fixed | Not settings: action and categories of `A-Z a-z 0-9 _ . $`, at most 256 characters, at most 8 categories; data a URI with a scheme, at most 4 KiB; at most 16 extras (key at most 128 characters, value at most 4 KiB); provider path at most 512 characters; projection, selection and sort at most 4 KiB each; each run stops after 20 s and shows at most 256 KiB of output. Research devices run it as the shell user (`su 2000`). |
| AI connection port (`[mcp]` `port`) | none until first use, then a random port from 49152–65535, kept | Settings → **AI connection** → **Port**, changeable only while the connection is off; 1024 or higher. A port in use is an error that names it; the app never moves to another port. Whether the connection is on is never saved: it is off at every start (see [AI connection: what it exposes](#ai-connection-what-it-exposes)). |
| AI connection token (`keys/mcp-token.key`) | made on first use | Not a setting: 32 random bytes kept in an owner-only file, never in `settings.toml`, never shown and never logged. **Copy connection details…** copies it after a question; **Replace token…** makes a new one and ends every open session. |
| AI connection limits | fixed | Not settings: at most 8 sessions (each closed after 30 minutes unused), 10 requests a second and 4 at once per session (more get 429), request bodies 64 KiB and headers 16 KiB, each tool call 10 s, each answer 256 KiB; `logcat` at most 500 lines, traffic pages at most 200 rows, bodies 64 KiB each side, a method 256 KiB, lists 2 000 rows. **Activity** keeps the last 200 calls of this run in memory. |
| APK signing key (`keys/apk-signing.key`, `signing/cert.der`) | none | Not a setting: an RSA 3072 key made only when the first **Create patched APK…** asks and you agree, kept in an owner-only file; its public certificate is `signing/cert.der`. **Replace signing key…** warns first (an app patched with the old key then needs an uninstall to update); **Export signing certificate…** saves the public certificate. The key is never in settings, logs, workspaces or exports. |
| Patched APKs (`patched/`) | none | Not a setting: each **Create patched APK…** writes `<package>-<versionCode>-<time>.apk` (and its re-signed splits) here, owner-only. Never cleaned on its own; the workbench's **Patched APKs** list shows the total size with **Reveal** and **Delete…**. |
| Workbench notes (`annotations/a-<sha256>.json`) | none | Not a setting: your renames, comments and bookmarks per exact build (the SHA-256 of `base.apk`), owner-only, written whole or not at all. At most 10 000 renames, 10 000 comments of 4 KiB, 500 bookmarks (names of 200 characters) and 16 MiB per file; a renamed name at most 128 characters. |
| Saved locations and SMS senders (`ui/<device>.json`) | none | Not settings: the Device tab keeps up to 50 saved points, the last 10 SMS senders and which of its groups are open, in the device's view settings. SMS text is never saved. |

**Data folder:** `~/Library/Application Support/AndroidEmulator` (macOS),
`%LOCALAPPDATA%\AndroidEmulator` (Windows); set the environment variable `AEMU_DATA_DIR` to use
another folder. It holds `sdk/` (the app's own Android SDK), `avd/` (devices), `android-user-home/`
(the private adb key), `sessions/`, `logs/`, `certs/` (public certificates and the identity list),
`keys/` (the identities' private keys, one owner-only file each), `captures/` (pcap files), `tmp/` (traffic bodies too big
for memory, database copies, removed when no longer needed), `proxy/` (a note of the proxy value the
app set on each device, so a crash can be cleaned up), `history/` (only with Remember command
history on), `ui/` (each device window's view settings, one `<device>.json` each), `workspaces/` (one folder per assessment workspace, owner-only), `backups/files/<device>/` (backups of files and databases you saved to a device, owner-only), `scripts/` (your Frida scripts, owner-only), `annotations/` (workbench notes per APK, owner-only), `patched/` (patched APKs, owner-only, never cleaned on their own), `signing/` (the public certificate of your APK signing key) and `settings.toml`. Each open workbench keeps its copy of the APK in `tmp/apk-<hex>/`, removed with its window. Folders and files the app creates there are owner-only. The app never reads or writes an
existing Android SDK or `~/.android`.

**Logs:** emulator output goes to `logs/emulator-<device>-<time>.log`; the 10 newest per device are kept.
The app's own log is `logs/app.log` (readable only by you; each start begins a new one and the
previous four are kept as `app.1.log` ... `app.4.log`). Tokens never appear in it: every entry is
checked against the secret rules before it is written, and matches (private-key blocks included)
show as `[redacted]`; an entry still longer than 64 KiB after that is cut and ends in `…[cut]`. The
emulator's own `emulator-*.log` files are not redacted.

**Emulator flags:** every device starts with `-grpc <port> -grpc-use-token -qt-hide-window -port
<console> -no-metrics -crash-report-mode never`, so the emulator sends no usage statistics or crash
reports to Google. Research devices, and every **Start with capture**, also get `-feature
-WiFiPacketStream` (Wi-Fi on the emulator's own network, where captures see it), and a start with
capture adds `-tcpdump <file>`. On a Play Store device, whose network differs between the two
kinds of start, a start with capture also adds `-no-snapshot-load -no-snapshot-save`, so it is a
real boot and its quick-boot and named snapshots stay those of normal starts.

**One instance:** only one copy of the app runs at a time; starting a second one says
"AndroidEmulator is already running".

**Screenshots and recordings:** saved in `~/Pictures/AndroidEmulator` (Windows:
`%USERPROFILE%\Pictures\AndroidEmulator`) as `<device>-<YYYYMMDD-HHMMSS>.png` / `.webm`. The
time in the file name is UTC.

**Exports:** exported APKs and app data go to `Downloads/AndroidEmulator` (macOS
`~/Downloads/AndroidEmulator`, Windows `%USERPROFILE%\Downloads\AndroidEmulator`), named
`<package>-<YYYYMMDD-HHMMSS>.apk` (a folder of that name for apps split into several APKs) and
`<package>-data-<YYYYMMDD-HHMMSS>.tar` (time in UTC); an existing file is never
overwritten (a number is added). There is no setting for this folder yet. If the Downloads or
Pictures folder can't be found, saving says so instead of writing somewhere else. Temporary `.pull`
folders that an app killed during a pull left in `Downloads/AndroidEmulator` are removed at the
next start once they are an hour old.

**Files, viewer and search caps** (fixed in the app; there are no settings for them yet, only
**Settings → Backups of edited files**, which shows the backups' number and size with **Delete
all…**; the Files tab's folder, sort and columns are the per-device view settings above):

| What | Cap |
|---|---|
| Edit | A file up to 4 MiB opens in memory and can be edited; a larger file opens read-only, paged in 64 KiB pages (at most 1 MiB kept, 16 pages per request) |
| Undo | 1 000 steps and 64 MiB per file |
| Colours | The first 1 MiB of a text; each colouring pass has a step limit |
| Secret marking in the editor | 10 000 matches, then "Secret marking stopped after 10 000 matches" |
| Find | A pattern of 1 KiB, 100 000 matches counted; Replace all refused past 4 MiB |
| Decode | 4 MiB in, 4 MiB out |
| Hex | Copy as…: 1 MiB; Strings: 50 000 runs of at most 256 characters; a byte pattern of at most 256 bytes; 10 000 hits; byte diff 10 000 ranges |
| Backups of edited files | 200 files and 1 GiB per device (oldest out first), owner-only, on your computer |
| Search in files | 1 GiB read (ceiling 16 GiB), 50 000 files (ceiling 1 000 000), 2 000 matches and 50 per file, largest file 16 MiB (ceiling 16 GiB), depth 64, 16 name filters of 256 characters; skipped files have their own 16 GiB allowance and don't count toward the bytes read |
| Properties | Folder item count stops at 1 000 000 |
| Upload | A free name up to `name (99).ext`, else the item is refused |
| Download | 2 GiB or 100 000 items for a folder, and at least 1 GiB of your disk left |

**Workbench caps** (fixed in the app; no settings):

| What | Cap |
|---|---|
| Windows | At most 4 workbenches open at once ("Close a workbench window first") |
| Hex | Pages of 64 KiB, at most 16 kept (1 MiB); a compressed entry is unpacked once into the workbench's folder, at most 1 GiB and only with enough free disk; search for hex bytes with `??` (at most 256 bytes) or text (UTF-8 or UTF-16, at most 256 bytes once encoded), at most 10 000 hits and 30 s |
| DEX files | `classes.dex` to `classes64.dex` in the base and splits, plus entries that start like a DEX file; each at most 128 MiB; versions 035 to 041 (041 containers: at most 64 DEX files inside); 256 MiB of parsed code kept in memory per workbench, least recently used out |
| Code | 2 000 classes to a page, 64 methods to a request; at most 65 536 instructions shown per method ("… N more instructions") |
| Strings search | Strings, classes, methods, resources and native strings; a pattern of at most 1 KiB; at most 2 000 hits with 512-character snippets; 30 s |
| Resource strings | At most 200 000 values, every configuration |
| Cross-references | Built on first use: at most 8 000 000 references, methods over 262 144 code units skipped, 120 s; past a limit each answer says "Partial: …"; at most 2 000 uses listed |
| Native libraries | At most 256 libraries of 128 MiB each, 100 000 symbols (names cut at 1 024 bytes), 50 000 strings and 2 MiB of string text per library; tables in pages of 5 000 rows |
| Disassembly | One function per request, at most 64 KiB and 16 384 instructions; AArch64, x86-64 and x86 only |
| Smali editor | One class of at most 4 MiB of text (lines of 64 KiB, 10 000 methods); at most 200 errors listed |
| DEX writer | At most 255 parameters a method (proto), 65 536 call sites and 65 535 method handles; 512 MiB of output; an unchanged `const-string` that would point past 65 535 is refused |
| mapping.txt | At most 32 MiB, lines of 64 KiB (longer ones skipped and counted), 10 000 renames kept |

**Research toolkit caps** (1.5.0; fixed in the app, no settings):

| What | Cap |
|---|---|
| Routes (GPX, KML) | 8 MiB, 20 000 points, 64 tracks, 64 levels of nesting; sent to the GPS at most once a second; speeds 1×, 2×, 5× and 10× |
| Network conditions | Speed 1 to 1 000 000 kbps; delay 0 to 60 000 ms (`min ≤ max`) |
| Frida runs | Still at most 4 per device and one long run per app; a short listing, memory search or keystore read may run beside it (one per app) |
| Classes | 20 000 class names, 2 000 classes with methods, 200 methods a class, 100 000 methods; at most 64 overloads watched |
| Watched calls | 200 calls a second sent (the rest counted as dropped); the last 5 000 calls per run, 16 KiB each, 64 MiB per device ("Older calls removed"); backtraces of 16 frames; memory only |
| Memory search | Ranges of at most 512 MiB, 4 GiB in all, 1 000 hits, 60 s |
| Keystore | 500 entries; Also watch key use at most 30 minutes |
| Loaded code | 16 dumps and 512 MiB a run, 128 MiB each |
| Provider probes | 32 columns, values and where clauses of 4 KiB, 256 KiB of output |
| Activity sweep | 200 activities at a time, 20 s per launch, a screenshot after 2 s, 360 px thumbnails |
| Deep links | 2 000 link forms |
| UI tree | 8 MiB of dump, 20 000 nodes, 128 levels, 8 KiB per value, 512 windows |
| Not an issue | A reason of 1 to 500 characters; 5 000 per workspace |
| Lab packs | 1 MiB, 200 challenges, 3 hints each, 20 apps; notes 64 KiB per challenge |
| Per-app redirect | 8 apps per device; the "not captured" count read every 5 s |

**Proxy:** each device on the proxy gets its own listener on `127.0.0.1` at a random port (shown in
its Traffic tab); the device reaches it as `10.0.2.2:<port>`.

## How to

**First run.** Start the app. Read and accept the license (the Accept button unlocks after a short delay), check that acceleration shows Ready (on Windows follow the steps if it says
Needs setup), then click Download and install. Progress is shown; every download is verified
before it is unpacked.

**Create a device.** In the library choose New device: pick Play Store or Research, phone or tablet,
the Android version, the device and a name. Hardware (RAM, cores, storage) is under Advanced. The
system image is downloaded first if needed.

**Create a workspace.** A workspace keeps one assessment together: a device and its start snapshot,
the certificate, proxy and rules, traffic, captures, traces and notes. In the library, below the
devices, choose **New workspace** (or **New workspace from this device…** in a device card's **⋯**
menu). Give it a name (at most 80 characters; a name that looks like a secret is refused), pick the
device, or **No device** for a workspace that holds only traffic, captures and notes, and pick its
start snapshot, or **None: normal boot**. The workspace names the snapshot; the snapshot itself stays
with the device and is never copied. A workspace made from a device's own menu (its card's **⋯**, or
the Workspace tab's **New workspace from this device…**) opens on that device at once when its window
is open, with no reopen steps, since it records the device as it is; its first Save holds what the
device recorded in this run. If the device's window is closed, or another workspace is open on it,
the workspace is only created and a message says so: open it from its card. Each workspace has a card with its device, the number of
traffic recordings and captures, its size and when it last changed. **Device missing** means the
device it was made for isn't on this computer (deleting a device never deletes a workspace),
**Imported** that it came from a file, and **Open on <device>** that it is open on that device now.
If a recording or capture file was missing when the app started (after a crash, or removed by hand),
it is taken off the workspace's list and the card says so ("1 missing file taken off the list").
A card's **⋯** menu has **Rename…**, **Export…**, **Show in Finder** (Explorer on Windows) and
**Delete…**, which asks first and deletes the workspace's traffic, captures and notes but not the
device or its snapshots (it is off while the workspace is open on a device). A **Damaged** workspace
(its files can't be read) offers only Delete. **Import…** takes a `.aemuworkspace` file or a
`.aemutraffic` traffic recording, which becomes a new workspace without a device; an imported name is
shown as plain text only.

**Reopen a workspace.** Choose **Open…** on a workspace's card. A dialog lists what opening it would
do, one check box per step, and nothing happens until you click **Open**: that click is your consent
to the ticked steps, which run in this order.

- **Upstream proxy** (only when it differs from yours): sends all proxied traffic through the
  workspace's upstream proxy, and says so when that means accepting any server certificate. Your
  upstream CA file stays as it is.
- **Match & Replace rules** (only when they differ): replaces your rules with the workspace's.
- **Intercept settings** (only when they differ): replaces the pause condition, sides, static skip
  and auto-forward time.
- **Certificate identity**: makes the device use the workspace's identity. A workspace from another
  computer can't bring its identity along: the step is off and says so.
- **Start from the snapshot** (a stopped device), or **Load the snapshot** on a running device, which
  is never ticked for you because it throws away the device's current state. A snapshot that is gone
  is noted, and the device starts normally.
- **Install the certificate** on the device, only where the workspace had it installed. The step
  names the identity it installs: unticking the identity step makes it install the device's own one.
  Play Store devices install it in Android's settings instead.
- **Turn the proxy on.** On a Research device this also installs the device's certificate, as the
  proxy switch does; the step says so when the install step won't run.
- **Show the saved traffic**: the newest traffic recording, read-only (its traces too). Live
  recording carries on.

**Match & Replace, Intercept and Remove HSTS stay off**, and Frida runs are never started: turn them
on yourself. A workspace of your own ticks the steps it recorded; an **imported** workspace ticks only
the start and the saved traffic, so nothing from someone else's file changes this computer unless you
tick it. **Details** (collapsed) lists the workspace's rules by name, its Intercept pause condition
and the upstream proxy before and after. If the device has changed (another API level, ABI or kind),
the differences are listed and **Open** stays off until you tick **Use it anyway**. If the device is
missing, pick another device of the same kind (each with its differences), **Create a matching
device…** (the new-device wizard with its kind, profile, Android version and ABI filled in), or
**Open without a device**, which shows only the saved traffic. A workspace made without a device
opens only its saved traffic. While the steps run, each row shows how it went (a skipped step says
why); the device's window opens once it has started, and **Close** appears when all are done.

**Save traffic to a workspace.** While a workspace is open on a device, the developer panel shows
"Workspace: Bank app · 120 flows not saved" above its tabs, with **Save**, and the **Workspace** tab
(the last tab) has the same **Save** with what isn't saved yet. Traffic, traces and captures are
saved only when you click Save: each Save writes one new traffic recording with this device's flows
since the last Save and its Frida traces not saved yet, and copies its finished captures made since
the workspace was created (at most 64; for an imported workspace, since it was imported). Closing a
workspace and opening it again on the same device in the same run carries on from the last Save; after
**Clear** in the Traffic tab, the device's flows count as new again. Nothing new means nothing is written. Flows still streaming,
traces still recording and captures still being written are left for the next Save, and the result
says so ("1 trace still recording stays unsaved", "2 captures didn't fit (at most 64)"). Under
**Traffic**, each recording shows when it was saved, its flows and traces as recorded in the file,
and its size, with **Open read-only** (the Traffic tab shows it as an opened session) and
**Remove…**. Under **Captures**, each capture shows the file it came from and its size, with
**Summary** (the Traffic tab's Raw capture section shows it), **Show in Finder / Explorer** and
**Remove…**. Closing the device window, quitting, or **Close workspace** with unsaved flows, traces
or captures asks first: **Save and close** (or **Save and quit**) waits for the Save and stays open
with the error if it fails; **Close without saving** (or **Quit without saving**) and **Cancel** do
what they say. If the unsaved items can't be counted, it asks anyway. When the Save leaves something
unsaved for a later Save (a flow still streaming, a trace still recording, a capture still being
written), the window stays: the prompt lists them, for each workspace at quit, and offers **Close
anyway** (or **Quit anyway**) and **Cancel**. Captures or traces that didn't fit the workspace's
limits don't stop a close or a quit (another Save couldn't add them either); the tab's Save result
lists them, and captures past the 64 limit don't count as unsaved. Without a workspace, the tab
offers **New workspace from this device…** and **Open a workspace…** (the library). **Advanced**
(collapsed) lists the settings the workspace recorded (device, start snapshot, certificate, proxy,
rules, Intercept), **Add traffic file…** (adds a `.aemutraffic` file as a recording, after checking
it), and **Close workspace** (ends its link to this device after asking about unsaved items, as
closing the window does; the window and the workspace stay).

**Keep notes.** The Workspace tab's **Notes** field is plain text, saved a second after you stop
typing and when the window closes. It is never rendered: `<b>` or `# heading` stay as you typed
them. Notes are limited to 256 KiB; text past that is cut, and the field says so.

**Run a saved Frida plan.** Run Unpin or Trace on apps in the Frida tab, then choose **Update scripts
from current** under the Workspace tab's **Advanced**: the workspace records your Match & Replace
rules, your Intercept settings and, for each app you ran (the 16 most recent), whether you unpinned it
and which presets you traced. Under **Frida plan**, each app has **Run unpin** and **Run trace**
(which starts the app). They are off on Play Store devices, on a stopped device and before Frida is
downloaded, with the Frida tab's reason shown under them. Nothing runs until you click.

**Export a workspace.** Choose **Export…** in a workspace card's **⋯** menu. The dialog lists every
traffic recording (size and flows) and capture (size and the file it came from) with a check box, all
ticked, and **Include notes** (ticked), with about how large what you ticked is before compression. A recording or capture
larger than an import accepts is shown unticked with the reason, and can't be exported. Match &
Replace rules that look like they hold a secret (a token, a key, a password) are left out unless you
tick **Include N rules that look like they hold secrets**; an Intercept pause condition that looks
like a secret is left out the same way, and that box brings it back too. If your notes contain text
that looks like a secret, the dialog names the kinds it found ("Your notes contain text that looks
like: aws-key"), never the text. Two notes are always shown: traffic, traces and captures are
exported as recorded and can contain passwords, tokens, cookies and personal data; private keys are
never exported, and the certificate is included so the receiver can check its fingerprint. The start
snapshot isn't included: it is part of the device, and the dialog names it and its size. **Export…**
asks where to save the `.aemuworkspace` file, which is always a new file: an existing one is refused,
never replaced. The dialog then shows the progress; you can close it and the export carries on, with
a message when it is saved. The file is a zip; the traffic recordings inside are `.aemutraffic` files
themselves, so an outside zip tool needs a second unzip to read them.

**Import a workspace or a traffic session.** Choose **Import…** in the library's Workspaces section and
pick a `.aemuworkspace` file, or a `.aemutraffic` traffic session saved from the Traffic tab (it
becomes a new workspace without a device, with the session as its first recording). The file is
treated as untrusted: only the names a workspace uses are read, each within a size limit, and
everything is shown as plain text. A dialog then says what the import made and what it left out:
entries that weren't part of a workspace ("3 entries weren't ours and were skipped"), recordings or
captures the file named but didn't hold ("1 recording was missing: t-…"), notes cut at 256 KiB, and a
certificate that didn't match its fingerprint (dropped). **Open…** goes on to the reopen dialog, where
an imported workspace ticks nothing that changes this computer (while another workspace's steps are
still running, it waits: a message says to open it when that has finished); **Close** leaves it in
the library. An imported workspace counts as created when it was imported. A
file whose workspace details look like they hold a secret isn't imported, and the error says so.

**Pick an app once.** In the Apps tab open an app's `...` menu and choose Use as app context. A
chip with the package name appears next to the tabs (the x clears it; hover shows what it scopes),
and the Files tab gains two quick links, This app's data (`/data/data/<package>`; on a Play Store
device it opens only for debuggable apps) and This app's storage (`/sdcard/Android/data/<package>`).
The context belongs to that device window and is cleared when the device stops.

**App details.** Press **Details** on an app's row (or choose it in the **...** menu) to open the
app's detail view in place of the list; **Back** returns to the list. At the top is an info card
read from the device with `dumpsys package`: version name and code, target and minimum SDK, UID,
the installer, first install and last update times, code path, data folder and signing certificate
digest ("–" where the device gave nothing). **Debuggable** and **allowBackup** show as coloured
chips (and **Test only** and **System** when they apply), since they decide what can be read from
the app's data. **Use as app context** scopes the other tabs to the app, and the **Data** section
opens the app's data or storage folder in the Files tab. On a Play Store device the data link is
disabled, with the reason as hover text, for an app that isn't debuggable (there is no root to open
it); the same link in the Files tab follows once the app's details have been read. Everything shown
comes from the device's own report (an app can influence what is said about itself), as plain text
cut to a safe length. Whether an app is debuggable is decided by asking the device (`run-as`), not by
the flag in the report, which an app can influence; if the report has repeated or extra lines the
card says "This app's report contains extra lines; values may be forged" and shows none of its flags.

**Read an app's manifest and permissions.** In an app's detail view open **App analysis**. The app's
APK files (the base and its splits) are copied from the device into a private temporary folder, read
and removed again; the report is kept for the session, so opening it again is instant until the app
is updated. **Manifest** shows the package, version, minimum, target and compile SDK and the flags
that matter (debuggable, allowBackup, cleartext HTTP, the network security config), then notes on what
Android reads differently from what the file seems to say. If part of the app could not be checked
(a cut list, an unreadable network security config) the report says **Incomplete** in words and shows
the most exposed reading. **Show manifest** opens the manifest as text with **Find** (lines containing
the text, with their numbers). **Permissions** counts them by class (dangerous, signature, normal,
custom, another app's) and lists each with its class and protection level; **Exported components**
lists activities, services, receivers and providers other apps can reach, with the word
**Unprotected** where no permission (or only one any app can get) guards them; **Package** shows the
size, SHA-256 (with Copy), signing schemes, dex files, native ABIs, the largest files and the splits.
Click a row, or press Enter on it, to copy its name. **Analyze an APK file...** in the Apps tab header
opens the same report for an `.apk` on this computer, in its own window, with no device. Everything
comes from the APK, which is untrusted: it is shown as plain text, with control and direction
characters made visible, cut to a safe length. If two analyses are already running you are told to try
again in a moment. Under the components, the collapsed **Workbench** section reads the app's code the
first time you open it and shows its counts (DEX files, classes, methods, native libraries, JNI exports,
likely secrets, and any DEX file Android doesn't load); **Open in workbench** opens the app (or, in an
"Analyze an APK file..." window, the file) in a workbench window.

**Launch an exported component.** In an app's **App analysis**, open **Exported components**: each
exported activity has **Launch** (and **Open link…** when one of its intent filters is a browsable VIEW
filter, a deep link), each receiver **Send broadcast**, each service **Start service** and each provider
**Query provider**. A click opens one form under the list. Launch, broadcast and service take an
**Action**, **Categories** (separated by commas, at most 8), **Data** (a URI with a scheme) and, under
the collapsed **Extras**, up to 16 typed extras (String, Int, Bool or Uri, sent as `--es`, `--ei`,
`--ez` or `--eu`). **Open link…** starts with the first example link the filters give and lists the
others with **Use** (path patterns are shown as text); the link goes to this app only. **Query
provider** takes one of the provider's authorities, a **Path**, and under the collapsed **Projection,
selection, sort** three fields that are sent as typed to the app's provider. **Command** shows the
exact line that runs, and it changes as you type; a field that breaks its rule shows its name and the
rule there instead, and **Run** stays off. **Run** runs it once and shows the time (24-hour), the exit
code and the output (plain text, at most 256 KiB, stopped after 20 s). On a Research device the command
runs as the shell user through `su 2000`, never as root, and the form says so; if su can't switch,
nothing runs. Only components of the app's own report can be launched; an "Analyze an APK file..."
window shows the buttons off with "Install the app on a device to launch its components".

**Open an APK in the workbench.** The workbench is a window for reading one APK in depth, read-only.
Click **Open APK in workbench…** in the library's footer and choose an `.apk` file: the app copies it
into a private temporary folder (the file itself is never read in place) and opens a window titled
"Workbench: " and the file name. At most four workbenches can be open; a fifth window says "Close a
workbench window first". The left side lists the APK's entries with their sizes (a **DEX** badge marks
DEX files, also ones hidden under another name, and **odd name** marks names with control characters,
`..` or the like), one link per APK for its raw bytes, and a line of counts (DEX files, classes,
methods, native libraries, JNI exports, likely secrets). DEX files Android never loads (found only by
their content, or named past a gap such as `classes3.dex` without `classes2.dex`) are listed under
"not loaded by Android". When the list is capped it says how many entries aren't listed. Click an
entry to open it in the **Hex** tab (a large compressed entry is unpacked once, with a note while it
runs): rows of 16 bytes with Go to, Find (hex bytes with `??`, text or UTF-16) and a selection to
copy; the bytes are read in 64 KiB pages and a part that can't be read says so with **Retry**.
**Manifest** shows the decoded `AndroidManifest.xml` as text with **Find** (it says when it was cut).
**Resources** lists every resource value, 200 to a page with **Previous** and **Next**, with a note
for an APK whose resources couldn't be read and when the list stopped at 200 000 values. **Strings**
searches the DEX strings, classes, methods, resource values and native-library strings (tick the
kinds): **Text** (with **Match case**), **Regex** (at most 1 KiB), or **Find likely secrets**. Hits
show their kind, the text around the match with the match marked in blue and a likely secret in
orange (plus the words "Likely secret"), and where it is; at most 2 000 are shown. **Find uses** on a
string or class lists where the code uses it in the **Xrefs** tab (the first time builds an index,
which can take a while on a large app); **Open** on a class or method shows its class in the **Code**
tab. **Back** and **Forward** (⌘[ and ⌘], Ctrl+[ and Ctrl+] on Windows) step through the places you
opened, at most 100 each way, and the breadcrumb above the tabs shows where you are (APK › entry, or
package › class › method); click a part to go there. Closing the window removes its copy; so does
quitting the app, and a workbench of an installed app is closed (with a note) when that app's report
shows it was updated on the device. Everything comes from the APK and is shown as plain text, cut to
a safe length.

**Read a method as smali or Java-like.** In a workbench, open the **Code** tab: the left column lists
the packages with their class counts; click one to list its classes, 2 000 to a page with
**Previous** and **Next** (a class that couldn't be read whole says "partly unreadable"). Click a
class to see its header, fields and methods, 64 methods to a page with **Previous methods** and
**Next methods**, as **Smali** or **Java-like**. Click a method's `.method` line to open that method
alone, then switch between **Smali** (exact, in baksmali's syntax), **Java-like** (a reading aid,
never compilable: registers stay variables and anything it can't rebuild is kept as `// smali:`
lines) and **Hex** (the method's code item: a 16-byte header, then its instructions). Switching keeps
the instruction you were reading at the top. References in the code are drawn as links: click a class
or method to open it (Back returns), a field to open its class, a string to list its uses, or a label
(`:cond_0`, `:goto_1`) to scroll to it in the same method; right-click a link for **Find uses** and
**Copy**. The method's header has **Who calls this**, **Hook this** and **Copy as smali** (also from
the Java-like view; it copies the whole method's smali as printed here, where control characters in
names show as symbols and invisible ones are left out, and says so). **Hook this** makes a Frida script that logs each call of that exact overload
(its parameter types filled in): a workbench opened from an installed app hands it to that device's
window, whose **Frida** tab opens with the template and a **Copy** button; a workbench opened on a
file has no device, so the template is copied to the clipboard and the window says "Template
copied". **Hook this** is off, with the reason under it, when the hook couldn't name exactly the
method shown: a static initializer (`<clinit>`), a name holding characters such as `(`, `)`, `;` or
`->` that obfuscators use to make the method read as another one ("This method's name can't be
hooked exactly"), or a name over 1 024 characters ("A name is too long for a hook template").

**Find who calls a method or uses a string.** **Who calls this** on a method, **Find uses** on a
link's right-click menu, or **Find uses** on a Strings hit opens the **Xrefs** tab with every use
found: the method that calls, reads, writes or uses it (drawn as a link), the instruction's offset and
the DEX file. Click a method to open it in the Code tab scrolled to that instruction (a field's
static value opens the field's class). The first query builds an index of the app's code, which can
take a while on a large app; at most 2 000 uses are listed. When the index stopped at a limit (a huge
method, too many references or its time limit), each limit is listed as "Partial: …", because some
uses may be missing. A query that failed has **Retry**.

**Inspect and disassemble a native library.** In a workbench, open the **Native** tab: it lists every
`lib/<abi>/*.so` in the APK with its ABI, size and counts (exports, imports, needed libraries, JNI
functions, and whether it has `JNI_OnLoad`), or why it couldn't be read. In a workbench of an
installed app, the libraries for the device's own ABI come first, marked "this device". Click a
library to open it, then switch between **Sections**, **Symbols**, **Imports** (the needed libraries,
then the undefined symbols), **Exports** and **Strings** (printable text in the data sections, sorted
by address; a string that crosses a segment boundary is shown in parts). Each table comes in pages of
5 000 rows with **Previous** and **Next**, and **Filter** narrows the page shown by name, detail or
hex address. `Java_*` exports are highlighted with their decoded Java `class.method`, and
`JNI_OnLoad` is marked. A table that couldn't be read says so (for example "The symbols couldn't be
read, so none are listed"), and a list cut at a limit says what was left out. **Disassemble** on a
function row, or an address typed in hex under **Disassemble at**, shows that function (AArch64,
x86-64 or x86; at most 64 KiB, with "… cut at 64 KiB" past it) as address, bytes, instruction and
note; branch and call targets are links that open the target (Back returns). 32-bit ARM libraries
aren't disassembled ("ARM32 isn't disassembled"). **Hook this** is on every function row of
**Symbols** and **Exports** and on every disassembly header, exported or not (also a disassembly
started at an address). It makes a Frida script that hooks the function at its offset from the
library's load base, taken from the analysed file (never typed), and logs each call; it is handed to
the device window's **Frida** tab or copied, as for a method. The script waits for the library with
no time limit (already loaded, else Frida's module observer, else a hook on `android_dlopen_ext`),
and before it attaches it checks that the app runs the library's ABI ("This library is for …; the
app runs as …") and that the first 8 bytes at the offset are the analysed file's ("The code at this
offset differs from the analysed file"), so a wrong split, a packed library or an updated app is
never hooked. It is off, with the reason under it, for a data object and for ARM32 libraries.

**Download Frida.** Frida works on Research devices only (a Play Store device's **Frida** tab says
"Frida needs root. Use a Research device.", and its bypass buttons and **Run** are off with that reason; scripts can still be written there). Open the **Frida** tab and click
**Download Frida 17.32.1…**. Frida's license (wxWindows Library Licence 3.1) opens in full in a box
you can scroll; **Accept and download** unlocks after a short moment, and **Cancel** closes it without
downloading anything. Accepting records the license like the Android licenses, then downloads Frida's
server and inject tool for the device's ABI from Frida's GitHub releases (frida.re), checks each
against its pinned size and SHA-256 before it is unpacked, and shows the progress in the tab
("Downloading Frida…" until both have ended; the button stays away meanwhile). The status line then
says "Frida 17.32.1 downloaded". Nothing is put on the device until you use it. The tab's sections
(Frida, Server, Apps, Runs, Scripts) fold away with a click on their titles, and the trace view below keeps
its pager and the selected call on screen in a short window. **How to use Frida**, at the top of the
tab (closed until you click it, also on a Play Store device), walks through these steps in the app.

**Run Frida's server.** In the **Frida** tab's **Server** section turn on **Run the server**. The app
copies the server to the device (root-owned, checked by hash), starts it on a random port on the
device's own 127.0.0.1 with a fresh token, and says "Running on the device's 127.0.0.1:<port>"; if it
stops answering it says "Not responding: <reason>" with **Restart**. **Use with my tools…** asks you
to confirm ("Anyone with this token and access to this device can control every app on it.") and
then copies the `adb forward` command and the token for your own Frida tools to the clipboard. The
token is never shown on screen or written to a log. The server stops when you turn the switch off,
close the window, stop the device or quit.

**Bypass certificate pinning.** In the **Frida** tab's **Apps** section choose the app, then click
**Unpin and restart**. The app is force-stopped and started again with Frida's pinning bypass
(OkHttp, TrustKit, Conscrypt's TrustManager, WebView and the Network Security Config; not Flutter or
other native TLS). Its row under **Runs** shows the
state, the number of hits (pinning checks that were bypassed) and, when you open it with the
triangle or the app's name, which hooks were placed and which weren't found. With the proxy on and
the CA installed, the app's HTTPS traffic then shows in the Traffic tab. **Stop** ends the run; at most
four runs (bypasses, traces or scripts) can be active per device, one per app. A bypass of an app
that already has one restarts it with both: **Unpin and restart** after **Bypass root detection**
runs Unpin and root detection together, in one run. The hooked list, the hits and a trace's calls
show while the run runs (frida-inject writes under a terminal on the device, so nothing waits for a
buffer to fill), and **Stop** keeps the last lines it wrote while stopping.

**Bypass root detection.** In the **Frida** tab's **Apps** section choose the app, then click
**Bypass root detection** (next to **Unpin and restart**). The app is force-stopped and started again
with root hidden from it: every RootBeer check answers "not rooted" (`RootBeerNative.checkForRoot`
too), `File.exists` says no for su, busybox and Magisk files, `su` and `which su` commands fail,
package lookups of the usual root apps say "not installed", `Build.TAGS` reads `release-keys`, the
`ro.debuggable`, `ro.secure`, `ro.build.tags` and `ro.build.type` properties read as on a release
build, and the C library's `access`, `stat`, `lstat` and `fopen` say "no such file" for those names.
Two things to know: those C hooks look at every path the app opens, which costs a little time in
apps that open many files, and any file of the app's own named like `su`, `busybox` or `magisk…`
looks missing too. The run's details list what was hooked and what the app doesn't have ("Not
found", usual for a library it doesn't use). Research devices only: on a Play Store device the
buttons are off and say "Frida needs root. Use a Research device.". While one of your scripts runs in
the app the bypasses wait and say "A script runs in this app. Stop it first."; to combine them,
tick the bypass under the script's **Run options** instead.

**Allow screenshots.** Choose the app and click **Allow screenshots**. The app is restarted with the
secure flag that blocks screenshots and screen recording cleared: `Window.setFlags`, `addFlags` and
`setAttributes` drop `FLAG_SECURE`, and `SurfaceView.setSecure` is passed `false`. The emulator's
screenshot and recording buttons and `adb shell screencap` then show the app's screens. The same rules
as above apply (Research devices only, combined with the app's other bypasses in one run).

**Write and run your own Frida script.** The **Frida** tab's **Scripts** section keeps your own
scripts on this computer (at most 200, each at most 256 KiB; owner-only files in the app's data
folder, never in a session or workspace export).

1. Click **New script** for an empty script with an example, **Open a script file…** to copy a `.js`
   file in and open it (a plain UTF-8 file; it is copied, never run from where it is), or use **Hook this** in the
   workbench: a method, a native symbol or a disassembly opens here as a new, unsaved script filled
   in for it. A native hook for a library of another ABI than the device's says so in a note above
   the editor ("This hook is for a x86_64 library; the device runs arm64-v8a…").
2. Edit the script in the editor. It runs as a strict global script with `Java` ready to use (wrap
   Java work in `Java.perform(() => { … })`); `console.log` and `send` lines show in the run's
   Output, at most 200 a second (the rest are counted as dropped); `Java.registerClass` isn't
   supported. Click **Save** (a new script is named `script`, or after what **Hook this** hooked, with `-2`, `-3`… added when taken).
   **Show file** shows the saved file in Finder or Explorer; **Delete…** asks first. **Rename…** gives a
   saved script a new name (lowercase letters, digits and hyphens, at most 48; a name in use, or one
   that breaks the rule, is said under the field and Rename stays off); the window keeps the new name
   as its choice. Choosing another script, **New script**, **Rename…** or
   a new **Hook this** while the editor has unsaved changes asks before they are dropped.
3. Choose the app under **Apps**, then **Start the app** (force-stops it and runs the script from its
   start) or **Attach to it** (the app must be running), and optionally open **Run options** to add
   **Unpin**, **Root detection** or **Screenshots** to the same run.
4. Click **Run**. The script is saved first; then a dialog asks "Run “<script>” in <app> as root?",
   with the SHA-256 of the saved text. **Run as root** starts it; **Cancel** sends nothing. Every run
   asks again. If the saved file changes after you confirm, the run is refused ("The script changed
   after you confirmed it").
5. The run's row under **Runs** says "Script: <name>" (and "also: …" for added bypasses), counts its
   output lines, and has **Output**: the run's last 2,000 lines take the trace view's place, each with
   its time (24-hour clock), kind (`log`, `send` or `error`) and text. Type in the filter to keep the
   lines that contain it; **Copy all** copies those lines and **Save as text…** writes them to a file
   you choose, readable only by you (a link at that name is replaced, never written through; a name
   the computer would run by itself, such as `.command` or `.bat`, gets `.txt` added); **Back to traces** returns to the trace view. Output is plain text from the app, never
   saved with the window, a session or a workspace, and never logged. An error before the script is
   ready ends the run with "The script failed: …".

Scripts can be written on a Play Store device too, but **Run** is off there and says why.

**Trace an app's API calls.** Choose the app, click **Trace…**, tick the presets (Crypto, File,
Network, Intents, Prefs, WebView) and choose **Start the app** (force-stops it and traces it from its
first call) or **Attach to it** (it must be running), then **Start trace**. The run's row counts the
calls, what was dropped over the rate or size limits ("3 dropped (2 lines too long)") and script
errors (the latest is in the row's details). The **trace view** below lists the calls: time, preset,
API, arguments and return value, 500 rows a page with **Previous** and **Next**; a thin accent line
above it shows while runs are active. Type in the filter to keep the calls whose API, arguments or
return value contain the text (any case); a long trace says "Filtering…" while it is checked, and
calls that arrive later are checked as they come. Click a call to see it in full as plain text. Each device
keeps its last 8 traces (20,000 calls each) until the app quits. **Save session…** in the Traffic
tab offers **Include Frida traces (N)**, ticked by default, to save them with the traffic (as
recorded: arguments may hold secrets); a session you open shows its traces in the trace view under
**From <file>**, read-only, until you close it. Everything a trace shows comes from the app: plain
text, control characters made visible, cut to a safe length.

**From a TLS rejection to unpinning.** When an app refuses the proxy's certificate, its connections
show as TLS rejected in Flows. Open **TLS rejections** in the strip at the top of the Traffic tab
(after Timeline) to see them grouped: one card per app (on a Play Store device the app isn't known,
so each host gets its own card under **App unknown**), with the number of rejections and the last
one's time, the hosts with their counts (the three most rejected; **N more hosts** shows the rest)
and the likely reason as the card's main line:

- "Install the certificate on this device first": the device doesn't trust the proxy's CA.
- "The app doesn't trust user certificates (targets Android 7 or later without a network security
  config that allows them)": the CA is only a user certificate and the app leaves user CAs out.
- "Likely certificate pinning (the app's network security config pins this host)" or "Likely
  certificate pinning": the app trusts the CA but still refuses it.
- "Likely blocked by Certificate Transparency (Android 17)": Android 17 or later with the CA trusted
  as a system CA.
- "Reason unknown": nothing above fits, or the app couldn't be analysed (the card then says why in a
  short line, "Couldn't check the app: …").

To tell pinning from a missing trust anchor the app reads the app's network security config, the
same analysis as **App analysis** (cached per app version). It does that once per app while its card
shows ("Checking the app…" meanwhile) and again when the app is rejected on a new host; it never
does so for a saved session or another device's card. A host whose reason differs from the card's
gets its own line under it. **Show flows** opens Flows with the filter `is:tls-rejected
package:=<app>` (`is:tls-rejected host:<host>` for an unknown app). **Unpin and restart this app**
force-stops the app and starts it again with Frida's pinning bypass, as **Unpin and restart** in the
Frida tab does. It works on a Research device's live traffic with Frida downloaded; otherwise it is
off and the card says why: "Needs a Research device", "Download Frida first" (a link that opens the
Frida tab), "Open a live device to unpin" (a saved session, a stopped device or another device's
card) or "The app isn't known for these connections". After the click the card follows the app's
next connection: "Waiting for the app's next connection" until the app has been started again, then
"Works now: <host>" (a decrypted request went through), "Still rejected: <host>. The app may pin in
native code.", "No new connection yet. Use the app to make one." after 60 seconds, or "The app
closed" (also when the run goes before it ends). If the bypass never starts (the app refused it, or no run within 10 seconds) the line says "Unpinning didn't start: <reason>" (or "no response") and the button works again; if the device stops it says "The device stopped". Only connections of that app on that device made while the bypass runs count, and once the
run ends the line stays as it was. **Stop unpinning** ends the run. **All devices** shows every
device's rejections. This view isn't narrowed by the Flows filter, and the view you were on is
remembered per device.

**Permissions and app ops.** In an app's detail view, open **Permissions** to see what the app asks
for: install-time permissions (always on, shown as "install-time") and runtime ones, each with a
checkbox for granted or not. Tick or untick a runtime permission to grant or revoke it (`pm grant`
and `pm revoke`); you are asked to confirm first, and the list is read again afterwards. Install-time
permissions can't be changed (the box is disabled with the reason as hover text). If the device
refuses a change (for example a permission that is fixed by policy) its own message is shown.
**App ops** lists the operations the system tracks for the app (`cmd appops`), such as
`COARSE_LOCATION` or `READ_CLIPBOARD`, each with a mode menu: allow, ignore, deny, default or
foreground; changing one asks first (`cmd appops set`). Both work on Play Store and Research
devices, because the shell user may change runtime permissions and app-ops of any app. Names and
modes are checked before anything is sent to the device.

**Back up an app's data.** In an app's detail view open **Backup** and press **Back up data**. The
app asks the device for the app's own backup (`bu backup -noapk <package>`, what `adb backup` runs
on the device), so the result is what the backup channel exposes, which is different from Export
app data and is what the MASTG backup tests look at. The device shows its "Back up my data"
question on its screen: tap **Back up my data** in the device window and leave the password empty
(an encrypted backup is refused). While it waits the section says so, with **Stop**; once data
flows it shows the bytes so far. The backup is unpacked into a new private folder
`backup-<package>-<time>` in the exports folder (`<package>/_manifest`, `db/`, `sp/`, `f/` and so
on as the device sends them), and the notice gives the count, for example "Backup (12 files, 3
skipped)": links, special files and unsafe names are skipped, and "the stream ended early" means
the device stopped sending and what arrived was kept. Android 12 and later leave out the data of
apps that aren't debuggable and target Android 12 or later; if only the manifest comes, the notice
says "This app's data is not included in backups on this Android version". The button is disabled,
with the reason as hover text, when the app's report says it doesn't allow backups, and while
another backup runs (one at a time per device). Limits: 2 GiB as sent and 2 GiB unpacked, 100,000
items, 10 minutes in all (including the wait for your tap), and a stream that sends nothing for 30
seconds once it has started is given up. Nothing is ever restored to a device, and the adb tab
still refuses `backup` and `restore`.

**Filter the log.** In the Logcat tab type a query in the field under the level; the words are
separated by spaces and all must match. Examples:

- `tag:Notes -message:noise level:warn` warnings and worse from tags containing "notes", leaving
  out lines whose message has "noise".
- `age:5m is:crash` crashes from the last five minutes, each with its whole stack trace.
- `package:com.example.notes` one app's lines (the app picker sets this for you; with an app
  context set, `package:mine` is that app, and the tab is scoped to it unless the query names a
  package). The app of a line comes from the log itself (the `Start proc` and `has died` lines), so a
  new process is followed from its first line and a reused process id doesn't show up as the old app.
- `message~:"timeout|refused"` a regular expression (case-insensitive; add `(?-i)` for case).
- `after:"12-16 10:00:05" before:"12-16 10:00:15.500"` lines from a stretch of time, in the
  device's own clock as the log shows it (month-day and time, `.mmm` if you like, quoted; both ends
  included; a line without a readable time is kept).

**Quick filters.** The row under the field has four chips that switch one token of the query on
and off, leaving the rest of what you typed as it is: **Errors** (`level:error`, errors and
fatals), **Warnings** (`level:warn`, warnings and worse), **Crashes** (`is:crash`) and **Secrets**
(`is:secret`, with the number of lines that look like they hold one). Errors and Warnings exclude
each other: turning one on takes the other's token (and any other plain `level:` token) out. A chip
lights up whenever its token is in the query, also when you type it yourself (`level:e` lights
Errors); click a lit chip to turn it off. Negated tokens such as `-is:secret` belong to the query,
not to a chip, and are never touched. **×** (Clear filters) empties the query and sets the level
back to Verbose; it is greyed out while nothing is filtered.

Keys: `tag`, `message` (`tag~:` and `message~:` take a regular expression), `level` (`v d i w e f`
or a name; that level and above), `age` (`30s`, `5m`, `2h`, `1d`, measured against the newest line),
`package`, `pid`, `tid` and `is:` (`crash`, `anr`, `stacktrace`, `secret`, `marker`). A leading `-` leaves
matching lines out; quotes keep a value together. A bad token turns into a red hint under the field
and the rest of the query still applies; a query is at most 500 characters. **Saved** lists your saved
queries (click one to use it, `x` deletes it after a confirmation), has a name field with **Save
query** for the current query; the **ⓘ** at the end of the query field explains every key on hover (or a click); saved queries are kept
for all devices. The **Saved** menu's name field, like Logcat's **Search apps** field and the
library's **Snapshots** menu, keeps its dropdown open while you click in it and type; a choice, a
click outside it or Escape closes it. Process starts and ends that `system_server` logged show as a row of their own
(`PROCESS STARTED com.example.notes (4021)`) above the log line; these rows are not log text and
are not in a saved file. Crashes and ANRs get a coloured bar on the left and a **Crash** or **ANR**
badge on their first row, with the stack lines dimmer; **Previous crash** and **Next crash** jump
between them (from the selected row, or to the newest when none is selected). Process and ANR
lines that did not come from `system_server` (the app asks the device for its process id when the
stream starts) are dimmed and count for nothing, since any app can write such a line.

**Find secrets in the log.** Lines that look like they hold a secret (a JSON Web Token, a Bearer
token, a `password=` or `api_key=` assignment, an AWS or Google key, a private key block, an email
address) get the part that matched on an amber background, and their hover text names the kind of
secret instead of repeating the line. The **Secrets** quick filter counts them (`Secrets 3`; a count
only, it never shows the text); click it to show only those lines (it adds `is:secret` to the
query) and click it again to show all lines again (`-is:secret` typed in the query leaves them
out). With no such line it shows no count and can't be turned on, but while its filter is on it
stays clickable. The check uses fixed local rules on the first 4 KiB of a message and on the
newest 20 000 lines; nothing leaves the computer. Remember that the highlighted text is shown as it
is in the list, in saved files and in copies.

**Choose the log buffers.** The **Buffers** menu in the Logcat toolbar switches the device's log
buffers: main, system and crash (the default), and events (the system's event log, shown as plain
lines). At least one stays on. Changing it starts the stream again from the newest line; the lines
you have stay and a "buffers changed" marker shows where.

**Copy lines.** Click a row to select it, Shift-click another to select everything between, or move
with the arrow keys; **Copy** (or the copy shortcut while the list has the keyboard) puts the
selected lines on the clipboard as plain `threadtime` text, one per line, at most 5000 (the first
ones). Control characters are shown as pictures, so what you paste is plain text. The tab's own
marker rows are not copied.

**Start and stop.** Use Start in the library; the device window opens when Android is running (or
click Open on a running device). Stop shuts down cleanly, and Restart is a button next to it. Edit, Clone and Delete are
in the device's menu and need the device stopped. Unavailable actions are
greyed out with the reason.

**Capture this boot (a boot's raw traffic).** The emulator can record a device's whole network
traffic from the first packet, but only when it starts. Choose **Start with capture** in a stopped
device's **⋯** menu in the library, or under Start in a stopped device's window. On a **Play
Store** device this is always a full boot (about 40 seconds or more) that neither loads nor saves a
snapshot, so the capture really starts at boot and the device's snapshots are left as they were. A
**Research** device starts from its quick-boot snapshot as usual, so its capture begins where that
snapshot left off, not at boot. The capture goes to
`captures/<device>-<yyyymmdd-hhmmss>.pcap` in the data folder (the folder and the file are
owner-only) and grows until the device stops. Restart starts without capture: a fresh capture needs
Start with capture again. The **Raw capture** section at the bottom of the Traffic tab (click its
title or triangle to open it) lists the device's captures, with **Refresh**,
newest first (the one being written is marked Capturing), with **Summarize** (conversations with
protocol, endpoints, packets, bytes and first and last time, UDP 443 shown as "QUIC (not
decrypted)", and DNS queries with name, type, count and first answer; it runs in the background and
can be cancelled), **Show in Finder** (Show in Explorer on Windows) and **Delete** (asks first; off
while the device writes the file). Open a capture in Wireshark for the packets themselves.

**Record a pcap file.** To capture a device that is already running, from now on: open the Traffic
tab's **Raw capture** section and click **● Record**. While it records, the section shows a red dot,
the time so far and the file's size (updated every second), and **Stop recording**. The emulator
writes into a private temporary folder without spaces (its console can't take the space in
"Application Support"), or, on emulators that only take a bare file name (37.x), into the device's
own `console_out/` folder (owner-only); when you stop, the file moves to `captures/<device>-<yyyymmdd-hhmmss>.pcap`
in the data folder, owner-only, and appears in the list, where **Summarize** and **Show in Finder**
(Show in Explorer on Windows) work as for any capture; the `.pcap` opens in Wireshark. Stopping the
device (or quitting) stops and saves a recording, and if the emulator dies, what it wrote is kept.
Record is off, with the reason on hover, while the device isn't running, while it captures from
boot (Start with capture), and for a device that was already running when the app started if its
newest capture may still be written; stop and start it to record. One recording per device.

What a capture holds: the emulator captures its own (QEMU) network. From emulator 36.5, Wi-Fi goes
through a separate network simulator by default, which no capture sees, so the app starts every
**Research** device, and every device started with **Start with capture**, with
`-feature -WiFiPacketStream`, which keeps Wi-Fi on the captured network (Wi-Fi Direct and nearby
discovery between emulators are then off). A **Play Store** device started normally keeps the
simulator, so Record is off there ("Start the device with capture to record its Wi-Fi traffic");
use Start with capture instead. The Raw capture section says which applies. HTTPS stays encrypted
in a capture; the proxy decrypts it.

**See an app's traffic.** Open the developer panel's **Traffic** tab and switch **Proxy** on (or
click the **Proxy** button in the toolbar, ⌘⇧P, Ctrl+Shift+P; it is filled while the device is on
the proxy). The tab shows the listener's port ("On · 127.0.0.1:<port>"); Android's global proxy
setting points at it, so apps that honour it send their HTTP and HTTPS traffic through the app. On a
Research device the app's certificate is installed (system CA and user CA) first, so HTTPS is decrypted; on a
Play Store device most HTTPS shows as TLS-rejected rows until the certificate is installed (see
**Trust the proxy on a Play Store device** below). Each request becomes a row: time, device,
app, method, host, path, status, kind, type, protocol, request and response size and duration. The
**Kind** column says what kind of file the response is (HTML, Script, CSS, Image, Font, Media,
JSON, XML, Text, Binary or Other), from its content type, or from the path's extension when the type
is missing or `application/octet-stream`. **Columns** in the **Filters and tools** section (or a
right-click on a column title) turns columns on and off, with **Reset columns** to show them all again and **Reset this device's view** to forget this device's own view settings; at least one stays
on, the choice is the same for every device and is kept across restarts, and a narrow panel leaves
out some of the columns that are on. Click a column title to sort by it (again: the other way). **Auto scroll**, at the right edge
right above the filter field's ⓘ, scrolls to the newest flow each time flows arrive (on by default):
the bottom with Time ascending, the top with Time descending, the newest flow's row with any other
sort. It does so while you browse too: only the scroll moves, never your selection or the
inspector, and scrolling by hand doesn't turn it off. Flows the list doesn't show (another
device's, or ones your filter hides) never move it. Uncheck the box and new flows never move the
list. The choice is kept per device. Click a row to select
it, Shift-click for a range, ⌘-click (Ctrl-click on Windows) to add or remove one; the arrow keys
move the selection once a row was clicked, and Escape gives the keyboard back to the device. The
**App** column names the app that opened the connection. A name followed by "(inferred)" is a best
guess; a name without it is certain, because that app's web traffic was sent through the proxy by
its redirect (see "Send an app's web traffic through the proxy"). For the guess, on a Research device the app reads the device's connection
table as root and matches each connection to the app that opened it, so `unknown` is normal when it
can't tell (a connection that closed within moments, two apps connecting at once, or a connection that didn't come from the device's emulator; each connection is first tied to this device's emulator process, which works on macOS: on Windows that check is compiled but not yet run, and on Linux it can't tell, so bursts stay `unknown` there); on a Play Store device every row says `unknown` ("App names need root (Research
devices)"). To see one app, pick it in the **App** list of the Filters panel (it lists the apps seen
in the rows, each marked "(inferred)", and `unknown`; off on a Play Store device), which adds
`package:=com.example.app` (that app only), or type `package:com.example` (any app whose name
contains that text; the list then shows "contains com.example"); picking **All apps** takes the
token out again and keeps the rest of the filter. The **ⓘ** at the end of the filter field explains every filter on hover (or a click). The filter takes
`host:`, `path:`, `method:` (or a list, `method:get,post`; `method:other` is any method but GET, POST,
PUT, PATCH, DELETE, HEAD, OPTIONS and CONNECT), `status:404`, `status:4xx` or `status:none` (no
response), `kind:` (`html`, `script`, `css`, `image`, `font`, `media`, `json`, `xml`, `doc`,
`binary`, `other`, or a list such as `kind:html,css`), `size:` (response) and `reqsize:` (request)
with `>`, `>=`, `<`, `<=` or `=` and `b`, `k`/`kb` or `m`/`mb` (`size:>100k`), `duration:` in `ms` or
`s` (`duration:>500`; a request still waiting never matches), `scheme:http`, `https`, `ws`, `wss` or
`tunnel` (a tunnel passed on without being inspected), `proto:h1`, `h2`, `quic` or `ws` (a
WebSocket), `device:` and `package:` (text in the name; `device:=Pixel` and
`package:=com.example.app` match the whole name, as the Device and App lists write them), `type:`,
`after:"12-16 10:00:05"` and `before:"12-16 10:00:15.500"` (started at or after, or at or before, a
time on this computer, as the Time column shows it: month-day and time, `.mmm` if you like, quoted),
`is:error`, `is:tls-rejected`, `is:tunnel` (a CONNECT tunnel whose TLS was decrypted, as in an opened
session; the live proxy records only its requests), `tunnel:plain` (a CONNECT row that neither failed
nor was rejected), `is:edited` (a rule or you changed the request or
response; `edited:hand` only your Intercept edits, `edited:rules` only Match & Replace rules (or Remove HSTS, which works as a rule),
`edited:any` either), `is:sent` (sent from the Repeater or the Intruder), `is:websocket` (a WebSocket upgrade,
opened or not), `is:finding` (a passive check found
something; see **Findings** below) and `finding:<kind>` (one kind, such as `finding:token-in-url`), `-` to leave rows out,
quotes for values with spaces, and bare words that match the URL; a token it can't use is named under
the field in red and the rest still applies. Four keys look inside the messages: `body:x` (either
body), `header:x` (any header line of either side, as `name: value`), and `req:x` and `res:x` (the
headers and body of the request or the response). They ignore case and read the first 1 MiB of each
body (gzip and deflate are decoded in memory; nothing is written back). A body that can't be read
(brotli, zstd or another encoding, or damaged data) never matches, not even with `-`. The app
searches the recorded flows in the background, newest first, and keeps searching flows as they
complete until the filter changes: a line under the field says "Searching bodies and headers: 1200
of 5000 flows" with a **Stop** button (the matches found so far stay), then "Searched 5000 flows: 12
matches", and how many bodies couldn't be searched. Rows show once the search has found them.
Closing the window or quitting ends the search. **Filters and tools** under the field opens a
section that does the same with clicks: **Methods** checkboxes (unticking one adds `-method:<name>`), **Kind** chips (All,
HTML, Scripts, CSS, Images, Fonts, Media, JSON, XML, Other), **Status** checkboxes (1xx to 5xx and No
response, plus Errors only and TLS rejected), **Host**, **Path** and **Body contains** search boxes
(Body contains edits one `body:` token), the **App** list, a
**Device** list (with All devices ticked), **Response size** and **Request size** from and to (B, KB
or MB), **Duration** from and to in ms, and **Protocol** and **Scheme** lists. Every control only adds,
changes or removes its own tokens in the filter field and reads its state back from it, so typing
and clicking always agree; tokens it can't show stay as typed. Its title counts the filter's tokens
("Filters and tools (3)"); whether it is open is remembered; **Reset filters** goes back to the
filter a new tab starts with, `-method:connect`: every flow but the CONNECT rows. An unchecked
method hides all of its rows, and **CONNECT** is no different: it starts unchecked and then hides
every CONNECT row, failed and TLS-rejected ones too (tick it to see them). Pinning failures still
show in the **TLS rejections** view, which the Flows filter doesn't narrow; turning on **TLS
rejected** (the box or the Quick chip) ticks CONNECT for you, since every TLS-rejected row is a
CONNECT, and **Errors** finds failed CONNECT rows once CONNECT is ticked. That default counts as no filter: the title shows
no count and no "Filter on" banner appears. A filter saved by an earlier build with `-tunnel:plain`
(the old default) loads as `-method:connect`, or, next to `is:tls-rejected`, is simply dropped so
the rejections still show. Small text under the controls says what they do and
why a button has nothing to do, so nothing depends on hovering; under the Methods, Kind and Status
rows it also names filter text their boxes can't show ("Also filtered by the filter text:
method:post"), and while CONNECT is unchecked it names typed `is:tunnel`, `is:tls-rejected`, `scheme:tunnel`
or `method:connect`, which then can't show any row. Picking **tunnel** in the Scheme list, or turning on
**TLS rejected**, ticks CONNECT for you; turning it off again (or picking another scheme) unticks it
once no such control is left, so the default comes back (also after **Show flows** in TLS rejections, a
typed `is:tls-rejected` or a filter kept from the last session). A CONNECT you ticked yourself stays
ticked. The **Device** list picks one device by its whole name (`device:=<name>`); it shows with
**All devices** ticked or while a `device:` token is in the filter, and unticking **All devices**
takes that token out. Under the filters, in the same
column of labels, the section holds the tab's tools: **Quick** (**Errors**, **TLS rejected**, **Clear
filter**, **All devices** and **Clear flows**), **Columns**, **Export** (**Export HAR…**, **Save
session…**, **Open session…**) and **Proxy** (**Block QUIC** and **Remove HSTS**), then notes on how
app names are known and what the device's apps can reach on this computer. The top row keeps only
the **Proxy** switch and its address, and the flow count ("135 of 150 flows") stays over the table
with the section shut; warnings (such as host services not blocked) and what an export said stay in
sight too. A CONNECT row is a connection the app rejected, one the proxy refused or couldn't
connect, or a tunnel passed on without being inspected; a decrypted HTTPS connection shows only as
its requests. A failed row's Status cell says why, cut to fit ("Error: Tunnel closed without data";
the inspector shows it in full). **Errors** and **TLS rejected** are the Status row's filters (they read the filter
the same way, in any case), **Clear filter** goes back to the default, and is offered whenever the
filter isn't the default (a ticked CONNECT counts). The tab shows this device's
traffic; tick **All devices** for every device's. A TLS-rejected row is a connection whose app refused
the proxy's certificate: it says "Client rejected the certificate (pinning or untrusted CA)", or on
Android 17 with the certificate trusted as a system CA "Likely blocked by Certificate Transparency
(Android 17)". **Clear flows** (asks first) forgets the recorded traffic of every device; it is off while a
saved session is shown ("This is a saved session; close it to clear live traffic"). A note at the
end of **Filters and tools** says what the device's apps can reach on this computer (host isolation;
when it couldn't be set up, a warning over the table says so), and a notice
appears when the device had a proxy set outside the app (left alone). Switch **Proxy** off to take
the device off the proxy; stopping the device or closing its window does that too.

**Inspect a request.** Click a row: the inspector under the table shows it (with several rows
chosen, the one clicked last; with none, "Select a request to see it here"). Drag the line between
the table and the inspector to give either more room. Every tab starts with the request line
(method, full URL and HTTP version; a QUIC flow says "QUIC (not decrypted)"). **Overview** shows the
status, protocol, device, app ("App (inferred)" unless the app's redirect names it for certain), content type, sizes and duration, and the request and
response headers at a glance. **Headers**, **Cookies**, **Body** and **Raw** show the request or the
response (switch with **Request** and **Response**); **Query** lists the URL's parameters, decoded.
Bodies are read 1 MiB at a time (**Load more** adds the next MiB). JSON and XML are indented (XML
entities are never expanded), HTML is shown as text and never rendered, a form body lists its fields
(a multipart one its parts' headers and sizes), and a binary body shows its type, size, SHA-256 and a
4 KiB hex preview. HTML, XML and JSON bodies and the Raw view are coloured (tags, attribute names
and values, comments, doctypes and entities; JSON keys, strings, numbers and literals; the request or
status line and header names): colours only, the text is the same, and past 256 KiB it is plain. A
gzip or deflate body offers **Decode** (Brotli and zstd say "not decoded"). A
PNG or JPEG response shows **Show image**, which decodes it in the background, up to 16 MiB and
4096 × 4096 pixels. Parts of headers and text bodies that look like secrets are highlighted; the
hover names the kind, never the text. If the request goes away (cleared, or its saved session
closed) the inspector says "This request is no longer available".

**Export traffic.** Right-click a row for **Copy URL**, **Copy as cURL (bash/zsh)** and **Export
selected as HAR…** (the selected rows, or the row clicked). **Export HAR…** (in **Filters and tools**) exports
the rows shown (as filtered). When the flows hold credentials, or bodies that can't be checked for
them (compressed or binary), the app asks first and says which: **Copy without credentials** or
**Export without credentials** masks them (`[redacted]`) and leaves unchecked bodies out; **Include
them** keeps everything. A request with control characters, or with invisible characters that
change how text reads (direction overrides and isolates, zero-width characters), can't be copied
as cURL (the reason shows; export it as HAR), and a URL holding either can't be copied with Copy
URL, so a pasted line always reads as what it does. Copy URL copies the URL as recorded and doesn't
ask about credentials in it (such as `?access_token=…`); use Copy as cURL for that check. The HAR check runs in the background. **Save session…** saves all the
traffic shown as a `.aemutraffic` file (always a new file: an existing one is refused with a
message), **Open session…** shows a saved one read-only under the banner "Saved session: <name> —
read-only" while live traffic keeps recording, and **Close session** goes back to it. What an
export, copy or save did, or why it failed, shows right under these buttons.

**WebSockets.** `ws://` and `wss://` connections pass through the proxy (a `wss` server's <!-- nosemgrep: javascript.lang.security.detect-insecure-websocket.detect-insecure-websocket -- names the protocol, no connection -->
certificate is checked like an HTTPS server's) and show as one row each, with the scheme `ws` or
`wss` and status 101 while open; the row ends when the socket closes (an error when it broke off
without a close). Every message is recorded: direction, time, kind (text, binary, ping, pong,
close and its code), size and its first 64 KiB, at most 10,000 messages and 16 MiB per flow
(beyond that messages are counted, not kept). A message over 16 MiB ends the socket. HAR exports
list the messages under `_webSocketMessages` (in Redact mode a message holding credentials, or
one that isn't text, is left out with a note), and saved sessions keep them. Messages are relayed
as they are: Intercept and Match & Replace don't apply to them, and compression
(`permessage-deflate`) is not negotiated through the proxy. WebSockets over HTTP/2 aren't offered,
so apps use HTTP/1.1 for them. A WebSocket's Path cell starts with **⇄**.

**WebSocket messages.** Select a WebSocket row (its Path cell starts with **⇄**) and open the
inspector's **Messages** tab. Each message is a row: its direction as an arrow and a word (**↑ Sent**
to the server, **↓ Received** from it), the time, the kind (text, binary, ping, pong, or close with
its code) and its size. The filter box above the list keeps the messages whose direction, kind or
text (of a text message or a close reason) contains what you type, ignoring case; binary data is
matched by its kind only. Select a message to read it below: text is shown as plain text
(control characters as pictures, invisible direction marks removed, never rendered), and **Hex**
shows a hex dump instead; a binary, ping or pong message is always a hex dump. At most the first
64 KiB of a message is kept, and the view says when a message was cut. The list shows 500 messages
at a time (**Previous 500** and **Next 500**), says how many messages the socket carried and how
many of the oldest weren't kept (10,000 are kept per request), and reads the store again only when
a new message arrives.

**HTTP/2 details.** For a request that went over HTTP/2 (the Protocol column says `h2`) the
inspector has an **HTTP/2** tab: the pseudo-headers (`:method`, `:scheme`, `:authority`, `:path` and
`:status`), the response trailers, and for a gRPC call the decoded status (`grpc-status` with its
name, and `grpc-message` with its percent-escapes decoded and made plain). **Same connection**
lists the other HTTP/2 requests that shared the connection (up to 500, oldest first, the one shown
marked **▶**), each with its status, start offset, duration and a bar on the connection's time
line, and the **peak of concurrent streams**. The proxy's HTTP library doesn't expose frames, so
SETTINGS, flow control, priorities and stream ids aren't shown, and the tab says so.

**Pause and edit requests (Intercept).** The strip at the top of the Traffic tab switches between
**Flows** (the table), **Intercept** (with the number waiting, such as "Intercept · 3") and
**Repeater**, **Findings**, **Map**, **Timeline** and **TLS rejections**, plus **Compare** while a
comparison is open (see below; **TLS rejections** is under "From a TLS rejection to unpinning"). The
strip wraps onto a second line in a narrow window. **Findings**, **Map** and **Timeline** follow the Flows filter: they show only the flows
that pass it (with the same **All devices** scope; the Timeline's Logcat events are never filtered).
While a filter is on, a banner at the top of those three views says so, such as "Filter on:
host:api.example.com · showing 12 of 340 flows". Click the banner (or press Enter on it) to go to
Flows with the Filters panel open, or click **Clear filter** to show every flow again and stay in the
view. Intercept, Repeater and Compare are never filtered: held items always show. In the
Intercept view switch **Intercept** on (the device must be running, and only traffic through the
proxy can be paused): matching requests then wait in the queue instead of going on, each row saying
what it is, the app and when it goes on by itself ("→ GET host/path · app · forwards in 1:32", a
response "← 200 host/path · forwards in 1:32"). The oldest opens in the editor: its head (start
line and headers) and, for a text body, the body, as plain text you can change. **Forward**
(⌘/Ctrl+Enter) sends it on, with your changes if you made any; **Drop** doesn't send it (the device
gets a 502, no question asked); **Forward all** sends everything waiting on, each with the edits you
made to it, and so does switching **Intercept** off. An edit is kept per item while you look at
another one in the queue. If an edit can't be sent the reason shows under the editor and the item
stays held; with Forward all or the switch it goes on unchanged instead, and a note says so ("1 edit
couldn't be applied: <reason>"). Closing the window, stopping the device, turning the proxy off or
quitting sends what is held on unchanged. Changing the Host header
doesn't change where the request goes ("Host follows the destination; to send elsewhere, use the
Repeater."). A binary body says "Binary body, N bytes, kept" and one over 1 MiB "Body larger than
1 MiB: forwarded unchanged; only the head can be edited": only the head can be changed then.
Characters that don't show but would be sent (direction overrides, zero-width or control
characters) are counted under the head: "Holds 2 invisible characters". ⌘/Ctrl+Enter works while
the editor (or nothing) has the focus. If the item you were editing leaves by itself (its time ran
out, or its app closed the connection), the editor says "The item you were editing isn't held any
more" and nothing else opens until you pick a row; Forward and Drop only ever act on the item shown
in the editor. After your own Forward or Drop the next one opens. While Intercept is on, the Flows
view shows "Intercept is on · 3 waiting · Show". In the Flows table (live traffic, not a saved
session), right-click a row for **Pause requests like this**: the
condition becomes its host and path (such as `host:api.example.com path:/v1/login`), **Requests**
is ticked, Intercept goes on and its view opens. Intercept is never saved on: it starts off every
run and goes off (sending what waits on unchanged) with the proxy, the device's stop or its
window's close. Its settings, kept in the settings file:

| Setting | Default | What it does |
|---|---|---|
| Pause only when… | empty: every request | A traffic filter (the Flows filter's language, see **ⓘ**; at most 500 characters), applied when you leave the field; a bad token is named under it |
| Requests | on | Pause requests |
| Responses | off | Pause responses |
| Skip images, fonts, CSS, scripts and media | on | Never pause those, told by the path's extension |
| Forward automatically after [2] min | 2 minutes | How long an item waits at most (1 to 4 minutes) before it goes on unchanged |

**Rewrite traffic (Match & Replace).** Open the **Match & Replace** row at the bottom of the
Traffic tab's Flows view (next to Certificate and Raw capture; shut, it says "Off · 3 rules" or
"On · 2 rules"). Rules rewrite every device's proxied traffic (decrypted or plain HTTP), in the
order listed, before Intercept pauses a request, so a paused request already shows their changes.
Tick **Apply rules** to turn them on: the switch is never saved and starts off every time the app
starts, and while it is on the Flows view shows "Match & Replace is on · 2 rules · Show rules"
(the count is of enabled rules). Each rule in the list has its enable box and name, its side and
target ("Request · Header line"), **↑** and **↓** to move it (rules run from the top), **Edit**,
and **Delete**, which asks "Delete “name”?" first. **Add rule** opens an empty rule in the editor;
**Add from preset ▾** adds a ready-made rule, turned off until you tick it. Every change to the list
is saved at once in the settings file (`[match_replace]`); a rule set the app refuses is not saved,
and the reason shows in the section. The editor's fields:

| Field | Default | What it does |
|---|---|---|
| Name | empty (shown as "Rule N") | At most 60 characters; an edited flow names the rules that changed it |
| Side | Request | Request or Response |
| Target | Header line | **Start line** (`GET /path HTTP/1.1` or `HTTP/1.1 200 OK`; the server never changes), **Header line** (each header as `Name: value`; an empty result removes the header), **Add header** (adds the header in **Header**, `Name: value`; Host, Content-Length, Transfer-Encoding and other connection headers can't be set), **Body** (the body as text, up to 1 MiB; gzip and deflate are decoded first and a changed body goes out uncompressed with a new length; br, zstd and streams are left alone) |
| Match | Literal | **Literal** finds the text as typed and inserts the replacement as is; **Regex** takes a regular expression (Rust `regex` syntax, linear time, `(?i)` for any case) and the replacement may use `$1` or `${name}` (write `${1}` when a letter or digit follows: the editor says so) |
| Find | empty | The text or pattern, at most 1,000 characters (not used by Add header) |
| Replace | empty | What goes in its place, at most 4,096 characters |
| Only for | empty: every flow | A traffic filter on what a flow is (`host:api.example.com`, `path:`, `method:`, `package:` and the other keys of **ⓘ**, not `body:`, `header:`, `req:` or `res:`) |

A problem shows under its field as you type (300 ms after you stop), such as "The pattern isn't
valid" with the place in the pattern; **Save rule** saves only a rule that can be used, and
**Cancel** leaves the list as it was. **Test on the selected flow** (under the editor) tries the
rule, as if it were on, on the flow selected in the table, as the device or server sent it (the
kept original of a flow that was already changed): **Before** and **After** show the head and the
text body, changed lines marked `-` and `+`, or "This rule changes nothing in this flow" or why it
can't run there (for example a br body). It runs again 300 ms after you change the rule or pick
another flow. The presets: **Remove cache validators** (removes `If-None-Match` and
`If-Modified-Since`, so the server sends whole responses), **Set the User-Agent** (to
`AndroidEmulator-test`), **Ask for uncompressed responses** (`Accept-Encoding: identity`),
**Remove HSTS** (removes `Strict-Transport-Security` from responses) and **Turn flags on in JSON**
(response bodies: `"enabled"`, `"isPremium"` or `"debug"` set to `false` becomes `true`). Limits:
at most 100 rules; a pattern of 1,000 and a replacement of 4,096 characters; each pattern compiles
to at most 1 MiB; a body up to 1 MiB (as sent and decoded); one rule's result up to 2 MiB; and one
rule may take 100 ms, all rules 250 ms per message. A change past a limit is dropped and the message
goes on as it came: "Rules took too long; forwarded unchanged", or "Body rules skipped: …" with the
reason (larger than 1 MiB, took too long, streaming, buffer full, br- or zstd-encoded, unsupported
encoding, couldn't be decoded), shown as a note in the inspector. A changed flow is marked **✎** at
the start of its Path cell (**↻** marks one you sent yourself) and `is:edited` finds it. The Flows
table's narrow **✎** column (after **⚑**) shows a pencil: filled in the accent colour when you changed
the flow in Intercept, outlined and muted when only rules did (Match & Replace, or Remove HSTS, which
works as a rule). Hold the pointer on it to see which side and who ("Request changed in Intercept",
"Response changed by a rule (Match & Replace or Remove HSTS)"); the column can be hidden in
**Columns** and sorts hand edits first. The inspector's Overview has a **Changed** row ("By you in
Intercept (request, response)" or "By rules or Remove HSTS (response)"). On an edited side, the
Headers and Body tabs put a red background behind the text that changed, and only that: in a
changed header (matched by name), body line or request line, the changed words (a line over 4 KiB
is marked whole, and so is a request line with words only removed); text on red is drawn in the
plain text colour, and a secret there keeps an amber underline; an added header or line is red
throughout; a removed one, which has no text left
to colour, is a thin red bar in the gutter where it stood. The request line at the top is marked
when its method or path changed. Hold the pointer on a highlight to
see **Original:** and **Now:** (plain text, at most 2 KiB each, "… (cut)" beyond); the box goes when
the pointer leaves the highlight. A body is highlighted only when the edit changed its bytes (an
edit of the head alone, such as Remove HSTS, leaves it unmarked); when it isn't text, or its original
was dropped to save memory, it is highlighted as a whole ("Body changed"), and the hover puts each value
in its slot ("Binary, 4 bytes", "Original body not kept (dropped to save memory)", "Too many changes
to compare line by line", or the text). Headers the proxy sets or drops itself (Connection,
Keep-Alive, Transfer-Encoding, Content-Length and the like) and Cookie headers it joins into one are
not counted as changes. A flow where you edited one side in Intercept opens on that side (Request
or Response), so its highlights are in view; this is for that flow only, and the next flow opens on
the side you chose (which is the one remembered). Rule and Remove HSTS edits never move the side,
and a side you pick on the edited flow stays. Its
inspector says "Edited by rules: <names>" or "Edited by you" (an Intercept edit), what happened at
a pause ("Request auto-forwarded after 2 min"), and on the Headers, Cookies, Body and Raw tabs an
**Original** / **Edited** switch per side shows what the device or server sent and what went on.

**Resend and modify requests (Repeater).** In the Flows table right-click a request and choose
**Send to Repeater**, or click **Send to Repeater** next to the request line in the inspector (not
offered for CONNECT tunnels). The **Repeater** view opens in the strip at the top of the Traffic tab
with a new tab named after the request ("POST api.example.com"); **New tab** opens an empty one.
Each tab has:

| Field | Default | What it does |
|---|---|---|
| Target | the flow's `https://host[:port]` | The only place the server is named: `http://` or `https://`, a host name (its `xn--` form if it isn't ASCII) or an IP address (IPv6 in brackets, `https://[::1]:8443`) and an optional port; no path, user name or password. A problem shows under the field as you type |
| Request | the flow's request line and headers | The raw head as text. The request line takes a path (`/login?next=%2F`) or `*`; a full URL there is refused ("the server goes in the Target field"), and so is CONNECT. A `Host` header is sent as written but never picks the server: when it names another one than the Target, the line "The Host header says <x>; the request goes to <y>" shows under the Target. Invisible characters in the request are counted under it |
| Body | the flow's body as text | A text body is edited in its own field. A binary body (or one not stored whole) stays in the flow store and is sent as it is: the note "The stored body of flow N (… bytes) is sent as it is" stands for it, with **Use a text body instead**. It is read from the traffic shown, so it can't be sent once the traffic shown changes (a session opened or closed) |
| Update Content-Length | on | Sets `Content-Length` to the body's length when sending (and drops `Transfer-Encoding`) |
| Timeout | 30 s | How long the whole exchange may take, 1 to 180 seconds |

**Send** (⌘/Ctrl+Enter, with the cursor in the tab's fields or nowhere) sends the request through the
proxy's own connection code, so the same rules apply as to the device's traffic: this computer, link-local
addresses and the app's own ports are refused, and the upstream proxy and server certificate checks of
**Settings → Proxy** are used. While it waits, **Cancel** stops waiting ("Cancelled (the server may
have received it)"); a late answer to a cancelled send is never shown as the next one's. Under the
request the response shows: the status line, its size, the time and the protocol, the flow number, the
headers and the body as plain text (the first 256 KiB; a binary body shows only its size), indented
with **Pretty JSON** (only a body that is JSON; other text shows as it is). A gzip or deflate body is shown decoded (the first 1 MiB, "gzip-decoded" in the
facts line); other encodings such as `br` and `zstd` show as binary with the reason. What is sent is
not changed: the request keeps its own `Accept-Encoding`. **◀** and **▶** walk the tab's last 20
sends, each with its request back in the fields; **Copy as cURL** copies the shown send's request,
built from the tab itself (asking first when it holds credentials). Every send is recorded as a flow
on the window's device, marked **↻** in the Path cell and found with `is:sent`. Double-click a tab (or
right-click it and choose **Rename**) to rename it, **×** closes it (a send under way is cancelled); a
tab with sends or edits asks first ("Close "<name>"? Its history will be lost.", **Close tab** or
**Keep it**), a blank one closes at once. Limits: 20 tabs per window, one send at a time per tab,
at most 4 at once per window and at least 250 ms between a window's sends ("Wait a moment between
sends"), request bodies up to 1 MiB, responses kept up to 4 MiB (older bodies in a tab's history are let
go past 8 MiB; the flow keeps them). Tabs live in memory only: they are gone when the window closes or
the app quits, which also cancels their sends.

**Send variations of a request (Intruder-lite).** Only test systems you own or have permission to
test. In a Repeater tab with a text body, **Attack…** switches the tab to Intruder mode (**Back to
Repeater** returns). Select a value in the head or the body and click **Add §** to mark it as a
position (`§42§`); **Clear §** removes every marker, and the toolbar counts the positions (at most
20, never in the Target field: only the Target names the server, so a payload can't change where the
request goes).

| Setting | Default | What it does |
|---|---|---|
| Attack | Sniper | **Sniper**: one position at a time (each payload in position 1, then in position 2, …; the other positions keep their text), so positions × payloads requests. **Battering ram**: the same payload everywhere, one request per payload |
| Payloads | List | **List**: one payload per line (blank lines skipped). **Numbers**: from, to and step (1 to 10 by 1). **File**: **Load file…** picks a text file of at most 1 MiB, one payload per line; the app counts its payloads ("Counting…", then "N payloads") and reads it again when the run starts. At most 10,000 payloads of at most 4,096 characters |
| Rate | 2 per second | Requests per second, 1 to 10 |
| At once | 1 | Requests in flight at once, 1 to 4 |

**Start…** checks the plan (a problem shows under it) and asks, every run, in a dialog that names the
target's `host:port` from the Target field, the request count and the rate ("Send 6 requests to
api.example.com:443 at 2 per second."; a payload file is counted again first, and the dialog opens once the count is known), with the box **I own this system or
have permission to test it**; **Start** stays off until it is ticked, and **Cancel** closes it.
Nothing is remembered: the next run asks again with the box clear, and the core refuses a run whose
confirmed host isn't exactly the target, or whose request count isn't the one named ("The payload file changed; check the count and start again."). The settings and the request are fixed while the dialog is open. While it runs, a coloured line says "Intruder is sending to
<host:port> · 120 of 400" with **Stop**; afterwards it says how it ended ("Finished", "Stopped", "The
target stopped answering" after 20 errors in a row, or "Not started: <reason>"). The results table
has #, Payload, Status (or Error, Not sent), Length, ms and Anomaly; click a title to sort (rows are
sorted when they arrive or the sort changes). Anomaly is shown as dots and a number ("●●○ 2"): +2 for a
status unlike most, +1 for a length off the median by more than 10 % (at least 64 bytes), +1 for a
time over three times the median, +1 for an error. Click a row to see its first 4 KiB as plain text
(with the SHA-256 of the whole body, read up to 64 MiB), and **Send to Repeater** (or the row's menu) opens its
request, with its payload filled in, in a new Repeater tab. A payload with a line break or another
control character in the head is never sent ("Not sent: invalid header").

Limits: at most 10,000 requests per run, one run per window (the tab that started it shows its line and **Stop**; the window's other tabs say "Another tab in this window is running Intruder." and can't start one; closing that tab stops the run, and **Back to Repeater** waits until the run ends) and two in the whole app, 15 s per
request; a tab keeps at most 16 MiB of previews (later rows keep none). Requests go through the
proxy's own connection code (the same refused hosts, upstream proxy and certificate checks as the
Repeater) and are **not** recorded as flows. Intruder-lite doesn't do cluster-bomb or pitchfork
attacks, payload processing or encoding, grep-match or extract rules, resource pools, or saved
attacks; a run ends when its window closes or the app quits, and its results live in the tab only.

**Compare two requests.** In the Flows table choose exactly two rows (⌘/Ctrl-click the second),
right-click one of them and choose **Compare**; in a Repeater tab, **Compare with previous** (next
to **Copy as cURL**) compares the response of the send shown with the one before it (both must have
been answered). **Compare** then appears in the strip at the top of the Traffic tab while the
comparison is open. Each side is compared as text: for a flow its request line (method and URL) and
headers, its body, the status and response headers and its body (the first 1 MiB of each body, gzip
and deflate decoded); for a Repeater send its status line, headers and the body as shown. A binary
body is one line, "[binary body: N bytes, sha256 …]", so two binary bodies compare equal only when
their hashes do; a body that can't be read says so, and a Repeater body no longer kept in the tab's
history shows as "[body no longer kept]". Line endings count: a line that ended in CRLF ends in a
visible `␍`, and a body without a final line feed gets a last line "[no newline at end]", so bodies
that differ only there show as changed. Everything is made plain first (control characters become
visible symbols). The older flow (or the earlier send) is the first side, marked
**−**, the other the second, marked **+**; lines only in the first start with **−** and lines only
in the second with **+** (red and green repeat it), with the line numbers of each side.

| Option | Default | What it does |
|---|---|---|
| Pretty JSON | on | Indents a body that is JSON before comparing, so a change in one field shows as one line; any other text is compared as it is. Turning it off compares the bodies as sent |
| ◀ ▶ | — | Walk the changes ("Change 2 of 5"); the list scrolls to the one shown |
| Back | — | Closes the comparison and returns to Flows or the Repeater |

From 640 points of panel width the two sides show side by side (removed lines next to the added
lines that replace them, the two columns scrolling together, each also sideways); a narrower panel
shows one unified list. The comparison runs in the background, so the window never waits; at most
20,000 lines a side and 5,000 changed lines are compared ("Too different to compare line by line"
beyond, with both sizes).

**Find weak spots in an app's traffic (Findings).** Every completed flow of the traffic shown (live
or an opened session) is checked once in the background by passive checks: they only read the URL,
headers and bodies (the first 1 MiB of each, gzip and deflate decoded), and never send or change
anything. The Flows table's narrow **⚑** column (before Path) marks them: **⚑** for a flow with a
finding of Low severity or above, a small hollow circle for a flow with Info findings only, nothing
otherwise (technologies are not findings). Hold the pointer on the mark to see each finding explained
(at most five, then "… N more (see the Findings view)"): the title and severity ("Cookie without
Secure · Low"), why that kind matters, and what was seen on this flow (which header, cookie,
parameter, field or secret rule; names only, never a value); the box goes when the pointer leaves
the mark. Without a pointer (keyboard, screen reader), select the flow: the inspector's Overview lists
the same under **Findings**, with a quiet **Technologies** line under it. The column can be hidden
in **Columns** and sorts by the most severe finding. `is:finding` shows the flows with any finding
(Info too) and `finding:<kind>` one kind. The **Findings** tab in the strip at
the top of the Traffic tab carries a badge with the number of findings of Low severity and above
(Info is not counted, and technologies never are), coloured by the most severe one, up to "999+", in the
same scope as the view (this device or all devices, narrowed by the Flows filter); its hover splits
the count by severity, and the badge is hidden at zero. The view's first line says the same number:
"20 findings in 12 flows + 3 info, 4 kinds". The **Findings** view groups them by kind (the most
severe first) and then by app, with the number of flows and the severity as a word (and a colour); "still checking N flows…" shows while the
check catches up. Click an app to see its flows in the Flows view (the filter becomes
`finding:<kind> package:=<app>`). **All devices** widens the view from this device's flows to every
device's. **Save report…** writes a Markdown report (while a Flows filter is on, only the flows that
pass it: the file starts with ``Filter: `<query>` ``, and the message says "Saved N of M flows
(filtered)"; **Save as Markdown…** in the Map view does the same): the date, the scope, a summary table (kind,
severity, flows, apps), then per kind its advice and per app the flows (method, URL, status and
where; 50 per app, then "and N more"). Findings never hold the matched text: they name where
something is (the URL, a query parameter, header or cookie name, the body), never its value, and
the report's URLs are masked as in a HAR export without credentials (token and session parameters
and anything the secret rules flag become `[redacted]`). At most 32 findings are kept per flow (the
most severe). The checks, their `finding:` names and severities:

| Check | `finding:` | Severity |
|---|---|---|
| Secret or personal data (the secret rules: provider and private keys; a password, bearer token or JWT, which logins expect, is Info; email addresses are not reported) | `secret` | High (keys) or Info |
| JWT with `alg: none` (an unsigned token) | `jwt-alg-none` | High |
| CORS reflects another site's Origin and allows credentials | `cors-reflected-with-credentials` | High |
| Firebase Realtime Database read without any authentication (a `.json` read answered with data) | `firebase-open-database` | High |
| Cleartext HTTP | `cleartext` | Medium |
| Token or key in the URL | `token-in-url` | Medium |
| Credentials in the URL (user info before the host, or a password parameter: `password`, `passwd`, `pwd`, `pass`, `secret`, `client_secret`) | `credentials-in-url` | Medium |
| CORS allows the `null` origin | `cors-null-origin` | Medium with credentials, else Low |
| Storage bucket listing (an S3, GCS or Azure listing answered to a request without authorization or a signature) | `bucket-listing` | Medium |
| Possible open redirect (a redirect to another site named in a query parameter; OAuth, OIDC and SAML return addresses are left out) | `open-redirect-candidate` | Medium |
| Verbose error (stack trace or SQL error in a response) | `verbose-error` | Low |
| HTTP Basic authentication | `basic-auth` | Low |
| Long-lived JWT sent (valid for more than 30 days; times in seconds or milliseconds) | `jwt-long-lived` | Low |
| Internal IP address revealed (RFC 1918, 169.254/16 or fc00::/7 in a response, not a version number, not the emulator's own 10.0.2.0/24, not when the request went to an internal host) | `internal-ip-disclosure` | Low |
| Cookie without Secure (set over HTTPS) | `cookie-no-secure` | Low |
| Cookie without HttpOnly | `cookie-no-httponly` | Low |
| SameSite=None cookie without Secure | `cookie-samesite-none-insecure` | Low |
| Sensitive response may be cached (a 2xx GET answer with `Authorization`, a session cookie, or setting one, without `no-store` or `private`) | `sensitive-response-cacheable` | Low |
| Mixed content (an HTTPS page loading scripts, frames, styles or images over HTTP) | `mixed-content` | Low |
| GraphQL introspection answered | `graphql-introspection` | Low |
| GraphQL field suggestions ("Did you mean …" in an error) | `graphql-field-suggestions` | Low |
| JWT without expiry (no `exp`) | `jwt-no-expiry` | Info |
| Server version revealed (`Server`, `X-Powered-By`, `X-AspNet-Version`) | `server-version` | Info |
| CORS `*` with credentials (browsers refuse it) | `cors-any-with-credentials` | Info |
| Location sent (latitude and longitude in a query or body field) | `location-sent` | Info |
| HTML page without HSTS (over HTTPS) | `missing-hsts` | Info |
| HTML page without CSP or frame protection (X-Frame-Options or `frame-ancestors`) | `html-missing-security-headers` | Info |

**See what an app's servers run on (Technologies).** The same passive checks name the technologies
each flow shows: web servers (nginx, Apache, IIS, …), CDNs, WAFs and edges (Cloudflare, Akamai,
CloudFront, …), languages and frameworks (PHP, ASP.NET, Express, Next.js, Django, …), APIs and
backends (GraphQL servers, Hasura, gRPC, Firebase, Supabase, …), cloud providers (AWS, Azure), CMSs
(WordPress, Drupal, Shopify, …) and analytics and crash SDKs (Firebase Analytics, Crashlytics,
Sentry, AppsFlyer, …), from response and request headers, cookie names (never their values), hosts,
paths and, on HTML pages only, markers in the page. The **Technologies** section at the end of the
Findings view lists them per app and host, with the version when one was exposed, the category and
what showed it ("nginx 1.25.3 · Web server · Server header"); sort by host or by category, and click
a host to see its flows (the filter becomes `host:` and `package:`). It follows the Flows filter.
Technologies are Info and kept apart from findings: they never set **⚑** or the Info circle, never count for
`is:finding`, the Findings tab's badge or the Map's counts, and have no kind group of their own;
`finding:technology` filters the flows that show one. The report lists them in a **Technologies**
table (app, host, technology, version, category, evidence).

The findings start over when the traffic is cleared or another session is shown.

**Map an app's endpoints (Endpoint map).** The **Map** view in the strip at the top of the Traffic tab
groups the traffic shown as the **Group by** menu says:

- **App › Site** (the default): each app, then the sites (hosts) it connected to, then path
  template and method.
- **Site › App**: each site, then the apps that connected to it, then path template and method.
- **Site**: each site with every app together, then path template and method.
- **Flat list**: one row per endpoint (site, path template and method) in a table with the columns
  Site, Path, Method, Requests, Statuses, Errors, Findings and Apps (the apps that used it). Busiest
  first; click a column title to sort by it, again to reverse. A row reached with Tab shows its
  whole text and gives the list the arrow keys, Page Up and Down, Home and End while it has the
  focus; Tab or a click elsewhere gives them back.

Flows no app could be proven for are never guessed: they stay their own `unknown` group (or
`unknown` in the Apps column). The choice is kept per device window, and each grouping remembers
which groups you opened or closed. A path segment that is
all digits, a UUID, hex of 16 or more characters, or a token of 20 or more characters mixing letters
and digits becomes `{id}` (so `/users/42` and `/users/43` are one endpoint, `/users/{id}`), and the
query is left out. Each endpoint (path template and method) is one row: a method tag, the path with
its placeholders greyed, a bar for its number of flows, status chips such as `200 ×118`, and how many
flows ended in an error and how many findings those flows have, in words (findings are counted only
while they are of the traffic shown). **Find a path** narrows the rows by path or host. Click a row,
or press Enter on it, to see its flows in the Flows view (the filter
becomes `package:=<app>` `host:` `method:` and `path:` up to the first `{id}`; in **Site** and the
**Flat list**, where every app is together, there is no `package:`). In the Flat list, Tab reaches a
row's site and Enter picks it. A group's **Show flows** shows that app's or site's flows, or one
app's flows to one site. **All devices** widens the map from this device's flows to every device's.
**Copy list** puts the map on the clipboard as a plain list and **Save as Markdown...** writes it as
a file, both grouped as shown (a heading per group, one bullet per method, or one bullet per
endpoint for the Flat list; every name is a code span, so a hostile host or path can't inject a
link or HTML). The map is rebuilt at most once a second, and at once for another grouping. It
keeps at most 2,000 innermost groups (an app's site, an app under a site, or a site) and 20,000
path templates (the busiest) and says "N more not shown" for the rest (an app or site with
nothing left under it is counted, not listed: "N more apps not shown" in App › Site, "N more sites
not shown" in the others); a Flat list row names at
most 8 apps ("and N more"); the view draws at most 300 templates per group, while the list and the
Markdown have them all.

**Traffic and Logcat together.** Three ways to see what an app did on the network next to what its
log says:

- **Show Logcat around this** (a row's menu in the Flows table, for this device's live flows) opens
  Logcat filtered to the request's app (when it is known) and the 10 seconds before and after it:
  `package:com.example.app after:"12-16 10:00:05.250" before:"12-16 10:00:25.250"`.
- **Show traffic before this crash** (the menu of a crash or ANR line in Logcat, right-click it)
  opens Traffic on Flows filtered to the app that crashed (for an ANR, the app it names) from 60
  seconds before the crash to 2 seconds after it.
- The **Timeline** view in the strip at the top of the Traffic tab merges one app's requests on this
  device with its app events from Logcat in time order. Pick the app above the list (the app context,
  else the first app with traffic, is shown first). A request row shows its time, method, path and
  status; an app event shows its time and a coloured word: **Process started** (green), **Process
  ended** (grey), **Crash** (red) or **ANR** (amber), with the log line's text. Click a request to see
  it in Flows, or an event to see its line in Logcat (a filter that hides it is cleared). While
  Logcat isn't running the view says "Start Logcat to add app events", with a **Start Logcat**
  button. It keeps the newest 5,000 items and is rebuilt at most once a second.

Each tab keeps its own clock: Logcat's `after:`/`before:` are the device's local time (as its lines
show it), Traffic's are this computer's local time (as its Time column shows it). To translate, the
app reads the device's clock and time zone once per device run (`date +%s:%z` over adb) and works
out how far it is from this computer's; that reading is good to about a second, and it is read again
when the device restarts or a snapshot is loaded. Log lines carry no year: a line is taken to be
from this year, or from last year when that would put it more than half a year ahead (a December
line read in January). If the clock can't be read, the jump says so, and the Timeline shows requests
only with a **Try again** button.

**Send traffic to Burp, mitmproxy or HTTP Toolkit.** Open **Settings** in the library footer and, under
**Proxy**, choose the tool as the upstream proxy (Burp Suite and mitmproxy listen on
`127.0.0.1:8080`, HTTP Toolkit on `127.0.0.1:8000`; change the host and port for another setup, which
makes it **Custom**). Save. The app keeps recording every request and passes it on to the tool,
which sees the traffic as from an ordinary client. The tool re-encrypts with its own CA: to let the
app trust it, set **Upstream CA file** to the tool's CA certificate as a PEM file (Burp exports DER:
convert it with `openssl x509 -inform der -in cacert.der -out burp.pem`; mitmproxy:
`~/.mitmproxy/mitmproxy-ca-cert.pem`; HTTP Toolkit: export its CA certificate). **Accept invalid
upstream certificates** also works but accepts any server certificate; it asks first. Devices that
are on the proxy switch to the new upstream at once.

**Block QUIC.** Many apps (Chrome and Google's apps first) speak QUIC (HTTP/3 over UDP 443), which
an HTTP proxy can't see. On a Research device, **Block QUIC** (the Traffic tab's **Filters and tools**
section, or the Intercept view's top row) blocks UDP 443 while
the proxy is on, so those apps fall back to HTTPS through the proxy; it is on by default (Settings →
Proxy → **Block QUIC when the proxy goes on**) and goes away when the proxy is switched off or the
device restarts. On a Play Store device it is off: "Needs root. Apps that honour the proxy setting
don't use QUIC through it; others may bypass the proxy."

**Trust the proxy on a Research device.** Switch **Proxy** on in the Traffic tab. While the device
doesn't trust the proxy's certificate, a line over the table says "Apps and the browser will show
certificate errors until this device trusts the proxy's certificate." with **Install certificate**,
and the **Certificate** section at the bottom of the tab opens by itself. Install certificate (or
**Re-apply** in the section, when it already trusts it) uses root to install the certificate
twice: as a system CA, which apps use, and as a user CA (in `/data/misc/user/0/cacerts-added`),
which Chrome needs: Chrome checks certificates against its own root store and ignores CAs added to
the system store, but it honours CAs the user added. Because of the user CA, Android shows its
"Network may be monitored" notice. A spinner shows while it runs, then the status line: "Trusted by
apps and Chrome" when both are in place, "Trusted by apps; Chrome doesn't trust it yet" when only
the system CA is (use **Re-apply**), or "Trusted by Chrome only" when only the user CA is. When the
user CA was added or removed the app force-stops Chrome so it reads it again; if it was already
there with the same contents (also one you copied there by hand), nothing changes and Chrome keeps
running. If a step fails, it is named where the button is (for example "Couldn't bind the
certificate folder into zygote64"). After an install that worked, restart other apps that were
open: they keep their earlier trust decisions. Installing it is a lasting choice for that device: Android itself forgets the
certificate on a cold boot (a quick boot or a snapshot load can bring back the state of an earlier
run, certificate included), but once you have installed it (Install certificate, Re-apply, or
turning the proxy on, whose hover says so) the app installs it again by itself after every cold
boot, quick boot, snapshot load or restart of that device, once Android has started (trying once
more if the device is still offline); the status then says "Installed again after the device
started" and asks you to restart apps that were already open, such as Chrome. A device you never
installed it on is checked after every start and never given the certificate by itself; if a quick
boot or a snapshot brought one of ours back, the app removes it. **Stop trusting on this
device** (in the section, after a confirmation) takes the choice back: the certificate is removed
from the device now if it runs (the system CA and the user CA; only a user CA file whose name and
contents are one of the app's certificates is ever removed, never one you added yourself), and is
not installed again after a restart until you install it or turn the proxy on again; a quick boot or a snapshot saved while it was trusted brings it back only
until the app's check after the start removes it. A new identity for the device (Rotate, another
default or assignment) doesn't take the choice back or make it for you. Revoking an identity takes the choice back on every device that used it,
so a new default is not installed there by itself. **Verify** (with the
proxy on) opens a check page in the device's browser and says whether it got through. The **Identity** choice picks which identity this device uses (**Default**,
or one of its own). On Android 17 (API 37) the section notes that apps targeting Android 17 require
Certificate Transparency and won't accept this CA.

**Trust the proxy on a Play Store device.** A Play Store device has no root, so the certificate can
only be a user CA. Open the **Certificate** section of the Traffic tab (it opens by itself while the
proxy is on and the device isn't known to trust it) and press **Install guide**: the app copies the
certificate into the device's Download folder, opens the security settings and shows numbered steps
(Encryption & credentials → Install a certificate → CA certificate → the AndroidEmulator-CA file).
Then turn the proxy on and press **Verify**; "Trusted as a user CA by the browser" means Chrome
accepts it. Most other apps ignore user CAs and will still refuse the proxy; use a Research device
for them.

**Sites that use HSTS.** A site that sends `Strict-Transport-Security` (HSTS) tells the browser to
use only HTTPS for it and takes away the option to click past a certificate warning. That's all HSTS
does here: once the device trusts the proxy's certificate (see the two how-tos above), HSTS sites
work through the proxy like any other. Two tools cover the cases that remain:

- **Remove HSTS** (a checkbox next to **Block QUIC**, on every device, only while
  the proxy is on): the proxy deletes the `Strict-Transport-Security` header from every response to
  this device, so sites can't newly mark themselves HTTPS-only in the device's apps. While it is on,
  a coloured line says "Removing HSTS". Each response it changed is marked as edited, with "Remove
  HSTS" under the rules applied and the server's original head kept. It starts off every time the
  app starts, and goes off when the proxy goes off, the device stops or its window closes.
- **Forget HSTS in Chrome…** (in the **Certificate** section, Research devices only, while the
  device runs; it asks first): Chrome is stopped and the list of sites it learned are HTTPS-only is
  removed (its `TransportSecurity` files, as root). It says "Chrome forgot the sites it had learned
  are HTTPS-only." or "Chrome had no HSTS list to forget.". On a Play Store device it is off: "Needs
  a Research device (root)".

Sites on Chrome's built-in **preload list** (many large sites, and whole top-level domains such as
`.dev` and `.app`) stay HTTPS-only whatever you do: neither tool can remove them. They still work
through the proxy once the device trusts its certificate.

**Manage certificates.** Open **Certificates** in the library footer (or Settings → **Manage
certificates…**). The table lists each identity with its status (Active, Rotated, Revoked), dates
and how many devices chose it; the default is marked "(default)". Type a name and press **New** to
make one. Select a row for **Rename…**, **Set as default**, **Rotate…** (a new certificate takes its
place; the old key is deleted), **Revoke…** ("Devices that trust it will stop trusting it; the
private key is deleted.") and **Remove…** (only a rotated or revoked identity); the last three ask
first, and buttons that don't apply are off with the reason. **Export certificate (PEM)…** or
**(DER)…** writes the public certificate to a new file. **Export private key…** shows a warning,
asks for a password of at least 12 characters twice and writes a PKCS#12 file; this is the only way
a private key leaves the key store.

**Snapshots.** In the device window, Snapshots saves the current state under a name and restores
or deletes a saved one. A stopped device can also boot into a snapshot from the library. A loaded
snapshot brings its own adb daemon: the Logcat stream reconnects by itself with a marker, the shell shows that it ended (Restart
starts it again), the open tab's list is asked for again, and a Research device is made root again before the next tool runs.

**Screenshot and recording.** Toolbar Screenshot saves a PNG; Record starts a recording (a red REC
shows) and a second click stops it. Files go to the Pictures folder described above.

**Use with my tools.** Click "Use with my tools" in the library footer. It copies
`ADB_SERVER_SOCKET=tcp:127.0.0.1:<port>` and shows it in a small popup under the link (with a
Copy again button); paste it in your terminal and your own `adb`, Frida or objection reach the app's
devices without touching your normal adb server. If the app's adb server can't start, an error
banner says why instead.

**Use a device window.** Click and drag on the screen to touch; two-finger scrolling on the
trackpad and the mouse wheel scroll the device. Type to enter text; Backspace, Enter, Tab, Escape
and the arrow keys are passed on. The window keeps the phone's size and can't be resized, so there
are no black bars beside the screen.

**Find the buttons.** The toolbar on the right has Library at the top, then Install APK, Proxy
(dimmed while the proxy is off, filled while the device is on the proxy) and Developer tools; at the bottom, from top to bottom: Rotate; Screenshot and Record; Snapshots;
Android settings and Power (gaps separate the groups). In a short window (a phone turned to
landscape) the gaps and buttons get a little smaller so every button fits. The bar under the screen
has Back, Home and Recents. Volume up and down have no buttons, only shortcuts.

**Rotate.** Rotate switches between portrait and landscape (never upside down): the emulator turns
and Android turns with it, so apps and the home screen lay out in landscape. The app sets Android's
rotation over its private adb: in landscape auto-rotate is off and Android is held in landscape;
back in portrait Android gets its own settings again, so apps can choose their orientation. Touches
and keys keep going through while Android turns. The window follows the device's picture: when
landscape frames arrive it turns, keeping the phone's size (it only shrinks if the turned window
wouldn't fit the monitor), and portrait frames turn it back to its old size. A device that is
already in landscape when the app starts or attaches, or after a snapshot is loaded, stays in
landscape: Android is set to match the emulator. If Android doesn't follow Rotate, a notice in the
device window says so (in the library if the window is closed) and the emulator still turns.
Errors sending touches or keys show in the device window the same way.

**Turn the screen off.** Power turns the screen off as on a real phone; the device keeps running.
The window then says "Screen off" (click it, or press the Power shortcut, to wake it) and the
library shows "Running · Screen off".

**Close the window.** Closing the window asks whether to **Stop** the device or **Keep running in
background**; open it again from the library.

**Install an app.** Drop one or more `.apk` files anywhere on the window of a running device
("Drop to install" shows over the screen while you drag; drops wait while the close question is
open), or click **Install APK** in the toolbar (⌘I, Ctrl+I) and pick them. Only single `.apk`
files install; split bundles (`.apks`, `.xapk`, `.aab`) don't. Dropping other files says so and
installs only the APKs among them. The result shows at the top of the developer panel, or, with
the panel closed, as a slim strip over the top of the screen that touches pass through (its ×
closes it): "Installed <file>", or the error from Android.

**Developer tools.** The **Developer tools** button (⌘D, Ctrl+D) opens a side panel right of the
toolbar, with one tab at a time: Apps, Logcat, Traffic, Processes, Files, Shell and adb. The window grows to
the right by the panel's width and the phone stays where it is and keeps its size (if the wider window wouldn't fit
90% of the monitor, the phone shrinks just enough); closing the panel restores the window. On macOS
the system animates the window's width; elsewhere the window gets its new size at once and the panel's
contents slide in (and out) over about 0.18 s. Nothing animates when the system's "Reduce motion"
setting is on. **Resizing the panel:** while it is open the window can be resized in width only (the
height is fixed): drag the window's right edge, or the thin grip on the panel's left edge (dragging it
right makes the window wider, left narrower). The screen and the toolbar never move or scale; only the
panel's width changes, between 320 and 1000 points (and what fits the monitor). The width is the same
for every device, is saved in `settings.toml` as `panel_width` (default 440, not in the Settings
dialog), and is used the next time a panel opens. Closing the panel returns the window to the exact
device size, and rotating with the panel open keeps its width. The
panel shows while the device runs and reopens on its last tab. Tabs a device can't use are greyed
out with the reason on hover. Results of tools (saved, installed, errors) show as
a slim strip over the bottom of the panel (nothing moves when it comes or goes) and belong to the
tab they came from: a result doesn't follow you to another tab, and an error waits for its tab
until you dismiss it. A result never replaces an error you haven't dismissed. Other notices go after
6 seconds. A saved or pulled file's notice has **Show in Finder** (**Show in Explorer** on Windows).
A running copy (Download, Upload, Export) shows a strip with the bytes copied so far and **Cancel**
(cancelling a folder download removes what was copied; cancelling an upload removes the partly written
file on the device); every
button of a running action shows a spinner and can't be pressed again. If the window was closed meanwhile, saved files, installs and failed commands show in the
library instead; a tab's own failure (its list, log or shell) goes away with the window. The
keyboard stays with the device while the panel is open: Tab, Enter and the arrows go to Android,
never to the panel's buttons, until you click something in the panel. Click a text field to type in
it (a click on the **adb** tab puts you in its input at once); the app's shortcuts (⌘D, ⌘L, ⌘I, ⌘/
...) work in a text field too. Click a row of a list (Apps, Logcat, Processes, Files) and the list
has the keyboard, shown by a ring around it: Up and Down move the selection, PageUp, PageDown, Home
and End move further, Enter does the row's main action (open the app or folder), and Escape, a
click on the screen or another tab gives the keyboard back to the device. Tab and Space do nothing
in the panel, so they never reach a button by accident. After a snapshot is loaded the open tab
asks again by itself (and Logcat reconnects, with a marker).

**Apps.** The Apps tab lists the apps you installed, with a count: type in the search to narrow
the list by package name, tick **Show system apps** to include Android's own, and click
**Refresh** after changes made elsewhere (the list refreshes by itself after an install, and while
one refresh runs, Refresh waits). On a new device there are none yet, and the tab says so with an
**Install APK** button (the same as the toolbar's, ⌘I). Each row has **Launch**, **Stop**
(force-stop), **Restart** and **Details**, and a **…** menu with **Details**, **Export APK** and **Export data**; while an
action runs on an app its buttons are disabled with a spinner. Exports go
to `Downloads/AndroidEmulator` (see Configuration). Export data saves the app's private folder as a
`.tar`; on Play Store devices that works only for debuggable apps (no root). Click a row to select
it, Enter launches the selected app.

**Logcat.** The Logcat tab shows the device's log as it is written, one row per line: time, a
coloured level badge (hover for its name), the tag, and the message, which gets the rest of the
width; long messages scroll sideways, or tick **Wrap** to wrap them (up to five lines; wrapping
draws the newest 500 lines). Hover a row for the whole line. The log streams while the panel is
open (on any tab). When you close the panel and open it again, or the stream ends, the same log
goes on from its newest line with a "reconnected" marker, so what you were reading stays. Pick a
level (named, that level and above) and type a query in the field under it (see **Filter the log**
below); the quick filters under it switch Errors, Warnings, Crashes and Secrets on and off, **×**
clears every filter, and the app picker adds `package:` for one app. Lines of an app that has just
started wait up to two seconds for its name, so the first lines of a launch are not lost to a
package filter. Errors and
fatals are red, warnings amber. **Pause** stops the list (new lines are still collected and the
header counts them) and **Resume** adds them. **Clear** asks whether to clear the device's log too:
**Clear both** empties this view and the device's log (`logcat -c`, so the lines don't come back
when the log restarts), **Only this view** keeps the device's log. **Save** writes the lines the
filters show to
`Downloads/AndroidEmulator` (at most 64 MiB: a bigger log is refused with a message, so narrow the
filters or clear the log first). Tags and messages are shown as plain text: escape sequences and
other control characters become visible symbols, and invisible text-direction characters are
dropped. The newest 20 000 lines are kept; the header says how many older ones
were dropped. If the stream can't start, the tab says so and **Reconnect** starts it again. In a text
field, Escape only leaves the field; the next Escape goes to the device as Back.

**Processes.** The Processes tab shows the device's processes in a table and refreshes every 3
seconds while the tab shows; **Refresh** asks at once, and if a refresh fails the list stops
refreshing until you press it. The columns are **PID**, **Name** (app processes in normal text,
system and native ones dimmed), **User**, **S** (the state letter; hover the title for what R, S,
D, Z and T mean, or a cell for its meaning), **CPU %** (averaged since the process started, as
`ps` reports it, not its use right now), **Mem MB** (resident memory, RSS) and **PPID**. Numbers
are right-aligned in a fixed-width font so digits line up. Click a column's title to sort by it
(an arrow shows the direction) and click it again to reverse; equal rows stay in pid order and an
unknown CPU or memory value counts as the least. Drag the line between two titles to make a column
wider or narrower (the widths are kept while the app runs); **Name** takes the rest of the room.
In a narrow panel columns are left out so **Name** keeps at least 120 points: PPID first, then
User, S, Mem MB and CPU % (Name and PID always stay). The bar for the selected process names what
the table leaves out ("PID 4021 · u0_a190 · parent 412 · com.example.notes"), and the count line
says "Sorted by …" when the rows are sorted by a column that isn't shown. Rows are striped, as high as the Logcat rows, and only the rows on screen are drawn, so thousands
of processes stay smooth. Filter by name, user or an exact pid. **Tree** shows each process under
the one that started it, joined by thin guide lines (├ and └ into each row, a line down each level
that has more to come), with a ▸/▾ chevron to collapse or expand a process; a collapsed one says how
many children it hides ("zygote64 (42)"). The first time Tree is turned on every process with
children is expanded (also when the list arrives after Tree was turned on), and what you collapse
stays collapsed across refreshes and when Tree is turned off and on. **Expand all** and **Collapse
all** sit next to the Tree switch; with the list's keyboard, ← collapses the selected process or
goes to its parent and → expands it or goes to its first child. The row under the pointer (or the
selected one) tints its parent's name and lights its children's guide line. Each level is indented
16 points, at most 6 levels (hover a deeper name for its depth).
While a filter is on, the tree shows the matches with all their parents. A process whose parent
isn't listed, or that is (on a hostile device) its own parent or in a loop of parents, is shown at
the top level, so every process appears once; the tree shows at most 5000 rows and stops indenting
at 64 levels. **This app only** (enabled once an app context is chosen; otherwise the hover says
"Pick an app first") shows only the context app's processes (`com.example.notes` and
`com.example.notes:sync`) and the processes they started. **Hide root** (off by default, kept per device) leaves out the processes run by root (uid 0, the `root` user) from the list and the tree; a note under the toolbar says how many are hidden, and in the tree a hidden process's other children move up under its nearest shown parent. A jump (a Highlights match, Go to) to a root process turns the box off so the process shows. While the pointer is on the table a
newer list waits, so rows don't move under it (the count line says so), and shows when the pointer
leaves. Click a row to select it (the selection follows the process; Up and Down move it once the
list has the keyboard; the bar empties while the process is filtered out or under a collapsed
parent); the bar above the table then offers, in the same order as the detail pane, **Stop app…** (on app processes:
force-stops the app after you confirm) and **Kill…** (sends SIGTERM after you confirm, never to
process 0 or 1; a process that is still there after two seconds gets SIGKILL, and the notice says
what happened, "Process N didn't stop" if even that failed). Kill needs root, so it works on
Research devices only (on Play Store devices it is disabled, with the reason on hover). The memory
and CPU columns need a `ps` that knows `RSS` and `%CPU`; an older one is asked for the other
columns and those two show "—".

**Process details.** Press Enter on the selected process, or double-click its row, to open a pane
under the table (a single click only selects). It shows the process's **command line**, **user
ID**, the **package**, the apps the device lists for that user ID, its **parent** (pid and name), its **open ports** (TCP and UDP sockets, IPv4 and IPv6, with the local address, port and
state: LISTEN, ESTABLISHED or the state's number) and its **open files** (not sockets, pipes or
anonymous inodes; at most 500, collapsed until you open them). The pane's buttons are **Logcat for
this PID** (opens Logcat with the query `pid:<pid>`), **Stop app…** and **Kill…** (both still ask
first), **Refresh** and **Close**; Escape closes the pane too (the next Escape gives the keyboard
back). A process names itself, so the package counts only when the device lists that app for the
process's user ID (`cmd package list packages -U --uid`); otherwise the pane warns "Claims to be
… — not this process's app", and **Stop app…** (here and in the bar above the table, which says
"Checking which app this is…" until the device answers) stays off. It also stays off when the
package the device answers isn't the listed process's own (the pid was reused meanwhile). The question names the package
and the uid. The command line is the process's arguments joined by spaces, so an argument that
holds a space can't be told from two. When a list is capped the pane says so ("Showing 500 of N
open files", "The ports list may be incomplete") and an answer cut short is marked as such.
Descriptors are read in numeric order (`sort -n`, or the device's own order where `sort -n`
isn't available). Everything comes from one read-only script over `/proc` on the device; the lists are
capped and shown as plain text. The ports and files need root: on a Play Store device the pane
still shows the command line, user ID, package and parent where the device lets the shell read
them, with a note that the rest needs root. The pane opens for the process you chose; it doesn't
follow the selection, and it closes when a snapshot is loaded.

**Right-click menu and Properties.** Right-click a process (in the table or the tree; it also
selects the row) for its menu: **Properties…**, **Go to ▸** (**Executable**: the Files tab opens
the executable's folder with the file selected; **Working directory**; **App data folder**, the
app's `/data/data/<package>`, only for a process the device confirmed as an app's), **Copy ▸**
(**PID**, **Name**, **Command line**, to this computer's clipboard; the command line is read from
the device first when it isn't known yet), **Show in Logcat** (Logcat with `pid:<pid>`), **Show
details** (the pane above), **Stop app…** (on a confirmed app's process) and **Kill…** (Research
devices; on Play Store devices it is off). An item that is off says why in small text under it. A Go to reads the path from the
device first; when it can't be read (no root on a Play Store device, or the process ended) a notice
says why instead of jumping. **Properties…** opens a window (one per device window; move it,
close it, **Refresh** it; it stays open when a Go to switches to Files) with the process's name,
kernel name, PID, parent, user and uid, state and its meaning, threads, start time (the device's
clock: boot time plus the process's start ticks, and how long after boot), CPU time, memory (RSS
and virtual), priority and nice, SELinux context, package and app uid, and command line; the
**executable** (path, size, permissions as `-rwxr-xr-x (0755)`, owner and group with their ids,
modified time and SELinux label, read through `/proc/<pid>/exe` with `stat -L`); the **working
directory**, **root** and number of open descriptors; and the open files and ports, collapsed. Each
path has a **Go to** button. A field the device didn't give shows "—", and a small line under its
group says why ("Needs root" on a Play Store device, "The process ended" when it couldn't be read). Everything is
plain, selectable text from one read-only device script, capped field by field.

**Files.** The Files tab is a file browser for the device, laid out like Finder's list view or
Explorer's details view. On the left are the **places**: Storage, Download, `/data/local/tmp`, and
(Research devices only, with root) `/data`, plus **This app's data** and the app's other folders
once an app's details have been read; a place that can't be used is greyed out with its reason as
small text under it. Above the list is a **breadcrumb**: each part of the path is a button, and
clicking the empty end of the bar (or ⌘L, Ctrl+L on Windows) turns it into a field where you can
type a folder and press Enter. A **Refresh** button, a filter field (a case-insensitive part of a
name; it never hides the `..` row), **Columns** and a **⋯** button, which opens the same menu as a
right-click on the empty part of the list, sit beside it. Both kinds of device start at `/sdcard`;
Play Store devices can't read system folders. While a folder loads, the old list is dimmed and
takes no clicks. Lists show the first 5000 entries of a folder.

The list has the columns **Name**, **Size**, **Kind** and **Modified**, and (from **Columns** or the
header's right-click menu) **Permissions**, **Owner**, **Group** and **SELinux label**; in a narrow
window the optional ones are left out first. Each row has a small icon for its kind (folder, link,
text, code, image, archive or APK, database, binary, unknown), drawn by the app; the kind comes from
the name only, and a link shows its target. Click a title to sort (again to reverse); folders always
come first. The first row of every folder but `/` is **`..`**, which opens the parent folder; it
can't be renamed, deleted, downloaded or sorted. There are no Back, Forward or Up buttons: see the
keys below. A status bar under the list says "N items", "M selected, X MB" and how the folder is
read (root, `run-as` or shell).

**Browse files.** Click a row to select it, Shift-click for a range, ⌘-click (Ctrl-click on
Windows) to add or remove one, and ⌘A (Ctrl+A) for all. Arrow keys, Home, End, Page Up and Page
Down move; **typing the first letters of a name jumps to it**. Enter or a double-click opens a
folder, or a file in the viewer; Backspace goes up a folder. **Back and Forward** are on ⌘[ and ⌘]
(Alt+Left and Alt+Right on Windows), on the mouse's back and forward buttons and in the **⋯**
menu. ⌘R or F5 refreshes and ⌘L edits the path (while the Files list shows; elsewhere they open
the Library and rotate the screen). F2, or a second click on the selected name, renames in place;
Delete (and ⌘⌫, Ctrl+Backspace on Windows, only while the Files list has the keyboard) deletes after a
question that names the item; the Menu key or Shift+F10 opens the row menu; Esc leaves the list.
Keys in the list or in the viewer never go to the device. The Shortcuts window lists them under
"Files tab".

The **row menu** (right-click, the **⋯** on the row, the Menu key) offers, for a file: **Open in
viewer**, **Open as hex**, **Properties**, **Copy path**, **Download…**, **Rename…**, **Delete…**,
**Cut**, **Copy**, **Compare with…** and **Search in this file…**. For a folder: **Open**,
**Properties**, **Copy path**, **Download…**, **Rename…**, **Delete…**, **New file…**,
**New folder…**, **Upload…**, **Paste**, **Search in this folder…**, **Recently modified…** and
**Refresh**. A disabled item says why in small text under it. Nothing is right-click only. Device
names are shown as plain text; **Copy path** is off for a path with invisible or direction-control
characters, so what you copy is what you see.

**Cut, copy and paste on the device.** **Cut** and **Copy** (the menu, or ⌘X and ⌘C when the list has
the keyboard) mark the selected items for **Paste**, and also put their paths on your computer's
clipboard as text, one per line. **Paste** (⌘V, or the menu of the folder on show or of a folder row)
copies with `cp -a` or moves with `mv` inside the device, through one checked script: both folders
are resolved on the device, both must be in the places that can be changed (see Manage files), an
item can't go into itself or into the folder it came from, and source and destination must be
reached the same way (copying between two apps' folders needs root). If a name already exists in the
destination, the app asks first and says so; **Replace** removes and replaces only the names that
question listed (compared ignoring case). Any other name that exists is a conflict: the paste stops
with "an item with that name already exists" and nothing is removed. **There is no undo for Paste**,
and the question says so. You can also drag rows onto a folder row to move them, after the same
question.

**Upload and download.** **Upload…** (in a folder's menu; or drop files or folders from Finder
or Explorer on the list, which uploads into the folder on show or the folder row under the pointer)
copies from your computer to the device. Upload never overwrites: a name that is taken becomes
`name (2).ext`, `name (3).ext` and so on up to `(99)`, picked on the device just before each push,
and a cancel or failure removes only what that upload created. **Download…** (the file and folder
menus and the viewer's menu; several selected rows go together into one chosen folder) asks where
to save on your computer: a file picker for one file, a folder picker otherwise. Nothing on your
computer is ever overwritten (a taken name becomes `name (2).ext`, and the notice says which name was
used), and a file whose name Windows or macOS acts on by itself (`.scf`, `.url`, `.lnk`,
`.library-ms`, `.searchConnector-ms`, `.terminal`, `.command`, `desktop.ini` and the rest of the
folder download's list) is saved with `.txt` added; the same holds for **Pull** and the files of
**Export APK** (a name you type in a save dialog is kept as typed). One download runs at a time,
with progress and **Cancel**. A copy stops with a message when it would write more than 2 GiB or
leave less than 1 GiB free on your disk. A folder is copied as files and folders only (links are
skipped and the notice says how many) and stops at 2 GiB or 100,000 items; its size isn't known
beforehand, so its row says "stops at 2 GiB". If the copy ends early the notice says "The copy
stopped early" and what arrived is kept.

**File properties.** **Properties** opens a window (one at a time) with the name, full path, type
(from the file's start), size, owner, group, mode as text and octal, SELinux label, modified time
(this computer's local time on a 24-hour clock, like the viewer's file facts and the backups; "—"
when the device's time is past what can be shown) and a link's target. A field the device didn't give shows "—", with the reason as small text under its
group. **MD5, SHA-1 and SHA-256** of a file, and a folder's **item count and total size**, are
computed only when you ask (the count stops at "1 000 000 or more", and the size is read only below
that). Each answer is matched to its own request, so a late answer never shows for another item.

**Manage files.** **Rename…** turns the name into a field in its row (characters that don't show are
left out of what the field holds; a new name can't contain them): Enter confirms, Escape cancels; a
name with a `/`, a control character, `.` or `..`, or one longer than 255 bytes is refused, and an
existing name (in any letter case, except for a rename that only changes case) is never replaced.
**Delete…** asks first, naming the item (for a folder: "and everything inside it"), and can't be
undone. **New file…** and **New folder…** ask for a name. Changes work only in app and user storage:
shared storage (`/sdcard` and its real places under `/storage` and `/data/media`), `/data/local/tmp`
and an app's data folder (`/data/data/<package>`; on a Play Store device only for a debuggable app,
through `run-as`), and never on those folders themselves. Everything else (system folders,
`/data/system`, `/cache`, ...) is refused with "Outside app and user storage"; use the Shell tab for
those. The device itself checks the real folder (after following links) again before anything
changes, so a link that leads out of these places is refused too; the delete question names the link
when the folder is reached through one, and deleting a link says it removes the link, not its target.
The list is read again after a change and the notice says what was done.

**Open, edit and save a file.** Double-click a file, press Enter on it, or choose **Open in
viewer** (**Open as hex** starts in the hex view); **Back** (or Escape) returns to the list. The
viewer reads the file with its facts (type, size, owner, group, mode, SELinux label) on the device,
with `run-as` inside a debuggable app's data on a Play Store device. Only regular files open: a pipe,
socket or device (or a link to one) is refused with "Only regular files can be opened" and never
read, so it can't hang the viewer or take data another reader waits for. A file up to **4 MiB** opens in
memory and can be edited; a larger one opens **read-only and paged** (64 KiB pages, at most 1 MiB
kept in memory, **Retry** on a page that failed) in both the text and the hex view, and you can still
search it.

A file opens as **Text** when its bytes decode without loss as UTF-8 (with or without a BOM) or as
UTF-16 with a BOM, and in **Hex** otherwise (a NUL byte, bytes that aren't valid text). **Reopen as
Latin-1** reads the bytes as Latin-1 when you ask for it; **Reopen as detected** goes back. The
encoding and the line endings (LF, CRLF or mixed) are shown, kept on save and changed only by you;
opening and saving without an edit writes identical bytes. The text view has line numbers, **Wrap**,
go to line, undo and redo (up to 1 000 steps and 64 MiB), and colours for JSON, XML (Android XML,
plist, SVG), HTML, JavaScript and TypeScript, CSS, SQL, YAML, INI and `.properties`, shell, Kotlin
and Java, smali and Markdown. The format comes from the name, then the start of the content, and you
can pick another. Colours stop after the first 1 MiB with a note, and secret matches (the same rules
as Logcat and Traffic) and your Highlights words are marked, the secret look first; marking secrets
stops after 10 000 matches with the note "Secret marking stopped after 10 000 matches". **Format**
and **Minify** (JSON and XML) are one undoable step each, and are refused when the result would pass
4 MiB. Compiled Android XML (AXML) is shown decoded and read-only; the hex view can still edit its
bytes. ABX files (Android 12 and later binary XML in `/data/system`) are shown in hex with a note and
are not decoded. HTML and SVG are shown as source and nothing is ever rendered or run. There is no
image preview.

**Save.** **Save** (⌘S, Ctrl+S) asks first, naming the file and the device. Before the first write
the original is copied to an owner-only **backup on your computer** (`backups/files/<device>/`, up
to 200 backups and 1 GiB per device, oldest removed first with a note; never in a workspace
export). The new bytes go to a staging file on the device and are checked by SHA-256, then written
into the opened file in place (so its owner, mode and SELinux label stay) and checked again; a
mismatch says so and keeps your edits open. If the file changed on the device since you opened it,
the question says "This file changed on the device since you opened it", with **Overwrite anyway**,
**Reload** (drops your edits after its own question) and **Cancel**. **Restore backup…** lists this
file's backups, newest first, with their time (local time, 24-hour clock) and size, and puts one
back after a question (it backs up what it replaces). Save is off, with the reason as small text,
for a symbolic link ("This is a link to <target>; open the target to edit it"), for a file that
became a link before the write, and where the device doesn't allow a write: shared storage is
written as the shell user, other places on a Research device as root through the file's real
parent folder, and on a Play Store device only inside a debuggable app's data (`run-as`). Closing
the file, opening another, leaving the tab, closing the window, Stop, Delete and quit ask first
(**Save**, **Discard**, **Cancel**). A device that stops by itself keeps the viewer and your edits
open with Save turned off and a note; Save returns when the device runs again. **Settings →
Backups of edited files** shows their number and size, with **Delete all…**.

**Read and edit bytes in hex.** The hex view shows the offset, 16 bytes per row in hex and as
characters (your Highlights words are marked in the characters), and scrolls without limit. Click
or drag to select; **Go to offset** and the search for a byte pattern (`??` stands for any byte) or
for text work on the whole file, also a paged one. Editing (files up to 4 MiB) overwrites bytes by
typing hex or text, with a visible **Insert/Overwrite** switch, delete, and undo and redo. The
**inspector** at the cursor shows the bytes as int8, 16, 32 and 64 (signed and unsigned, little and
big endian), float, double and Unix time (seconds and milliseconds). **Copy as…** copies a selection
as hex, base64, a C array or a Python bytes literal (at most 1 MiB). **Strings** lists the printable
ASCII and UTF-16 runs with their offsets and a minimum length, with a jump to each (at most 50 000
runs; the list says when it is cut). The file's facts and, for a SQLite file, the Database view
are in the viewer too (**Open as hex** shows the raw bytes, read-only).

**Find and replace.** ⌘F (Ctrl+F) opens Find in the text view, with **Case**, **Whole word** and
**Regex**, a match count, next and previous (⌘G, Shift+⌘G), **Replace** and **Replace all** (`$1`
groups work in a regex replacement). One linear regex engine runs plain text too: a pattern is at
most 1 KiB, at most 100 000 matches are counted ("100 000+ matches"), and Replace all is refused
when the result would pass 4 MiB.

**Decode a selection.** Select text or bytes and press **Decode selection**: it is decoded as
base64, hex, URL encoding, gzip or zlib and shown as text or hex in a side panel (input and output
at most 4 MiB). Decoded output is data: it is shown, never run.

**Compare a file.** **Compare with…** (the row menu, or the viewer) compares a file with its
newest backup or with another file on the same device, picked in the Files list or typed as a path:
a line diff for text and a byte diff for binary. **Each side must be under 4 MiB**; otherwise the
compare ends with a reason.

**Search in files.** **Search in this folder…** or **Search in this file…** (a folder's menu also
has the **Secrets** preset) opens a panel with the query and its options: **plain text** (**Case**,
**Whole word**), **regex** (the `regex` crate: linear time, no look-around) or **hex bytes** (`??`
for any byte, at most 256 bytes); the **encodings** UTF-8, UTF-16 LE, UTF-16 BE and Latin-1 in any
combination (UTF-8 and UTF-16 LE at first; a text or regex search runs once per encoding); **Include**
and **Exclude** name filters (up to 16, each up to 256 characters, `*` and `?` only, matched on the
file's name); a **Depth** (empty: every level, up to 64); the **largest file** (16 MiB at first);
and **Skip binary files** (off at first). The folder is streamed from the device as `tar` and
scanned in memory; nothing is unpacked on your computer. Limits: 1 GiB of searched files read (up to
16 GiB), 50 000 files (up to 1 000 000), 2 000 matches and 50 per file (a hex search in one file may
find up to 10 000). Files that are skipped (too large, filtered by name or depth, binary when
skipped) are read through against their own 16 GiB allowance and **do not count toward the bytes
read**; the results say how many were skipped and why. A file bigger than 4 MiB is scanned in 4 MiB
parts, and the results say "Searched in 4 MiB parts"; a regex match longer than 4 KiB that crosses
the edge between two parts may be missed. Every limit that stopped a search says so. **Each search
has its own Stop**; a stopped search ends with "Stopped" and keeps the matches found so far. One
search runs per window.

Results show a row per match with the path, offset, line (for text), encoding and an excerpt of at
most 120 characters with the match marked; **click a row** to open the file in the viewer at that
offset or line. **Copy** copies the rows as text and **Save as CSV** writes a file in the exports
folder with the columns `path`, `offset` (in hex), `line`, `encoding` and `excerpt`, with the same
formula guard as the database export. **Secrets** findings and any excerpt that looks like a secret
stay hidden until you turn on **Show secret text**, which is per window and never saved; Copy and
the CSV are redacted the same way by default. The Secrets preset uses the shared secret rules
(tokens, password and key assignments, AWS, Google and GitHub keys, private key blocks, email
addresses) and refuses a single file. **Recently modified…** lists files that changed in the last 5
minutes, 1 hour, 1 day or a number of minutes you type (1 to 10,080), newest first; neither search
ever starts at `/`, `/proc`, `/sys` or `/dev`. On Play Store devices both work only where the Files
tab can read: shared storage and a debuggable app's data folder.

**Open a database.** A SQLite file opens in the viewer's Database view. The app copies the file (with
its `-wal` and `-journal`, so recent changes are included) into a private folder, at most 256 MiB
together, and opens the copy; a "Copying..." strip with **Cancel** shows while it copies. The file on
the device is not changed until you save. On the left are tables, views, indexes and triggers (a
table's row count beside it); the tabs are **Rows**, **Structure** and **Info** (with a quick check).

**Browse.** Rows are 100 a page, with **Previous** and **Next**; click a column title to sort by it,
and again to reverse. The filter row under the headers narrows the rows. A cell opens in a panel
with its full value (text, JSON, hex), **Copy** and **Save cell to file...**. Long text cells are
cut in the grid and blobs show their size and first bytes as hex. **Search all tables** looks for
text in every table: **Case** (off by default) and **Regex** (off by default; `.`, `\w`, `\d` and
`\s` match ASCII only unless the pattern starts with `(?u)`), at most 2,000 hits and 60 seconds,
with **Stop**; each cell is scanned up to 64 KiB. Hits that look like secrets, their keys too, are
hidden until **Show secret text** (per window, never saved); click a hit to select its row. Expand
**SQL** to type a statement and press **Run**; a statement stops after 5 seconds or at **Stop**,
results are capped at 10,000 rows, and `ATTACH`, settings `PRAGMA`s and extensions are refused.
**Export CSV** saves what the grid shows to `Downloads/AndroidEmulator`; text that starts with `=`,
`+`, `-`, `@`, a tab or a carriage return gets a leading `'`, and a field with a quote, comma,
semicolon, tab or line break is quoted. **Export database...** saves a copy of the database.

**Edit.** Editing works on a copy taken with the owning app stopped. The first edit (the **Edit…**
button, a double-click on a cell, **Add row**, **Delete rows** or SQL that changes data) asks "Stop
<app> and copy again?"; **Stop and copy** stops the app and takes the edit copy, **Cancel** changes
nothing. A database no app owns, or one that needs root on a device without it (other users' data,
`user_de`), keeps **Edit…** off with the reason beside it; a debuggable app on a Play Store device
is reached through `run-as`. Edit a cell, **Add row**, **Delete rows**, or run SQL that changes
data; each change is counted in **Show changes (n)**, which lists them, and **Undo** takes the last
one back (at most 1,000 changes; a value up to 4 MiB by hand and up to 64 MiB from a file). A table
with an Android-only collation, no usable key or a shadowed row id is read-only, with the reason
shown. **Enforce foreign keys** is off at the start of each edit copy (the app's own setting can't
be known); foreign key problems are warnings, never blockers. **Discard changes** asks, then throws
the changes away and takes a fresh edit copy (the app is stopped again).

**Save to the device.** **Save…** runs an integrity check on the changed copy first (a damaged
result blocks the save) and then asks, naming the database and the device. When you confirm, the app
is stopped and the device's file is checked against the baseline. A database that changed meanwhile
stops the save with "The database changed on the device"; **Overwrite anyway** writes your copy over
it (what is there is backed up first), **Cancel** stops. A backup of what is there is kept on your
computer, the new file is written through a staging copy and checked by SHA-256, the old `-wal`,
`-shm` and `-journal` are removed, and the result is verified. If a step after the removal fails,
the backup is written back by itself. **Open the app** starts the app again afterwards. While it
saves, the dialog's **Hide** closes only the dialog: Close and Discard are refused until the save
ends, and Back, closing the window, stopping the device and quit wait for it. A save is refused when
any of the device's files is over 256 MiB.

**Restore a backup.** **Restore backup...** lists the backups of this database with their local
24-hour times and, after a confirm, writes one back the same way (the current file is backed up
first) and reopens the database. If the write-back never answers, the message says "The restore may
not have finished...": check the file before using it. Backups are owner-only files on your computer
(200 files and 1 GiB per device), never in a workspace export.

**Back** returns to the viewer and deletes the copies; copies are also deleted when the window closes
or the device stops (unsaved changes in an edit copy are lost then). A copy that gets no data from
the device for 30 seconds is given up. Screenshots of the Database view are pending (the owner's).

**Shell.** The Shell tab is a terminal on every device. On a Research device it is a root shell:
everything you type runs as root, so be careful (the header says "Root shell"). On a Play Store
device it is a normal `adb shell` as the shell user, with no root (the header says so). When the
session opens the app checks `id -u` once and shows what the session really is, so a Research
shell that isn't root says so instead of claiming root. Click the terminal and type: it behaves
like a terminal window, with tab completion, command history of the device's shell, colours, and
programs such as `top`, `vi`, `less` and `htop`. Keys go to the shell as an xterm would send them:
Enter, Backspace, Tab, the arrows, Home and End, Page Up and Down, Delete, F1 to F12, Ctrl+letter
(Ctrl-C interrupts a command, Ctrl-D ends the input, Ctrl-Z, Ctrl-L) and Escape. Escape stays in
the terminal; to leave it click the device screen or a toolbar button. On a Mac the app's own ⌘
shortcuts (⌘D, ⌘L, ...) keep working; on Windows and Linux, where they use Ctrl, the terminal keeps
every Ctrl+letter for the shell while it has the keyboard (use the toolbar buttons then), Ctrl+C
copies the selection and interrupts when nothing is selected, and Alt+Backspace deletes a word. ⌘C copies what you selected with the mouse, ⌘V pastes (in one piece,
bracketed when the program asked for it; control characters in pasted text are dropped), and ⌘K
clears the scrollback and asks the shell to redraw its prompt. The mouse wheel scrolls through the
last 5000 lines (on the alternate screen of `less` or `vi` it sends the arrows instead); typing
brings you back to the bottom. The grid fills the panel: dragging the panel wider or narrower
changes the number of columns and rows, and the shell is told once the size has stayed the same
for a moment, so full-screen programs redraw to fit. If the shell stops reading what you type, the tab says "The shell isn't reading input" and drops
the input; if it stays stuck for 10 seconds the session ends. **Restart shell** ends the session (and
anything still running in it) and opens a new one with an empty screen; **Clear** empties the
scrollback. The shell opens when you open the tab, stays open while the panel is open, and
closes with the panel. If the shell ends (for example you typed `exit`) or can't open, the tab
says "Session ended" and **Restart** opens a new one.

*Several sessions.* A small tab strip above the terminal holds the sessions ("1", "2", ...). **+**
opens another one (up to 4 per device; with 4 open it is off and says "Close a session first"),
and the **×** beside a session closes it and ends only its adb process. Each session has its own
screen, scrollback, search and size, and its output keeps being read while another tab shows.
Closing the panel or stopping the device ends them all.

*Search the output.* **Search** in the toolbar, ⌘F on a Mac or Ctrl+Shift+F on Windows and Linux
(Ctrl+F stays the shell's) while the terminal has the keyboard, shows a search field in place of the
hint line, so the terminal keeps its size. Typing searches the scrollback and the screen, ignoring
case, and shows the newest match; Enter or ↓ goes to the next one, Shift+Enter or ↑ to the one
before, wrapping at either end, and the terminal scrolls the match into view (at most 5000
matches are counted; the search starts a moment after you stop typing, and a search that would
take too long covers the newest output and says "Search stopped early"). Escape in the search field, or **Done**, closes it and gives the keyboard
back to the terminal; this is the one place where Escape doesn't go to the shell.

*Save a transcript.* **Save transcript** writes the session's scrollback and screen as plain text
to `Downloads/AndroidEmulator` (`<device>-shell-<time>.txt`, readable only by you). Each row is one
line without trailing spaces; colours, escape sequences and control or invisible characters are
left out, the same as for copied text. While a full-screen program such as `vi` shows, the button
is off ("Leave the full-screen program to save the scrollback").

*History.* The **History** menu lists the commands typed in the Shell tab (newest first); choosing
one pastes it at the prompt without running it, and **Clear history** forgets them (after asking). A line is kept
when you press Enter, only if it is certain what you typed: only text, Backspace and Ctrl-U were
used on it (not the arrows, Tab, Ctrl-R or Escape), the screen isn't a full-screen program's, and
the screen shows it (so a password typed where the shell doesn't echo is never kept). The shell's
own history (Up arrow) is untouched. The list lives in memory unless **Remember command history**
is on (see the adb tab below for how it is saved and which lines are never written; the Shell tab
uses `history/shell.txt`).

The device's output is never trusted. It can't write to your clipboard, set a window title, open
links, change the size of the grid or draw pictures; those sequences are ignored. Only the three
questions programs need (where the cursor is, whether the terminal is OK, and what kind of
terminal it is) are answered, with fixed text and numbers from the app itself. Control characters
and invisible text-direction characters are shown as plain symbols. Copied text is made plain the same way, and the answers to its questions are limited to a few
per second. A burst of output is read a
frame at a time, and what the window can't keep up with is dropped with a note saying how many
bytes. Colours are drawn on a fixed dark background whatever the theme; bold text is drawn
brighter (the font has no bold). How it works: the adb client runs under a pseudo-terminal of the
app's own, because adb only forwards the window size of a real terminal (`adb shell -t -t`); on
Windows that is ConPTY, which is built in but hasn't been tried yet.

**Run adb commands.** The **adb** tab (after Shell) runs the adb command you type on this device,
the same as typing `adb ...` in a terminal but without one. Type the arguments (not `adb`
itself, though it is accepted) and press Enter, for example:

| Type | What it does |
|---|---|
| `devices` | Lists the devices of the app's own adb server |
| `install app.apk` | Installs `Downloads/AndroidEmulator/app.apk` (or any absolute path) |
| `shell dumpsys battery` | Runs one command on the device |
| `logcat -d` | Prints the log as it is now and ends |
| `push notes.txt /sdcard/` | Copies a file to the device |
| `forward tcp:8080 tcp:8080` | Forwards a port on this computer (127.0.0.1 only) to the device |
| `bugreport` | Saves a bug report as `bugreport-<time>.zip` in `Downloads/AndroidEmulator` |

The line is split like a shell would split it (single and double quotes, and a backslash before a
space, a quote or another backslash; a backslash before anything else is kept, so Windows paths
work), but it is never given to a shell: each word becomes one argument of adb, so `;`, `|`, `$`
and `*` mean nothing. A line with unbalanced quotes is refused. The command always runs on this
device and on the app's own adb server, so these are refused, each with a one-line reason: adb's
own options before the command (`-s`, `-t`, `-d`, `-e`, `-P`, `-H`, `-L`, `-a`), commands about the
server or other devices (`kill-server`, `start-server`, `connect`, `disconnect`, `pair`, `reconnect`,
`wait-for-*`, `host-*`, `usb`, `tcpip`, `mdns`), commands that read or write other files on your
computer (`backup`, `restore`, `sideload`, `keygen`, `emu`), `pull` and `sync` (use the Files tab to
copy files from the device: it checks every name), `shell` without a command (use
the Shell tab) and `logcat` without `-d` (use the Logcat tab). `forward` and `reverse` accept
only `tcp:<port>` or `localabstract:<name>` for the end on this computer (`reverse` only
`tcp:<port>`). A forward can be used by any program on this computer while it exists. Remember that
`reverse tcp:9000 tcp:8000` lets apps on the device reach port 8000 on this computer.

Relative file names (for `install` and `push`) start in `Downloads/AndroidEmulator`. `bugreport`
(with or without a destination, which must be inside that folder and is otherwise ignored) is taken by
the app itself: it streams `bugreportz -s` from the device into `bugreport-<time>.zip` there (private,
at most 2 GiB) and checks that it is a zip; adb's own `bugreport` is never run. An older system image whose
`bugreportz` has no `-s` gets a message instead.
Absolute paths are allowed for the files you install or push, and `..` is not. Output (standard
output and errors) is shown as plain text, the newest 2000 lines are kept, and the last line says
how the command ended (`exit 0`, `exit 1`, `stopped`). One command runs at a time: **Stop** ends it,
and a command that runs for 10 minutes is stopped. **Clear** empties the output, and closing the
panel stops a running command. `root`, `unroot` and `reboot` restart the device's adbd, so the Shell
and Logcat streams end and root is asked for again when needed.

*History, completion and presets.* Up and Down in the input walk the last 500 typed lines (what you
had typed before the first Up comes back when you walk past the newest line). **Tab** completes the
word at the end of the line: the first word from the adb commands the tab accepts, after `shell` from
a short list of device commands (`pm`, `am`, `dumpsys`, `cmd`, `content`, `settings`, `getprop`, `ls`,
`cat`, `ps`, `id`, `logcat -d`), then their subcommands, and app names (from the Apps tab's list)
after `pm path|clear|dump|list packages`, `am force-stop|start -n`, `dumpsys package` and
`uninstall`. Tab first adds what all candidates share, then tries them one by one (the candidates are
listed under the output). Completion only edits the line; nothing runs until you press Enter or
**Run**. The **Presets** menu beside Run offers ready-made lines: `dumpsys package <app>`, `pm list
packages -f`, `content query --uri content://settings/secure`, `getprop` and `dumpsys activity
activities` run when chosen (they only read) and `am start -n <app>/<activity>` only fills the line for
you to finish. The ones that need an app use the app context (**Use as app context** in the Apps tab)
and are off with "Pick an app first" without one. Presets are ordinary lines: the same checks as for
typed text apply. **Clear history** forgets the lines, after asking first.

*Where the history lives.* In memory only, until you turn on **Remember command history** in
Settings (`remember_history`, off by default). Then the lines are kept in
`history/adb.txt` in the data folder (readable only by you, at most 500 lines and 256 KiB; a damaged file is
ignored) and come back at the next start; **Clear history** also deletes the file. Typed lines can hold
secrets, so a line that matches the secret rules (`password=...`, a token, a key), asks for one
(`set-pin`, `--bind`, `--extra`, `?token=`, `user:pass@host`, `Basic ...`) or holds a word of 24 or
more key-like characters is never written, and for commands whose arguments are free data
(`input text`, `settings put`, `locksettings`, `cmd lock_settings`, `content insert|update|call|delete`,
and `am start|broadcast|startservice|instrument` with extras or `-d`) only the command up to its verb is
written (for example `shell input text`). Up and Down still show the full line until the app closes.
Only lines the app accepted (the command ended) are added. Turning the setting off deletes the saved file,
and **Clear history** is always available. No history text is ever put in the app's log.

**Hide the library.** While a device window is open, closing the library window only hides it:
the app and the devices keep running. The Library button (top of the toolbar) or ⌘L (Ctrl+L)
shows it again, and it comes back by itself when the last device window closes. With no device
window open, closing the library quits the app (asking about running devices first). ⌘Q quits
from any window.

**Keyboard shortcuts.** Every button has a shortcut, shown in its tooltip. They use ⌘ on macOS and
Ctrl on Windows, and never reach the device as typing. Exception on Windows and Linux: while the
Shell tab's terminal has the keyboard, every Ctrl+letter goes to the shell (Ctrl+C copies when
text is selected, otherwise it interrupts); use the toolbar buttons for app actions then, or click
the device screen to give the keyboard back.

| Action | macOS | Windows |
|---|---|---|
| Power | ⌘P | Ctrl+P |
| Volume up | ⌘↑ | Ctrl+Up |
| Volume down | ⌘↓ | Ctrl+Down |
| Rotate (portrait/landscape) | ⌘R | Ctrl+R |
| Back | ⌘⌫ | Ctrl+Backspace |
| Home | ⌘⇧H | Ctrl+Shift+H |
| Recents | ⌘O | Ctrl+O |
| Screenshot | ⌘S | Ctrl+S |
| Record / stop recording | ⌘⇧R | Ctrl+Shift+R |
| Snapshots | ⌘⇧S | Ctrl+Shift+S |
| Android settings | ⌘⇧A | Ctrl+Shift+A |
| Library | ⌘L | Ctrl+L |
| Install APK | ⌘I | Ctrl+I |
| Proxy on/off | ⌘⇧P | Ctrl+Shift+P |
| Developer tools | ⌘D | Ctrl+D |
| Shortcuts | ⌘/ | Ctrl+/ |

Holding a volume shortcut repeats it; the others act once per press. While a text field (such as
a snapshot name) has the focus, the field keeps these keys. The **Shortcuts** link in the library
footer, next to "Use with my tools", and ⌘/ (Ctrl+/) in any window open a window listing them all.

**Components.** The Components link in the footer shows what is installed, offers updates and
installs; nothing replaces a component that a running device uses.

**Clipboard.** The **Clipboard** section at the top of the adb tab shows the text on the device's
clipboard and sets it. Opening the section reads the clipboard once; **Refresh** reads it again;
nothing is read on a timer. The text is shown as plain text in a read-only box (control
characters and invisible text-direction characters are made visible or dropped, at most 16 KiB
are shown, and a cut is marked with an ellipsis). To set it, type text in the lower box and press
**Set on device** (at most 4 KiB, no NUL characters; quotes and line breaks are kept as typed); the
app reads the clipboard back and only says it was set when the device returns the same text (otherwise it says "Set, but the device returned different text" and shows what the device has); a counter under the box shows the bytes against the 4096 limit. The
app never copies your computer's clipboard to the device by itself, and never logs clipboard text.
It uses the emulator's own clipboard service (the same one the emulator's controls use): when the
emulator has none, Set is off and the section says "The clipboard isn't available on this image".
A clipboard over 1 MiB is not read ("too large to show"). A read or set that fails for another
reason (a busy emulator) shows a message with the error code and leaves Refresh on to try again. There is no fallback through adb, since `cmd clipboard` has no shell command on current
Android versions.

**Highlight words everywhere.** Open the **Highlights** tab (the last tab of a device window, there
also while the device is off). **Add word** adds a row: type a word or a regex and press Enter or leave
the field (nothing is applied while you type; an invalid pattern shows its error under the row).
**Regex** treats the text as a regular expression (otherwise it is plain text) and **Match case**
makes upper and lower case differ (off by default). Each row also has an on switch, a colour (eight
presets, or **Custom**), ↑ and ↓ to reorder and **Remove**. Where words overlap, the first in the list
gives the colour; a secret-looking part keeps its secret look. A regex that matches empty text (`.*`,
`^`, `a*`) is refused because it would mark everything: use `.+` to mark a whole line. Look-around
(`(?=x)`) isn't supported. A word that looks like a secret (a token, a JWT) is kept for this run only,
says so under its row and is never saved.

What is marked, and when each source is matched:

| Source | Matched | Notes |
|---|---|---|
| Logcat, adb | as lines arrive, while the panel is open | the status line says "Logcat: matched while the panel is open" |
| Shell | when the output last changed | a match across a wrapped line is marked on both rows |
| Traffic | in the background, whatever tab is open | URL (Host and Path cells, the request line), headers and bodies up to 1 MiB; not the Overview, Query, Cookies or form views |
| Findings | when they change | each explanation's title and what was seen, and the technologies' details; the Findings view also marks each kind's title and advice |
| Frida runs, traces | as the runs and traces arrive | traces are listed under the Frida source; a run's matches stay after the device stops, marked **Gone** |
| App analysis | when the report is made | listed for the app whose detail is open (at most 32 apps kept); an APK file from this computer is marked but not listed |
| Apps, Processes | when the list last refreshed | the status line gives the time |
| Files | when a folder is listed | after a word change only the last-listed folder is matched again; at most 16 folders and 2 000 entries are kept |

The tab lists this device's matches by word, then by source, newest first, each with the time it was
listed (not the flow's or the run's start time), a snippet with the match marked, and **Jump**, which
opens the tab, selects the item and scrolls to it. A Traffic jump opens the Flows view on the flow,
replacing a Flows filter that hides it, and opens the inspector's Headers or Body tab (the Body tab
doesn't scroll to the line). When the item is gone (a line that rotated out of the log, a flow the
store dropped, an ended process, a dropped trace) the row says "Gone: …" in place of Jump. Snippets
are shown with secrets replaced unless **Show secret text** is on (per window, off at every start, never
saved); a match inside a secret shows `[redacted]`. **Copy matches** copies the listed entries as
plain text, one per line (word, source, time and snippet, tab-separated, redacted unless Show secret
text is on), at most 1 MiB or 5 000 lines. A small pill after the tab's title shows how many
matches are listed in this window right now (the entries kept and those that fell off, "999+" past 999;
no pill when there are none); it never clears on viewing, only changes as matches come and go, and
screen readers hear "Highlights, 348 matches". Highlight words are never
written to a log, and the matches are kept in memory only.

**Stop while recording.** Stopping a device (or quitting) while it records stops the recording and
saves it first; if that isn't possible, the app says so.

### Research toolkit (1.5.0)

These how-tos follow the order of the 1.5.0 features. The steps follow the code; the live run on
macOS hasn't happened yet. Everything marked "Research devices" needs root, and every Frida run
asks first, every time, and ends with its device, its window or the app.

**Simulate location, calls and sensors.** Open the **Device** tab (after Processes; both kinds of
device, while the device runs). Its groups fold open and shut; only **Location** is open at first.
**Location:** type a latitude, longitude and altitude and click **Set location**, or **Save point** to
keep it under a name (up to 50 saved points). **Open route…** loads a GPX or KML file (at most 8 MiB and 20 000
points; a bad value refuses the whole file and names its line). Pick a track, a speed (1×, 2×, 5× or
10×) and once, loop or back and forth, then **Play**: the points are listed with the current one
marked (there is no map). **Phone:** an incoming call from a number you type, then **Answer**,
**Hold**, **Resume**, **End** or **Busy**; an incoming SMS (the last 10 senders are kept for reuse,
the text never); the device's own number. **Biometrics:** touch the fingerprint sensor with finger
1 to 10 (enrol the finger in Android's settings first). **Battery and power:** level, charger,
status, health and presence; **Reset battery** puts back what the first change replaced; **Enter
Doze** and **Leave Doze**. **Sensors and pose:** temperature, proximity, light, pressure,
humidity, rotation, and a foldable's posture (shown only when the device has a hinge). Every answer
and every reason a control is off shows as small text under it.

**Bypass Frida and emulator detection** (Research devices). In the Frida tab choose the app, then
**Bypass Frida detection** or **Bypass emulator detection** beside the other bypasses (or tick them
under a script's Run options). The app restarts with every bypass it already has. Frida detection:
Frida's threads and files are hidden from the app's reads of its own `/proc` maps, smaps, status and
thread names (TracerPid reads 0) and from `strstr` and `strcasestr` checks. Emulator detection: the
device reads as a Pixel 8 (build fields, system properties, the emulator's device files, the
operator "Carrier" on the 001/01 test network, a number and a test IMEI). Each hook is listed as
hooked or missing. Play Integrity and hardware-backed key attestation can't be faked, and
`/proc/cpuinfo` and `/proc/tty/drivers` aren't changed; the notes under the buttons say so.

**See which framework built an app.** **App analysis** and the workbench's summary name the
framework (Flutter, React Native with Hermes bytecode and its version or plain JS, Xamarin / .NET
MAUI, Unity IL2CPP or Mono, Cordova, Capacitor), each with a note on where its logic lives (for
Flutter, `libapp.so`; for React Native, `assets/index.android.bundle`). It is read from entry names
and the first 16 bytes of the React Native bundle, across the base APK and its splits.

**Hook a native function by offset, and see JNI registrations.** In the workbench's **Native** tab,
**Hook this** on any function row or disassembly header makes a script that hooks the function at
its offset from the library's base, waits for the library and checks the ABI and the first 8 bytes
before it attaches (see "Inspect and disassemble a native library"). For methods an app registers
at runtime, **Trace…** has a **JNI registrations** preset: each `RegisterNatives` call is listed with
its class, method name, JNI signature, library and offset. With a call selected, **Open in
workbench** opens that library's disassembly at the function in the app's workbench window ("Open
the app in the workbench first" while none is open). Workspaces don't keep this preset.

**Call a method, or try every value.** In the Frida tab's **Scripts**, open **From a template**:
**Call a method** calls a static method, or one on up to 100 live instances, with arguments typed as
JSON; **Try every value** calls it with every value of a range (at most 1 000 000) or a pasted list
(at most 10 000 lines) until it returns the value you chose or stops throwing, with progress once a
second. **Make script** puts the script in the editor; while the text is still what the template
made, the editor and the run's question say "Calls `<Class.method>` up to N times, about R a
second." In the workbench's **Code** tab, **Call this…** on a method opens the call template
prefilled.

**Record the code an app loads at runtime** (Research devices). In the Frida tab's **Loaded code**
section choose the app and **Record loaded code** (it restarts the app while **Restart the app
recorded** is ticked, the default; untick it to attach to the running app).
Every DEX the app loads from a file or from memory is copied to this computer and listed with its
path (or "in memory"), size, SHA-256, time, loader and stack; a file outside the app's folders,
`/data/app/` and `/data/local/tmp/` is listed as "Outside the app's folders" and not copied. **Open in
workbench** opens one copy (a `.jar`, `.zip` or `.apk` opens like an APK), **Open all in workbench**
opens the run's copies in one window. The copies are owner-only and removed with the run's list, the
window, the device's stop and quit.

**Put an app to sleep, or slow its network.** In the Device tab's **Network** group set the speed
(a preset from GSM to LTE and full, or kbps, the same both ways or up and down) and the delay (one number or `min:max` in
ms), turn cellular data and voice on or off, and set the signal. The emulator applies them to the
cellular network; the note under the group says that Wi-Fi may not follow. **Battery and power →
Enter Doze** puts the whole device into deep Doze. For one app, its detail view in Apps has **App
Standby** with **Make inactive**, **Make active** and its state. The Traffic tab's **Timeline**
shows each of these actions with its 24-hour time, next to the app's flows.

**Watch an app's methods with their values** (Research devices). In the Frida tab's **Classes**
section choose the app, check the prefix (the package by default) and click **List classes**:
every class under it is listed with each constructor and method overload as its own row, with a
filter, a **New** badge on classes new since the last listing, and "Partial: …" where a limit left
something out. Tick overloads (or **All overloads** of a method; at most 64), choose **Start the
app** or **Attach to it**, optionally tick **Backtraces** and "Use toString() on other objects" (off
by default, because it runs the app's own code), and click **Watch ticked methods**. The question
names the count and the app. **Watched calls** shows each call's time, thread, arguments and
return value or exception **in full**: text that looks like a secret is coloured, never hidden.
The calls stay in memory only, until the run leaves the list or the device stops, and leave the
screen only through a row's **Copy call**: there is no Save, Export or Copy all, and they are never
logged, saved, put in a workspace or sent through the AI connection.

**Search an app's memory** (Research devices). In the Processes tab right-click an app process and
choose **Search memory…** (other processes say "Only app processes"). Search for **Text** (UTF-8,
and UTF-16LE unless unticked), **Hex** bytes with `??` for any byte, or **Text, then regex** (a
plain prefix of at least 3 bytes is searched on the device; the regex runs on this computer). The
question names the process and its pid, and the search runs in exactly that process. Each hit shows
its address, module and offset (or "anonymous"), the protection, and 64 bytes before and 192 after
as hex and text; hits that look like secrets stay hidden until **Show secret text**, and **Copy
hit** copies a row as shown. Limits and skipped ranges are said as "Partial: …". Hits are kept in
memory only.

**Mark findings as not an issue, and write the assessment report.** Findings, App analysis notes
and TLS rejections show each item's MASVS category and MASTG test ids. With a workspace open on the
device, **Not an issue…** on a finding's endpoint, a note or a rejected host asks for a reason (1 to
500 characters) and records it in the workspace; **Show suppressed** brings those items back with
their reason and **Count it again**. Without a workspace the button is off: "Open a workspace to
record this". In the Workspace tab, **Assessment report…** shows a preview, lists the pieces that
look like secrets (left out unless ticked) and saves a Markdown report grouped by MASVS category:
evidence counts, MASTG ids and the first five examples, backend issues under their own heading,
what was marked Not an issue with its reasons, the lab's progress and your notes, with times in the
24-hour clock and the UTC offset. Commands you ran and scripts are never in it.

**Read an app's Keystore** (Research devices). In an app's detail view open **Keystore** and click
**Read keys** (a question each time; an app that isn't running is started). Up to 500 entries are
listed: each key's type, algorithm, size, purposes, block modes, paddings, digests, user
authentication, security level, origin and validity, and each certificate's subject, issuer and
expiry. Key material is never read. Tick **Also watch key use** to keep the run on (at most 30
minutes, or until **Stop watching**): each encrypt, decrypt, sign, verify and MAC with an
AndroidKeyStore key is listed with its time, operation, transformation and alias, never the data.
**Copy as Markdown** copies the entries; results stay in memory only.

**Probe an app's content provider.** In **App analysis → Exported components**, **Probe…** on a
provider row opens a form with **Query**, **Insert**, **Update**, **Delete** and **Read file**.
Insert and update take up to 32 typed columns (Boolean, String, Integer, Long, Float, Double or
Null); update and delete take a where clause, sent as typed. The exact command shows before
**Run**; insert, update and delete ask first, naming the line they send, and a delete without a
where clause says it may delete every row. **Read file** shows text, or a hex dump; its collapsed
**Try path traversal** list has 32 URIs (`../`, `..%2F`, `%2e%2e%2f` and `..%252f` at depths 1 to 8,
toward `shared_prefs/` or a target you type), each with its own **Run**. On Research devices every
probe runs as the shell user, never as root.

**Rename, comment and bookmark code.** In the workbench's **Code** tab, **Rename…** (beside a class
or method, or on a name's right-click menu) gives a class, method or field your own name;
**Comment…** adds a `// note:` line to a class, method or instruction; **Bookmark…** keeps a place,
and the **Bookmarks** menu beside Back and Forward goes there. Your names and notes show in green,
and a renamed line ends with the real name (`# was …`). Copy as smali, Hook this, Find uses and the
templates keep the real names. **Import mapping.txt…** turns a ProGuard or R8 mapping into renames
(yours win) and says how many were added, left out, skipped or not found. Notes are kept per exact
build on this computer; a workspace export can include them, one check box per app, none ticked.
**Copy all** on the Strings and Xrefs tabs copies up to 2 000 rows.

**Inspect any app's screen.** In the Device tab's **Screen** group click **Inspect screen**: the
screen's UI tree is listed (class, text, description, id and flags such as clickable, password,
scrollable). Selecting a node outlines it on the device screen; nothing is tapped. Each window shows
its package and whether it is **Secure (FLAG_SECURE)**, and overlays are labelled **Overlay
(tapjacking relevant)**, with the apps allowed to draw over others. When the window list looks
altered by an app's title, or was cut at a limit, its facts are shown as Unknown with a note.
Password fields and text that looks like a secret stay hidden until **Show secret text**. **Copy
node** copies a node as shown. The dump runs as the shell user and its file is removed at once.

**Unpin a Flutter app** (Research devices). In the Frida tab choose the app and click **Bypass
Flutter TLS checks** (or tick it under a script's Run options). The part waits for `libflutter.so`,
checks its ABI and looks for BoringSSL's certificate check with byte patterns made for the stable
Flutter releases 3.27.0 to 3.50.4 (arm64-v8a and x86_64). It changes the check only when exactly one
place matches; the run then lists it as hooked with the releases its pattern was checked on.
Otherwise it says "Flutter engine not supported (checked on 3.27.0–3.50.4)" or "Flutter engine not
recognised (N matches)", and nothing is changed. Flutter ignores the proxy setting, so the note
under the part has a button that opens **Send all web traffic through the proxy** for the app.

**Sweep an app's exported activities.** In **App analysis**, **Sweep N activities…** above the
exported components (an installed app's report; at most 200 at a time, so filter a longer list
first) asks first, then starts each activity in turn through the launcher (as the shell user on
Research devices), stopping the app between them. Each gets 20 s; a screenshot is taken after 2 s.
The contact sheet shows each activity as shown, crashed (with the crash from the log), refused (with
the reason) or timed out, with a thumbnail. **Stop** ends it at any time. **Save sheet…** writes the
PNGs and an `index.md` into a new folder you name; **Clear sheet** drops it. Screenshots can show
secrets that are on the screen.

**Find an app's deep links.** **App analysis → Deep links** lists every link form the app's
exported activities open (scheme, host, port and path of their browsable VIEW filters), with the
activity and whether the filter asks for verification (`autoVerify`). **Try** fills in the
launcher's **Open link** for that activity (a pattern is put in as written, with "Pattern: edit
before Run"). **Check verification** shows each domain's App Links state ("Needs Android 12" on older
images), and **Re-verify…** asks the device to verify again after a note that the device contacts
each domain.

**Practise with a lab pack.** With a workspace open, the Workspace tab's **Lab** section has **Load
lab…**, which copies a `.aemulab` pack into the workspace and lists its challenges. Type a flag and
**Check**: "Correct", "That's not the flag" or "Looks like a flag, but it's not this one" (with **Use
as Highlight**). The flag is checked against the pack's salted hash and forgotten at once. Hints show
one at a time after a question; a solved challenge shows when. The pack's app links are text with
**Copy link** (never opened). Each challenge has notes, saved as you type, and **Write-up…** saves a
Markdown write-up after the same secret check as the report. **New lab pack…** is the author form:
Save hashes each flag with a fresh salt, so the pack holds no flag; make flags long and random.

**Patch an app's smali and install it.** In the workbench's **Code** tab choose **Edit smali…** on a
class (its bar or right-click menu): the whole class opens in an editor, with real names. Edit it and
click **Build**: errors are listed by line (click to go there), refusals say why, and a good build
shows the methods changed, added and removed, the DEX size before and after and a line diff.
**Create patched APK…** asks first (the first time it also offers to make your local signing key)
and writes `<package>-<versionCode>-<time>.apk`, with its splits re-signed, to the patched folder;
**Open patched APK** opens it in a new workbench for the next change. The **Patched APKs** list has
**Open**, **Reveal**, **Save a copy…**, **Install…** and **Delete…**. **Install…** needs a running
device with Android 7.0 or newer and says first that the installed app is uninstalled and its data
removed, because the signature differs; an older patched build needs the tick "Install the older
patched build". **Replace signing key…** and **Export signing certificate…** are in the same place.

**Connect an AI assistant (read-only).** Open **Settings → AI connection** and turn on **Turn on the
AI connection**. **Copy connection details…** says first that anyone with the token can read your
devices, apps, traffic and code while the connection is on, then copies the address
(`http://127.0.0.1:<port>/mcp`) and the `Authorization: Bearer …` line, for your assistant's MCP
settings. **Activity** lists the calls of this run. Turn it off, or quit, to end every session;
**Replace token…** makes a new token. What the assistant can read is under [AI connection: what it
exposes](#ai-connection-what-it-exposes).

**Send an app's web traffic through the proxy** (Research devices, proxy on). In an app's detail
view in Apps, open **Proxy redirect** and turn on **Send all web traffic through the proxy**. It asks
every time, naming the app and the device. Firewall rules for the app's user id then send its TCP
ports 80 and 443 to the proxy, whether or not the app honours the proxy setting; its flows show in
Traffic with the app named for certain (no "(inferred)"). The section counts connections to other
ports that weren't captured, names every package of a shared user id, and offers **Show its
traffic** and **Show connections it couldn't redirect**. The rules go when you turn it off, the app
stops, the proxy goes off or the device stops; a bypass restart keeps them. Not on Linux.

### Solve Allsafe (a walkthrough)

[Allsafe](https://github.com/t0thkr1s/allsafe-android) is an intentionally vulnerable Android app
for practice. This walkthrough solves its challenges with this app alone. Download the APK yourself
from the project's GitHub releases page (the app never fetches it), then install it with **Apps →
Install APK** on an arm64 Research device (Android 15 or 16) with Frida downloaded and the proxy on.
The numbers are those of Allsafe's README; the app's own screens number some challenges differently.
The steps follow Allsafe's source code; they haven't been run live with this version yet.

1. **Insecure Logging.** Type a secret in the challenge, then filter Logcat with `tag:ALLSAFE`: the
   line "User entered secret: …" shows it.
2. **Hardcoded Credentials.** Open the app in the workbench (**App analysis → Workbench → Open in
   workbench**). In **Strings**, tick Strings and Resources and search `password`: the SOAP body with
   `superadmin` and `supersecurepassword`, and `@string/dev_env` with a password in its URL. **Find
   uses** on the SOAP string opens the method in `HardcodedCredentials` at its `const-string`.
3. **Root Detection.** In the Frida tab choose Allsafe and click **Bypass root detection**, then tap
   Check in the challenge: "Congrats, root is not detected!". The run's details list
   `RootBeer.isRooted` and `RootBeerNative.checkForRoot` among the hooks.
4. **Arbitrary Code Execution** needs an app of your own (a proof of concept), which is out of this
   app's scope.
5. **Secure Flag Bypass.** A screenshot of Allsafe is black. Click **Allow screenshots** in the Frida
   tab: after the restart, screenshots and `adb shell screencap` show the screen.
6. **Certificate Pinning.** Click **Unpin and restart** (or **Unpin and restart this app** on the
   TLS rejections card): the card says "Works now" and the requests show in Traffic.
7. **Insecure Broadcast Receiver.** In **App analysis → Exported components**, click **Send
   broadcast** on `NoteReceiver`. Action `infosecadventures.allsafe.action.PROCESS_NOTE`, and under
   **Extras** three String extras: `server`, `note` and `notification_message`. **Run**: the
   notification appears and Logcat shows the request URL with its `auth_token`.
8. **Deep Link.** In the workbench's **Resources**, find `@string/key` and copy its value. Then
   **Open link…** on `DeepLinkTask` with `allsafe://infosecadventures/congrats?key=<value>`: "Good
   job, you did it!".
9. **SQL Injection.** Type `' OR 1=1 --` into the challenge's fields.
10. **Vulnerable WebView.** Type `<script>alert(1)</script>`, or `file:///etc/hosts`, into the
    challenge. A WebView trace (Frida tab → **Trace…** → WebView) shows the loads.
11. **Smali Patching.** Read `SmaliPatch` in the workbench's **Code** tab: both the smali and the
    Java-like view show the `equals(Firewall.ACTIVE)` test. Choose **Edit smali…** on the class, change
    that comparison (for example, invert the branch that tests its result), **Build**, check the
    diff, then **Create patched APK…** and **Install…** it on the device (the installed Allsafe is
    uninstalled first, after the question). The challenge now passes. See "Patch an app's smali and
    install it".
12. **Native Library.** In the workbench's **Native** tab open `arm64-v8a/libnative_library.so`:
    its **Strings** show `8>;.98.(9.?` (the password XORed with `K`). **Disassemble** the
    `Java_…_checkPassword` export, then **Hook this**: in the Frida tab, uncomment
    `retval.replace(1)`, **Save**, choose **Start the app** and **Run**, and confirm. Any password now
    gives "That's it! Excellent work!".

The extra **Insecure Providers** challenge (number 17 in the app): **Query provider** on
`DataProvider` with the path `note` lists the notes; its selection is sent as typed, so it can be
used for SQL injection too. **Probe…** on the same row inserts, updates and deletes notes through it
(each after a question that names the line it sends).

## Troubleshooting

**Graphics glitches in Chrome (magenta squares, scrambled text).** On emulator 37 with Android 17
(API 37) on Apple Silicon, Chrome's Vulkan renderer draws corrupted blocks. On a **Research** device
the **Chrome graphics fix** (library → **⋯** → **Chrome graphics fix (turn off Vulkan in Chrome)**,
on by default) gives Chrome the command line `_ --disable-features=Vulkan` after every boot, in
`/data/local/chrome-command-line` (written as root) and `/data/local/tmp/chrome-command-line`
(written as the shell user, never as root; Research images are debuggable, so Chrome reads them).
Neither name is ever written or changed through a link. Android's own drawing (`skiagl`) is not changed. Then restart
Chrome: swipe it away in Recents and open it again (the app never stops Chrome itself; it says
"Restart Chrome for the graphics fix to take effect." once). If Chrome already has a command line
of yours there, the app leaves it and says "Chrome already has its own command line; the graphics
fix was not applied": add `--disable-features=Vulkan` to your own line instead. Turning the fix off
removes the files only while they still hold exactly the app's line. On a **Play Store** device the
fix needs root and is off; use a Research device for Chrome there, or another browser.

## Known limits

- **Recording needs a temporary folder without spaces.** An emulator that takes a path for a
  recording can't take one with spaces; on Windows profiles whose name contains a space, set `TEMP`
  to a folder without spaces (macOS: `TMPDIR`). Screenshots are not affected. The same applies to
  **Record** in the Raw capture section. Emulators that only take a bare file name (37.x) write into
  the device's own folder instead, so this doesn't apply to them.
- **What a capture sees.** Boot captures and Record see the emulator's own (QEMU) network. Research
  devices and starts with capture keep Wi-Fi there (`-feature -WiFiPacketStream`); a Play Store
  device started normally sends Wi-Fi through the network simulator, which isn't captured, so its
  Start with capture is always a full boot that neither loads nor saves a snapshot. Not yet
  checked live: that a capture holds an app's traffic, and that `10.0.2.2` and the proxy behave as
  before on that path.
- **File names use UTC.** Screenshot, recording and export names carry the time in UTC, not local time.
- **Signing digest.** The Details card shows the digest PackageManager reports, not a hash of the
  signing certificate.
- **CPU % is an average** since the process started, not the current load.
- **Databases are copies.** The Database view works on a copy taken when you open it; later changes on
  the device don't show until you open it again, and a save stops and asks if the device's file changed.
- **Clipboard depends on the image.** Without the emulator's clipboard service the section is off.
- **Backups on Android 12 and later** leave out the data of apps that aren't debuggable.
- **Recording with a bare file name.** Emulators that refuse a path for a recording are recognised
  by the text of their console's error ("must be a bare filename"); an emulator that words it
  differently isn't retried with a bare name and the recording fails with its message.
- **Certificate Transparency on Android 17.** Apps that target Android 17 (API 37) require CT and
  refuse the proxy's CA even as a system CA; such rows are labelled "Likely blocked by Certificate
  Transparency", a guess from timing.
- **User CAs on Play Store devices.** Without root the certificate can only be a user CA, which
  Chrome accepts but most apps ignore. Use a Research device for them.
- **The app behind a connection is a guess** ("(inferred)"), unless the app's web traffic is sent
  through the proxy by its redirect. On Research devices it is matched by time and port from the
  device's connection table; `unknown` is normal when that isn't certain.
- **Brotli and zstd bodies are not decoded**; they show as encoded binary, aren't searched by
  `body:` and aren't rewritten by Match & Replace.
- **HTTP/2 frame details aren't visible.** The proxy's HTTP library doesn't expose SETTINGS, flow
  control, priorities or stream ids, so the HTTP/2 tab shows the pseudo-headers, trailers and the
  streams on the same connection only.
- **WebSocket messages can't be paused or edited.** Intercept and Match & Replace skip them; the
  Messages tab only shows what was relayed.
- **WebSockets over HTTP/2 are refused.** Only HTTP/1.1 upgrades are relayed.
- **Snapshots from before 1.0.** Research devices now start with `-feature -WiFiPacketStream` (see
  What a capture holds). Named snapshots of a Research device saved before 1.0 were saved with the
  other network and can't be saved again under it: loading one may need a cold boot (the emulator
  may do one by itself) or leave the device without Wi-Fi. Delete such snapshots and take new ones.
- **QUIC is never decrypted.** It is blocked on Research devices while the proxy is on (so apps fall
  back to HTTPS) and shows only as "QUIC (not decrypted)" in captures.
- **Wi-Fi on Play Store devices isn't captured** unless the device is started with **Start with
  capture** (see What a capture holds).
- **Screenshots** in this README predate 1.0.0; the new tabs and views (including Intercept,
  Repeater, Findings, Map, Compare and Messages, 1.2.0's App analysis, Frida tab, trace view and
  TLS rejections, 1.4.0's workbench, Scripts, Files viewer and SQLite editor, and every 1.5.0 view)
  are shown after the live run.
- **Package conditions are inferred.** "Pause only when" and Match & Replace rules with
  `package:` rely on the app guess above, which on a Research device can lag behind a connection's first
  request; on a Play Store device the app is always `unknown`.
- **Intruder-lite isn't a scanner.** It sends the payloads you give it and sorts the answers; it
  doesn't judge them, crawl or test for vulnerabilities.
- **Unpinning covers Java-level checks only.** Native TLS (BoringSSL inside the app), Cronet's
  native pinning and custom native checks are not unpinned; such an app's card then says "Still
  rejected: <host>. The app may pin in native code." Flutter has its own part, below.
- **Flutter coverage is by the checked versions.** **Bypass Flutter TLS checks** finds BoringSSL's
  check in `libflutter.so` with byte patterns made for the stable Flutter releases 3.27.0 to 3.50.4,
  arm64-v8a and x86_64 only. An engine outside them, or one where the pattern matches more than one
  place, is left unchanged and the run says so ("not supported" or "not recognised"). The patterns
  are not yet checked live on a Flutter app.
- **Emulator hiding doesn't defeat hardware attestation or Play Integrity.** **Bypass emulator
  detection** changes what the app reads (build fields, properties, files, the phone's identity);
  attestation and Play Integrity are decided off the device and can't be faked. `/proc/cpuinfo` and
  `/proc/tty/drivers` aren't changed.
- **Network throttling may not reach Wi-Fi.** Speed and delay are the emulator console's
  `network` commands, which shape the cellular link; whether they also shape a Research device's
  Wi-Fi is not yet checked live, so the Network group says Wi-Fi may not follow.
- **A redirected app's connections go by host name.** With "Send all web traffic through the
  proxy" on (an app's detail view in Apps, Research devices, proxy on), the device's firewall sends
  the app's TCP ports 80 and 443 to the proxy, but the emulator's network hides the address the app
  was connecting to. The proxy therefore resolves the host name the app sent (the TLS hello's
  server name, or the request's `Host`) itself, as for any proxied request, and may reach another
  address than the app's own lookup would have. A TLS hello without a server name can't be
  redirected: the connection is closed and listed as a failed CONNECT row, which the Flows list
  hides until CONNECT is ticked under Filters ("Show connections it couldn't redirect" shows them).
  The redirect covers only TCP ports 80 and 443 of the app in Android's user 0 (the device's main
  user): other ports pass through, counted as "not captured", and IPv6 to ports 80 and 443 is
  refused so the app uses IPv4 (an app that doesn't fall back fails instead). At most 8 apps per
  device. The rules need the kernel's `nat` table, `DNAT` and `owner` match; a device without them
  refuses with the missing piece named (not yet checked live on the images). On
  Linux the redirect is off, because the proxy can't tell that a redirected connection comes from
  the emulator and would refuse every one; on Windows that check is untested.
- **Traces are Java-level only.** The presets hook Java APIs; calls made in native code don't show.
- **Frida on x86_64 images** (the usual Windows images) hooks Java code, but not the native code of
  arm64-only apps that run there under translation. Not yet checked live.
- **Which app a TLS rejection belongs to is known on Research devices only.** On a Play Store
  device each host gets its own card under **App unknown** (and unpinning needs a Research device
  anyway).
- **The manifest of an obfuscated or unusual APK may be read only in part.** When a list cap, a
  resource that can't be resolved or a damaged part leaves something unchecked, the report says
  **Incomplete** and shows the most exposed reading.
- **Not yet checked live:** Frida's server, unpinning and traces on a real device (only the pinned
  download has been tried), and whether Frida's server and an injected script can run at the same
  time.
- **A workspace never holds the start snapshot.** It names the snapshot; the snapshot stays with the
  device (a snapshot folder has no disk state to copy), so an exported workspace opened on another
  computer boots normally unless that device has the same snapshot.
- **Not saved in a workspace:** Repeater tabs and Intruder plans (memory only), the Match & Replace
  switch, Intercept and Remove HSTS (always off at reopen), the Frida server's token and the upstream
  CA file's path.
- **An imported identity can't sign.** Only the public certificate travels (no key ever does), so the
  workspace shows it, but the device can use that identity only where its key is on this computer.
- **Traffic parts are zips inside the workspace file** (each recording is its own `.aemutraffic`).
- **One workspace per device** at a time; opening a recording replaces the session shown in every
  window of that device.
- **Not yet checked live:** workspaces on a real device (create, Save, reopen, export and import), and
  whether loading a snapshot taken with the proxy on leaves Android's proxy setting on an old port.
- **Files browser, viewer and editor.** Not yet checked live; the Files and viewer screenshots are
  pending the owner's live run. There is no image preview, and ABX files (Android 12 and later
  binary XML) show in hex and are not decoded. A file over 4 MiB is read-only (paged). A regex match
  longer than 4 KiB that crosses the edge between two 4 MiB parts of a file may be missed in Search
  in files. Skipped files are read through (their own 16 GiB allowance) but don't count toward the
  bytes read. **There is no undo for Paste**, and Upload never replaces a file (delete it first if
  you want that).
- **The workbench's Java-like view isn't Java.** It is a reading aid that never compiles: registers
  stay variables, and switches, try/catch, `synchronized` and tangled control flow fall back to
  `// smali:` lines. Smali is the exact view.
- **The workbench doesn't show annotations** or local-variable debug entries (the smali says
  `# annotations not shown`).
- **ARM32 (`armeabi-v7a`) isn't disassembled;** its sections, symbols and strings are still read.
- **Encrypted or packed code.** A DEX file an app decrypts at run time shows only in hex; packed
  native libraries without section headers are read through their dynamic table (`PT_DYNAMIC`)
  only, so fewer names may show.
- **Script output isn't saved** with the window, a session or a workspace (use **Save as text…**),
  and scripts aren't kept in workspaces.
- **Scripts run in strict mode,** and `Java.registerClass` is unsupported.
- **Patching is one class at a time.** One class per patch; no resource, manifest or native-library
  patching (so no "make debuggable"); proof-of-concept apps are out of scope.
- **The DEX writer's limits.** A rebuilt DEX takes at most 255 parameters per method prototype,
  65 536 call sites and 65 535 method handles, and at most 512 MiB; a change that would push an
  unchanged `const-string` past string index 65 535 is refused ("This DEX has too many strings to
  add more"), and so is a new superclass or interface defined later in the same DEX. DEX files with
  `hiddenapi_class_data` and `041` containers aren't rebuilt. Changed methods keep their line numbers
  and parameter names but not their local-variable names.
- **Patched APKs are signed with v2 and v3 only** (no v1 JAR signing), so they install on Android
  7.0 (API 24) and newer only. The signature differs from the original's, so installing one always
  uninstalls the app and its data first; an app patched with a replaced key needs another uninstall.
  Our verifier checks every build; `apksigner verify` hasn't been run on one yet (live check).
- **The AI connection is read-only and redacted.** Its tools can't change, run, install or start
  anything, and they leave out or mask what could be secret, so an assistant sees less than you do
  (see [AI connection: what it exposes](#ai-connection-what-it-exposes)).
- **Watched calls, memory hits, keystore results, loaded-code lists and sweep sheets are memory
  only.** They are gone with the run, the window, the device's stop or quit, and are never in a
  session, workspace or the AI connection (a sweep sheet only through **Save sheet…**).
- **Inspect screen** uses `uiautomator dump`, which some screens refuse ("could not get idle state");
  a window's facts are Unknown when an app's title makes the window list look altered.
- **Not yet checked live:** the M6 tools (scripts, bypasses, the launcher, the workbench; the
  Allsafe walkthrough), the file browser and editor, the SQLite editor, and every 1.5.0 feature (the
  owner's checks L1 to L21 in the M7 plan).
- **Windows is untested.** The code builds and is type-checked for Windows, but has not run there yet.
- **Highlights.** `ß` doesn't match `ss` (case folding is simple, per character). Logcat is matched
  only while its panel is open, the Shell when its output last changed, and Processes, Files and
  Apps at their last refresh. A body jump opens the Body tab but doesn't scroll to the line. At most
  16 devices keep Traffic matches. The Overview, Query, Cookies and form views aren't marked. Not
  yet checked live.

## AI connection: what it exposes

The AI connection (Settings → **AI connection**) lets an AI assistant on this computer, such as a
coding assistant that speaks MCP (the Model Context Protocol), read what the app already holds.
The app itself never contacts an AI service: the assistant connects to the app, and what the
assistant then does with the answers, including sending them to its provider, is up to the
assistant and its settings. Turn it on only for an assistant you trust with your devices' data.

**How it is reached:**

- **Off at every start.** You turn it on by hand in each run; there is no option to start it with
  the app, and the switch is never saved. Turning it off or quitting stops the listener and ends
  every session.
- **On `127.0.0.1` only**, at one port (`http://127.0.0.1:<port>/mcp`), never on the network.
  Requests with an `Origin` header (a web page) or another `Host` are refused (403).
- **Behind a token.** Every request needs `Authorization: Bearer <token>` (compared in constant
  time; 401 otherwise). The token is kept in an owner-only file in the app's data folder, never in
  the settings, never shown on screen and never logged; **Copy connection details…** puts it on the
  clipboard only after a question, and **Replace token…** makes a new one and ends every session.
- **Limited:** 8 sessions, 10 requests a second and 4 at once per session, 64 KiB requests, 10 s per
  call and 256 KiB per answer. **Activity** shows the last 200 calls (time, tool, size, ok or
  error) in memory only; the log records only that the connection went on or off, and refused
  requests by class (401, 403, 429), never header values.

**What it can read (13 tools, all read-only):** the devices (name, kind, running, API level, ABI);
an app list per device (the one live device command, `pm list packages`, read-only); an app's cached
App analysis report (it never starts an analysis); the newest Logcat lines this app already holds
for a device (only while its Logcat tab streams; nothing is started); the traffic flows and one
flow's request and response; Findings with their MASVS tags and your suppressions applied; TLS
rejections; and the open workbench windows: class names, one method as smali or Java-like, cross-
references and Strings hits. Every description tells the assistant that the text comes from the
device, apps and network and is untrusted.

**What it can't do:** change, run, install, record or start anything. No tool sends a command to a
device, starts a Frida run, edits traffic, writes a file or changes a setting.

**What it never sends, and how answers are redacted:**

- **Never sent:** watched-call values, memory-search hits, script output, keystore data, lab flags
  and their hashes, workspace notes, Highlight words that look like secrets, private keys and
  tokens (the app's own and the CA keys).
- **Secret text** in every field goes through the app's secret rules (with no "Show secret text"),
  and control characters are escaped.
- **Bodies** are shown only when they can be read in a known shape: as parsed JSON, or as a strict
  form (`a=b&c=d`), in both cases with the values of fields whose names look secret (such as
  `password`, `token`, `apiKey` or `pin`) masked. A body that can't be read that way and could name a
  secret is shown only as its size; binary bodies as "binary, N bytes". Each side is cut at 64 KiB.
- **URLs and headers:** values of query parameters and headers whose names look secret (such as
  `X-Api-Key` or `X-Session`) are masked, as are user names and passwords in URLs, a header value
  that names a secret field, and URL parts that hide one when decoded (`%3Fpin%3D…`).
- **Private keys** (PEM blocks) are never shown, also not inside Strings hits or log lines.

Masking goes by names and patterns, so an assistant may still see a secret that has an ordinary
name and an unusual form; it also sees less than you do (some harmless values are masked too).

## Development

Rust (Cargo workspace), egui UI, tokio. Checks:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace          # tests needing a real emulator are #[ignore]d
cargo deny check                # licenses and advisories
```

A debug build started with `AEMU_KEYSTORE=memory` keeps certificate keys in memory instead of the
`keys/` folder (lost at quit; the footer says "Test key store" and Settings →
Certificates shows a banner). Release builds ignore it. Automated tests always use the memory store.

Dependencies are optimised even in dev builds, so debug runs are usable; for the
smoothest screen and touch response when testing by hand, run
`cargo run --release -p aemu-app`.

See [CLAUDE.md](CLAUDE.md) for the layout and working rules.

## Screenshots

<table>
  <tr>
    <td align="center"><img src="docs/screenshots/first-run.png" alt="First run" width="360"><br>First run: license, acceleration check and downloads</td>
    <td align="center"><img src="docs/screenshots/library.png" alt="Device library" width="360"><br>Device library: start, stop, snapshots and more per device</td>
  </tr>
  <tr>
    <td align="center"><img src="docs/screenshots/wizard.png" alt="New-device wizard" width="360"><br>New-device wizard: Play Store or Research</td>
    <td align="center"><img src="docs/screenshots/device-window.png" alt="Device window" width="240"><br>Device window with the right-hand toolbar</td>
  </tr>
</table>

Screenshots of the developer and researcher tools (Apps, Logcat, Processes, Files, Shell, adb) and
of the Traffic tab, the inspector, certificate settings and capture summaries follow after the live
run of 0.2.0, 0.3.0, 1.0.0, 1.1.0, 1.2.0 and 1.3.0 (for 1.1.0: Intercept, Repeater, Findings, Map,
Compare and Messages; for 1.2.0: the App analysis report, the Frida tab, a trace and TLS
rejections). The live run of 1.2.0, 1.3.0, 1.4.0 and 1.5.0 hasn't happened yet. The 1.3.0, 1.4.0
and 1.5.0 screenshots below (the Highlights tab, the workbench, Scripts, the Files viewer, the
SQLite editor, and 1.5.0's Device tab, inspection views, report, lab, patching and AI connection)
will be taken during it.

<table>
  <tr>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Library: the Workspaces section with a card per workspace</td>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Reopen dialog: one check box per step, nothing runs before Open</td>
  </tr>
  <tr>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Workspace tab: Save, notes, recordings and captures</td>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Export dialog: choose the parts; private keys are never included</td>
  </tr>
  <tr>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Highlights tab: words with colours, and their matches by source with Jump</td>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Workbench Code tab: a method as smali and as the Java-like view</td>
  </tr>
  <tr>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Workbench Xrefs: who calls a method, with links to each call</td>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Workbench Native: an ARM64 function's disassembly with Hook this</td>
  </tr>
  <tr>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Workbench Hex: paged bytes with Go to and Find</td>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>App analysis: the launcher form with the exact command</td>
  </tr>
  <tr>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Frida tab: Scripts, the consent question and a run's Output</td>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Frida tab: a bypass run with its hooks</td>
  </tr>
  <tr>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Files: the file browser with places and the path bar</td>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Viewer: a text file with colours, and the hex view</td>
  </tr>
  <tr>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Database view: rows, the Changes list and Save</td>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Device tab: Location with a route playing, and the other groups</td>
  </tr>
  <tr>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Frida tab: Classes with ticked overloads, and Watched calls</td>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Search memory: hits with their bytes as hex and text</td>
  </tr>
  <tr>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Keystore: an app's entries and the keys it uses</td>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Loaded code: recorded DEX files with Open in workbench</td>
  </tr>
  <tr>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Inspect screen: the UI tree with a node outlined on the device</td>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Proxy redirect: an app's switch and its "not captured" count</td>
  </tr>
  <tr>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Activity sweep: the contact sheet with thumbnails</td>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Findings with MASVS tags and Not an issue</td>
  </tr>
  <tr>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Lab: challenges with a flag check and hints</td>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Workbench: Edit smali, a build's diff and Create patched APK</td>
  </tr>
  <tr>
    <td align="center"><em>Screenshot pending (owner's live run)</em><br>Settings: the AI connection section with Activity</td>
    <td></td>
  </tr>
</table>

## Security

See [SECURITY.md](SECURITY.md) for the threat model. In short: private CA keys stay in owner-only
files in the data folder's `keys/` folder and never appear in logs, settings or session files (only an explicit PKCS#12 export with a
password takes one out); all local services, the proxy included, listen on `127.0.0.1` only;
downloads are checksum-verified (Frida's against a SHA-256 pinned in the app, and checked to be a
binary for the device's CPU); APKs, Frida's output and trace lines are parsed as hostile input;
Frida's server runs only on your click, with a token that is never shown or logged, and every Frida
process ends with its device, window or the app; everything from devices and traffic is shown as
plain, size-limited text. The workbench parses DEX, ELF and resources as hostile input and runs
nothing from an APK on this computer; your own scripts run as root inside an app only after you
confirm each run, bound to the SHA-256 of the text you saw. 1.5.0's inspection runs (watched
calls, memory search, the Keystore, loaded code) ask before every run and keep their results in
memory only; the smali assembler, DEX writer and APK signer treat the APK and the pasted smali as
hostile input, and the signing key and the AI connection's token are owner-only files; the AI
connection is read-only, off at every start, on `127.0.0.1` behind a token, and redacts what it
answers. Changes the app makes inside a Research device (certificate, iptables
rules, the per-app redirect, Chrome's command line, Frida's files) are listed there too.

## License

MIT. See [LICENSE](LICENSE). The Android Emulator, platform-tools and system images are Google's and
are downloaded under the Android SDK License Agreement, which you accept in the app.

The licenses of the open-source software inside the app (Rust crates, egui's fonts, SQLite,
frida-java-bridge, the AOSP permission table and the emulator protos) are in
[THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt), which also ships in the installers and opens in
the app from About → **Third-party licenses…**.
