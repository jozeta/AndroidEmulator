# M6 App-Testing Toolkit Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Version 1.4.0. It adds the tools still missing to solve an app-security CTF such as Allsafe with this app alone, plus a binary-analysis workbench for APKs:
- **Custom Frida scripts:** write or open your own JS and run it in an app, spawn or attach. A consent step names the app, and the output shows in the Frida tab.
- **Bypass presets:** one-click "Bypass root detection" and "Allow screenshots" next to Unpin.
- **Exported-component launcher** in the App report: Launch, Open link, Send broadcast, Start service, Query provider.
- **APK analysis workbench** window, all read-only and in our own Rust, no Java:
  - a file tree and a paged hex view of any entry;
  - the decoded manifest and resources;
  - a DEX browser with exact smali and a Java-like view;
  - strings and search;
  - cross-references ("who calls this method", "who uses this string");
  - native libraries: sections, symbols, imports, exports, strings, and ARM64/x86 disassembly of one function;
  - "Hook this" into the custom-script templates.

**Architecture:**
- **`aemu-apk`** gets bounded hostile-input parsers:
  - intent-filter `<data>`/`<category>` in the manifest model;
  - `dex/` (`model.rs` tables and class data, `insn.rs` the Dalvik instruction decoder, `smali.rs` the printer, `javalike.rs` the Java-like printer, `xref.rs` the cross-reference index);
  - named string resources in `arsc.rs`;
  - `codeindex.rs` (the string, class, method and resource index);
  - `elf.rs` (ELF32/ELF64 sections, symbols, imports, exports, strings, JNI name decoding);
  - `disasm.rs` (one function's disassembly through `yaxpeax-arm` and `iced-x86`).
- **`aemu-frida`** gets the bypass modules, `bypass_bundle`, the custom-script runner and `script_bundle`, the script output parser and the hook templates.
- **`aemu-core`** gets:
  - `workbench/`: a workbench session per window owns a pulled or copied APK in `<data>/tmp/apk-<hex>/` and answers paged requests: tree, hex pages, byte and text search, manifest, resources, the DEX browser, smali, Java-like, xrefs, strings and native views;
  - `launcher.rs`;
  - `scripts.rs`;
  - `RunKind::Bypass` and `RunKind::Script` in `frida/runs.rs`.
- **`aemu-app`** gets a hex view widget, the workbench window (file tree, tabs, back/forward, breadcrumb), launcher forms and workbench summaries in the App report, and bypass buttons, Scripts, consent and run output in the Frida tab.

The app reaches everything through `aemu-core` re-exports.

**Tech Stack:** As M5 (Rust 1.100, edition 2024, eframe/egui 0.38, tokio 1.54, zip 9, serde_json, regex 1, aws-lc-rs). **New crates (the only ones in this milestone, decision 24):** `iced-x86` 1.22 (MIT) for x86_64 and x86, and `yaxpeax-arm` 0.5 (0BSD) with its dependencies `yaxpeax-arch` (0BSD), `bitvec`, `funty`, `radium`, `tap` and `wyz` (all MIT) for AArch64. `deny.toml` gains `0BSD`. No new JavaScript is vendored, and Frida stays pinned at the M4 version.

**Spec:** `docs/superpowers/specs/2026-12-14-androidemulator-design.md` §6 (M4's Frida and app analysis, which M6 extends), §7 architecture, §8 security. M6 isn't in the spec: its scope is the owner's choices of 2026-12-17 and 2026-12-18 (below), which this plan treats as the authority. Binding decisions are in `CLAUDE.md` (Decisions, Principles), in particular "No Java" and M4's Frida rules: `frida-inject` runs our scripts; scripts are packed by our Rust code with the vendored bridge; the server keeps its token; at most 4 runs per device and one per app; device and host rate caps. House style follows `docs/superpowers/plans/2026-12-17-m4-app-analysis-frida.md`.

## Owner's scope

**2026-12-17:**
1. **Custom Frida scripts:** write or open your own Frida JS and run it on an app (spawn or attach), with the output in the Frida tab. For Allsafe 3, 5 and 12 and any later CTF. A consent line names the app, because the script runs as root inside it.
2. **Built-in bypass presets:** one-click "Bypass root detection" (RootBeer and common checks) and "Allow screenshots" (FLAG_SECURE), like Unpin.
3. **Exported component launcher:** in the App report, next to each exported activity, deep link, receiver and provider: Launch / Send broadcast / Query, with extras and data fields.
4. **APK code search and native symbols:** DEX strings, class and method names, native exports.

**2026-12-18 (widened):** "add a new function for binary analasys, should have decompiler, hex view and other common tools to analaze apk files". The owner's answers:
- **Decompiler:** our own Rust DEX disassembler showing exact smali (apktool-compatible syntax), plus a readable Java-like view built from it. No jadx and no Java.
- **Native:** ARM64 and x86_64 disassembly; ELF sections, symbols, imports and exports, and strings; one function disassembled at a time; pure-Rust crates.
- **Placement:** an "APK analysis workbench" window. It holds the file tree, a hex view (offset/hex/ASCII, virtualised, go-to-offset, byte and text search), the decoded manifest and resources, and the DEX browser (packages → classes → methods → smali / Java-like / hex). It also has strings, cross-references (callers and string users) and the native libraries. It opens from the App report and from "Analyze an APK file…".
- **Order:** M6 comes after M5 and the Highlights feature.

**Out of scope:**
- smali patching, reassembly and re-signing (installing a patched APK already works through Apps → Install APK);
- decompiling to compilable Java (the Java-like view is a reading aid, decision 21);
- a PoC app (Allsafe 4, and the `ProxyActivity` parcelable-intent path to the unexported `FileProvider`);
- ARM32 (`armeabi-v7a`) disassembly, decision 23;
- dynamic analysis inside the workbench;
- saving custom scripts, their output or the new presets in workspaces (decision 9).

## Starting state and branch

- Create branch `m6-app-testing-toolkit` after M5's release task (1.3.0) **and** the owner's Highlights feature have landed. At writing time M5 is at 9d03c5f with its release task still open. Branch from whatever commit holds both, in the same worktree, and say which in the first task report. The last task bumps to **1.4.0**: minor, new features; session and workspace files are unchanged. If Highlights took 1.4.0, take the next minor and say so.
- **Before each task, read the current code of the files it modifies.** The names written here as existing come from 9d03c5f:

  > `Apk::{entries, read_entry}`, `ApkEntry`, `ApkError`, `Reader`, `StringPool`, `ResourceTable::{string_value, entry_info}`, `parse_arsc`, `parse_axml`, `render_xml`, `manifest_from_xml`, the manifest walker's `intent_filter`/`walk`/`incomplete`, `xml_attr`, `xml_value`, `ANDROID_NS`, `Component`, `ComponentKind`, `AppReport`, `ExportedComponent`, `analyze_apks`, `apkscan::{report_for, analyze_file, RunSlot, ApkCache, cache_key, pull_all, valid_device_apk_path, APK_DIR_PREFIX}`, `RemoveOnDrop`, `new_private_dir`, `copies_dir`, `free_space`, `MIN_FREE_DISK`, `target`, `Target`, `Adb::{shell, shell_lines_pty, push_bytes, force_stop}`, `device_argv`, `device_quote`, `valid_package_name`, `sanitize_line`, `sanitize_text`, `secrets::{scan, SecretHit}`, `uerr`, `ToolCommand`, `ToolUpdate`, `FridaCommand`, `FridaView`, `RunKind`, `RunView`, `RunUpdate`, `reserve`, `spawn_reserved`, `start_run`, `unpin_started`, `Pump`, `MAX_RUNS_PER_DEVICE`, `HOST_LINES_PER_SECOND`, `FRIDA_NEEDS_ROOT`, `pack_sources`, `unpin_bundle`, `ALIASES`, `hookWhenLoaded`, `sendEvent`, `sendReport`, `parse_inject_line`, `ScriptEvent`, `LOG_MAX_BYTES`, `ERROR_MAX_BYTES`, `FridaTab`, `ReportView`, `show_report_sections`, `show_file_window`, `FridaPlanEntry`, `AppPaths`, `ensure_private_dir`, `create_private_file`, `pickers`, `sweep::swept_prefixes`.

  Where a name differs, use the real one and keep this plan's meaning.
- **Execution order is the task order.** Never run tasks in parallel:
  - T1–T9 edit `aemu-apk` (`lib.rs` each time);
  - T10–T12, T14 and T15 edit `aemu-core` `lib.rs`, `commands.rs` and `tools/mod.rs`;
  - T13–T14 edit `aemu-frida` `bundle.rs` and `output.rs`;
  - T16–T21 edit `aemu-app` `app.rs`, `device_window.rs` and `panels/mod.rs`.

## Pre-flight findings

Each item names a fact or a conflict and how this plan settles it. Items marked **decision** are also under Decisions.

### Allsafe, verified against its source (t0thkr1s/allsafe-android at c732915, 2025-09-20)

- **A-1 Numbering.** The owner's numbers are the README's: 1 Insecure Logging, 2 Hardcoded Credentials, 3 Root Detection, 4 Arbitrary Code Execution, 5 Secure Flag Bypass, 6 Certificate Pinning, 7 Insecure Broadcast Receiver, 8 Deep Link, 9 SQL Injection, 10 Vulnerable WebView, 11 Smali Patching, 12 Native Library. The app's own screens number differently ("[CHALLENGE 09]" is the receiver, "[CHALLENGE 17]" Insecure Providers).
  - 9 and 10 are solved by typing into Allsafe's own screens.
  - The provider query is for the app's extra "Insecure Providers" challenge.
  - 11 is smali patching, which stays out of scope. Its check now also reads the method in the workbench and records a custom-script hook attempt.
- **A-2 Root check (3):** `RootDetection.kt` calls only `RootBeer(context).isRooted` (`com.scottyab:rootbeer-lib:0.0.8`). In 0.0.8, `isRooted()` is:

  > `detectRootManagementApps() || detectPotentiallyDangerousApps() || checkForBinary("su") || checkForDangerousProps() || checkForRWPaths() || detectTestKeys() || checkSuExists() || checkForRootNative() || checkForMagiskBinary()`

  - `checkForBinary` is `new File(path, name).exists()`.
  - `checkSuExists` is `Runtime.exec(new String[]{"which","su"})`.
  - `detectTestKeys` reads `Build.TAGS`.
  - `checkForRootNative` is `RootBeerNative.checkForRoot(Object[])` in `libtool-checker.so`.
  - `minifyEnabled false`, so the names are intact.
- **A-3 FLAG_SECURE (5):** `MainActivity.onCreate` calls `window.setFlags(FLAG_SECURE, FLAG_SECURE)` before `setContentView`, so the bypass needs a spawn.
- **A-4 Receiver (7):** `.challenges.NoteReceiver`, exported, no permission, action `infosecadventures.allsafe.action.PROCESS_NOTE`. It reads string extras `server`, `note` and `notification_message`, requests `http://<server>/api/v1/note/add?auth_token=…&note=…` (logged under tag `ALLSAFE`), and posts a notification. An explicit component (`-n`) is needed.
- **A-5 Deep link (8):** `.challenges.DeepLinkTask` handles `VIEW`/`DEFAULT`/`BROWSABLE` with `scheme="allsafe" host="infosecadventures" pathPrefix="/congrats"`, plus a bare `https` filter. It compares `getQueryParameter("key")` with `R.string.key` = `ebfb7ff0-b2f6-41c8-bef3-4fba17be410c` from **strings.xml**.
- **A-6 Provider:** `.challenges.DataProvider`, authority `infosecadventures.allsafe.dataprovider`, exported, no permission. Projection, selection and sortOrder go raw into `SQLiteQueryBuilder.query` on table `note` (`id`, `user`, `note`), and the path is ignored. The `FileProvider` isn't exported.
- **A-7 WebView (10):** `setJavaScriptEnabled(true)` and `setAllowFileAccess(true)`; `loadUrl` for a valid URL, otherwise `loadData(…, "text/html", "UTF-8")`.
- **A-8 Native (12):** `Java_infosecadventures_allsafe_challenges_NativeLibrary_checkPassword(JNIEnv*, jobject, jstring) -> jboolean` in `libnative_library.so`. It XORs the input with `'K'` and compares with `"8>;.98.(9.?"` (the password is `supersecret`; the workbench's native strings show the literal). All four ABIs ship. Returning 1 from `onLeave` solves it.
- **A-9 Hardcoded credentials (2):** in two places.
  - **DEX:** the `const val` SOAP body in `HardcodedCredentials`, with `superadmin`/`supersecurepassword`. With xrefs, "who uses this string" leads to `HardcodedCredentials.onCreateView$lambda`.
  - **strings.xml:** `dev_env` = `https://admin:password123@dev.infosecadventures.com`.

  The secret rules catch only part of the second (the `email` rule) and miss the first, so substring search is the primary tool.
- **A-10 Others:** 1 is logcat (M2); 6 is OkHttp `CertificatePinner` (M4 Unpin); 11 is `SmaliPatch` (`Firewall.INACTIVE` compared with `equals(Firewall.ACTIVE)`). The owner downloads the APK from the project's releases page and installs it with Apps → Install APK; **the app never fetches it.**

### Code, platform and crates

- **P-1 The manifest model keeps no intent-filter data.** T1 reads it as AOSP `ParsedIntentInfoUtils.parseData` does (`getNonConfigurationString`), with categories read like actions.
- **P-2 `resources.arsc` names aren't read.** The package's type and key pools are "unused" today. T4 reads `ResTable_package.typeStrings` (offset 268) and `keyStrings` (276), plus the entry key (`u32` at entry offset 4, or the compact entry's `u16`).
- **P-3 Frida 17 `Script.evaluate`** exists and is strict: frida-gum `gumquickcore.c` uses `JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_STRICT`. T13 re-checks it at the pinned tag.
- **P-4 Frida 17 removed the static `Module.findExportByName(null, …)`.** Use `Module.getGlobalExportByName`, `Process.findModuleByName` and `module.getExportByName`.
- **P-5 A Research device's adbd runs as root**, so the launcher drops to the shell user with `su 2000` (AOSP `su [WHO [COMMAND…]]` execs directly).
- **P-6 `RunKind::Unpin`** is matched by `unpin_started`, `panels/tlsreject.rs` and the Frida tab, and M5's `FridaPlanEntry`/Workspace tab send `FridaCommand::Unpin`. T14 keeps `FridaCommand::Unpin` and adds `RunKind::unpins()`.
- **P-7 `Pump::line` drops console text after the first event**, and an error before it ends the run. Custom scripts need a script mode with a "ready" mark (decision 5).
- **P-8 `Preset` is serialized in three formats** (trace lines, `FridaPlanEntry`, `ui_state`), so script output is not a trace (decision 5).
- **P-9 FLAG_SECURE and our own frames:** unverified; live check 5 uses `screencap` as the reference.
- **P-10 DEX versions.** `035`–`040` share one layout. `041` is the container format (d8 at min API 36+), with `container_size` at `0x70`, `header_offset` at `0x74` (AOSP `HeaderV41`) and the header size `0x78`. T2 reads each contained DEX in a `041` file by walking `header_offset` within `container_size` (decision 13).
- **P-11 Dalvik formats.** The instruction set (AOSP "Dalvik bytecode" and "Dalvik executable instruction formats") has 256 opcode slots and the formats `10x 12x 11n 11x 10t 20t 20bc 22x 21t 21s 21h 21c 23x 22b 22t 22s 22c 22cs 30t 32x 31i 31t 31c 35c 35ms 35mi 3rc 3rms 3rmi 45cc 4rcc 51l` (the `*ms`/`*mi`/`*cs` forms are odex-only and decode as "unused" in a DEX), plus the three payload pseudo-instructions (packed-switch `0x0100`, sparse-switch `0x0200`, fill-array-data `0x0300`). Unused opcodes (`0x3e–0x43`, `0x73`, `0x79–0x7a`, `0xe3–0xf9`) decode as `Unused(op)`. A method's instructions are `insns_size` 16-bit units, up to 2³²−1, so caps apply (decision 19).
- **P-12 Disassembler crates.** These are pure Rust (decision 24); figures checked on crates.io on 2026-12-18.
  - **`iced-x86` 1.22.0:** MIT, last release 2026-10-31, 6.2 M downloads. Its only normal dependency is optional `lazy_static`, already in `Cargo.lock`. It decodes x86 and x86_64 and formats Intel syntax.
  - **`yaxpeax-arm` 0.5.0:** 0BSD, 2026-09-11, 0.59 M downloads. It needs `yaxpeax-arch` (0BSD) and `bitvec` 1 (MIT), which brings `funty`, `radium`, `tap` and `wyz` (MIT); none is in `Cargo.lock` today. Its `use-serde` default must be off.
  - **`yaxpeax-x86` 2.2.1:** 0BSD, would share `yaxpeax-arch`. Rejected in favour of `iced-x86`, which is used far more widely, has much more test coverage, and adds one crate.
  - **`disarm64` 0.2.0:** MIT/Unlicense, 53 k downloads, generated tables, needs the proc-macro crate `bitfield-struct`. Rejected as less proven.
  - **`bad64`:** Apache-2.0 but builds C (Binary Ninja's decoder). Rejected.
  - **`capstone`:** C. Rejected, as the owner said.
  - `deny.toml` allows MIT but not 0BSD. 0BSD is OSI-approved and more permissive than MIT (no attribution needed), so T9 adds `"0BSD"` to the allow list with a comment.
- **P-13 Entries can be deflated,** so a hex view of an entry can't seek in the APK. T10 inflates an opened entry once into the session folder, under caps and a free-space check, and pages read from that file (decision 18).
- **P-14 Packers hide DEX files in `assets/` or encrypt them.** An entry outside `classes*.dex` that starts with the DEX magic is shown with a "DEX" badge and can be opened in the DEX browser. Encrypted payloads show only in hex, and the README says so.

## Decisions

These are the rulings the owner's scope and `CLAUDE.md` leave open. Each is reversible; the cost of a wrong one is rework in the named task. Decisions 1–12 cover the scripts, presets and launcher; 13–25 cover the workbench.

1. **Where scripts live:**
   - **Files:** owner-only `<data>/scripts/s-<name>.js`, with `<name>` matching `[a-z0-9-]{1,48}`; at most `MAX_SCRIPTS` = 200, each at most `MAX_SCRIPT_BYTES` = 256 KiB of UTF-8; written atomically.
   - **Editing:** a plain monospace editor with explicit Save (Run saves first).
   - **Import:** "Open a script file…" copies a plain local file in (no links or FIFOs, UTF-8, within the cap); a file is never run from elsewhere.
   - **No network:** no URL import and no codeshare; templates are compiled in.
2. **Templates:**
   - *Empty*.
   - *Java method hook*, `java_hook_template(class, method, params: Option<&[String]>)`. With parameter types from the DEX browser it hooks the exact `overload(…)`, otherwise every overload.
   - *Native export hook*, `native_hook_template(lib, symbol)`. It waits up to 30 s for the module, then `Interceptor.attach` with logging and a commented `retval.replace(1)`.
   - **"Hook this"** comes from the workbench's method view, native symbol list and disassembly. It opens the filled template as a new unsaved script in that device window's Frida tab. In a workbench opened on a local file with no device, it copies the template to the clipboard. All inputs go in as JSON string literals.
3. **Packing:** `script_bundle(name, source, also)` builds `/custom/main.js` from the bypass modules, then `/custom/runner.js`, then `/custom/source.js` = `export default <JSON string>;`.
   - The runner sets the global `Java`, rate-caps `console.*` and `send` at 200 a second, runs `Script.evaluate('/user/<name>.js', source)` (strict global script, P-3), then sends `ready`.
   - The bundle is at most 1 MiB, and `registerClass` is unsupported.
   - *If `Script.evaluate` is missing at the pinned tag:* the source becomes the strict module `/custom/user.js` (T13 only).
4. **Consent on every run of a custom script:** "Run “<name>” in <package> as root? …", with "Run as root" / "Cancel" and no "don't ask again". The command carries the SHA-256 shown in the dialog; the core re-hashes the saved file and refuses a mismatch. The presets need only the click, like Unpin.
5. **Output:**
   - **Kinds:** `Console`, `Send` and `Error` (description plus first stack line), each plain and at most 4 KiB.
   - **Kept and shown:** the last `MAX_OUTPUT_LINES` = 2 000 per run, in the run row's Output panel and the trace view area.
   - **Events:** only `ready`, `dropped`, the bypass reports and `hit` are events; anything else a script sends is output text. An error before `ready` ends the run "The script failed: …".
   - **Never logged, never saved** in sessions or workspaces (P-8).
6. **Where runs may happen:**
   - Scripts and presets run on Research devices only (`FRIDA_NEEDS_ROOT` elsewhere).
   - A Script run counts as one of 4 runs per device and one per app.
   - Spawn force-stops first; attach uses `pidof`.
   - A Script run is never replaced silently: a bypass on that app is refused with the reason.
7. **Bypass presets:** our own generic JS. Each hook sits in its own `try` and is retried by `hookWhenLoaded`; each part reports `hooked`/`missing` once and sends `hit`.
   - **Root:**
     - every RootBeer boolean check → `false`, and `RootBeerNative.checkForRoot` → 0;
     - `File.exists` → `false` for su, busybox and magisk names and `/sbin/.magisk`;
     - `Runtime.exec` and `ProcessBuilder.start` throw for `su` and `which su`;
     - package lookups of RootBeer's lists throw `NameNotFoundException`;
     - `Build.TAGS` → `release-keys`;
     - `SystemProperties.get` for `ro.debuggable`, `ro.secure`, `ro.build.tags` and `ro.build.type`;
     - libc `access`, `stat`, `lstat` and `fopen` → `ENOENT` for the su paths.
   - **Screenshots:** `Window.setFlags`, `addFlags` and `setAttributes` clear `0x2000`; `SurfaceView.setSecure` passes `false`; existing `PhoneWindow`s are cleared on the main thread.
   - **Combining:** parts run in one run; a click restarts the app with the union; a script can include parts ("Also: …").
8. **One-click means restart** (force-stop, spawn) for every preset.
9. **Workspaces don't hold the M6 additions.** M5's plan keeps `{ package, unpin, presets }`, and "Update scripts from current" keeps only Unpin from bypass runs. Workspace scripts need their own design, because a shared script runs as root.
10. **Launcher commands come only from the cached manifest report plus validated typed fields:**
    - **Target:** an exported component of the right kind; the authority must be the provider's.
    - **Fields:**
      - action and categories `[A-Za-z0-9_.$]{1,256}`, at most 8 categories;
      - a data URI with a scheme, at most 4 KiB;
      - at most 16 extras: key `[A-Za-z0-9_.$-]{1,128}`, typed `--es`/`--ei`/`--ez`/`--eu`, value at most 4 KiB;
      - provider path `[A-Za-z0-9._~%/-]{0,512}`;
      - projection, selection and sort free text, at most 4 KiB each, labelled "Sent as typed to the app's provider".
    - **Quoting:** no control characters; every field is one quoted argument through `device_argv`.
    - **Commands:** `am start -W -n`; Open link (`-a VIEW -c BROWSABLE -d … -p <pkg>`); `am broadcast -n`; `am startservice -n`; `content query --uri … [--projection] [--where] [--sort]`.
    - **Running:** a preview of the exact line; Run on click; 20 s limit; output plain, at most 256 KiB. Works on Research and Play Store devices; not offered when no device is attached.
11. **Deep links:** "Open link…" appears for browsable VIEW filters, prefilled from `link_examples`; pattern paths are shown as text only.
12. **The launcher runs as the shell user:** `su 2000` on Research devices. If that fails the run is refused, never done as root.
13. **DEX scope** (`dex/model.rs`):
    - **Files:** `classes.dex` … `classes64.dex` in the base and the splits, plus any entry opened by DEX magic (P-14); each at most `MAX_DEX_BYTES` = 128 MiB.
    - **Versions:** `035`–`041`; `041` containers are walked per contained header, at most 64.
    - **Model:** header, string, type, proto, field and method ids, class defs with `class_data` (encoded fields and methods with access flags and `code_off`), code items (`registers_size`, `ins_size`, `outs_size`, `insns_size`, tries and handlers), the static-values encoded arrays, and debug info `line` entries.
    - **Not modelled, and the smali output says so in a comment:** annotations, local-variable debug entries, and hidden-api flags.
    - Every count and offset is checked before use; nothing is indexed; MUTF-8 is decoded by hand.
14. **Search** (core): kinds String, Class, Method and Resource, plus Native strings; substring (case-insensitive by default), regex (`regex` crate, 1 MiB size limits, pattern at most 1 KiB), or "Find likely secrets"; at most `MAX_CODE_HITS` = 2 000 hits with snippets of at most 512 characters, match ranges and secret ranges. It runs in the workbench's Strings tab, and the App report shows a short "Find likely secrets" count with "Open in workbench".
15. **Resource strings** are indexed as `@string/<name>` from the type and key pools (P-2), every configuration, at most `MAX_RES_STRINGS` = 200 000.
16. **Workbench sessions** (core `workbench/`):
    - **One session per workbench window**, `WorkbenchId`. It owns a private folder `<data>/tmp/apk-<hex>/` (0700) holding the pulled APKs (`pull_app`, shared with `report_for`) or a copy of a local file, plus the inflated entries opened in hex.
    - **Lifetime:** the folder is removed when the window closes, when the device's report is refreshed for a new version, and at quit. It is swept at start (the existing `apk-` prefix).
    - **Limits:** at most `MAX_WORKBENCHES` = 4 open; a fifth says "Close a workbench window first".
    - **Requests:** each runs on a blocking worker with a time limit and answers with its request id. Parsed DEX models are cached per session, resident bytes at most `MAX_RESIDENT_DEX` = 256 MiB per session, least recently used out and re-read from the copy.
17. **Cross-references are in scope** (revises the earlier "not computed"). The xref index is built on the first xref request, from the instruction decoder:
    - `invoke-*` gives method → method edges;
    - `const-string`/`-jumbo` gives method → string;
    - `sget`/`sput`/`iget`/`iput` give method → field, read or write;
    - `new-instance`, `const-class`, `check-cast` and `instance-of` give method → class.
    - **Keys** are canonical across multidex: string content, `Lcls;->name(proto)`, `Lcls;->field:type`.
    - **Caps:** `MAX_XREF_EDGES` = 8 000 000; at most 262 144 code units per method while indexing (a larger method is skipped with a note); a 120 s build limit. Past a cap the index is marked partial and every answer says "Partial: …".
    - **Queries:** "Who calls this method", "Who uses this string", "Who reads/writes this field", "Who uses this class"; at most 2 000 results, each method with the instruction offset.
18. **Hex view:** core pages, UI virtualisation.
    - **Paging:** pages of `HEX_PAGE` = 64 KiB from the session's file: the APK itself (raw), or an entry inflated once on first open (`MAX_HEX_ENTRY` = 1 GiB, free space checked against `MIN_FREE_DISK`, streamed with a cap).
    - **Memory:** the UI keeps at most 16 pages (1 MiB), least recently used out.
    - **Navigation:** rows of 16 bytes: offset, hex, ASCII (`.` for anything outside `0x20–0x7e`); go to offset (hex `0x…` or decimal, clamped).
    - **Search:** hex bytes (`de ad ?? ef`, `??` any byte, at most 256 bytes) or text (UTF-8, or UTF-16LE, at most 256 characters), streamed in 1 MiB chunks with overlap; at most 10 000 hits, 30 s limit, cancellable. The whole file is never held in memory.
19. **Instruction decoder and printers:**
    - `dex/insn.rs` decodes every opcode and format of P-11 plus the payloads.
    - **Bounds:**
      - a payload must lie inside the method, be 4-byte aligned, and not overlap instructions it was reached from (overlapping or shared payloads are decoded once and noted);
      - switch and array sizes are checked against the units left;
      - every index (string, type, field, method, proto, call site, method handle) is checked against its table, and a bad one prints `# bad string index 0x…` without stopping.
    - **Caps per request:** `MAX_INSNS_PER_METHOD` = 65 536 instructions shown (past it "… N more instructions"), and at most `MAX_METHODS_PER_REQUEST` = 64 methods (a class view pages its methods).
20. **Smali** (`dex/smali.rs`) uses baksmali/apktool syntax:
    - `.class`, `.super`, `.source`, `.implements`, `.field` (with static initial values);
    - `.method`, `.locals`, `.param` (names only when debug info has them, else absent) and p-registers;
    - `.line` from debug info;
    - labels `:goto_N`, `:cond_N`, `:try_start_N`/`:try_end_N`, `:catch_N`/`:catchall_N`, `:pswitch_data_N`/`:pswitch_N`, `:sswitch_data_N`/`:sswitch_N`, `:array_N`;
    - `.catch`/`.catchall`, `.packed-switch`, `.sparse-switch`, `.array-data`;
    - string literals escaped as smali does.

    Annotations and local-variable entries are replaced by one comment line, `# annotations not shown`. *Why:* exact instructions are what a reader checks; annotation printing is a large surface that can come later.
21. **The Java-like view** (`dex/javalike.rs`) is a reading aid, never claimed compilable. Its first line is `// Java-like view: not compilable; registers are shown as variables. Smali is exact.`
    - **It reconstructs:**
      - class, field and method signatures with modifiers and Java types;
      - straight-line expressions for `const*` (literals, strings), `move*`, `return*`, field reads and writes, `invoke-*` (as `obj.m(args)` or `Cls.m(args)`), `new-instance` + `<init>` (as `new Cls(args)`), arithmetic (`binop`/`lit` forms), `check-cast`, `instance-of`, `array-length` and `aget`/`aput`;
      - `if (cond) { … }` and `if/else` where a forward conditional branch's two paths meet at one block with no other entry;
      - `while (cond) { … }` for a backward `goto` to a block that starts with the loop's only conditional exit.
    - **It does not reconstruct:**
      - switch, try/catch, synchronized, `fill-array-data`, `invoke-custom`, polymorphic calls;
      - irreducible or nested-exit control flow;
      - type inference beyond what an instruction names;
      - local names (registers stay `v3`/`p1` unless debug info names them).
    - **Fallback:** anything it doesn't reconstruct is emitted as `// smali:` comment lines with the labels kept, so nothing is dropped and nothing is guessed. A test checks that every instruction of a method appears either in an expression or in a smali comment.
22. **Native analysis** (`elf.rs`, revises "section headers only"):
    - **Sections:** name, type, flags, address, offset and size.
    - **Symbols:** `.dynsym`, and `.symtab` when present.
    - **Exports:** defined global/weak functions and objects.
    - **Imports:** undefined dynamic symbols, plus `DT_NEEDED` libraries.
    - **Strings:** printable ASCII runs of at least 4 bytes in `.rodata`, `.data.rel.ro` and `.data`; at most 50 000 strings and 2 MiB.
    - **JNI:** decoding and highlighting of `Java_*` names; `JNI_OnLoad` flagged.
    - **Without section headers** (packed or stripped of them): fall back to program headers and `PT_DYNAMIC` (`DT_SYMTAB`, `DT_STRTAB`, `DT_STRSZ`, the symbol count from `DT_HASH`'s `nchain` or a bounded `DT_GNU_HASH` walk at most `MAX_SYMBOLS`), with addresses mapped to file offsets through `PT_LOAD`. "Stripped" (no `.symtab`) needs no fallback.
    - **Caps:** at most `MAX_SO_BYTES` = 128 MiB per library, `MAX_LIBS` = 256, `MAX_SYMBOLS` = 100 000, names cut at 1 024 bytes. Little-endian only.
23. **Disassembly** (`disasm.rs`), one function per request:
    - **Range:** from a symbol (`st_value`/`st_size`; size 0 means up to the next symbol) or an address the user types, mapped through `PT_LOAD` to file bytes. Thumb bit and ARM32 are refused.
    - **Architectures:** AArch64 through `yaxpeax-arm` `armv8::a64`; x86_64 and x86 through `iced-x86` (Intel syntax).
    - **Caps:** `MAX_DISASM_BYTES` = 64 KiB and `MAX_DISASM_INSNS` = 16 384 per request; undecodable bytes print as `.byte 0x..` and decoding goes on (4-byte steps on AArch64, 1 byte on x86).
    - **Branch and call targets** are annotated with the nearest symbol (`<sym+0x10>`). A target inside `.plt` gets the import name when the `.rela.plt` order maps it (PLT0 32/16 bytes and entries 16 bytes for AArch64/x86_64; otherwise no name, never a guess). PC-relative loads of `.rodata` strings are annotated with the string when it lies inside a known string run.
    - **Any library of any ABI** can be read. "Hook this" is disabled with "This library is for <abi>; the device runs <abi>" when the ABIs differ.
24. **Crates:** `iced-x86 = { version = "1.22", default-features = false, features = ["std", "decoder", "intel"] }` and `yaxpeax-arm = { version = "0.5", default-features = false, features = ["std", "fmt"] }` (no serde), only in `aemu-apk`. `deny.toml` gains `"0BSD"` with a comment (P-12). The release blocker's notice list names them and their dependencies. *Why these:* pure Rust, permissive licences, maintained in 2026, 8 crates in total. *If wrong:* `disasm.rs` is the only user, behind an `Arch` trait, so a swap is local.
25. **UI placement** (revises "Code and Native sections in the App report"). Minimal: advanced parts are collapsed and nothing is hover-only.
    - **The workbench** is a separate window per APK (title "Workbench: <package> <version>" or the file name). Its left pane is the file tree (virtualised, sizes, the "DEX" badge, P-14). Above the content sit a breadcrumb (APK › entry or package › class › method) and back/forward (Cmd/Ctrl+[ and ]; at most 100 steps). The main area has tabs:
      - **Hex**;
      - **Manifest** (the rendered text with find);
      - **Resources** (the string resources; other types as `@type/name` = raw value);
      - **Code** (the DEX browser: packages → classes → methods; a method shows Smali | Java-like | Hex, the hex view at the method's code item);
      - **Strings** (search, decision 14);
      - **Xrefs** (results; reached from any method, string, field or class by "Find uses");
      - **Native** (libraries → Sections | Symbols | Imports | Exports | Strings | Disassembly).

      "Hook this" sits on a method header, a native symbol row and a disassembly header.
    - **App report** (Apps → app detail): Exported components get the launcher buttons and one inline form. Below them, one collapsed **Workbench** section shows counts (DEX files, classes, methods, native libraries, JNI exports, likely secrets) and "Open in workbench".
    - **"Analyze an APK file…"** windows get "Open in workbench" too.
    - **Frida tab:** "Bypass root detection" and "Allow screenshots" beside Unpin; a Scripts section (list, editor, Run with Spawn/Attach, collapsed Run options); run rows with parts or script name and an Output panel.

    Version 1.4.0 (minor): `.aemutraffic` and `.aemuworkspace` are unchanged.

## Global Constraints

- No new crate beyond decision 24. If another one becomes unavoidable, justify it in the task report and run `cargo deny check`. `regex` stays in `aemu-core`; `aemu-apk` parses and decodes but doesn't search.
- UI-free logic lives in the core crates; `aemu-app` only draws and sends commands. It depends only on `aemu-core` and `aemu-platform` among our crates, and every type it needs is re-exported through `aemu-core`.
- Untrusted data (APK entries, DEX, ELF, resources, disassembly text built from them, device output, launcher and script output) is shown as plain capped text through `sanitize_line`/`sanitize_text`. It is never rendered as HTML or Markdown, and nothing from an APK is executed on the host. The user's script runs only on the device after consent.
- No new network requests; no script, template, APK or symbol is downloaded. Local services bind to `127.0.0.1` only (none added).
- Secrets are never logged: script sources and output, launcher fields and output, search hits and workbench text stay out of `tracing`.
- Platform code lives only in `aemu-platform` (`AppPaths::scripts`). Paths are built with `Path::join`; names on disk are ours (`s-<name>.js`, `e-<index>.bin`); folders are made with `ensure_private_dir`, files with `create_private_file`.
- Parser modules (`dex/*`, `elf.rs`, `disasm.rs`, the arsc name pools, intent-filter data, the script output parser):
  - live in crates with `#![forbid(unsafe_code)]` and `#![deny(clippy::indexing_slicing)]`;
  - check every count before allocating;
  - have seeded random-input, mutation and truncation tests that never panic.

  Every crate keeps `#![cfg_attr(not(test), deny(clippy::unwrap_used))]`.
- Memory caps are stated per task: no request holds a whole APK, entry or library in memory beyond its cap.
- Device commands are one quoted line through `device_argv`; no typed text reaches a shell unquoted.
- UI (spec §2): minimal; advanced parts collapsible; sentence-case copy; nothing hover-only; anything that changes the device or an app is an explicit click.
- TDD: each task starts with its failing tests. Every command runs with `PATH="/opt/homebrew/opt/rustup/bin:/opt/homebrew/bin:$PATH"`. Before every commit: `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`. Run `cargo deny check` in T9 (new crates) and T22.
- User-visible changes get a line under "Unreleased" in `CHANGELOG.md` and a README how-to in the task that adds them. The commit author is `25682725+jozeta@users.noreply.github.com`, with no AI attribution. Stage only the files the task touched and keep `.gitignore` current.
- `/security-review` runs on T1–T10, T12, T13, T14 and T15: hostile parsers, the session folder and hex extraction, device commands, root scripts and the store. `/code-review high` runs before the branch leaves the machine.

## Review Focus

1. **Malformed DEX:**
   - `insns_size` 0xFFFF_FFFF;
   - a code item past the file;
   - string, type, method or proto indices past their tables;
   - a packed-switch payload that overlaps the instructions jumping to it, or two switches sharing one payload;
   - an odd-aligned payload; a payload size larger than the method;
   - a try range past `insns_size`; a handler offset loop;
   - `class_data` uleb128 counts of 2³²;
   - a `041` container whose headers point at each other.

   Expected: no panic, memory within caps, the method shown with `# bad … index` comments or "Couldn't decode this method: payload past the end at 0x…". Tests: T2 `huge_counts_refused_before_allocating`, `container_header_loop_stops`, `code_item_past_file_is_malformed`; T3 `insns_size_over_cap_decodes_first_65536`, `payload_overlapping_instructions_noted`, `shared_payload_decoded_once`, `misaligned_payload_is_malformed`, `bad_indices_print_comments`, `random_units_never_panic`; T6 `bad_index_in_smali_is_a_comment`.
2. **Packed or obfuscated apps:**
   - names like `a.b.c` and Unicode or bidi class names;
   - a `classes.dex` stub with the real DEX in `assets/`;
   - an encrypted DEX;
   - methods with 100 000 instructions;
   - a library without section headers.

   Expected: names sanitized (bidi removed) but kept; the `assets` DEX opens by magic; an encrypted one shows in hex only; huge methods paged with a note; the `PT_DYNAMIC` fallback lists exports. Tests: T2 `bidi_and_control_in_names_are_kept_sanitized_at_display`; T10 `dex_magic_entry_in_assets_is_badged_and_opens`; T8 `no_section_headers_falls_back_to_dynamic`, `gnu_hash_walk_is_bounded`.
3. **A 100 MB APK** (50 000 entries, an 80 MB deflated entry, 12 DEX files): the tree stays responsive, a hex page arrives quickly, the 80 MB entry inflates once with a progress line and a free-space check, and memory stays under the resident caps. Tests: T10 `tree_pages_of_50000_entries`, `entry_inflated_once_then_paged`, `low_disk_refuses_inflate`, `search_streams_in_chunks_without_loading_file`; T11 `resident_dex_bytes_capped_and_reloaded`; T17 `hex_view_keeps_at_most_16_pages`. Live check 17 times it.
4. **A stripped `.so`** (no `.symtab`; only `.dynsym`; a library with section headers stripped; a symbol whose size is 0; a function crossing into the next section). Expected: exports from `.dynsym`; sizes to the next symbol and capped at 64 KiB; no garbage symbol names. Tests: T8 `stripped_symtab_uses_dynsym`, `zero_size_symbol_runs_to_next`; T9 `function_capped_at_64_kib`, `undecodable_bytes_continue`.
5. **An x86-only library on an arm64 device** (or arm64 libraries on an x86_64 image, or only `armeabi-v7a`). Expected: listed under its ABI; x86/x86_64 disassembly works; ARM32 says "ARM32 isn't disassembled"; "Hook this" is disabled with the ABI reason. Tests: T9 `x86_32_and_64_disassemble`, `arm32_is_refused_with_reason`; T19 `hook_disabled_for_other_abi_with_reason`.
6. **Launcher fields that try to escape** (`'; reboot`, newlines, a `--es`-looking value, a stale form naming a component that isn't exported, root adbd). Tests: T12 `quotes_survive_as_one_argument`, `newline_in_any_field_is_refused`, `component_not_in_report_is_refused`, `research_runs_as_shell_user`.
7. **A misbehaving custom script, or one changed after consent** (an output flood, forged events, a top-level throw, an endless loop before `ready`, an edit after the dialog). Tests: T13 `forged_trace_in_script_run_is_output`; T15 `top_level_error_ends_run_as_script_failed`, `stop_works_before_ready`, `changed_after_consent_is_refused`.

---

### Task 1: Intent-filter data and categories in the manifest model

**Files:** Modify `crates/aemu-apk/src/{manifest.rs,attrs.rs,lib.rs,testxml.rs (only if the writer needs data elements)}`.

**Interfaces:**
- Consumes: the walker's `intent_filter`, `Reader::read`, `xml_attr`, `xml_value`.
- Produces:
  - constants `MAX_FILTERS_KEPT` = 16, `MAX_FILTER_CATEGORIES` = 16, `MAX_FILTER_DATA` = 32, `MAX_LINK_EXAMPLES` = 16;
  - `pub struct IntentFilterInfo { pub actions: Vec<String>, pub categories: Vec<String>, pub data: Vec<DataSpec> }` with `is_browsable_view()`;
  - `pub struct DataSpec { pub scheme, pub host, pub port: Option<String>, pub path: Option<PathSpec>, pub mime_type: Option<String> }`;
  - `pub struct PathSpec { pub kind: PathKind, pub value: String }`, with `PathKind { Exact, Prefix, Pattern, AdvancedPattern, Suffix }`;
  - `Component.filters: Vec<IntentFilterInfo>`;
  - `pub fn link_examples(f: &IntentFilterInfo) -> Vec<String>` (schemes × authorities × Exact/Prefix paths);
  - attribute ids `MIME_TYPE 0x01010026, SCHEME 0x01010027, HOST 0x01010028, PORT 0x01010029, PATH 0x0101002a, PATH_PREFIX 0x0101002b, PATH_PATTERN 0x0101002c`, with `PATH_ADVANCED_PATTERN`/`PATH_SUFFIX` copied from AOSP `public-final.xml` (android16-release) at execution.

  Values are read as `getNonConfigurationString` reads them (P-1).

- [ ] **Step 1: Failing tests:** `deep_link_filter_reads_scheme_host_prefix` (A-5 → `allsafe://infosecadventures/congrats`, `https:`), `categories_are_kept_per_filter`, `browsable_view_detected`, `cross_product_of_schemes_and_hosts`, `pattern_paths_are_not_examples`, `data_value_that_changes_by_config_is_absent`, `obfuscated_data_names_read_by_id`, `filters_over_16_noted_incomplete`, `data_over_32_noted_incomplete`, `random_trees_never_panic` (with `data`/`category` children).
- [ ] **Step 2: Run** `cargo test -p aemu-apk manifest` → FAIL.
- [ ] **Step 3: Implement** in `intent_filter`, keeping the "filter without actions is dropped" rule and the `actions` union.
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Read intent-filter data and categories for deep links`.

### Task 2: The DEX model

**Files:** Create `crates/aemu-apk/src/dex/{mod.rs,model.rs,mutf8.rs,testdex.rs}` (`testdex.rs` test-only: a small DEX writer, with classes, methods, code items, tries, payloads and debug lines given by the test). Modify `crates/aemu-apk/src/{lib.rs,bytes.rs (uleb128, sleb128, uleb128p1)}`.

**Interfaces:**
- Consumes: `Reader`, `ApkError`, `MAX_STRING_CHARS`.
- Produces:
  - **Errors:** `ApkError::Unsupported(&'static str)`.
  - **Constants:** `MAX_DEX_FILES` = 64, `MAX_DEX_BYTES` = 128 MiB, `MAX_DEX_STRINGS` = 1 000 000, `MAX_DEX_TYPES` = 65 536, `MAX_DEX_PROTOS` = 65 536, `MAX_DEX_FIELDS` = 65 536, `MAX_DEX_METHODS` = 65 536, `MAX_CLASS_DEFS` = 65 536.
  - **The model:** `pub struct Dex { bytes: Arc<[u8]>, … }` and `pub fn parse_dex(bytes: Arc<[u8]>) -> Result<Vec<Dex>, ApkError>` (one per contained file for `041`, P-10).
  - **Accessors** (each returns `Option`/`Result`, never panics): `string(i)`, `type_descriptor(i)`, `proto(i) -> ProtoRef { shorty, ret, params: Vec<String> }`, `field(i) -> FieldRef { class, name, ty }`, `method(i) -> MethodRef { class, name, proto }`, `class_defs() -> &[ClassDef]`.
  - **Classes:** `ClassDef { class: u32, access: u32, superclass: Option<u32>, interfaces: Vec<u32>, source_file: Option<u32>, data: Option<ClassData>, static_values: Vec<EncodedValue> }`, with `ClassData { static_fields, instance_fields: Vec<EncodedField>, direct_methods, virtual_methods: Vec<EncodedMethod> }` and `EncodedMethod { method: u32, access: u32, code_off: u32 }`.
  - **Code:** `pub fn code_item(&self, off: u32) -> Result<CodeItem, ApkError>` gives `CodeItem { registers: u16, ins: u16, outs: u16, insns: Range<usize> /* byte range in bytes */, tries: Vec<TryItem>, handlers: Vec<CatchHandler>, debug_off: u32 }`. Tries are checked against `insns_size`; the handler list is walked with the encoded-catch-handler rules, at most 65 536 handlers.
  - **Debug lines:** `pub fn debug_lines(&self, off: u32, max: usize) -> Vec<(u32 /* addr */, u32 /* line */)>` (the state machine's line and address registers only; at most 65 536 entries).
  - **Values:** `pub enum EncodedValue { Byte, Short, Char, Int, Long, Float, Double, MethodType, MethodHandle, String(u32), Type(u32), Field(u32), Method(u32), Enum(u32), Array(Vec<EncodedValue>), Annotation /* skipped */, Null, Boolean(bool) }` (nesting at most 16, at most 65 536 items).
  - **Helpers:** `pub fn is_dex_name(name)`, `pub fn has_dex_magic(bytes)`, `pub fn java_class_name(descriptor) -> Option<String>`, `pub fn java_type(descriptor) -> String` (`I` → `int`, `[Ljava/lang/String;` → `java.lang.String[]`).

- [ ] **Step 1: Failing tests:** `parses_tables_classes_and_code_items`, `versions_035_to_040_accepted`, `container_041_yields_each_dex`, `container_header_loop_stops`, `wrong_endian_tag_is_malformed`, `huge_counts_refused_before_allocating`, `string_offset_past_end_is_malformed`, `long_uleb128_is_malformed`, `mutf8_nul_and_surrogate_pairs_decode`, `mutf8_garbage_becomes_replacement`, `code_item_past_file_is_malformed`, `try_past_insns_is_malformed`, `handler_list_bounded`, `static_values_decode_nested_arrays_to_depth_16`, `debug_lines_decode_and_cap`, `bidi_and_control_in_names_are_kept_sanitized_at_display` (the model keeps them; `java_class_name` doesn't clean, display does), `java_type_rules`, `truncated_at_every_offset_never_panics`, `random_bytes_never_panic` (seeded, 20 000 inputs plus mutations of a writer-made file).
- [ ] **Step 2: Run** `cargo test -p aemu-apk dex::model` → FAIL.
- [ ] **Step 3: Implement** with `Reader` and `checked_mul` before every `with_capacity`. The bytes are shared (`Arc<[u8]>`) so later tasks borrow ranges.
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Model DEX files: tables, classes, code items and debug lines`.

### Task 3: The Dalvik instruction decoder

**Files:** Create `crates/aemu-apk/src/dex/insn.rs`, `crates/aemu-apk/src/dex/opcodes.rs` (the table). Modify `dex/mod.rs`.

**Interfaces:**
- Consumes: T2 `CodeItem`, `Dex` accessors.
- Produces:
  - **Constants:** `MAX_INSNS_PER_METHOD` = 65 536 (decoding stops there with `more: true`); `MAX_PAYLOAD_ENTRIES` = 65 536.
  - **The opcode table:** `pub struct OpInfo { pub name: &'static str, pub format: Format, pub index: IndexKind }`, with `pub enum Format { F10x, F12x, F11n, F11x, F10t, F20t, F20bc, F22x, F21t, F21s, F21h, F21c, F23x, F22b, F22t, F22s, F22c, F22cs, F30t, F32x, F31i, F31t, F31c, F35c, F35ms, F35mi, F3rc, F3rms, F3rmi, F45cc, F4rcc, F51l }` and `IndexKind { None, String, Type, Field, Method, Proto, CallSite, MethodHandle, MethodAndProto }`. `pub static OPCODES: [OpInfo; 256]` uses the names exactly as smali spells them (`move-result-object`, `invoke-virtual/range`, `const-string/jumbo`).
  - **Instructions:** `pub struct Insn { pub offset: u32 /* code units */, pub op: u8, pub regs: Regs, pub literal: Option<i64>, pub target: Option<i32> /* relative branch, units */, pub index: Option<(IndexKind, u32)>, pub index2: Option<u32> /* proto of 45cc/4rcc */ }`, with `pub enum Regs { None, List(Vec<u16>) /* ≤ 5 */, Range { first: u16, count: u16 } }`.
  - **Payloads:** `pub enum Payload { PackedSwitch { first_key: i32, targets: Vec<i32> }, SparseSwitch { keys: Vec<i32>, targets: Vec<i32> }, FillArray { width: u16, data: Range<usize> } }`.
  - **The decoded method:** `pub struct Decoded { pub insns: Vec<Insn>, pub payloads: BTreeMap<u32, Payload>, pub notes: Vec<String>, pub more: bool }` from `pub fn decode_method(dex: &Dex, code: &CodeItem, max: usize) -> Decoded`.
  - **Decoding rules:**
    - a linear sweep over `insns`; the payload idents at a position reached by the sweep are decoded as payloads, not instructions;
    - payloads named by `*-switch`/`fill-array-data` targets are checked: inside the method, 4-byte aligned (even unit), not overlapping a decoded instruction (an overlap is noted, decoded once);
    - unused opcodes become `Unused(op)` notes and one unit is skipped;
    - a truncated last instruction becomes a note;
    - every index is checked by the printers, not here.

- [ ] **Step 1: Failing tests:**
  - `opcode_table_has_every_named_op` (a list of all 256 slots, copied from the AOSP "Dalvik bytecode" page into the test as `(op, name, format)`, compared with `OPCODES`);
  - one decode test per format, `decodes_format_<f>` for all 32;
  - `packed_switch_payload_decodes`, `sparse_switch_payload_decodes`, `fill_array_payload_decodes`;
  - `payload_overlapping_instructions_noted`, `shared_payload_decoded_once`, `misaligned_payload_is_malformed`, `payload_past_end_is_malformed`, `switch_size_over_units_left_is_malformed`;
  - `unused_opcodes_become_notes`, `truncated_last_insn_noted`, `insns_size_over_cap_decodes_first_65536`;
  - `wide_literals_sign_extend` (`const-wide/high16`, `const/high16`, `21s`, `51l`);
  - `allsafe_like_method_roundtrip` (a hand-built method of `HardcodedCredentials`' shape: `const-string`, `invoke-virtual`, `move-result-object`, `if-eqz`, `goto`, `return-void`, decoded to the exact list);
  - `random_units_never_panic` (seeded, 50 000 random unit arrays ≤ 512 units, plus random payload targets).
- [ ] **Step 2: Run** `cargo test -p aemu-apk dex::insn` → FAIL.
- [ ] **Step 3: Implement.** No recursion; every unit read goes through `get`.
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Decode every Dalvik instruction format and payload`.

### Task 4: Named string resources and the code index

**Files:** Create `crates/aemu-apk/src/codeindex.rs`. Modify `crates/aemu-apk/src/{arsc.rs,lib.rs}`.

**Interfaces:**
- Consumes: T2 `Dex`, `is_dex_name`, `java_class_name`; `open_apk`, `Apk::read_entry`, `parse_arsc`.
- Produces:
  - **Constants:** `MAX_RES_STRINGS` = 200 000, `MAX_INDEX_TEXT` = 256 MiB.
  - **Resources:** `pub struct ResString { pub id: u32, pub name: Option<String>, pub value: String }` from `ResourceTable::string_resources(&self, max) -> (Vec<ResString>, bool)` (decision 15), and `ResourceTable::named_values(&self, max) -> Vec<(u32, Option<String>, String /* raw value text */)>` for the Resources tab.
  - **The index:** `pub enum CodeKind { String, Class, Method, Resource, NativeString }` and `pub struct CodeEntry { pub kind: CodeKind, pub text: String, pub place: String, pub defined: bool }`. `pub struct CodeIndex { pub entries: Vec<CodeEntry>, pub notes: Vec<String>, pub truncated: bool, pub dex_files: u32, pub classes: u32, pub methods: u32 }` from `pub fn build_code_index(apks: &[(String, &Path)]) -> CodeIndex`.
  - **Rules:**
    - a file's problem is a note naming it;
    - strings are deduplicated across DEX files;
    - one DEX in memory at a time;
    - `NativeString` entries are added by T8's `native_strings` when the core builds the index (T11).

- [ ] **Step 1: Failing tests:** `string_resources_named_from_key_pool`, `every_configuration_value_listed_once`, `key_index_past_pool_shows_id`, `compact_entries_read_their_key`, `index_holds_strings_classes_methods_and_resources`, `duplicate_strings_across_dex_kept_once`, `damaged_dex_is_a_note_naming_it`, `split_dex_files_are_indexed`, `text_cap_truncates_with_note`, `arsc_names_random_bytes_never_panic`.
- [ ] **Step 2: Run** `cargo test -p aemu-apk codeindex arsc` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Index DEX strings, classes, methods and named string resources`.

### Task 5: The cross-reference index

**Files:** Create `crates/aemu-apk/src/dex/xref.rs`. Modify `dex/mod.rs`, `lib.rs`.

**Interfaces:**
- Consumes: T2 `Dex`, `ClassData`, `code_item`; T3 `decode_method`, `Insn`, `OPCODES`.
- Produces:
  - **Constants:** `MAX_XREF_EDGES` = 8 000 000, `XREF_UNITS_PER_METHOD` = 262 144, `MAX_XREF_RESULTS` = 2 000.
  - **Keys:** `pub enum XrefTarget { Method(String /* Lcls;->name(params)ret */), Field(String /* Lcls;->name:type */), Class(String /* Lcls; */), Str(String) }`.
  - **Edges:** `pub enum XrefUse { Call, Read, Write, Uses }`; `pub struct XrefSite { pub dex: String /* place */, pub method: String /* caller key */, pub offset: u32, pub kind: XrefUse }`.
  - **The index:** `pub struct XrefIndex { /* interned keys, sorted (target, site) edges */ pub partial: Vec<String> /* notes */ }` with `pub fn build_xrefs(dexes: &[(String, &Dex)], deadline: Instant) -> XrefIndex` and `pub fn query(&self, target: &XrefTarget, max: usize) -> (Vec<XrefSite>, bool /* more */)`.
  - **Walk rules** (decision 17): every method of every class def, insns decoded up to `XREF_UNITS_PER_METHOD` units (larger: a note, skipped). Bad indexes are skipped and counted. Keys are interned strings, and the edges are `(u32 target, u32 site)` sorted once.

- [ ] **Step 1: Failing tests:** `callers_of_method_across_two_dex_files`, `users_of_string_found_by_content`, `field_reads_and_writes_separate`, `class_uses_from_new_instance_and_casts`, `invoke_range_and_polymorphic_counted`, `huge_method_skipped_with_note`, `edge_cap_marks_partial`, `deadline_marks_partial`, `bad_indexes_skipped_and_counted`, `results_capped_with_more`, `random_dex_never_panics` (T2's fuzz corpus through `build_xrefs`).
- [ ] **Step 2: Run** `cargo test -p aemu-apk dex::xref` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Index who calls a method and who uses a string, field or class`.

### Task 6: The smali printer

**Files:** Create `crates/aemu-apk/src/dex/smali.rs`, `crates/aemu-apk/src/dex/fixtures/*.smali` (golden outputs of the test DEX). Modify `dex/mod.rs`, `lib.rs`.

**Interfaces:**
- Consumes: T2 model, T3 `Decoded`, `OPCODES`.
- Produces:
  - **Constants:** `MAX_METHODS_PER_REQUEST` = 64, `MAX_SMALI_BYTES` = 4 MiB per request (past it `# … cut`).
  - **Printers:** `pub fn class_smali(dex: &Dex, class: usize, methods: Range<usize>) -> SmaliText` (the class header, fields and the given method range) and `pub fn method_smali(dex: &Dex, class: usize, method: MethodPos) -> SmaliText`. `pub struct SmaliText { pub text: String, pub lines: Vec<LineInfo> /* per line: optional (insn offset, link target) for navigation */, pub more_methods: bool }`. `pub enum LinkTarget { Class(String), Method(String), Field(String), Str(String), Label(u32) }` lets the UI follow `invoke` targets and "Find uses".
  - **Syntax** per decision 20:
    - registers as `vN`/`pN` with `p0` = `registers − ins`;
    - labels numbered in order of first appearance per kind, as baksmali does;
    - `.locals` = registers − ins;
    - float and double literals printed in baksmali's form (`0x40490fdb    # 3.1415927f`);
    - strings escaped as baksmali escapes them (`\n`, `\t`, `\"`, `\\`, `\uXXXX` for anything outside printable ASCII);
    - a bad index prints `# bad <kind> index 0x…`.

- [ ] **Step 1: Failing tests:** `class_header_fields_and_static_values` (golden), `method_with_try_catch_labels` (golden), `packed_and_sparse_switch_labels` (golden), `fill_array_data` (golden), `invoke_range_and_custom_and_polymorphic` (golden), `string_escapes_match_baksmali`, `float_and_wide_literal_forms`, `p_registers_from_ins`, `line_directives_from_debug_info`, `annotations_comment_present`, `bad_index_in_smali_is_a_comment`, `method_range_pages_with_more`, `output_cut_at_4_mib`, `link_targets_recorded_for_invokes`, `random_dex_never_panics`.

  The golden files are written by hand from the smali grammar (JesusFreke/smali's `smaliParser.g` and baksmali's formatters) for the writer-made DEX, and reviewed at the review step. If a machine with Java is available to the reviewer, they may compare with baksmali offline; the build never needs it.
- [ ] **Step 2: Run** `cargo test -p aemu-apk dex::smali` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Print DEX classes and methods as smali`.

### Task 7: The Java-like printer

**Files:** Create `crates/aemu-apk/src/dex/javalike.rs`, `crates/aemu-apk/src/dex/cfg.rs` (basic blocks), golden fixtures. Modify `dex/mod.rs`, `lib.rs`.

**Interfaces:**
- Consumes: T3 `Decoded`, T6 `method_smali` (for the comment fallback), T2 model.
- Produces:
  - **Constants:** `pub const JAVALIKE_HEADER: &str = "// Java-like view: not compilable; registers are shown as variables. Smali is exact.";` and `MAX_BLOCKS_PER_METHOD` = 4 096 (past it the whole method falls back to smali comments).
  - **Blocks:** `pub(crate) fn blocks(d: &Decoded, code: &CodeItem) -> Result<Cfg, CfgError>`.
  - **Printers:** `pub fn class_javalike(dex, class, methods: Range<usize>) -> SmaliText` and `pub fn method_javalike(dex, class, method) -> SmaliText` (same `LineInfo` links).
  - **Rules:** exactly decision 21: the reconstruct list, the do-not list, and the `// smali:` fallback that keeps every instruction.

- [ ] **Step 1: Failing tests:** `signature_with_modifiers_and_java_types` (golden), `straight_line_invoke_and_new` (golden: `new StringBuilder()`, `.append(v1)`), `const_string_shown_as_literal`, `simple_if` (golden), `if_else_diamond` (golden), `while_loop` (golden), `switch_falls_back_to_smali_comments`, `try_catch_falls_back_to_smali_comments`, `irreducible_flow_falls_back`, `every_instruction_accounted_for` (for each fixture and 2 000 random valid methods from the writer, each instruction offset appears in an expression's `LineInfo` or a `// smali:` line), `header_line_always_first`, `debug_names_used_when_present`, `blocks_cap_falls_back`, `random_dex_never_panics`.
- [ ] **Step 2: Run** `cargo test -p aemu-apk dex::javalike` → FAIL.
- [ ] **Step 3: Implement.** No recursion over input-sized structures (an explicit work stack).
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Add a Java-like reading view built from the decoded methods`.

### Task 8: ELF sections, symbols, imports, exports and strings

**Files:** Create `crates/aemu-apk/src/{elf.rs,native.rs}`, `crates/aemu-apk/src/testelf.rs` (test-only writer for both classes, optional sections, `PT_DYNAMIC`, `.rela.plt`). Modify `lib.rs`.

**Interfaces:**
- Consumes: `Reader`, `Apk::read_entry`.
- Produces:
  - **Constants:** `MAX_SO_BYTES` = 128 MiB, `MAX_LIBS` = 256, `MAX_SYMBOLS` = 100 000, `MAX_SYMBOL_NAME` = 1 024, `MAX_SECTIONS` = 4 096, `MAX_NATIVE_STRINGS` = 50 000, `MAX_NATIVE_STRING_BYTES` = 2 MiB.
  - **Types:**
    - `pub enum ElfClass { Elf32, Elf64 }`;
    - `pub struct Section { pub name: String, pub kind: u32, pub flags: u64, pub addr: u64, pub offset: u64, pub size: u64 }`;
    - `pub enum SymKind { Func, IFunc, Object, Other }`;
    - `pub struct Symbol { pub name: String, pub value: u64, pub size: u64, pub kind: SymKind, pub global: bool, pub defined: bool, pub from_symtab: bool, pub jni: Option<JniName> }`;
    - `pub struct JniName { pub class: String, pub method: String, pub signature: Option<String> }`;
    - `pub struct Segment { pub vaddr: u64, pub offset: u64, pub filesz: u64, pub exec: bool }`;
    - `pub struct PltSlot { pub index: u32, pub symbol: String }`.
  - **The parsed library:** `pub struct ElfInfo { pub class: ElfClass, pub machine: u16, pub sections: Vec<Section>, pub segments: Vec<Segment>, pub symbols: Vec<Symbol>, pub needed: Vec<String>, pub plt: Vec<PltSlot>, pub source: SymbolSource /* SectionHeaders | DynamicSegment */, pub notes: Vec<String>, pub truncated: bool }` with `exports()`, `imports()`, `has_jni_onload()`, from `pub fn parse_elf(bytes: &[u8]) -> Result<ElfInfo, ApkError>` (decision 22; big-endian → `Unsupported`).
  - **Strings:** `pub fn native_strings(bytes: &[u8], info: &ElfInfo) -> (Vec<(u64 /* vaddr */, String)>, bool)`.
  - **JNI names:** `pub fn decode_jni(name: &str) -> Option<JniName>`.
  - **Per APK:** `pub struct NativeLib { pub apk: String, pub entry: String, pub abi: String, pub file: String, pub size: u64, pub info: Result<ElfInfo, String> }` and `pub fn native_libs(apks: &[(String, &Path)]) -> (Vec<NativeLib>, Vec<String>)` (`lib/<abi>/<file>.so`, one segment).

- [ ] **Step 1: Failing tests:** `elf64_and_elf32_sections_and_symbols`, `exports_and_imports_split`, `needed_libraries_listed`, `symtab_symbols_marked`, `stripped_symtab_uses_dynsym`, `no_section_headers_falls_back_to_dynamic`, `dt_hash_count_used`, `gnu_hash_walk_is_bounded`, `plt_slots_from_rela_plt`, `zero_size_symbol_runs_to_next` (the size is filled by T9; here `size` 0 is kept), `native_strings_from_rodata_min_4_and_capped`, `big_endian_is_unsupported`, `zero_entsize_is_malformed`, `dynsym_linking_to_itself_is_malformed`, `name_past_strtab_is_skipped`, `shnum_over_file_is_malformed`, `symbols_over_cap_truncate`, `jni_name_of_allsafe_export_decodes`, `jni_escapes_decode`, `non_jni_names_are_none`, `libs_found_per_abi_in_base_and_splits`, `so_over_cap_is_listed_not_read`, `nested_lib_paths_are_ignored`, `truncated_at_every_offset_never_panics`, `random_bytes_never_panic`.
- [ ] **Step 2: Run** `cargo test -p aemu-apk elf native` → FAIL.
- [ ] **Step 3: Implement**, one library in memory at a time.
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Read native libraries' sections, symbols, imports, exports and strings`.

### Task 9: Native disassembly

**Files:** Create `crates/aemu-apk/src/disasm.rs`. Modify `crates/aemu-apk/{Cargo.toml,src/lib.rs}`, root `Cargo.toml` (`[workspace.dependencies]` with comments: `iced-x86`, `yaxpeax-arm` per decision 24), `deny.toml` (`"0BSD"` with a comment: "yaxpeax-arm/yaxpeax-arch (AArch64 disassembly, aemu-apk); public-domain-equivalent, OSI-approved").

**Interfaces:**
- Consumes: T8 `ElfInfo`, `Segment`, `Symbol`, `PltSlot`, `native_strings`.
- Produces:
  - **Constants:** `MAX_DISASM_BYTES` = 64 KiB, `MAX_DISASM_INSNS` = 16 384.
  - **Architectures:** `pub enum Arch { Arm64, X86_64, X86 }` with `pub fn arch_of(info: &ElfInfo) -> Result<Arch, &'static str /* "ARM32 isn't disassembled" … */>`.
  - **Where:** `pub enum DisasmStart { Symbol(String), Address(u64) }`.
  - **Output:** `pub struct DisasmLine { pub addr: u64, pub bytes: String /* hex */, pub text: String, pub note: Option<String> /* <sym+0x10>, import name, string */ , pub target: Option<u64> }` and `pub struct Disasm { pub arch: Arch, pub start: u64, pub lines: Vec<DisasmLine>, pub cut: bool, pub notes: Vec<String> }`.
  - **Entry point:** `pub fn disassemble(bytes: &[u8], info: &ElfInfo, start: DisasmStart) -> Result<Disasm, String>`. Rules per decision 23: a range from the symbol (size 0 → to the next symbol in the same executable segment) capped at 64 KiB; an address must be in an executable `PT_LOAD`; the Thumb bit is refused; bad bytes become `.byte`; PLT names only when the layout matches; string notes only inside known runs.
  - **Glue:** `Arch` dispatches to `iced_x86::Decoder` (bitness 64 or 32, `IntelFormatter`) or `yaxpeax_arm::armv8::a64::InstDecoder` (`Display`).

- [ ] **Step 1: Failing tests:**
  - `arm64_known_bytes_disassemble` (`d503201f` → `nop`, `910003fd` → `mov x29, sp`, `94000002` → `bl` with the target);
  - `x86_64_known_bytes_disassemble` (`55` → `push rbp`, `e8 …` → `call` with the target);
  - `x86_32_and_64_disassemble`;
  - `arm32_is_refused_with_reason`; `thumb_bit_is_refused`;
  - `function_capped_at_64_kib`; `undecodable_bytes_continue`;
  - `call_into_plt_named_from_rela_plt`, `plt_layout_mismatch_gives_no_name`;
  - `target_annotated_with_nearest_symbol`, `string_load_annotated` (an `adrp`+`add` pair to a string run on arm64; a `lea rip+…` on x86_64);
  - `address_outside_exec_segment_refused`;
  - `random_bytes_never_panic` (random code bytes through all three archs; random `ElfInfo` ranges).
- [ ] **Step 2: Run** `cargo test -p aemu-apk disasm` → FAIL.
- [ ] **Step 3: Add the crates** (check that the versions are still current), implement, and run `cargo deny check` → PASS. Record the new crates (8, P-12) in the task report.
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Disassemble native functions for AArch64 and x86`.

### Task 10: Workbench sessions in the core: files, hex pages and search

**Files:** Create `crates/aemu-core/src/workbench/{mod.rs,session.rs,hex.rs}`. Modify `crates/aemu-core/src/{apkscan.rs (factor out `pull_app`),lib.rs,commands.rs,state.rs,sweep.rs (only if the prefix list needs it)}`, `crates/aemu-apk/src/apk.rs` (`Apk::copy_entry_to(name, &mut impl Write, cap) -> Result<u64, ApkError>`, streamed inflate).

**Interfaces:**
- Consumes: `report_for`'s pull path, `RemoveOnDrop`, `new_private_dir`, `free_space`, `MIN_FREE_DISK`, `open_apk`, T2 `has_dex_magic`.
- Produces:
  - **The shared pull:** `pub(crate) async fn pull_app(core, t, package) -> Result<PulledApp, UserError>` (`report_for` uses it too, unchanged).
  - **Sessions:** `pub struct WorkbenchId(pub u64)`, `pub enum WorkbenchSource { App { device: String, package: String }, File(PathBuf) }`. `pub enum WorkbenchCommand { Open { source, request }, Close(WorkbenchId), Tree { id, from: usize, n: usize, request }, HexPage { id, file: HexFile, page: u64, request }, HexOpen { id, entry: String, request }, HexSearch { id, file: HexFile, needle: HexNeedle, from: u64, request }, CancelSearch(WorkbenchId) }`, with `pub enum HexFile { Apk(String /* apk name */), Entry(String) }` and `pub enum HexNeedle { Bytes(Vec<Option<u8>>), Utf8(String), Utf16le(String) }`. They are answered by `Event::Workbench { id, request, update: WorkbenchUpdate }`.
  - **Updates:** `pub enum WorkbenchUpdate { Opened { title: String, apks: Vec<String>, entries: usize, dex_magic: Vec<String> }, Tree(Vec<TreeRow>), Page { file, page, bytes: Vec<u8>, total: u64 }, EntryReady { file: HexFile, size: u64 }, Progress(String), SearchHits { hits: Vec<u64>, done: bool, more: bool }, Failed(UserError) }`, with `pub struct TreeRow { pub apk: String, pub name: String, pub size: u64, pub compressed: u64, pub dex: bool, pub odd: bool }`.
  - **Constants:** `MAX_WORKBENCHES` = 4, `HEX_PAGE` = 64 KiB, `MAX_HEX_ENTRY` = 1 GiB, `MAX_HEX_HITS` = 10 000, `HEX_SEARCH_LIMIT` = 30 s.
  - **Rules** (decisions 16 and 18): the session folder `<data>/tmp/apk-<hex>/` holds `apk/<n>.apk` and `entries/e-<index>.bin`; it is removed on Close, at quit and by the sweep. An entry is inflated once (free space checked before and every 64 MiB). Pages come from the file at `page × HEX_PAGE`. The search streams 1 MiB chunks with `needle.len() − 1` overlap.

- [ ] **Step 1: Failing tests** (fake adb, temp data folder):
  - session lifecycle: `open_pulls_once_and_lists_entries`, `file_source_is_copied_not_read_in_place`, `fifth_workbench_refused`, `close_removes_folder`, `quit_removes_all_folders`, `sweep_removes_stale_session_folders`;
  - paging: `tree_pages_of_50000_entries`, `apk_raw_page_reads_64_kib`, `last_page_short`;
  - entries: `entry_inflated_once_then_paged`, `low_disk_refuses_inflate`, `entry_over_1_gib_refused`, `bomb_entry_stops_at_cap`;
  - search: `byte_search_with_wildcards`, `utf8_and_utf16le_search`, `search_across_chunk_boundary`, `search_streams_in_chunks_without_loading_file` (a memory cap check through a counting reader), `search_hits_capped_and_cancellable`;
  - `dex_magic_entry_in_assets_is_badged_and_opens`.
- [ ] **Step 2: Run** `cargo test -p aemu-core workbench` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review` (file handling, extraction, caps).
- [ ] **Step 5: Commit** `Open APKs in workbench sessions with paged hex and search`.

### Task 11: Workbench code, strings, xrefs and native requests in the core

**Files:** Create `crates/aemu-core/src/workbench/{code.rs,search.rs,native.rs}`. Modify `workbench/mod.rs`, `crates/aemu-core/src/lib.rs` (re-exports).

**Interfaces:**
- Consumes: T2–T9 (`parse_dex`, `class_smali`, `method_smali`, `class_javalike`, `method_javalike`, `build_xrefs`, `XrefIndex::query`, `build_code_index`, `string_resources`, `named_values`, `native_libs`, `native_strings`, `disassemble`, `render_xml`), `secrets::scan`, `regex`.
- Produces:
  - **More `WorkbenchCommand` variants:** `Manifest { id, request }`, `Resources { id, from, n, request }`, `Packages { id, request }` (the package tree with class counts), `Classes { id, package: String, from, n, request }`, `ClassView { id, class: String, view: CodeView, methods: Range<usize>, request }`, `MethodView { id, method: String /* key */, view: CodeView, request }`, `Search { id, search: CodeSearch, request }`, `Xrefs { id, target: XrefTarget, request }`, `NativeLibs { id, request }`, `NativeView { id, lib: String, view: NativeViewKind, from, n, request }`, `Disassemble { id, lib: String, start: DisasmStart, request }`, `Summary { id, request }`.
  - **Views:** `pub enum CodeView { Smali, JavaLike, Hex }` (Hex answers the code item's file and offset for the hex view) and `pub enum NativeViewKind { Sections, Symbols, Imports, Exports, Strings }`.
  - **Matching updates:** `Manifest(String, bool)`, `Resources(Vec<…>)`, `Packages(Vec<(String, u32)>)`, `Classes(Vec<ClassRow>)`, `Code(SmaliText)`, `CodeAt { file: HexFile, offset: u64, len: u64 }`, `SearchResults(CodeResults)`, `Xrefs { sites, more, partial: Vec<String> }`, `Native(Vec<NativeLibRow>)`, `NativeRows(…)`, `Disasm(Disasm)`, `Summary(WorkbenchSummary { dex_files, classes, methods, libs, jni_exports, likely_secrets })`.
  - **Search types** as in decision 14: `CodeSearch`, `CodeQuery { Text { text, case_sensitive }, Regex(String), Secrets }`, `CodeHit`, `CodeResults`, `MAX_CODE_HITS` = 2 000.
  - **Caches:** per session, DEX models with `MAX_RESIDENT_DEX` = 256 MiB (least recently used out, re-read); the code index, built once and including native strings; the xref index, built on the first xref request with a `Progress` update.
  - **Limits:** each request on `spawn_blocking` with 30 s (index and xref builds 120 s); one heavy build at a time per session (`Busy` → "Still building; try again in a moment").

- [ ] **Step 1: Failing tests** (a test APK from the T2/T8 writers):
  - code views: `packages_and_classes_paged`, `class_smali_pages_methods`, `method_javalike_has_header`, `code_hex_view_points_at_code_item`;
  - search: `search_kinds_and_modes`, `bad_regex_message`, `pattern_over_1_kib_refused`, `secrets_query_keeps_only_matches`, `hits_cap_with_more`, `snippet_and_secret_ranges`;
  - xrefs: `xrefs_built_once_with_progress`, `xref_partial_notes_forwarded`;
  - native: `native_views_paged`, `disassemble_by_symbol_and_address`;
  - `resident_dex_bytes_capped_and_reloaded`, `summary_counts`, `busy_build_answers_busy`, `nothing_logged_from_results` (capture `tracing` during a search over a string holding a fake AWS key).
- [ ] **Step 2: Run** `cargo test -p aemu-core workbench` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS.
- [ ] **Step 5: Commit** `Serve smali, Java-like, strings, xrefs and native views to the workbench`.

### Task 12: The exported component launcher in the core

**Files:** Create `crates/aemu-core/src/launcher.rs`. Modify `crates/aemu-core/src/{lib.rs,tools/mod.rs}`, `crates/aemu-adb/src/lib.rs` (a public quoting helper for the preview, if needed).

**Interfaces:**
- Consumes: T1 `IntentFilterInfo`, `link_examples`; `report_for` (cached), `target`, `DeviceKind`.
- Produces:
  - **Spec types:** `pub enum LaunchAction { StartActivity, OpenLink, SendBroadcast, StartService, QueryProvider }`, `pub enum ExtraType { String, Int, Bool, Uri }`, `pub struct Extra { key, kind, value }`, `pub struct ProviderQuery { authority, path, projection, selection, sort }`, `pub struct LaunchSpec { package, component, action, intent_action, categories, data, extras, provider: Option<ProviderQuery> }`.
  - **Errors:** `pub enum LaunchError { Field { field, why }, NotExported, WrongKind, UnknownAuthority }` with `text()`.
  - **Functions:** `pub fn launch_argv(spec, report, as_shell_user: bool) -> Result<Vec<String>, LaunchError>` and `pub fn preview_line(argv) -> String`.
  - **Constants:** `LAUNCH_TIMEOUT` = 20 s, `MAX_LAUNCH_OUTPUT` = 256 KiB, `NOTE_SHELL_USER`, `NOTE_SENT_AS_TYPED`.
  - **Command:** `ToolCommand::Launch { device, spec, request }` → `ToolUpdate::LaunchResult { request, line, output, exit: Option<i32>, cut: bool }`.

  Rules per decisions 10–12.

- [ ] **Step 1: Failing tests:** `activity_start_has_explicit_component`, `open_link_is_view_browsable_restricted_to_package`, `broadcast_is_explicit_with_string_extras`, `service_start_uses_startservice`, `provider_query_passes_projection_selection_sort_as_one_argument_each`, `extra_types_map_to_es_ei_ez_eu`, `int_extra_must_parse`, `bool_extra_must_be_true_or_false`, `quotes_survive_as_one_argument`, `newline_in_any_field_is_refused`, `dash_value_stays_a_value`, `component_not_in_report_is_refused`, `unexported_component_is_refused`, `kind_mismatch_is_refused`, `authority_not_of_provider_is_refused`, `seventeen_extras_refused`, `research_runs_as_shell_user`, `play_store_runs_without_su`, `su_failure_is_refused_not_rooted`, `output_capped_and_sanitized`, `timeout_reports_and_kills`, `random_fields_never_panic`.
- [ ] **Step 2: Run** `cargo test -p aemu-core launcher` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Launch an app's exported components from its manifest`.

### Task 13: Bypass presets: scripts and runs

**Files:** Create `crates/aemu-frida/js/bypass/{root.js,screenshots.js}`. Modify `crates/aemu-frida/src/{bundle.rs,bundle_tests.rs,output.rs,output_tests.rs,lib.rs}`, `crates/aemu-core/src/frida/{mod.rs,runs.rs}`, `crates/aemu-core/src/{tlsreject.rs,workspace/model.rs (decision 9),lib.rs}`, `crates/aemu-app/src/panels/{frida.rs,tlsreject.rs}` (compile with the new `RunKind`; no new UI).

**Interfaces:**
- Consumes: `pack_sources`, `ALIASES`, `common.js`; `reserve`, `spawn_reserved`, `check_installed`.
- Produces:
  - **aemu-frida:**
    - `pub enum BypassPart { Unpin, Root, Screenshots }` (serde lowercase; `ALL`, `label()`, `id()`);
    - `pub fn bypass_bundle(parts: &[BypassPart]) -> String` (`unpin_bundle()` = `bypass_bundle(&[Unpin])`);
    - `ScriptEvent::HooksReady { part, hooked, missing }` replacing `UnpinReady`.
  - **aemu-core:**
    - `RunKind::{Bypass(Vec<BypassPart>), Trace(Vec<Preset>), Script { name: String, also: Vec<BypassPart> }}` with `unpins()` and `parts()`;
    - `FridaCommand::Bypass { device, package, parts }`, with `FridaCommand::Unpin` kept as "add Unpin";
    - `pub(crate) async fn bypass(core, device, package, parts) -> Result<RunId, UserError>` (union restart; refused while a Script run of the app is active);
    - `RunUpdate::Hooks { part, hooked, missing }`;
    - `RunView.ready_parts`;
    - `unpin_started` uses `unpins()`.

  The JS follows decision 7 exactly.

- [ ] **Step 1: Failing tests:**
  - aemu-frida: `bypass_bundle_holds_only_chosen_parts`, `bypass_bundle_imports_resolve`, `unpin_bundle_unchanged_in_behaviour`, `root_hooks_every_rootbeer_check_named_in_decision_7`, `root_uses_no_removed_frida_16_api`, `screenshots_clears_0x2000_in_set_flags_add_flags_and_attributes`, `parses_root_and_screenshots_reports`, `report_lists_missing_rootbeer`, `no_script_uses_register_class_or_eval`;
  - aemu-core: `bypass_root_force_stops_then_spawns`, `root_after_unpin_restarts_with_both`, `bypass_refused_while_script_runs`, `bypass_replaces_a_trace_run_as_unpin_did`, `play_store_bypass_is_refused_with_reason`, `hooks_reports_merge_per_part`, `tls_outcome_still_tracks_unpin_in_union`, `workspace_update_keeps_only_unpin_from_bypass_runs`.
- [ ] **Step 2: Run** `cargo test -p aemu-frida` and `cargo test -p aemu-core frida tlsreject workspace` → FAIL.
- [ ] **Step 3: Write the JS and implement**; the app's `kind_text` reads "Bypass: Unpin, Root detection".
- [ ] **Step 4: Run** all checks → PASS. Run `/security-review` (the JS and what it sends).
- [ ] **Step 5: Commit** `Add root-detection and screenshot bypass presets, combined in one run`.

### Task 14: Custom script packing, output parsing and templates

**Files:** Create `crates/aemu-frida/js/custom/runner.js`, `crates/aemu-frida/src/script.rs`. Modify `crates/aemu-frida/src/{bundle.rs,bundle_tests.rs,output.rs,output_tests.rs,lib.rs}`, `crates/aemu-core/src/lib.rs` (re-export the templates).

**Interfaces:**
- Consumes: T13 `BypassPart`, the bypass modules; `pack_sources`, `ALIASES`.
- Produces:
  - **Constants:** `MAX_SCRIPT_BYTES` = 256 KiB, `MAX_BUNDLE_BYTES` = 1 MiB, `MAX_SCRIPT_NAME` = 48.
  - **Names:** `pub fn valid_script_name(name) -> bool`.
  - **Packing:** `pub enum ScriptError { Empty, TooLarge, BadName, BundleTooLarge }` and `pub fn script_bundle(name, source, also) -> Result<String, ScriptError>` (decision 3).
  - **Output:** `pub enum OutputKind { Console, Send, Error }`, `pub enum ScriptLine { Output { kind, text }, Ready, Dropped(u64), Hooks { part, hooked, missing }, Hit { what, host } }` and `pub fn parse_script_line(line) -> ScriptLine` (decision 5).
  - **Templates:** `pub const EMPTY_TEMPLATE: &str`, `pub fn java_hook_template(class: &str, method: &str, params: Option<&[String]>) -> String` and `pub fn native_hook_template(lib: &str, symbol: &str) -> String` (decision 2; inputs as JSON literals).

- [ ] **Step 1: Check P-3 at the pinned tag:** read the frida-gum `bindings/gumjs/gumquickcore.c` that `FRIDA_VERSION` ships and confirm `Script.evaluate`. If it is missing, use the module fallback and say so in the report.
- [ ] **Step 2: Failing tests:** `bundle_carries_source_as_json_literal`, `bundle_with_also_parts_imports_them_before_runner`, `empty_and_oversize_sources_refused`, `bundle_over_1_mib_refused`, `names_valid_and_invalid`, `runner_sets_java_global_and_sends_ready_after_evaluate`, `runner_rate_caps_console_and_send`, `console_line_is_output`, `send_object_payload_is_compact_json_output`, `send_string_payload_is_text`, `forged_trace_in_script_run_is_output`, `ready_and_dropped_are_events`, `error_has_description_and_first_stack_line`, `long_line_is_cut`, `java_template_uses_exact_overload_when_params_known`, `templates_escape_their_inputs`, `native_template_uses_frida_17_api`, `random_lines_never_panic`.
- [ ] **Step 3: Run** `cargo test -p aemu-frida script bundle output` → FAIL.
- [ ] **Step 4: Implement.** `runner.js` is the only file allowed `Script.evaluate`. Run all checks → PASS. Run `/security-review`.
- [ ] **Step 5: Commit** `Pack custom Frida scripts with the Java bridge and parse their output`.

### Task 15: The script store and Script runs in the core

**Files:** Create `crates/aemu-core/src/scripts.rs`. Modify `crates/aemu-platform/src/paths.rs` (`AppPaths::scripts`, 0700 in `ensure_dirs`), `crates/aemu-core/src/frida/{mod.rs,runs.rs}`, `crates/aemu-core/src/{lib.rs,commands.rs}`.

**Interfaces:**
- Consumes: T14 `script_bundle`, `parse_script_line`, `valid_script_name`, `MAX_SCRIPT_BYTES`; T13 `RunKind::Script`, `reserve`, `spawn_reserved`, `app_pid`; `ensure_private_dir`, `create_private_file`, `aws_lc_rs::digest`.
- Produces:
  - **Constants:** `MAX_SCRIPTS` = 200, `MAX_OUTPUT_LINES` = 2 000.
  - **The store:** `pub struct ScriptInfo { name, bytes, modified, sha256 }` and `pub enum ScriptCommand { List, Load(String), Save { name, text }, Create { hint, text }, Rename { from, to }, Delete(String), Import(PathBuf), Reveal(String) }`, answered by `Event::Scripts(Vec<ScriptInfo>)`, `Event::ScriptText { name, text, sha256 }` and `Event::ScriptCreated(String)`.
  - **Runs:** `FridaCommand::RunScript { device, package, script, sha256, spawn, also }`.
  - **Output:** `pub struct OutputLine { at_ms, kind, text }`, `RunUpdate::Output(Vec<OutputLine>)` (batched at most 500 per 100 ms), `RunView.output_lines`, `CoreHandle::run_output(device, run) -> Vec<OutputLine>`.
  - **End text:** `SCRIPT_FAILED` = "The script failed".

  Rules per decisions 1 and 4–6.

- [ ] **Step 1: Failing tests:**
  - store: `save_list_load_roundtrip_owner_only`, `save_is_atomic`, `name_rules_refuse_traversal_and_reserved`, `create_picks_a_free_name`, `two_hundred_and_first_script_refused`, `import_copies_and_never_runs_from_source_path`, `import_refuses_link_fifo_oversize_and_non_utf8`, `delete_and_rename`;
  - runs: `run_script_pushes_bundle_and_spawns`, `attach_needs_running_app`, `changed_after_consent_is_refused`, `missing_script_is_refused`, `script_run_counts_against_four`, `second_run_for_app_refused`, `top_level_error_ends_run_as_script_failed`, `stop_works_before_ready`, `output_kept_last_2000_and_batched`, `host_rate_cap_applies_to_script_output`, `play_store_script_is_refused_with_reason`, `output_never_logged`, `window_close_and_device_stop_end_script_runs`.
- [ ] **Step 2: Run** `cargo test -p aemu-core scripts frida::runs` and `cargo test -p aemu-platform paths` → FAIL.
- [ ] **Step 3: Implement**, run all checks → PASS. Run `/security-review`.
- [ ] **Step 4: Commit** `Keep custom scripts and run them in apps after consent`.

### Task 16: The hex view widget

**Files:** Create `crates/aemu-app/src/widgets/hexview.rs` (or `panels/hexview.rs` if there is no `widgets/`). Modify the module list.

**Interfaces:**
- Consumes: T10 `HexFile`, `HexNeedle`, `WorkbenchCommand::{HexPage, HexSearch, CancelSearch}`, `WorkbenchUpdate::{Page, SearchHits}`.
- Produces: `pub struct HexView { file: HexFile, total: u64, pages: PageCache /* ≤ 16 pages, LRU */, cursor: u64, selection: Option<Range<u64>>, goto_text: String, search: SearchState }`; `pub fn show(&mut self, ui, id, out) -> Option<HexAction>` with `pub enum HexAction { Selected(Range<u64>) }`; `pub fn jump_to(&mut self, offset: u64, len: u64)` (used by `CodeAt`); `pub fn parse_goto(text: &str, total: u64) -> Result<u64, &'static str>`; `pub fn parse_needle(text: &str, mode: NeedleMode) -> Result<HexNeedle, &'static str>`.
  - **Layout:** rows of 16 bytes (offset `0x00000000`, hex in two groups of 8, ASCII) drawn with `ScrollArea::show_rows`; only visible rows request pages; a missing page shows `··` until it arrives.
  - **Toolbar:** Go to, Find (Hex/Text/UTF-16 switch), Next/Previous, the hit count, Copy selection as hex or text (a 1 MiB cap).
  - **Keys:** arrow keys, Page Up/Down, Home/End.

- [ ] **Step 1: Failing tests** (egui harness): `only_visible_pages_requested`, `hex_view_keeps_at_most_16_pages`, `goto_hex_and_decimal_and_clamp`, `needle_parse_with_wildcards_and_errors`, `ascii_column_dots_non_printable`, `search_next_jumps_to_hit`, `copy_selection_capped`, `jump_to_selects_range`.
- [ ] **Step 2: Run** `cargo test -p aemu-app hexview` → FAIL.
- [ ] **Step 3: Implement**, run all checks → PASS.
- [ ] **Step 4: Commit** `Add a paged hex view`.

### Task 17: The workbench window, navigation, files, manifest, resources and strings

**Files:** Create `crates/aemu-app/src/workbench/{mod.rs,nav.rs,files.rs,strings.rs}`. Modify `crates/aemu-app/src/{app.rs (windows, Close on window close and quit),pickers.rs}`, `README.md`, `CHANGELOG.md`.

**Interfaces:**
- Consumes: T10 and T11 commands and updates; T16 `HexView`; `clean`.
- Produces:
  - **Window and opening:** `pub struct WorkbenchWindow { id: WorkbenchId, source: WorkbenchSource, device: Option<String>, tab: WbTab, nav: Nav, … }`, opened by `pub fn open_workbench(app, source)`.
  - **Tabs:** `pub enum WbTab { Hex, Manifest, Resources, Code, Strings, Xrefs, Native }`.
  - **Navigation:** `pub struct Nav { back: Vec<Place>, forward: Vec<Place> /* ≤ 100 */ }` with `go`, `back`, `forward` and `breadcrumb() -> Vec<(String, Place)>`. `pub enum Place { Entry(String), Hex(HexFile, u64), Manifest, Resources, Package(String), Class(String), Method(String, CodeView), Strings(String /* query */), Xrefs(XrefTarget), Lib(String, NativeViewKind), Disasm(String, DisasmStart) }`.
  - **Layout** per decision 25: the left file tree (virtualised from `Tree` pages, DEX badge); the breadcrumb and back/forward (Cmd/Ctrl+[ and ]); the tabs. Manifest is text with find; Resources is a paged table; Strings is search with check boxes, modes, "Find likely secrets", hits with match and secret ranges drawn without hover, "Find uses" (to Xrefs) on String hits and "Open" on Class/Method hits.
  - **Lifecycle:** closing the window sends `Close`.

- [ ] **Step 1: Failing tests:** `open_sends_open_once_and_shows_title`, `fifth_window_shows_refusal`, `tree_rows_virtualised`, `entry_click_opens_hex_and_pushes_nav`, `back_forward_and_breadcrumb`, `nav_history_capped_at_100`, `manifest_text_sanitized`, `strings_hits_draw_secret_ranges_without_hover`, `find_uses_goes_to_xrefs`, `close_window_sends_close`.
- [ ] **Step 2: Run** `cargo test -p aemu-app workbench` → FAIL.
- [ ] **Step 3: Implement.** Add the README how-to "Open an APK in the workbench" (files, hex, manifest, resources, strings) and the CHANGELOG line. Run all checks → PASS.
- [ ] **Step 4: Commit** `Add the APK analysis workbench window with files, hex, manifest, resources and strings`.

### Task 18: The workbench's DEX browser and cross-references

**Files:** Create `crates/aemu-app/src/workbench/{code.rs,xrefs.rs}`. Modify `workbench/mod.rs`, `crates/aemu-app/src/device_window.rs` (route a hook template to the Frida tab), `README.md`, `CHANGELOG.md`.

**Interfaces:**
- Consumes: T11 `Packages`, `Classes`, `ClassView`, `MethodView`, `Xrefs`, `SmaliText`, `LinkTarget`; T14 `java_hook_template`; T16 `HexView::jump_to`.
- Produces:
  - **Browser:** packages → classes (paged) → methods. A class shows its header and methods in pages of 64.
  - **A method** shows Smali | Java-like | Hex: monospace, selectable text, and `LinkTarget`s drawn as links. Clicking one navigates (class, method, label scroll); the context buttons are "Find uses" and "Copy".
  - **The method header** has "Who calls this", "Hook this" and "Copy as smali".
  - **Xrefs:** result rows (caller method, offset, kind) open the caller at that offset; a "Partial: …" note shows when the index was capped.
  - **Hooks:** `pub enum WorkbenchAction { HookTemplate { name_hint: String, text: String, abi: Option<String> } }`. The device window opens it in the Frida tab (T21). With no device attached, it is copied to the clipboard with "Template copied".

- [ ] **Step 1: Failing tests:** `package_tree_and_class_pages`, `method_views_switch_and_keep_scroll`, `link_click_navigates_and_pushes_nav`, `label_link_scrolls_within_method`, `who_calls_opens_xrefs`, `xref_row_opens_caller_at_offset`, `partial_note_shown`, `hook_method_uses_exact_overload`, `no_device_copies_template`, `smali_text_sanitized`.
- [ ] **Step 2: Run** `cargo test -p aemu-app workbench::code workbench::xrefs` → FAIL.
- [ ] **Step 3: Implement.** Add the README how-tos "Read a method as smali or Java-like" and "Find who calls a method or uses a string", and the CHANGELOG lines. Run all checks → PASS.
- [ ] **Step 4: Commit** `Browse DEX code as smali and Java-like, with cross-references`.

### Task 19: The workbench's native libraries

**Files:** Create `crates/aemu-app/src/workbench/native.rs`. Modify `workbench/mod.rs`, `README.md`, `CHANGELOG.md`.

**Interfaces:**
- Consumes: T11 `NativeLibs`, `NativeView`, `Disassemble`, `Disasm`; T14 `native_hook_template`; the device's ABI.
- Produces:
  - **Libraries:** a list of ABI (the device's first, marked "this device"), file, size, and counts or the reason.
  - **A library** has the views Sections | Symbols | Imports | Exports | Strings (paged tables with a filter) and Disassembly. `Java_*` exports are highlighted with their decoded `class.method`, and `JNI_OnLoad` is marked.
  - **Disassembly:** started from a symbol row's "Disassemble", or an address field. It shows lines of address, bytes, text and note; branch targets are links (navigate, nav pushed); "… cut at 64 KiB" when cut.
  - **"Hook this"** sits on export rows and the disassembly header. It is disabled with "This library is for <abi>; the device runs <abi>" when they differ, and with "ARM32 isn't disassembled" where it applies.

- [ ] **Step 1: Failing tests:** `device_abi_listed_first`, `jni_exports_highlighted_with_decoded_name`, `disassemble_from_symbol_and_address`, `branch_target_link_navigates`, `hook_disabled_for_other_abi_with_reason`, `hook_this_produces_native_template_action`, `arm32_shows_reason`, `tables_filter_and_page`, `values_sanitized`.
- [ ] **Step 2: Run** `cargo test -p aemu-app workbench::native` → FAIL.
- [ ] **Step 3: Implement.** Add the README how-to "Inspect and disassemble a native library" and the CHANGELOG line. Run all checks → PASS.
- [ ] **Step 4: Commit** `Show native sections, symbols, strings and disassembly in the workbench`.

### Task 20: Launcher forms and the workbench summary in the App report

**Files:** Create `crates/aemu-app/src/panels/launcher.rs`. Modify `crates/aemu-app/src/panels/{app_report.rs,apps.rs,mod.rs}`, `README.md`, `CHANGELOG.md`.

**Interfaces:**
- Consumes: T12 launcher types and commands; T1 `Component.filters`, `link_examples`; T11 `Summary`; T17 `open_workbench`.
- Produces:
  - **Launcher:** `pub struct LauncherForm`; `pub fn action_buttons(c: &ExportedComponent) -> Vec<(LaunchAction, &'static str)>`; `pub fn show_launcher(ui, form, report, device: Option<&str>, out)`. The form follows decisions 10–12, with Extras and "Projection, selection, sort" collapsed, the preview, `NOTE_SHELL_USER` and the output.
  - **Workbench section:** collapsed, with the counts from `Summary` (asked on first open) and "Open in workbench".
  - **"Analyze an APK file…"** windows get "Open in workbench"; their launcher is disabled with "Install the app on a device to launch its components".

- [ ] **Step 1: Failing tests:** `each_kind_gets_its_button`, `open_link_only_for_browsable_view`, `form_prefills_first_link_example`, `preview_updates_as_fields_change`, `field_error_disables_run_and_names_field`, `run_sends_launch_command_once`, `provider_fields_marked_sent_as_typed`, `output_is_sanitized`, `file_window_disables_launcher_with_reason`, `workbench_section_asks_summary_once_and_opens_window`.
- [ ] **Step 2: Run** `cargo test -p aemu-app launcher app_report` → FAIL.
- [ ] **Step 3: Implement.** Add the README how-to "Launch an exported component" and the CHANGELOG line. Run all checks → PASS.
- [ ] **Step 4: Commit** `Add launcher forms and the workbench summary to the App report`.

### Task 21: Bypass buttons, Scripts and run output in the Frida tab

**Files:** Create `crates/aemu-app/src/panels/scripts.rs`. Modify `crates/aemu-app/src/panels/{frida.rs,traces.rs,mod.rs}`, `crates/aemu-app/src/{device_window.rs,dialogs.rs,pickers.rs,ui_state.rs (the selected script name only)}`, `README.md`, `CHANGELOG.md`.

**Interfaces:**
- Consumes: T13 `FridaCommand::Bypass`, `RunKind`, `RunUpdate::Hooks`; T15 `ScriptCommand`, `Event::{Scripts, ScriptText, ScriptCreated}`, `FridaCommand::RunScript`, `RunUpdate::Output`, `run_output`; T14 the templates; T18/T19 `WorkbenchAction::HookTemplate`.
- Produces:
  - **The pane:** `pub struct ScriptsPane { list, open: Option<OpenScript>, spawn, also, consent }` with `open_template(name_hint, text)` (also switches the device window to the Frida tab) and `pub fn consent_text(script, package) -> String`.
  - **The tab** per decision 25:
    - the bypass buttons with their disabled reasons;
    - Scripts: list, editor (monospace, `char_limit` 256 KiB, the help line of decision 3), Save, Run (save, then consent, then `RunScript`), Spawn/Attach, collapsed Run options;
    - run rows with parts or script name and Output (filter, Copy all, Save as text…);
    - a selected Script run's output in the trace view area.

- [ ] **Step 1: Failing tests:** `bypass_buttons_send_bypass_with_their_part`, `bypass_buttons_disabled_on_play_store_with_reason`, `bypass_disabled_while_script_runs_with_reason`, `run_saves_then_asks_consent_naming_app_and_root`, `cancel_consent_sends_nothing`, `consent_carries_saved_sha256`, `hook_template_opens_unsaved_script_in_frida_tab`, `editor_caps_at_256_kib`, `output_rows_sanitized_and_filterable`, `save_output_uses_picker`, `script_run_row_shows_name_and_parts`, `script_text_never_in_ui_state`.
- [ ] **Step 2: Run** `cargo test -p aemu-app frida scripts` → FAIL.
- [ ] **Step 3: Implement.** Add the README how-tos "Bypass root detection", "Allow screenshots" and "Write and run your own Frida script", and the CHANGELOG lines. Run all checks → PASS.
- [ ] **Step 4: Commit** `Add bypass presets, custom scripts and their output to the Frida tab`.

### Task 22: Release 1.4.0

**Files:** Modify `VERSION`, `Cargo.toml` (`[workspace.package] version`), `crates/aemu-app/Cargo.toml` (`[package.metadata.packager] version`), `CHANGELOG.md`, `README.md`, `CLAUDE.md`, `SECURITY.md`, `docs/third-party-crates.txt` (regenerated with its header command: it must now list `iced-x86`, `yaxpeax-arm`, `yaxpeax-arch`, `bitvec`, `funty`, `radium`, `tap` and `wyz`), `.claude-standards` (only if the licence decision belongs there), `.gitignore` (only if something new appeared), this plan (check boxes only).

- [ ] **Step 1:** Set `VERSION` and both Cargo versions to `1.4.0`; the `aemu_platform` app-version test passes.
- [ ] **Step 2:** CHANGELOG: Unreleased → `## 1.4.0 (<date>), milestone M6: app-testing toolkit and APK workbench`, with a summary paragraph; session and workspace formats are unchanged. README:
  - the version, "What's new", and the M6 row in Planned features marked done;
  - configuration rows (the scripts folder and every cap in decisions 1, 5, 13–19 and 22–23);
  - the how-tos from T17–T21 in order;
  - the **"Allsafe walkthrough"** (the APK from the releases page, downloaded by you; one short how-to per challenge as in the live checks);
  - screenshots in the grid (workbench Code smali/Java-like, Xrefs, Native disassembly, hex view, launcher form, Scripts with output, a bypass run) if the live run has happened; otherwise say so in the report;
  - Known limits: the Java-like view isn't compilable and falls back to smali; annotations aren't shown; ARM32 isn't disassembled; encrypted DEX payloads show only in hex; packed libraries are read through `PT_DYNAMIC` only; script output isn't saved; `registerClass` is unsupported; strict mode; smali patching and PoC apps are out of scope; Windows is untested.
- [ ] **Step 3:** SECURITY.md threat model additions:
  - DEX, instructions, ELF and resource-name parsing as hostile input (caps, fuzz tests);
  - disassembly crates (pure Rust, decoding only);
  - workbench sessions (private temp folders removed with the window, extraction caps, free space);
  - the launcher;
  - custom scripts (root inside the app, consent bound to the SHA-256, owner-only store, never fetched, JSON-literal packing, output never logged or saved);
  - the bypass presets.
- [ ] **Step 4:** CLAUDE.md:
  - the status (M6 on `m6-app-testing-toolkit`, 1.4.0, live run pending);
  - layout lines for `aemu-apk` `dex/` (`model`, `insn`, `opcodes`, `smali`, `javalike`, `cfg`, `xref`), `codeindex`, `elf`, `native` and `disasm`; `aemu-frida` `script.rs`, `js/bypass/` and `js/custom/`; `aemu-core` `workbench/`, `launcher` and `scripts`; `AppPaths::scripts`; and the app's `workbench/`, the hex view, `panels/launcher.rs` and `panels/scripts.rs`;
  - decisions not to reopen: no Java and no jadx (our own smali and Java-like printers, the Java-like view never claimed compilable); xrefs from our decoder with caps; the hex view paged from a session copy; workbench folders that go with the window; ELF with a `PT_DYNAMIC` fallback; `iced-x86` and `yaxpeax-arm` as the only disassemblers, plus the 0BSD allowance; the script, preset and launcher decisions (1–12);
  - the release blocker: the notices now also cover the 8 new crates (MIT, 0BSD);
  - the milestone list gains "M6 app-testing toolkit and APK workbench (1.4)".
- [ ] **Step 5:** Full check: `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && cargo deny check`. Run `/code-review high` on the whole branch and `/security-review`, and act on the findings with `superpowers:receiving-code-review`. Do not push. Commit `Release 1.4.0: app-testing toolkit and APK workbench`.

---

## Live checks the owner must do (macOS, Research device, after Task 21)

Get the Allsafe APK yourself from the project's GitHub releases page and install it with Apps → Install APK on an arm64 Research device (API 35 or 36) with Frida installed and the proxy on. The README numbering is used (A-1); 4 (a PoC app) has no check. Record each result.

1. **Insecure Logging:** Logcat `tag:ALLSAFE` shows "User entered secret: …".
2. **Hardcoded Credentials:** in Workbench → Strings, search `password` (Strings and Resources). Expect the SOAP body with `superadmin`/`supersecurepassword` and `@string/dev_env`. Then "Find uses" on the SOAP string opens `HardcodedCredentials`' method at the `const-string`. Note how long the first index took.
3. **Root Detection:** "Bypass root detection", then Check: "Congrats, root is not detected!". The hooked list names `RootBeer.isRooted` and `RootBeerNative.checkForRoot`.
5. **Secure Flag Bypass:** `screencap` before is black (and note our window, P-9). After "Allow screenshots", the text shows.
6. **Certificate Pinning:** Unpin (M4) → Works now.
7. **Insecure Broadcast Receiver:** `NoteReceiver` → Send… with the action and the three string extras: the notification appears, and Logcat shows the URL with `auth_token`.
8. **Deep Link:** Resources → `@string/key`, then `DeepLinkTask` → Open link… `allsafe://infosecadventures/congrats?key=<value>` → "Good job, you did it!".
9. **SQL Injection:** `' OR 1=1 --` typed into Allsafe.
10. **Vulnerable WebView:** `<script>alert(1)</script>` and `file:///etc/hosts` typed into Allsafe (optionally the WebView trace).
11. **Smali Patching (out of scope; recorded):** read `SmaliPatch` in the workbench (smali and Java-like show the `equals(Firewall.ACTIVE)` test), then try a custom script hooking `java.lang.Enum.equals` for `…SmaliPatch$Firewall`, and record the result.
12. **Native Library:**
    1. Workbench → Native → `arm64-v8a/libnative_library.so`. Its Strings show `8>;.98.(9.?`.
    2. Disassemble `Java_…_checkPassword`: the `bl` to `checkPass`/`hardcoreEncryption` is annotated.
    3. "Hook this", uncomment `retval.replace(1)`, Save, Run (Spawn), and confirm the consent.
    4. Any password gives "That's it! Excellent work!".
13. **Insecure Providers (in-app 17):** `DataProvider` → Query… path `note` returns four rows. Then a selection `1=1) UNION SELECT 1,sqlite_version(),3 --`; record the result.
14. **Workbench views:** compare three Allsafe methods' smali with the GitHub source: `RootDetection` lambda, `NoteReceiver.onReceive`, `PinBypass.checkPin`. Then check the Java-like view of `PinBypass.checkPin` (a simple `return …equals(…)`) and of a method with a `switch` (smali comments).
15. **Hex:** open `classes.dex` in Hex: go to `0x38`, read `string_ids_size`, and search the text `superadmin`.
16. **Other ABIs:** open `x86_64/libnative_library.so` and disassemble the same export. "Hook this" is disabled with the ABI reason, and `armeabi-v7a` says "ARM32 isn't disassembled".
17. **A large APK:** open Chrome (over 100 MB with splits) in the workbench. Time the tree, the first hex page, the index and the xref build; check Activity Monitor memory stays under about 1 GB; close the window and `<data>/tmp/apk-*` is gone.
18. **Limits and exits:** a `while(true){}` script stays Starting and Stop ends it. Output floods show a dropped count. An edit after consent is refused. Closing the window with runs active leaves `ps -A | grep aemu-f` empty.
19. **Play Store device:** bypass and script Run are disabled with the reason; the launcher and the workbench work.
20. **Shell user:** on Research, the launcher preview starts `su 2000`, and an unexported activity is never offered.

## Self-review notes

- **Owner's scope coverage:**
  - Scripts → decisions 1–6, T14, T15, T21. Presets → 7–8, T13, T21. Launcher → 10–12, T1, T12, T20.
  - Code search → 14–15, T4, T11, T17.
  - Decompiler (smali + Java-like, no Java) → 19–21, T3, T6, T7, T18.
  - Hex view (offset/hex/ASCII, virtualised, go-to, byte/text search) → 18, T10, T16.
  - Manifest and resources → T4, T11, T17.
  - DEX browser → T2, T11, T18. Strings → T4, T11, T17. Xrefs (callers and string users) → 17, T5, T18.
  - Native (sections, symbols, imports, exports, strings, ARM64/x86_64 disassembly) → 22–24, T8, T9, T19.
  - Placement (window from the App report and "Analyze an APK file…") → 25, T17, T20.
  - Navigation (back/forward, breadcrumb, "Hook this") → T17–T19.
  - Pulled copy in `<data>/tmp/apk-<hex>/` with the window → 16, T10.
  - Order after M5 and Highlights → Starting state.
  - Caps (instructions per method, methods per request, xref size, paged hex) → 17–19, T3, T5, T6, T10.
  - Crates (evaluated, licences, notices) → P-12, 24, T9, T22.
- **Type consistency:**
  - T2 `Dex`, `CodeItem`, `ClassDef`, `EncodedValue` → T3–T7, T11;
  - T3 `Insn`, `Decoded`, `Payload`, `OPCODES` → T5–T7;
  - T4 `CodeIndex`, `CodeKind`, `ResString` → T11;
  - T5 `XrefIndex`, `XrefTarget`, `XrefSite` → T11, T18;
  - T6 `SmaliText`, `LinkTarget` → T7, T11, T18;
  - T8 `ElfInfo`, `Symbol`, `NativeLib`, `JniName` → T9, T11, T19;
  - T9 `Disasm`, `DisasmStart`, `Arch` → T11, T19;
  - T10 `WorkbenchId`, `WorkbenchSource`, `WorkbenchCommand`, `WorkbenchUpdate`, `HexFile`, `HexNeedle` → T11, T16–T20;
  - T11 `CodeView`, `NativeViewKind`, `CodeSearch`, `CodeResults`, `WorkbenchSummary` → T17–T20;
  - T12 `LaunchSpec`… → T20;
  - T13 `BypassPart`, `RunKind`, `FridaCommand::Bypass` → T14, T15, T21;
  - T14 `script_bundle`, `ScriptLine`, the templates → T15, T18, T19, T21;
  - T15 `ScriptCommand`, `RunScript`, `OutputLine` → T21;
  - T17 `Nav`, `Place`, `open_workbench` → T18–T20;
  - T18 `WorkbenchAction` → T19, T21.
- **Known soft spots:**
  - The golden smali files are hand-written from the grammar, not produced by baksmali (no Java). The reviewer checks them against baksmali's formatter source, and live check 14 compares with the app's source.
  - The PLT layout assumptions (decision 23 names when no name is given).
  - The `yaxpeax-arm` API at execution (`armv8::a64::InstDecoder`, `Display`); check docs.rs.
  - `Script.evaluate` at the pinned tag (T14).
  - `su 2000` on each Research image (live check 20).
  - Memory for very large apps (decision 16; live check 17).
  - Whether `Enum.equals` hooks survive ART inlining (live check 11).
