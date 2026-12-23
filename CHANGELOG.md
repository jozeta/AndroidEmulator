# Changelog

All notable changes to AndroidEmulator are listed here, newest first.

## Unreleased

## 1.5.0 (2026-12-23), milestone M7: research toolkit

Twenty-one features for app-security work, built on the parts the app already has: a **Device**
tab that simulates location (points and GPX or KML routes), calls, SMS, the fingerprint sensor,
battery, sensors, posture and network conditions, with Doze and App Standby; runtime inspection on
Research devices (live classes with watched calls, memory search, the Android Keystore, loaded-DEX
dumps into the workbench and a JNI registrations preset); more bypasses (Frida and emulator
detection, Flutter's TLS check) and a per-app redirect that sends an app's web traffic through the
proxy even when it ignores the proxy setting; a method caller, content provider probes, an
exported activity sweep and a deep-link catalogue; framework detection; MASVS tags with "Not an
issue" and an assessment report; lab mode for CTF-style exercises; renames, comments and bookmarks
in the workbench; a UI hierarchy view of any app's screen; smali patching with our own assembler,
DEX writer and APK v2/v3 signer; and a read-only **AI connection** (MCP on `127.0.0.1`, off at
every start). No new third-party crate: the crate list is still 593, and the new `aemu-mcp` crate
is our own. Formats: `.aemutraffic` stays format 3 (1.4.0 opens a 1.5.0 session and leaves out
only traces that include JNI registrations) and `.aemuworkspace` stays format 1, with new optional
entries `assessment.json`, `lab.json` and `annotations/` that 1.4.0 skips. The live run on macOS
is still to be done, so the README has no screenshots of the new views yet; Windows is untested.

- **The app has its own icon** (an "A" on a blue tile) on every window, in the Dock and in the
  macOS download, which is signed with a Developer ID and notarized by Apple.
- **AI connection: a read-only MCP server for an assistant on this computer.** Settings has an
  **AI connection** section. **Turn on the AI connection** listens on `127.0.0.1` only, at a port
  picked at random from 49152–65535 the first time and then kept (change it under **Port** while
  the connection is off). A port in use is an error that names it; the app never moves to another
  port. The switch is off every time the app starts and is never saved, and turning it off or
  quitting stops the listener and ends every session. **Copy connection details…** says first
  that anyone with the token can read your devices, apps, traffic and code while the connection
  is on, then puts `http://127.0.0.1:<port>/mcp` and the `Authorization: Bearer` line on the
  clipboard; the token is never shown and never logged, and it is kept in an owner-only file in
  the app's data folder (not in the settings). **Replace token…** asks, then makes a new token
  and ends the open sessions. **Activity** lists the last 200 calls of this run (time in 24-hour
  form, tool, answer size, ok or error), in memory only. The log records only that the
  connection went on or off and refused requests by class (401, 403, 429).
- **Patch an app's smali, then sign and install the patched build.** In the workbench's Code tab,
  a class's bar and its right-click menu have **Edit smali…**, which opens the whole class in an
  editor (every method, real names even when you renamed them, no comments or annotations).
  **Build** assembles it and rebuilds the DEX: assembler errors are listed by line (click one to
  go there), refusals say why (the DEX writer takes at most 255 parameters a method, 65 536 call
  sites and 65 535 method handles), and a good build shows the methods changed, added and removed,
  the ids added, the DEX size before and after, the annotations dropped and a line diff. Changed
  methods keep their line numbers and parameter names but not their local-variable names;
  unchanged methods keep all their debug info. **Create patched APK…** asks first and writes
  `<package>-<versionCode>-<time>.apk` (and its splits, re-signed unchanged) to the app's own
  patched folder, signed with a local key that the first Create offers to make; **Open patched
  APK** opens it in a new workbench window for the next change. The left pane's **Patched APKs**
  lists every patched file with the folder's total size, **Open**, **Reveal**, **Save a copy…**,
  **Install…** and **Delete…** (which names the file); the folder is never cleaned on its own.
  **Install…** takes a running device with Android 7.0 or newer and says first that the installed
  app is uninstalled and its data on the device removed; an older patched build needs the tick
  "Install the older patched build", and a failed install says why (the app changed since the
  confirm, the file isn't signed with your key, or the app was already uninstalled). **Replace
  signing key…** warns before it makes a new key, and **Export signing certificate…** saves the
  public certificate.
- **Lab mode for CTF-style exercises.** The Workspace tab has a **Lab** section. **Load lab…**
  copies a `.aemulab` pack into the workspace; it lists its challenges, each with a flag field
  and **Check** ("Correct", "That's not the flag", or "Looks like a flag, but it's not this one"
  with **Use as Highlight**, which adds the challenge's flag format to Highlights). The flag you
  type is checked against the pack's salted hash and forgotten at once: it is never saved, logged
  or kept in the field. Hints show one at a time, each after "Reveal hint 2 of 3?". A solved
  challenge shows when (24-hour). The pack's apps show their links as selectable text with **Copy
  link**; the app never opens them. Each challenge has its own notes, saved as you type.
  **Write-up…** saves a Markdown write-up in challenge order after the same secret check as the
  export preview. **New lab pack…** is the author form (title, apps, challenges, hints, flag
  formats): it says that flags should be long and random, and Save hashes each flag with a fresh
  salt so the pack holds no flag. A workspace export includes the lab and its progress; an
  imported workspace says its progress is what the file says. The assessment report lists lab
  progress after the items marked Not an issue, before your notes.
- **Sweep an app's exported activities into a contact sheet.** App analysis has **Sweep N
  activities…** above the exported components (an installed app's report only; at most 200 at a
  time, so filter a larger list first; when it can't start, the reason is under it). After you
  confirm ("Launch each of N exported activities of `<package>` in turn, stopping the app between
  them."), each activity the list shows is started in turn through the component launcher (as
  the shell user on Research devices, never as root): the app is stopped first, the launch gets
  20 s, and after 2 s a screenshot is taken. The sheet shows each activity's name, whether it was
  shown, crashed (with the crash, found from the log by the app's own process id), refused (with
  the line that says why) or timed out, and a 360 px-wide thumbnail. **Stop** ends it at any
  time, and so do going back to the list, stopping the device and closing its window. The sheet
  stays in the window's memory only; **Save sheet…** writes the PNGs and an `index.md` into a new
  folder you name (never over anything), and **Clear sheet** drops it. Screenshots may show
  secrets that are on the screen, and the sheet says so.
- **Send an app's web traffic through the proxy, even when it ignores the proxy setting.** An
  app's detail view in Apps has a **Proxy redirect** section with **Send all web traffic through
  the proxy** (Research devices, while the proxy is on; otherwise off, with the reason under it).
  Every switch-on asks first and names the app and the device. Firewall rules for the app's user
  id then send its TCP ports 80 and 443 to the proxy; they go when you turn it off, the app stops,
  the proxy goes off or the device stops. The App column names such an app for certain, without
  "(inferred)" (other names now carry "(inferred)" in their cell). The section shows how many
  connections went to other ports and weren't captured, names every package of a shared user
  id, says when some rules may be missing ("Turn it on again, or turn it off"), and offers **Show
  its traffic** and **Show connections it couldn't redirect** (a TLS hello without a server name
  is a failed CONNECT row, which the Flows list hides by default). The Traffic tab lists the
  redirected apps with the same jump. The Flutter bypass's proxy note, in the Frida tab and under
  a script's Run options, has a button that opens the same question; it never turns the redirect
  on by itself. Not available on Linux; untested on Windows.
- **Flutter TLS bypass.** The Frida tab has **Bypass Flutter TLS checks** beside the other bypass
  buttons (Research devices only; it can also be ticked under a script's Run options). Flutter
  apps check certificates inside their own engine (`libflutter.so`), which Unpin doesn't reach.
  The part waits for the engine to load, checks it is built for the app's ABI, looks for
  BoringSSL's certificate check in its code with byte patterns made for the stable Flutter
  releases 3.27.0 to 3.50.4 (arm64-v8a and x86_64), and replaces it only when exactly one place
  matches and its bytes check out; the run then lists it as hooked, with the releases its pattern
  was checked on. Otherwise nothing is changed and the run says "Flutter engine not supported
  (checked on 3.27.0–3.50.4)" or "Flutter engine not recognised (N matches)". While the part runs
  in an app, a note says that Flutter ignores the proxy setting. The engine is never downloaded or
  bundled.
- **Inspect any app's screen.** The Device tab's **Screen** group has **Inspect screen**, which
  reads the UI hierarchy on the screen now (`uiautomator dump`, as the shell user; on Research
  devices through `su 2000`, never as root) and lists it as a tree: each node's class, text,
  description, id and flags (clickable, password, scrollable, focused, disabled). Selecting a node
  outlines it on the device screen, in either orientation; nothing is tapped or typed. **Copy
  node** copies its details as shown. Each window is listed with its package and whether it is
  **Secure (FLAG_SECURE)**, and overlays are labelled **Overlay (tapjacking relevant)**; what the
  device didn't say shows as Unknown. Because a window's title is app text, the window list is
  checked for lines a title wrote into it; when it looks altered, one note says "Window list looks
  altered by an app title; facts not trusted" and every window shows Unknown. A list cut by one of
  its limits (4 MiB, its line limit or 512 windows) isn't trusted either, with a warning that says
  which. The apps appops allows to draw over other apps are listed, with a warning when they and
  the window list's overlays disagree or when the list can't show them. Password fields and text that looks like a secret stay
  hidden until **Show secret text** (this window only, never saved). A failure such as "could not
  get idle state" is shown as the device returned it. Dumps are capped (8 MiB, 20 000 nodes, 128
  levels, 8 KiB per value), the dump file is removed in the same command, and a leftover one goes
  at the device's next sweep.
- **Rename, comment and bookmark code in the workbench.** In the Code tab, **Rename…** (beside a
  class or method, or on a name's right-click menu) gives a class, method or field your own name;
  **Comment…** adds a `// note:` line to a class, method or instruction; **Bookmark…** keeps a
  place, and the **Bookmarks** menu beside Back and Forward goes there as a step Back returns
  from. Your names and notes show in green, a renamed line ends with the real name (`# was …` or
  `/* was … */`), and note lines are never part of the smali: Copy as smali, Hook this, Find uses
  and the hook templates keep the real names. Constructors and static initializers keep their
  names, and a name, method or field the class doesn't define is refused with the reason.
  **Import mapping.txt…** reads a ProGuard or R8 mapping into renames (yours win) and says how
  many were added, left out at the 10 000 cap, skipped, or name classes not in the app. Notes are
  kept on this computer per exact build (the SHA-256 of base.apk), so a new build starts with
  none. Very large code says where renames stop. **Copy all** on the Strings and Xrefs tabs copies
  up to 2 000 rows as shown. The workspace export lists each app with workbench notes as its own
  check box, none ticked (the notes are kept per app on this computer, not per workspace), says how
  many are included and warns only about the ticked apps' notes that look like secrets; apps that
  wouldn't fit under the import's 128-entry limit are counted, not offered. An import restores
  them, and when this computer already has different notes for an app it keeps yours and offers
  **Replace with the imported notes**.
- **MASVS tags, Not an issue and the assessment report.** Findings, App analysis notes and TLS
  rejections show each item's MASVS category and MASTG test ids. With a workspace open on the
  device, each finding's endpoint, note and rejected host has **Not an issue…**, which asks for a
  reason (1 to 500 characters) and records it in the workspace; **Show suppressed** brings those
  items back with their reason and **Count it again**. Without a workspace the button is off and
  "Open a workspace to record this" says why. The Workspace tab's **Assessment report…** saves a
  Markdown report grouped by MASVS category (evidence counts, MASTG ids, the first five examples,
  backend issues under their own heading), what was marked Not an issue with its reasons, and
  your notes; times use the 24-hour clock with the UTC offset. Pieces that look like secrets are
  listed and left out unless ticked; commands you ran and scripts are never in it. The workspace
  export has its own tick for suppressions that look like secrets, and the import report says
  when a workspace's suppressions couldn't be read.
- **Probe an app's exported content providers.** A provider's row in the app report has
  **Probe…** beside **Query provider**, and the form switches between Query, **Insert**,
  **Update**, **Delete** and **Read file**. Insert and update take up to 32 typed columns (Boolean,
  String, Integer, Long, Float, Double or Null; column names of letters, digits and `_`, values up
  to 4 KiB); update and delete take a where clause of up to 4 KiB, sent to the app as typed. The
  exact command shows before Run, and insert, update and delete ask first ("Change data in
  <package> through <authority>? This writes to another app's data.") naming the line they send.
  **Read file** shows a file's text, or a hex dump when it isn't text, and its collapsed **Try path
  traversal** list has 32 URIs (`../`, `..%2F`, `%2e%2e%2f` and `..%252f` at depths 1 to 8, toward
  `shared_prefs/` or a target you type), each with its own Run: nothing runs by itself. On Research
  devices every probe runs as the shell user, never as root. A delete without a where clause says
  it may delete every row. Only authorities of letters, digits, `.`, `_` and `-` are used (the
  device decodes `%` escapes, so anything else could reach another provider). Output is capped at
  256 KiB, and launcher output that looks like a secret stays hidden until **Show secret text**:
  in text it is replaced by `[redacted]`, in a hex dump its bytes show as `**` and `*`.
- **See an app's Android Keystore entries (Research devices).** The app detail view has a
  collapsed **Keystore** section. **Read keys** asks for consent on every run, then lists up to
  500 entries: each key's type, algorithm, size, purposes, block modes, paddings, digests, user
  authentication (with its validity and, on Android 11 and later, its types), security level (or
  "inside secure hardware" before Android 12), origin, biometric invalidation, unlocked-device
  requirement and validity dates, and each certificate's subject, issuer and expiry. Key material
  is never read or exported. An app that isn't running is started for the read. With **Also
  watch key use** the run stays on (at most 30 min, or until **Stop watching**) and lists each
  encrypt, decrypt, sign, verify and MAC with an AndroidKeyStore key: the time, the operation, the
  transformation and the alias (or "unknown alias"), never data, IVs or output. Anything left out
  is said as "Partial: …", a read that couldn't attach says why, and one that runs past 30 s is
  stopped. **Copy as Markdown** copies the entries. Results are kept in memory only.
- **Search an app process's memory (Research devices).** The Processes tab's row menu has
  **Search memory…** for app processes (others say "Only app processes"). Search for text (UTF-8,
  and UTF-16LE unless unticked), hex bytes with `??`, or "Text, then regex" (a prefix of at least
  3 bytes is searched on the device; the regex runs on this computer only). Each search asks for
  consent naming the process and its pid, and runs in exactly that process once the device
  confirms it is still the same app process. Ranges over 512 MiB, more than 4 GiB, 1 000 hits and
  60 s are the limits; what they or a skipped range (our own Frida agent's memory, ranges that
  can't be read, device mappings) left out is said as "Partial: …", a search that runs past 60 s
  is stopped, and one that couldn't attach says why. Each hit shows its address, module and offset or "anonymous", the protection
  and 64 bytes before and 192 after as hex and text; hits that look like secrets stay hidden
  until **Show secret text**, and **Copy hit** copies a row as shown. Hits are kept in memory only
  and go with the run, the window and the device's stop.
- **Loaded code into the workbench (Research devices).** The Frida tab has a **Loaded code**
  section: **Record loaded code** (after a consent each time; it restarts the app by default)
  records every DEX file the app loads at runtime, from a file (`DexClassLoader`, `PathClassLoader`,
  `DexFile` and the like) or from memory (`InMemoryDexClassLoader`), and copies it to this
  computer. A file is copied only from the app's own folders, `/data/app/` or `/data/local/tmp/`;
  any other is listed as "Outside the app's folders". At most 16 dumps and 512 MiB a run, 128 MiB
  each, with free space checked on the device and here; past that, or when a report is lost, the
  list says "Partial: …". Each row shows the path or "in memory", the size, the SHA-256, the time
  (24-hour clock), the loader and its stack; a file loaded twice is listed once. Each copy is
  checked with the DEX model before **Open in workbench** is offered: a DEX opens directly, a
  `.jar`, `.zip` or `.apk` like an APK, and a file that fails says "Not a DEX we can read: …" and
  still opens for its hex. **Open all in workbench** opens a run's copies in one window. The list
  is memory only, and the copies are owner-only and removed with the run's list, the window, the
  device's stop and quit.
- **Live classes and watched calls (Research devices).** The Frida tab has a **Classes** section:
  **List classes** lists the classes the chosen app has loaded under a prefix (its package by
  default, editable), with every constructor and method overload as its own row, a filter, a
  **New** badge on classes new since the app's last listing and "Partial: …" lines where a limit
  left something out. Tick overloads one by one or with **All overloads** (at most 64), then
  **Watch ticked methods** records each call with its arguments, its return value or exception,
  its thread and, with **Backtraces**, up to 16 frames; "Use toString() on other objects" is off
  by default because it runs the app's own code. Each listing and watch asks for consent every
  time. **Watched calls** shows the values in full, with text that looks like a secret coloured,
  never hidden, and Highlights marked; the calls stay in memory only, are kept after the run stops
  until the run leaves the list or the device stops, and leave the screen only through a row's
  **Copy call** (no Save, Export or Copy all). Times use the 24-hour clock. A script or a watch can
  now start while a listing runs in the same app.
- **Deep links and App Links.** App analysis has a **Deep links** section listing every link form
  the app's exported activities open (each scheme, host, port and path of their browsable VIEW
  filters, at most 2 000), with the activity, the path kind and whether the filter asks for
  verification (`autoVerify`). **Try** fills in the launcher's Open link for that activity; a path
  pattern or wildcard host is put in as written with "Pattern: edit before Run".
  **Check verification** shows each domain's App Links state from `pm get-app-links`, explained in
  plain words ("Needs Android 12" on older images), and **Re-verify…** asks the device to verify
  again after a note that the device contacts each domain's `/.well-known/assetlinks.json`.
- **JNI registrations trace preset.** Trace… has a **JNI registrations** preset that records every
  native method an app registers with `RegisterNatives` (taken from the JNIEnv function table): its
  class, method name, JNI signature, library and offset, names and offsets only. With a call
  selected, **Open in workbench** opens that library's disassembly at the function in the app's
  workbench window ("Open the app in the workbench first" while none is open). Workspaces don't
  keep this preset. 1.4.0 leaves out traces that include JNI registrations when it opens a 1.5.0
  session.
- **Native "Hook this" by offset.** In the workbench's Native tab, Hook this is on every function
  row of Symbols and Exports and on every disassembly header, exported or not (a symbol whose
  name the reader cut too, and a disassembly started at an address). The template hooks the
  function at its offset from the library's load base, taken from the analysed file, never typed.
  It waits for the library with no time limit (already loaded, else Frida's module observer, else
  a hook on `android_dlopen_ext`) instead of polling for 30 s, and before it attaches it checks
  that the app runs the library's ABI ("This library is for …; the app runs as …") and that the
  first 8 bytes at the offset are the analysed file's ("The code at this offset differs from the
  analysed file"), so a wrong split, a packed library or an updated app is never hooked. ARM32
  libraries aren't hooked.
- **Frida and emulator detection bypasses.** The Frida tab has two more bypass buttons beside Root
  detection and Screenshots, which can also be ticked under a script's Run options.
  **Bypass Frida detection** hides Frida's threads and files from the app's reads of its own
  `/proc` maps, smaps, status and thread names (TracerPid reads 0), and from `strstr` and
  `strcasestr` checks. **Bypass emulator detection** makes the device read as a Pixel 8: build
  fields, system properties, the emulator's device files and the phone's operator ("Carrier" on
  the 001/01 test network), number and a test IMEI. Each restarts the app with every bypass it
  already has. Notes under the buttons say what can't be done: Play Integrity and hardware-backed
  key attestation can't be faked, and `/proc/cpuinfo` and `/proc/tty/drivers` aren't changed.
- **Framework detection.** App analysis and the workbench's summary name the framework an app was
  built with (Flutter, React Native with Hermes bytecode and its version or plain JS, Xamarin /
  .NET MAUI, Unity IL2CPP or Mono, Cordova, Capacitor), each with a short note on where its logic
  lives. Found from entry names and the first 16 bytes of the React Native bundle only, across the
  base APK and its splits.
- **Method caller and Try every value.** The Frida tab's Scripts has a collapsed **From a
  template** form that makes a script to call a method (static, or on up to 100 live instances)
  with arguments typed as JSON, or to call it with every value of a range (at most 1 000 000) or a
  pasted list (at most 10 000 lines) until it returns a chosen value or stops throwing, with
  progress once a second. Every input goes into the script as a JSON string literal. While the text
  is still what the template made, the editor and the run's consent say "Calls `<Class.method>` up
  to N times, about R a second." **Call this…** in the workbench's Code tab opens the call template
  of the method shown, prefilled.
- **Device tab.** A new tab after Processes, on both kinds of device while the device runs, with
  collapsible groups (only Location open at first): **Location** (a point by latitude, longitude
  and altitude, up to 50 saved points, and a GPX or KML route played back at 1×, 2×, 5× or 10×,
  once, in a loop or back and forth, its points listed with the current one marked; no map),
  **Phone** (an incoming call with Answer, Hold, Resume, End and Busy turned on by the last answer,
  an incoming SMS with the last 10 senders kept for reuse and the text never saved, the device's
  own number), **Biometrics** (touch the fingerprint sensor with finger 1 to 10), **Battery and
  power** (level, charger, status, health and presence, Reset battery, Enter and Leave Doze),
  **Sensors and pose** (temperature, proximity, light, pressure, humidity, rotation, and a
  foldable's posture) and **Network** (speed, delay, cellular data, voice and signal). Every answer
  and every reason a control is off shows as small text. The app detail has an **App Standby**
  section (Make inactive, Make active, its state), and the Traffic tab's Timeline shows these
  actions with their 24-hour times.
- **Fixed before release (final review of M7):**
  - Turning the proxy off removes the per-app redirect rules before it says it is done, within a
    few seconds; a device that went away keeps its rules marked for removal at the next proxy-on;
    an app that is uninstalled (by you, or by Install of a patched build) loses its redirect.
  - The Flutter TLS bypass says when it can't read `libflutter.so` and changes nothing, instead of
    reporting the check as not found.
  - AI connection: `X-Api-Key`, `X-Session` and header values that name a secret field are
    masked; a header value is spared only when it is one URL; encoded pairs in query names, form
    names and path parts (`password%3D…`) are masked; a secret past the first 4 KiB of a text
    field is caught; a first item over 256 KiB no longer stalls paging; at most 4 slow reads run
    at once ("The app is busy with other AI requests"); refused requests close their connection;
    idle connections that never sent the token can't lock the assistant out; the listener stops
    first at quit.
  - DEX dumps are read on the device as the app's own user (root only under `/data/app/`), dump
    folders are removed relative to their checked parent, and the workbench opens only this app's
    own dump copies, checking and copying each from one read.
  - Install of a patched build is bound to the package, version and signers the confirm showed;
    the signed APK is created owner-only.
  - A spawning inspection can't start beside another Frida run of the same app. A memory search
    that skips only our own agent's memory and device mappings is no longer Partial; those skips
    are notes.
  - Workbench notes keep an app label only up to the 120 characters shown and never one that
    looks like a secret. An import says why a lab was left out. A redirected request for
    `localhost` is refused, and an internal redirect connection must be this app's own.
  - Settings: **Replace token…** says the new token is in use only when the replace worked, and
    the port's **Set** button says why it is off. The lab author form forgets typed flags (also
    from the field's undo history) on Save and Cancel, and the unsaved-smali prompt names the real
    buttons.
  - **Replace token…** takes what it says (the note, or why it failed, under its row) only from
    the replace's own answer, never from the answer to another AI connection change. A lab flag
    typed and never checked leaves no copy in the field's undo history once another workspace opens
    or the window closes, and removing a challenge row in the lab author form takes its flag field
    with it (the rows after it keep their own).

## 1.4.0 (2026-12-21), milestone M6: app-testing toolkit and APK workbench

The tools still missing to solve an app-security exercise such as Allsafe with this app alone, and
a read-only APK analysis workbench in our own code (no Java): your own Frida scripts with a consent
step and their output in the Frida tab, one-click **Bypass root detection** and **Allow
screenshots** beside Unpin, a launcher for an app's exported components, and the workbench window
with the entry list, a paged hex view, the manifest and resources, a DEX browser (exact smali and a
Java-like reading view), strings and secrets search, cross-references and native libraries with
ARM64 and x86 disassembly. 1.4.0 also ships the Files tab's file browser, viewer and editor (text,
hex, Search in files, Upload, Download, Cut, Copy and Paste, Properties, backups), the SQLite editor
in the viewer's Database view, the `github-token` secret rule, and a Highlights fix: only text from
the phone or its traffic is marked, never the app's own wording. Session files (`.aemutraffic`) and
workspace files (`.aemuworkspace`, `scripts.json`) are unchanged; scripts, their output and the new
bypasses are not kept in workspaces. Two new disassembly crates (`iced-x86`, MIT, and `yaxpeax-arm`,
0BSD) bring 8 crates in all. The live run on macOS is still to be done, so the README has no
screenshots of the new views yet.

- **Third-party licenses.** About has a **Third-party licenses…** button that opens the license
  notices of everything inside the app (593 Rust crates, egui's fonts, SQLite, frida-java-bridge with
  the full LGPL-2.0, the AOSP permission table and the emulator protos) as selectable text, with
  Copy all. The same `THIRD_PARTY_NOTICES.txt` ships in the macOS bundle's Resources and beside the
  Windows app.

- **Launch an app's exported components.** In App analysis, **Exported components** has **Launch**,
  **Open link…** (browsable deep links, prefilled from the filters' example links), **Send broadcast**,
  **Start service** and **Query provider** buttons. One form under the list takes the action,
  categories, data, typed extras (collapsed) or the provider's authority, path and the collapsed
  projection, selection and sort (sent as typed), shows the exact command as you type (a field error
  names the field and turns **Run** off), and shows the output with its time and exit code. Research
  devices run it as the shell user, never as root. A new collapsed **Workbench** section in the report
  shows the app's code counts and **Open in workbench**; "Analyze an APK file..." windows get it too,
  with the launch buttons off and the reason shown.
- **APK workbench.** **Open APK in workbench…** in the library's footer opens an APK file in its own
  read-only window: the entry list (sizes, a DEX badge, odd names marked, a note when the list is
  capped) with counts and the DEX files Android doesn't load, a paged Hex view of the APK or any
  entry, the decoded Manifest with Find, the Resources table, and Strings: search strings, classes,
  methods, resources and native strings as text, regex or "Find likely secrets", with matches and
  likely secrets marked, **Find uses** and **Open**. Back and Forward (⌘[ and ⌘]) and a breadcrumb
  follow the places opened. At most four are open at once; closing one, quitting, or an update of the
  app it came from removes its copy.
- **Workbench: DEX code browser.** The **Code** tab lists packages, then a package's classes (2 000
  to a page), then a class (64 methods to a page) or one method as **Smali**, **Java-like** or
  **Hex** (its code item); switching keeps the instruction at the top. Classes, methods, fields,
  strings and labels in the code are links (click to open or scroll; right-click for **Find uses**
  and **Copy**). A method's header has **Who calls this**, **Hook this** (a Frida hook of that exact
  overload: handed to the device window's Frida tab, or copied with "Template copied" when the
  workbench has no device; off, with its reason, when an obfuscated or very long name means it
  couldn't name exactly that method) and **Copy as smali** (the method's smali as printed).
- **Workbench: cross-references.** The **Xrefs** tab lists each use with its method (a link that
  opens the method at that instruction), offset and kind, and "Partial: …" notes when the index
  stopped at a limit.
- **Workbench: native libraries.** The **Native** tab lists the APK's native libraries (the device's
  ABI first, marked "this device") with their counts, and opens a library's **Sections**,
  **Symbols**, **Imports**, **Exports** and **Strings** as paged tables with a filter (`Java_*` exports
  with their decoded `class.method`, `JNI_OnLoad` marked, unreadable tables said as such) and one
  function's **Disassembly** (AArch64, x86-64 and x86, from a symbol or a typed address, branch
  targets as links, cut at 64 KiB; ARM32 says it isn't disassembled). **Hook this** on an export or
  a disassembly makes a native hook script; it is off, with its reason, for a library of another ABI
  than the device's and when a name couldn't be written into the script exactly.
- **Fixed (workbench):** a single disabled Back, Forward, Previous or Next button now says why
  ("Nothing to go back to", "Nothing ahead", "First page", "Last page"); a class hit too long to look
  up shows a disabled **Find uses** with its reason, as a string hit does; a failed class list or
  summary has **Retry**; going Back to an earlier search no longer shows a later search's results
  ("Search again to see these results").
- **Changed: an Unpin run's row reads "Bypass: Unpin".** Unpin is now one part of a bypass run,
  which can also hold the root-detection and screenshot bypasses; a new bypass of an app restarts it
  with every part it already had.
- **Bypass root detection and Allow screenshots.** Two buttons beside **Unpin and restart** in the
  Frida tab restart the app with root hidden from it (RootBeer, su and Magisk files, su commands,
  build tags and properties) or with the secure flag that blocks screenshots cleared. Off, with the
  reason as text, on Play Store devices and while a script runs in the app.
- **Your own Frida scripts.** A **Scripts** section in the Frida tab: a list of saved scripts, a
  monospace editor (256 KiB) with **Save**, **New script**, **Open a script file…**, **Show file**,
  **Rename…** (the new name checked as you type, a refusal's reason in the dialog, the window's choice
  following it, and every other window following the new name too) and **Delete…**, **Start the app** or **Attach to it**, and collapsed **Run options**
  to add bypasses.
  **Run** saves, then asks "Run “<script>” in <app> as root?" with the saved text's SHA-256, every
  time; **Cancel** sends nothing. The workbench's **Hook this** opens its template here as a new,
  unsaved script (a native hook for another ABI than the device's says so).
- **Script output.** A script run's row has **Output**: its last 2 000 lines (time on a 24-hour
  clock, kind, text) in the trace view's place, with a filter, **Copy all** and **Save as text…**
  (an owner-only file that replaces a link instead of writing through it; `.txt` added to a name the
  computer would run by itself). Output is plain text, never saved with
  the window, a session or a workspace.
- **SQLite editor.** A SQLite file opens as a database in the viewer: tables, views, indexes and
  triggers with their row counts, Rows with a filter row under the headers, Structure, Info with a
  quick check, and **Search all tables** (plain or regex, Case; secret hits, keys too, stay hidden
  until **Show secret text**; typing in a filter waits 300 ms). Edit cells, **Add row** and **Delete
  rows**, or run any SQL, on a copy taken with the owning app stopped; the Changes list shows each
  change and **Undo** takes it back. **Save…** asks first, names the file and the device, stops the
  app, keeps a backup, writes and verifies; it restores by itself if the write fails. **Restore
  backup...** puts a database backup back. **Export database...** saves a copy of the database to the
  computer. Android-only collations make a table read-only. The hex view of a database file is
  read-only and the text save never writes one. This replaces the separate "Open in Database
  browser".
- **Fixed: a second text save hanging the app.** Saving the same file again while a save was running
  could hang the app (a file-viewer bug from before the SQLite editor).
- **Changed: the browse copy refuses a database reached through a file link**, with the reason
  shown, like every other device read.

- **Files: a file browser.** The Files tab has a places sidebar, a breadcrumb path bar (⌘L or Ctrl+L
  edits it), a status bar, sortable columns (Name, Size, Kind, Modified; optional Permissions, Owner,
  Group, SELinux label) with icons, a `..` row in place of Up, multi-select, type-to-select, inline
  rename, a name filter, and row and folder menus that also open from a visible **⋯** button and from
  the keyboard. Back and Forward are not toolbar buttons: they are on ⌘[ and ⌘] (Alt+Left and
  Alt+Right on Windows), the mouse buttons and the **⋯** menu; ⌘L edits the path, ⌘R and F5 refresh,
  and ⌘⌫ deletes after the naming question, only while the list has the keyboard. The Shortcuts
  window lists the Files keys.
- **Files: viewer and editor.** Files up to 4 MiB open as text with line numbers, wrap, go to line,
  undo and redo, colours for the common formats from our own bounded tokenizers, find and replace (case, whole
  word, regex), Format and Minify for JSON and XML, and secret and Highlights marks; larger files open
  read-only and paged. Text keeps its encoding (UTF-8, UTF-16 with a BOM, Latin-1 on request), BOM and
  line endings, and a save without an edit writes identical bytes. Android binary XML is decoded
  read-only; ABX is shown in hex. Only regular files open: a pipe, socket or device (or a link to
  one) is refused with "Only regular files can be opened" and never read. The file facts and
  Properties show the modified time in this computer's local time on a 24-hour clock ("—" for a
  time past what can be shown, which no longer stops a file from opening, saving or showing its
  Properties).
- **Files: hex view.** Offset, hex and character columns, go to offset, byte-pattern (with `??`) and
  text search, overwrite, insert and delete with undo, a data inspector (int8 to int64 both byte
  orders, float, double, Unix time), Copy as hex, base64, C array or Python bytes, and Strings (ASCII
  and UTF-16 runs with offsets). **Decode selection** (base64, hex, URL, gzip, zlib), **Compare with…**
  (a line or byte diff against the backup or another device file; each side under 4 MiB), file facts
  and the Database view for SQLite files (the hex view of a database is read-only).
- **Files: Save and backups.** Save asks first, naming the file and the device, writes through a
  staging copy on the device checked by SHA-256, writes into the opened file in place and checks it
  again; refuses links; asks again when the file changed on the device. Every first write keeps an
  owner-only backup on your computer (200 files and 1 GiB per device, never in a workspace export);
  **Restore backup…** lists them with local 24-hour times; Settings shows their size with **Delete
  all…**. Unsaved edits are asked about before closing, switching, Stop, Delete and quit; a device
  that stops by itself keeps the editor's edits open with Save turned off.
- **Files: Search in files.** Search a file or a folder with subfolders by plain text, regex or hex
  bytes, in UTF-8, UTF-16 LE, UTF-16 BE and Latin-1, with name filters, a depth, a largest-file limit
  and Skip binary files. The folder is streamed as `tar` and never unpacked. Each search has its own
  Stop and a stopped one ends with "Stopped". Skipped files are read through against their own 16 GiB
  allowance and no longer count toward the bytes read. Results open the file at the match; Copy and
  CSV (`path`, `offset` in hex, `line`, `encoding`, `excerpt`) are redacted by default, and Secrets
  findings and excerpts stay hidden until **Show secret text** (per window, never saved). The old Find
  section became **Search in this folder…** with its Secrets preset, and **Recently modified…**.
- **Files: Upload, Download, Cut, Copy and Paste, Properties.** **Upload…** replaces Push and never
  overwrites (a taken name becomes `name (2).ext`, up to 99); **Download…** replaces Pull and Save to
  Mac, with one picker and several rows at once. **Cut** and **Copy** mark items for **Paste** and put
  their paths on the clipboard; Paste goes through one checked device script and has no undo.
  **Properties** shows the facts and, only on request, MD5, SHA-1, SHA-256 and a folder's item count
  and size; each answer is matched to its request.
- **New secret rule `github-token`** (`gh[pousr]_[A-Za-z0-9]{36}`), shared by the host rules and the
  device `grep`: GitHub tokens are marked and redacted like the other kinds everywhere the secret
  rules apply (Logcat, Traffic, history, logs, the editor and Search in files).
- **Core:** public `aemu_core::scan_all` (every secret range in a whole text, capped at 10 000 matches
  in the editor, which says "Secret marking stopped after N matches"); a new `ToolUpdate::BackupReadFailed`;
  `csv_text` (the CSV formula guard) is exported from `aemu-sqlite` through `aemu-core` and reused by
  the search export.

- **Files: Paste replaces only what you confirmed.** The Replace question now replaces only the
  names it listed (compared ignoring case). An item whose name turned up in the destination after
  the question stops the paste with "an item with that name already exists", and nothing is removed.
- **Pull, Download and Export APK save auto-run names as text.** A single device file whose name
  Windows or macOS acts on by itself (`.scf`, `.url`, `.lnk`, `.library-ms`, `.searchConnector-ms`,
  `.terminal`, `.command`, `desktop.ini` and the rest of the folder download's list) is saved with
  `.txt` added, as files inside a downloaded folder already were. A name you type in the save
  dialog is kept as typed.
- Fixed: Highlights marked and listed the app's own wording, such as the Findings heading "Secret or
  personal data" for the word "secret". Now only text from the phone or its traffic is marked or
  listed: in Findings the parameter, header, cookie and field names and a technology's version
  (never the kind titles, advice, severities, the "Seen in the …" wording, rule ids, a missing
  header's name, `[redacted]`, the cut mark or technology names); in App analysis the APK's names
  and values, a component's permission names included (never the notes, labels, Yes and No,
  classes, levels or the rest of a detail line); in the Frida tab the run's package, error and hosts
  (never the labels or the hooked and not found methods, which come from our hook list); in a trace
  call the arguments, return value and thread (never the labels, the API name from our hook list or
  our `threw`); in the Flows path cell the path (never the ✎ ↻ ⇄ marks); and in the Raw view never
  the rebuilt `HTTP/1.1` or `HTTP/2` on the first line (only the method and path, or the status),
  "(no response)", the binary body line or the cut mark.
- **Security: Paste on a Research device copies or moves only the item that was checked.** The
  item's folder is now held open right after its check and the copy or move reaches the item only
  through it, so an app that swaps a folder on the item's path for a link during the paste can no
  longer make the root copy or move pick up a system file instead.
- **Saving a file in shared storage on a Research device runs as the shell user.** Every step of the
  save (and of Restore backup) now drops from root to the shell user through `su 2000`, behind a
  check of the user id; if that drop fails, the save is refused and nothing is written as root.
- **Every change in shared storage on a Research device runs as the shell user.** Upload, Delete,
  Rename, New file, New folder and Paste in `/sdcard` and `/storage` now drop to the shell user the same
  way, and are refused (nothing changed) if the drop fails. Upload there first sends the item to a
  private staging folder on the device and the shell user copies it into its free name, so Upload still
  never replaces anything. A Paste between shared storage and app data or `/data/local/tmp` is refused
  on Research devices with its reason (one paste runs as one user); Download the items and Upload them
  instead. Play Store devices are unchanged. The same changes under `/data/media` (shared storage's
  backing folder, which the shell user can't reach) are refused with the way round: open the folder under
  `/sdcard` or `/storage/emulated` instead. As a backstop, every change the app makes as root on the
  device refuses a path that turns out to lead into shared storage (through a link, for example), so
  "Shared storage is changed only as the shell user" and nothing changes; a Move out of shared storage
  never removes the source as root. Only the apps' own folders inside `Android/data` and `Android/obb`
  right at the top of the storage (which the shell user can't change) are still changed as root; the
  `Android/data` and `Android/obb` folders themselves, and a folder of that name anywhere deeper (such
  as `Download/Android/data`), count as shared storage. If the device can't tell which user a change
  runs as, a change in shared storage is refused.
- **Security: Upload writes only into the folder that was checked.** Before, the free name was
  claimed and then the item was pushed into the folder by its path in a separate step, so on a
  Research device an app that swapped its folder for a link in between could make the root push
  write, or replace a file, wherever the link led. Every upload now goes to a private staging folder
  on the device first and is moved into place in one step that enters the folder, checks it again
  (inside app and user storage, never shared storage as root) and checks that the claimed name is
  still the one this upload made; anything else is refused and nothing is written. Upload still never
  replaces anything, and a folder outside app and user storage is refused ("Use the Shell tab for
  system files"). A folder is claimed owner-only and copied into only while it is still the claim and
  still empty (as root, also only while it is owner-only and root's), so an app can't plant a link in
  it for the copy to follow; it then gets the same permissions as before. The move into place has a limit that grows with the item (10 minutes plus a second
  per MiB, at most 12 hours), and the device-up sweep keeps an upload's staging folder for a day.
- Fixed: two saves in one app at the same time could delete each other's staging copy on the device.
  Leftover staging folders are now removed only after an hour untouched, and a staging that runs
  long (a database restore sent in many pieces) touches its folders after each piece and part, so
  one still in use is never taken for a leftover.
- Fixed: Frida output and traffic exports saved on Windows are now owner-only (a protected access
  list with only you), as on macOS. Saving Frida output under a new name now also works on drives
  without hard links (FAT, exFAT), still never replacing an existing file.
- Fixed: on a text with very many secrets, the editor's secret marking could leave one unmarked
  between marked ones after it reached its limit. It now stops before the first one it skipped.
- Fixed: "Hook this" on a static initializer (`<clinit>`) is refused with its reason in the core
  too, never a template that always fails.
- **A Database view keeps its unsaved changes when the device stops.** As the text editor keeps its
  edits, the edit copy and its Changes list stay, and Save is off with "The device stopped. Start it
  again to save." under it. Once the device runs again Save works, and the save checks the app, its
  user id and the database's hash on the device as always, so a database that changed meanwhile is
  still caught. Before, a device stop closed the view and dropped the changes without asking.
- **Closing a Database view with unsaved changes asks first.** Back, opening another file, the
  window's close and quit ask "Save your edits to <file>?" as for a text file, with Save, Discard and
  Cancel. Save opens the database's own Save dialog, and what you asked for (closing the file or the
  window, or the library's Stop, Restart or Delete) goes on once the changes are saved; while the device
  is stopped Save is off with its reason under it. Close workspace leaves the open file as it is. A
  device's Stop, Restart or Delete from the library asks the same way first.

## 1.3.0 (2026-12-18), milestone M5: assessment workspace

Assessment workspaces: one folder per assessment that keeps a device, its start snapshot, the
certificate identity, proxy settings, Match & Replace rules, Intercept settings, a Frida plan, saved
traffic, Frida traces, captures and notes together, reopens them step by step with your consent, and
moves between computers as a `.aemuworkspace` file (private keys never included). Traffic session
files (`.aemutraffic`) are unchanged: formats 2 and 3 as before. `.aemuworkspace` is new (format 1);
1.2.0 can't open it. The Processes tab also got a right-click menu, a Properties window and a
redesigned tree, and the Frida tab a How to guide and live output. **Highlights** is new: one list
of words (text or regex) that are marked wherever the app shows text, with a Highlights tab that lists
the matches. The live run of M5 and Highlights on macOS is still to be done, so the README shows
"Screenshot pending" in place of its five screenshots.

- **Processes: Hide root.** A check box next to **This app only** that hides the processes run by root (uid 0) from the list and the tree, with a note saying how many are hidden; in the tree their other children move up under the nearest shown parent. Kept per device (off by default); a jump to a root process turns it off so the process shows.
- **Highlights.** One list of search words for the whole app, kept in `settings.toml` under
  `[highlights]` and shared by every device window. A word is plain text or a regex, with **Regex**
  and **Match case** toggles, one of eight colours (or a custom one), an on switch and a place in the
  list; when words overlap, the first in the list gives the colour. At most 32 words of 1 to 500
  characters each. A regex that matches empty text (such as `.*`) is refused ("This regex matches
  empty text, so it would mark everything"; use `.+`), look-around isn't supported, an invalid regex
  shows its error under its row, and a word whose pattern looks like a secret is kept for this run
  only ("This run only: looks like a secret") and never saved. Matches are marked in Logcat, adb and
  Shell output, in Traffic (the Host and Path cells, the request line, headers and bodies), in
  Findings (each explanation's title and what was seen, and the technologies' details; the Findings
  view also marks each kind's title and advice), Frida runs and traces, App analysis, and in Apps, Processes and Files. The Overview,
  Query, Cookies and form views of the inspector aren't marked. The **Highlights** tab (last in the
  strip, also while the device is off) lists this device's matches by word and then by source, newest
  first, with the time the entry was listed (not the flow's or the run's start time), a snippet and
  **Jump**; a pill after its title shows how many matches are listed in the window right now ("999+" past 999, none when there are no matches; it never clears on viewing, and screen readers hear "Highlights, 348 matches"). Snippets are
  redacted unless **Show secret text** is on (off at every start, never saved), and **Copy matches**
  copies the listed entries as plain text (at most 1 MiB or 5 000 lines).
  - Limits: at most 256 marks per word in one text; one entry per word and text, with its number of
    matches; at most 500 entries per word and source (the rest counted as "more"); text up to 1 MiB
    is matched, and each word has a step limit and a time limit per text.
  - Traffic is matched in the background, whatever tab is open. At most 16 devices keep matches
    (the first in flow order); the rest are counted and the status line says so. A **Jump** to a flow
    opens the Flows view on it, replacing a Flows filter that hides it, and opens the inspector's
    Headers tab or its Body tab (the Body tab doesn't scroll to the line); a flow the store has
    dropped shows **Gone** in place of Jump. A Frida run's matches stay after the device stops and are
    marked Gone; traces are listed under the Frida source.
  - App analysis matches are listed for the app whose detail is open (at most 32 apps are kept; APK
    files opened from this computer are marked but not listed). Each Files folder is matched when it
    is listed; after a word change only the last-listed folder is matched again (at most 16 folders
    and 2 000 entries are kept). Logcat is matched while its panel is open and the Shell when its
    output last changed.
  - Words are never written to the log. Nothing leaves the computer.
- **Workspaces** in the library, below the devices: one card per workspace with its device, its
  traffic recordings and captures, size and last change, and the marks **Device missing**,
  **Imported**, **Damaged** and **Open on <device>**. **New workspace** (also **New workspace from
  this device…** in a device card's ⋯ menu and in the Workspace tab) names a device and its start
  snapshot or none; made from a device's menu while its window is open (and no other workspace is
  open there), it opens on that device at once, otherwise a message says it was only created;
  **Rename…**, **Show in Finder / Explorer** and **Delete…** (asks first; the device and its
  snapshots stay) are in each card's ⋯ menu; **Import…** takes a `.aemuworkspace` or a
  `.aemutraffic` file. A recording or capture whose file is missing at start (a crash, a file
  removed by hand) is taken off the list, and the card says how many; old temporary files a crash
  left inside a workspace are removed at start.
- **Open…** on a workspace card reopens it: a dialog lists each step it would take (upstream proxy,
  Match & Replace rules, Intercept settings, certificate identity, start or load the snapshot, install
  the certificate, proxy on, show the saved traffic), each with a check box, the reason when it can't
  run and a collapsed **Details** section; nothing runs before **Open**. An imported workspace ticks
  only the start and the saved traffic. A changed device needs **Use it anyway**; a missing one offers
  another device of its kind, **Create a matching device…** or **Open without a device**. Each step
  then shows how it went, and the device's window opens once it has started. Match & Replace,
  Intercept and Remove HSTS stay off.
- A **Workspace** tab in the device window, and a "Workspace: Bank app · 120 flows not saved · Save"
  line above the tabs while a workspace is open on the device. **Save** writes the device's new
  flows and Frida traces as one traffic recording and copies its finished captures (made since the
  workspace was created, or for an imported one since it was imported); what it leaves for later
  (flows still streaming, traces still recording, captures still written or over the 64-capture
  limit) is said plainly. Closing a workspace and opening it again on the same device in one run
  carries on from the last Save. The tab lists the workspace's recordings (**Open read-only**, **Remove…**)
  and captures (**Summary** in the Traffic tab's capture view, **Show in Finder / Explorer**,
  **Remove…**), plain-text **Notes** saved a second after the last edit (never rendered, at most
  256 KiB), and the **Frida plan** with **Run unpin** and **Run trace** (off with the Frida tab's
  reason). **Advanced** holds the recorded settings, **Update scripts from current**, **Add traffic
  file…** and **Close workspace**. Without a workspace the tab offers **New workspace from this
  device…** and **Open a workspace…**.
- Closing a device window, quitting, or **Close workspace** with unsaved flows, traces or captures
  in a workspace asks first: **Save and close** / **Save and quit** (waits for the Save; an error
  keeps the window or stops the quit), **Close without saving** / **Quit without saving**, or
  **Cancel**. The count is taken at that moment; when it can't be taken, the prompt still asks. A Save
  that leaves anything for a later Save (flows still streaming, traces still recording, captures
  still being written) doesn't close or quit: the prompt lists what stays unsaved, per workspace, with
  **Close anyway** / **Quit anyway** and **Cancel**. Items that didn't fit the workspace's limits are
  information only and never stop a close or a quit. **Open…** from an import report waits while
  another workspace's steps run, and says so.
- **Export…** in a workspace card's ⋯ menu: a dialog with a check box per traffic recording and
  capture (with sizes, all ticked) and **Include notes**, and about how large it is before compression. Parts larger than an
  import accepts are shown unticked with the reason. Rules that look like they hold secrets, and such
  an Intercept pause condition, are left out unless you tick **Include N rules that look like they
  hold secrets**; secret-looking notes are named by kind, never quoted. It always says that traffic,
  traces and captures are exported as recorded, that private keys are never exported, and that the
  start snapshot stays with the device. The `.aemuworkspace` file is always new (an existing one is
  refused), and the dialog shows the export's progress.
- After **Import…**, a report says what the import made and left out (skipped entries, missing
  recordings and captures, notes cut at 256 KiB, a certificate dropped for not matching its
  fingerprint), with **Open…** (the reopen dialog) and **Close**. A file whose workspace details look
  like a secret is refused with a message that says so.
- A right-click menu on every process (table and tree; the click also selects the row):
  **Properties…**, **Go to ▸** Executable, Working directory and App data folder (the Files tab opens
  there, with the executable selected), **Copy ▸** PID, Name and Command line, **Show in Logcat**,
  **Show details**, **Stop app…** and **Kill…** (off on Play Store devices). An item that is off
  says why in small text under it. A Go to whose path the device won't give says why instead of
  jumping.
- A **Properties** window for a process: state, user, start time, CPU time, memory, priority,
  SELinux context, command line; the executable's path, size, permissions, owner, modified time and
  SELinux label; working directory, root and open descriptors; open files and ports. Each path has
  **Go to**; a field the device didn't give shows "—", and a small line under its group says why.
- The Processes tree is easier to follow: guide lines (├, └ and a line down each level), 16-point
  levels, a ▸/▾ chevron with a bigger target, a child count on a collapsed process, **Expand all**
  and **Collapse all**, ← and → to collapse, expand and move between parent and child, and the row
  under the pointer lights up its parent and its children's guide line.
- **How to use Frida** at the top of the Frida tab: a short, closed-by-default guide to downloading Frida, unpinning, tracing, the server and "Use with my tools", runs and what to do when something doesn't work (also on Play Store devices, where it says why Frida needs a Research device).
- Unpin's hooked and not-found list, its hits and a trace's calls now show while the run runs, not only when it is stopped: frida-inject runs under a terminal on the device, so it no longer holds its output back in 4 KiB blocks.
- Stopping a Frida run keeps its last lines (up to 2 seconds of what frida-inject writes as it stops), so an Unpin report or a trace's last calls are no longer lost at the stop.
- Logcat's app picker no longer closes when you start typing in its **Search apps** field, and the rest of what you type no longer goes to the device. The same holds for the name field of the **Saved** menu and the library's **Snapshots** menu: a click in a dropdown's text field no longer closes the dropdown; a choice, a click outside it or Escape does.
- The Traffic tab's **CONNECT** box now works like the other method boxes: unchecked, it hides every CONNECT row, failed and TLS-rejected ones too (it writes `-method:connect`). Before, it stood for `-tunnel:plain` and left failed CONNECT rows in the list, among them the many unused tunnels Chrome opens and closes ("Tunnel closed without data"). CONNECT still starts unchecked, so the default filter is now `-method:connect`, which still counts as no filter; a filter saved by an earlier build with `-tunnel:plain` loads as `-method:connect`, and `tunnel:plain` can still be typed. Pinning failures stay in the **TLS rejections** view, which the Flows filter doesn't narrow.
- The Filters and tools panel says what its controls do in small text instead of only on hover: what an unchecked method or status hides, that CONNECT unchecked hides every CONNECT row, what Errors only, TLS rejected, All and the app picker do, and why **Reset filters** or **Clear filter** has nothing to do. Under the Methods, Kind and Status rows it also names filter text the boxes can't show (such as `method:post`, `-kind:image` or `status:2xx`), and while CONNECT is unchecked it names `is:tunnel`, `is:tls-rejected`, `scheme:tunnel` or `method:connect` typed in the filter, which can then show no row. Picking **tunnel** in the Scheme list, or turning on **TLS rejected** (the box or the Quick chip), checks CONNECT, since every such row is a CONNECT, and turning it off again (or picking another scheme) unchecks CONNECT once no such control is left, so the default comes back, also after **Show flows** in the TLS rejections view, a filter typed over the default or one kept from the last session; CONNECT you checked yourself stays checked. **Clear filter** on the Quick row is offered whenever the filter isn't the default (CONNECT checked counts); a saved filter of an earlier build with `-tunnel:plain is:tls-rejected` loads as `is:tls-rejected`, so it still lists the rejections.
- The Quick row's **Errors** and **TLS rejected** chips read and change the filter the way the Status row's boxes do: `IS:ERROR` shows the chip on and a click takes it off, and the rest of the filter keeps its text (spaces inside quotes are no longer squeezed).
- The **App** and **Device** pickers now pick that app or device only: they write `package:=<app>` and `device:=<name>`, which match the whole name (ignoring case), so picking `com.example.app` no longer shows `com.example.app.debug` and picking "Pixel" no longer shows "Pixel 7". Typed `package:` and `device:` still match text in the name; the pickers show such a token as "contains …". The "Show flows" jumps of Findings, Map and TLS rejections, and Logcat's "Show traffic before this crash", write `package:=<app>` too.
- A failed flow's Status cell shows its reason ("Error: Tunnel closed without data") instead of only "Error" with the reason on hover; the inspector still shows it in full.
- Turning **All devices** off (in Flows, Findings, Map or TLS rejections) takes the Device filter out, which could otherwise hide all of this device's rows; the Device row also stays in the panel while a `device:` token is in the filter.
- The Traffic tab's **Map** has a **Group by** menu: **App › Site** (as before: each app, the sites it connected to, then path and method), **Site › App** (each site, the apps that connected to it), **Site** (each site with every app together) and **Flat list** (one row per site, path and method, with sortable Site, Path, Method, Requests, Statuses, Errors, Findings and Apps columns; busiest first). Flows no app could be proven for stay their own `unknown` group, or `unknown` in the Apps column. Find a path, the Flows filter, All devices and "Show flows" work in every grouping (`package:=<app>` only where an app is named); **Copy list** and **Save as Markdown…** follow the grouping shown; the Markdown file now has a "Grouped by …" line under its title, the default grouping included. The 2,000-group cap also bounds the top level: an app or a site with nothing left under it is counted ("N more apps not shown" in App › Site, "N more sites not shown" otherwise) rather than listed. In the Flat list, a row reached with Tab shows its whole text and takes the arrow keys while it has the focus; Tab or a click elsewhere gives them back, and Enter on any other cell of the list picks no row. The choice is kept per device window, and each grouping keeps which groups are open.

## 1.2.0 (2026-12-17), milestone M4: app analysis and Frida

App analysis and Frida: an app's manifest, permissions by class, exported components and package
facts read from its APK (from the device or a file on this computer, parsed as hostile input); a
Frida tab on Research devices that downloads the pinned Frida 17.32.1 after you accept its license,
runs its server with a token, unpins an app's certificate checks and traces its Java API calls into a
filterable view; and TLS rejections grouped by app with the likely reason and **Unpin and restart
this app**, after which the card says whether the next connection works. The Traffic tab also got
the requests made while M4 was built: a **⚑** Findings column and a count badge on the Findings
tab, thirteen more passive checks and the technologies seen, an **✎** Edited column with the
changed text marked in red, per-device view settings (plain CONNECT tunnels hidden by default),
**Auto scroll**, **Forward all** and Intercept off sending your edits, and the **Filters and tools**
panel. **Session files are now format 3** when they hold Frida traces: 1.1.0 can't open those
(it names the version); sessions without traces stay format 2. The live run on macOS is still to be
done, so screenshots of the new views are not in the README yet.

- A **Frida** tab (after Traffic) on Research devices. **Download Frida 17.32.1…** shows Frida's license in full; only **Accept and download** records it and downloads the pinned, hash-checked server and inject tool, with the progress in the tab. A Play Store device's tab says why Frida isn't available and offers no buttons.
- **Run the server** switch with its health ("Running on the device's 127.0.0.1:<port>", "Not responding: <reason>" with **Restart**), and **Use with my tools…**, which asks first and then copies the `adb forward` command and the token to the clipboard only (never on screen or in a log).
- **Unpin and restart** for the chosen app (pinning bypass), and **Trace…** with preset boxes and Start the app or Attach to it. Each run has a row: state, hits or calls, dropped (with lines too long), script errors (the latest on hover and in the details), hooked and not-found hooks, and **Stop**.
- A trace view: time, preset, API, arguments and return value, 500 rows a page, a filter over the API, arguments and return value (checked once per call, "Filtering…" while a long trace is checked), the selected call as plain text, and a thin accent line while runs are active. Its pager and the selected call stay on screen in short windows, and the tab's sections fold away. A session's traces show under **From <file>**, read-only, until the session is closed.
- A **TLS rejections** view in the Traffic tab's strip (after Timeline): one card per app that refused the proxy's certificate (per host under **App unknown** when the app isn't known), with its hosts and counts and the likely reason (certificate not installed, user certificates not trusted, likely pinning with or without a pin in the app's network security config, Certificate Transparency, or unknown with the reason the app couldn't be checked). **Show flows** filters Flows to `is:tls-rejected package:<app>`.
- **Unpin and restart this app** on a TLS rejections card (Research device, live traffic, Frida downloaded; otherwise off with the reason, and "Download Frida first" opens the Frida tab). The card then follows the app's next connection: waiting, "Works now: <host>", "Still rejected: <host>…", "No new connection yet…" or "The app closed", fixed 5 seconds after the run ends (a connection made just before the end still counts once its app is known); "Unpinning didn't start: …" when the core refuses it or no run shows up within 10 seconds, and "The device stopped" when the device stops; **Stop unpinning** ends the run.
- The Traffic tab's view strip wraps onto a second line in a narrow window.
- **Save session…** offers **Include Frida traces (N)**, on by default when there are traces; traces that don't fit are left out with a notice ("N traces left out of the save: too large").
- The Frida tab remembers its trace filter, presets and Start/Attach choice per device.
- Traffic sessions can now carry Frida traces (format 3; files without traces stay format 2).
- Device names `COM0` and `LPT0` are treated as reserved Windows names, like `COM1` to `COM9`.
- The Traffic tab hides plain CONNECT tunnels by default, with the new filter `-tunnel:plain`. CONNECT rows that were TLS-rejected, refused or failed always stay visible, so pinning failures are never hidden. The Methods row's **CONNECT** box stands for the plain tunnels and starts unchecked; **Reset filters** and **Clear filter** go back to that. The default counts as no filter (no count on Filters and tools, no "Filter on" banner).
- Each device window remembers its view settings across restarts and reboots, in `ui/<device>.json` in the data folder: the open tab, the Traffic view, filter, columns you hid, sort, layout and inspector tab, the Findings, Map and Timeline choices, the Logcat query, level, wrap and buffers, and the Apps, Processes and Files filters, sorts and folder. Only what you changed in that window is saved: opening a window writes nothing, and the columns and Filters panel follow the shared settings until you change them there. **Reset this device's view** (in the Columns menu) forgets a device's own settings. Intercept, the Match & Replace switch, Remove HSTS, Repeater tabs and anything secret are never saved. Deleting a device deletes its file; cloning copies it.
- An **Auto scroll** box in the Flows tab, right above the filter field's ⓘ, scrolls to the newest flow each time flows arrive: the bottom with Time ascending, the top with Time descending, the newest flow's row with any other sort. It keeps doing so while you browse (it moves only the scroll, never the selection or the inspector; scrolling by hand doesn't pause it); uncheck it to stop. Flows the table doesn't show (another device's, or ones the filter hides) never move it. It is on by default and kept per device (a view saved with the earlier name still loads).
- **Forward all** and switching **Intercept** off now send each held item with the edits you made to it, checked as Forward checks them; an edit that can't be applied goes on unchanged and a note says "N edits couldn't be applied: <reason>". An edit stays with its item while you look at another one in the queue. Closing the window, stopping the device, turning the proxy off and quitting still send held items on unchanged.
- Intercept edits have their own narrow **✎** column in the Flows table, after ⚑: a filled pencil in the accent colour when you changed the flow by hand, an outlined muted one when only rules did (Match & Replace, or Remove HSTS, which counts as a rule edit). Its hover says which side and who; the column can be hidden and sorts hand edits first. The **Edited** and **Rule** tags are gone from the Method column.
- On an edited side the inspector puts a red background behind only the text that changed: the changed words of a header value, a body line or the request line (word by word; a line over 4 KiB is marked whole), an added header or line throughout, and a thin red bar in the gutter for a removed one (a request line with words only removed is marked whole). Text on red is drawn in the plain text colour so it stays readable, and a secret inside it keeps an amber underline. There is no tint or underline across the row. The hover shows **Original:** and **Now:** as plain text (at most 2 KiB each) and goes when the pointer leaves; a body is highlighted only when the edit changed its bytes (a head-only edit such as Remove HSTS leaves it unmarked), and as a whole when it isn't text or its original was dropped to save memory, with each value in its own slot. Connection and framing headers the proxy sets itself, and Cookie headers it joins, don't count as changes. The Overview's Changed row now says "By rules or Remove HSTS". A flow where you edited one side in Intercept opens the inspector on that side, so a request edit's highlights are in view (before, it opened on the response side, where nothing changed). Only for that flow: the next one opens on your own side, which is the one remembered, a side you pick on the edited flow stays, and rule or Remove HSTS edits never move it.
- Columns added in a new version (⚑ and ✎) now show by default even after you chose columns before: the settings keep the columns you hid.
- Findings have their own narrow **⚑** column in the Flows table, before Path: **⚑** only for a finding of Low severity or above, a small hollow circle for Info findings only. Holding the pointer on the mark explains the findings; the box goes when the pointer leaves. The column can be hidden and sorts by the most severe finding. Without a pointer, select the flow: the inspector's Overview lists the same explanations (names only, never values), with a quiet **Technologies** line.
- The Findings view's first line counts what the tab's badge counts: "20 findings in 12 flows + 3 info".
- With a Flows filter on, **Save report…** (Findings) and **Save as Markdown…** (Map) save only the flows that pass it; the file starts with ``Filter: `<query>` `` and the message says "Saved N of M flows (filtered)".
- Fixed: the Findings view could show the previous filter's groups after a new filter when its counters happened to add up the same.
- Fixed: on a Research device the **App (inferred)** column, the Filters panel's **App** list and the Map named almost no app. A connection that closed before the device was read, or the first read after the proxy started, made every connection within 2 seconds of it `unknown`, so a browser's bursts were always unknown. A closed connection no longer blocks an open one. If the proxy still sees the device's side of a connection open, the device's socket must be in the read. When every socket it could be belongs to one app, that app is named. Each connection is first checked against the emulator's own sockets (macOS and Windows), so a host program or another emulator using the device's proxy port is never named after one of its apps, and a device socket to the proxy's port at any other address of the emulator's network keeps the connections around it `unknown`; when that check can't tell, the device's sockets must also account for every connection accepted around it. Still `unknown`: connections that closed before they were checked, two apps connecting at once, anything not from the device, and, when the emulator check can't tell, bursts in which a connection ended unseen and the first 2 seconds after the proxy starts. This works on macOS; on Windows it is compiled and type-checked but not yet run, and on Linux the emulator check can't tell, so bursts there stay `unknown`.
- The flow count over the table says "· all devices" while every device's flows are shown, and the App picker's reason on a Play Store device is short ("Needs root"; the note says the rest).
- Thirteen more passive checks in **Findings**: credentials in the URL, HTTP Basic authentication, long-lived JWTs, sensitive responses that may be cached, HTML pages without HSTS, HTML pages without CSP or frame protection, possible open redirects, internal IP addresses, storage bucket listings, Firebase databases readable without auth, GraphQL field suggestions, mixed content and location sent. Each names where it is, never a value.
- **Technologies** in Findings: the web servers, CDNs and WAFs, frameworks, backends, cloud providers, CMSs and app SDKs a flow shows, from headers, cookie names (never values), hosts, paths and HTML page markers, with version, category and evidence ("nginx 1.25.3 · Web server · Server header"). A Technologies section per app and host (sortable by category, click a host to see its flows) and a Technologies table in the report. They are kept apart from findings: never a ⚑, never counted by `is:finding`, the badge or the Map; `finding:technology` filters them.
- Query parameters that carry a password (`password`, `passwd`, `pwd`, `pass`, `secret`, `client_secret`) are now reported as **Credentials in the URL**, no longer as Token in the URL.
- Export without credentials (HAR and Copy as cURL) now masks a `pass` parameter's value and drops user info (`user:password@`) before the host, also for loaded sessions. The Findings report masks URLs the same way and no longer masks a path segment only because it is named like a password (`/boarding/pass/42`).
- Fewer false findings: possible open redirect skips OAuth `redirect_uri` (with `client_id` or `response_type`), OIDC `post_logout_redirect_uri` and SAML `RelayState`; storage bucket listing skips signed or authorized requests (`Authorization`, `X-Amz-Signature`, `X-Goog-Signature`, Azure `sig`); internal IP address skips version numbers and the emulator's own 10.0.2.0/24; a cacheable response counts a Set-Cookie only for a session cookie; JWT times written in milliseconds are read correctly.
- The **Findings** tab shows how many findings of Low severity and above there are (Info, technologies included, is not counted): a badge coloured by the most severe one, up to "999+", counted in the view's scope and through the Flows filter; the hover splits it by severity, and screen readers hear the count with the tab name.
- The Traffic tab's **Filters** panel is now **Filters and tools**: besides the filters it holds the quick filters (Errors, TLS rejected, **Clear filter**, All devices, **Clear flows**), **Columns**, the exports (Export HAR…, Save session…, Open session…), **Block QUIC** and **Remove HSTS**, and the notes on app names and host services. The top row keeps only the Proxy switch; the flow count, warnings and export messages stay over the table. The bare × is now **Clear filter** and **Clear** is now **Clear flows** (it still asks first).
- The Filters panel no longer leaves large empty gaps around the **App** row; on a Play Store device the reason the app picker is off now shows next to it.
- Flows you changed in Intercept are easy to spot (see the ✎ column above; rules here include Remove HSTS): a **Changed** row in the inspector's Overview naming who changed which side, and the new filters `edited:hand`, `edited:rules` and `edited:any`.
- The Flows filter now narrows the Findings, Map and Timeline views too (the Timeline's Logcat events stay). While a filter is on, a banner at the top of those views says so ("Filter on: … · showing N of M flows"); click it, or press Enter, to see the filter in Flows with the Filters panel open, or click **Clear filter** to show every flow again. Intercept, Repeater and Compare are never filtered.
- The manifest, permissions, exported components and package facts of an app: **App analysis** in the Apps tab's detail view, and **Analyze an APK file...** for an APK on this computer. Incomplete reports and unchecked network security configs are said in words; the manifest opens as text with Find.
- A clearer HTTP/2 tab: a connection timeline you can click, and gRPC status at a glance.
- A clearer Map view: one aligned row per endpoint with a method tag, its path (ids greyed), a count bar, status chips such as "200 ×118", and errors and findings in words. Click a row, or press Enter, to see its flows; **Find a path** narrows the rows.
- App analysis of an app whose configuration splits carry their own resources says the report is incomplete ("This app has configuration splits with their own resources; values that depend on them were not checked."), and its TLS reasons read the network security config as the most permissive, since a split can change values Android reads.
- App analysis waits for a free slot (up to a minute) while two analyses run, instead of failing with "An analysis is still finishing". A TLS rejections card whose app couldn't be checked asks again after 10 seconds.
- A Frida run that couldn't start (the app couldn't be spawned or attached to, or the script didn't load) now ends with "Frida couldn't start: <reason>" in Frida's own words, made plain, instead of "The app closed".
- A Frida server start that times out or answers unexpectedly stops the server again before it says so, and **Run the server** replaces a server of this app left running unrecorded (it no longer fails with "already running" until the device restarts). Only our own server binary is ever stopped.
- **Auto scroll** also follows a flow that starts matching the filter when its response arrives (with a filter such as `status:>=400`), not only a flow that arrives already matching.
- A device's view settings never keep a filter, find text, query or folder that holds a secret (anything the secret rules match, such as a pasted token): that text just isn't remembered, and the rest of the view still is.
- The HTTP/2 tab's connection timeline always includes the selected stream, also on a connection with more than 500 streams.
- A refused Unpin now names its app, so only that app's TLS rejections card says "Unpinning didn't start"; other errors on the device no longer end a card's wait.
- Java `long` values in traces now show as numbers: the Crypto and Network presets show their decimal value instead of nothing, and the Prefs preset shows a `long` default or result as "number" instead of "object".

## 1.1.0 (2026-12-17), milestone M3b: traffic power tools

Traffic power tools: Intercept (hold, edit, forward or drop requests and responses), Match & Replace
rules, a Repeater with Intruder-lite, body and header search, passive findings with a Markdown report,
an endpoint map, a Traffic and Logcat timeline, flow comparison, WebSocket messages and an HTTP/2
view. Everything sends only through the proxy's own connector, and Intercept and Match & Replace start
off every run. The live run on macOS is still to be done, so screenshots of the new views are not in
the README yet.

- Repeater: **Intruder-lite**, for systems you own or may test. **Attack…** in a Repeater tab switches it to Intruder mode: **Add §** marks the selected text in the head or body as a position (**Clear §** removes them, the toolbar counts them), the attack is **Sniper** (one position at a time) or **Battering ram** (the same payload everywhere), the payloads a **List**, **Numbers** (from, to, step) or a text file (**Load file…**, at most 1 MiB, counted when picked and at **Start…**, and read again when the run starts; a run whose file no longer gives the confirmed count is refused), the rate 2 per second (1 to 10) and 1 request at once (1 to 4). **Start…** asks every run in a dialog that names the Target's `host:port`, the request count and the rate, with "I own this system or have permission to test it"; **Start** stays off until it is ticked, nothing is remembered, and the core refuses a run whose confirmed host isn't exactly the target. A coloured line shows "Intruder is sending to <host:port> · 120 of 400" with **Stop**. Results (#, payload, status, length, ms, anomaly as dots and a number, "●●○ 2") sort by any column, show the first 4 KiB of the picked row as plain text, and **Send to Repeater** opens a row's request with its payload in a new tab. At most 10,000 requests per run, one run per window (owned by the tab that started it; the other tabs say "Another tab in this window is running Intruder.") and two in the app; results aren't recorded as flows.
- Traffic: the inspector shows **WebSocket messages** and **HTTP/2 details**. A WebSocket flow (its Path cell starts with **⇄**) has a **Messages** tab: each message with ↑ Sent / ↓ Received, time, kind and size, a text filter, the selected message as plain text or hex (binary, ping and pong as hex), and paging by 500; the store is read again only when the message count changes. An HTTP/2 flow has an **HTTP/2** tab: pseudo-headers, response trailers with the gRPC status (`grpc-status` named, `grpc-message` percent-decoded and made plain), the other streams on the same connection with timing bars and the peak of concurrent streams, and a line saying that SETTINGS, flow control and priorities aren't visible through the proxy.
- Traffic: **WebSockets**, `ws://` and `wss://`. Secure WebSockets now work through the proxy (they were refused with 501): the proxy answers the upgrade itself, resolves and checks the server like any request (also in upstream mode, which WebSockets never use), connects to the checked addresses, and checks a `wss` server's certificate like an HTTPS server's (an untrusted one is an error flow and the device gets 502). A server that refuses the upgrade has its answer passed on. Each WebSocket is one row (`ws` or `wss`, status 101) that ends when the socket does, as an error when it broke off without a close. Every message is recorded with its direction, time, kind (text, binary, ping, pong, close and its code), size and first 64 KiB, at most 10,000 messages and 16 MiB per flow (beyond that counted, not kept); a message or frame over 16 MiB ends the socket. `Sec-WebSocket-Extensions` is removed from the request (no compression through the proxy); the subprotocol passes both ways. Messages are not paused or edited (Intercept and Match & Replace skip WebSockets). The filter takes `is:websocket`, `proto:ws` and `scheme:ws` / `scheme:wss`; HAR exports list the messages under `_webSocketMessages` (Redact mode leaves out a message holding credentials or one that isn't text, with a note), and sessions keep them (`ws/<id>.jsonl`). WebSockets over HTTP/2 (RFC 8441) aren't offered, so apps use HTTP/1.1; one sent anyway is refused with 501 and a reason. Viewing the messages comes with the inspector's Messages view. <!-- nosemgrep: javascript.lang.security.detect-insecure-websocket.detect-insecure-websocket -- names the protocol, no connection -->
- Traffic: **Compare**. Choose exactly two rows in Flows and pick **Compare** in a row's menu, or press **Compare with previous** in a Repeater tab, to compare two flows (or the send shown with the one before) line by line. Each side is compared as text: the request line and headers, the body, the status and response headers and the body (the first 1 MiB of each body, gzip and deflate decoded; a binary body as one line with its size and SHA-256), made plain. Lines only in the first side start with **−** and lines only in the second with **+** (the colours repeat it), with both sides' line numbers; from 640 points of panel width the sides show side by side, scrolling together, and a narrower panel shows one unified list. **◀** **▶** walk the changes, **Pretty JSON** (on) indents bodies that are JSON, line endings count (a CRLF line ends in a visible `␍`, a body without a final line feed gets "[no newline at end]"), a Repeater body no longer kept shows as "[body no longer kept]", and **Back** closes it; **Compare** shows in the strip while a comparison is open. The diff (an own Myers implementation) runs in the background, at most 20,000 lines a side and 5,000 changed lines ("Too different to compare line by line" beyond).
- Traffic and Logcat together. **Show Logcat around this** in a flow row's menu opens Logcat filtered to the request's app (when known) and 10 seconds either side of it; **Show traffic before this crash** in the menu of a Logcat crash or ANR line opens Traffic on Flows filtered to that app from 60 seconds before to 2 seconds after it. A new **Timeline** view in the Traffic strip merges one app's requests with its Logcat app events (process started and ended, crash, ANR, each as a coloured word), clicking a row shows it in Flows or Logcat, and "Start Logcat to add app events" offers a **Start Logcat** button while Logcat isn't running; at most the newest 5,000 items, rebuilt at most once a second. Both filters take new keys: `after:"MM-DD HH:MM:SS[.mmm]"` and `before:...`, in the device's time in Logcat and in this computer's time (the Time column's) in Traffic. The device's clock and time zone are read once per device run (`date +%s:%z`) to translate between them; a December log line read in January counts as last year's.
- Traffic: an **Endpoint map**. A new **Map** view in the strip groups the traffic shown by app, host, path template and method (a segment of digits, a UUID, hex of 16 or more characters or a 20-character-plus token of letters and digits becomes `{id}`; the query is dropped), with flows, status classes, errors and findings (`⚑ n`) per method. Clicking a method shows its flows (`package:` `host:` `method:` `path:`), **All devices** widens the scope, **Copy list** copies the map as plain text and **Save as Markdown...** writes it (names as code spans, never as links or HTML). Rebuilt at most once a second; at most 2,000 hosts and 20,000 templates, the rest counted as "N more not shown".
- Traffic: passive **Findings**. Every completed flow of the traffic shown is checked once in the background (never blocking the window) for secrets and keys, cleartext HTTP, tokens in URLs, JWTs with `alg: none` or without expiry, verbose errors, version-revealing server headers, cookies without Secure or HttpOnly (or SameSite=None without Secure), risky CORS answers (a reflected origin or `*` with credentials, the `null` origin) and answered GraphQL introspection; nothing is sent or changed, and a finding names where something is (URL, parameter, header or cookie name, body), never its value. Flows with findings get **⚑** in the Path cell, and the filter takes `is:finding` and `finding:<kind>`. A new **Findings** view in the strip groups them by kind and app with flow counts and the severity in words (High, Medium, Low, Info); clicking an app shows its flows (`finding:<kind> package:<app>`), **All devices** widens the scope, and **Save report…** writes a Markdown report (summary table, then per kind and app up to 50 flows with method, masked URL, status and where) that quotes no value. The checks start over when the traffic is cleared or a session is opened. Match & Replace scopes refuse `is:finding` and `finding:` (findings are known only once a flow completes).
- Repeater: **Pretty JSON** now indents only a body that is JSON; plain text (a log line starting with `[`, for example) keeps its lines and spaces.
- HAR Redact now also masks session and token parameters by name (`sid`, `session`, `token`, `access_token`, `api_key`, `password` and the like, at any length), and so does "Copy without credentials".
- Traffic: a **Repeater** view, next to Flows and Intercept in the strip at the top of the Traffic tab. **Send to Repeater** (a row's menu, or next to the inspector's request line) opens the request in a new named tab with its **Target** (`https://host[:port]`, the only place the server is named), its raw head, its body (text, or the stored body of the flow for a binary one), **Update Content-Length** (on) and a **Timeout** (30 s, 1 to 180). **Send** (⌘/Ctrl+Enter) goes through the proxy's own connection code (the same refused hosts, upstream proxy and certificate checks as device traffic) and shows the status line, headers and body as plain text (gzip and deflate bodies decoded for display, `br` and `zstd` shown as binary with the reason), with **Pretty JSON**; **Cancel** stops waiting, and a late answer to a cancelled send is never taken for the next one's. **◀** **▶** walk the last 20 sends, **Copy as cURL** copies the shown send's request (built from the tab, never from another store), and every send is recorded as a flow marked ↻ (`is:sent`) on the window's device. A full URL in the request line is refused, and "The Host header says <x>; the request goes to <y>" shows when the `Host` header names another server. Tabs can be renamed (double-click or right-click) and closed (cancelling a send under way; a tab with sends or edits asks first); at most 20 tabs per window, one send at a time per tab, 4 per window and 250 ms between a window's sends. Tabs live in memory only and go with the window.
- Traffic: **Match & Replace**, a new row at the bottom of the Flows view (next to Certificate and Raw capture). **Apply rules** turns it on for every device's proxied traffic (never saved: it starts off every run), and the Flows view then says "Match & Replace is on · N rules · Show rules". The ordered list has an enable box, the name, side and target, **↑** / **↓**, **Edit** and **Delete** (asks first); **Add rule** and **Add from preset ▾** (Remove cache validators, Set the User-Agent, Ask for uncompressed responses, Remove HSTS, Turn flags on in JSON; added turned off). The editor has Name, Side (Request, Response), Target (Start line, Header line, Add header, Body), Literal or Regex, Find, Replace and **Only for** (a traffic filter on what a flow is); a problem shows under its field as you type, with a hint to write `${1}` when a letter or digit follows a group. **Test on the selected flow** shows the flow before and after the rule with the changed lines marked, 300 ms after the last change. Rules are saved in the settings file, and every window lists what is saved. Limits: 100 rules, patterns of 1,000 and replacements of 4,096 characters, bodies up to 1 MiB.
- Traffic: edited flows. The Path cell starts with **✎** for a flow changed by rules or by hand and **↻** for one you sent (the hover says which). The inspector shows "Edited by rules: <names>" and "Edited by you" chips, the notes rules leave ("Rules took too long; forwarded unchanged", "Body rules skipped: …"), what happened at a pause ("Response auto-forwarded after 2 min"), and an **Original** / **Edited** switch per side on the Headers, Cookies, Body and Raw tabs.
- Certificates: Chrome on Research devices now trusts the proxy. Chrome uses its own root store and ignores the system CA store, so the certificate is now also added as a user CA (`/data/misc/user/0/cacerts-added`, which Chrome honours) at Install, Re-apply, turning the proxy on and the install after boot; Chrome is force-stopped when that copy was added or removed, and nothing changes when the same file is already there (also one copied by hand). The copy is removed wherever the system CA is: Stop trusting, revoke, rotate (the old one), another identity, and the boot check of a device you never installed it on; only files whose name and contents are one of the app's certificates are removed. The Certificate section says "Trusted by apps and Chrome", "Trusted by apps; Chrome doesn't trust it yet" (with Re-apply) or "Trusted by Chrome only". Android shows "Network may be monitored" while the user CA is there.
- Traffic: an **Intercept** view, next to **Flows** in a new strip at the top of the Traffic tab (with the number waiting). Switched on, it pauses matching requests (and, if chosen, responses) in a queue with a countdown, opens the oldest in an editor (head and text body), and **Forward** (⌘/Ctrl+Enter, with your edits), **Drop** (the device gets a 502) or **Forward all** sends them on; a refused edit shows its reason under the editor. Settings: **Pause only when…** (a traffic filter), **Requests**, **Responses**, **Skip images, fonts, CSS, scripts and media**, and **Forward automatically after [2] min** (1 to 4). The Flows view says "Intercept is on · N waiting · Show" while it is on, and a live row's menu has **Pause requests like this**. Forward and Drop act only on the item shown in the editor: one that leaves by itself leaves the editor empty with a note until you pick another; invisible characters in a held item are counted under its head.
- Certificates: CA private keys are now kept in files only your user can read, in the data folder's new `keys/` folder (`ca-<id>.key`; 0600 files in a 0700 folder on macOS; on Windows the folder and each file get a protected access list that allows only your user, wherever the data folder is), instead of the macOS Keychain or Windows Credential Manager, so the Keychain no longer asks for your password after every new build. There is no Keychain option; nothing is written to the Keychain any more. A key kept there by 1.0.0 is moved the first time it is needed: read once (macOS may ask one last time: click Allow or Always Allow; refusing leaves it where it was, and the error says so), written to a new file, read back and compared, then deleted from the Keychain or Credential Manager. A key file that is a link, is open to other users or belongs to another user is refused; a new key never overwrites an existing file, and a deleted key's file is overwritten with zeros before it is removed (only when it has one name and is yours). Temporary key files left by a crash are zeroed and removed at the next start. SECURITY.md describes what the key allows (impersonating any site to the emulators that trust it) and where it is.
- Traffic: **Remove HSTS** next to Block QUIC (every device, only while the proxy is on) deletes the `Strict-Transport-Security` header from the device's responses, so sites can't newly mark themselves HTTPS-only; a held response already shows it gone. "Removing HSTS" shows while it is on; each response it changed is marked as edited, with "Remove HSTS" under the rules applied and the server's head kept. It is never saved: it starts off every run and goes off with the proxy, the device's stop and its window's close, and stays on through a listener restart. **Forget HSTS in Chrome…** in the Certificate section (Research devices, asks first) stops Chrome and removes the HSTS list it learned. Sites on Chrome's preload list stay HTTPS-only; with the proxy's certificate trusted, HSTS sites work through the proxy anyway.
- Traffic: the **Certificate** and **Raw capture** sections sit in one footer card at the bottom of the tab, styled like the inspector above it, and are never cut off at any window height. Each is one row (chevron, title, and its status: the certificate's in its colour); clicking anywhere on a row opens it, one section at a time, upward inside the footer up to a capped height with its own scrolling, while the table and inspector keep a minimum height.
- Traffic filter: `body:`, `header:`, `req:` and `res:` look inside messages (text, ignoring case; the first 1 MiB of a body, gzip and deflate decoded; a body that can't be read never matches, even negated), and `is:edited` and `is:sent` find rows a rule or you changed, or you sent from the Repeater or the Intruder. Intercept's "Pause only when" takes the content keys too, on the message being paused. The Flows table now answers them: the app searches the recorded bodies and headers in the background (newest flows first, never blocking the window, and flows that complete later as they come), a line under the filter says how far it has got with a **Stop** button and how many bodies couldn't be searched, and rows show as they are found. The Filters panel has a **Body contains** box (one `body:` token). The search ends with the window or at quit, and starts over when the traffic is cleared or a session is opened.
- Endpoint map: an export now also masks a path segment that hides `;` or `=` behind percent-encoding (`app%3Bjsessionid%3D...`, `password%3Dhunter2`) as `{redacted}`, and folds a two-part token that starts `eyJ` (a JWT without its signature) to `{id}`.

## 1.0.0 (2026-12-16), milestone M3a: traffic and certificates

Traffic and certificates: a built-in HTTPS proxy per device with a Traffic tab (table, filters,
inspector, exports, saved sessions), certificate identities kept in the OS keystore with install,
verify, rotate, revoke and export, host isolation on Research devices, and raw packet capture with
summaries. Known limits: apps targeting Android 17 require Certificate Transparency and refuse the
proxy's CA (flagged, not bypassed); Play Store devices can only trust it as a user CA, which most
apps ignore; the app behind a connection is inferred from the device's connection table and may be
`unknown`; Brotli and zstd bodies are shown encoded; WebSocket and HTTP/2 detail come with M3b, and secure WebSockets (`wss://`) are refused (501) while the proxy is on, so turn it off for apps that need them; QUIC
is blocked or shown, never decrypted; Wi-Fi traffic of a Play Store device started normally isn't
captured; recording on emulators that take only a bare file name relies on the console's error
text; Windows is untested. Screenshots of the new tabs follow after the live run.

- Research devices: **Chrome graphics fix (turn off Vulkan in Chrome)** in the library's **⋯** menu, on by default. On emulator 37 with Android 17 (API 37) on Apple Silicon, Chrome's Vulkan path draws magenta squares and scrambled text; after every boot the app writes Chrome's command line `_ --disable-features=Vulkan` (mode 644) to `/data/local/chrome-command-line` (as root) and `/data/local/tmp/chrome-command-line` (as the shell user, never as root, so no other shell process can turn root's write elsewhere through a link; nothing is ever written, changed or removed through a link, and temporary files of a run that was cut off are cleaned up), and says "Restart Chrome for the graphics fix to take effect." the first time (Chrome is never stopped by the app). A file that already holds anything else, or is a link, is left alone, nothing is written next to it, and the app says "Chrome already has its own command line; the graphics fix was not applied". Turning the fix off removes a file only when it holds exactly that line. The choice is kept per device in its `aemu.toml` (`chrome_fix`, copied by Clone). Play Store devices have no root: the entry is off there with "Needs root (Research devices)".
- Traffic: Wi-Fi traffic is captured again. From emulator 36.5 Wi-Fi goes through a network simulator that neither a boot capture nor **Record** sees; **Research** devices, and every **Start with capture**, now launch with `-feature -WiFiPacketStream`, which keeps Wi-Fi on the emulator's own network (no Wi-Fi Direct or nearby discovery between emulators then). The first start of an existing Research device after this change may cold boot if its snapshot was saved with the other network, and named Research snapshots saved before 1.0 may need a cold boot or come up without Wi-Fi (take new ones). On a Play Store device, whose network differs between a normal start and one with capture, **Start with capture** is a real boot with `-no-snapshot-load -no-snapshot-save`: the capture starts at boot and the device's quick-boot and named snapshots are left alone. A Play Store device started normally keeps the simulator: there **Record** is off ("Start the device with capture to record its Wi-Fi traffic"), and the Raw capture section says what is and isn't captured.
- Certificates: after a Research device boots (cold boot, quick boot, snapshot load, restart, or attaching to one left running) the proxy certificate is installed again by itself, once per boot, but only on a device where you installed it before with **Install certificate**, **Re-apply** or by turning the proxy on; that choice is kept in the device's `aemu.toml` (`ca_installed`, not copied by Clone). A device you never installed it on (or stopped trusting on) keeps none of our certificates: a quick boot or a snapshot load can bring back one from an earlier run, and the check after the start removes it, its own identity's included. Identity changes (default, assignment, rotation) follow the same rule on running devices, also while the proxy is on: they never record the choice for you. A Rotate or Revoke made while the proxy is still being turned on can no longer leave its listener signing with the old identity. A device still offline right after boot is tried once more; what still fails shows as one "Couldn't check the certificate" banner, which goes once a later check works. A re-install after boot says "Installed again after the device started. Restart apps that were already open, such as Chrome, so they use it". A check that outlives its run of the device (it was stopped and started meanwhile) is skipped, and installs are now logged. The Install and Re-apply hover now says "Installs the certificate now and again after every restart of this device, until you choose Stop trusting on this device", and on Research devices the toolbar's Proxy button and the Traffic tab's Proxy switch say "Turning the proxy on also makes this device trust the proxy's certificate". **Stop trusting on this device** in the Certificate section (it asks first) takes the choice back: our certificates are removed from a running device at once, and none is installed after the next boot. Revoking an identity takes it back on every device that used it, so a new default isn't installed there by itself. Changes to a device's `aemu.toml` made at the same moment no longer overwrite each other.
- Screen recording and pcap **Record** work with emulators whose console takes only a bare file name (37.x answers a path with "must be a bare filename"): the start is retried with a random `aemu-<hex>` name, which the emulator writes into the device's own `console_out/` folder (made owner-only first), and the file is moved from there when the recording stops (a pcap into `captures/`, 0600). **Stop recording** while that start is still pending says "Still starting the packet recording" instead of ending nothing, and a device stopped meanwhile still gets what the emulator then writes stopped and saved. Recordings left in `console_out/` (after a crash, a killed app or a failed save, whose error names the file) are removed when the device next starts, and Clone doesn't copy `console_out/`.
- Traffic: **Record** in the Raw capture section records a running device's packets from now on into a pcap file (the emulator console's `network capture start` / `stop`). While it records, a red dot, the time so far and the growing file size show, with **Stop recording**. The emulator writes into a fresh private temporary folder without spaces; on stop the file moves into `captures/<device>-<yyyymmdd-hhmmss>.pcap` (owner-only) and is listed with Summarize and Show in Finder. Stopping the device or quitting stops and saves it, and the file is kept if the emulator dies. Record is refused, with the reason on hover, while the device isn't running, captures from boot, or (attached at startup) may still be capturing.
- Traffic: a **Filters** panel under the filter field (closed by default, remembered; its title counts the filter's tokens, such as "Filters (3)"): **Methods** checkboxes, **Kind** chips (All, HTML, Scripts, CSS, Images, Fonts, Media, JSON, XML, Other), **Status** checkboxes (1xx to 5xx, No response, Errors only, TLS rejected), **Host** and **Path** search boxes, the **App** list (moved here from next to the field), a **Device** list in All devices mode, **Response size** and **Request size** ranges (B, KB, MB), a **Duration** range in ms, **Protocol** and **Scheme** lists, and **Reset filters**. The filter text stays the one filter: every control only adds, changes or removes its own tokens and reads its state back from the text, so typing and clicking agree, and tokens it can't show stay as typed. New tabs start with an empty filter, so every CONNECT row (a TLS-rejected, refused or uninspected connection) stays visible. `is:tunnel` matches a CONNECT row whose TLS was decrypted (as in an opened session; the live proxy records only its requests), and `scheme:tunnel` finds tunnels passed on without being inspected.
- Traffic: new filter keys `kind:` (html, script, css, image, font, media, json, xml, doc, binary, other; from the content type, else the path's extension), `size:` and `reqsize:` (`>`, `>=`, `<`, `<=`, `=` with b, k(b), m(b)), `duration:` (ms or s), `path:`, `scheme:`, `proto:` (h1, h2, quic) and `status:none`; `method:` and `kind:` take comma lists, and `method:other` is any uncommon method. The **ⓘ** help lists them.
- Traffic: **Columns** over the table (and on a right-click of a column title) turns columns on and off, with **Reset columns**; at least one stays on, and the choice is kept in the settings for every device. A new **Kind** column shows the kind of file.
- Traffic: HTML, XML and JSON bodies and the inspector's **Raw** view are coloured (tags, attributes, comments, doctypes and entities; JSON keys, strings, numbers and literals; the HTTP start line and header names), in both themes. Colours only: the text is made plain first, nothing is interpreted, and past 256 KiB it stays plain.
- Certificates: the Traffic tab's **Certificate** section shows which identity the device uses (**Default** or one of its own), whether it trusts it ("Trusted as a system CA", "Trusted as a user CA by the browser", "Not trusted", "Trusted, but rotated: re-apply", "Revoked certificate still present"), and **Install certificate** / **Re-apply** (Research devices, with progress, the failed step named by the button, and "Restart the browser or app to pick up the new certificate." after it worked), **Install guide** (Play Store devices: the certificate is copied to Download, Settings opens, numbered steps and a plain note that most apps ignore user CAs) and **Verify** (off with "Turn the proxy on to verify" while the proxy is off). On Android 17 it notes that apps targeting it require Certificate Transparency. While the proxy is on and the device doesn't trust its certificate, a line over the table says "Apps and the browser will show certificate errors until this device trusts the proxy's certificate." with the button to fix it, and the section opens by itself.
- Certificates: **Settings → Certificates** (also **Certificates** in the library footer) lists the identities with status, dates and devices, and offers New, Rename, Set as default, Rotate, Revoke and Remove (the last three ask first; Remove only for rotated or revoked identities), Export certificate (PEM or DER) and Export private key… (PKCS#12 behind the warning and a password of at least 12 characters typed twice, wiped when the dialog closes). Unavailable actions are off with the reason. A debug build started with `AEMU_KEYSTORE=memory` keeps keys in memory and says so ("Test key store").
- Traffic: the **inspector** under the traffic table, in a split you can drag. It shows the row clicked last ("Select a request to see it here" with none) with the request line (method, full URL, HTTP version; "QUIC (not decrypted)" for QUIC) on every tab, and the tabs **Overview** (status, protocol, device, app (inferred), content type, sizes, duration, and the request and response headers at a glance), **Headers**, **Query** (decoded parameters), **Cookies** (`Cookie` and `Set-Cookie` with attributes), **Body** and **Raw**, each for the request or the response. Bodies are read in 1 MiB pages (**Load more**); JSON and XML are indented (no XML entities expanded), HTML is plain text (never rendered), form bodies list their fields (multipart: each part's headers and size), binary bodies show type, size, SHA-256 and a 4 KiB hex preview, gzip and deflate bodies offer **Decode** (Brotli and zstd: "not decoded"). Secret-looking parts of headers and text bodies are highlighted, with the kind (never the text) on hover. A request that goes away while shown (Clear, a closed session) says "This request is no longer available".
- Traffic: the inspector reads a body that grows while it is shown at most twice a second, and then only its new part (a row that changed without its body changing reads nothing), and builds the Raw view and a request's form fields once per version of the flow instead of on every frame, so a stream of small chunks no longer stalls every window. An image preview belongs to the side it was made for and never shows under the other one. A failed HAR export or decode no longer resets the Proxy switch or hides the proxy's own error, and **Block QUIC** is off while a proxy switch is under way. **Manage certificates…** in Settings keeps your unsaved changes: Settings comes back when you close Certificates.
- Traffic: **image preview**. A PNG or JPEG response body shows **Show image**, never automatically; it is decoded in the background with hard limits (16 MiB in, 4096 × 4096 pixels, 64 MiB while decoding), and the format is read from the bytes. Other image types show their facts only. New dependency: `image` 0.25 with only its `png` and `jpeg` features (MIT or Apache-2.0), which adds `zune-jpeg` and `zune-core` (MIT, Apache-2.0 or Zlib).
- Traffic: **exports**. A row's context menu has **Copy URL**, **Copy as cURL (bash/zsh)** and **Export selected as HAR…**; **Export HAR…**, **Save session…** and **Open session…** sit over the table. Flows with credentials, or with bodies that can't be checked for them, ask first and say which (credentials found; bodies left out), with **Copy without credentials** / **Export without credentials** and a separate **Include them**; the HAR check runs in the background. A cURL copy the request can't make safely says why. A session is never saved over an existing file. A saved session shows the banner "Saved session: <name> — read-only" with **Close session**. What an export, copy or save did, or why it failed, shows next to these buttons, not only as a banner. A HAR export is checked again when the file is written: when the traffic shown changed since the check (another session shown, a session closed, or cleared) nothing is written and it says "The traffic changed; export again" (Save session likewise); credentials that appeared after a check that found none are left out, and it says so. Only **Include them** writes credentials.
- Traffic: **filter by app**. An **All apps** list (in the Filters panel) offers the apps seen in the rows (sorted, at most 200, each marked "(inferred)") and `unknown`; picking one sets a single `package:` token and keeps the rest of the filter, **All apps** removes it, and a typed `package:` token shows in the list. On a Play Store device it is off: "App names need root (Research devices)".
- Traffic and Logcat: an **ⓘ** at the end of the query field explains every filter on hover (or a click), made from the query parsers' own keys, so it can't drift from them. Logcat's help now lists `is:secret`; the old **Syntax** entry of the Saved menu is gone.
- Traffic: the developer panel's new **Traffic** tab (after Logcat). **Proxy** switches the device onto the app's proxy and shows its loopback port; **Block QUIC** switches the UDP 443 block on a Research device (off with the reason on a Play Store device). The table lists the recorded requests as they come (time, device, app, method, host, path, status, type, protocol, request and response size, duration), this device's by default or **All devices**, sorted by any column (stable), filtered by the traffic query with bad tokens named under the field (**Errors** and **TLS rejected** quick filters, **×** to clear), and follows new rows until you scroll up. Rows can be selected with click, Shift-click (range) and ⌘-click or Ctrl-click (add or remove). The **App (inferred)** column is a best guess, and a line under the switches says so (on Play Store devices: "App names need root (Research devices)"); TLS-rejected rows are labelled from the device's current certificate status. **Clear** asks first and is off while a saved session is shown. The tab also shows the device's host isolation, the proxy's errors and a dismissible notice when a proxy set outside the app was left alone, and the **Raw capture** section at its bottom. Everything from the traffic is shown as plain, cut text. The toolbar gets a **Proxy** button between Install APK and Developer tools (⌘⇧P, Ctrl+Shift+P; filled while on); in a landscape phone window the toolbar's buttons are now two points smaller so all ten fit. **Settings → Proxy**: the upstream proxy with presets (Burp Suite and mitmproxy `127.0.0.1:8080`, HTTP Toolkit `127.0.0.1:8000`, or Custom), an upstream CA file, "Accept invalid upstream certificates" (asks first, warned) and the Block QUIC default; a host that isn't this computer shows "Traffic will go to another computer", and the core's own check is shown (and checked again only when the settings change, since it reads the CA file).
- Logcat: **quick filters** under the query field. **Errors**, **Warnings**, **Crashes** and **Secrets** (with the number of lines that look like they hold a secret, never their text) each add or remove one token of the query (`level:error`, `level:warn`, `is:crash`, `is:secret`) and keep the rest of it; Errors and Warnings exclude each other, and a chip lights up when its token is in the query, also when typed by hand. **×** (Clear filters) empties the query and sets the level back to Verbose.
- Traffic: **Start with capture** (the library's device menu, and a stopped device's window) starts a device with the emulator's `-tcpdump`, writing its raw traffic from boot to a new owner-only `captures/<device>-<yyyymmdd-hhmmss>.pcap`; Restart starts without capture. A device's captures can be listed, summarised in the background with Cancel (conversations, with UDP 443 as "QUIC (not decrypted)", and DNS queries), shown in Finder or Explorer, and deleted after a confirmation (not while being written); only regular `.pcap` files directly inside the captures folder are accepted. The list and summary appear in the Traffic tab once it lands.
- Traffic: a packet capture (pcap or pcapng, Ethernet or raw IP) can be summarised into conversations (TCP and UDP, both directions, UDP 443 flagged as QUIC) and DNS queries (names sanitised, first answer). Capture files are treated as hostile: at most 2 GiB read, 5 million packets, 50,000 conversations, 20,000 DNS names, names of at most 255 bytes, 128 compression jumps; a record or block over 1 MiB, or a damaged structure, is an error, while a limit, a cancel or a cut-off file keeps the partial summary marked truncated. New dependency: `pcap-parser` 0.17 (MIT or Apache-2.0).
- Certificates: certificate identities, each a local CA (ECDSA P-256, valid two years, `pathlen:0`) whose private key is stored only in the OS keystore, added as a new item (an existing item under the name is never taken over) labelled "AndroidEmulator CA private key". The public certificate and a list of identities live in the data folder's `certs` folder (owner-only). Identities can be renamed, rotated (the old key is deleted), revoked and removed; a key that has gone missing is reported, never silently replaced. The data folder also gets owner-only `captures` and `tmp` folders.
- Certificate exports: an identity's public certificate as PEM or DER, and, for an active identity only, its private key in a PKCS#12 file encrypted with a password of at least 12 characters typed twice (PBES2 with PBKDF2-HMAC-SHA256 and AES-256-CBC, 600,000 iterations, and an HMAC-SHA-256 MAC with as many; no legacy RC2 or 3DES), behind the warning "Anyone with this file and its password can intercept traffic of every device that trusts this certificate. Keep it private and delete it when done." Exports are new owner-only files at the chosen path, never replacing an existing file or following a link there, and appear only once fully written. The password is wiped from memory after use and never shown in logs or error text. New dependency: `p12-keystore` 0.4 (MIT or Apache-2.0, without its legacy-encryption feature), which brings RustCrypto's `pkcs12` 0.2.0-rc and `cms` 0.3.0-rc pre-releases.
- Certificates on devices: a default identity and a per-device choice are kept in `settings.toml` (as ids; the Settings dialog never overwrites them). Whenever a Research device with an identity comes up (start, attach to a device left running, snapshot load), the app checks after boot whether Android trusts its certificate as a system CA and installs it only when it doesn't (or when a certificate of ours it shouldn't hold is still there); rotating an identity re-installs on running Research devices, revoking removes it from them, and choosing another identity for a running device applies it at once. A failed install names the step that failed (for example "Couldn't bind the certificate folder into zygote64"). Play Store devices are never rooted for this: their status is unknown until Verify, and a guided install copies the certificate into Download and opens the security settings. No identity is ever created when a device starts, and the app reaches the macOS Keychain only through explicit certificate actions.
- Traffic: a bounded store for the proxy's flows. It keeps at most 50,000 flows (the oldest are dropped and counted), bodies in memory up to 256 KiB each and 128 MiB together, larger bodies in owner-only files in a private temporary folder up to 64 MiB each (beyond that they are cut and marked), at most 200 headers and 64 KiB of headers per side, and URLs up to 16 KiB; everything but bodies takes at most 256 MiB of memory together (beyond it the oldest flows are dropped). Body files take at most 4 GiB of disk together (the oldest flows go first, then a body is cut), at most 64 are written at once, and nothing is spilled while less than 1 GiB of disk is free. Body files are written by a background writer, so a slow disk cuts a body instead of stalling traffic; they are removed when flows are dropped or cleared and when the store closes. A decoded copy of a body is kept through the same 64 MiB cap. Bodies are read back in pages for "Load more".
- Traffic: a device can be switched onto the proxy while it runs. Turning it on uses the device's certificate identity (a default one is made only by this action), installs the certificate first on a Research device, starts a listener on 127.0.0.1 and points Android's global `http_proxy` at it (`10.0.2.2:<port>`); on a Research device QUIC (UDP 443) is blocked too, which is on by default and can be switched (a Play Store device can't: it needs root). Turning it off sets `http_proxy` to `:0` first (Android drops a global proxy at once only for that value), then deletes `http_proxy`, `global_http_proxy_host`, `global_http_proxy_port` and `global_http_proxy_exclusion_list` and removes the QUIC block (also one that failed half-way, such as IPv4 blocked and IPv6 refused). A server that sends nothing for 3 minutes after the proxy last wrote to it gets the request a 504, so long polls and hanging GETs keep working. The proxy goes off before a device is stopped or restarted, when its window closes and at quit (each waits at most 3 seconds); when a device exits or is lost its listener stops. Before it writes a proxy value the app notes it in an owner-only file under `proxy` in the data folder; when a device comes up with the proxy off, its value is cleared only when it is the one noted (left over from a crash), and only after checking that the device is still the same one. A host proxy set outside the app (such as `10.0.2.2:8080` for Burp) is left alone, with a notice. A snapshot load puts an active proxy back. Rotating, revoking or reassigning an identity, or changing the upstream proxy, restarts the listeners that sign with it on a new port while the old one keeps running until the device has moved (if the move fails, the old listener stays and the error is shown), or turns them off when it can no longer be used. Verify now opens a check page in the device's browser and reports "Verified in the browser" when the proxy sees it, or why not after 20 seconds. Gzip and deflate bodies can be decoded on request (up to the body cap, so a compression bomb stops there; Brotli and zstd are named, not decoded). An upstream proxy (host, port, an extra CA file of at most 1 MiB that must hold PEM certificates, and accepting invalid upstream certificates) is kept in `settings.toml` and applied to running listeners. Leftover flow, database-copy and pull folders from an app that ended abruptly are removed at the next start.
- Traffic: on a Research device each proxied connection is labelled with the app that probably opened it (an inferred, best-effort label). When the proxy accepts a connection the app reads the device's TCP tables as root (at most four times a second per device, at most 2 MiB). Two seconds later it pairs the connection with a device socket to the same listener port, first seen within two seconds of it. Pairing is one-to-one, and it happens only when every such socket belongs to the same app. A connection whose app the device no longer shows, or more connections than sockets, makes the whole window `unknown`, so one app's traffic is never put down to another; the uid is named from `pm list packages -U` (read again on a miss at most every five seconds), and a uid that several packages share shows as `uid <n> (shared)`. When the app can't be told, and always on Play Store devices (which are never read), the connection is `unknown`.
- Traffic: a traffic filter (`host:api.example.com -method:GET status:4xx`, `device:`, `package:` with `unknown` for flows whose app isn't known, `type:`, `is:error`, `is:tls-rejected`, quoted values, bare words matching the URL; at most 500 characters, a bad token is named and skipped) and a stable sort by any column. HAR 1.2 export of chosen flows to a chosen file (written off the main loop to a new owner-only file that then replaces the target whole, never through a link; at most 4 GiB; text bodies as text, others as base64, cut bodies marked `_truncated`, with `_device` and `_package`). "Copy as cURL (bash/zsh)" builds a command with every value single-quoted; a control character in the method, URL or a header (one a terminal acts on while pasting, such as Ctrl-C or Escape), or an invisible format character (a direction override or isolate, a zero-width character: the pasted command would read differently from what runs), refuses it with a pointer to HAR, and Copy URL refuses both too, and a body that is binary, compressed, cut, over 64 KiB or holds control characters becomes a comment. Both can leave credentials out: `Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie` become `[redacted]`, as do other header values, path parts, query values and cookie or query names the secret rules flag (also percent-encoded), and a body they flag is left out with a note; a body that can't be checked (compressed without a decoded copy, or not text) is left out too. New dependencies: `serde_json` and `base64` (both already in the build).
- Traffic: the traffic shown can be saved as a session file (`.aemutraffic`, a zip with `manifest.json`, `flows.jsonl` and the stored bodies; a new owner-only file, never replacing one or following a link, removed again when saving fails; at most 4 GiB) and opened again as a read-only view while the proxy keeps recording, until it is closed. A session file holds only what the flows carried, never a key. An opened file is treated as hostile: only our own entry names are read, never extracted to a path, and every read is capped (110,000 entries, 64 KiB manifest, 256 MiB flow list, 1 MiB per line, 64 MiB per body, 4 GiB in all); a newer format version is refused and named, and lines, records or bodies that are damaged or don't fit the store's limits are skipped and counted. The loaded flows keep the store's memory and disk budgets, and their temporary folder is removed on close (and at the next start after a crash).
- Security: host isolation on Research devices. Inside the emulator 10.0.2.2 is this computer's loopback, so a device's apps could reach the app's private adb server and the emulator consoles and gRPC ports. Research devices now get an iptables rule set (IPv4 and IPv6) as soon as adbd answers, and again after boot. It refuses those ports, the user's own adb server (5037) and the ephemeral range where the proxy's ports live; the DNS aliases 10.0.2.3–10.0.2.6 and fec0::3 are refused everything but port 53. While the proxy is on, it refuses everything on the host alias except the device's own proxy listener (allowed before the device is pointed at it, and both ports while the listener moves). A device whose rules couldn't be set (adb unavailable too) says "could not apply" with the reason; one where only the IPv6 rules failed says so and that the IPv4 rules are active. Play Store devices have no root, so no rule can be set there: this and any root or iptables failure are reported as "host isolation unavailable" with the reason, and the proxy still works.
- Security: private keys in the OS keystore (the macOS Keychain, Windows Credential Manager) under the service `io.github.jozeta.androidemulator`. Secrets are at most 2,048 bytes, wiped from memory when no longer used and never shown in logs or error text.
- Security: the log file is redacted. Every entry in `logs/app.log` is checked whole against the secret rules, and whatever they match, including whole PEM private-key blocks over several lines, is written as `[redacted]`; only then is an entry longer than 64 KiB cut and marked `…[cut]`. The emulator's own log files are not redacted.
- The password and key rule also finds escaped forms such as `\"password\":\"…\"` and `token=\"…\"` (in Logcat, the secret search and the log file).
- Files: items whose names hold a zero-width joiner or non-joiner (Persian and emoji names) can be deleted and renamed again; only a new name (a rename target, a new folder) is still refused when it holds direction-control or invisible characters.
- Files: the path field shows the plain form of a path that holds characters that don't show; editing such a path by hand is refused with a reason (pick it from the list instead).
- Closing or losing a device lets a running folder pull clean up its temporary folder instead of cutting it off.
- Pulled folders: files that Windows or macOS act on by themselves (shortcuts and search or library files such as `.lnk`, `.url`, `.scf`, `.library-ms`, `.searchConnector-ms`, programs and scripts such as `.exe`, `.bat`, `.vbs`, `.command`, and `desktop.ini`) get `.txt` added, so they stay plain text. Extracted files never get an exec bit.
- Database copies are removed again, off the main loop, after a short wait when Windows still holds a file.
- A second database that can't open because two are still busy now says "Wait a moment or restart the app."

### Changed

- The Proxy button in the device toolbar is drawn in the muted colour while the proxy is off (it stays clickable) and in the normal colour, with the globe filled, while it is on.

### Fixed

- Logcat: with Wrap off, the list stuck to the bottom ended well above the bottom of the window, leaving an empty strip under the newest line. Every row is now drawn exactly as tall as the list counts it, so the lines fill the whole view.
- The adb tab's output and the Files tab's secret findings ended short of the bottom when scrolled to the end, in the same way; their rows are now drawn exactly as tall as the list counts them too.
- Logcat: the secrets badge only ever turned its filter on. A click replaced the whole query with `is:secret`, a second click did nothing, and once Clear (or the ring buffer) left no secret line the badge vanished while the filter stayed. Its replacement, the Secrets quick filter, turns `is:secret` on and off without touching the rest of the query, and stays clickable while the filter is on.
- With Google's platform-tools 37 the certificate check (and every other device script, file copy, database copy and backup) failed every time with "the device didn't run the script": adb 37 quotes `exec-out` arguments itself, so ours were quoted twice and the device's shell got `'-c'`. Device commands now go to adb as one quoted command line, which every adb version passes on unchanged. A device answer without its end marker now says "the device's answer was incomplete".
- A Research device that starts from a quick-boot snapshot no longer reports "Couldn't check the certificate … the device didn't run the script" when adbd restarts during the first check: a check cut off that way, or one that finds the device offline for a moment, is run once more after the device answers again and root is confirmed (installs are never repeated). The library shows one banner per problem: the same error replaces the old one, a failed check's banner goes when the device's next check succeeds (other certificate errors stay), and a device's certificate errors go when it stops or starts again.

## 0.3.0 (2026-12-16), milestone M2b: researcher tools

Researcher tools on top of the developer tools. Known limits: the signing digest shown is what PackageManager reports, not a certificate hash; `%CPU` is an average since the process started; the SQLite browser works on a copy, not the live file; the clipboard needs an emulator image with a clipboard service; backups on Android 12 and later leave out apps that aren't debuggable.

- **Logcat query bar.** One field replaces the App, Tag and Text fields: `tag:Foo -message:noise level:warn age:5m is:crash`, regular expressions, and `package:mine` for the app context. Bad tokens get inline hints, a query with problems can't be saved, and the query applies after a short pause in typing. Queries can be saved (a Saved menu, kept in `settings.toml`, which is owner-only from creation and written one save at a time) and a Syntax help explains the keys. Process starts and ends that `system_server` logged show as marker rows (lines claiming to be from it but coming from another process are dimmed and ignored); crashes and ANRs are grouped with a coloured bar, a badge and dimmed stack lines, with Previous and Next crash. Lines that match the secret rules have the match highlighted (the hover names the rule, never the text), and a badge counts them and shows only them (`is:secret`). A Buffers menu switches between main, system, crash and events (fixed names only; the stream restarts with a marker). Rows can be selected (click, Shift-click, arrow keys) and copied as plain text, at most 5000 lines; Copy is on only while a selected line is still in the log.
- **Secret detection rules.** JWTs, bearer tokens, password and key assignments, AWS and Google keys, private key blocks and email addresses, kept in one place for the host and the device (`grep -E`). Matches are ranges, never text.
- **App context.** **Use as app context** (in an app's menu or Details) scopes Logcat, Processes and Files to one app; a chip next to the tabs shows and clears it, and Files gets quick links to the app's data and storage folders. It is per device window and ends when the device stops or a snapshot is loaded.
- **App details.** **Details** on an app opens a card read from `dumpsys package` (at most 2 MiB): version, target and minimum SDK, UID, installer, install and update times, code path, data folder and signing digest, with Debuggable and allowBackup (and Test only, System) chips, and a Data section that opens the app's folders in Files. Only the package's own section at the framework's indent is read, every value is capped and made plain, and a report that looks forged (repeated fields, unexpected lines, a second package block, forged permission lines) is marked and shows no flags. Whether an app is debuggable comes from `run-as` on the device. A report longer than its limit gives a card marked "Partial".
- **Permissions and app ops.** The Details view lists install-time and runtime permissions (runtime ones can be granted or revoked) and the app ops with a mode menu (allow, ignore, deny, default, foreground). Names and modes are checked before any command is built; every change is confirmed in a question that stays above the list however far it is scrolled, the lists wait while a change runs, and the list is read again afterwards. A forged report makes the lists read-only.
- **App backups.** **Back up data** asks the device for the app's own backup (`bu backup -noapk`; you confirm on the device screen, with no password) and unpacks it with the app's own parser into a new private folder `backup-<package>-<time>` in the exports folder: versions 1 to 5, unencrypted, at most 2 GiB in and 2 GiB inflated, links, special files and unsafe names skipped and counted, at most 100,000 items. The notice gives the counts, says when the stream ended early and when only the manifest came. While the device waits the section says so, with **Stop**; one backup runs at a time, a backup stopped at once never says it waits, and one stopped while it was being published is removed. Nothing is ever restored; the adb tab still refuses `backup` and `restore`.
- **Files table.** Name with a glyph per kind (a link's target dimmed), Size, Modified and, with **Columns**, Mode, Owner, Group and SELinux label; folders first; click a title to sort. The actions for the selected row are in a bar above the table (Open or View, Pull, Rename…, Delete…, and Copy path in its **…** menu); double-click or Enter opens a folder or views a file. Device names show as plain text in the rows, the path buttons and the "Opening…" line, and Copy path is off for a path holding direction-control or invisible characters.
- **Delete, rename and new folder.** Allowed only in app and user storage (below `/sdcard`, `/storage/emulated/<n>`, `/data/media/<n>`, `/data/local/tmp` and an app's data folder, never these folders themselves). Each change is one device script that enters the folder with `cd -P`, checks the real folder and only then acts on `./<name>` (`rm -rf --`, `mv -n --`, `mkdir --`), so a link or a swapped folder can't lead out and no name acts as an option. Bad names (`/`, control characters, `.`, `..`, empty, over 255 bytes) are refused, and a new name (a rename target, a new folder) is also refused when it holds invisible or direction-control characters (existing names may hold them, such as the joiners in Persian and emoji names), a rename never replaces an item, and every delete asks first, naming the item (and saying everything inside a folder goes too). A debuggable app's data on a Play Store device goes through `run-as`.
- **File viewer.** View (or double-click, or Enter) reads the first 4 MiB of a file: text, hex, indented XML and JSON, and a table for `shared_prefs`. One device script reads it with an end marker, so an error message can't pass as the file. Everything is plain text: XML is parsed without entities or DOCTYPEs, the JSON indenter is a bounded single pass, the views are virtualised, and one file at a time is prepared per device.
- **Find.** Files modified in the last 5 minutes, 1 hour, 1 day or N minutes (1 to 10,080) under the folder on show, and a search for secrets with the shared rules (`grep` on the device, framed per file with NULs, each hit checked again on the computer; excerpts of 120 characters shown only in the findings list; at most 2,000 findings, 1 MiB and 60 seconds, **Stop** ends it). Neither runs on `/`, `/proc`, `/sys` or `/dev`. A refusal, such as `run-as` on an app that isn't debuggable, is told apart from "nothing found", and device errors are plain text. The rows stay one line, cut with an ellipsis; click one to open the file.
- **SQLite browser.** **Open as database** in the viewer copies the file and its `-wal` (never `-shm`) into a private folder (owner-only, at most 256 MiB, through `run-as` where needed) and opens the copy read-only on a worker thread: tables with row counts, 100 rows a page, sort by a column title, an SQL section (one read-only statement, Run, Stop, 5-second limit, capped rows and cells) and **Export CSV** (formula-looking text gets a leading `'`). A long cell shows its whole value (up to 2,000 characters) when the pointer rests on it. The copy is deleted on Back, when the window closes and when the device stops; stale copies are swept at the next start. A query that doesn't stop in time keeps running in the background until its current step ends or the app quits.
- **Processes.** A table with a sticky header, sortable and resizable columns, **CPU %** and **Mem MB**, a **Tree** view (expand and collapse, at most 5000 rows and 64 levels, loops of parents shown at the top level) and **This app only**. Stop app… and Kill… are in a bar for the selected process, in the same order as in the detail pane, and both ask first. The detail pane (Enter or double-click) shows the command line, user ID, package, parent, open ports and open files, with Logcat for this PID, Stop app, Kill, Refresh and Close; one device script reads `/proc`, split at a per-call marker, with every list capped and cut answers said. Stop app is offered only for the package the device verified for the process's uid and only when it is the listed process's own (a pid reused between the list and the answer offers nothing).
- **Narrow panels.** The Processes and Files tables leave columns out by priority so Name keeps at least 120 points and say what they leave out; the Shell toolbar and the adb buttons wrap.
- **Shell sessions.** Up to 4 sessions per device in a tab strip, each with its own adb child, terminal, scrollback and search. **Search** (⌘F, or Ctrl+Shift+F) searches the scrollback and screen within fixed limits; **Save transcript** writes the output as plain text (at most 16 MiB); a **History** menu pastes an earlier command without running it, and **Clear history** asks first. Only lines typed visibly at the prompt are kept (a password typed with echo off never is).
- **adb tab.** Up and Down walk the history; **Tab** completes adb commands, device commands, subcommands and app names; a **Presets** menu and **Run** sit beside the input, and every line goes through the same checks as typed text. **Clear history** asks first.
- **Command history.** With the new setting **Remember command history** (off by default) the core keeps the adb and Shell tabs' lines in `history/adb.txt` and `history/shell.txt` (owner-only, at most 500 lines). One strict rule decides what is written, and applies again when a saved file is read: reading commands with plain words in full, other known commands only up to their verb (`shell input …`), and nothing for lines that look like they hold a secret. Turning the setting off deletes the files. No history text is logged.
- **Clipboard.** A **Clipboard** section in the adb tab reads the device clipboard (when it opens and on **Refresh**) and sets it (**Set on device**, at most 4 KiB, read back to confirm), through the emulator's gRPC only; the computer's clipboard is never read or synced. Device text is made plain and capped, and clipboard text is never logged.
- **Lifecycle and privacy.** Quitting stops running transfers, and waits up to 1 s for shells still opening and refuses them afterwards, before the app's adb server is stopped; closing a device window also stops a running secret search; a cancelled copy stops showing progress at once; a copy asked for a device that has just stopped fails with a message. `settings.toml` is written through a newly created temporary file only. File contents, shell input and output, adb output, typed commands and command history print only their sizes in debug output.
- **Dependencies.** New: `regex` (MIT or Apache-2.0), `egui_extras` 0.38 (MIT or Apache-2.0, without default features), `rusqlite` 0.44 (MIT) with bundled SQLite (public domain; building it needs a C compiler); `flate2` (MIT or Apache-2.0) and `quick-xml` (MIT) are now direct dependencies of the core.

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
