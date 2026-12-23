# Highlights Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One app-wide list of search words (plain text or regex, case on or off, a colour, on/off). Every match is highlighted wherever the app shows the text: Logcat, Traffic (URL, headers, bodies), Findings, Frida runs and traces, App analysis, Apps, Processes, Files, Shell and adb. A new **Highlights** tab in each device window lists its device's matches by word, then by source, with counts, a time, a snippet and a Jump button. A badge on the tab counts new matches.

**Architecture:** All UI-free logic goes in a new `aemu-core` module folder `highlights/`. `mod.rs` holds the word model, checks, settings, the command and the events. `matcher.rs` holds the compiled `Highlighter` (one `RegexSet` plus one `Regex` per word) and the paint runs. `matches.rs` holds the match list: buckets per word and source, a ring with a "more" count, snippets and jump targets. `traffic.rs` is a background worker, modelled on the `findings` worker, that matches every completed flow of the store shown (URL, headers, bodies through `analysis::body_with_info`). The app reaches all of it only through `aemu-core` re-exports. The app matches the sources it already holds (Logcat lines, adb output, the Shell screen, Frida runs, traces, app reports, Findings, Apps, Processes, Files) with the same `Highlighter` and paints every source through one helper, `panels/marks.rs`, that turns text plus marks into an egui `LayoutJob`.

**Tech Stack:** As M5 (Rust 1.100, edition 2024, eframe/egui 0.38, tokio 1.54). The `regex` crate is already a workspace dependency of `aemu-core`. **No new crate in `Cargo.lock`.** The colour picker is egui's own `egui::color_picker::color_edit_button_srgba`.

**Spec:** The owner's request and answers below. There is no separate design spec; this plan is the authority for scope. Decisions not to reopen are in `CLAUDE.md` (Decisions, Principles, Working agreements). House style follows `docs/superpowers/plans/2026-12-17-m4-app-analysis-frida.md`.

> Owner's request (2026-12-18, verbatim): "add the ability to add search words, if that word or phrase shows upp in any part of the app is should be highlighted, this function should support regexp, choosing difrent colors, also it should list the items that are matching and have a jump to function."
>
> Owner's answers (2026-12-18):
> - **Sources:** Logcat lines; Traffic URLs and headers; Traffic bodies (decoded text, capped per body); everything else shown (Processes, Files listings, Apps, Shell and adb output, Frida output and traces, App analysis, Findings).
> - **Scope:** one list for the whole app, saved in the app's settings and applying to every device window. Each word has text or regex, case on/off, a colour and an on/off switch. Words that look like secrets (`redact_secrets` would change them, the rule `ui_state` `bounded()` uses) are not saved to disk: they are kept for this run only and marked so.
> - **Placement:** a new "Highlights" tab in the device panel: the word list editor on top, then the matches grouped by word, then by source (Logcat, Traffic, …), with counts, a time, a snippet and a Jump button. A badge on the tab shows new matches.

## Starting state and branch

- Branch `m5-assessment-workspace` (worktree `.claude/worktrees/m2`), on top of 24377f4. Work on a new branch `highlights` from the M5 head once the M5 task in progress has committed. This plan does not bump the version. Its entries go under "Unreleased", and the next release task bumps the minor version (new features).
- **Other work in progress:**
  - M5 tasks are changing `aemu-core` `workspace/` (and with it `lib.rs`, `commands.rs`, `state.rs`, `supervisor.rs`). This plan never edits `workspace/`. Before T2 and T4, which edit `lib.rs`, `commands.rs` and `state.rs`, wait for the M5 task in progress to commit, then rebase. Never stage M5 files.
  - Another agent is redesigning `aemu-app` `panels/processes.rs` (a context menu and a process tree). **T10 (Processes, Files, Apps) starts only after that work has landed.** Read the new `processes.rs` first and keep this plan's meaning on the new rows.
- **Before each task, read the current code of the files it modifies.** The existing names used here come from 24377f4:
  - core: `Settings`, `SettingsFile`, `Settings::{load, save}`, `components::update_settings` (carries `saved_filters` and `match_replace` from the live settings), `Command`, `Event`, `Event::FindingsChanged`, `CoreHandle::{flows, findings, traces}`, `findings::{Findings, Job, Work, CHANGED_EVERY, BATCH, POLL, PULL, QUIT_WAIT}`, `proxy::Shown`, `analysis::{body_with_info, ANALYSIS_BODY, AnalysisBody::search_text}`, `secrets::{redact_secrets, REDACTED}`, `sanitize_line`, `sanitize_text`, `FlowStore::{detail, ids}`, `FlowSummary::device`, `TraceStore::{traces, trace_page}`, `RunUpdate`, `RunView`, `AppReport`, `FindingsSnapshot`, `Finding::detail`;
  - app: `PanelKind` (`ALL`, `label`), `panel_availability`, `Tools::{open, show_line, on_update}`, `LogBuffer::{push, index_of_seq, first_seq}`, `SecretInfo`, `Hit`, `ROW_LIMIT`, `LogcatView::show_line`, `TrafficView::show_flow`, `Inspector::tab` / `InspectTab`, `highlight::line_job`, `theme::{Palette, palette_of}` (the WCAG `luminance` and `contrast` in its tests), `table::{show, mono}`, `Terminal`, `Line::columns`, `AdbTab::push_output`, `FridaTab::last_error`, `TraceSource`, `traces::SCAN_CHUNK`, `apps.open_in_files`, `context.rs`, `App::sync_windows` (`set_saved_filters`, `set_rules_settings`).
  - Where a name differs, use the real one and keep this plan's meaning.
- **Execution order is strict.** T1–T4 build the core in sequence. T5 and T6 depend on T1–T3. T7–T10 each edit `panels/mod.rs` (`Tools::jump`, feeding). T11 is last. Never run tasks of this plan in parallel.

## Pre-flight findings (code at 24377f4)

- **P-1 Logcat lines live in the app, not the core.** The core streams them (`ToolUpdate::Logcat`, flow-controlled), and `LogBuffer` makes them plain (`sanitize`), numbers them (`seq`) and keeps the newest 20 000. Ranges have to be computed on the text as shown, and only the app has the `seq` a jump needs. So Logcat is matched in the app when lines arrive, in the same place the secret hits (`SecretInfo`) are computed today (**decision 6**). The log streams only while the developer panel is open (`ensure_started`), and the Highlights tab says so.
- **P-2 The flows live in the core's bounded `FlowStore`,** with spill files, and only the core can read bodies (`analysis::body_with_info`: decoded, at most `ANALYSIS_BODY` = 1 MiB a side, blocking). The `findings` worker already checks every completed flow of the store shown once, in batches on blocking workers, and restarts when the epoch changes. The traffic matcher is a copy of that shape (**decision 6**).
- **P-3 Every other source is already in the app's memory, bounded,** when it is shown or refreshed: Apps (`set_apps`), Processes (`set_list`), Files (`set_listing`), adb output (`push_output`, a `VecDeque<Row>`), the Shell's `vt100` scrollback (5 000 lines) and screen, Frida runs (`RunView`, `last_error`), traces (`TraceStore` pages, which the trace view already scans in chunks of `SCAN_CHUNK` = 2 000 a frame), app reports (`AppReport`) and Findings (`FindingsSnapshot`).
- **P-4 There is already a highlighter for syntax colours.** `highlight::line_job` builds one line's `LayoutJob` from syntax spans and secret hits (the secret look wins). Highlights extend it rather than adding a second path for the inspector.
- **P-5 `settings.toml` has no schema version.** Every key is optional and unknown keys are ignored. The highlights table gets its own `version` (**decision 10**).
- **P-6 Regex practice in the repo:** `aemu-proxy` `rules.rs` and `findings.rs` build with `RegexBuilder::size_limit(1 << 20)` and `dfa_size_limit(1 << 20)`, map `regex::Error::CompiledTooBig` to "the pattern is too complex", and use `regex::escape` for literals. `secrets.rs` uses a `RegexSet` plus one `Regex` per rule. The highlighter follows all three.
- **P-7 The Logcat Secrets chip is a filter, not a reveal:** Logcat shows secret text marked in place. The Highlights tab is different, because it collects snippets from every source into one list that can be copied, so it redacts by default and has a reveal switch (**decision 13**).
- **P-8 `theme.rs` has WCAG `luminance` and `contrast` only in its tests.** T5 makes them `pub(crate)` for the contrast-safe text colour.
- **P-9 `ui_state` stores the open tab by its `Debug` name (`named`).** A new `PanelKind::Highlights` is remembered with no schema change. An older build reading it falls back to its default tab.

## Decisions

Each ruling names its reason and the cost if it is wrong.

1. **Words.** `HighlightWord { pattern, regex, match_case, color, on, session_only }`.
   - At most `MAX_WORDS = 32`. A pattern is 1 to `MAX_WORD_CHARS = 500` characters, with no control characters and no line break.
   - Plain text is `regex::escape`d. Case: `RegexBuilder::case_insensitive(!match_case)`, with Unicode on (the `regex` crate's simple case folding).
   - A word's identity is `WordKey`, a stable FNV-1a hash of `(regex, match_case, pattern)`. It is computed, never stored. Changing the text or a switch makes a new key, and the old matches go. Changing only the colour or the order keeps the key and the matches.
   - A second word with the same key is marked "Already in the list" and not applied.
   - *Cost if wrong:* a new field in the file (every key is optional).
2. **Matcher.** One `RegexSet` per case mode (a set has one case setting, so at most two, 16 MiB in all) (`size_limit(8 << 20)`, `dfa_size_limit(8 << 20)`) finds which words occur in a text. Then each word's own `Regex` (`size_limit(1 << 20)`, `dfa_size_limit(1 << 20)`) finds the ranges.
   - If the set fails to build although every word compiled, matching runs word by word, with no set.
   - Texts longer than `MAX_MATCH_TEXT = 1 MiB` are matched only in their first 1 MiB, cut at a character boundary.
   - At most `MAX_MARKS_PER_WORD = 256` ranges are kept per word per text, and the cut is reported.
   - The `regex` crate runs in linear time, so there is no catastrophic backtracking. The size limits bound memory and compile time.
   - *Cost if wrong:* limits in one file.
3. **An invalid pattern** shows its error inline, under its row: "This regex isn't valid: <the crate's message, first line>", or "This regex is too complex", for `CompiledTooBig`. It is saved as typed, so the user's work isn't lost, but it is never applied.
   - **A pattern that matches empty text** (`Regex::is_match("")`: `a*`, `^`, `x|`) is refused: "This regex matches empty text, so it would mark everything."
   - Zero-width matches of an accepted pattern (`\b`) are skipped when finding ranges, so they never mark anything. They count toward a step limit (4 × the mark cap) and a 150 ms budget per word and text, so they never loop for long. Look-around (`(?=x)`) is a syntax error with this engine, so it is refused inline like any invalid pattern.
   - `.*` and `(?s).*` match empty text and are refused; `.+` and `(?s).+` are the "mark a whole line or text" patterns.
4. **Colliding words.** Overlapping marks are painted by the word that comes first in the list (`paint_runs`). The matches list shows every word's match. The secret look (`Hit`, the palette's `warn` background) wins over any highlight, so a secret stays visibly a secret. The text is still listed under the word.
5. **One entry per text and word.** A log line, a URL, a header block, a body, a process row and so on adds at most one entry per word to the list: the first match's snippet, plus `hits`, the number of matches in that text (counted up to 256, shown as "256+"). A 1 MiB body with 10 000 `e`s is one row, not 10 000. Painting still marks every range, up to the cap.
6. **Where matching runs.** The core holds the word list, compiles it on a blocking worker, and hands an `Arc<Highlighter>` to the app with `Event::Highlights`. The app never compiles patterns itself, apart from the editor's inline check, which calls the same core function.

   | Source | Where | When | What the tab says when stale |
   |---|---|---|---|
   | Traffic (URL, request and response headers, bodies) | core worker, blocking steps | continuously, every completed flow of the store shown, whatever tab is open | "Checking N flows…" while pending |
   | Logcat | app, `LogBuffer::push` | as lines arrive; a word change re-matches the buffer at 5 000 lines a frame | "Logcat: matched while the panel is open" |
   | adb output | app, `push_output` | as lines arrive | — |
   | Shell | app | when the terminal's `content_key` changes, at most once a second, budgeted like its search (`SEARCH_WORK`) | "Shell: matched when the output last changed" |
   | Frida runs | app | as `RunUpdate`s arrive (package, hooked and missing hooks, hit hosts, the last script error) | — |
   | Traces | app, through `TraceSource` pages | `SCAN_CHUNK` = 2 000 events a frame, per trace, resuming | "Traces: N of M calls checked" |
   | App analysis | app | when an `AppReport` arrives (its text lines) | "App analysis: matched when the report was made" |
   | Findings | app | on `Event::FindingsChanged`, this device's flows (title and detail text) | — |
   | Apps, Processes, Files | app | when the list arrives (a refresh replaces that source's entries) | "Processes: matched when the list last refreshed at 12:03:10" |

   - Painting always marks the text being drawn, with the same `Highlighter`, for visible rows only (decision 9).
   - The core never runs a regex on the command loop. The app's matching runs on the UI thread, but only over bounded, already-held text and in frame budgets.
   - *Cost if wrong:* Logcat matching on the UI thread costs about the same as the secret scan already done there. Moving it to a worker means sending marks with `ToolUpdate::Logcat`, a contained change in T7.
7. **The match list.** Matches are kept in buckets per `(WordKey, HighlightSource)`. Each bucket is a ring of the newest `MAX_KEPT = 500` entries, plus `more`, a count of those that fell off.
   - Each entry holds the time (`String`, at most 32 characters), a snippet (`SNIPPET_CHARS = 120` characters around the first match, made plain with `sanitize_line`), the match range in the snippet, `hits` and a `JumpTarget`.
   - The worst case is about 32 × 10 × 500 × 120 characters (about 19 MB) per device, held in memory only and never written. A word that is removed, edited or switched off drops its buckets at once (`retain_words`).
   - *Cost if wrong:* a lower `MAX_KEPT`, one constant.
8. **Jump targets** (`JumpTarget`, in the core):
   - `LogLine { seq }`;
   - `Flow { epoch, id, part }`, where `FlowPart` is one of `Url | RequestHeaders | ResponseHeaders | RequestBody | ResponseBody`;
   - `Finding { epoch, flow }`;
   - `Process { pid, name }`;
   - `File { dir, name }`;
   - `App { package }`;
   - `AppReport { package, section }`, where `ReportSection` is one of `Manifest | Permissions | Exported | Package`;
   - `FridaRun { run }`;
   - `TraceCall { trace, index }`;
   - `Shell` and `Adb` (just the tab: their output scrolls and rotates, and the snippet is the point).

   A jump opens the tab, selects the item, scrolls it into view (`nav.reveal`) and opens the right detail: the inspector's Headers or Body tab and side, the app detail section, or the run's details. A filter that hides the item is cleared as `show_flow` and `show_line` already do.

   A target that is gone is shown as gone, not followed: "Gone: the line rotated out of the log", "Gone: the flow is no longer stored" (another epoch, or `detail` is `None`), "Gone: the process ended", "Gone: the trace was dropped". This is checked when the row is drawn, at most once a second per row group. A gone row's Jump button is replaced by that text. `File` jumps to the folder even when the file is gone.
9. **Painting.** `marks::marked_job` turns plain text plus `&[Mark]` into a `LayoutJob`, giving each run its word's background and a contrast-safe text colour.
   - `highlight::line_job` gains a `marks` parameter, so the inspector keeps one path. The order is: secret look, then highlight, then syntax colour.
   - **Palette:** 8 presets with one background each for both themes: Yellow `#FFE066`, Orange `#FFB870`, Red `#FF8A80`, Pink `#F8A5D1`, Purple `#C9B6FF`, Blue `#8EC5FF`, Teal `#7FDDD3`, Green `#A8E6A1`. "Custom…" opens egui's colour picker (opaque sRGB). The text on any background is `#111111` or `#FFFFFF`, whichever has the higher WCAG contrast (always at least 4.5:1 for an opaque colour). The background ignores the theme; the text colour follows from it.
   - **Performance:** only visible rows are marked. Rows that keep their text (Logcat, adb) store their marks when they arrive. Rows drawn from changing data (the traffic table, Processes, Files, Apps) use `MarkCache<K>`: marks per row key, cleared when the `Highlighter` generation changes, at most 4 096 entries. egui caches the galleys.
   - **A match across a wrap:** text that egui wraps is marked before layout, so a wrapped match keeps its colour. The Shell grid has hard rows, so rows that `vt100` soft-wrapped (`Screen::row_wrapped`) are joined before matching, and the ranges are split back to rows.
10. **Saving.** The words go in `settings.toml`, as a `[highlights]` table with `version = 1` and `[[highlights.words]]` entries (`pattern`, `regex`, `case`, `color` as a preset name or `#rrggbb`, `on`).
    - **On load:** at most 32 words and 500 characters each. Bad entries are dropped with a warning. Duplicates are dropped. Entries that look secret are dropped, because a hand edit can't sneak one in.
    - **A higher `version`:** the table is kept verbatim (`preserved: Option<toml::Value>`) and written back unchanged until the user edits the list, with the warning "Highlights from a newer version are kept but not shown".
    - **A word that looks like a secret** (`redact_secrets(pattern)` is `Cow::Owned`) gets `session_only = true` from the core. It is kept in memory, never written, and its row shows "This run only: looks like a secret".
    - `UpdateSettings` carries the live list, session-only words included, as it does for `saved_filters`.
    - *Cost if wrong:* the verbatim keep, one field.
11. **Command and events.** `Command::SetHighlights(Vec<HighlightWord>)` checks each word (`word_problem`), marks the session-only ones, compiles on `spawn_blocking`, saves, restarts the traffic worker's generation, and emits `Event::Highlights(HighlightsState { words, problems, matcher, warning })`. Every window gets it through `App::sync_windows`. `Event::HighlightsChanged` (at most every 500 ms, as `CHANGED_EVERY`) says the traffic snapshot moved. The app pulls it with `CoreHandle::traffic_highlights()`.
12. **Editing.** The pattern field applies on Enter or when it loses focus, never on each keystroke. The inline check (`word_problem`) runs while typing. The on switch, the case and regex toggles, the colour, reorder (up and down buttons) and remove apply at once. "Add word" adds an empty row, which is not sent until it has text. The button is disabled at 32 words: "At most 32 words".
13. **Secrets in the matches list.** Snippets are shown through `redact_secrets` by default. If the match itself lies inside a redacted part, the row shows `[redacted]` and "Match inside a secret". A per-window switch, **Show secret text** (off at every start, never saved), shows the snippets as they are. Snippets are made plain (`sanitize_line`) and held only in memory. Pattern text and snippets never reach a log: `HighlightWord`, `HighlightsState`, `Highlighter`, `Snippet` and `MatchEntry` implement `Debug` with lengths only.
14. **The badge.** Each window counts the entries added (and `more`) since its Highlights tab was last shown. The tab reads "Highlights 12" ("99+" past 99). Showing the tab clears the count. Matches found by re-checking old data after a word change count too (simple and honest). There is no notice, sound, toolbar mark or desktop notification.
15. **Several devices.** The word list is global. Each window's tab shows only its own device: the app sources are per window, and the traffic snapshot is split by `FlowSummary::device`. When the store shown is an open session file, its flows count for the window whose device id they name.
16. **Copy matches:** yes, because it is small and useful for reports. A "Copy matches" button copies the listed entries as plain text, one per line: `word<TAB>source<TAB>time<TAB>snippet`, redacted unless Show secret text is on. It copies at most 1 MiB or 5 000 lines and says "Copied N matches" or "Copied the first N of M matches". There is no file export.
17. **The tab.** `PanelKind::Highlights` comes last in the tab strip and is always available, even when the device is off. Its layout from top to bottom:
    - the word editor: one row per word, with the on switch, a colour swatch, the pattern field, Regex (`.*`) and Match case (`Aa`) toggles, up, down and remove, and any error or session-only note under the row;
    - a status line (what is stale, decision 6), Show secret text and Copy matches;
    - one collapsible group per word, in list order (swatch, pattern, total);
    - inside each word, one collapsible group per source with its count ("Logcat 37", "Traffic 500 shown, 12 more");
    - rows, newest first: time, snippet with the match marked, and Jump.

    Rows are virtualized with `ScrollArea::show_rows` per open group. Empty state: "Add a word to highlight it everywhere in this window." With words but no matches: "No matches yet."

## Global Constraints

- Untrusted data (device output, network bodies, APK contents, file names) is shown as plain text only. It is made plain (`sanitize_line`/`sanitize_text`), size-limited, never rendered as HTML or executed. Highlighting only adds background colours to text that is already plain.
- UI-free logic lives in `aemu-core` (`highlights/`). `aemu-app` depends only on `aemu-core` and `aemu-platform` among our crates and reaches everything through `aemu-core` re-exports. Platform code only in `aemu-platform` (none here).
- No new network requests. No new crate. No telemetry.
- Untrusted text can't cause an indexing panic: matching and snippet code use `get(..)` and character-boundary checks, never `text[a..b]` on computed offsets. The `highlights/` module has `#![deny(clippy::indexing_slicing)]`. No `unwrap`/`expect` on external data (`#![cfg_attr(not(test), deny(clippy::unwrap_used))]` stays).
- Fuzz-style tests: seeded random patterns (from an alphabet of regex metacharacters, Unicode letters and repetition counts) and seeded random inputs (invalid-looking control characters, multi-byte text, 1 MiB strings). They never panic, never mark a zero-length or non-boundary range, and stay inside the size limits.
- Pattern text and matched text are never logged and never in `Debug` output (lengths only). Session-only words are never written to disk.
- Caps as in the Decisions: 32 words, 500 characters, set limit 8 MiB, word limit 1 MiB, 1 MiB per text, 256 marks per word and text, 500 entries per bucket, 120-character snippets, 4 096 cache entries, 1 MiB or 5 000 lines per copy.
- TDD: a failing test first in every step that changes code. Every command runs with `PATH="/opt/homebrew/opt/rustup/bin:/opt/homebrew/bin:$PATH"`. Before every commit: `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`.
- UI: minimal, sentence case, nothing hover-only (errors and the session-only note are text under the row, not tooltips). Colour is never the only signal: the list names the word and the source in text.
- Commit author `25682725+jozeta@users.noreply.github.com`, no AI attribution. Stage only the files the task touched; never M5's or the Processes redesign's files. Keep `.gitignore` current.
- `/security-review` runs on T1, T2, T4 and T6 (patterns from the user, untrusted text, the settings file, secret handling). `/code-review high` runs on the whole branch before it leaves the machine.

## Review Focus

1. **A regex that matches empty text** (`a*`, `^`, `x|`, `(?:)`) or only zero-width (`\b`; look-around such as `(?=a)` is a syntax error with this engine). Expected: the empty-matching ones are refused inline with the reason; zero-width matches mark nothing; nothing loops or marks everything, even for `[^\n]*x|\b` on 1 MiB. Tests: T1 `empty_matching_pattern_is_refused`, `dot_star_is_refused_not_skipped`, `zero_width_matches_are_skipped`, `zero_width_floods_are_bounded`.
2. **`.+` or `(?s).+` on a 1 MiB body, and a flood of matches** (every Logcat line matches `e`, 10 000 matches in one body). Expected: one entry per text and word with `hits` "256+"; buckets keep the newest 500 and count the rest; the frame stays responsive; the badge reads "99+". Tests: T1 `dot_star_on_one_mib_is_one_mark_and_fast`, `marks_capped_per_word`; T3 `bucket_keeps_newest_500_and_counts_more`; T4 `huge_body_yields_one_entry_with_capped_hits`; T7 `matching_flood_stays_within_frame_budget`; T6 `badge_caps_at_99_plus`.
3. **Unicode and case folding** (`ÄPFEL` and `äpfel`, Greek final sigma, `ß` and `ss`, emoji, combining marks, ranges inside multi-byte text). Expected: simple case folding as the `regex` crate does it (`ß` doesn't match `ss`, which the README says); every range on a character boundary; no panic when painting. Tests: T1 `case_insensitive_folds_unicode_simple`, `sharp_s_does_not_match_ss`, `ranges_are_char_boundaries`; T5 `marked_job_on_multibyte_text_keeps_every_char`.
4. **A match across a line wrap** (egui wrapping a long log line or header; the Shell's soft-wrapped rows). Expected: marked across the wrap. Tests: T5 `wrapped_job_keeps_background_across_rows`; T7 `shell_soft_wrapped_match_is_found_and_split`.
5. **A word removed, edited or switched off while its matches are listed.** Expected: its group goes at once, and painting stops in the same frame. A colour change keeps the matches. Tests: T3 `retain_words_drops_removed_word`; T6 `removing_word_drops_its_group`, `colour_change_keeps_matches`.
6. **A jump to an item that is gone** (a rotated Logcat line, an evicted or cleared flow, a session closed so the epoch changed, an ended process, a dropped trace). Expected: the row says which and why, and Jump does nothing harmful. Tests: T7 `jump_to_rotated_line_shows_gone`; T8 `jump_to_evicted_flow_shows_gone`, `jump_after_epoch_change_shows_gone`; T9 `jump_to_dropped_trace_shows_gone`; T10 `jump_to_ended_process_shows_gone`.
7. **A hostile pattern** (`a{1000}{1000}`, 32 words each near the size limit, a 500-character pattern of nested groups, `(?-u:\xFF)`). Expected: "This regex is too complex" or the crate's message inline; the set falls back to word by word; nothing allocates beyond the limits. Tests: T1 `huge_repetition_is_too_complex`, `set_too_big_falls_back_to_per_word`, `random_patterns_never_panic`.

---

### Task 1: The matcher

**Files:**
- Create `crates/aemu-core/src/highlights/{mod.rs,matcher.rs}`.
- Modify `crates/aemu-core/src/lib.rs` (the `mod` line and re-exports only).

**Interfaces:**
- Produces (`mod.rs`):
  - `pub const MAX_WORDS: usize = 32; pub const MAX_WORD_CHARS: usize = 500;`;
  - `pub enum PresetColor { Yellow, Orange, Red, Pink, Purple, Blue, Teal, Green }` with `ALL`, `id() -> &'static str` (`"yellow"`, …) and `from_id`;
  - `pub enum HighlightColor { Preset(PresetColor), Custom([u8; 3]) }` with `to_text() -> String` (an id or `#rrggbb`) and `from_text(&str) -> Option<Self>`;
  - `#[derive(Clone, PartialEq, Eq)] pub struct HighlightWord { pub pattern: String, pub regex: bool, pub match_case: bool, pub color: HighlightColor, pub on: bool, pub session_only: bool }` with `key() -> WordKey` and a lengths-only `Debug`;
  - `#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)] pub struct WordKey(pub u64)` (FNV-1a 64 over `[regex as u8, match_case as u8]` and the pattern bytes);
  - `pub fn word_problem(w: &HighlightWord) -> Option<String>`, with the decision 1 and 3 texts: "Enter a word", "At most 500 characters", "One line only", "This regex isn't valid: …", "This regex is too complex", "This regex matches empty text, so it would mark everything";
  - `pub fn looks_secret(pattern: &str) -> bool`.
- Produces (`matcher.rs`):
  - `pub const MAX_MATCH_TEXT: usize = 1 << 20; pub const MAX_MARKS_PER_WORD: usize = 256;`;
  - `#[derive(Debug, Clone, PartialEq, Eq)] pub struct Mark { pub range: Range<usize>, pub word: u16 }`, where `word` is the index in the list;
  - `pub struct Highlighter` (lengths-only `Debug`) with:
    - `pub fn compile(words: &[HighlightWord], generation: u64) -> (Highlighter, Vec<Option<String>>)`: problems by index; words that are off, invalid or duplicate are skipped;
    - `pub fn empty() -> Highlighter`;
    - `pub fn is_empty(&self) -> bool`;
    - `pub fn generation(&self) -> u64`;
    - `pub fn marks(&self, text: &str) -> Vec<Mark>`: sorted by start, then word; zero-width skipped; at most 256 per word;
    - `pub fn word_hits(&self, text: &str) -> Vec<WordHit>`, with `pub struct WordHit { pub word: u16, pub key: WordKey, pub first: Range<usize>, pub hits: u32, pub capped: bool }`;
    - `pub fn color(&self, word: u16) -> Option<HighlightColor>`;
    - `pub fn key(&self, word: u16) -> Option<WordKey>`;
  - `pub fn paint_runs(len: usize, marks: &[Mark]) -> Vec<(Range<usize>, Option<u16>)>`: covers `0..len` without overlap; the lowest word index wins.
- Re-export all of the above from `lib.rs`.

- [ ] **Step 1: Failing tests** (`matcher.rs`, `mod.rs`):
  - `plain_text_is_escaped` (`a.b` doesn't match `axb`);
  - `case_insensitive_folds_unicode_simple` (`ÄPFEL` matches `äpfel`; `Σ` matches `σ` and `ς`);
  - `sharp_s_does_not_match_ss`;
  - `ranges_are_char_boundaries` (every mark over emoji and combining text satisfies `is_char_boundary` at both ends);
  - `empty_matching_pattern_is_refused` (`a*`, `^`, `x|`, `(?:)` each give the empty-text message);
  - `zero_width_matches_are_skipped` (`\b` compiles and marks nothing; `(?=a)` is a syntax error with this engine and gives the invalid-regex message);
  - `invalid_regex_message_is_one_line`;
  - `huge_repetition_is_too_complex` (`a{1000}{1000}`);
  - `set_too_big_falls_back_to_per_word` (32 words near the per-word limit: every word still marks);
  - `dot_star_on_one_mib_is_one_mark_and_fast` (one mark for `.+` on 1 MiB without line breaks, under 1 s in debug);
  - `text_past_1_mib_is_not_matched`;
  - `marks_capped_per_word` (`e` over 10 000 `e`s: 256 marks, `word_hits` `capped`);
  - `off_invalid_and_duplicate_words_are_skipped`;
  - `paint_runs_first_word_wins_on_overlap` (`abc` with marks 0..2 (word 1) and 1..3 (word 0): runs `0..1 Some(1)`, `1..3 Some(0)`);
  - `paint_runs_cover_the_text_without_gaps`;
  - `word_key_ignores_colour_and_on`;
  - `word_debug_shows_length_only` (no pattern in `format!("{:?}")`);
  - `looks_secret_matches_redact_rule` (`AKIAABCDEFGHIJKLMNOP` with `// secret-scan:allow`); <!-- nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value -- names the protocol, no connection -->
  - `random_patterns_never_panic` (seeded, 5 000 patterns × 20 inputs);
  - `random_inputs_marks_are_valid` (sorted, non-empty, on boundaries, inside the text).
- [ ] **Step 2: Run** `cargo test -p aemu-core highlights::` → FAIL (module missing).
- [ ] **Step 3: Implement** per decisions 1–5. The prefix cut for `MAX_MATCH_TEXT` uses `str::floor_char_boundary`, or a loop over `is_char_boundary`. `word_problem` compiles the one word with the same builder `compile` uses. Run all checks → PASS.
- [ ] **Step 4: Commit** `Match highlight words with bounded regexes`.

### Task 2: Settings, command and event

**Files:**
- Modify `crates/aemu-core/src/highlights/mod.rs` and `crates/aemu-core/src/settings.rs` (the `Settings.highlights` field, `SettingsFile.highlights`, load and save).
- Modify `crates/aemu-core/src/components.rs` (`update_settings` carries the list).
- Modify `crates/aemu-core/src/commands.rs`, `crates/aemu-core/src/lib.rs` (`Command::SetHighlights`, `Event::Highlights`, `Event::HighlightsChanged`) and `crates/aemu-core/src/state.rs` (the current `Arc<Highlighter>`).

**Interfaces:**
- Consumes: T1 `HighlightWord`, `Highlighter::compile`, `word_problem`, `looks_secret`.
- Produces:
  - `pub const HIGHLIGHTS_VERSION: u32 = 1;`;
  - `#[derive(Clone, Default, PartialEq, Eq)] pub struct HighlightSettings { pub words: Vec<HighlightWord>, preserved: Option<toml::Value> }` with `pub fn words_to_save(&self) -> Vec<&HighlightWord>` (without the session-only ones) and a lengths-only `Debug`;
  - `Settings.highlights: HighlightSettings`;
  - `Command::SetHighlights(Vec<HighlightWord>)`;
  - `#[derive(Clone)] pub struct HighlightsState { pub words: Vec<HighlightWord>, pub problems: Vec<Option<String>>, pub matcher: Arc<Highlighter>, pub warning: Option<String> }` with a lengths-only `Debug`;
  - `Event::Highlights(HighlightsState)`, sent after `SetHighlights` and once at start;
  - `Event::HighlightsChanged`;
  - `pub(crate) fn highlights::current(core: &SharedCore) -> Arc<Highlighter>`.
- Over 32 words, `SetHighlights` refuses the change (`Event::Error` "At most 32 words"). It never cuts the list silently.

- [ ] **Step 1: Failing tests** (`settings.rs`, `highlights/mod.rs`, `tests/` with the fake core where the others live):
  - `highlights_roundtrip_through_the_settings_file`;
  - `session_only_word_is_never_written` (the file text has no such pattern; the live list keeps it);
  - `secret_looking_word_in_a_hand_edited_file_is_dropped_with_warning`;
  - `load_caps_words_and_length_with_warning`;
  - `duplicate_words_on_load_are_dropped`;
  - `bad_colour_falls_back_to_yellow_with_warning`;
  - `newer_version_table_is_kept_verbatim_and_not_shown`;
  - `newer_version_table_is_replaced_after_an_edit`;
  - `update_settings_keeps_live_highlights`;
  - `set_highlights_marks_session_only_and_emits_state`;
  - `set_highlights_compiles_off_the_command_loop` (the fake's command loop answers another command while a slow compile hook runs);
  - `invalid_word_is_saved_and_reported_not_applied`;
  - `over_32_words_refused`;
  - `state_debug_has_no_pattern_text`.
- [ ] **Step 2: Run** `cargo test -p aemu-core highlight` → FAIL.
- [ ] **Step 3: Implement** per decisions 10 and 11. Saving goes through the existing atomic `Settings::save`. Run all checks → PASS.
- [ ] **Step 4: Commit** `Keep the highlight words in the settings, secret-looking ones for this run only`.

### Task 3: The match list

**Files:** Create `crates/aemu-core/src/highlights/matches.rs`. Modify `crates/aemu-core/src/lib.rs` (re-exports).

**Interfaces:**
- Consumes: T1 `WordKey`, `WordHit`, `Highlighter`; `secrets::redact_secrets`, `sanitize_line`; `FlowId`, `RunId`.
- Produces:
  - `pub const MAX_KEPT: usize = 500; pub const SNIPPET_CHARS: usize = 120; pub const MAX_COPY_BYTES: usize = 1 << 20; pub const MAX_COPY_LINES: usize = 5_000;`;
  - `pub enum HighlightSource { Logcat, Traffic, Findings, Frida, AppAnalysis, Apps, Processes, Files, Shell, Adb }` with `ALL` and `label()` ("Logcat", "Traffic", "Findings", "Frida", "App analysis", "Apps", "Processes", "Files", "Shell", "adb");
  - `pub enum FlowPart { Url, RequestHeaders, ResponseHeaders, RequestBody, ResponseBody }` with `label()`;
  - `pub enum ReportSection { Manifest, Permissions, Exported, Package }`;
  - `pub enum JumpTarget { LogLine { seq: u64 }, Flow { epoch: u64, id: FlowId, part: FlowPart }, Finding { epoch: u64, flow: FlowId }, Process { pid: u32, name: String }, File { dir: String, name: String }, App { package: String }, AppReport { package: String, section: ReportSection }, FridaRun { run: RunId }, TraceCall { trace: String, index: usize }, Shell, Adb }`, all `Clone, PartialEq, Eq, Debug`; strings are capped (names 256 characters, paths 4 096);
  - `#[derive(Clone, PartialEq, Eq)] pub struct Snippet { text: String, mark: Range<usize> }` with `pub fn of(text: &str, first: Range<usize>) -> Snippet` (made plain, cut to 120 characters around the match with `…` at cut ends, mark moved with it) and `pub fn shown(&self, reveal: bool) -> ShownSnippet`, where `pub struct ShownSnippet { pub text: String, pub mark: Option<Range<usize>>, pub inside_secret: bool }` (redacted unless `reveal`; `mark` is `None` when the match lies inside a redacted part);
  - `#[derive(Clone)] pub struct MatchEntry { pub word: WordKey, pub source: HighlightSource, pub time: String, pub snippet: Snippet, pub hits: u32, pub capped: bool, pub target: JumpTarget }` (lengths-only `Debug`);
  - `#[derive(Clone, Default)] pub struct MatchBucket { pub entries: VecDeque<MatchEntry>, pub more: u64 }`;
  - `#[derive(Clone, Default)] pub struct MatchList` with:
    - `push(&mut self, e: MatchEntry)`;
    - `add_text(&mut self, hl: &Highlighter, source, time: &str, text: &str, target: impl Fn() -> JumpTarget)`, which adds one entry per `WordHit`;
    - `clear_source(&mut self, source)`;
    - `retain_words(&mut self, keys: &[WordKey])`;
    - `bucket(&self, word, source) -> Option<&MatchBucket>`;
    - `total(&self, word) -> u64`;
    - `added(&self) -> u64` (entries ever pushed, `more` included; for the badge);
  - `pub fn copy_text(lists: &[&MatchList], words: &[HighlightWord], reveal: bool) -> (String, usize, usize)` (text, copied, total) per decision 16.

- [ ] **Step 1: Failing tests:**
  - `bucket_keeps_newest_500_and_counts_more`;
  - `retain_words_drops_removed_word`;
  - `clear_source_only_touches_that_source`;
  - `add_text_adds_one_entry_per_word_with_hits`;
  - `snippet_centres_on_match_and_marks_it`;
  - `snippet_on_multibyte_text_never_splits_a_char` (seeded random text and ranges);
  - `snippet_is_plain` (control characters and bidi overrides gone);
  - `shown_redacts_unless_revealed`;
  - `match_inside_secret_has_no_mark_and_says_so`;
  - `copy_text_caps_lines_and_bytes_and_counts`;
  - `copy_text_redacts_unless_revealed`;
  - `entry_debug_has_no_snippet_text`.
- [ ] **Step 2: Run** `cargo test -p aemu-core highlights::matches` → FAIL.
- [ ] **Step 3: Implement** per decisions 5, 7, 8, 13 and 16. Run all checks → PASS.
- [ ] **Step 4: Commit** `Keep highlight matches in bounded buckets with snippets and jump targets`.

### Task 4: Traffic matcher in the core

**Files:** Create `crates/aemu-core/src/highlights/traffic.rs`. Modify `crates/aemu-core/src/lib.rs` (`CoreHandle::traffic_highlights`, the worker start next to the findings worker, quit), `crates/aemu-core/src/proxy.rs` (the `Proxy` field) and `crates/aemu-core/src/highlights/mod.rs` (a new generation on `SetHighlights`).

**Interfaces:**
- Consumes: T1 `Highlighter`; T3 `MatchList`, `JumpTarget::Flow`, `FlowPart`; `proxy::Shown`, `FlowStore::{ids, detail, version}`, `analysis::body_with_info`, `AnalysisBody::search_text`.
- Produces:
  - `pub struct TrafficHighlights { pub epoch: u64, pub generation: u64, pub version: u64, pub by_device: HashMap<String, Arc<MatchList>>, pub pending: usize }`;
  - `CoreHandle::traffic_highlights(&self) -> Arc<TrafficHighlights>`;
  - `pub(crate) struct TrafficMatcher` with `start(shown, matcher: Arc<Mutex<Arc<Highlighter>>>, emit)`, `quit()` (within `QUIT_WAIT`) and `set_matcher(Arc<Highlighter>)`;
  - `Event::HighlightsChanged` at most every 500 ms.
- **Per completed flow**, on a blocking step of `BATCH` flows, the worker adds these texts, each with the flow's start time (`HH:MM:SS`, local) and `JumpTarget::Flow { epoch, id, part }`:
  - the URL;
  - the request head as `Name: value` lines;
  - the response head the same way;
  - each body's `search_text()` (at most 1 MiB, decoded). A body that can't be read is skipped and counted.
- Another epoch or another generation starts over. An empty `Highlighter` idles. The worker never runs on the command loop.

- [ ] **Step 1: Failing tests:**
  - `matches_url_headers_and_bodies_with_parts`;
  - `gzip_body_is_matched_decoded`;
  - `in_flight_flow_waits_until_complete`;
  - `flows_split_by_device`;
  - `new_generation_rematches_everything`;
  - `epoch_change_starts_over_and_drops_old_results`;
  - `huge_body_yields_one_entry_with_capped_hits`;
  - `unreadable_body_is_skipped`;
  - `empty_matcher_does_no_work`;
  - `quit_ends_worker_within_limit`;
  - `changed_events_are_throttled`.
- [ ] **Step 2: Run** `cargo test -p aemu-core highlights::traffic` → FAIL.
- [ ] **Step 3: Implement** on the shape of `findings::{Findings, Job, Work}` (publish, stale check, `Running` counter). Run all checks → PASS.
- [ ] **Step 4: Commit** `Match highlight words in every completed flow in the background`.

### Task 5: The paint helper

**Files:** Create `crates/aemu-app/src/panels/marks.rs`. Modify `crates/aemu-app/src/panels/highlight.rs` (`line_job` gains `marks: &[Mark]` and `hl: &Highlighter`, and all its callers in `inspector.rs` pass `&[]` for now), `crates/aemu-app/src/theme.rs` (`pub(crate) fn luminance`, `pub(crate) fn contrast` moved out of the tests) and `crates/aemu-app/src/panels/mod.rs` (`mod marks`).

**Interfaces:**
- Consumes: T1 `Mark`, `Highlighter`, `HighlightColor`, `PresetColor`, `paint_runs`.
- Produces:
  - `pub fn background(c: HighlightColor) -> Color32` (decision 9's hex values);
  - `pub fn text_on(bg: Color32) -> Color32` (`#111111` or `#FFFFFF`);
  - `pub fn marked_job(text: &str, marks: &[Mark], hl: &Highlighter, font: &FontId, color: Color32) -> LayoutJob`;
  - `pub fn marked_text(ui: &Ui, text: &str, marks: &[Mark], hl: &Highlighter, mono: bool) -> WidgetText` (plain `RichText` when `marks` is empty, so unmarked rows cost nothing extra);
  - `pub struct MarkCache<K: Hash + Eq>` with `get_or(&mut self, hl: &Highlighter, key: K, text: &str) -> Arc<[Mark]>` (cleared on a generation change, at most 4 096 entries, oldest dropped).
- `line_job` order: secret look, then highlight background with `text_on`, then syntax colour.

- [ ] **Step 1: Failing tests:**
  - `presets_have_at_least_4_5_contrast_with_their_text`;
  - `any_opaque_colour_gets_at_least_4_5` (seeded, 10 000 colours);
  - `marked_job_backgrounds_follow_paint_runs`;
  - `marked_job_on_multibyte_text_keeps_every_char` (the job's text equals the input);
  - `wrapped_job_keeps_background_across_rows` (lay out with a narrow `wrap.max_width`; every glyph of the marked range is in a section with the background);
  - `line_job_secret_wins_over_highlight`;
  - `line_job_highlight_wins_over_syntax`;
  - `no_marks_is_plain_text`;
  - `cache_clears_on_new_generation_and_caps_entries`.
- [ ] **Step 2: Run** `cargo test -p aemu-app marks` → FAIL.
- [ ] **Step 3: Implement.** Run all checks → PASS.
- [ ] **Step 4: Commit** `Paint highlight marks with contrast-safe colours`.

### Task 6: The Highlights tab

**Files:** Create `crates/aemu-app/src/panels/highlights.rs`. Modify:
- `crates/aemu-app/src/panels/mod.rs`: `PanelKind::Highlights` in `ALL` (last), `label`, availability always `Ok`, the tab label with the badge, `Tools.highlighter: Arc<Highlighter>`, `Tools.matches: MatchList`, `set_highlights(&HighlightsState)`, `pub fn jump(&mut self, target: &JumpTarget, id: &str, out: &mut Vec<Command>) -> Result<(), &'static str>` for `Shell` and `Adb` only (later tasks add the rest), and `fn gone(&self, target: &JumpTarget) -> Option<&'static str>` the same way;
- `crates/aemu-app/src/device_window.rs`: `set_highlights` and the traffic snapshot pull on `HighlightsChanged`;
- `crates/aemu-app/src/app.rs`: `Event::Highlights` stored in the state, handed out in `sync_windows`;
- `crates/aemu-app/src/view_state.rs`: the state field.

**Interfaces:**
- Consumes: T2 `HighlightsState`, `Command::SetHighlights`, `word_problem`, `MAX_WORDS`; T3 `MatchList`, `MatchEntry`, `copy_text`, `HighlightSource`; T4 `TrafficHighlights`; T5 `marked_text`, `background`.
- Produces:
  - `pub struct HighlightsTab` with:
    - `words: Vec<HighlightWord>` (the editor's copy);
    - `problems`;
    - `reveal: bool` (starts off, never in `ui_state`);
    - `seen_added: u64`;
    - `copied: Option<String>`;
    - `pub fn badge(&self, added_now: u64) -> Option<String>`;
    - `pub fn ui(&mut self, ui: &mut Ui, lists: &[&MatchList], status: &[String], gone: &dyn Fn(&JumpTarget) -> Option<&'static str>, out: &mut Vec<Command>) -> Option<JumpTarget>`.
  - The tab strip label: `"Highlights"` or `"Highlights 12"` / `"Highlights 99+"`.
  - Every user-visible text is in decisions 3, 10, 12, 13, 16 and 17.

- [ ] **Step 1: Failing tests** (egui harness as in the other panels):
  - `add_word_sends_set_highlights_on_enter_not_per_keystroke`;
  - `toggles_colour_and_reorder_apply_at_once`;
  - `invalid_regex_shows_inline_error_without_hover`;
  - `session_only_word_shows_this_run_note`;
  - `add_disabled_at_32_words_with_reason`;
  - `groups_by_word_then_source_with_counts_and_more`;
  - `rows_newest_first_with_time_snippet_and_jump`;
  - `jump_click_returns_target`;
  - `gone_target_shows_reason_instead_of_jump`;
  - `removing_word_drops_its_group`;
  - `colour_change_keeps_matches`;
  - `snippets_redacted_until_show_secret_text`;
  - `copy_matches_copies_plain_text_and_says_count`;
  - `badge_counts_new_and_clears_when_shown`;
  - `badge_caps_at_99_plus`;
  - `empty_states`;
  - `each_window_shows_its_own_device_traffic_matches`;
  - `tab_remembered_in_ui_state`.
- [ ] **Step 2: Run** `cargo test -p aemu-app highlights` → FAIL.
- [ ] **Step 3: Implement** per decisions 12–17. Run all checks → PASS. Run `design:ux-copy` on the tab's texts and `design:accessibility-review` on the colours and the rows.
- [ ] **Step 4: Commit** `Add the Highlights tab: words, matches by word and source, jump and copy`.

### Task 7: Logcat, adb and Shell

**Files:** Modify:
- `crates/aemu-app/src/panels/logbuffer.rs`: `Row.marks: Option<Box<[Mark]>>` set in `row_for`; `pub fn rematch(&mut self, hl: &Highlighter, budget: usize) -> bool` resumes at a cursor and is restarted by a new generation; arriving lines are added to the `MatchList` with `JumpTarget::LogLine { seq }` and the line's time.
- `crates/aemu-app/src/panels/logcat.rs`: `log_row` paints the marks within `ROW_LIMIT`.
- `crates/aemu-app/src/panels/adb.rs` and `crates/aemu-app/src/panels/lines.rs`: marks per output row on arrival; `JumpTarget::Adb`.
- `crates/aemu-app/src/panels/terminal.rs` and `crates/aemu-app/src/panels/shell.rs`: `pub fn logical_lines(&self) -> Vec<(String, Vec<(usize, Range<usize>)>)>` joins soft-wrapped rows and maps back to `(row, columns)` with `Line::columns`; the grid painter draws mark backgrounds under the cells; source entries are replaced at most once a second when `content_key` changes; `JumpTarget::Shell`.
- `crates/aemu-app/src/panels/mod.rs`: `jump` and `gone` for `LogLine` (`show_line`, gone when `index_of_seq` is `None`); the 5 000-lines-a-frame rematch.

**Interfaces:**
- Consumes: T1 `Highlighter::{marks, word_hits}`; T3 `MatchList::add_text`, `clear_source`; T5 `marked_job`; T6 `Tools::{jump, gone}`.
- Produces: `LogBuffer::rematch`, `Terminal::logical_lines`.

- [ ] **Step 1: Failing tests:**
  - `arriving_lines_are_marked_and_listed`;
  - `marks_painted_only_within_row_limit_but_listed_beyond`;
  - `new_generation_rematches_buffer_in_budgeted_steps`;
  - `matching_flood_stays_within_frame_budget` (20 000 lines all matching `e`: each frame's work ≤ 5 000 lines; the bucket holds 500 with `more`);
  - `secret_hit_wins_over_highlight_in_row`;
  - `jump_to_line_selects_and_reveals`;
  - `jump_clears_hiding_query`;
  - `jump_to_rotated_line_shows_gone`;
  - `adb_output_marked_and_listed`;
  - `shell_soft_wrapped_match_is_found_and_split`;
  - `shell_entries_replaced_on_change_at_most_once_a_second`;
  - `shell_jump_opens_tab`.
- [ ] **Step 2: Run** `cargo test -p aemu-app -- logbuffer logcat adb terminal shell` → FAIL.
- [ ] **Step 3: Implement.** Run all checks → PASS.
- [ ] **Step 4: Commit** `Highlight and list matches in Logcat, adb and Shell`.

### Task 8: Traffic

**Files:** Modify:
- `crates/aemu-app/src/panels/traffic.rs`: the table's URL and host cells through `MarkCache<FlowId>`; `show_flow_part(device, id, part)` sets the inspector tab and side after `show_flow`;
- `crates/aemu-app/src/panels/inspector.rs`: the Headers rows through `marked_text`; Body and Raw through `line_job` with marks from `MarkCache<(FlowId, Side, usize)>` per visible line; Overview's URL;
- `crates/aemu-app/src/panels/mod.rs`: `jump` and `gone` for `Flow`, gone when the epoch differs from the store shown or `detail(id)` is `None`; the status "Checking N flows…" from `TrafficHighlights.pending`.

**Interfaces:**
- Consumes: T4 `TrafficHighlights`, `CoreHandle::traffic_highlights`; T5 `MarkCache`, `line_job`; existing `show_flow`, `InspectTab::{Headers, Body}`, the inspector's side.
- Produces: `TrafficView::show_flow_part(&mut self, device: &str, id: FlowId, part: FlowPart)`.

- [ ] **Step 1: Failing tests:**
  - `url_cell_marked_for_visible_rows_only`;
  - `headers_and_body_lines_marked`;
  - `body_line_job_keeps_syntax_outside_marks`;
  - `jump_to_request_body_opens_body_tab_request_side`;
  - `jump_to_response_headers_opens_headers_tab`;
  - `jump_to_evicted_flow_shows_gone`;
  - `jump_after_epoch_change_shows_gone`;
  - `status_shows_pending_flows`.
- [ ] **Step 2: Run** `cargo test -p aemu-app -- traffic inspector` → FAIL.
- [ ] **Step 3: Implement.** Run all checks → PASS.
- [ ] **Step 4: Commit** `Highlight and jump to matches in Traffic`.

### Task 9: Findings, Frida, traces and App analysis

**Files:** Modify:
- `crates/aemu-app/src/panels/findings.rs` and `finding_explain.rs`: titles and details marked; on `FindingsChanged`, the `Findings` source is replaced with this device's flows' `title + detail`, `JumpTarget::Finding`;
- `crates/aemu-app/src/panels/frida.rs`: run rows (package, hooked, missing, the last error, hit hosts) marked; entries on each `RunUpdate`, `JumpTarget::FridaRun` (opens the Frida tab with the run's details open);
- `crates/aemu-app/src/panels/traces.rs`: cells and the detail text marked; `pub struct TraceMatcher` scans each device trace from a resume index, `SCAN_CHUNK` events a frame over `TraceSource::page`, text as `trace_query` reads it (api, args, ret); `JumpTarget::TraceCall` selects the trace, pages to `index / PAGE_ROWS` and selects the row; gone when the trace isn't in `traces(device)` any more;
- `crates/aemu-app/src/panels/app_report.rs` and `app_detail.rs`: every shown line through `marked_text` after `clean`; on a new `AppReport`, the `AppAnalysis` entries of that package are replaced, `JumpTarget::AppReport { package, section }` (opens Apps, the app's detail, the section expanded);
- `crates/aemu-app/src/panels/mod.rs`: `jump` and `gone` for these four.

**Interfaces:**
- Consumes: T3 `MatchList`, `JumpTarget`, `ReportSection`; T5 `marked_text`, `MarkCache`; `TraceSource`, `RunUpdate`, `AppReport`, `FindingsSnapshot`, `Finding::detail`.
- Produces: `TraceMatcher { pub fn step(&mut self, src: &dyn TraceSource, device: &str, hl: &Highlighter, list: &mut MatchList) -> (usize, usize) }` (checked, total, for "Traces: N of M calls checked"); `AppDetail::open_section(ReportSection)`; `FridaTab::open_run(RunId)`.

- [ ] **Step 1: Failing tests:**
  - `finding_detail_marked_and_listed_per_device`;
  - `jump_to_finding_shows_flow_overview`;
  - `frida_run_texts_listed_and_jump_opens_details`;
  - `trace_matcher_resumes_in_chunks`;
  - `jump_to_trace_call_pages_and_selects`;
  - `jump_to_dropped_trace_shows_gone`;
  - `app_report_lines_marked_and_section_jump_expands`;
  - `new_report_replaces_its_package_entries`;
  - `trace_and_report_text_stays_plain`.
- [ ] **Step 2: Run** `cargo test -p aemu-app -- findings frida traces app_report` → FAIL.
- [ ] **Step 3: Implement.** Run all checks → PASS.
- [ ] **Step 4: Commit** `Highlight and jump to matches in Findings, Frida, traces and App analysis`.

### Task 10: Apps, Processes and Files (after the Processes redesign lands)

**Before starting:** check `git log -- crates/aemu-app/src/panels/processes.rs` for the context-menu and tree redesign commit. Do not start until it is there, then read the new file.

**Files:** Modify:
- `crates/aemu-app/src/panels/apps.rs`: package and label cells marked; `Apps` entries replaced on `set_apps`, `JumpTarget::App`;
- `crates/aemu-app/src/panels/processes.rs`: name, user and pid cells marked (in the new tree rows); `Processes` entries replaced on `set_list`; `JumpTarget::Process { pid, name }`; `pub fn select_pid(&mut self, pid: u32) -> bool` (expands the tree path to it and reveals);
- `crates/aemu-app/src/panels/files.rs`: name, owner and link-target cells marked; `Files` entries replaced on `set_listing` for that folder, `JumpTarget::File { dir, name }` (navigates through the existing listing request, then selects and reveals on arrival);
- `crates/aemu-app/src/panels/mod.rs`: `jump` and `gone` for these three; the status lines "Apps, Processes, Files: matched when the list last refreshed at HH:MM:SS".

**Interfaces:**
- Consumes: T3, T5, T6; the new `processes.rs` row model.
- Produces: `ProcessesView::select_pid`, `FilesView::reveal_after_listing(dir: String, name: String)`, `AppsView::select_package(&str)`.

- [ ] **Step 1: Failing tests:**
  - `apps_cells_marked_and_listed`;
  - `processes_refresh_replaces_entries`;
  - `jump_to_process_expands_tree_and_selects`;
  - `jump_to_ended_process_shows_gone`;
  - `files_listing_marked_and_jump_navigates_then_selects`;
  - `file_gone_still_opens_folder`;
  - `status_names_last_refresh_time`.
- [ ] **Step 2: Run** `cargo test -p aemu-app -- apps processes files` → FAIL.
- [ ] **Step 3: Implement.** Run all checks → PASS.
- [ ] **Step 4: Commit** `Highlight and jump to matches in Apps, Processes and Files`.

### Task 11: Docs

**Files:** Modify `CHANGELOG.md`, `README.md`, `CLAUDE.md`, `SECURITY.md` and this plan (checkboxes only).

- [ ] **Step 1:** CHANGELOG, under "Unreleased", "Added": highlight words (text or regex, case, colours, on/off) everywhere in the app, the Highlights tab with matches by word and source, Jump and Copy matches, and the badge. Note that secret-looking words aren't saved.
- [ ] **Step 2:** README:
  - a how-to "Highlight words everywhere" (add a word, regex and case, colours, what each source matches and when, Jump, gone items, Show secret text, Copy matches);
  - configuration rows (32 words, 500 characters, 500 matches kept per word and source, 1 MiB per body, `[highlights]` in `settings.toml`);
  - a screenshots grid placeholder cell "Highlights tab" with caption, filled by `claude-shots --write` after the live run;
  - Known limits: `ß` doesn't match `ss`; Logcat is matched only while the panel is open; Processes, Files and Apps are matched at their last refresh.
- [ ] **Step 3:** CLAUDE.md:
  - layout: `highlights/` (`mod.rs`, `matcher.rs`, `matches.rs`, `traffic.rs`) in the `aemu-core` line, and `marks.rs` and `highlights.rs` in the `aemu-app` panels line;
  - Decisions: one global list, matched in the core for Traffic and in the app for the sources it holds; secret-looking words for this run only; snippets redacted by default; first word in list order wins the colour; one entry per text and word; nothing logged.
- [ ] **Step 4:** SECURITY.md threat model: user regexes are bounded (size limits, linear-time engine, empty-match refusal); matched text stays in memory, is redacted in the list and copies by default, and is never logged.
- [ ] **Step 5:** Full check: `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && cargo deny check` (no new crate expected). Run `/code-review high` on the branch and `/security-review`, and act on the findings with `superpowers:receiving-code-review`. Do not push. Commit `Document highlights`.

---

## Live checks the owner must do (macOS)

1. Add `token` (yellow), `api\.[a-z]+\.com` as a regex (blue) and a pasted JWT (shown "This run only"). Use Chrome on a Research device with the proxy on. URLs, headers and bodies show the colours. The Highlights tab lists Traffic matches. Jump opens the right inspector tab. Restart the app: the JWT word is gone and the other two remain.
2. Open Logcat with a busy app: matches appear, the badge counts while another tab is open, and the tab clears the badge.
3. Open the Shell, `cat` a long file with a word across the wrap: it is marked on both rows.
4. Clear Traffic, then Jump to an old Traffic match: "Gone: the flow is no longer stored".
5. Use two device windows at once: each tab lists only its own device.
6. Check that `<data>/logs/app.log` holds no pattern or snippet text.

## Self-review notes

- **Spec coverage:**
  - "search words … highlighted in any part of the app": T1 and T5, plus T7–T10 per source (all four owner-named source groups: Logcat in T7; Traffic URLs, headers and bodies in T4 and T8; everything else in T7, T9 and T10);
  - "support regexp": T1;
  - "choosing different colors": decision 9, T5 and T6;
  - "list the items that are matching": T3 and T6;
  - "a jump to function": decision 8, T6–T10;
  - one global list saved in settings, applying to every window: T2 and decision 15;
  - case and on/off per word: T1 and T6;
  - secret-looking words for this run only: T2;
  - tab placement, grouping, counts, time, snippet, Jump and badge: T6.
- **Brief rulings:** the match engine (decisions 1–5); where matching runs (decision 6, the table); painting (decision 9); jump targets and gone items (decision 8); secrets (decision 13); saving (decision 10); the badge (decision 14); several devices (decision 15); export (decision 16).
- **Type consistency:**
  - `HighlightWord`, `WordKey`, `HighlightColor`, `PresetColor`, `word_problem`, `looks_secret` (T1) are used in T2, T5 and T6;
  - `Highlighter`, `Mark`, `WordHit` and `paint_runs` (T1) are used in T3, T4, T5 and T7–T10;
  - `HighlightSettings`, `HighlightsState`, `Command::SetHighlights` and `Event::{Highlights, HighlightsChanged}` (T2) are used in T4 and T6;
  - `MatchList`, `MatchEntry`, `Snippet`, `JumpTarget`, `FlowPart`, `ReportSection`, `HighlightSource` and `copy_text` (T3) are used in T4 and T6–T10;
  - `TrafficHighlights` (T4) is used in T6 and T8;
  - `marked_job`, `marked_text` and `MarkCache` (T5) are used in T7–T10;
  - `Tools::{jump, gone}` (T6) is extended in T7–T10.
- **Known soft spots:**
  - Logcat matching on the UI thread (decision 6's cost note).
  - The Shell's soft-wrap join uses `vt100` 0.18.1's `Screen::row_wrapped` (checked in the registry source). Scrollback rows are read through `set_scrollback` as `Terminal` already does, so the join has to step across the scrollback and screen boundary.
  - The Processes integration's shape depends on the redesign that is in progress (T10's precondition).
