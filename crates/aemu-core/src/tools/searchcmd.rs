//! Search in files and strings of a file, as streamed device commands.
//!
//! A search runs in two device commands. The first (the resolve script)
//! resolves the root on the device (`cd -P` for a folder, `readlink -f` for
//! a file), refuses `/`, `/proc`, `/sys` and `/dev` as resolved, checks that
//! the device's `find` takes `-maxdepth`, `-size` and `-print0` and its
//! `tar` takes `--null -T`, and with them counts the files that will be sent
//! and the files over the largest-file limit. The second (the stream script)
//! sends the files as one `tar` stream: with those features only the
//! regular files at most the largest size and within the depth limit
//! (`find -print0 | tar --null -T -`), else the whole folder (`tar -cf -
//! ./<name>`), where the host scan skips what it must and reads the rest
//! through against its skip allowance. The stream is scanned on a blocking
//! worker (`filesearch::scan_tar`); its matches go out in batches. Name
//! globs are applied on the host either way.
//!
//! Strings of a file are read from `cat` streamed the same way, in windows
//! of 1 MiB with the bytes of a string still open carried to the next one
//! (at most 4 KiB: a longer string across an edge is listed in two parts).
//!
//! Matches, patterns, excerpts and strings never go to `tracing`.

use super::access::DataAccess;
use super::files::{bad_path, fresh_marker, name_for_text, read_marked};
use super::search::{root_refused, search_root_refused};
use super::streamread::{ChannelReader, PumpStop, blocking_reader};
use super::{Cancel, MAX_FINDINGS, Target, ToolUpdate, cancel_signal, emit, target};
use crate::filesearch::{FileMatch, FileSearchSpec, MAX_SEARCH_DEPTH, SearchLimits, SearchStats};
use crate::hexdata::{MAX_STRING_RUNS, StringRun, strings_in};
use crate::state::{SharedCore, uerr};
use aemu_adb::validate_remote_path;
use aemu_sdk::UserError;
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Where updates of a running search go (the UI, or a test).
pub(crate) type Sink = Arc<dyn Fn(ToolUpdate) + Send + Sync>;

/// Longest the resolve script runs (two `find` walks of the folder).
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(120);
/// Most bytes of the resolve script's answer kept.
const RESOLVE_CAP: usize = 16 * 1024;
/// Bytes of a file scanned for strings at once.
pub(crate) const STRINGS_WINDOW: usize = 1024 * 1024;
/// Most bytes of an open string carried to the next window.
const STRINGS_CARRY: usize = 4 * 1024;
/// Most bytes of a file read for strings.
pub(crate) const MAX_STRINGS_BYTES: u64 = 1024 * 1024 * 1024;
/// Bytes read from the stream at a time.
const READ_CHUNK: usize = 64 * 1024;

/// The title of a search the host refuses before it runs.
const CANT_RUN: &str = "This search can't run";

/// The resolve script: `$1` the root, `$2` the `find -maxdepth`, `$3` the
/// largest size, `$4` one more, `$5` the marker. It answers `N` (not there
/// or not readable) or `R` (refused) before the marker, or five NUL-separated
/// fields: `d` or `f`, the resolved path, `f` (filtered) or `w` (whole
/// folder), the count of files to send and of files too large (both empty
/// for `w`). `$0` is the placeholder `sh`.
pub(crate) const RESOLVE_SCRIPT: &str = r#"if [ -d "$1" ]; then cd -P -- "$1" 2>/dev/null || { printf "N%s" "$5"; exit 0; }; r=$(pwd -P); k=d
elif [ -f "$1" ]; then r=$(readlink -f -- "$1" 2>/dev/null); k=f
else printf "N%s" "$5"; exit 0; fi
case "$r" in /|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*) printf "R%s" "$5"; exit 0;; /*) ;; *) printf "N%s" "$5"; exit 0;; esac
p=${r%/*}; [ -n "$p" ] || p=/
cd -P -- "$p" 2>/dev/null || { printf "N%s" "$5"; exit 0; }
t="./${r##*/}"
if find /dev/null -maxdepth 0 -type f -size -1c -print0 >/dev/null 2>&1 && tar --null -T /dev/null -cf /dev/null /dev/null >/dev/null 2>&1; then
o=f; n=$(find "$t" -maxdepth "$2" -type f -size "-${4}c" 2>/dev/null | wc -l); l=$(find "$t" -maxdepth "$2" -type f -size "+${3}c" 2>/dev/null | wc -l)
else o=w; n=; l=; fi
printf "%s\000%s\000%s\000%s\000%s%s" "$k" "$r" "$o" "$n" "$l" "$5""#;

/// The stream script: `$1` the resolved root, `$2` `f` (filtered) or `w`
/// (whole), `$3` the `find -maxdepth`, `$4` the largest size plus one. It
/// checks the root again (refused: 98, gone: 97, changed into a link: 96)
/// and reads it relative to its parent, so no link is followed after the
/// check. Errors go to `/dev/null` so they can't end up in the stream.
pub(crate) const STREAM_SCRIPT: &str = r#"set -f
case "$1" in /|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*) exit 98;; /*) ;; *) exit 98;; esac
p=${1%/*}; b=${1##*/}; [ -n "$p" ] || p=/
cd -P -- "$p" 2>/dev/null || exit 97
[ "$(pwd -P)" = "$p" ] && [ -n "$b" ] && [ ! -L "$b" ] && [ -e "$b" ] || exit 96
if [ "$2" = f ]; then find "./$b" -maxdepth "$3" -type f -size "-${4}c" -print0 2>/dev/null | tar --null -T - -cf - 2>/dev/null
else tar -cf - -- "./$b" 2>/dev/null; fi"#;

/// The strings script: `$1` the file; 97 when it isn't a regular file.
pub(crate) const STRINGS_SCRIPT: &str =
    r#"if [ -f "$1" ]; then cat -- "$1" 2>/dev/null; else exit 97; fi"#;

/// The stream script's exit statuses.
const STATUS_CHANGED: i32 = 96;
const STATUS_GONE: i32 = 97;
const STATUS_REFUSED: i32 = 98;

/// `find -maxdepth` for the engine's depth limit: the files right in the
/// root are at depth 1 for `find`, 0 for the engine.
fn find_depth(max_depth: Option<u32>) -> String {
    let d = max_depth.unwrap_or(MAX_SEARCH_DEPTH).min(MAX_SEARCH_DEPTH);
    (d + 1).to_string()
}

/// The `exec-out` words of [`RESOLVE_SCRIPT`].
pub(crate) fn resolve_args(
    root: &str,
    max_depth: Option<u32>,
    largest: u64,
    marker: &str,
) -> Vec<String> {
    vec![
        "sh".to_owned(),
        "-c".to_owned(),
        RESOLVE_SCRIPT.to_owned(),
        "sh".to_owned(),
        root.to_owned(),
        find_depth(max_depth),
        largest.to_string(),
        largest.saturating_add(1).to_string(),
        marker.to_owned(),
    ]
}

/// The `exec-out` words of [`STREAM_SCRIPT`].
pub(crate) fn stream_args(
    resolved: &str,
    filtered: bool,
    max_depth: Option<u32>,
    largest: u64,
) -> Vec<String> {
    vec![
        "sh".to_owned(),
        "-c".to_owned(),
        STREAM_SCRIPT.to_owned(),
        "sh".to_owned(),
        resolved.to_owned(),
        if filtered { "f" } else { "w" }.to_owned(),
        find_depth(max_depth),
        largest.saturating_add(1).to_string(),
    ]
}

/// What the resolve script said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Resolved {
    /// Not there, not a file or folder, or not readable.
    Missing,
    /// `/`, `/proc`, `/sys` or `/dev`, as resolved.
    Refused,
    Found {
        folder: bool,
        /// The resolved path (absolute, plain).
        path: String,
        /// The device sends only the files to search.
        filtered: bool,
        /// Files to send, and files over the largest size (filtered only).
        candidates: Option<u64>,
        large: Option<u64>,
    },
}

fn count(field: &[u8]) -> Option<u64> {
    std::str::from_utf8(field).ok()?.trim().parse().ok()
}

/// The resolve script's answer (the marker taken off), or `None` when it
/// isn't one.
pub(crate) fn parse_resolved(body: &[u8]) -> Option<Resolved> {
    match body {
        b"N" => return Some(Resolved::Missing),
        b"R" => return Some(Resolved::Refused),
        _ => {}
    }
    let mut parts = body.split(|b| *b == 0);
    let (Some(kind), Some(path), Some(mode), Some(n), Some(l), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return None;
    };
    let folder = match kind {
        b"d" => true,
        b"f" => false,
        _ => return None,
    };
    let path = std::str::from_utf8(path).ok()?;
    if validate_remote_path(path).is_err() || path.chars().any(char::is_control) {
        return None;
    }
    if search_root_refused(path) {
        return Some(Resolved::Refused);
    }
    let filtered = match mode {
        b"f" => true,
        b"w" => false,
        _ => return None,
    };
    let (candidates, large) = if filtered {
        (Some(count(n)?), Some(count(l)?))
    } else {
        (None, None)
    };
    Some(Resolved::Found {
        folder,
        path: path.to_owned(),
        filtered,
        candidates,
        large,
    })
}

/// Why `spec` can't be searched before anything runs: a bad or refused
/// root, a limit over its ceiling, a bad pattern or filter.
pub(crate) fn check_search(spec: &FileSearchSpec) -> Result<(), UserError> {
    validate_remote_path(&spec.root).map_err(|_| bad_path())?;
    if search_root_refused(&spec.root) {
        return Err(root_refused());
    }
    if spec.limits.max_bytes > SearchLimits::CEILING.max_bytes {
        return Err(uerr(CANT_RUN, "The total can be at most 16 GiB", ""));
    }
    if let Some(why) = spec.problem() {
        return Err(uerr(CANT_RUN, why, ""));
    }
    Ok(())
}

/// The words of `args` as `&str`.
fn words(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}

/// Stops a pump when dropped (a cancelled or aborted command).
struct StopOnDrop(PumpStop);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// A reader that adds what it reads to the transfer's byte counter.
struct Counting<'a> {
    inner: &'a mut ChannelReader,
    progress: Arc<AtomicU64>,
}

impl Read for Counting<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.progress.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

/// Shows the paths of `batch` under the root that was asked for (`to`)
/// rather than where it resolved (`from`).
fn relocate(batch: &mut [FileMatch], from: &str, to: &str) {
    if from == to {
        return;
    }
    for m in batch.iter_mut().filter(|m| m.openable) {
        if m.path == from {
            m.path = to.to_owned();
        } else if let Some(rest) = m.path.strip_prefix(from)
            && rest.starts_with('/')
        {
            m.path = format!("{to}{rest}");
        }
    }
}

/// Runs `spec` on `t`: matches go to `sink` in batches as they are found,
/// and the last update (with the stats) is returned; `None` when `cancel`
/// stopped it (then nothing more is sent).
pub(crate) async fn run_search(
    t: &Target,
    spec: FileSearchSpec,
    request: u64,
    cancel: Arc<Cancel>,
    sink: Sink,
) -> Result<Option<ToolUpdate>, UserError> {
    check_search(&spec)?;
    let access = DataAccess::for_path(t, &spec.root);
    let name = name_for_text(&spec.root);
    let failed = |next: &str, details: &str| uerr(format!("Couldn't search {name}"), next, details);
    let missing = || {
        failed(
            if matches!(access, DataAccess::RunAs(_)) {
                "Only debuggable apps' data can be searched on a Play Store device."
            } else {
                "Check that it exists and may be read."
            },
            "",
        )
    };
    let largest = spec.limits.largest_file;

    let marker = fresh_marker();
    let argv = access.wrap(&words(&resolve_args(
        &spec.root,
        spec.max_depth,
        largest,
        &marker,
    )));
    let args = words(&argv);
    let resolve = t
        .adb
        .exec_out_bytes(&t.serial, &args, RESOLVE_CAP, RESOLVE_TIMEOUT);
    let out = tokio::select! {
        r = resolve => r.map_err(|e| failed("Try again in a moment.", &e.to_string()))?,
        () = cancel.cancelled() => return Ok(None),
    };
    let body = read_marked(out.bytes, &marker).ok_or_else(missing)?;
    let (folder, path, filtered, candidates, large) = match parse_resolved(&body) {
        None => {
            return Err(failed(
                "Try again in a moment.",
                "The device's answer couldn't be read.",
            ));
        }
        Some(Resolved::Missing) => return Err(missing()),
        Some(Resolved::Refused) => return Err(root_refused()),
        Some(Resolved::Found {
            folder,
            path,
            filtered,
            candidates,
            large,
        }) => (folder, path, filtered, candidates, large),
    };
    if folder && spec.limits.max_matches > MAX_FINDINGS {
        return Err(uerr(
            CANT_RUN,
            "More than 2 000 matches only for a hex search of one file",
            "",
        ));
    }
    let large = large.unwrap_or(0);
    let finish = |mut stats: SearchStats| {
        if filtered {
            stats.skipped_large = stats.skipped_large.saturating_add(large);
            stats.files = stats.files.saturating_add(large);
        }
        ToolUpdate::FileSearch {
            request,
            matches: Vec::new().into(),
            done: Some(stats),
        }
    };
    if candidates == Some(0) {
        return Ok(Some(finish(SearchStats::default())));
    }

    let argv = access.wrap(&words(&stream_args(
        &path,
        filtered,
        spec.max_depth,
        largest,
    )));
    let stream = t
        .adb
        .exec_out_stream(&t.serial, &words(&argv))
        .await
        .map_err(|e| failed("Try again in a moment.", &e.to_string()))?;
    let (mut reader, _pump) = blocking_reader(stream);
    let _stop = StopOnDrop(reader.stopper());
    let to = spec.root.trim_end_matches('/').to_owned();
    let mut scan = spec;
    scan.root = path.clone();
    let progress = t.progress.clone();
    let worker_cancel = cancel.clone();
    let work = tokio::task::spawn_blocking(move || {
        let counted = Counting {
            inner: &mut reader,
            progress,
        };
        let stats =
            crate::filesearch::scan_tar(counted, &scan, worker_cancel.flag(), |mut batch| {
                if worker_cancel.is_cancelled() {
                    return;
                }
                relocate(&mut batch, &path, &to);
                sink(ToolUpdate::FileSearch {
                    request,
                    matches: batch.into(),
                    done: None,
                });
            });
        (stats, reader.exit_code())
    });
    let (stats, exit) = tokio::select! {
        r = work => r.map_err(|_| failed("Try again in a moment.", "The search stopped unexpectedly."))?,
        () = cancel.cancelled() => return Ok(None),
    };
    if cancel.is_cancelled() {
        return Ok(None);
    }
    if stats.files == 0 {
        match exit {
            Some(STATUS_REFUSED) => return Err(root_refused()),
            Some(STATUS_GONE) => return Err(missing()),
            Some(STATUS_CHANGED) => {
                return Err(failed(
                    "It changed while the search started. Try again.",
                    "",
                ));
            }
            _ => {}
        }
    }
    Ok(Some(finish(stats)))
}

fn printable(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || b == b'\t'
}

/// Where the trailing UTF-16 LE run of alignment `align` starts (the end of
/// the last whole unit when there is none).
fn utf16_tail(buf: &[u8], align: usize) -> usize {
    let units = buf.len().saturating_sub(align) / 2;
    let mut at = align.min(buf.len()) + units * 2;
    while at >= align + 2 {
        match (buf.get(at - 2), buf.get(at - 1)) {
            (Some(&b), Some(&0)) if printable(b) => at -= 2,
            _ => break,
        }
    }
    at
}

/// Where a string that may go on past the end of `buf` starts: the earliest
/// start of the trailing ASCII run and the two UTF-16 runs.
fn open_tail(buf: &[u8]) -> usize {
    let mut ascii = buf.len();
    while ascii > 0 && buf.get(ascii - 1).is_some_and(|b| printable(*b)) {
        ascii -= 1;
    }
    ascii.min(utf16_tail(buf, 0)).min(utf16_tail(buf, 1))
}

/// The strings of one window `buf` (at `base`) that end inside it, at most
/// `room`; where the next window must start (relative to `buf`); and
/// whether strings were left out at `room`. `last`: no bytes follow.
fn strings_window(
    buf: &[u8],
    base: u64,
    min_len: usize,
    last: bool,
    room: usize,
) -> (Vec<StringRun>, usize, bool) {
    let tail = if last {
        buf.len()
    } else {
        open_tail(buf).max(buf.len().saturating_sub(STRINGS_CARRY))
    };
    let mut found = Vec::new();
    // Room for every string of the carried tail too, so only a real excess
    // reports a cut.
    let cap = room.saturating_add(1).saturating_add(buf.len() - tail);
    let cut = strings_in(buf, base, min_len, &mut found, cap);
    let before = found.len();
    let limit = base.saturating_add(tail as u64);
    found.retain(|r| r.offset < limit);
    let mut more = cut && found.len() == before;
    if found.len() > room {
        found.truncate(room);
        more = true;
    }
    (found, tail, more)
}

/// Reads `buf` full to `want` bytes (or to the end); the bytes read.
fn fill(rd: &mut impl Read, buf: &mut Vec<u8>, want: usize, cancel: &Cancel) -> Option<usize> {
    let mut total = 0;
    while buf.len() < want {
        if cancel.is_cancelled() {
            return None;
        }
        let old = buf.len();
        buf.resize(old + READ_CHUNK.min(want - old), 0);
        let n = loop {
            match rd.read(buf.get_mut(old..).unwrap_or_default()) {
                Ok(n) => break n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break 0,
            }
        };
        buf.truncate(old + n);
        if n == 0 {
            break;
        }
        total += n;
    }
    Some(total)
}

/// What a strings scan of a stream did.
struct StringsDone {
    more: bool,
    bytes: u64,
}

/// Scans `rd` for strings, sending each window's to `send`; `None` when
/// cancelled.
fn scan_strings(
    rd: &mut impl Read,
    min_len: usize,
    cancel: &Cancel,
    mut send: impl FnMut(Vec<StringRun>),
) -> Option<StringsDone> {
    let mut buf: Vec<u8> = Vec::with_capacity(STRINGS_WINDOW);
    let (mut base, mut bytes, mut kept) = (0u64, 0u64, 0usize);
    let mut more = false;
    loop {
        let left = MAX_STRINGS_BYTES.saturating_sub(bytes);
        let want = buf
            .len()
            .saturating_add(usize::try_from(left).unwrap_or(usize::MAX))
            .min(STRINGS_WINDOW);
        let n = fill(rd, &mut buf, want, cancel)?;
        bytes = bytes.saturating_add(n as u64);
        let capped = bytes >= MAX_STRINGS_BYTES;
        let last = capped || buf.len() < STRINGS_WINDOW;
        if capped {
            // At the byte cap: one more byte says whether the file went on.
            let mut probe = [0u8; 1];
            more = matches!(rd.read(&mut probe), Ok(1));
        }
        let room = MAX_STRING_RUNS.saturating_sub(kept);
        let (runs, keep_from, cut) = strings_window(&buf, base, min_len, last, room);
        kept += runs.len();
        if cancel.is_cancelled() {
            return None;
        }
        if !runs.is_empty() {
            send(runs);
        }
        if cut {
            return Some(StringsDone { more: true, bytes });
        }
        if last {
            return Some(StringsDone { more, bytes });
        }
        buf.drain(..keep_from);
        base = base.saturating_add(keep_from as u64);
    }
}

/// Lists the strings of `path` on `t` (at least `min_len` characters, at
/// most [`MAX_STRING_RUNS`] from the first [`MAX_STRINGS_BYTES`]): batches
/// go to `sink`, the last update (`done`) is returned; `None` when `cancel`
/// stopped it.
pub(crate) async fn run_strings(
    t: &Target,
    path: &str,
    min_len: usize,
    request: u64,
    cancel: Arc<Cancel>,
    sink: Sink,
) -> Result<Option<ToolUpdate>, UserError> {
    validate_remote_path(path).map_err(|_| bad_path())?;
    let name = name_for_text(path);
    let failed = |next: &str, details: &str| uerr(format!("Couldn't read {name}"), next, details);
    let access = DataAccess::for_path(t, path);
    let argv = access.wrap(&["sh", "-c", STRINGS_SCRIPT, "sh", path]);
    let stream = t
        .adb
        .exec_out_stream(&t.serial, &words(&argv))
        .await
        .map_err(|e| failed("Try again in a moment.", &e.to_string()))?;
    let (mut reader, _pump) = blocking_reader(stream);
    let _stop = StopOnDrop(reader.stopper());
    let progress = t.progress.clone();
    let worker_cancel = cancel.clone();
    let work = tokio::task::spawn_blocking(move || {
        let mut counted = Counting {
            inner: &mut reader,
            progress,
        };
        let done = scan_strings(&mut counted, min_len, &worker_cancel, |runs| {
            if !worker_cancel.is_cancelled() {
                sink(ToolUpdate::FileStrings {
                    request,
                    runs: runs.into(),
                    done: false,
                    more: false,
                });
            }
        });
        (done, reader.exit_code())
    });
    let (done, exit) = tokio::select! {
        r = work => r.map_err(|_| failed("Try again in a moment.", "The scan stopped unexpectedly."))?,
        () = cancel.cancelled() => return Ok(None),
    };
    let Some(done) = done.filter(|_| !cancel.is_cancelled()) else {
        return Ok(None);
    };
    if done.bytes == 0 && exit == Some(STATUS_GONE) {
        return Err(failed(
            "Check that it is a file that exists and may be read.",
            "",
        ));
    }
    Ok(Some(ToolUpdate::FileStrings {
        request,
        runs: Vec::new().into(),
        done: true,
        more: done.more,
    }))
}

/// Sends updates of a running command to the device window.
fn window_sink(core: &SharedCore, id: &str) -> Sink {
    let (core, id) = (core.clone(), id.to_owned());
    Arc::new(move |u| emit(&core, &id, u))
}

/// `ToolCommand::SearchFiles`.
pub(crate) async fn search_files(
    core: &SharedCore,
    id: &str,
    spec: FileSearchSpec,
    request: u64,
) -> Result<Vec<ToolUpdate>, UserError> {
    check_search(&spec)?;
    let t = target(core, id).await?;
    let sink = window_sink(core, id);
    Ok(run_search(&t, spec, request, cancel_signal(), sink)
        .await?
        .into_iter()
        .collect())
}

/// `ToolCommand::FileStrings`.
pub(crate) async fn file_strings(
    core: &SharedCore,
    id: &str,
    path: &str,
    min_len: usize,
    request: u64,
) -> Result<Vec<ToolUpdate>, UserError> {
    validate_remote_path(path).map_err(|_| bad_path())?;
    let t = target(core, id).await?;
    let sink = window_sink(core, id);
    Ok(
        run_strings(&t, path, min_len, request, cancel_signal(), sink)
            .await?
            .into_iter()
            .collect(),
    )
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;
    use crate::filesearch::{FileSearchSpec, SearchKind, SearchLimits};
    use crate::tools::ToolCommand;
    use aemu_adb::Adb;
    use aemu_avd::DeviceKind;
    use aemu_testkit::fixtures::{tar_entry, tar_of};
    use aemu_testkit::scripts::{AdbRule, argv_words, scripted_adb};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    /// Prints the argument `k` places from the end (0: the last).
    fn print_arg(k: usize) -> String {
        format!(r#"n=$(($# - {k})); eval "a=\${{$n}}"; eval "printf %s $a""#)
    }

    /// The resolve script's answer: kind, resolved path, mode, candidate
    /// and large counts, then its marker (the last argument).
    fn resolve_rule(kind: &str, root: &str, mode: &str, n: &str, l: &str) -> AdbRule {
        AdbRule::ok("*\"'sh' '-c' 'if [ -d\"*", "").then(&format!(
            r#"printf '%s\000%s\000%s\000%s\000%s' '{kind}' '{root}' '{mode}' '{n}' '{l}'; {}"#,
            print_arg(0)
        ))
    }

    fn stream_rule(shell: &str) -> AdbRule {
        AdbRule::ok("*\"'sh' '-c' 'set -f\"*", "").then(shell)
    }

    fn strings_rule(shell: &str) -> AdbRule {
        AdbRule::ok("*\"'sh' '-c' 'if [ -f\"*", "").then(shell)
    }

    fn target_with(
        dir: &Path,
        kind: DeviceKind,
        root: bool,
        rules: &[AdbRule],
    ) -> (Target, PathBuf) {
        let (bin, log) = scripted_adb(dir, rules);
        let t = Target {
            adb: Adb::new(bin, 5137, vec![]),
            serial: "emulator-5554".into(),
            kind,
            root,
            generation: 0,
            progress: Default::default(),
        };
        (t, log)
    }

    type Sent = Arc<Mutex<Vec<ToolUpdate>>>;

    fn collector() -> (Sent, Sink) {
        let sent: Sent = Arc::default();
        let s = sent.clone();
        (sent, Arc::new(move |u| s.lock().unwrap().push(u)))
    }

    fn spec(root: &str, pattern: &str) -> FileSearchSpec {
        FileSearchSpec {
            root: root.into(),
            pattern: pattern.into(),
            ..FileSearchSpec::default()
        }
    }

    fn write_tar(dir: &Path, files: &[(&str, &[u8])]) -> PathBuf {
        let entries: Vec<Vec<u8>> = files.iter().map(|(n, d)| tar_entry(n, b'0', d)).collect();
        let path = dir.join("stream.tar");
        std::fs::write(&path, tar_of(&entries)).unwrap();
        path
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn search_streams_tar_and_answers_in_batches() {
        let tmp = tempfile::tempdir().unwrap();
        let tar = write_tar(
            tmp.path(),
            &[
                ("./top/a.txt", b"hello needle\n"),
                ("./top/sub/b.txt", b"one\nneedle again\n"),
            ],
        );
        let (t, log) = target_with(
            tmp.path(),
            DeviceKind::Research,
            true,
            &[
                resolve_rule("d", "/storage/emulated/0/top", "f", "2", "3"),
                stream_rule(&format!("cat '{}'", tar.display())),
            ],
        );
        let (sent, send) = collector();
        let fin = run_search(&t, spec("/sdcard/top", "needle"), 7, Arc::default(), send)
            .await
            .expect("the search ran")
            .expect("not cancelled");
        let sent = sent.lock().unwrap().clone();
        let mut all = sent;
        all.push(fin);
        assert_eq!(all.len(), 2, "{all:?}");
        match &all[0] {
            ToolUpdate::FileSearch {
                request,
                matches,
                done,
            } => {
                assert_eq!(*request, 7);
                assert!(done.is_none());
                let paths: Vec<&str> = matches.iter().map(|m| m.path.as_str()).collect();
                // Shown under the folder that was asked for.
                assert_eq!(paths, ["/sdcard/top/a.txt", "/sdcard/top/sub/b.txt"]);
                assert_eq!(matches[1].line, Some(2));
            }
            other => panic!("{other:?}"),
        }
        match &all[1] {
            ToolUpdate::FileSearch {
                request,
                matches,
                done: Some(stats),
            } => {
                assert_eq!(*request, 7);
                assert!(matches.is_empty());
                assert_eq!(stats.skipped_large, 3, "counted on the device");
                assert_eq!(stats.files, 5);
                assert_eq!(stats.stopped, None);
            }
            other => panic!("{other:?}"),
        }
        // The stream script got the resolved folder, the mode, the depth and
        // the size bound, each its own word.
        let words = argv_words(&log);
        let at = words.iter().position(|w| w == "'set -f").unwrap();
        let sh = at + words[at..].iter().position(|w| w == "'sh'").unwrap();
        let largest = SearchLimits::DEFAULT.largest_file;
        assert_eq!(
            &words[sh..],
            [
                "'sh'".to_owned(),
                "'/storage/emulated/0/top'".to_owned(),
                "'f'".to_owned(),
                "'65'".to_owned(),
                format!("'{}'", largest + 1),
            ]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn search_play_store_app_folder_uses_run_as() {
        let tmp = tempfile::tempdir().unwrap();
        let tar = write_tar(tmp.path(), &[("./files/a.txt", b"x needle")]);
        let (t, log) = target_with(
            tmp.path(),
            DeviceKind::PlayStore,
            false,
            &[
                resolve_rule("d", "/data/data/com.x/files", "f", "1", "0"),
                stream_rule(&format!("cat '{}'", tar.display())),
            ],
        );
        let (_, send) = collector();
        let fin = run_search(
            &t,
            spec("/data/data/com.x/files", "needle"),
            1,
            Arc::default(),
            send,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(matches!(fin, ToolUpdate::FileSearch { done: Some(_), .. }));
        let words = argv_words(&log);
        let execs: Vec<usize> = words
            .iter()
            .enumerate()
            .filter(|(_, w)| *w == "exec-out")
            .map(|(i, _)| i)
            .collect();
        assert_eq!(execs.len(), 2, "{words:?}");
        for i in execs {
            assert_eq!(
                &words[i + 1..i + 4],
                ["'run-as'", "'com.x'", "'sh'"],
                "{words:?}"
            );
        }
    }

    #[test]
    fn search_root_refused() {
        for root in ["/proc", "/", "/sys/kernel", "/dev"] {
            let e = check_search(&spec(root, "x")).expect_err(root);
            assert!(e.next_step.contains("/proc"), "{e:?}");
        }
        assert!(check_search(&spec("/sdcard", "x")).is_ok());
        assert!(check_search(&spec("sdcard", "x")).is_err(), "relative");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_folder_that_resolves_into_proc_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let (t, log) = target_with(
            tmp.path(),
            DeviceKind::Research,
            true,
            &[AdbRule::ok("*\"'sh' '-c' 'if [ -d\"*", "")
                .then(&format!("printf R; {}", print_arg(0)))],
        );
        let (_, send) = collector();
        let e = run_search(&t, spec("/sdcard/link", "x"), 1, Arc::default(), send)
            .await
            .expect_err("refused");
        assert!(e.next_step.contains("/proc"), "{e:?}");
        let words = argv_words(&log);
        assert!(!words.iter().any(|w| w == "'set -f"), "no stream");
    }

    #[test]
    fn limits_over_ceiling_refused() {
        let mut s = spec("/sdcard", "x");
        s.limits.max_bytes = SearchLimits::CEILING.max_bytes + 1;
        let e = check_search(&s).expect_err("over the ceiling");
        assert_eq!(e.next_step, "The total can be at most 16 GiB");
        let mut s = spec("/sdcard", "x");
        s.limits.max_files = 2_000_000;
        assert!(check_search(&s).is_err());
        let mut s = spec("/sdcard", "x");
        s.limits.max_matches = 5_000;
        let e = check_search(&s).expect_err("a text search keeps 2 000");
        assert!(e.next_step.contains("2 000"), "{e:?}");
        // A hex search may ask for more, here (the folder check comes once
        // the device says what the root is).
        let mut s = spec("/sdcard/a.bin", "de ad");
        s.kind = SearchKind::Hex;
        s.limits.max_matches = 5_000;
        assert!(check_search(&s).is_ok());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn more_than_2000_hex_hits_only_for_one_file() {
        let tmp = tempfile::tempdir().unwrap();
        let tar = write_tar(tmp.path(), &[("./a.bin", b"\xde\xad")]);
        let mut s = spec("/sdcard/top", "de ad");
        s.kind = SearchKind::Hex;
        s.limits.max_matches = 5_000;
        let (t, _) = target_with(
            tmp.path(),
            DeviceKind::Research,
            true,
            &[
                resolve_rule("d", "/sdcard/top", "f", "1", "0"),
                stream_rule(&format!("cat '{}'", tar.display())),
            ],
        );
        let (_, send) = collector();
        let e = run_search(&t, s.clone(), 1, Arc::default(), send)
            .await
            .expect_err("a folder keeps 2 000");
        assert!(e.next_step.contains("one file"), "{e:?}");
        let tmp = tempfile::tempdir().unwrap();
        let tar = write_tar(tmp.path(), &[("./a.bin", b"\xde\xad")]);
        let (t, _) = target_with(
            tmp.path(),
            DeviceKind::Research,
            true,
            &[
                resolve_rule("f", "/sdcard/a.bin", "f", "1", "0"),
                stream_rule(&format!("cat '{}'", tar.display())),
            ],
        );
        s.root = "/sdcard/a.bin".into();
        let (_, send) = collector();
        let fin = run_search(&t, s, 1, Arc::default(), send).await.unwrap();
        assert!(fin.is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn no_file_to_search_answers_without_a_stream() {
        let tmp = tempfile::tempdir().unwrap();
        let (t, log) = target_with(
            tmp.path(),
            DeviceKind::Research,
            true,
            &[resolve_rule("d", "/sdcard/top", "f", "0", "4")],
        );
        let (sent, send) = collector();
        let fin = run_search(&t, spec("/sdcard/top", "x"), 3, Arc::default(), send)
            .await
            .unwrap()
            .unwrap();
        assert!(sent.lock().unwrap().is_empty());
        match fin {
            ToolUpdate::FileSearch {
                done: Some(stats), ..
            } => {
                assert_eq!(stats.skipped_large, 4);
                assert_eq!(stats.stopped, None);
            }
            other => panic!("{other:?}"),
        }
        assert!(!argv_words(&log).iter().any(|w| w == "'set -f"));
    }

    fn pid_alive(pid: &str) -> bool {
        std::process::Command::new("kill")
            .args(["-0", pid])
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancel_kills_the_stream() {
        let tmp = tempfile::tempdir().unwrap();
        let pidfile = tmp.path().join("pid");
        let (t, _) = target_with(
            tmp.path(),
            DeviceKind::Research,
            true,
            &[
                resolve_rule("d", "/sdcard/top", "f", "9", "0"),
                stream_rule(&format!(
                    "echo $$ > '{}'; exec sleep 600",
                    pidfile.display()
                )),
            ],
        );
        let cancel: Arc<Cancel> = Arc::default();
        let (sent, send) = collector();
        let task = tokio::spawn({
            let cancel = cancel.clone();
            async move { run_search(&t, spec("/sdcard/top", "x"), 1, cancel, send).await }
        });
        let started = Instant::now();
        while !pidfile.exists() {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "the stream started"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let pid = std::fs::read_to_string(&pidfile).unwrap().trim().to_owned();
        assert!(pid_alive(&pid));
        cancel.cancel();
        let r = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the search ended")
            .unwrap();
        assert!(matches!(r, Ok(None)), "{r:?}");
        while pid_alive(&pid) {
            assert!(started.elapsed() < Duration::from_secs(15), "adb survived");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(sent.lock().unwrap().is_empty(), "nothing after a cancel");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn strings_of_a_large_file_stream() {
        let tmp = tempfile::tempdir().unwrap();
        let mut data = vec![0u8; 5 * 1024 * 1024 + 100];
        data[..10].copy_from_slice(b"HELLOWORLD");
        // Across the first window's edge.
        let edge = STRINGS_WINDOW - 3;
        data[edge..edge + 8].copy_from_slice(b"ACROSSIT");
        // UTF-16 LE further on.
        let at = 3 * 1024 * 1024 + 1;
        for (i, b) in "wide".bytes().enumerate() {
            data[at + 2 * i] = b;
        }
        let file = tmp.path().join("big.bin");
        std::fs::write(&file, &data).unwrap();
        let (t, log) = target_with(
            tmp.path(),
            DeviceKind::Research,
            true,
            &[strings_rule(&format!("cat '{}'", file.display()))],
        );
        let (sent, send) = collector();
        let fin = run_strings(&t, "/sdcard/big.bin", 4, 9, Arc::default(), send)
            .await
            .unwrap()
            .unwrap();
        let mut runs = Vec::new();
        let sent = sent.lock().unwrap().clone();
        assert!(!sent.is_empty());
        for u in sent.into_iter().chain([fin.clone()]) {
            match u {
                ToolUpdate::FileStrings {
                    request,
                    runs: r,
                    done,
                    more,
                } => {
                    assert_eq!(request, 9);
                    assert!(!more);
                    runs.extend(r.into_inner());
                    let _ = done;
                }
                other => panic!("{other:?}"),
            }
        }
        assert!(matches!(fin, ToolUpdate::FileStrings { done: true, .. }));
        let texts: Vec<(u64, &str, bool)> = runs
            .iter()
            .map(|r| (r.offset, r.text.as_str(), r.utf16))
            .collect();
        assert_eq!(
            texts,
            [
                (0, "HELLOWORLD", false),
                (edge as u64, "ACROSSIT", false),
                (at as u64, "wide", true),
            ]
        );
        let words = argv_words(&log);
        assert!(words.iter().any(|w| w == "'/sdcard/big.bin'"), "{words:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn strings_stop_at_the_run_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let mut data = Vec::new();
        for _ in 0..(crate::hexdata::MAX_STRING_RUNS + 10) {
            data.extend_from_slice(b"abcd\0");
        }
        let file = tmp.path().join("many.bin");
        std::fs::write(&file, &data).unwrap();
        let (t, _) = target_with(
            tmp.path(),
            DeviceKind::Research,
            true,
            &[strings_rule(&format!("cat '{}'", file.display()))],
        );
        let (sent, send) = collector();
        let fin = run_strings(&t, "/sdcard/many.bin", 4, 1, Arc::default(), send)
            .await
            .unwrap()
            .unwrap();
        let mut total = 0;
        for u in sent.lock().unwrap().iter().chain([&fin]) {
            if let ToolUpdate::FileStrings { runs, .. } = u {
                total += runs.len();
            }
        }
        assert_eq!(total, crate::hexdata::MAX_STRING_RUNS);
        assert!(matches!(
            fin,
            ToolUpdate::FileStrings {
                done: true,
                more: true,
                ..
            }
        ));
    }

    /// The device scripts with the host's `find` and `tar`: the resolve
    /// script picks the filtered path and counts, and the stream script
    /// sends only the files at most the largest size.
    #[test]
    fn the_scripts_filter_on_the_device_side() {
        let dir = tempfile::tempdir().unwrap();
        let top = dir.path().join("top");
        std::fs::create_dir_all(top.join("sub/deeper")).unwrap();
        std::fs::write(top.join("small.txt"), b"needle").unwrap();
        std::fs::write(top.join("big.bin"), vec![b'x'; 5000]).unwrap();
        std::fs::write(top.join("sub/deeper/deep.txt"), b"needle").unwrap();
        let root = std::fs::canonicalize(&top).unwrap();
        let root = root.to_str().unwrap();
        let out = std::process::Command::new("sh")
            .env("COPYFILE_DISABLE", "1")
            .args(&resolve_args(root, Some(0), 1000, "MK42")[1..])
            .output()
            .unwrap();
        let body = crate::tools::read_marked(out.stdout.clone(), "MK42").expect("marker");
        let r = parse_resolved(&body).expect("an answer");
        assert_eq!(
            r,
            Resolved::Found {
                folder: true,
                path: root.to_owned(),
                filtered: true,
                candidates: Some(1),
                large: Some(1),
            }
        );
        let out = std::process::Command::new("sh")
            .env("COPYFILE_DISABLE", "1")
            .args(&stream_args(root, true, Some(0), 1000)[1..])
            .output()
            .unwrap();
        let mut found = Vec::new();
        let s = FileSearchSpec {
            root: root.to_owned(),
            pattern: "needle".into(),
            ..FileSearchSpec::default()
        };
        let stats = crate::filesearch::scan_tar(
            out.stdout.as_slice(),
            &s,
            &std::sync::atomic::AtomicBool::new(false),
            |b| found.extend(b),
        );
        assert_eq!(stats.files, 1, "only the small file came: {stats:?}");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, format!("{root}/small.txt"));
        // The whole folder, as the fallback sends it.
        let out = std::process::Command::new("sh")
            .env("COPYFILE_DISABLE", "1")
            .args(&stream_args(root, false, Some(0), 1000)[1..])
            .output()
            .unwrap();
        let stats = crate::filesearch::scan_tar(
            out.stdout.as_slice(),
            &s,
            &std::sync::atomic::AtomicBool::new(false),
            |_| {},
        );
        assert_eq!(stats.files, 3, "{stats:?}");
    }

    /// A `tar` without `--null` (a stand-in that refuses it) makes the
    /// resolve script choose the whole-folder stream.
    #[test]
    fn the_resolve_script_falls_back_without_null() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let tar = bin.join("tar");
        std::fs::write(
            &tar,
            "#!/bin/sh\nfor a; do [ \"$a\" = --null ] && { echo 'tar: Unknown option' >&2; exit 1; }; done\nexit 0\n",
        )
        .unwrap();
        std::fs::set_permissions(&tar, std::fs::Permissions::from_mode(0o755)).unwrap();
        let top = dir.path().join("top");
        std::fs::create_dir(&top).unwrap();
        let root = std::fs::canonicalize(&top).unwrap();
        let root = root.to_str().unwrap();
        let out = std::process::Command::new("sh")
            .env("COPYFILE_DISABLE", "1")
            .args(&resolve_args(root, None, 1000, "MK42")[1..])
            .env(
                "PATH",
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            )
            .output()
            .unwrap();
        let body = crate::tools::read_marked(out.stdout, "MK42").expect("marker");
        let r = parse_resolved(&body).unwrap();
        assert!(
            matches!(
                r,
                Resolved::Found {
                    filtered: false,
                    candidates: None,
                    large: None,
                    ..
                }
            ),
            "{r:?}"
        );
    }

    #[test]
    fn answers_debug_without_contents() {
        let m = crate::filesearch::FileMatch {
            path: "/sdcard/secret-name.txt".into(),
            openable: true,
            offset: 0,
            line: Some(1),
            encoding: crate::filesearch::SearchEncoding::Utf8,
            excerpt: "password=hunter2".into(),
            hit: 0..8,
            secret: true,
        };
        let u = ToolUpdate::FileSearch {
            request: 1,
            matches: vec![m].into(),
            done: None,
        };
        let text = format!("{u:?}");
        assert!(
            !text.contains("hunter2") && !text.contains("secret-name"),
            "{text}"
        );
        let c = ToolCommand::SearchFiles {
            spec: spec("/sdcard/private-dir", "hunter2"),
            request: 1,
        };
        let text = format!("{c:?}");
        assert!(
            !text.contains("hunter2") && !text.contains("private-dir"),
            "{text}"
        );
        let c = ToolCommand::FileStrings {
            path: "/sdcard/a".into(),
            min_len: 4,
            request: 2,
        };
        assert_eq!(c.action_key().as_deref(), Some("file-strings"));
        assert_eq!(
            ToolCommand::SearchFiles {
                spec: spec("/sdcard", "x"),
                request: 1
            }
            .action_key()
            .as_deref(),
            Some("search-files")
        );
    }
}
