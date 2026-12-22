//! Live logcat and saving the log. The stream is one task per device, kept in
//! `Live::logcat`: it ends when the tool closes, the device stops or
//! disconnects, or the app quits, and its adb child dies with it.

use super::files::{RemoveOnDrop, ensure_exports, reserve};
use super::flow::Flow;
use super::{Batch, LOG_BATCH_MAX, LOG_BATCH_WAIT, ToolUpdate, device_reset, emit, target};
use crate::media::{safe_file_name, timestamp};
use crate::state::{SharedCore, not_running, uerr};
use aemu_adb::{Adb, AdbError, LineStream, ProcessInfo, parse_threadtime};
use aemu_emulator::RunState;
use aemu_sdk::UserError;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::time::{Instant, MissedTickBehavior};

/// How often the process names are refreshed.
const NAMES_EVERY: Duration = Duration::from_secs(1);
/// The least time between two reads of the names triggered by unknown pids.
const REFRESH_MIN: Duration = Duration::from_millis(300);
/// The biggest log that is saved to a file (the UI checks it too, before it
/// builds the text).
pub const MAX_SAVED_LOG_BYTES: usize = 64 * 1024 * 1024;

/// Why a log of `bytes` bytes isn't saved.
pub fn log_too_big(bytes: usize) -> UserError {
    uerr(
        "The log is too big to save",
        "Clear the log and save a smaller part.",
        format!("{bytes} bytes"),
    )
}

/// Starts logcat for the start command that got `epoch` (see `Live`).
pub(crate) async fn start(
    core: &SharedCore,
    id: &str,
    epoch: u64,
    since: Option<&str>,
    buffers: &[aemu_adb::LogBufferKind],
) -> Result<(), UserError> {
    let t = target(core, id).await?;
    // Asked of the device, never read from the log (an app can write any
    // line): the pid that makes process and ANR lines trustworthy.
    let system_pid = system_server_pid(&t.adb, &t.serial).await;
    let stream = t
        .adb
        .logcat_since(&t.serial, since, buffers)
        .await
        .map_err(|e| {
            uerr(
                "Couldn't start logcat",
                "Try again in a moment.",
                e.to_string(),
            )
        })?;
    // The task waits for the go-ahead, so that it cannot end before it is
    // registered (and then be taken for a stale one).
    let (go_tx, go_rx) = oneshot::channel();
    let generation = t.generation;
    let task = tokio::spawn(stream_task(
        core.clone(),
        id.to_owned(),
        t.adb,
        t.serial,
        stream,
        go_rx,
    ));
    let mut live = core.live();
    match live.get_mut(id).filter(|l| l.state == RunState::Running) {
        // A stop or a newer start came in meanwhile: this stream is not
        // wanted, and its child dies with the task.
        Some(l) if l.logcat_epoch != epoch => {
            task.abort();
            Ok(())
        }
        // adbd restarted (a snapshot load) since the target was taken.
        Some(l) if l.generation != generation => {
            task.abort();
            Err(device_reset())
        }
        Some(l) => {
            if let Some(old) = l.logcat.replace(task.abort_handle()) {
                old.abort();
            }
            // The ring holds this stream's lines only.
            l.log_ring = super::LogRing::new(system_pid);
            // Before the first line, so the UI knows whose lines to trust.
            emit(core, id, ToolUpdate::SystemPid(system_pid));
            let _ = go_tx.send(());
            Ok(())
        }
        None => {
            task.abort();
            Err(not_running(id))
        }
    }
}

/// The pid of `system_server` on the device, if exactly one process has
/// that name.
pub(crate) async fn system_server_pid(adb: &Adb, serial: &str) -> Option<u32> {
    match adb.shell(serial, &["pidof", "system_server"]).await {
        Ok(out) => parse_system_pid(&out),
        Err(e) => {
            tracing::debug!("could not read the system_server pid: {e}");
            None
        }
    }
}

/// The pid in the output of `pidof system_server`. More than one answer
/// means an app took the name: then none is trusted.
fn parse_system_pid(out: &str) -> Option<u32> {
    let mut words = out.split_whitespace();
    let pid: u32 = words.next()?.parse().ok()?;
    (words.next().is_none() && pid > 0).then_some(pid)
}

type Names = HashMap<u32, String>;

/// Lines of a pid that has no name yet wait this long for one.
const NAME_WAIT: Duration = Duration::from_secs(2);
/// The most lines waiting for a name (the oldest group goes out unnamed beyond it).
const MAX_WAITING: usize = 5_000;
/// A name is kept this long after its process left the process list, so the
/// last lines of a process that just died still get it.
const DEAD_KEEP: Duration = Duration::from_secs(60);
/// A pid that got no name within [`NAME_WAIT`] passes through unnamed this long.
const NEGATIVE_KEEP: Duration = Duration::from_secs(10);

type Held = std::collections::VecDeque<(Instant, aemu_adb::LogLine)>;

/// Gives lines the process name of their pid. The lines of a pid that has no
/// name yet (an app that just started) wait, in order, for up to
/// [`NAME_WAIT`] and are checked again whenever the names change, instead of
/// going out unnamed (which would hide them from a package filter). Lines of
/// other pids are not held up behind them, and a pid that never gets a name
/// passes through unnamed for a while instead of holding every new line.
pub(crate) struct Resolver {
    names: Names,
    /// When each name was last seen in the process list.
    last_seen: HashMap<u32, Instant>,
    /// Pids that timed out unnamed, and when.
    negative: HashMap<u32, Instant>,
    held: HashMap<u32, Held>,
    held_count: usize,
}

impl Resolver {
    pub(crate) fn new(names: Names) -> Self {
        let now = Instant::now();
        Self {
            last_seen: names.keys().map(|p| (*p, now)).collect(),
            names,
            negative: HashMap::new(),
            held: HashMap::new(),
            held_count: 0,
        }
    }

    /// Takes a line; returns the lines now ready, oldest group first.
    pub(crate) fn push(
        &mut self,
        mut line: aemu_adb::LogLine,
        now: Instant,
    ) -> Vec<aemu_adb::LogLine> {
        let pid = line.pid;
        if let Some(group) = self.held.get_mut(&pid) {
            group.push_back((now, line));
            self.held_count += 1;
        } else if let Some(n) = self.names.get(&pid) {
            line.process = Some(n.clone());
            return vec![line];
        } else if self
            .negative
            .get(&pid)
            .is_some_and(|t| now.duration_since(*t) < NEGATIVE_KEEP)
        {
            return vec![line];
        } else {
            self.held.entry(pid).or_default().push_back((now, line));
            self.held_count += 1;
        }
        let mut ready = vec![];
        while self.held_count > MAX_WAITING {
            let Some(oldest) = self.oldest_group() else {
                break;
            };
            ready.extend(self.flush(oldest, now, false));
        }
        ready.extend(self.release(now));
        ready
    }

    /// New names arrived: they are merged into the known ones.
    pub(crate) fn set_names(&mut self, names: Names, now: Instant) -> Vec<aemu_adb::LogLine> {
        for (pid, name) in names {
            self.last_seen.insert(pid, now);
            self.negative.remove(&pid);
            self.names.insert(pid, name);
        }
        let seen = &self.last_seen;
        self.names.retain(|p, _| {
            seen.get(p)
                .is_some_and(|t| now.duration_since(*t) < DEAD_KEEP)
        });
        self.last_seen
            .retain(|_, t| now.duration_since(*t) < DEAD_KEEP);
        self.release(now)
    }

    /// Groups that got their name or waited long enough go out, named or not.
    pub(crate) fn release(&mut self, now: Instant) -> Vec<aemu_adb::LogLine> {
        self.negative
            .retain(|_, t| now.duration_since(*t) < NEGATIVE_KEEP);
        let mut due: Vec<(Instant, u32, bool)> = self
            .held
            .iter()
            .filter_map(|(pid, g)| {
                let first = g.front()?.0;
                let known = self.names.contains_key(pid);
                (known || now.duration_since(first) >= NAME_WAIT).then_some((first, *pid, known))
            })
            .collect();
        due.sort_by_key(|(first, pid, _)| (*first, *pid));
        let mut ready = vec![];
        for (_, pid, known) in due {
            ready.extend(self.flush(pid, now, known));
        }
        ready
    }

    /// The pid whose group has waited longest.
    fn oldest_group(&self) -> Option<u32> {
        self.held
            .iter()
            .filter_map(|(pid, g)| Some((g.front()?.0, *pid)))
            .min()
            .map(|(_, pid)| pid)
    }

    /// Takes a group out; an unnamed one is remembered as not nameable.
    fn flush(&mut self, pid: u32, now: Instant, known: bool) -> Vec<aemu_adb::LogLine> {
        let Some(group) = self.held.remove(&pid) else {
            return vec![];
        };
        self.held_count -= group.len();
        if !known {
            self.negative.insert(pid, now);
        }
        let name = self.names.get(&pid).cloned();
        group
            .into_iter()
            .map(|(_, mut l)| {
                l.process = name.clone();
                l
            })
            .collect()
    }

    /// Whether lines wait for a name, so the names should be read again now.
    pub(crate) fn waiting(&self) -> bool {
        self.held_count > 0
    }
}

fn names_of(list: Vec<ProcessInfo>) -> Names {
    list.into_iter().map(|p| (p.pid, p.name)).collect()
}

/// The feed point of a device's log lines: the redirect sees them (a
/// redirected app's death marker, plan call 8), the device's log ring
/// keeps them (D20.9), then they go to the UI.
fn feed(flow: &mut Flow, core: &SharedCore, id: &str, lines: Vec<aemu_adb::LogLine>, last: bool) {
    crate::redirect::on_log_lines(core, id, &lines);
    keep_in_ring(core, id, &lines);
    flow.logcat(core, id, lines, last);
}

/// Adds `lines` to the device's log ring, only while the calling task is
/// the device's registered stream (a replaced or stopped one adds nothing).
fn keep_in_ring(core: &SharedCore, id: &str, lines: &[aemu_adb::LogLine]) {
    if lines.is_empty() {
        return;
    }
    let me = tokio::task::try_id();
    if let Some(l) = core.live().get_mut(id)
        && me.is_some()
        && l.logcat.as_ref().map(|h| h.id()) == me
    {
        l.log_ring.extend(lines);
    }
}

async fn stream_task(
    core: SharedCore,
    id: String,
    adb: Adb,
    serial: String,
    mut stream: LineStream,
    go: oneshot::Receiver<()>,
) {
    if go.await.is_err() {
        return;
    }
    let me = tokio::task::id();
    // The first lines are the backlog: have the names ready for them.
    let mut resolver = Resolver::new(
        adb.processes(&serial)
            .await
            .map(names_of)
            .unwrap_or_default(),
    );
    let mut last_refresh = Instant::now();
    let mut every = tokio::time::interval_at(Instant::now() + NAMES_EVERY, NAMES_EVERY);
    every.set_missed_tick_behavior(MissedTickBehavior::Delay);
    type Refresh<'a> =
        Pin<Box<dyn Future<Output = Result<Vec<ProcessInfo>, AdbError>> + Send + 'a>>;
    let mut refresh: Option<Refresh<'_>> = None;
    let mut batch = Batch::new(LOG_BATCH_MAX, LOG_BATCH_WAIT);
    let mut flow = Flow::new();
    loop {
        let due = batch.due().unwrap_or_else(Instant::now);
        tokio::select! {
            line = stream.next_line() => {
                let Some(line) = line else { break };
                // Banners ("--------- beginning of main") and anything else
                // that isn't a threadtime line are dropped.
                if let Some(parsed) = parse_threadtime(&line) {
                    for ready in resolver.push(parsed, Instant::now()) {
                        if let Some(full) = batch.push(ready) {
                            feed(&mut flow, &core, &id, full, false);
                        }
                    }
                    // A pid nobody knows yet: read the names again soon,
                    // not at the next tick.
                    if resolver.waiting() && refresh.is_none() && last_refresh.elapsed() >= REFRESH_MIN {
                        refresh = Some(Box::pin(adb.processes(&serial)));
                        last_refresh = Instant::now();
                    }
                }
            }
            () = tokio::time::sleep_until(due), if batch.due().is_some() => {
                feed(&mut flow, &core, &id, batch.take(), false);
            }
            _ = every.tick(), if refresh.is_none() => {
                refresh = Some(Box::pin(adb.processes(&serial)));
                last_refresh = Instant::now();
            }
            () = tokio::time::sleep(Duration::from_millis(250)), if resolver.waiting() => {
                for ready in resolver.release(Instant::now()) {
                    if let Some(full) = batch.push(ready) {
                        feed(&mut flow, &core, &id, full, false);
                    }
                }
            }
            result = async {
                match refresh.as_mut() {
                    Some(f) => f.await,
                    None => std::future::pending().await,
                }
            }, if refresh.is_some() => {
                refresh = None;
                match result {
                    Ok(list) => {
                        for ready in resolver.set_names(names_of(list), Instant::now()) {
                            if let Some(full) = batch.push(ready) {
                                feed(&mut flow, &core, &id, full, false);
                            }
                        }
                    }
                    Err(e) => tracing::debug!("could not refresh process names: {e}"),
                }
            }
        }
    }
    // The stream ended: lines still waiting go out unnamed.
    for ready in resolver.release(Instant::now() + NAME_WAIT) {
        let _ = batch.push(ready);
    }
    feed(&mut flow, &core, &id, batch.take(), true);
    // Only a stream that is still the registered one reports its end: one
    // that was replaced or closed stays silent.
    let current = core.live().get_mut(&id).is_some_and(|l| {
        let ours = l.logcat.as_ref().is_some_and(|h| h.id() == me) && l.logcat.take().is_some();
        if ours {
            l.log_ring.clear();
        }
        ours
    });
    if current {
        emit(&core, &id, ToolUpdate::LogcatEnded);
    }
}

/// Empties the device's log buffers.
pub(crate) async fn clear(core: &SharedCore, id: &str) -> Result<ToolUpdate, UserError> {
    let t = target(core, id).await?;
    t.adb.clear_logcat(&t.serial).await.map_err(|e| {
        uerr(
            "Couldn't clear the device's log",
            "Try again in a moment.",
            e.to_string(),
        )
    })?;
    Ok(ToolUpdate::Done("Cleared the device's log".into()))
}

/// Writes `text` to a new file in the exports folder. Needs no running device.
pub(crate) async fn save(
    core: &SharedCore,
    id: &str,
    text: String,
) -> Result<ToolUpdate, UserError> {
    let fail = |e: String| {
        uerr(
            "Couldn't save the log",
            "Check that your Downloads folder is writable.",
            e,
        )
    };
    if text.len() > MAX_SAVED_LOG_BYTES {
        return Err(log_too_big(text.len()));
    }
    let dir = ensure_exports(core)?;
    let name = format!(
        "{}.txt",
        safe_file_name(&format!("{id}-logcat-{}", timestamp()))
    );
    let path = reserve(&dir, &name, false).map_err(|e| fail(e.to_string()))?;
    let mut cleanup = RemoveOnDrop::new(&path);
    let target = path.clone();
    tokio::task::spawn_blocking(move || std::fs::write(target, text))
        .await
        .map_err(|e| fail(e.to_string()))?
        .map_err(|e| fail(e.to_string()))?;
    cleanup.disarm();
    Ok(ToolUpdate::Saved {
        what: "Logcat".into(),
        path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_adb::{LogLevel, LogLine};

    fn line(pid: u32) -> LogLine {
        LogLine {
            time: "12-15 10:00:00.000".into(),
            pid,
            tid: pid,
            level: LogLevel::Info,
            tag: "T".into(),
            message: format!("from {pid}"),
            process: None,
        }
    }

    fn names(list: &[(u32, &str)]) -> Names {
        list.iter().map(|(p, n)| (*p, (*n).to_string())).collect()
    }

    fn pids(lines: &[LogLine]) -> Vec<u32> {
        lines.iter().map(|l| l.pid).collect()
    }

    #[test]
    fn a_known_pid_goes_straight_through_named() {
        let mut r = Resolver::new(names(&[(10, "com.a.b")]));
        let out = r.push(line(10), Instant::now());
        assert_eq!(out[0].process.as_deref(), Some("com.a.b"));
        assert!(!r.waiting());
    }

    #[test]
    fn a_line_of_a_new_pid_waits_for_its_name_and_a_known_pid_is_not_held_up() {
        let t0 = Instant::now();
        let mut r = Resolver::new(names(&[(10, "com.a.b")]));
        assert!(r.push(line(20), t0).is_empty(), "held");
        // A known pid behind it comes out at once.
        let out = r.push(line(10), t0);
        assert_eq!(pids(&out), [10]);
        assert_eq!(out[0].process.as_deref(), Some("com.a.b"));
        assert!(r.waiting());
        let out = r.set_names(names(&[(10, "com.a.b"), (20, "com.new")]), t0);
        assert_eq!(pids(&out), [20]);
        assert_eq!(out[0].process.as_deref(), Some("com.new"));
        assert!(!r.waiting());
    }

    #[test]
    fn the_lines_of_one_waiting_pid_keep_their_order() {
        let t0 = Instant::now();
        let mut r = Resolver::new(Names::new());
        let mut a = line(20);
        a.message = "first".into();
        let mut b = line(20);
        b.message = "second".into();
        assert!(r.push(a, t0).is_empty());
        assert!(r.push(b, t0).is_empty());
        let out = r.set_names(names(&[(20, "com.new")]), t0);
        let msgs: Vec<_> = out.iter().map(|l| l.message.as_str()).collect();
        assert_eq!(msgs, ["first", "second"]);
    }

    #[test]
    fn a_pid_that_timed_out_passes_through_unnamed_until_named_or_expired() {
        let t0 = Instant::now();
        let mut r = Resolver::new(Names::new());
        assert!(r.push(line(7), t0).is_empty());
        assert_eq!(pids(&r.release(t0 + NAME_WAIT)), [7]);
        // Now not held any more.
        let t1 = t0 + NAME_WAIT;
        let out = r.push(line(7), t1);
        assert_eq!(pids(&out), [7]);
        assert_eq!(out[0].process, None);
        assert!(!r.waiting());
        // Named later: the negative entry goes away.
        assert!(r.set_names(names(&[(7, "late")]), t1).is_empty());
        assert_eq!(r.push(line(7), t1)[0].process.as_deref(), Some("late"));
        // After the negative time a new unknown pid waits again.
        let mut r = Resolver::new(Names::new());
        assert!(r.push(line(8), t0).is_empty());
        let _ = r.release(t0 + NAME_WAIT);
        assert!(r.push(line(8), t0 + NAME_WAIT + NEGATIVE_KEEP).is_empty());
    }

    #[test]
    fn a_name_is_kept_for_a_while_after_the_process_left_the_list() {
        let t0 = Instant::now();
        let mut r = Resolver::new(names(&[(10, "com.a.b")]));
        let _ = r.set_names(names(&[(11, "com.c.d")]), t0 + Duration::from_secs(1));
        let out = r.push(line(10), t0 + Duration::from_secs(2));
        assert_eq!(out[0].process.as_deref(), Some("com.a.b"));
        let _ = r.set_names(
            names(&[(11, "com.c.d")]),
            t0 + DEAD_KEEP + Duration::from_secs(5),
        );
        assert!(
            r.push(line(10), t0 + DEAD_KEEP + Duration::from_secs(5))
                .is_empty()
        );
    }

    #[test]
    fn a_line_nobody_names_goes_out_unnamed_after_the_wait() {
        let t0 = Instant::now();
        let mut r = Resolver::new(Names::new());
        assert!(r.push(line(7), t0).is_empty());
        assert!(
            r.release(t0 + NAME_WAIT - Duration::from_millis(1))
                .is_empty()
        );
        let out = r.release(t0 + NAME_WAIT);
        assert_eq!(pids(&out), [7]);
        assert_eq!(out[0].process, None);
    }

    #[test]
    fn the_system_server_pid_is_taken_only_when_unambiguous() {
        assert_eq!(parse_system_pid("1830\n"), Some(1830));
        assert_eq!(parse_system_pid("  1830  "), Some(1830));
        // An app can rename itself: two answers mean none can be trusted.
        assert_eq!(parse_system_pid("1830 4021\n"), None);
        assert_eq!(parse_system_pid(""), None);
        assert_eq!(parse_system_pid("0"), None);
        assert_eq!(parse_system_pid("system_server: not found"), None);
        assert_eq!(parse_system_pid("-5"), None);
    }
}
