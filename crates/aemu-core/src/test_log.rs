//! The one process-wide tracing capture of this crate's unit tests. Only
//! one global subscriber can be set per test binary, and a scoped one
//! misses events whose call sites other test threads met first, so every
//! test that reads the log shares this one.

use std::sync::{Arc, Mutex, OnceLock};
use std::thread::ThreadId;

/// One event: the thread it was logged on, its target and its fields.
type Line = (ThreadId, String, String);

struct Capture {
    all: Arc<Mutex<String>>,
    lines: Arc<Mutex<Vec<Line>>>,
}

struct Fields<'a>(&'a mut String);

impl tracing::field::Visit for Fields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let _ = write!(self.0, "{}={value:?} ", field.name());
    }
}

impl Capture {
    fn push(&self, target: &str, text: String) {
        self.all.lock().unwrap().push_str(&text);
        self.lines
            .lock()
            .unwrap()
            .push((std::thread::current().id(), target.to_owned(), text));
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        let mut text = String::new();
        span.record(&mut Fields(&mut text));
        self.push(span.metadata().target(), text);
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, values: &tracing::span::Record<'_>) {
        let mut text = String::new();
        values.record(&mut Fields(&mut text));
        self.push("", text);
    }
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut text = String::new();
        event.record(&mut Fields(&mut text));
        text.push('\n');
        self.push(event.metadata().target(), text);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

type Logs = (Arc<Mutex<String>>, Arc<Mutex<Vec<Line>>>);

fn logs() -> &'static Logs {
    static LOGS: OnceLock<Logs> = OnceLock::new();
    LOGS.get_or_init(|| {
        let all = Arc::new(Mutex::new(String::new()));
        let lines = Arc::new(Mutex::new(Vec::new()));
        let _ = tracing::subscriber::set_global_default(Capture {
            all: Arc::clone(&all),
            lines: Arc::clone(&lines),
        });
        (all, lines)
    })
}

/// Every field of every event and span so far, from every thread.
pub(crate) fn all() -> Arc<Mutex<String>> {
    Arc::clone(&logs().0)
}

/// What thread `thread` logged so far under targets starting with
/// `prefix` (our crates: `"aemu"`), one event per line.
pub(crate) fn of_thread(thread: ThreadId, prefix: &str) -> String {
    logs()
        .1
        .lock()
        .unwrap()
        .iter()
        .filter(|(t, target, _)| *t == thread && target.starts_with(prefix))
        .map(|(_, _, text)| text.as_str())
        .collect()
}
