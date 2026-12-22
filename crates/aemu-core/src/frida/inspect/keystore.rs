//! Android Keystore view (M7 F11, D11.1–D11.4): a short run in an app that
//! lists its AndroidKeyStore entries, and with "Also watch key use" stays
//! alive and says which key each `Cipher.init`, `Signature.initSign`/
//! `initVerify` and `Mac.init` uses.
//!
//! - **Exactly the app the user consented to**: a running app is attached
//!   by its one process of that name, once the device confirmed (one
//!   `/proc` read, [`keystore_target`]) that the pid still runs that name
//!   with the app's uid; an app that isn't running is spawned (installed
//!   apps only, never beside another run of it that is starting).
//! - **No key material** (D11.2): the script reads attributes through
//!   `KeyInfo` and certificate names and dates only; it never encodes or
//!   exports a key, and a key use carries no data, IV or output (D11.3).
//! - **Limits per mode**: a read ends at its script's `done` or at
//!   [`KEYSTORE_LIMIT`]; a watch stays alive until it is stopped, the app
//!   closes or [`KEYSTORE_WATCH_LIMIT`], and its listing is kept once it
//!   arrives (or, Partial, once the read's limit passed without it).
//! - **Memory only** (§10): kept per run in the device's [`KeystoreStore`]
//!   until the run leaves the run list, the window closes, the device
//!   stops or the app quits; never logged, saved, exported, put in a
//!   workspace or answered over MCP. `Debug` shows lengths only. The
//!   payloads are the app's raw JSON: everything kept is checked, plain
//!   and capped, and anything left out makes the result Partial.

use super::super::runs::{self, AttachFor, Packed, RunKind};
use super::super::supported;
use super::memory::Ending;
use super::{Inspect, InspectMode, InspectUpdate, counted, grouped};
use crate::state::{SharedCore, uerr};
use crate::tools::Target;
use aemu_frida::{InjectTarget, InspectKind, RunId, RunNonce};
pub use aemu_frida::{KEYSTORE_LIMIT, KEYSTORE_WATCH_LIMIT, MAX_ALIASES};
use aemu_sdk::UserError;
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::time::Instant;

/// Most key uses one run keeps; past it the oldest go (counted, Partial).
pub const MAX_KEY_USES: usize = 2_000;
/// What a use of a key this run didn't see come from the keystore names.
pub const UNKNOWN_ALIAS: &str = "unknown alias";
/// Longest alias kept, in chars.
const ALIAS_CHARS: usize = 255;
/// Longest attribute value or transformation kept, in chars.
const VALUE_CHARS: usize = 512;
/// Longest subject or issuer kept, in chars.
const DN_CHARS: usize = 1024;
/// Most attributes of one entry.
const MAX_ATTRS: usize = 32;
/// Most certificates of one chain.
const MAX_CHAIN: usize = 16;
/// Most names of one list attribute (block modes, paddings, digests).
const MAX_LIST: usize = 16;
/// Aliases past [`MAX_ALIASES`] told apart (the count goes on past it).
const OVER_TRACKED: usize = 4096;
/// Longest "didn't start" reason kept, in chars.
const REASON_CHARS: usize = 500;

/// One certificate of an entry's chain (D11.2): plain text.
#[derive(Clone, PartialEq, Eq)]
pub struct CertSummary {
    pub subject: String,
    pub issuer: String,
    /// "YYYY-MM-DD HH:MM UTC".
    pub not_after: String,
}

/// One AndroidKeyStore entry (D11.2): plain text, memory only.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyEntry {
    pub alias: String,
    /// "Private key", "Secret key", "Trusted certificate" or "Unknown".
    pub kind: String,
    /// The key's attributes as (our label, the value), in a fixed order.
    pub attrs: Vec<(String, String)>,
    pub chain: Vec<CertSummary>,
}

/// One use of an AndroidKeyStore key (D11.3): no data, IV or output.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyUse {
    /// When this computer got it, in Unix milliseconds.
    pub at_ms: i64,
    /// "encrypt", "decrypt", "wrap", "unwrap", "cipher", "sign", "verify"
    /// or "mac".
    pub op: String,
    /// The Cipher's, Signature's or Mac's algorithm, as the app asked.
    pub transformation: String,
    /// The alias, or [`UNKNOWN_ALIAS`].
    pub alias: String,
}

/// A keystore read's result, memory only. `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct KeystoreRead {
    pub package: String,
    /// The listing arrived (or its time passed): `entries` is what it is.
    pub listed: bool,
    /// The run also watches key use.
    pub watching: bool,
    /// By alias.
    pub entries: Vec<KeyEntry>,
    /// Oldest first, at most [`MAX_KEY_USES`].
    pub uses: Vec<KeyUse>,
    /// What was left out or lost, each "Partial: …".
    pub partial: Vec<String>,
    /// How the watch ended, and the like.
    pub notes: Vec<String>,
    /// Why the run never started (the attach or spawn failed).
    pub not_started: Option<String>,
}

impl std::fmt::Debug for CertSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertSummary")
            .field("subject_len", &self.subject.len())
            .field("issuer_len", &self.issuer.len())
            .field("not_after_len", &self.not_after.len())
            .finish()
    }
}

impl std::fmt::Debug for KeyEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyEntry")
            .field("alias_len", &self.alias.len())
            .field("kind_len", &self.kind.len())
            .field("attrs", &self.attrs.len())
            .field("chain", &self.chain.len())
            .finish()
    }
}

impl std::fmt::Debug for KeyUse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyUse")
            .field("op_len", &self.op.len())
            .field("transformation_len", &self.transformation.len())
            .field("alias_len", &self.alias.len())
            .finish()
    }
}

impl std::fmt::Debug for KeystoreRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeystoreRead")
            .field("package_len", &self.package.len())
            .field("listed", &self.listed)
            .field("watching", &self.watching)
            .field("entries", &self.entries.len())
            .field("uses", &self.uses.len())
            .field("partial", &self.partial.len())
            .field("notes", &self.notes.len())
            .field("not_started", &self.not_started.is_some())
            .finish()
    }
}

/// `s` cut to `max` chars and made plain; whether that changed it.
fn plain(s: &str, max: usize) -> (String, bool) {
    let cut: String = s.chars().take(max).collect();
    let shown = aemu_adb::sanitize_line(&cut, false);
    let exact = shown == s;
    (shown, !exact)
}

/// An entry type as the script names it, as shown.
fn kind_label(t: &str) -> Option<&'static str> {
    match t {
        "private" => Some("Private key"),
        "secret" => Some("Secret key"),
        "certificate" => Some("Trusted certificate"),
        "unknown" => Some("Unknown"),
        _ => None,
    }
}

/// How an attribute's value is read.
#[derive(Clone, Copy)]
enum AttrType {
    Text,
    Bits,
    Purposes,
    Names,
    YesNo,
    AuthSeconds,
    AuthType,
    SecurityLevel,
    Origin,
    Date,
}

/// Every attribute the script may send (its key, our label, its type), in
/// the order they are shown.
const ATTRS: [(&str, &str, AttrType); 18] = [
    ("algorithm", "Algorithm", AttrType::Text),
    ("size", "Size", AttrType::Bits),
    ("purposes", "Purposes", AttrType::Purposes),
    ("blockModes", "Block modes", AttrType::Names),
    ("encryptionPaddings", "Encryption paddings", AttrType::Names),
    ("signaturePaddings", "Signature paddings", AttrType::Names),
    ("digests", "Digests", AttrType::Names),
    (
        "userAuthRequired",
        "User authentication required",
        AttrType::YesNo,
    ),
    (
        "authValiditySeconds",
        "Authentication valid for",
        AttrType::AuthSeconds,
    ),
    ("authType", "Authentication types", AttrType::AuthType),
    ("securityLevel", "Security level", AttrType::SecurityLevel),
    (
        "insideSecureHardware",
        "Inside secure hardware",
        AttrType::YesNo,
    ),
    ("origin", "Origin", AttrType::Origin),
    (
        "invalidatedByBiometricEnrollment",
        "Invalidated by biometric enrollment",
        AttrType::YesNo,
    ),
    (
        "unlockedDeviceRequired",
        "Unlocked device required",
        AttrType::YesNo,
    ),
    ("validityStart", "Valid from", AttrType::Date),
    (
        "validityOriginationEnd",
        "Valid for encrypting and signing until",
        AttrType::Date,
    ),
    (
        "validityConsumptionEnd",
        "Valid for decrypting and verifying until",
        AttrType::Date,
    ),
];

/// The attribute `key`'s label, type and place in the shown order.
fn attr_spec(key: &str) -> Option<(usize, &'static str, AttrType)> {
    ATTRS
        .iter()
        .enumerate()
        .find(|(_, (k, _, _))| *k == key)
        .map(|(i, (_, label, t))| (i, *label, *t))
}

/// A whole number of the script's, within `i64`.
fn int(v: &Value) -> Option<i64> {
    v.as_i64()
}

/// Unix milliseconds as "YYYY-MM-DD HH:MM UTC" (24-hour).
fn date_text(ms: i64) -> Option<String> {
    let t = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000).ok()?;
    Some(format!(
        "{:04}-{:02}-{:02} {:02}:{:02} UTC",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute()
    ))
}

/// The names of the bits set in `n` (`names` by bit), and any unknown bits.
fn flags(n: i64, names: &[(i64, &str)], none: &str) -> String {
    if n == 0 {
        return none.to_owned();
    }
    let mut out: Vec<String> = Vec::new();
    let mut rest = n;
    for (bit, name) in names {
        if n & bit != 0 {
            out.push((*name).to_owned());
            rest &= !bit;
        }
    }
    if rest != 0 {
        out.push(format!("other ({rest})"));
    }
    out.join(", ")
}

/// What one attribute's value shows; `None` when it isn't of its type.
/// `inexact` counts text that had to be made plain or cut.
fn attr_value(t: AttrType, v: &Value, inexact: &mut u64) -> Option<String> {
    let text = |s: &str, inexact: &mut u64| {
        let (shown, changed) = plain(s, VALUE_CHARS);
        if changed {
            *inexact += 1;
        }
        shown
    };
    Some(match t {
        AttrType::Text => text(v.as_str()?, inexact),
        AttrType::Bits => match int(v)? {
            -1 => "not given".to_owned(),
            n if n >= 0 => format!("{n} bits"),
            _ => return None,
        },
        AttrType::Purposes => flags(
            int(v)?,
            &[
                (1, "encrypt"),
                (2, "decrypt"),
                (4, "sign"),
                (8, "verify"),
                (32, "wrap key"),
                (64, "agree key"),
                (128, "attest key"),
            ],
            "none",
        ),
        AttrType::Names => {
            let items = v.as_array()?;
            if items.len() > MAX_LIST {
                *inexact += 1;
            }
            let mut out = Vec::new();
            for item in items.iter().take(MAX_LIST) {
                out.push(text(item.as_str()?, inexact));
            }
            if out.is_empty() {
                "none".to_owned()
            } else {
                out.join(", ")
            }
        }
        AttrType::YesNo => if v.as_bool()? { "yes" } else { "no" }.to_owned(),
        AttrType::AuthSeconds => match int(v)? {
            -1 => "every use".to_owned(),
            n if n >= 0 => format!("{n} s"),
            _ => return None,
        },
        AttrType::AuthType => flags(
            int(v)?,
            &[(1, "device credential"), (2, "strong biometric")],
            "none",
        ),
        AttrType::SecurityLevel => match int(v)? {
            0 => "software".to_owned(),
            1 => "trusted environment (TEE)".to_owned(),
            2 => "StrongBox".to_owned(),
            -1 => "unknown, at least TEE".to_owned(),
            -2 => "unknown".to_owned(),
            n => format!("other ({n})"),
        },
        AttrType::Origin => match int(v)? {
            1 => "generated".to_owned(),
            2 => "imported".to_owned(),
            4 => "unknown".to_owned(),
            8 => "securely imported".to_owned(),
            n => format!("other ({n})"),
        },
        AttrType::Date => match v {
            Value::Null => "not limited".to_owned(),
            _ => date_text(int(v)?)?,
        },
    })
}

/// The operations a key use may name.
const OPS: [&str; 8] = [
    "encrypt", "decrypt", "wrap", "unwrap", "cipher", "sign", "verify", "mac",
];

/// One entry as it is gathered: its attributes in their shown order.
struct Gathered {
    alias: String,
    kind: &'static str,
    attrs: Vec<(usize, String, String)>,
    chain: Vec<CertSummary>,
}

/// Gathers one read's payloads (the app's raw JSON): it keeps only parts
/// that check out, plain and within the caps, and counts what it left out.
pub(crate) struct KeystoreCollector {
    package: String,
    watching: bool,
    entries: Vec<Gathered>,
    index: HashMap<String, usize>,
    uses: std::collections::VecDeque<KeyUse>,
    uses_removed: u64,
    /// Aliases past [`MAX_ALIASES`] (told apart up to [`OVER_TRACKED`]).
    over: HashSet<String>,
    over_more: u64,
    /// Parts that couldn't be read.
    unreadable: u64,
    /// Texts made plain or cut, lists shortened.
    inexact: u64,
    /// Payloads that never arrived (rate caps, cut lines).
    lost: u64,
    /// Uses the script didn't send (over its rate).
    uses_dropped: u64,
    summary: Option<Map<String, Value>>,
    /// When a watch's listing is due (the read's limit).
    listing_due: Instant,
    /// A watch's listing didn't arrive by then.
    listing_late: bool,
    timed_out: bool,
    /// Something to store since the last flush (a watch only).
    dirty: bool,
}

impl KeystoreCollector {
    /// A collector for a read of `package`, watching key use when
    /// `watching`, started at `now`.
    pub(crate) fn new(package: String, watching: bool, now: Instant) -> KeystoreCollector {
        KeystoreCollector {
            package,
            watching,
            entries: Vec::new(),
            index: HashMap::new(),
            uses: std::collections::VecDeque::new(),
            uses_removed: 0,
            over: HashSet::new(),
            over_more: 0,
            unreadable: 0,
            inexact: 0,
            lost: 0,
            uses_dropped: 0,
            summary: None,
            listing_due: now + KEYSTORE_LIMIT,
            listing_late: false,
            timed_out: false,
            dirty: false,
        }
    }

    /// Whether the run also watches key use.
    pub(crate) fn watching(&self) -> bool {
        self.watching
    }

    /// `n` payloads never arrived.
    pub(crate) fn lost(&mut self, n: u64) {
        self.lost = self.lost.saturating_add(n);
        self.dirty = true;
    }

    /// The host's limit was reached.
    pub(crate) fn timed_out(&mut self) {
        self.timed_out = true;
    }

    /// One payload, received at `at_ms` (Unix milliseconds).
    pub(crate) fn payload(&mut self, value: Value, at_ms: i64) {
        let Value::Object(mut map) = value else {
            self.unreadable += 1;
            return;
        };
        if map.len() != 1 {
            self.unreadable += 1;
            return;
        }
        if let Some(k) = map.remove("k") {
            if self.entry(&k).is_none() {
                self.unreadable += 1;
            }
        } else if let Some(Value::Object(summary)) = map.remove("summary") {
            if self.summary.is_some() {
                self.unreadable += 1;
            } else {
                self.summary = Some(summary);
                self.dirty = true;
            }
        } else if let Some(u) = map.remove("use") {
            match self.key_use(&u, at_ms) {
                Some(u) if self.watching => self.keep_use(u),
                _ => self.unreadable += 1,
            }
        } else if let Some(n) = map.remove("usesDropped").and_then(|n| n.as_u64()) {
            self.uses_dropped = self.uses_dropped.saturating_add(n);
            self.dirty = true;
        } else {
            self.unreadable += 1;
        }
    }

    /// One part of an alias's entry; `None` when it doesn't check out (an
    /// alias past the cap is counted there and is not unreadable).
    fn entry(&mut self, k: &Value) -> Option<()> {
        let raw = k.get("a")?.as_str()?;
        let kind = kind_label(k.get("t")?.as_str()?)?;
        let attrs = k.get("at")?.as_array()?;
        let certs = k.get("c")?.as_array()?;
        // Each part is checked whole before anything of it is kept.
        let mut inexact = 0;
        let mut read_attrs = Vec::new();
        for pair in attrs {
            let [name, value] = pair.as_array()?.as_slice() else {
                return None;
            };
            let (order, label, t) = attr_spec(name.as_str()?)?;
            let shown = attr_value(t, value, &mut inexact)?;
            read_attrs.push((order, label.to_owned(), shown));
        }
        let mut read_chain = Vec::new();
        for cert in certs {
            let [s, i, n] = cert.as_array()?.as_slice() else {
                return None;
            };
            let (subject, a) = plain(s.as_str()?, DN_CHARS);
            let (issuer, b) = plain(i.as_str()?, DN_CHARS);
            let not_after = date_text(int(n)?)?;
            inexact += u64::from(a) + u64::from(b);
            read_chain.push(CertSummary {
                subject,
                issuer,
                not_after,
            });
        }
        let (alias, changed) = plain(raw, ALIAS_CHARS);
        inexact += u64::from(changed);
        let at = match self.index.get(&alias) {
            Some(&at) => at,
            None if self.entries.len() >= MAX_ALIASES => {
                if self.over.len() < OVER_TRACKED {
                    self.over.insert(alias);
                } else {
                    self.over_more = self.over_more.saturating_add(1);
                }
                self.dirty = true;
                return Some(());
            }
            None => {
                self.entries.push(Gathered {
                    alias: alias.clone(),
                    kind,
                    attrs: Vec::new(),
                    chain: Vec::new(),
                });
                let at = self.entries.len() - 1;
                self.index.insert(alias, at);
                at
            }
        };
        let e = self.entries.get_mut(at)?;
        if e.kind != kind {
            return None;
        }
        for (order, label, value) in read_attrs {
            if e.attrs.iter().any(|(o, _, _)| *o == order) {
                self.unreadable += 1;
            } else if e.attrs.len() >= MAX_ATTRS {
                inexact += 1;
            } else {
                e.attrs.push((order, label, value));
            }
        }
        for cert in read_chain {
            if e.chain.len() >= MAX_CHAIN {
                inexact += 1;
            } else {
                e.chain.push(cert);
            }
        }
        self.inexact = self.inexact.saturating_add(inexact);
        self.dirty = true;
        Some(())
    }

    /// One key use, if it checks out.
    fn key_use(&mut self, u: &Value, at_ms: i64) -> Option<KeyUse> {
        let op = u.get("op")?.as_str()?;
        let op = OPS.iter().find(|o| **o == op)?;
        let (transformation, a) = plain(u.get("tf")?.as_str()?, VALUE_CHARS);
        let (alias, b) = match u.get("a")? {
            Value::Null => (UNKNOWN_ALIAS.to_owned(), false),
            v => plain(v.as_str()?, ALIAS_CHARS),
        };
        self.inexact += u64::from(a) + u64::from(b);
        Some(KeyUse {
            at_ms,
            op: (*op).to_owned(),
            transformation,
            alias,
        })
    }

    /// Keeps `u`; past [`MAX_KEY_USES`] the oldest goes (counted).
    fn keep_use(&mut self, u: KeyUse) {
        if self.uses.len() >= MAX_KEY_USES {
            self.uses.pop_front();
            self.uses_removed = self.uses_removed.saturating_add(1);
        }
        self.uses.push_back(u);
        self.dirty = true;
    }

    /// A watch's result to store at a flush at `now`, if something changed
    /// (its listing is due by the read's limit); `None` for a read, which
    /// is stored at its end.
    pub(crate) fn take_update(&mut self, now: Instant) -> Option<KeystoreRead> {
        if !self.watching {
            return None;
        }
        if self.summary.is_none() && !self.listing_late && now >= self.listing_due {
            self.listing_late = true;
            self.dirty = true;
        }
        if !self.dirty {
            return None;
        }
        self.dirty = false;
        Some(self.snapshot(None))
    }

    /// The result so far (`ending`: how the run ended, if it did), with
    /// what was left out said.
    pub(crate) fn snapshot(&self, ending: Option<&Ending>) -> KeystoreRead {
        if let Some(Ending::NotStarted(reason)) = ending {
            let cut: String = reason.chars().take(REASON_CHARS).collect();
            return KeystoreRead {
                package: self.package.clone(),
                watching: self.watching,
                not_started: Some(aemu_adb::sanitize_line(&cut, false)),
                ..KeystoreRead::default()
            };
        }
        let got_summary = self.summary.is_some();
        let listed = got_summary || self.listing_late || ending.is_some();
        let summary = self.summary.clone().unwrap_or_default();
        let count = |field: &str| summary.get(field).and_then(Value::as_u64).unwrap_or(0);
        let mut partial = Vec::new();
        let mut notes = Vec::new();
        let timed_out = self.timed_out || ending == Some(&Ending::TimedOut);
        if !got_summary {
            if timed_out && !self.watching {
                partial.push(format!(
                    "Partial: the read reached its time limit ({} s) before it finished.",
                    KEYSTORE_LIMIT.as_secs()
                ));
            } else if self.listing_late {
                partial.push(format!(
                    "Partial: the listing didn't finish within {} s.",
                    KEYSTORE_LIMIT.as_secs()
                ));
            } else if ending == Some(&Ending::Done) {
                partial.push("Partial: the listing's summary didn't arrive.".into());
            } else if ending.is_some() {
                partial.push("Partial: the read ended before it finished.".into());
            }
        }
        if self.watching {
            match ending {
                Some(_) if timed_out => notes.push(format!(
                    "Watching stopped at its time limit ({} min).",
                    KEYSTORE_WATCH_LIMIT.as_secs() / 60
                )),
                Some(_) => notes.push("Watching ended.".into()),
                None => {}
            }
        }
        if summary.get("error").and_then(Value::as_bool) == Some(true) {
            partial.push("Partial: the keystore couldn't be read on the device.".into());
        }
        let over = count("over")
            .max(self.over.len() as u64)
            .saturating_add(self.over_more);
        if over > 0 {
            partial.push(format!(
                "Partial: {} past {MAX_ALIASES} weren't read.",
                counted(over, "alias", "aliases")
            ));
        }
        let timed = count("timedOut");
        if timed > 0 {
            partial.push(format!(
                "Partial: {} weren't read before the time limit.",
                counted(timed, "alias", "aliases")
            ));
        }
        let failed = count("failed");
        if failed > 0 {
            partial.push(format!(
                "Partial: {} couldn't be read.",
                counted(failed, "entry or certificate", "entries or certificates")
            ));
        }
        let cut = count("cut").saturating_add(self.inexact);
        if cut > 0 {
            partial.push(format!(
                "Partial: {} cut, shortened or made plain.",
                counted(cut, "text or list was", "texts or lists were")
            ));
        }
        let unsent = count("unsent");
        if unsent > 0 {
            partial.push(format!(
                "Partial: {} too large to send.",
                counted(
                    unsent,
                    "attribute or entry was",
                    "attributes or entries were"
                )
            ));
        }
        let hooks = count("hooksFailed");
        if self.watching && hooks > 0 {
            partial.push(format!(
                "Partial: {} couldn't be placed; uses through them aren't shown.",
                counted(hooks, "key-use hook", "key-use hooks")
            ));
        }
        let remember = count("rememberOver");
        if remember > 0 {
            partial.push(format!(
                "Partial: {} past 1 024 can't be named; their uses show as \"{UNKNOWN_ALIAS}\".",
                counted(remember, "key", "keys")
            ));
        }
        if self.uses_dropped > 0 {
            partial.push(format!(
                "Partial: {} over 40 a second weren't shown.",
                counted(self.uses_dropped, "key use", "key uses")
            ));
        }
        if self.uses_removed > 0 {
            partial.push(format!(
                "Partial: older uses removed: {} past {} weren't kept.",
                grouped(self.uses_removed),
                grouped(MAX_KEY_USES as u64)
            ));
        }
        if self.unreadable > 0 {
            partial.push(format!(
                "Partial: {} of the results couldn't be read.",
                counted(self.unreadable, "part", "parts")
            ));
        }
        if self.lost > 0 {
            partial.push(format!(
                "Partial: {} of the results didn't arrive.",
                counted(self.lost, "part", "parts")
            ));
        }
        let mut entries: Vec<KeyEntry> = self
            .entries
            .iter()
            .map(|g| {
                let mut attrs = g.attrs.clone();
                attrs.sort_by_key(|(o, _, _)| *o);
                KeyEntry {
                    alias: g.alias.clone(),
                    kind: g.kind.to_owned(),
                    attrs: attrs.into_iter().map(|(_, l, v)| (l, v)).collect(),
                    chain: g.chain.clone(),
                }
            })
            .collect();
        entries.sort_by(|a, b| a.alias.cmp(&b.alias));
        KeystoreRead {
            package: self.package.clone(),
            listed,
            watching: self.watching,
            entries,
            uses: self.uses.iter().cloned().collect(),
            partial,
            notes,
            not_started: None,
        }
    }
}

/// The config the script gets: data only.
pub(crate) fn config_for(watch_use: bool) -> String {
    json!({ "watch": watch_use, "maxAliases": MAX_ALIASES }).to_string()
}

/// A Markdown escape of `s` (the app's text): every character Markdown
/// gives a meaning is backslash-escaped, so the text stays text.
fn md(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() {
            out.push(' ');
            continue;
        }
        if "\\`*_{}[]<>()#+-.!|~&=:\"'".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The entries as Markdown ("Copy as Markdown", D11.4): our headings and
/// labels, the app's text escaped.
pub fn keys_markdown(entries: &[KeyEntry]) -> String {
    let mut out = String::from("## Android Keystore entries\n");
    if entries.is_empty() {
        out.push_str("\nNo entries.\n");
    }
    for e in entries {
        out.push_str(&format!("\n### {}\n\n", md(&e.alias)));
        out.push_str(&format!("- Type: {}\n", md(&e.kind)));
        for (label, value) in &e.attrs {
            out.push_str(&format!("- {}: {}\n", md(label), md(value)));
        }
        for (i, c) in e.chain.iter().enumerate() {
            out.push_str(&format!(
                "- Certificate {}: subject {}; issuer {}; not after {}\n",
                i + 1,
                md(&c.subject),
                md(&c.issuer),
                md(&c.not_after)
            ));
        }
    }
    out
}

/// The keystore reads' results of one device, by run (memory only).
#[derive(Default)]
pub(crate) struct KeystoreStore {
    runs: HashMap<RunId, KeystoreRead>,
}

impl KeystoreStore {
    /// Run `run` left the run list: its result goes with it.
    pub(crate) fn remove_run(&mut self, run: RunId) {
        self.runs.remove(&run);
    }
}

/// Keeps `result` as run `run`'s on `device` while the run is listed;
/// its counts.
pub(crate) fn store_result(
    core: &SharedCore,
    device: &str,
    run: RunId,
    result: KeystoreRead,
) -> Option<InspectUpdate> {
    let mut devices = core.frida.devices();
    let d = devices.get_mut(device)?;
    if !d.runs.iter().any(|r| r.view.run == run) {
        return None;
    }
    let update = InspectUpdate::Keystore {
        entries: u32::try_from(result.entries.len()).unwrap_or(u32::MAX),
        uses: u32::try_from(result.uses.len()).unwrap_or(u32::MAX),
        partial: !result.partial.is_empty(),
    };
    d.keystore.runs.insert(run, result);
    Some(update)
}

/// Keystore run `run`'s result on `device`, if it is kept.
pub(crate) fn keystore(core: &SharedCore, device: &str, run: RunId) -> Option<KeystoreRead> {
    core.frida
        .devices()
        .get(device)?
        .keystore
        .runs
        .get(&run)
        .cloned()
}

/// Where a keystore read goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeystoreTarget {
    /// The app's one running process, confirmed.
    Attach(u32),
    /// The app isn't running: it is spawned.
    Spawn,
}

/// Where a read of `package` goes: its one running process of that name,
/// once the device confirmed the pid still runs it as that app (one
/// `/proc` read); or a spawn when it isn't running and is installed.
pub(crate) async fn keystore_target(
    t: &Target,
    package: &str,
) -> Result<KeystoreTarget, UserError> {
    let Some(pid) = runs::running_pid(t, package, AttachFor::Inspect).await? else {
        runs::check_installed(t, package).await?;
        return Ok(KeystoreTarget::Spawn);
    };
    let marker = crate::tools::fresh_marker();
    let detail = t
        .adb
        .process_detail(&t.serial, pid, &marker)
        .await
        .map_err(|e| {
            uerr(
                "Couldn't check the app's process",
                "It may have ended already. Try again.",
                e.to_string(),
            )
        })?;
    if detail.cmdline.split_whitespace().next() != Some(package)
        || detail.package.as_deref() != Some(package)
    {
        return Err(uerr(
            "The app's process changed",
            "It ended, or its pid now belongs to another process. Try again.",
            "",
        ));
    }
    Ok(KeystoreTarget::Attach(pid))
}

/// "Read keys" (D11.1), after the user's consent (`consent_text`, every
/// run): a short run in `package` (attached, or spawned when it isn't
/// running) that lists its AndroidKeyStore entries; with `watch_use` it
/// stays alive and says which keys the app uses (Research devices only).
pub(crate) async fn read_keystore(
    core: &SharedCore,
    device: &str,
    package: String,
    watch_use: bool,
) -> Result<RunId, UserError> {
    supported(core, device)?;
    runs::check_package(&package)?;
    let nonce = RunNonce::new_random()
        .map_err(|_| uerr("Couldn't prepare the keystore read", "Try again.", ""))?;
    let js = aemu_frida::inspect_bundle(InspectKind::Keystore, &config_for(watch_use), &[], &nonce)
        .map_err(|e| uerr("Couldn't prepare the keystore read", e.to_string(), ""))?;
    let collector = KeystoreCollector::new(package.clone(), watch_use, Instant::now());
    let mode = InspectMode::keystore(nonce, collector);
    let kind = RunKind::Inspect(Inspect::Keystore);
    let t = crate::tools::target(core, device).await?;
    match keystore_target(&t, &package).await? {
        KeystoreTarget::Attach(pid) => {
            runs::start_run(
                core,
                device,
                package,
                InjectTarget::Pid(pid),
                Packed::inspect(js, mode),
                kind,
            )
            .await
        }
        KeystoreTarget::Spawn => {
            runs::spawn_short(core, device, &t, package, Packed::inspect(js, mode), kind).await
        }
    }
}

#[cfg(test)]
#[path = "keystore_tests.rs"]
mod tests;
