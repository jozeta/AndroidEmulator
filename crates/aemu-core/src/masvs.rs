//! The MASVS/MASTG table (M7 F10 D10.1): which OWASP MASVS v2 category and
//! which MASTG tests each of our findings, App analysis notes, TLS
//! rejection reasons and M7 checks belongs to. Compiled in.
//!
//! The OWASP MAS documents are CC-BY-SA 4.0. This table holds only their
//! category names and test ids (facts, not text) and our own short
//! wording; nothing of their prose is copied.
//!
//! The ids were checked against mas.owasp.org/MASTG/tests on
//! [`MASTG_CHECKED`]. The `match`es below have no catch-all arm for
//! `FindingKind`, `RejectReason`, `ComponentKind` and `BypassPart`, so a new
//! variant fails to compile until it has a row; `NOTE_ROWS` is checked
//! against `aemu_apk::ALL_NOTES` by a test.

use aemu_apk::{
    ComponentKind, NOTE_BACKUP, NOTE_BOTH_OPEN, NOTE_CLEARTEXT, NOTE_CLEARTEXT_SOME,
    NOTE_DEBUGGABLE, NOTE_READS_OPEN, NOTE_UNKNOWN_PERMISSION, NOTE_USER_TRUST, NOTE_WRITES_OPEN,
};
use aemu_frida::BypassPart;

use crate::findings::FindingKind;
use crate::tlsreject::RejectReason;

/// When the MASTG ids below were last checked on mas.owasp.org.
pub const MASTG_CHECKED: &str = "2026-12-21";

/// A MASVS v2 category, plus our two headings outside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Masvs {
    Storage,
    Crypto,
    Auth,
    Network,
    Platform,
    Code,
    Resilience,
    Privacy,
    /// Server-side issues: MASVS covers the app, not its servers.
    Backend,
    /// Analysis notes: what the analysis couldn't check, never an issue.
    Info,
}

impl Masvs {
    /// Every category, in report order.
    pub const ALL: [Masvs; 10] = [
        Masvs::Storage,
        Masvs::Crypto,
        Masvs::Auth,
        Masvs::Network,
        Masvs::Platform,
        Masvs::Code,
        Masvs::Resilience,
        Masvs::Privacy,
        Masvs::Backend,
        Masvs::Info,
    ];

    /// The heading, in our own words.
    pub fn title(self) -> &'static str {
        match self {
            Masvs::Storage => "MASVS-STORAGE: data storage",
            Masvs::Crypto => "MASVS-CRYPTO: cryptography",
            Masvs::Auth => "MASVS-AUTH: authentication and sessions",
            Masvs::Network => "MASVS-NETWORK: network communication",
            Masvs::Platform => "MASVS-PLATFORM: platform interaction",
            Masvs::Code => "MASVS-CODE: code quality",
            Masvs::Resilience => "MASVS-RESILIENCE: resilience against tampering",
            Masvs::Privacy => "MASVS-PRIVACY: privacy",
            Masvs::Backend => "Backend (outside MASVS)",
            Masvs::Info => "Analysis notes",
        }
    }

    /// The short tag shown beside an item ("NETWORK", "Backend", "Info").
    pub fn tag(self) -> &'static str {
        match self {
            Masvs::Storage => "STORAGE",
            Masvs::Crypto => "CRYPTO",
            Masvs::Auth => "AUTH",
            Masvs::Network => "NETWORK",
            Masvs::Platform => "PLATFORM",
            Masvs::Code => "CODE",
            Masvs::Resilience => "RESILIENCE",
            Masvs::Privacy => "PRIVACY",
            Masvs::Backend => "Backend",
            Masvs::Info => "Info",
        }
    }
}

/// One row of the table: the category and the MASTG test numbers (the
/// four digits of `MASTG-TEST-<n>`; see [`mastg_id`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MasvsRow {
    pub category: Masvs,
    pub mastg: &'static [&'static str],
}

/// The full MASTG id of test number `n` ("0235" → "MASTG-TEST-0235").
pub fn mastg_id(n: &str) -> String {
    format!("MASTG-TEST-{n}")
}

/// What an item came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MasvsSource<'a> {
    /// A traffic finding.
    Finding(FindingKind),
    /// An App analysis note, by its text (a fixed note, a component's note
    /// built around one, or any other note: a framework note, an element
    /// note).
    Note(&'a str),
    /// A TLS rejection's likely reason.
    Reject(&'a RejectReason),
    /// An exported component that other apps can reach freely.
    Exported(ComponentKind),
    /// A deep link whose App Link (autoVerify) isn't verified (F17).
    DeepLinkUnverified,
    /// A bypass part reported `hooked` on a run.
    BypassHooked(BypassPart),
    /// A workbench "Find likely secrets" hit marked as evidence.
    WorkbenchSecret,
}

const fn row(category: Masvs, mastg: &'static [&'static str]) -> MasvsRow {
    MasvsRow { category, mastg }
}

const CLEARTEXT: MasvsRow = row(Masvs::Network, &["0235", "0236"]);
const USER_TRUST: MasvsRow = row(Masvs::Network, &["0286"]);
const DEBUGGABLE: MasvsRow = row(Masvs::Resilience, &["0039", "0226"]);
const BACKUP: MasvsRow = row(Masvs::Storage, &["0009", "0216"]);
const PROVIDER_OPEN: MasvsRow = row(Masvs::Platform, &["0029", "0355"]);
const INFO: MasvsRow = row(Masvs::Info, &[]);

/// The App analysis notes with a row of their own, by their fixed text;
/// every other note of `aemu_apk::ALL_NOTES` is an analysis note
/// ([`Masvs::Info`], M7 plan call 6). A test checks that every note of
/// `ALL_NOTES` is listed here or in `INFO_NOTES`.
const NOTE_ROWS: [(&str, MasvsRow); 8] = [
    (NOTE_CLEARTEXT, CLEARTEXT),
    (NOTE_CLEARTEXT_SOME, CLEARTEXT),
    (NOTE_USER_TRUST, USER_TRUST),
    (NOTE_DEBUGGABLE, DEBUGGABLE),
    (NOTE_BACKUP, BACKUP),
    (NOTE_READS_OPEN, PROVIDER_OPEN),
    (NOTE_WRITES_OPEN, PROVIDER_OPEN),
    (NOTE_BOTH_OPEN, PROVIDER_OPEN),
];

/// A note that names a permission another app defines comes only with an
/// exported component left open by it (`component_verdict`): it belongs
/// with that component's row.
const UNKNOWN_PERMISSION: MasvsRow = row(Masvs::Platform, &["0029"]);

/// The notes of `ALL_NOTES` that are analysis notes on purpose: what the
/// analysis couldn't check or read.
#[cfg(test)]
const INFO_NOTES: [&str; 11] = [
    aemu_apk::NOTE_NSC_UNREADABLE,
    aemu_apk::NOTE_NSC_DIFFERS,
    aemu_apk::NOTE_INCOMPLETE,
    aemu_apk::NOTE_SPLIT_RESOURCES,
    aemu_apk::NOTE_FLAG,
    aemu_apk::NOTE_CONFIG,
    aemu_apk::NOTE_ORDER,
    aemu_apk::NOTE_NO_ID,
    aemu_apk::NOTE_CONFIG_LOWER,
    aemu_apk::NOTE_CAPPED,
    aemu_apk::NOTE_NSC_INCOMPLETE,
];

/// The row of a note's text: a fixed note itself, or a component's note
/// that ends with an open side ("'p': Reads not protected", "'p': Path
/// '/x': reads not protected"); a permission another app defines; any
/// other note (framework notes too) is an analysis note.
fn note_row(text: &str) -> MasvsRow {
    for (note, r) in NOTE_ROWS {
        if text == note {
            return r;
        }
    }
    for side in [NOTE_BOTH_OPEN, NOTE_READS_OPEN, NOTE_WRITES_OPEN] {
        let lower = side.to_lowercase();
        if text.ends_with(&format!(": {side}")) || text.ends_with(&format!(": {lower}")) {
            return PROVIDER_OPEN;
        }
    }
    if text.contains(&format!(": {NOTE_UNKNOWN_PERMISSION} (")) {
        return UNKNOWN_PERMISSION;
    }
    INFO
}

/// The table: the category and MASTG tests of `s`.
pub fn masvs_for(s: MasvsSource<'_>) -> MasvsRow {
    match s {
        MasvsSource::Finding(kind) => finding_row(kind),
        MasvsSource::Note(text) => note_row(text),
        MasvsSource::Reject(reason) => match reason {
            RejectReason::Pinning { .. } => row(Masvs::Network, &["0022", "0242"]),
            RejectReason::CaNotInstalled
            | RejectReason::UserCaNotTrusted
            | RejectReason::CertificateTransparency => row(Masvs::Network, &["0020"]),
            // M7 plan call 6.
            RejectReason::Unknown => row(Masvs::Network, &[]),
        },
        MasvsSource::Exported(kind) => match kind {
            ComponentKind::Activity | ComponentKind::ActivityAlias => {
                row(Masvs::Platform, &["0029", "0364"])
            }
            ComponentKind::Service => row(Masvs::Platform, &["0029", "0365"]),
            ComponentKind::Receiver => row(Masvs::Platform, &["0029", "0366"]),
            ComponentKind::Provider => PROVIDER_OPEN,
        },
        MasvsSource::DeepLinkUnverified => row(Masvs::Platform, &["0028", "0393"]),
        MasvsSource::BypassHooked(part) => match part {
            BypassPart::Root => row(Masvs::Resilience, &["0045"]),
            BypassPart::Emulator => row(Masvs::Resilience, &["0049"]),
            BypassPart::AntiFrida => row(Masvs::Resilience, &["0048"]),
            // M7 pre-flight #31: no spec row; a hooked Unpin, screenshot or
            // Flutter part says what ran, not what the app does wrong.
            BypassPart::Unpin | BypassPart::Screenshots | BypassPart::Flutter => INFO,
        },
        MasvsSource::WorkbenchSecret => row(Masvs::Crypto, &["0212"]),
    }
}

fn finding_row(kind: FindingKind) -> MasvsRow {
    match kind {
        FindingKind::Cleartext => CLEARTEXT,
        FindingKind::MixedContent => row(Masvs::Network, &["0236"]),
        FindingKind::MissingHsts
        | FindingKind::CookieNoSecure
        | FindingKind::CookieSameSiteNoneInsecure => row(Masvs::Network, &[]),
        FindingKind::Secret
        | FindingKind::TokenInUrl
        | FindingKind::CredentialsInUrl
        | FindingKind::BasicAuth => row(Masvs::Storage, &[]),
        FindingKind::LocationSent => row(Masvs::Privacy, &[]),
        FindingKind::JwtAlgNone | FindingKind::JwtNoExpiry | FindingKind::JwtLongLived => {
            row(Masvs::Auth, &[])
        }
        FindingKind::VerboseError
        | FindingKind::ServerVersion
        | FindingKind::Technology
        | FindingKind::InternalIpDisclosure
        | FindingKind::BucketListing
        | FindingKind::FirebaseOpenDatabase
        | FindingKind::CookieNoHttpOnly
        | FindingKind::SensitiveResponseCacheable
        | FindingKind::CorsAnyWithCredentials
        | FindingKind::CorsReflectedWithCredentials
        | FindingKind::CorsNullOrigin
        | FindingKind::OpenRedirectCandidate
        | FindingKind::HtmlMissingSecurityHeaders
        | FindingKind::GraphqlIntrospection
        | FindingKind::GraphqlFieldSuggestions => row(Masvs::Backend, &[]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_apk::{Framework, NOTE_INCOMPLETE, framework_note};

    #[test]
    fn every_source_has_a_row() {
        for k in FindingKind::ALL {
            let _ = masvs_for(MasvsSource::Finding(k));
        }
        for n in aemu_apk::ALL_NOTES {
            let _ = masvs_for(MasvsSource::Note(n));
        }
        for r in [
            RejectReason::CertificateTransparency,
            RejectReason::CaNotInstalled,
            RejectReason::UserCaNotTrusted,
            RejectReason::Pinning { config_pins: true },
            RejectReason::Unknown,
        ] {
            let _ = masvs_for(MasvsSource::Reject(&r));
        }
        for p in BypassPart::ALL {
            let _ = masvs_for(MasvsSource::BypassHooked(p));
        }
        assert_eq!(
            masvs_for(MasvsSource::BypassHooked(BypassPart::Root)).category,
            Masvs::Resilience
        );
        assert_eq!(
            masvs_for(MasvsSource::BypassHooked(BypassPart::Unpin)).category,
            Masvs::Info
        );
        // M7 T26: a replaced Flutter verify says what ran, like Unpin.
        assert_eq!(
            masvs_for(MasvsSource::BypassHooked(BypassPart::Flutter)),
            row(Masvs::Info, &[])
        );
        assert_eq!(
            masvs_for(MasvsSource::Note(&framework_note(&Framework::Flutter))).category,
            Masvs::Info
        );
    }

    /// A new note in `aemu_apk::ALL_NOTES` must be placed: a row here or an
    /// analysis note on purpose.
    #[test]
    fn every_note_is_placed() {
        for n in aemu_apk::ALL_NOTES {
            let ruled = NOTE_ROWS.iter().any(|(t, _)| *t == n)
                || INFO_NOTES.contains(&n)
                || n == NOTE_UNKNOWN_PERMISSION;
            assert!(ruled, "no MASVS row decided for note {n:?}");
        }
        for n in INFO_NOTES {
            assert_eq!(masvs_for(MasvsSource::Note(n)), INFO, "{n}");
        }
    }

    #[test]
    fn spec_rows_exact() {
        assert_eq!(
            masvs_for(MasvsSource::Finding(FindingKind::Cleartext)),
            MasvsRow {
                category: Masvs::Network,
                mastg: &["0235", "0236"]
            }
        );
        assert_eq!(
            masvs_for(MasvsSource::Note(NOTE_DEBUGGABLE)).mastg,
            &["0039", "0226"]
        );
        assert_eq!(
            masvs_for(MasvsSource::Finding(FindingKind::CorsNullOrigin)).category,
            Masvs::Backend
        );
        assert_eq!(
            masvs_for(MasvsSource::Note(NOTE_INCOMPLETE)).category,
            Masvs::Info
        );
        // The rest of D10.1's table.
        let f = |k| masvs_for(MasvsSource::Finding(k));
        assert_eq!(f(FindingKind::MixedContent), row(Masvs::Network, &["0236"]));
        assert_eq!(
            masvs_for(MasvsSource::Note(NOTE_CLEARTEXT_SOME)),
            row(Masvs::Network, &["0235", "0236"])
        );
        assert_eq!(
            masvs_for(MasvsSource::Note(NOTE_USER_TRUST)),
            row(Masvs::Network, &["0286"])
        );
        assert_eq!(
            masvs_for(MasvsSource::Reject(&RejectReason::Pinning {
                config_pins: false
            })),
            row(Masvs::Network, &["0022", "0242"])
        );
        for r in [
            RejectReason::CaNotInstalled,
            RejectReason::UserCaNotTrusted,
            RejectReason::CertificateTransparency,
        ] {
            assert_eq!(
                masvs_for(MasvsSource::Reject(&r)),
                row(Masvs::Network, &["0020"])
            );
        }
        assert_eq!(
            masvs_for(MasvsSource::Reject(&RejectReason::Unknown)),
            row(Masvs::Network, &[])
        );
        for k in [
            FindingKind::MissingHsts,
            FindingKind::CookieNoSecure,
            FindingKind::CookieSameSiteNoneInsecure,
        ] {
            assert_eq!(f(k), row(Masvs::Network, &[]), "{k:?}");
        }
        for k in [
            FindingKind::Secret,
            FindingKind::TokenInUrl,
            FindingKind::CredentialsInUrl,
            FindingKind::BasicAuth,
        ] {
            assert_eq!(f(k), row(Masvs::Storage, &[]), "{k:?}");
        }
        assert_eq!(f(FindingKind::LocationSent), row(Masvs::Privacy, &[]));
        for k in [
            FindingKind::JwtAlgNone,
            FindingKind::JwtNoExpiry,
            FindingKind::JwtLongLived,
        ] {
            assert_eq!(f(k), row(Masvs::Auth, &[]), "{k:?}");
        }
        assert_eq!(
            masvs_for(MasvsSource::Note(NOTE_BACKUP)),
            row(Masvs::Storage, &["0009", "0216"])
        );
        assert_eq!(
            masvs_for(MasvsSource::Exported(ComponentKind::Activity)).mastg,
            &["0029", "0364"]
        );
        assert_eq!(
            masvs_for(MasvsSource::Exported(ComponentKind::Service)).mastg,
            &["0029", "0365"]
        );
        assert_eq!(
            masvs_for(MasvsSource::Exported(ComponentKind::Receiver)).mastg,
            &["0029", "0366"]
        );
        for n in [NOTE_READS_OPEN, NOTE_WRITES_OPEN, NOTE_BOTH_OPEN] {
            assert_eq!(
                masvs_for(MasvsSource::Note(n)),
                row(Masvs::Platform, &["0029", "0355"])
            );
        }
        assert_eq!(
            masvs_for(MasvsSource::DeepLinkUnverified),
            row(Masvs::Platform, &["0028", "0393"])
        );
        assert_eq!(
            masvs_for(MasvsSource::BypassHooked(BypassPart::Emulator)).mastg,
            &["0049"]
        );
        assert_eq!(
            masvs_for(MasvsSource::BypassHooked(BypassPart::AntiFrida)).mastg,
            &["0048"]
        );
        assert_eq!(
            masvs_for(MasvsSource::BypassHooked(BypassPart::Root)).mastg,
            &["0045"]
        );
        assert_eq!(
            masvs_for(MasvsSource::WorkbenchSecret),
            row(Masvs::Crypto, &["0212"])
        );
        for k in [
            FindingKind::VerboseError,
            FindingKind::ServerVersion,
            FindingKind::Technology,
            FindingKind::GraphqlIntrospection,
            FindingKind::GraphqlFieldSuggestions,
            FindingKind::CorsAnyWithCredentials,
            FindingKind::CorsReflectedWithCredentials,
            FindingKind::BucketListing,
            FindingKind::FirebaseOpenDatabase,
            FindingKind::OpenRedirectCandidate,
            FindingKind::InternalIpDisclosure,
            FindingKind::HtmlMissingSecurityHeaders,
            FindingKind::SensitiveResponseCacheable,
            FindingKind::CookieNoHttpOnly,
        ] {
            assert_eq!(f(k), row(Masvs::Backend, &[]), "{k:?}");
        }
        assert_eq!(mastg_id("0235"), "MASTG-TEST-0235");
    }

    /// Component notes are built around the fixed side texts.
    #[test]
    fn component_notes_take_their_side_row() {
        let open = masvs_for(MasvsSource::Note("'com.a.P': Reads not protected"));
        assert_eq!(open, PROVIDER_OPEN);
        let path = masvs_for(MasvsSource::Note(
            "'com.a.P': Path '/x': reads and writes not protected",
        ));
        assert_eq!(path, PROVIDER_OPEN);
        let other = masvs_for(MasvsSource::Note(
            "'com.a.A': Protected by a permission another app defines ('x.P')",
        ));
        assert_eq!(other.category, Masvs::Platform);
        // A note that only mentions a fixed text elsewhere is not it.
        assert_eq!(
            masvs_for(MasvsSource::Note("Debuggable: maybe")).category,
            Masvs::Info
        );
    }
}
