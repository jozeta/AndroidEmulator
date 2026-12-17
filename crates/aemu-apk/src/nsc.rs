//! Network security config (`res/xml/<name>.xml`, the file the manifest's
//! `android:networkSecurityConfig` names), read the way AOSP
//! `android.security.net.config.XmlConfigSource` (android-16.0.0_r1) reads it:
//! - The root must be `network-security-config` (`XmlUtils.beginDocument`);
//!   otherwise the device fails to load it, and the defaults are returned.
//! - Only direct children are read (`XmlUtils.nextElementWithin`): the first
//!   `base-config` and `debug-overrides`, and every `domain-config`, whose
//!   nested `domain-config`s are flattened, each inheriting from the one
//!   around it. A top-level `domain-config` inherits from the `base-config`
//!   wherever that is in the file (AOSP sets the parent of parentless
//!   configs at build time), and the base inherits the platform defaults.
//! - Inheritance is per field (`NetworkSecurityConfig.Builder`): cleartext
//!   when set, the trust anchors when the config has a `trust-anchors`
//!   element (even an empty one), the pin set when it has a `pin-set`.
//! - Config attributes are found by local name in any namespace
//!   (`getAttributeName(i)`, the last one wins). `src` and `expiration` are
//!   read as `XmlBlock.getAttributeValue(null, ..)` reads them: no namespace,
//!   the raw string first; `src` is a resource when its typed value is a
//!   reference (`getAttributeResourceValue`). Booleans (`includeSubdomains`,
//!   `overridePins`, `cleartextTrafficPermitted`) are read from integer
//!   types only (`XmlBlock.getAttributeBooleanValue`, which never reads the
//!   raw string); any other type is the default, which for
//!   `cleartextTrafficPermitted` is "permitted".
//! - A `domain` is its text trimmed as Java's `String.trim()` does (characters
//!   up to U+0020) and lower-cased; each domain counts once (AOSP refuses a
//!   repeated one; the first is kept here).
//!
//! What AOSP refuses outright (a second `base-config`, a `pin` with a bad
//! digest, an unknown `src`) makes the app's network stack fail to start; it
//! is read leniently here, since the report describes the file. Elements
//! where AOSP doesn't read them (a `domain` in `base-config`) are ignored.
//!
//! The walk uses an explicit stack, the lists are capped, and `rules_for`
//! looks hosts up in a map, so no input makes it slow.

use std::collections::HashMap;

use crate::attrs::{xml_attr, xml_bool, xml_value};
use crate::{AttrValue, XmlElement};

/// Longest host name `rules_for` looks up (a DNS name has at most 253).
pub const MAX_HOST_LEN: usize = 253;

/// Most `domain-config` elements kept (nested ones included).
pub const MAX_DOMAIN_CONFIGS: usize = 500;
/// Most `domain` elements kept per `domain-config`.
pub const MAX_DOMAINS_PER_CONFIG: usize = 1_000;

/// The rules for one set of domains (or the base). `cleartext` is `None`
/// when no config in the chain sets it (the platform default then depends
/// on the app's targetSdk). Without `trust-anchors` anywhere in the chain the
/// platform default applies: the system store, not the user store (apps
/// targeting Android 7 or later; older ones also trust the user store).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainRules {
    pub cleartext: Option<bool>,
    pub trusts_system: bool,
    pub trusts_user: bool,
    /// `certificates` entries naming a resource (`@raw/…`).
    pub custom_anchors: u32,
    /// The anchors come from a `trust-anchors` element in the chain, not the
    /// platform default (which for apps targeting Android 6 or lower also
    /// trusts the user store).
    pub anchors_explicit: bool,
    /// One of the anchors has `overridePins`: certificates it trusts skip
    /// the pin set.
    pub overrides_pins: bool,
}

impl Default for DomainRules {
    fn default() -> DomainRules {
        DomainRules {
            cleartext: None,
            trusts_system: true,
            trusts_user: false,
            custom_anchors: 0,
            anchors_explicit: false,
            overrides_pins: false,
        }
    }
}

/// A `pin-set`: the number of `pin` elements and the raw `expiration` text
/// (`yyyy-MM-dd`; Android stops enforcing the pins after it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinSet {
    pub pins: u32,
    pub expiration: Option<String>,
}

/// One `domain-config`, flattened: its domains with their
/// `includeSubdomains`, and the effective rules and pins after inheritance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainConfig {
    pub domains: Vec<(String, bool)>,
    pub rules: DomainRules,
    pub pins: Option<PinSet>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetworkSecurityConfig {
    pub base: DomainRules,
    pub domains: Vec<DomainConfig>,
    /// `debug-overrides` trusts the user store. It applies only when the app
    /// is debuggable (`XmlConfigSource` skips it otherwise), and then to
    /// every config.
    pub debug_overrides_user: bool,
    /// One of the `debug-overrides` anchors overrides pins (their default is
    /// true there).
    pub debug_overrides_pins: bool,
    /// `MAX_DOMAIN_CONFIGS` or `MAX_DOMAINS_PER_CONFIG` left a domain out,
    /// so a host may get the base rules here but its own on the device.
    /// T4 treats this like `AppFlags::nsc_complete` false: it shows
    /// `NOTE_NSC_INCOMPLETE` and the most permissive trust.
    pub truncated: bool,
    /// Every domain -> (index in `domains`, includeSubdomains), built by
    /// `parse_nsc`.
    index: HashMap<String, (usize, bool)>,
}

impl NetworkSecurityConfig {
    /// The rules and pins Android uses for `host` (AOSP
    /// `ApplicationConfig.getConfigForHostname`): lower-cased, one trailing
    /// dot dropped; an exact domain first, else the longest domain with
    /// `includeSubdomains` that `host` is a subdomain of, else the base. A
    /// host starting with a dot (Android throws) gets the base, and so does
    /// one longer than `MAX_HOST_LEN`.
    ///
    /// Costs one map lookup per label of `host`. The lookup map is built by
    /// `parse_nsc`; `domains` changed afterwards isn't seen.
    pub fn rules_for(&self, host: &str) -> (&DomainRules, Option<&PinSet>) {
        match self.config_for(host) {
            Some(c) => (&c.rules, c.pins.as_ref()),
            None => (&self.base, None),
        }
    }

    /// The `domain-config` `rules_for` uses for `host`; `None`: the base.
    pub fn config_for(&self, host: &str) -> Option<&DomainConfig> {
        self.lookup(host, false)
    }

    /// The `domain-config` `rules_for` uses for a subdomain of `name` that
    /// the config doesn't list itself: `name`'s own entry when it includes
    /// subdomains, else the nearest parent entry that does; `None`: the
    /// base. (A listed subdomain is its own entry, looked up by name.)
    pub fn subdomain_config_for(&self, name: &str) -> Option<&DomainConfig> {
        self.lookup(name, true)
    }

    /// `ApplicationConfig.getConfigForHostname` on `host` (`below`: on an
    /// unlisted child of `host`, so `host`'s own entry needs
    /// includeSubdomains too).
    fn lookup(&self, host: &str, below: bool) -> Option<&DomainConfig> {
        if host.len() > MAX_HOST_LEN {
            return None;
        }
        let mut host = host.to_lowercase();
        if host.is_empty() || host.starts_with('.') {
            return None;
        }
        if host.ends_with('.') {
            host.pop();
        }
        let own = match self.index.get(&host) {
            Some((i, sub)) if *sub || !below => Some(*i),
            _ => None,
        };
        let found = own.or_else(|| {
            // Suffixes after each dot, longest first.
            host.match_indices('.').find_map(|(at, _)| {
                let suffix = host.get(at + 1..)?;
                match self.index.get(suffix) {
                    Some((i, true)) => Some(*i),
                    _ => None,
                }
            })
        });
        found.and_then(|i| self.domains.get(i))
    }
}

/// Reads a network security config's element tree (never fails: what
/// Android would refuse is read leniently, a wrong root gives the defaults).
pub fn parse_nsc(root: &XmlElement) -> NetworkSecurityConfig {
    let mut out = NetworkSecurityConfig::default();
    if root.name != "network-security-config" {
        return out;
    }
    if let Some(base) = child(root, "base-config") {
        out.base = rules(base, &DomainRules::default(), false);
    }
    if let Some(debug) = child(root, "debug-overrides") {
        // defaultOverridePins is true for debug-overrides.
        let rules = rules(debug, &DomainRules::default(), true);
        out.debug_overrides_user = rules.anchors_explicit && rules.trusts_user;
        out.debug_overrides_pins = rules.anchors_explicit && rules.overrides_pins;
    }
    let base = out.base.clone();
    for config in root.children.iter().filter(|c| c.name == "domain-config") {
        if out.domains.len() >= MAX_DOMAIN_CONFIGS {
            out.truncated = true;
            break;
        }
        add_domain_configs(config, &base, &mut out);
    }
    out
}

/// Flattens `top` and the `domain-config`s nested in it, in document order,
/// with an explicit stack of (element, parent rules, parent pins).
fn add_domain_configs(top: &XmlElement, base: &DomainRules, out: &mut NetworkSecurityConfig) {
    let mut stack: Vec<(&XmlElement, DomainRules, Option<PinSet>)> =
        vec![(top, base.clone(), None)];
    while let Some((el, parent, parent_pins)) = stack.pop() {
        if out.domains.len() >= MAX_DOMAIN_CONFIGS {
            out.truncated = true;
            return;
        }
        let rules = rules(el, &parent, false);
        let pins = child(el, "pin-set").map(pin_set).or(parent_pins);
        // The index this config gets if it has a domain.
        let at = out.domains.len();
        let mut domains = Vec::new();
        for d in el.children.iter().filter(|c| c.name == "domain") {
            if domains.len() >= MAX_DOMAINS_PER_CONFIG {
                out.truncated = true;
                break;
            }
            let Some(name) = domain_name(d) else {
                continue;
            };
            if out.index.contains_key(&name) {
                continue;
            }
            let subdomains = xml_bool(d, None, "includeSubdomains").unwrap_or(false);
            out.index.insert(name.clone(), (at, subdomains));
            domains.push((name, subdomains));
        }
        let nested = el.children.iter().filter(|c| c.name == "domain-config");
        for c in nested.rev() {
            stack.push((c, rules.clone(), pins.clone()));
        }
        if !domains.is_empty() {
            out.domains.push(DomainConfig {
                domains,
                rules,
                pins,
            });
        }
    }
}

/// The first direct child named `name`.
fn child<'a>(el: &'a XmlElement, name: &str) -> Option<&'a XmlElement> {
    el.children.iter().find(|c| c.name == name)
}

/// `el`'s own rules over `parent`'s. `debug`: `debug-overrides`, where
/// anchors override pins unless they say otherwise.
fn rules(el: &XmlElement, parent: &DomainRules, debug: bool) -> DomainRules {
    let mut out = parent.clone();
    // Every attribute in order, by local name; the last one wins.
    for a in &el.attrs {
        if a.local() == "cleartextTrafficPermitted" {
            out.cleartext = Some(int_bool(&a.value).unwrap_or(true));
        }
    }
    if let Some(anchors) = child(el, "trust-anchors") {
        out.trusts_system = false;
        out.trusts_user = false;
        out.custom_anchors = 0;
        out.anchors_explicit = true;
        out.overrides_pins = false;
        for c in anchors.children.iter().filter(|c| c.name == "certificates") {
            let Some(src) = xml_attr(c, None, "src") else {
                // AOSP refuses a certificates element without src.
                continue;
            };
            let known = if matches!(src.value, AttrValue::Ref(_)) {
                // getAttributeResourceValue: a typed reference is a resource.
                out.custom_anchors = out.custom_anchors.saturating_add(1);
                true
            } else {
                match xml_value(src).as_deref() {
                    Some("system") => {
                        out.trusts_system = true;
                        true
                    }
                    Some("user") => {
                        out.trusts_user = true;
                        true
                    }
                    Some("wfa") => true,
                    // Unknown: Android refuses the file.
                    _ => false,
                }
            };
            if known && xml_bool(c, None, "overridePins").unwrap_or(debug) {
                out.overrides_pins = true;
            }
        }
    }
    out
}

fn pin_set(el: &XmlElement) -> PinSet {
    let pins = el.children.iter().filter(|c| c.name == "pin").count();
    let expiration = xml_attr(el, None, "expiration").and_then(xml_value);
    PinSet {
        pins: u32::try_from(pins).unwrap_or(u32::MAX),
        expiration,
    }
}

/// A `domain`'s name: its text, trimmed and lower-cased. Android requires
/// text and nothing else inside.
fn domain_name(d: &XmlElement) -> Option<String> {
    if !d.children.is_empty() {
        return None;
    }
    let name = d.text.trim_matches(|c: char| c <= ' ');
    (!name.is_empty()).then(|| name.to_lowercase())
}

/// `XmlBlock.getAttributeBooleanValue`: integer types only
/// (`TYPE_FIRST_INT..=TYPE_LAST_INT`), non-zero is true.
fn int_bool(v: &AttrValue) -> Option<bool> {
    match v {
        AttrValue::Bool(b) => Some(*b),
        AttrValue::Int(n) => Some(*n != 0),
        AttrValue::Other { kind, data } if (0x10..=0x1f).contains(kind) => Some(*data != 0),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::parse_axml;
    use crate::testxml::{TestAttr, TestEl, TestVal, axml, s};

    fn nsc(root: TestEl) -> NetworkSecurityConfig {
        parse_nsc(&parse_axml(&axml(&root)).unwrap())
    }

    fn root() -> TestEl {
        TestEl::new("network-security-config")
    }

    fn certs(src: TestVal) -> TestEl {
        TestEl::new("certificates").attr("src", src)
    }

    fn anchors(list: Vec<TestEl>) -> TestEl {
        list.into_iter()
            .fold(TestEl::new("trust-anchors"), |a, c| a.child(c))
    }

    fn domain(name: &str, subdomains: bool) -> TestEl {
        TestEl::new("domain")
            .attr("includeSubdomains", TestVal::Bool(subdomains))
            .text(name)
    }

    fn pin_set(pins: usize, expiration: Option<&str>) -> TestEl {
        let mut set = TestEl::new("pin-set");
        if let Some(e) = expiration {
            set = set.attr("expiration", s(e));
        }
        for i in 0..pins {
            set = set.child(
                TestEl::new("pin")
                    .attr("digest", s("SHA-256"))
                    .text(&format!("pin{i}")),
            );
        }
        set
    }

    #[test]
    fn nsc_user_anchors_in_base() {
        let c = nsc(root().child(
            TestEl::new("base-config")
                .attr("cleartextTrafficPermitted", TestVal::Bool(false))
                .child(anchors(vec![
                    certs(s("system")),
                    certs(s("user")),
                    certs(TestVal::Ref(0x7f0e_0000)),
                    certs(s("wfa")),
                ])),
        ));
        let want = DomainRules {
            cleartext: Some(false),
            trusts_system: true,
            trusts_user: true,
            custom_anchors: 1,
            anchors_explicit: true,
            overrides_pins: false,
        };
        assert_eq!(c.base, want);
        assert_eq!(c.rules_for("api.example.com"), (&want, None));
        assert!(!c.debug_overrides_user);

        // Anchors without "system" don't trust the system store.
        let c = nsc(root().child(
            TestEl::new("base-config").child(anchors(vec![certs(TestVal::Ref(0x7f0e_0000))])),
        ));
        assert!(!c.base.trusts_system && !c.base.trusts_user);
        assert_eq!(c.base.custom_anchors, 1);
        // An empty trust-anchors element trusts nothing (AOSP keeps an empty
        // list, which is not inherited over).
        let c = nsc(root().child(TestEl::new("base-config").child(anchors(vec![]))));
        assert!(!c.base.trusts_system);
    }

    #[test]
    fn nsc_pin_set_for_subdomain_match() {
        let c = nsc(root().child(
            TestEl::new("domain-config")
                .child(domain("example.com", true))
                .child(pin_set(2, Some("2027-01-01")))
                // Nested: inherits the pins and the anchors, overrides cleartext.
                .child(
                    TestEl::new("domain-config")
                        .attr("cleartextTrafficPermitted", TestVal::Bool(true))
                        .child(domain("legacy.example.com", false)),
                ),
        ));
        assert_eq!(c.domains.len(), 2);
        let pins = PinSet {
            pins: 2,
            expiration: Some("2027-01-01".into()),
        };
        for host in ["example.com", "api.example.com", "a.b.example.com"] {
            let (rules, p) = c.rules_for(host);
            assert_eq!(p, Some(&pins), "{host}");
            assert_eq!(rules.cleartext, None, "{host}");
        }
        let (rules, p) = c.rules_for("legacy.example.com");
        assert_eq!(p, Some(&pins));
        assert_eq!(rules.cleartext, Some(true));
        assert!(rules.trusts_system);
        // Not a subdomain match: the label boundary matters, and the nested
        // config doesn't include subdomains (its parent does).
        assert_eq!(c.rules_for("badexample.com").1, None);
        assert_eq!(c.rules_for("x.legacy.example.com").0.cleartext, None);
        // Without includeSubdomains only the exact name matches.
        let c = nsc(root().child(
            TestEl::new("domain-config")
                .child(domain("example.org", false))
                .child(pin_set(1, None)),
        ));
        assert!(c.rules_for("example.org").1.is_some());
        assert!(c.rules_for("www.example.org").1.is_none());
    }

    #[test]
    fn nsc_most_specific_domain_wins() {
        let cfg = |name: &str, sub: bool, pins: usize| {
            TestEl::new("domain-config")
                .child(domain(name, sub))
                .child(pin_set(pins, None))
        };
        let c = nsc(root()
            .child(cfg("example.com", true, 1))
            .child(cfg("api.example.com", true, 2))
            .child(cfg("x.api.example.com", false, 3))
            // A duplicate domain (AOSP refuses the file): the first is kept.
            .child(cfg("api.example.com", true, 9)));
        let pins = |host: &str| c.rules_for(host).1.map(|p| p.pins);
        assert_eq!(pins("x.api.example.com"), Some(3));
        assert_eq!(pins("y.api.example.com"), Some(2));
        assert_eq!(pins("api.example.com"), Some(2));
        assert_eq!(pins("z.example.com"), Some(1));
        // Case and one trailing dot don't matter; a leading dot never matches.
        assert_eq!(pins("Y.API.Example.COM."), Some(2));
        assert_eq!(pins(".api.example.com"), None);
        assert_eq!(pins(""), None);
        assert_eq!(pins("example.net"), None);
        // Domain text is trimmed and lower-cased.
        let c = nsc(root().child(cfg("  Mixed.Example.COM \n", false, 4)));
        assert_eq!(
            c.domains[0].domains,
            vec![("mixed.example.com".into(), false)]
        );
        assert_eq!(c.rules_for("mixed.example.com").1.map(|p| p.pins), Some(4));
    }

    #[test]
    fn nsc_defaults_without_trust_anchors() {
        let c = nsc(root());
        assert_eq!(c.base, DomainRules::default());
        assert!(c.base.trusts_system && !c.base.trusts_user);
        assert_eq!(c.base.cleartext, None);
        assert!(c.domains.is_empty());

        // A domain-config inherits the base-config, even one written after
        // it (AOSP sets the parent of parentless configs at build time).
        let c = nsc(root()
            .child(TestEl::new("domain-config").child(domain("a.example", false)))
            .child(
                TestEl::new("base-config")
                    .attr("cleartextTrafficPermitted", TestVal::Bool(false))
                    .child(anchors(vec![certs(s("user"))])),
            ));
        let (rules, _) = c.rules_for("a.example");
        assert_eq!(rules.cleartext, Some(false));
        assert!(rules.trusts_user && !rules.trusts_system);

        // debug-overrides is recorded, not applied: it only counts when the
        // app is debuggable.
        let c = nsc(
            root().child(TestEl::new("debug-overrides").child(anchors(vec![certs(s("user"))])))
        );
        assert!(c.debug_overrides_user);
        assert!(!c.base.trusts_user);

        // XmlBlock reads these booleans from integer types only; a string
        // value falls back to the default, which for cleartext is "permitted".
        let c =
            nsc(root()
                .child(TestEl::new("base-config").attr("cleartextTrafficPermitted", s("false"))));
        assert_eq!(c.base.cleartext, Some(true));
        // includeSubdomains given as a string is false.
        let c = nsc(root().child(
            TestEl::new("domain-config")
                .child(
                    TestEl::new("domain")
                        .attr("includeSubdomains", s("true"))
                        .text("s.example"),
                )
                .child(pin_set(1, None)),
        ));
        assert!(c.rules_for("a.s.example").1.is_none());

        // Not a network security config at all: the defaults.
        let c = nsc(TestEl::new("base-config").child(anchors(vec![certs(s("user"))])));
        assert_eq!(c, NetworkSecurityConfig::default());
        // Elements where AOSP doesn't read them are ignored: a domain or
        // pin-set in base-config, a base-config below the root.
        let c = nsc(root().child(
            TestEl::new("base-config")
                .child(domain("b.example", true))
                .child(pin_set(1, None))
                .child(
                    TestEl::new("base-config")
                        .attr("cleartextTrafficPermitted", TestVal::Bool(false)),
                ),
        ));
        assert!(c.domains.is_empty());
        assert_eq!(c.base.cleartext, None);
    }

    #[test]
    fn nsc_caps_and_speed() {
        // 600 configs of 3 domains each: 500 kept.
        let mut r = root();
        for i in 0..600 {
            r = r.child(
                TestEl::new("domain-config")
                    .child(domain(&format!("d{i}.example"), true))
                    .child(domain(&format!("e{i}.example"), false))
                    .child(domain(&format!("f{i}.example"), true))
                    .child(pin_set(1, None)),
            );
        }
        let c = nsc(r);
        assert_eq!(c.domains.len(), MAX_DOMAIN_CONFIGS);
        assert!(c.truncated, "a dropped domain config is flagged");
        assert!(c.rules_for("a.d499.example").1.is_some());
        assert!(c.rules_for("a.d500.example").1.is_none());
        // Many lookups stay fast (no scan over every domain per host).
        let start = Instant::now();
        let mut hits = 0;
        for i in 0..50_000 {
            let host = format!("w{i}.x.y.z.f{}.example", i % 700);
            hits += usize::from(c.rules_for(&host).1.is_some());
        }
        // 71 full rounds of 700 hosts (500 hit each), then 300 that all hit.
        assert_eq!(hits, 71 * 500 + 300);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );

        // Domains per config are capped.
        let mut cfg = TestEl::new("domain-config");
        for i in 0..MAX_DOMAINS_PER_CONFIG + 5 {
            cfg = cfg.child(domain(&format!("h{i}.example"), false));
        }
        let c = nsc(root().child(cfg));
        assert_eq!(c.domains[0].domains.len(), MAX_DOMAINS_PER_CONFIG);
        assert!(c.truncated, "a dropped domain is flagged");
        // Exactly at the caps nothing is dropped.
        let mut cfg = TestEl::new("domain-config");
        for i in 0..MAX_DOMAINS_PER_CONFIG {
            cfg = cfg.child(domain(&format!("h{i}.example"), false));
        }
        assert!(!nsc(root().child(cfg)).truncated);
    }

    #[test]
    fn deeply_nested_domain_configs_need_no_recursion() {
        // Built directly (the binary parser caps depth at 64); walking it
        // must not recurse per level.
        let depth = 3_000;
        let mut el = XmlElement {
            name: "domain-config".into(),
            namespace: None,
            attrs: Vec::new(),
            children: Vec::new(),
            text: String::new(),
        };
        for i in 0..depth {
            let d = XmlElement {
                name: "domain".into(),
                namespace: None,
                attrs: Vec::new(),
                children: Vec::new(),
                text: format!("n{i}.example"),
            };
            el = XmlElement {
                name: "domain-config".into(),
                namespace: None,
                attrs: Vec::new(),
                children: vec![d, el],
                text: String::new(),
            };
        }
        let r = XmlElement {
            name: "network-security-config".into(),
            namespace: None,
            attrs: Vec::new(),
            children: vec![el],
            text: String::new(),
        };
        let c = parse_nsc(&r);
        assert_eq!(c.domains.len(), MAX_DOMAIN_CONFIGS);
        // Dropped on a thread with a big stack: XmlElement's own drop
        // recurses per level.
        std::thread::Builder::new()
            .stack_size(64 << 20)
            .spawn(move || drop(r))
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn nsc_reads_raw_values_and_android_bounds() {
        // src is read raw (getAttributeValue(null, "src")): the raw string
        // wins over a typed one, and a src in a namespace isn't read.
        let mut raw = TestAttr::new("src", false, None, s("system"));
        raw.raw = Some("user".into());
        let mut namespaced = TestAttr::new("src", false, None, s("user"));
        namespaced.ns = Some("urn:x".into());
        let mut a = TestEl::new("certificates");
        a.attrs.push(raw);
        let mut b = TestEl::new("certificates");
        b.attrs.push(namespaced);
        let c = nsc(root().child(TestEl::new("base-config").child(anchors(vec![a, b]))));
        assert!(c.base.trusts_user && !c.base.trusts_system);
        assert!(c.base.anchors_explicit);
        // overridePins: false by default, true by default in debug-overrides.
        let c = nsc(root()
            .child(TestEl::new("base-config").child(anchors(vec![certs(s("system"))])))
            .child(TestEl::new("debug-overrides").child(anchors(vec![certs(s("user"))]))));
        assert!(!c.base.overrides_pins);
        assert!(c.debug_overrides_user && c.debug_overrides_pins);
        let c = nsc(root().child(TestEl::new("base-config").child(anchors(vec![
            certs(s("user")).attr("overridePins", TestVal::Bool(true)),
        ]))));
        assert!(c.base.overrides_pins);
        // Java's trim strips control characters too; a host past 253 bytes
        // gets the base rules.
        let c = nsc(root().child(
            TestEl::new("domain-config")
                .attr("cleartextTrafficPermitted", TestVal::Bool(true))
                .child(domain("\u{1}example.com\u{1f}", false)),
        ));
        assert_eq!(c.rules_for("example.com").0.cleartext, Some(true));
        let long = format!("{}.example.com", "a".repeat(250));
        assert_eq!(c.rules_for(&long).0.cleartext, None);
    }
}
