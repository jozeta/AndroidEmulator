//! Where the workbench is: the places it can show, the back and forward
//! history (at most [`MAX_NAV`] steps each way) and the breadcrumb.
//!
//! Places hold raw keys from the core (entry keys from `TreeRow::key`, class
//! and method descriptors, xref targets); they are never shown as they are:
//! the breadcrumb's labels go through `clean`. `Debug` shows lengths only.

use super::WbTab;
use super::native::NATIVE_LIBS_LABEL;
use crate::panels::app_report::clean;
use aemu_core::{
    Bookmark, CodeView, DisasmStart, HexFile, NativeViewKind, NoteTarget, XrefTarget,
    split_entry_key,
};
use std::fmt;

/// The most steps kept back (and forward).
pub const MAX_NAV: usize = 100;

/// A place the workbench can show.
#[derive(Clone, PartialEq, Eq)]
pub enum Place {
    /// An entry by its key (`TreeRow::key`), in hex.
    Entry(String),
    /// A file in hex at an offset.
    Hex(HexFile, u64),
    Manifest,
    Resources,
    /// A package by its Java name (`""` for the default package).
    Package(String),
    /// A class by its descriptor (`Lcom/a/B;`).
    Class(String),
    /// A method by its key (`Lcls;->name(params)ret`).
    Method(String, CodeView),
    /// The Strings tab with this query.
    Strings(String),
    Xrefs(XrefTarget),
    /// The Native tab's library list.
    NativeLibs,
    Lib(String, NativeViewKind),
    Disasm(String, DisasmStart),
}

impl fmt::Debug for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Place::Entry(k) => write!(f, "Entry({} bytes)", k.len()),
            Place::Hex(file, at) => write!(f, "Hex({file:?}, {at})"),
            Place::Manifest => write!(f, "Manifest"),
            Place::Resources => write!(f, "Resources"),
            Place::Package(p) => write!(f, "Package({} bytes)", p.len()),
            Place::Class(k) => write!(f, "Class({} bytes)", k.len()),
            Place::Method(k, v) => write!(f, "Method({} bytes, {v:?})", k.len()),
            Place::Strings(q) => write!(f, "Strings({} bytes)", q.len()),
            Place::Xrefs(t) => write!(f, "Xrefs({t:?})"),
            Place::NativeLibs => write!(f, "NativeLibs"),
            Place::Lib(l, v) => write!(f, "Lib({} bytes, {v:?})", l.len()),
            Place::Disasm(l, start) => {
                let start = match start {
                    DisasmStart::Symbol(s) => format!("symbol of {} bytes", s.len()),
                    DisasmStart::Address(a) => format!("{a:#x}"),
                };
                write!(f, "Disasm({} bytes, {start})", l.len())
            }
        }
    }
}

impl Place {
    /// The tab that shows this place.
    pub fn tab(&self) -> WbTab {
        match self {
            Place::Entry(_) | Place::Hex(..) => WbTab::Hex,
            Place::Manifest => WbTab::Manifest,
            Place::Resources => WbTab::Resources,
            Place::Package(_) | Place::Class(_) | Place::Method(..) => WbTab::Code,
            Place::Strings(_) => WbTab::Strings,
            Place::Xrefs(_) => WbTab::Xrefs,
            Place::NativeLibs | Place::Lib(..) | Place::Disasm(..) => WbTab::Native,
        }
    }
}

/// Characters of one breadcrumb label.
const CRUMB_LIMIT: usize = 80;

fn label(text: &str) -> String {
    clean(text, CRUMB_LIMIT)
}

/// The Java package and simple name of class descriptor `Lcom/a/B;`.
pub fn class_parts(descriptor: &str) -> (String, String) {
    let inner = descriptor
        .strip_prefix('L')
        .and_then(|d| d.strip_suffix(';'))
        .unwrap_or(descriptor);
    match inner.rsplit_once('/') {
        Some((pkg, name)) => (pkg.replace('/', "."), name.to_owned()),
        None => (String::new(), inner.to_owned()),
    }
}

/// A package's label (`""` is the default package).
pub fn package_label(pkg: &str) -> String {
    if pkg.is_empty() {
        "(default package)".to_owned()
    } else {
        label(pkg)
    }
}

fn class_crumbs(descriptor: &str) -> Vec<(String, Place)> {
    let (pkg, name) = class_parts(descriptor);
    vec![
        (package_label(&pkg), Place::Package(pkg)),
        (label(&name), Place::Class(descriptor.to_owned())),
    ]
}

fn entry_crumbs(key: &str, last: Place) -> Vec<(String, Place)> {
    match split_entry_key(key) {
        Some((apk, name)) => vec![
            (label(apk), Place::Hex(HexFile::Apk(apk.to_owned()), 0)),
            (label(name), last),
        ],
        None => vec![(label(key), last)],
    }
}

/// A table's label.
pub fn view_label(view: NativeViewKind) -> &'static str {
    match view {
        NativeViewKind::Sections => "Sections",
        NativeViewKind::Symbols => "Symbols",
        NativeViewKind::Imports => "Imports",
        NativeViewKind::Exports => "Exports",
        NativeViewKind::Strings => "Strings",
    }
}

/// What an xref query is about, as a short plain label.
pub fn target_label(t: &XrefTarget) -> String {
    match t {
        XrefTarget::Str(s) => format!("Uses of \"{}\"", clean(s, 60)),
        XrefTarget::Class(c) => format!("Uses of {}", clean(&class_parts(c).1, 60)),
        XrefTarget::Method(m) | XrefTarget::Field(m) => {
            let name = m.split_once("->").map_or(m.as_str(), |(_, n)| n);
            let name = name.split(['(', ':']).next().unwrap_or(name);
            format!("Uses of {}", clean(name, 60))
        }
    }
}

/// Where a bookmark leads (M7 D13.3): its class or method (in smali), and
/// for an instruction its offset to scroll to.
pub fn bookmark_place(t: &NoteTarget) -> (Place, Option<u32>) {
    match t {
        NoteTarget::Class(k) => (Place::Class(k.clone()), None),
        NoteTarget::Method(k) => (Place::Method(k.clone(), CodeView::Smali), None),
        NoteTarget::Insn(k, at) => (Place::Method(k.clone(), CodeView::Smali), Some(*at)),
    }
}

/// A short plain name of a note's target: `Class`, `Class.method`, or
/// `Class.method @ 0x6` for an instruction.
pub fn target_name(t: &NoteTarget) -> String {
    let method = |key: &str| {
        let (class, rest) = key.split_once("->").unwrap_or((key, ""));
        let name = rest.split('(').next().unwrap_or(rest);
        format!("{}.{name}", class_parts(class).1)
    };
    let text = match t {
        NoteTarget::Class(k) => class_parts(k).1,
        NoteTarget::Method(k) => method(k),
        NoteTarget::Insn(k, at) => format!("{} @ {at:#x}", method(k)),
    };
    label(&text)
}

/// A bookmark's label as shown: the user's, plain, or (none) its target's
/// name.
pub fn bookmark_label(b: &Bookmark) -> String {
    let own = label(b.label.trim());
    if own.trim().is_empty() {
        target_name(&b.target)
    } else {
        own
    }
}

/// The history, and the APK's bookmarks (opening one is a step in it).
#[derive(Default)]
pub struct Nav {
    back: Vec<Place>,
    forward: Vec<Place>,
    current: Option<Place>,
    bookmarks: Vec<Bookmark>,
}

impl fmt::Debug for Nav {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Nav(back: {}, forward: {}, current: {:?}, bookmarks: {})",
            self.back.len(),
            self.forward.len(),
            self.current,
            self.bookmarks.len()
        )
    }
}

impl Nav {
    pub fn current(&self) -> Option<&Place> {
        self.current.as_ref()
    }

    /// Goes to `place`: the place before it is one step back, and what was
    /// forward is dropped. False (no step) when it is the place shown.
    pub fn go(&mut self, place: Place) -> bool {
        if self.current.as_ref() == Some(&place) {
            return false;
        }
        if let Some(old) = self.current.replace(place) {
            push_capped(&mut self.back, old);
        }
        self.forward.clear();
        true
    }

    /// One step back: the place to show, if there is one.
    pub fn back(&mut self) -> Option<Place> {
        let to = self.back.pop()?;
        if let Some(old) = self.current.replace(to.clone()) {
            push_capped(&mut self.forward, old);
        }
        Some(to)
    }

    /// One step forward: the place to show, if there is one.
    pub fn forward(&mut self) -> Option<Place> {
        let to = self.forward.pop()?;
        if let Some(old) = self.current.replace(to.clone()) {
            push_capped(&mut self.back, old);
        }
        Some(to)
    }

    /// The APK's bookmarks as the core last listed them.
    pub fn set_bookmarks(&mut self, bookmarks: Vec<Bookmark>) {
        self.bookmarks = bookmarks;
    }

    pub fn bookmarks(&self) -> &[Bookmark] {
        &self.bookmarks
    }

    /// Whether `t` is bookmarked (the Code tab keeps its own copy of the
    /// targets for its Bookmark… or Remove bookmark button).
    #[cfg(test)]
    pub fn is_bookmarked(&self, t: &NoteTarget) -> bool {
        self.bookmarks.iter().any(|b| b.target == *t)
    }

    /// Opens bookmark `i` as a step in the history (Back returns from
    /// it): its place and the offset to scroll to.
    pub fn go_bookmark(&mut self, i: usize) -> Option<(Place, Option<u32>)> {
        let (place, offset) = bookmark_place(&self.bookmarks.get(i)?.target);
        self.go(place.clone());
        Some((place, offset))
    }

    pub fn can_back(&self) -> bool {
        !self.back.is_empty()
    }

    pub fn can_forward(&self) -> bool {
        !self.forward.is_empty()
    }

    /// The current place as crumbs from the outside in (APK › entry, or
    /// package › class › method), each with the place a click opens.
    pub fn breadcrumb(&self) -> Vec<(String, Place)> {
        let Some(place) = &self.current else {
            return Vec::new();
        };
        match place {
            Place::Entry(key) => entry_crumbs(key, place.clone()),
            Place::Hex(HexFile::Apk(apk), _) => {
                vec![(format!("{} (raw)", label(apk)), place.clone())]
            }
            Place::Hex(HexFile::Entry(key), _) => entry_crumbs(key, place.clone()),
            Place::Hex(HexFile::Device { .. }, _) => vec![("Hex".to_owned(), place.clone())],
            Place::Manifest => vec![("Manifest".to_owned(), Place::Manifest)],
            Place::Resources => vec![("Resources".to_owned(), Place::Resources)],
            Place::Package(pkg) => vec![(package_label(pkg), place.clone())],
            Place::Class(c) => class_crumbs(c),
            Place::Method(key, _) => {
                let (class, rest) = key.split_once("->").unwrap_or((key.as_str(), ""));
                let name = rest.split('(').next().unwrap_or(rest);
                let mut crumbs = class_crumbs(class);
                crumbs.push((label(name), place.clone()));
                crumbs
            }
            Place::Strings(_) => vec![("Strings".to_owned(), place.clone())],
            Place::Xrefs(t) => vec![(target_label(t), place.clone())],
            Place::NativeLibs => vec![(NATIVE_LIBS_LABEL.to_owned(), Place::NativeLibs)],
            Place::Lib(lib, view) => vec![
                (NATIVE_LIBS_LABEL.to_owned(), Place::NativeLibs),
                (
                    label(lib),
                    Place::Lib(lib.clone(), NativeViewKind::Sections),
                ),
                (view_label(*view).to_owned(), place.clone()),
            ],
            Place::Disasm(lib, start) => {
                let start_label = match start {
                    DisasmStart::Symbol(s) => label(s),
                    DisasmStart::Address(a) => format!("{a:#x}"),
                };
                vec![
                    (NATIVE_LIBS_LABEL.to_owned(), Place::NativeLibs),
                    (label(lib), Place::Lib(lib.clone(), NativeViewKind::Symbols)),
                    (start_label, place.clone()),
                ]
            }
        }
    }
}

fn push_capped(list: &mut Vec<Place>, place: Place) {
    list.push(place);
    if list.len() > MAX_NAV {
        list.remove(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_core::{Bookmark, NoteTarget};

    fn entry(n: usize) -> Place {
        Place::Entry(format!("base.apk/res/{n}.xml"))
    }

    #[test]
    fn back_forward_and_breadcrumb() {
        let mut nav = Nav::default();
        assert!(nav.go(entry(1)));
        assert!(!nav.go(entry(1)), "the same place again is no step");
        assert!(nav.go(Place::Manifest));
        assert!(nav.go(Place::Class("Lcom/ex/Main;".into())));
        assert_eq!(nav.back(), Some(Place::Manifest));
        assert_eq!(nav.back(), Some(entry(1)));
        assert_eq!(nav.back(), None, "nothing before the first place");
        assert_eq!(nav.current(), Some(&entry(1)));
        assert_eq!(nav.forward(), Some(Place::Manifest));
        // A new place drops what was forward.
        assert!(nav.go(Place::Resources));
        assert!(!nav.can_forward());
        assert_eq!(nav.forward(), None);
        // The breadcrumb: APK › entry.
        nav.go(entry(7));
        let crumbs = nav.breadcrumb();
        let labels: Vec<&str> = crumbs.iter().map(|(l, _)| l.as_str()).collect();
        assert_eq!(labels, ["base.apk", "res/7.xml"]);
        assert_eq!(
            crumbs[0].1,
            Place::Hex(HexFile::Apk("base.apk".into()), 0),
            "the APK crumb opens its raw bytes"
        );
        assert_eq!(crumbs[1].1, entry(7));
        // Package › class › method, cleaned.
        nav.go(Place::Method(
            "Lcom/ex/Ma\u{202e}in;->run(I)V".into(),
            CodeView::Smali,
        ));
        let crumbs = nav.breadcrumb();
        let labels: Vec<&str> = crumbs.iter().map(|(l, _)| l.as_str()).collect();
        assert_eq!(labels, ["com.ex", "Main", "run"]);
        assert_eq!(crumbs[0].1, Place::Package("com.ex".into()));
        assert_eq!(crumbs[1].1, Place::Class("Lcom/ex/Ma\u{202e}in;".into()));
        // Debug shows no key text.
        let shown = format!("{nav:?}");
        assert!(!shown.contains("com/ex"), "{shown}");
    }

    /// M7 T24 (D13.3): a bookmark opens as a step in the history, so Back
    /// returns from it and Forward goes to it again; its label is plain,
    /// or made from its target when it has none.
    #[test]
    fn bookmarks_join_back_forward() {
        const KEY: &str = "Lcom/ex/Login;->check(Ljava/lang/String;)Z";
        let mut nav = Nav::default();
        nav.go(Place::Manifest);
        nav.set_bookmarks(vec![
            Bookmark {
                target: NoteTarget::Insn(KEY.into(), 6),
                label: "PIN \u{202e}check".into(),
            },
            Bookmark {
                target: NoteTarget::Class("Lcom/ex/Main;".into()),
                label: String::new(),
            },
            Bookmark {
                target: NoteTarget::Method(KEY.into()),
                label: " ".into(),
            },
        ]);
        let labels: Vec<String> = nav.bookmarks().iter().map(bookmark_label).collect();
        assert_eq!(labels, ["PIN check", "Main", "Login.check"]);
        assert!(nav.is_bookmarked(&NoteTarget::Class("Lcom/ex/Main;".into())));
        assert!(!nav.is_bookmarked(&NoteTarget::Method("La;->b()V".into())));
        let (place, offset) = nav.go_bookmark(0).expect("a bookmark");
        assert_eq!(place, Place::Method(KEY.into(), CodeView::Smali));
        assert_eq!(offset, Some(6));
        assert_eq!(nav.current(), Some(&place));
        assert_eq!(
            nav.back(),
            Some(Place::Manifest),
            "Back leaves the bookmark"
        );
        assert_eq!(nav.forward(), Some(place), "Forward returns to it");
        assert_eq!(
            nav.go_bookmark(1),
            Some((Place::Class("Lcom/ex/Main;".into()), None))
        );
        assert_eq!(nav.back(), Some(Place::Method(KEY.into(), CodeView::Smali)));
        assert_eq!(nav.go_bookmark(9), None);
        // Debug shows no key or label.
        assert!(!format!("{nav:?}").contains("PIN"));
    }

    #[test]
    fn nav_history_capped_at_100() {
        let mut nav = Nav::default();
        for n in 0..250 {
            nav.go(entry(n));
        }
        let mut steps = 0;
        while nav.back().is_some() {
            steps += 1;
        }
        assert_eq!(steps, MAX_NAV);
        assert_eq!(nav.current(), Some(&entry(149)), "the oldest went first");
        let mut ahead = 0;
        while nav.forward().is_some() {
            ahead += 1;
        }
        assert_eq!(ahead, MAX_NAV);
        assert_eq!(nav.current(), Some(&entry(249)));
    }
}
