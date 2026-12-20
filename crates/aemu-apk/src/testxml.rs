//! Test-only binary XML writer, so the parser's tests (and later the manifest
//! and report tests) build their own files instead of using third-party APKs.

#![allow(clippy::indexing_slicing, clippy::unwrap_used)]
// Built for other crates' tests too (feature `test-writers`), which use
// only part of it.
#![allow(dead_code)]

pub(crate) const ANDROID_NS: &str = "http://schemas.android.com/apk/res/android";

#[derive(Debug, Clone)]
pub enum TestVal {
    Str(String),
    Int(i32),
    Hex(u32),
    Bool(bool),
    Ref(u32),
    Raw { kind: u8, data: u32 },
}

#[derive(Debug, Clone)]
pub struct TestAttr {
    pub name: String,
    /// In the android namespace.
    pub android: bool,
    pub res_id: Option<u32>,
    pub value: TestVal,
    /// A raw string other than the typed one (`Some`), written as
    /// `rawValue`; by default a string value is also the raw one.
    pub raw: Option<String>,
    /// Another namespace URI (no prefix is declared for it).
    pub ns: Option<String>,
}

impl TestAttr {
    pub(crate) fn new(name: &str, android: bool, res_id: Option<u32>, value: TestVal) -> TestAttr {
        TestAttr {
            name: name.to_string(),
            android,
            res_id,
            value,
            raw: None,
            ns: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TestEl {
    pub name: String,
    pub ns: Option<String>,
    pub attrs: Vec<TestAttr>,
    pub children: Vec<TestEl>,
    /// Text written as one CDATA node right after the start tag.
    pub text: Option<String>,
}

impl TestEl {
    pub fn new(name: &str) -> TestEl {
        TestEl {
            name: name.to_string(),
            ..TestEl::default()
        }
    }

    /// A plain attribute (no namespace, no resource id).
    pub fn attr(mut self, name: &str, value: TestVal) -> TestEl {
        self.attrs.push(TestAttr::new(name, false, None, value));
        self
    }

    /// An `android:` attribute with its resource id.
    pub(crate) fn android(mut self, name: &str, res_id: u32, value: TestVal) -> TestEl {
        self.attrs
            .push(TestAttr::new(name, true, Some(res_id), value));
        self
    }

    pub(crate) fn text(mut self, text: &str) -> TestEl {
        self.text = Some(text.to_string());
        self
    }

    pub(crate) fn child(mut self, child: TestEl) -> TestEl {
        self.children.push(child);
        self
    }
}

pub fn s(text: &str) -> TestVal {
    TestVal::Str(text.to_string())
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Opts {
    pub utf8: bool,
    pub res_map: bool,
    /// Attribute names that have a resource id are written as "".
    pub empty_names: bool,
    /// Write attributes in the order given; otherwise sorted by resource
    /// id (no id first) as aapt2 writes them.
    pub keep_order: bool,
}

impl Default for Opts {
    fn default() -> Opts {
        Opts {
            utf8: false,
            res_map: true,
            empty_names: false,
            keep_order: false,
        }
    }
}

/// A binary XML file for `root` with the default options (UTF-16 pool,
/// resource map).
pub fn axml(root: &TestEl) -> Vec<u8> {
    axml_with(root, Opts::default())
}

struct Pool {
    strings: Vec<String>,
    ids: Vec<u32>,
}

impl Pool {
    fn index(&mut self, text: &str) -> u32 {
        let start = self.ids.len();
        if let Some(i) = self.strings[start..].iter().position(|x| x == text) {
            return (start + i) as u32;
        }
        self.strings.push(text.to_string());
        (self.strings.len() - 1) as u32
    }

    fn id_index(&mut self, name: &str, id: u32) -> u32 {
        if let Some(i) = self.ids.iter().position(|x| *x == id) {
            return i as u32;
        }
        // Resource-id names come first, one slot per id.
        assert_eq!(self.ids.len(), self.strings.len(), "id names first");
        self.ids.push(id);
        self.strings.push(name.to_string());
        (self.strings.len() - 1) as u32
    }
}

fn walk<'a>(el: &'a TestEl, out: &mut Vec<&'a TestEl>) {
    out.push(el);
    for c in &el.children {
        walk(c, out);
    }
}

pub(crate) fn axml_with(root: &TestEl, opts: Opts) -> Vec<u8> {
    let mut all = Vec::new();
    walk(root, &mut all);
    let mut pool = Pool {
        strings: Vec::new(),
        ids: Vec::new(),
    };
    let uses_android = all.iter().any(|e| e.attrs.iter().any(|a| a.android));
    if opts.res_map {
        for el in &all {
            for a in &el.attrs {
                if let Some(id) = a.res_id {
                    let name = if opts.empty_names { "" } else { &a.name };
                    pool.id_index(name, id);
                }
            }
        }
    }
    let mut body = Vec::new();
    let (prefix, uri) = if uses_android {
        (pool.index("android"), pool.index(ANDROID_NS))
    } else {
        (0, 0)
    };
    if uses_android {
        node(&mut body, 0x0100, &[prefix, uri]);
    }
    write_el(root, &mut pool, opts, uri, &mut body);
    if uses_android {
        node(&mut body, 0x0101, &[prefix, uri]);
    }

    let mut out = Vec::new();
    out.extend_from_slice(&0x0003u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend(pool_chunk(&pool.strings, opts.utf8));
    if opts.res_map && !pool.ids.is_empty() {
        out.extend_from_slice(&0x0180u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&((8 + 4 * pool.ids.len()) as u32).to_le_bytes());
        for id in &pool.ids {
            out.extend_from_slice(&id.to_le_bytes());
        }
    }
    out.extend(body);
    let len = out.len() as u32;
    out[4..8].copy_from_slice(&len.to_le_bytes());
    out
}

fn write_el(el: &TestEl, pool: &mut Pool, opts: Opts, android_uri: u32, out: &mut Vec<u8>) {
    let ns = el.ns.as_deref().map_or(u32::MAX, |n| pool.index(n));
    let name = pool.index(&el.name);
    let mut attrs = Vec::new();
    let mut ordered: Vec<&TestAttr> = el.attrs.iter().collect();
    if !opts.keep_order {
        ordered.sort_by_key(|a| {
            if opts.res_map {
                a.res_id.unwrap_or(0)
            } else {
                0
            }
        });
    }
    for a in ordered {
        let a_ns = match (&a.ns, a.android) {
            (Some(uri), _) => pool.index(uri),
            (None, true) => android_uri,
            (None, false) => u32::MAX,
        };
        let a_name = match a.res_id {
            Some(id) if opts.res_map => {
                let n = if opts.empty_names { "" } else { &a.name };
                pool.id_index(n, id)
            }
            _ => pool.index(&a.name),
        };
        let (kind, data, mut raw) = match &a.value {
            TestVal::Str(t) => {
                let i = pool.index(t);
                (0x03u8, i, i)
            }
            TestVal::Int(v) => (0x10, *v as u32, u32::MAX),
            TestVal::Hex(v) => (0x11, *v, u32::MAX),
            TestVal::Bool(b) => (0x12, if *b { u32::MAX } else { 0 }, u32::MAX),
            TestVal::Ref(r) => (0x01, *r, u32::MAX),
            TestVal::Raw { kind, data } => (*kind, *data, u32::MAX),
        };
        if let Some(r) = &a.raw {
            raw = pool.index(r);
        }
        attrs.push((a_ns, a_name, raw, kind, data));
    }
    let mut ext = Vec::new();
    for v in [ns, name] {
        ext.extend_from_slice(&v.to_le_bytes());
    }
    for v in [20u16, 20, attrs.len() as u16, 0, 0, 0] {
        ext.extend_from_slice(&v.to_le_bytes());
    }
    for (a_ns, a_name, raw, kind, data) in attrs {
        for v in [a_ns, a_name, raw] {
            ext.extend_from_slice(&v.to_le_bytes());
        }
        ext.extend_from_slice(&8u16.to_le_bytes());
        ext.push(0);
        ext.push(kind);
        ext.extend_from_slice(&data.to_le_bytes());
    }
    node_raw(out, 0x0102, &ext);
    if let Some(t) = &el.text {
        let i = pool.index(t);
        // `ResXMLTree_cdataExt`: the string, then an untyped `Res_value`.
        let mut cdata = i.to_le_bytes().to_vec();
        cdata.extend_from_slice(&[8, 0, 0, 0, 0, 0, 0, 0]);
        node_raw(out, 0x0104, &cdata);
    }
    for c in &el.children {
        write_el(c, pool, opts, android_uri, out);
    }
    node(out, 0x0103, &[ns, name]);
}

fn node(out: &mut Vec<u8>, kind: u16, ext: &[u32]) {
    let mut bytes = Vec::new();
    for v in ext {
        bytes.extend_from_slice(&v.to_le_bytes());
    }
    node_raw(out, kind, &bytes);
}

pub(crate) fn node_raw(out: &mut Vec<u8>, kind: u16, ext: &[u8]) {
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(&((16 + ext.len()) as u32).to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // line number
    out.extend_from_slice(&u32::MAX.to_le_bytes()); // comment
    out.extend_from_slice(ext);
}

/// A string pool chunk holding `strings`, UTF-8 or UTF-16.
pub(crate) fn pool_chunk(strings: &[String], utf8: bool) -> Vec<u8> {
    let mut data = Vec::new();
    let mut offsets = Vec::new();
    for t in strings {
        offsets.push(data.len() as u32);
        if utf8 {
            let units = t.encode_utf16().count();
            put_len8(&mut data, units);
            put_len8(&mut data, t.len());
            data.extend_from_slice(t.as_bytes());
            data.push(0);
        } else {
            let units: Vec<u16> = t.encode_utf16().collect();
            let n = units.len();
            if n > 0x7FFF {
                data.extend_from_slice(&((((n >> 16) as u16) | 0x8000).to_le_bytes()));
            }
            data.extend_from_slice(&((n & 0xFFFF) as u16).to_le_bytes());
            for u in units {
                data.extend_from_slice(&u.to_le_bytes());
            }
            data.extend_from_slice(&0u16.to_le_bytes());
        }
    }
    while data.len() % 4 != 0 {
        data.push(0);
    }
    let strings_start = 28 + 4 * strings.len();
    let size = strings_start + data.len();
    let mut out = Vec::new();
    out.extend_from_slice(&0x0001u16.to_le_bytes());
    out.extend_from_slice(&28u16.to_le_bytes());
    out.extend_from_slice(&(size as u32).to_le_bytes());
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // styles
    out.extend_from_slice(&(if utf8 { 1u32 << 8 } else { 0 }).to_le_bytes());
    out.extend_from_slice(&(strings_start as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // styles start
    for o in offsets {
        out.extend_from_slice(&o.to_le_bytes());
    }
    out.extend(data);
    out
}

fn put_len8(out: &mut Vec<u8>, n: usize) {
    assert!(n <= 0x7FFF, "UTF-8 pool lengths stop at 0x7FFF");
    if n > 0x7F {
        out.push((((n >> 8) & 0x7F) as u8) | 0x80);
    }
    out.push((n & 0xFF) as u8);
}

/// The chunks after the file header: (type, position, size).
pub(crate) fn chunks(bytes: &[u8]) -> Vec<(u16, usize, usize)> {
    let mut out = Vec::new();
    let mut pos = 8;
    while pos + 8 <= bytes.len() {
        let kind = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
        let size = u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().unwrap()) as usize;
        out.push((kind, pos, size));
        pos += size.max(8);
    }
    out
}

/// A small manifest with the usual parts, for truncation and mutation tests.
pub(crate) fn sample_manifest() -> TestEl {
    TestEl::new("manifest")
        .attr("package", s("com.example.app"))
        .android("versionCode", 0x0101_021b, TestVal::Int(42))
        .android("versionName", 0x0101_021c, s("1.2 \"beta\" <x>"))
        .child(
            TestEl::new("uses-sdk")
                .android("minSdkVersion", 0x0101_020c, TestVal::Int(24))
                .android("targetSdkVersion", 0x0101_0270, TestVal::Int(35)),
        )
        .child(TestEl::new("uses-permission").android(
            "name",
            0x0101_0003,
            s("android.permission.CAMERA"),
        ))
        .child(
            TestEl::new("application")
                .android("debuggable", 0x0101_000f, TestVal::Bool(true))
                .android("label", 0x0101_0001, TestVal::Ref(0x7f0c_0001))
                .child(
                    TestEl::new("activity")
                        .android("name", 0x0101_0003, s(".MainActivity"))
                        .android("exported", 0x0101_0010, TestVal::Bool(false))
                        .child(
                            TestEl::new("intent-filter").child(TestEl::new("action").android(
                                "name",
                                0x0101_0003,
                                s("android.intent.action.MAIN"),
                            )),
                        ),
                ),
        )
}
