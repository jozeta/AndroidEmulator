//! Android binary XML (`ResXMLTree` in AOSP `ResourceTypes.h`), as used by
//! `AndroidManifest.xml`: chunks read through `Reader`, the element tree built
//! with an explicit stack.

use crate::bytes::Reader;
use crate::strings::StringPool;
use crate::{ApkError, MAX_ATTRS, MAX_DEPTH, MAX_ELEMENTS};

// Chunk types (AOSP `ResourceTypes.h`).
const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_TYPE: u16 = 0x0003;
const RES_XML_START_NAMESPACE_TYPE: u16 = 0x0100;
const RES_XML_END_NAMESPACE_TYPE: u16 = 0x0101;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
const RES_XML_CDATA_TYPE: u16 = 0x0104;
const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;

// `Res_value` data types.
const TYPE_REFERENCE: u8 = 0x01;
const TYPE_STRING: u8 = 0x03;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_HEX: u8 = 0x11;
const TYPE_INT_BOOLEAN: u8 = 0x12;

/// "No string" in an index field.
const NONE: u32 = u32::MAX;
const CHUNK_HEADER: usize = 8;
/// `ResXMLTree_node`: chunk header, line number, comment.
const NODE_HEADER: usize = 16;
/// `ResXMLTree_attribute`: ns, name, raw value, `Res_value` (8).
const ATTR_SIZE: usize = 20;
/// Most namespace declarations open at once.
const MAX_NAMESPACES: usize = 64;

pub(crate) const ANDROID_NS: &str = "http://schemas.android.com/apk/res/android";

/// A binary XML element. Attribute names in the android namespace are
/// `android:<name>` (whatever prefix the file declares); a name the file left
/// empty stays empty and only `res_id` identifies the attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlElement {
    pub name: String,
    pub namespace: Option<String>,
    pub attrs: Vec<XmlAttr>,
    pub children: Vec<XmlElement>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlAttr {
    pub name: String,
    pub res_id: Option<u32>,
    pub value: AttrValue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttrValue {
    Str(String),
    Int(i64),
    Bool(bool),
    Ref(u32),
    Other { kind: u8, data: u32 },
}

/// Parser state while walking the chunks.
struct Doc {
    pool: Option<StringPool>,
    res_map: Vec<u32>,
    /// Open namespace declarations: (prefix, uri).
    namespaces: Vec<(String, String)>,
    /// Open elements, innermost last.
    stack: Vec<XmlElement>,
    root: Option<XmlElement>,
    elements: usize,
    /// Bytes of text copied into the tree so far, and the most allowed.
    text: usize,
    text_cap: usize,
}

/// Parses a binary XML document (`AndroidManifest.xml` and other compiled
/// XML resources) into its root element.
pub fn parse_axml(bytes: &[u8]) -> Result<XmlElement, ApkError> {
    let file = Reader::new(bytes, "binary XML header");
    let mut r = file;
    let kind = r.u16()?;
    let header = usize::from(r.u16()?);
    let size = r.u32()? as usize;
    if kind != RES_XML_TYPE || header < CHUNK_HEADER || size < header {
        return Err(file.err(0));
    }
    let doc_bytes = bytes.get(..size).ok_or(file.err(4))?;
    let mut doc = Doc {
        pool: None,
        res_map: Vec::new(),
        namespaces: Vec::new(),
        stack: Vec::new(),
        root: None,
        elements: 0,
        text: 0,
        // Every string copied into the tree comes from the file, but one
        // string can be referenced many times: bound the copies.
        text_cap: size.saturating_mul(4).saturating_add(1 << 20),
    };
    let mut pos = header;
    while pos < size {
        let chunks = Reader::new(doc_bytes, "XML chunk");
        let mut h = chunks.at(pos)?;
        let kind = h.u16()?;
        let header = usize::from(h.u16()?);
        let len = h.u32()? as usize;
        if header < CHUNK_HEADER || len < header || len > size - pos {
            return Err(chunks.err(pos));
        }
        let chunk = doc_bytes.get(pos..pos + len).ok_or(chunks.err(pos))?;
        doc.chunk(kind, header, chunk).map_err(|e| e.shifted(pos))?;
        pos += len;
    }
    if !doc.stack.is_empty() {
        return Err(ApkError::Malformed {
            part: "element (not closed)",
            offset: size as u64,
        });
    }
    doc.root.ok_or(ApkError::Malformed {
        part: "binary XML (no root element)",
        offset: size as u64,
    })
}

impl Doc {
    /// One chunk; `Malformed` offsets are positions in `chunk`.
    fn chunk(&mut self, kind: u16, header: usize, chunk: &[u8]) -> Result<(), ApkError> {
        match kind {
            RES_STRING_POOL_TYPE => {
                if self.pool.is_none() {
                    self.pool = Some(StringPool::parse(chunk)?);
                }
            }
            RES_XML_RESOURCE_MAP_TYPE => {
                if self.res_map.is_empty() {
                    let mut r = Reader::new(chunk, "resource map").at(header)?;
                    let count = r.remaining() / 4;
                    self.res_map.reserve_exact(count);
                    for _ in 0..count {
                        self.res_map.push(r.u32()?);
                    }
                }
            }
            RES_XML_START_NAMESPACE_TYPE
            | RES_XML_END_NAMESPACE_TYPE
            | RES_XML_START_ELEMENT_TYPE
            | RES_XML_END_ELEMENT_TYPE
            | RES_XML_CDATA_TYPE => {
                if header < NODE_HEADER {
                    return Err(ApkError::Malformed {
                        part: "XML node",
                        offset: 0,
                    });
                }
                match kind {
                    RES_XML_START_NAMESPACE_TYPE => self.start_namespace(header, chunk)?,
                    RES_XML_END_NAMESPACE_TYPE => {
                        self.namespaces.pop();
                    }
                    RES_XML_START_ELEMENT_TYPE => self.start_element(header, chunk)?,
                    RES_XML_END_ELEMENT_TYPE => self.end_element(header, chunk)?,
                    _ => {} // Text between elements isn't kept.
                }
            }
            _ => {} // Unknown chunks are skipped by their size.
        }
        Ok(())
    }

    fn pool(&self) -> Result<&StringPool, ApkError> {
        self.pool.as_ref().ok_or(ApkError::Malformed {
            part: "string pool (missing)",
            offset: 0,
        })
    }

    /// The string at `index`, copied into the tree within the text budget.
    fn text(&mut self, index: u32, part: &'static str, at: usize) -> Result<String, ApkError> {
        let s = self
            .pool()?
            .get(index)
            .ok_or(ApkError::Malformed {
                part,
                offset: at as u64,
            })?
            .to_string();
        self.text = self.text.saturating_add(s.len());
        if self.text > self.text_cap {
            return Err(ApkError::TooLarge("XML text"));
        }
        Ok(s)
    }

    fn start_namespace(&mut self, header: usize, chunk: &[u8]) -> Result<(), ApkError> {
        let mut r = Reader::new(chunk, "namespace").at(header)?;
        let prefix = r.u32()?;
        let uri = r.u32()?;
        if self.namespaces.len() >= MAX_NAMESPACES {
            return Err(ApkError::TooLarge("namespaces"));
        }
        let pool = self.pool()?;
        let prefix = pool.get(prefix).unwrap_or_default().to_string();
        let uri = pool.get(uri).unwrap_or_default().to_string();
        self.namespaces.push((prefix, uri));
        Ok(())
    }

    fn start_element(&mut self, header: usize, chunk: &[u8]) -> Result<(), ApkError> {
        self.elements += 1;
        if self.elements > MAX_ELEMENTS {
            return Err(ApkError::TooLarge("elements"));
        }
        if self.stack.len() >= MAX_DEPTH {
            return Err(ApkError::TooLarge("depth"));
        }
        if self.root.is_some() {
            return Err(ApkError::Malformed {
                part: "element (second root)",
                offset: 0,
            });
        }
        let ext = Reader::new(chunk, "element").at(header)?;
        let mut r = ext;
        let ns = r.u32()?;
        let name = r.u32()?;
        let attr_start = usize::from(r.u16()?);
        let attr_size = usize::from(r.u16()?);
        let attr_count = usize::from(r.u16()?);
        if attr_count > MAX_ATTRS {
            return Err(ApkError::TooLarge("attributes"));
        }
        let first = header + attr_start;
        if attr_count > 0
            && (attr_size < ATTR_SIZE || first.saturating_add(attr_count * attr_size) > chunk.len())
        {
            return Err(ext.err(header));
        }
        let name = self.text(name, "element name", header + 4)?;
        let namespace = match ns {
            NONE => None,
            i => Some(self.text(i, "element namespace", header)?),
        };
        let mut attrs = Vec::with_capacity(attr_count);
        for i in 0..attr_count {
            let at = first + i * attr_size;
            attrs.push(self.attribute(chunk, at)?);
        }
        self.stack.push(XmlElement {
            name,
            namespace,
            attrs,
            children: Vec::new(),
        });
        Ok(())
    }

    fn attribute(&mut self, chunk: &[u8], at: usize) -> Result<XmlAttr, ApkError> {
        let mut r = Reader::new(chunk, "attribute").at(at)?;
        let ns = r.u32()?;
        let name_index = r.u32()?;
        let raw = r.u32()?;
        let _value_size = r.u16()?;
        let _res0 = r.u8()?;
        let kind = r.u8()?;
        let data = r.u32()?;
        let local = self.text(name_index, "attribute name", at + 4)?;
        let res_id = self
            .res_map
            .get(name_index as usize)
            .copied()
            .filter(|id| *id != 0);
        let name = if local.is_empty() || ns == NONE {
            local
        } else {
            let uri = self.pool()?.get(ns).unwrap_or_default();
            let prefix = if uri == ANDROID_NS {
                Some("android")
            } else {
                self.namespaces
                    .iter()
                    .rev()
                    .find(|(_, u)| u == uri)
                    .map(|(p, _)| p.as_str())
                    .filter(|p| !p.is_empty())
            };
            match prefix {
                Some(p) => format!("{p}:{local}"),
                None => local,
            }
        };
        let value = match kind {
            TYPE_STRING => {
                // The typed value's index, or the raw one if that is the only
                // valid index (some packers leave one of them stale).
                let pool = self.pool()?;
                let index = if pool.get(data).is_some() { data } else { raw };
                AttrValue::Str(self.text(index, "attribute value", at + 8)?)
            }
            TYPE_REFERENCE => AttrValue::Ref(data),
            TYPE_INT_DEC => AttrValue::Int(i64::from(data as i32)),
            TYPE_INT_HEX => AttrValue::Int(i64::from(data)),
            TYPE_INT_BOOLEAN => AttrValue::Bool(data != 0),
            kind => AttrValue::Other { kind, data },
        };
        Ok(XmlAttr {
            name,
            res_id,
            value,
        })
    }

    fn end_element(&mut self, header: usize, chunk: &[u8]) -> Result<(), ApkError> {
        let mut r = Reader::new(chunk, "end tag").at(header)?;
        let ns = r.u32()?;
        let name = r.u32()?;
        let mismatch = ApkError::Malformed {
            part: "end tag",
            offset: header as u64,
        };
        let el = self.stack.pop().ok_or(mismatch.clone())?;
        let pool = self.pool()?;
        let ns = match ns {
            NONE => None,
            i => pool.get(i),
        };
        if pool.get(name) != Some(el.name.as_str()) || ns != el.namespace.as_deref() {
            return Err(mismatch);
        }
        match self.stack.last_mut() {
            Some(parent) => parent.children.push(el),
            None => self.root = Some(el),
        }
        Ok(())
    }
}

/// Renders the tree as indented XML text, at most `cap` bytes; `true` when it
/// was cut. Values are escaped; references show as `@0x…`. Walks the tree
/// with an explicit stack.
pub fn render_xml(root: &XmlElement, cap: usize) -> (String, bool) {
    let mut out = Out {
        text: String::new(),
        cap,
        cut: false,
    };
    let android = uses_android(root);
    out.open(root, 0, android);
    let mut stack: Vec<(&XmlElement, usize)> = vec![(root, 0)];
    while !out.cut {
        let depth = stack.len();
        let Some(top) = stack.last_mut() else {
            break;
        };
        let el = top.0;
        let next = top.1;
        top.1 += 1;
        if let Some(child) = el.children.get(next) {
            out.open(child, depth, false);
            if !child.children.is_empty() {
                stack.push((child, 0));
            }
        } else {
            if !el.children.is_empty() {
                out.push(&"  ".repeat(depth - 1));
                out.push(&format!("</{}>\n", el.name));
            }
            stack.pop();
        }
    }
    (out.text, out.cut)
}

fn uses_android(root: &XmlElement) -> bool {
    let mut stack = vec![root];
    while let Some(el) = stack.pop() {
        if el.attrs.iter().any(|a| a.name.starts_with("android:")) {
            return true;
        }
        stack.extend(el.children.iter());
    }
    false
}

struct Out {
    text: String,
    cap: usize,
    cut: bool,
}

impl Out {
    fn push(&mut self, s: &str) {
        if self.cut {
            return;
        }
        let room = self.cap.saturating_sub(self.text.len());
        if s.len() <= room {
            self.text.push_str(s);
            return;
        }
        let mut end = room;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        self.text.push_str(s.get(..end).unwrap_or_default());
        self.cut = true;
    }

    fn open(&mut self, el: &XmlElement, depth: usize, xmlns: bool) {
        let mut line = "  ".repeat(depth);
        line.push('<');
        line.push_str(&el.name);
        if xmlns {
            line.push_str(&format!(" xmlns:android=\"{ANDROID_NS}\""));
        }
        for a in &el.attrs {
            line.push(' ');
            match (a.name.is_empty(), a.res_id) {
                (true, Some(id)) => line.push_str(&format!("attr_0x{id:08x}")),
                (true, None) => line.push_str("attr"),
                (false, _) => line.push_str(&a.name),
            }
            line.push_str("=\"");
            match &a.value {
                AttrValue::Str(s) => escape(&mut line, s),
                AttrValue::Int(v) => line.push_str(&v.to_string()),
                AttrValue::Bool(b) => line.push_str(if *b { "true" } else { "false" }),
                AttrValue::Ref(r) => line.push_str(&format!("@0x{r:08x}")),
                AttrValue::Other { kind, data } => {
                    line.push_str(&format!("(type 0x{kind:02x}) 0x{data:08x}"))
                }
            }
            line.push('"');
        }
        line.push_str(if el.children.is_empty() {
            " />\n"
        } else {
            ">\n"
        });
        self.push(&line);
    }
}

fn escape(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c if c.is_control() => out.push_str(&format!("&#x{:x};", u32::from(c))),
            c => out.push(c),
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::testxml::{Opts, TestEl, TestVal, axml, axml_with, chunks, s, sample_manifest};
    use crate::{MAX_DEPTH, MAX_ELEMENTS};
    use std::time::{Duration, Instant};

    fn find<'a>(el: &'a XmlElement, name: &str) -> &'a XmlElement {
        el.children.iter().find(|c| c.name == name).unwrap()
    }

    fn value<'a>(el: &'a XmlElement, name: &str) -> &'a AttrValue {
        &el.attrs.iter().find(|a| a.name == name).unwrap().value
    }

    #[test]
    fn utf8_and_utf16_pools_parse() {
        for utf8 in [true, false] {
            let bytes = axml_with(
                &sample_manifest(),
                Opts {
                    utf8,
                    ..Opts::default()
                },
            );
            let root = parse_axml(&bytes).unwrap();
            assert_eq!(root.name, "manifest");
            assert_eq!(
                value(&root, "package"),
                &AttrValue::Str("com.example.app".into())
            );
        }
    }

    #[test]
    fn parses_nested_elements_and_typed_attrs() {
        let root = parse_axml(&axml(&sample_manifest())).unwrap();
        assert_eq!(root.namespace, None);
        assert_eq!(root.children.len(), 3);
        assert_eq!(value(&root, "android:versionCode"), &AttrValue::Int(42));
        let code = root
            .attrs
            .iter()
            .find(|a| a.name == "android:versionCode")
            .unwrap();
        assert_eq!(code.res_id, Some(0x0101_021b));
        let package = root.attrs.iter().find(|a| a.name == "package").unwrap();
        assert_eq!(package.res_id, None);
        let app = find(&root, "application");
        assert_eq!(value(app, "android:debuggable"), &AttrValue::Bool(true));
        assert_eq!(value(app, "android:label"), &AttrValue::Ref(0x7f0c_0001));
        let action = find(find(find(app, "activity"), "intent-filter"), "action");
        assert_eq!(
            value(action, "android:name"),
            &AttrValue::Str("android.intent.action.MAIN".into())
        );

        let other = TestEl::new("x")
            .attr("neg", TestVal::Int(-5))
            .attr("hex", TestVal::Hex(0xFFFF_FFFF))
            .attr("no", TestVal::Bool(false))
            .attr(
                "dim",
                TestVal::Raw {
                    kind: 0x05,
                    data: 0x1001,
                },
            );
        let x = parse_axml(&axml(&other)).unwrap();
        assert_eq!(value(&x, "neg"), &AttrValue::Int(-5));
        assert_eq!(value(&x, "hex"), &AttrValue::Int(0xFFFF_FFFF));
        assert_eq!(value(&x, "no"), &AttrValue::Bool(false));
        assert_eq!(
            value(&x, "dim"),
            &AttrValue::Other {
                kind: 0x05,
                data: 0x1001
            }
        );
        let ns = TestEl {
            ns: Some("urn:x".into()),
            ..TestEl::new("y")
        };
        assert_eq!(
            parse_axml(&axml(&ns)).unwrap().namespace.as_deref(),
            Some("urn:x")
        );
    }

    #[test]
    fn attributes_identified_by_resource_id_when_names_are_empty() {
        let bytes = axml_with(
            &sample_manifest(),
            Opts {
                empty_names: true,
                ..Opts::default()
            },
        );
        let root = parse_axml(&bytes).unwrap();
        let code = root
            .attrs
            .iter()
            .find(|a| a.res_id == Some(0x0101_021b))
            .unwrap();
        assert_eq!(code.name, "");
        assert_eq!(code.value, AttrValue::Int(42));
        let perm = find(&root, "uses-permission");
        assert_eq!(perm.attrs.len(), 1);
        assert_eq!(perm.attrs[0].res_id, Some(0x0101_0003));
        let (text, _) = render_xml(&root, 1 << 20);
        assert!(text.contains("attr_0x0101021b=\"42\""), "{text}");
    }

    #[test]
    fn string_offset_past_end_is_malformed() {
        let mut bytes = axml(&sample_manifest());
        // The first string offset of the pool chunk at byte 8.
        bytes[8 + 28..8 + 32].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
        let err = parse_axml(&bytes).unwrap_err();
        assert!(
            matches!(
                err,
                ApkError::Malformed {
                    part: "string pool",
                    ..
                }
            ),
            "{err:?}"
        );
        assert!(err.to_string().starts_with("damaged string pool at byte "));
    }

    #[test]
    fn huge_counts_are_refused_before_allocating() {
        let mut bytes = axml(&sample_manifest());
        bytes[8 + 8..8 + 12].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        assert_eq!(
            parse_axml(&bytes).unwrap_err(),
            ApkError::TooLarge("strings")
        );

        // An element claiming 65 535 attributes is refused by the cap.
        let mut bytes = axml(&TestEl::new("a").attr("x", s("y")));
        let (_, pos, _) = chunks(&bytes).into_iter().find(|c| c.0 == 0x0102).unwrap();
        // ext starts at pos + 16: ns, name, attrStart, attrSize, attrCount.
        bytes[pos + 28..pos + 30].copy_from_slice(&0xFFFFu16.to_le_bytes());
        assert_eq!(
            parse_axml(&bytes).unwrap_err(),
            ApkError::TooLarge("attributes")
        );
        // Under the cap but past the chunk's end: malformed.
        bytes[pos + 28..pos + 30].copy_from_slice(&200u16.to_le_bytes());
        assert!(matches!(
            parse_axml(&bytes),
            Err(ApkError::Malformed { .. })
        ));
    }

    #[test]
    fn element_count_is_capped() {
        let mut root = TestEl::new("r");
        root.children = vec![TestEl::new("c"); MAX_ELEMENTS];
        assert_eq!(
            parse_axml(&axml(&root)).unwrap_err(),
            ApkError::TooLarge("elements")
        );
    }

    fn nested(depth: usize) -> TestEl {
        let mut el = TestEl::new("e");
        for _ in 1..depth {
            el = TestEl::new("e").child(el);
        }
        el
    }

    #[test]
    fn depth_over_64_is_refused() {
        assert!(parse_axml(&axml(&nested(MAX_DEPTH))).is_ok());
        assert_eq!(
            parse_axml(&axml(&nested(MAX_DEPTH + 1))).unwrap_err(),
            ApkError::TooLarge("depth")
        );
    }

    #[test]
    fn unknown_chunks_are_skipped() {
        let bytes = axml(&sample_manifest());
        let want = parse_axml(&bytes).unwrap();
        let pool_end = 8 + chunks(&bytes)[0].2;
        let mut unknown = Vec::new();
        unknown.extend_from_slice(&0x0777u16.to_le_bytes());
        unknown.extend_from_slice(&8u16.to_le_bytes());
        unknown.extend_from_slice(&20u32.to_le_bytes());
        unknown.extend_from_slice(&[0xAB; 12]);
        let mut patched = bytes[..pool_end].to_vec();
        patched.extend(&unknown);
        patched.extend(&bytes[pool_end..]);
        let len = patched.len() as u32;
        patched[4..8].copy_from_slice(&len.to_le_bytes());
        assert_eq!(parse_axml(&patched).unwrap(), want);
    }

    #[test]
    fn chunk_size_smaller_than_header_is_malformed() {
        let mut bytes = axml(&sample_manifest());
        bytes[8 + 4..8 + 8].copy_from_slice(&8u32.to_le_bytes());
        assert!(matches!(
            parse_axml(&bytes),
            Err(ApkError::Malformed { .. })
        ));
        let mut bytes = axml(&sample_manifest());
        // A header size under 8 on the file header.
        bytes[2..4].copy_from_slice(&4u16.to_le_bytes());
        assert!(matches!(
            parse_axml(&bytes),
            Err(ApkError::Malformed { .. })
        ));
    }

    #[test]
    fn end_tag_mismatch_is_malformed() {
        let tree = TestEl::new("a").child(TestEl::new("b"));
        let mut bytes = axml(&tree);
        let ends: Vec<_> = chunks(&bytes)
            .into_iter()
            .filter(|c| c.0 == 0x0103)
            .collect();
        let (_, inner, _) = ends[0];
        let (_, outer, _) = ends[1];
        // Close "b" with "a"'s name.
        let a_name: [u8; 4] = bytes[outer + 20..outer + 24].try_into().unwrap();
        bytes[inner + 20..inner + 24].copy_from_slice(&a_name);
        assert!(matches!(
            parse_axml(&bytes),
            Err(ApkError::Malformed {
                part: "end tag",
                ..
            })
        ));
        // No end tags at all: the document is unfinished.
        let mut bytes = axml(&tree);
        let cut = ends[0].1;
        bytes.truncate(cut);
        let len = bytes.len() as u32;
        bytes[4..8].copy_from_slice(&len.to_le_bytes());
        assert!(matches!(
            parse_axml(&bytes),
            Err(ApkError::Malformed { .. })
        ));
    }

    #[test]
    fn render_escapes_and_prefixes_android_attrs() {
        let root = parse_axml(&axml(&sample_manifest())).unwrap();
        let (text, cut) = render_xml(&root, 1 << 20);
        assert!(!cut);
        assert!(text.starts_with(
            "<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" package=\"com.example.app\""
        ), "{text}");
        assert!(text.contains("android:versionCode=\"42\""), "{text}");
        assert!(
            text.contains("android:versionName=\"1.2 &quot;beta&quot; &lt;x&gt;\""),
            "{text}"
        );
        assert!(text.contains("android:label=\"@0x7f0c0001\""), "{text}");
        assert!(text.contains("android:debuggable=\"true\""), "{text}");
        assert!(text.contains("\n  <uses-sdk "), "{text}");
        assert!(
            text.contains("\n        <action android:name=\"android.intent.action.MAIN\" />"),
            "{text}"
        );
        assert!(text.trim_end().ends_with("</manifest>"), "{text}");

        let odd = TestEl::new("x").attr("t", s("a&b\n\u{1}"));
        let (text, _) = render_xml(&parse_axml(&axml(&odd)).unwrap(), 1000);
        assert_eq!(text, "<x t=\"a&amp;b&#xa;&#x1;\" />\n");
    }

    #[test]
    fn render_cuts_at_cap() {
        let mut root = TestEl::new("r");
        root.children = vec![TestEl::new("child").attr("v", s("åäö")); 500];
        let root = parse_axml(&axml(&root)).unwrap();
        let (full, cut) = render_xml(&root, usize::MAX);
        assert!(!cut);
        for cap in [0, 1, 100, 101, 102, 103, 5000] {
            let (text, cut) = render_xml(&root, cap);
            assert!(cut, "cap {cap}");
            assert!(text.len() <= cap, "cap {cap}: {}", text.len());
            assert!(full.starts_with(&text));
        }
        let (text, cut) = render_xml(&root, full.len());
        assert!(!cut);
        assert_eq!(text, full);
    }

    #[test]
    fn truncated_at_every_offset_never_panics() {
        let start = Instant::now();
        for utf8 in [true, false] {
            let bytes = axml_with(
                &sample_manifest(),
                Opts {
                    utf8,
                    ..Opts::default()
                },
            );
            for len in 0..bytes.len() {
                assert!(parse_axml(&bytes[..len]).is_err(), "len {len}");
                // Also with the header's size fixed up to the cut length.
                let mut cut = bytes[..len].to_vec();
                if cut.len() >= 8 {
                    let l = cut.len() as u32;
                    cut[4..8].copy_from_slice(&l.to_le_bytes());
                }
                let _ = parse_axml(&cut);
            }
        }
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    /// xorshift64, so the inputs are the same on every run.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    #[test]
    fn random_bytes_never_panic() {
        let start = Instant::now();
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let valid = axml(&sample_manifest());
        let valid8 = axml_with(
            &sample_manifest(),
            Opts {
                utf8: true,
                empty_names: true,
                ..Opts::default()
            },
        );
        for i in 0..20_000 {
            let input: Vec<u8> = match i % 4 {
                // Pure noise.
                0 => (0..rng.below(4097)).map(|_| rng.next() as u8).collect(),
                // Noise behind a valid file header.
                1 => {
                    let n = rng.below(4089);
                    let mut v = vec![0x03, 0x00, 0x08, 0x00];
                    v.extend_from_slice(&((n + 8) as u32).to_le_bytes());
                    v.extend((0..n).map(|_| rng.next() as u8));
                    v
                }
                // A valid file with some bytes changed.
                _ => {
                    let mut v = if i % 4 == 2 {
                        valid.clone()
                    } else {
                        valid8.clone()
                    };
                    for _ in 0..1 + rng.below(8) {
                        let at = rng.below(v.len());
                        v[at] = match rng.below(4) {
                            0 => 0xFF,
                            1 => 0x00,
                            2 => 0x80,
                            _ => rng.next() as u8,
                        };
                    }
                    if rng.below(4) == 0 {
                        v.truncate(rng.below(v.len() + 1));
                    }
                    v
                }
            };
            if let Ok(root) = parse_axml(&input) {
                let _ = render_xml(&root, 4096);
            }
        }
        assert!(start.elapsed() < Duration::from_secs(10));
    }
}
