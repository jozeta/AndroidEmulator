//! Android binary XML (`ResXMLTree` in AOSP `ResourceTypes.h`), as used by
//! `AndroidManifest.xml`: chunks read through `Reader`, the element tree built
//! with an explicit stack.

use std::collections::HashMap;
use std::sync::Arc;

use crate::bytes::Reader;
use crate::strings::StringPool;
use crate::{ApkError, MAX_ATTRS, MAX_DEPTH, MAX_ELEMENT_TEXT, MAX_ELEMENTS};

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
    /// Text (CDATA) directly inside this element, joined, without leading
    /// characters up to U+0020, at most `MAX_ELEMENT_TEXT` bytes. Empty when
    /// there is none.
    pub text: String,
}

/// A binary XML attribute.
///
/// `name` is for display: the local name, prefixed with `android:` in the
/// android namespace, with the declared prefix in another namespace, or with
/// `?:` when the namespace has no usable prefix (none declared, empty, or
/// not a plain name). A prefix never contains ':', so `local` splits it off
/// exactly. Lookups that Android does by namespace and name (`XmlBlock`'s
/// `getAttributeValue(ns, name)`) compare `namespace` and `local()`, never
/// the display prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlAttr {
    pub name: String,
    /// The namespace URI (`None` without one, or when its index names no
    /// string, as `ResXMLParser::getAttributeNamespace` gives null then).
    /// Shared between the attributes that name the same pool string, so a
    /// long URI on many attributes is copied (and charged) once.
    pub namespace: Option<Arc<str>>,
    pub res_id: Option<u32>,
    /// The raw string (`rawValue`), which `XmlBlock.getAttributeValue`
    /// prefers over the typed value. `None` when the file has none or its
    /// index names no string.
    pub raw: Option<String>,
    pub value: AttrValue,
}

impl XmlAttr {
    /// The name without its display prefix.
    pub fn local(&self) -> &str {
        match self.namespace {
            Some(_) => self
                .name
                .split_once(':')
                .map_or(self.name.as_str(), |(_, l)| l),
            None => &self.name,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AttrValue {
    Str(String),
    Int(i64),
    Bool(bool),
    Ref(u32),
    Other { kind: u8, data: u32 },
}

/// Node chunk types (`RES_XML_FIRST_CHUNK_TYPE` ..= `RES_XML_LAST_CHUNK_TYPE`).
const RES_XML_FIRST_CHUNK_TYPE: u16 = 0x0100;
const RES_XML_LAST_CHUNK_TYPE: u16 = 0x017F;
/// Smallest extension after a node header, per node type (AOSP `nextNode`).
const NAMESPACE_EXT: usize = 8;
const ATTR_EXT: usize = 20;
const END_ELEMENT_EXT: usize = 8;
const CDATA_EXT: usize = 12;

/// An open element's string indexes, for a cheap end-tag check.
#[derive(Clone, Copy)]
struct Open {
    ns: u32,
    name: u32,
}

/// Parser state while walking the node chunks.
struct Doc {
    pool: StringPool,
    res_map: Vec<u32>,
    /// Open namespace declarations as string indexes: (prefix, uri). Kept as
    /// indexes so an attribute's namespace is found with integer compares.
    namespaces: Vec<(u32, u32)>,
    /// Attribute namespace URIs copied so far, by pool index.
    ns_uris: HashMap<u32, Arc<str>>,
    /// Open elements, innermost last, and their indexes.
    stack: Vec<XmlElement>,
    open: Vec<Open>,
    root: Option<XmlElement>,
    elements: usize,
    /// Bytes of text copied into the tree so far, and the most allowed.
    text: usize,
    text_cap: usize,
}

/// Parses a binary XML document (`AndroidManifest.xml` and other compiled
/// XML resources) into its root element.
///
/// Chunks are read the way AOSP does (`ResXMLTree::setTo` and
/// `ResXMLParser::nextNode` in `libs/androidfw/ResourceTypes.cpp`), so the
/// tree shown is the one the device reads:
/// - Before the first node chunk (types 0x0100..=0x017F), each string pool
///   and resource map replaces the one before it; other chunks are skipped.
/// - From the first node on, string pools and resource maps are no longer
///   read. Every chunk must then have a node header (16 bytes); one with a
///   smaller header ends the document as bad (`BAD_DOCUMENT`), and chunks of
///   other types are skipped.
/// - Every chunk's header size and size are multiples of 4 (`validate_chunk`).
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
    let chunks = Reader::new(doc_bytes, "XML chunk");
    let mut pool_chunk: Option<(usize, &[u8])> = None;
    let mut map_chunk: Option<(usize, usize, &[u8])> = None;
    let mut doc: Option<Doc> = None;
    let mut pos = header;
    while pos < size {
        let mut h = chunks.at(pos)?;
        let kind = h.u16()?;
        let header = usize::from(h.u16()?);
        let len = h.u32()? as usize;
        let min_header = if doc.is_some() {
            NODE_HEADER
        } else {
            CHUNK_HEADER
        };
        if header < min_header || len < header || (header | len) & 3 != 0 || len > size - pos {
            return Err(chunks.err(pos));
        }
        let chunk = doc_bytes.get(pos..pos + len).ok_or(chunks.err(pos))?;
        if doc.is_none() {
            match kind {
                RES_STRING_POOL_TYPE => pool_chunk = Some((pos, chunk)),
                RES_XML_RESOURCE_MAP_TYPE => map_chunk = Some((pos, header, chunk)),
                RES_XML_FIRST_CHUNK_TYPE..=RES_XML_LAST_CHUNK_TYPE => {
                    if header < NODE_HEADER {
                        return Err(chunks.err(pos));
                    }
                    doc = Some(Doc::new(pool_chunk, map_chunk, pos, size)?);
                }
                _ => {} // Unknown chunks are skipped by their size.
            }
        }
        if let Some(doc) = doc.as_mut() {
            doc.node(kind, header, chunk).map_err(|e| e.shifted(pos))?;
        }
        pos += len;
    }
    let doc = doc.ok_or(ApkError::Malformed {
        part: "binary XML (no root element)",
        offset: size as u64,
    })?;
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
    /// Reads the last string pool and resource map seen before the first node
    /// at `first_node`.
    fn new(
        pool: Option<(usize, &[u8])>,
        map: Option<(usize, usize, &[u8])>,
        first_node: usize,
        size: usize,
    ) -> Result<Doc, ApkError> {
        let (at, chunk) = pool.ok_or(ApkError::Malformed {
            part: "string pool (missing)",
            offset: first_node as u64,
        })?;
        let pool = StringPool::parse(chunk).map_err(|e| e.shifted(at))?;
        let mut res_map = Vec::new();
        if let Some((at, header, chunk)) = map {
            let mut r = Reader::new(chunk, "resource map")
                .at(header)
                .map_err(|e| e.shifted(at))?;
            let count = r.remaining() / 4;
            res_map.reserve_exact(count);
            for _ in 0..count {
                res_map.push(r.u32().map_err(|e| e.shifted(at))?);
            }
        }
        Ok(Doc {
            pool,
            res_map,
            namespaces: Vec::new(),
            ns_uris: HashMap::new(),
            stack: Vec::new(),
            open: Vec::new(),
            root: None,
            elements: 0,
            text: 0,
            // Every string copied into the tree comes from the file, but one
            // string can be referenced many times: bound the copies.
            text_cap: size.saturating_mul(8).saturating_add(1 << 20),
        })
    }

    /// One chunk at or after the first node; `Malformed` offsets are
    /// positions in `chunk`. Each kind of node costs at most a fixed number
    /// of integer compares plus the text it copies, which is budgeted.
    fn node(&mut self, kind: u16, header: usize, chunk: &[u8]) -> Result<(), ApkError> {
        let min_ext = match kind {
            RES_XML_START_NAMESPACE_TYPE | RES_XML_END_NAMESPACE_TYPE => NAMESPACE_EXT,
            RES_XML_START_ELEMENT_TYPE => ATTR_EXT,
            RES_XML_END_ELEMENT_TYPE => END_ELEMENT_EXT,
            RES_XML_CDATA_TYPE => CDATA_EXT,
            _ => return Ok(()), // Skipped, as AOSP's `nextNode` does.
        };
        if chunk.len() - header < min_ext {
            return Err(ApkError::Malformed {
                part: "XML node",
                offset: 0,
            });
        }
        match kind {
            RES_XML_START_NAMESPACE_TYPE => self.start_namespace(header, chunk),
            RES_XML_END_NAMESPACE_TYPE => {
                self.namespaces.pop();
                Ok(())
            }
            RES_XML_START_ELEMENT_TYPE => self.start_element(header, chunk),
            RES_XML_END_ELEMENT_TYPE => self.end_element(header, chunk),
            _ => self.cdata(header, chunk),
        }
    }

    /// Text (`ResXMLTree_cdataExt`): the string its `data` index names
    /// (AOSP `ResXMLParser::getText`), joined onto the open element without
    /// its leading spaces and controls, cut at `MAX_ELEMENT_TEXT` bytes. Text outside any element, or an index
    /// outside the pool (no text on the device either), is skipped.
    fn cdata(&mut self, header: usize, chunk: &[u8]) -> Result<(), ApkError> {
        let index = Reader::new(chunk, "text").at(header)?.u32()?;
        let Some(text) = self.pool.get(index) else {
            return Ok(());
        };
        let Some(el) = self.stack.last_mut() else {
            return Ok(());
        };
        // Leading characters Java's String.trim() drops (U+0000..=U+0020)
        // aren't kept, so padding can't push the content past the cap.
        let text = if el.text.is_empty() {
            text.trim_start_matches(|c: char| c <= ' ')
        } else {
            text
        };
        let room = MAX_ELEMENT_TEXT.saturating_sub(el.text.len());
        let mut end = text.len().min(room);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        let part = text.get(..end).unwrap_or_default();
        let n = part.len();
        el.text.push_str(part);
        self.charge(n)
    }

    /// Charges `len` bytes of copied text to the budget.
    fn charge(&mut self, len: usize) -> Result<(), ApkError> {
        self.text = self.text.saturating_add(len);
        if self.text > self.text_cap {
            return Err(ApkError::TooLarge("XML text"));
        }
        Ok(())
    }

    /// The string at `index`, copied into the tree within the text budget.
    fn text(&mut self, index: u32, part: &'static str, at: usize) -> Result<String, ApkError> {
        let s = self.pool.get(index).ok_or(ApkError::Malformed {
            part,
            offset: at as u64,
        })?;
        let len = s.len();
        let s = s.to_string();
        self.charge(len)?;
        Ok(s)
    }

    fn start_namespace(&mut self, header: usize, chunk: &[u8]) -> Result<(), ApkError> {
        let mut r = Reader::new(chunk, "namespace").at(header)?;
        let prefix = r.u32()?;
        let uri = r.u32()?;
        if self.namespaces.len() >= MAX_NAMESPACES {
            return Err(ApkError::TooLarge("namespaces"));
        }
        // Indexes only: nothing is copied here.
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
        let name_index = r.u32()?;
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
        let name = self.text(name_index, "element name", header + 4)?;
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
            text: String::new(),
        });
        self.open.push(Open {
            ns,
            name: name_index,
        });
        Ok(())
    }

    fn attribute(&mut self, chunk: &[u8], at: usize) -> Result<XmlAttr, ApkError> {
        let mut r = Reader::new(chunk, "attribute").at(at)?;
        let ns = r.u32()?;
        let name_index = r.u32()?;
        let raw_index = r.u32()?;
        let _value_size = r.u16()?;
        let _res0 = r.u8()?;
        let kind = r.u8()?;
        let data = r.u32()?;
        let res_id = self
            .res_map
            .get(name_index as usize)
            .copied()
            .filter(|id| *id != 0);
        // Android finds attributes by the resource map, so a name index
        // outside the pool is only fatal when no resource id stands in.
        let local = if self.pool.get(name_index).is_none() && res_id.is_some() {
            String::new()
        } else {
            self.text(name_index, "attribute name", at + 4)?
        };
        let namespace = match ns {
            NONE => None,
            i if self.pool.get(i).is_some() => Some(match self.ns_uris.get(&i) {
                Some(uri) => Arc::clone(uri),
                None => {
                    let uri: Arc<str> = self.text(i, "attribute namespace", at)?.into();
                    self.ns_uris.insert(i, Arc::clone(&uri));
                    uri
                }
            }),
            _ => None,
        };
        let name = if local.is_empty() || namespace.is_none() {
            local
        } else if namespace.as_deref() == Some(ANDROID_NS) {
            self.charge("android:".len())?;
            format!("android:{local}")
        } else {
            // The innermost declaration of this very uri index: at most
            // MAX_NAMESPACES integer compares.
            let prefix = self
                .namespaces
                .iter()
                .rev()
                .find(|(_, uri)| *uri == ns)
                .map(|(prefix, _)| *prefix);
            match prefix
                .and_then(|p| self.pool.get(p))
                .filter(|p| !p.is_empty() && p.chars().all(|c| c != ':' && is_name_char(c)))
            {
                Some(p) => {
                    let named = format!("{p}:{local}");
                    self.charge(p.len() + 1)?;
                    named
                }
                None => {
                    self.charge(2)?;
                    format!("?:{local}")
                }
            }
        };
        let raw = match raw_index {
            NONE => None,
            i if self.pool.get(i).is_some() => Some(self.text(i, "attribute raw value", at + 8)?),
            _ => None,
        };
        let value = match kind {
            // The typed value's index only, as Android reads it; an invalid
            // one is shown as such, never replaced by the raw string.
            TYPE_STRING => match self.pool.get(data) {
                Some(_) => AttrValue::Str(self.text(data, "attribute value", at + 16)?),
                None => AttrValue::Other { kind, data },
            },
            TYPE_REFERENCE => AttrValue::Ref(data),
            TYPE_INT_DEC => AttrValue::Int(i64::from(data as i32)),
            TYPE_INT_HEX => AttrValue::Int(i64::from(data)),
            // aapt writes false as 0 and true as 0xffffffff; any other data
            // stays as it is, since getInt returns the data itself.
            TYPE_INT_BOOLEAN if data == 0 || data == u32::MAX => AttrValue::Bool(data != 0),
            kind => AttrValue::Other { kind, data },
        };
        Ok(XmlAttr {
            name,
            namespace,
            res_id,
            raw,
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
        let (Some(el), Some(open)) = (self.stack.pop(), self.open.pop()) else {
            return Err(mismatch);
        };
        // Same indexes, or (rarely) other indexes holding the same strings.
        let same = (open.ns == ns && open.name == name)
            || (self.pool.get(name) == Some(el.name.as_str())
                && (match ns {
                    NONE => None,
                    i => self.pool.get(i),
                }) == el.namespace.as_deref());
        if !same {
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
/// was cut. The text is safe to read on its own: names keep only characters
/// valid in XML names (others become U+FFFD), values are escaped, control
/// characters become `&#x…;`, and bidi and other invisible characters become
/// visible `\u{…}` escapes. References show as `@0x…`. Walks the tree with an
/// explicit stack.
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
                out.push("</");
                out.name(&el.name);
                out.push(">\n");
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

    /// An element or attribute name: characters not valid in an XML name, and
    /// invisible ones, become U+FFFD, so a name can't add attributes, tags
    /// or lines. Pushed in pieces, so a huge name stops at the cap.
    fn name(&mut self, name: &str) {
        if name.is_empty() {
            self.push("\u{FFFD}");
        }
        let mut piece = String::new();
        for c in name.chars() {
            if self.cut {
                return;
            }
            piece.push(if is_name_char(c) && !is_invisible(c) {
                c
            } else {
                '\u{FFFD}'
            });
            if piece.len() >= 256 {
                self.push(&piece);
                piece.clear();
            }
        }
        self.push(&piece);
    }

    /// An attribute value, escaped, pushed in pieces.
    fn value(&mut self, s: &str) {
        let mut piece = String::new();
        for c in s.chars() {
            if self.cut {
                return;
            }
            escape(&mut piece, c);
            if piece.len() >= 256 {
                self.push(&piece);
                piece.clear();
            }
        }
        self.push(&piece);
    }

    /// One start tag, attribute by attribute, stopping once cut.
    fn open(&mut self, el: &XmlElement, depth: usize, xmlns: bool) {
        self.push(&"  ".repeat(depth));
        self.push("<");
        self.name(&el.name);
        if xmlns {
            self.push(&format!(" xmlns:android=\"{ANDROID_NS}\""));
        }
        for a in &el.attrs {
            if self.cut {
                return;
            }
            self.push(" ");
            match (a.name.is_empty(), a.res_id) {
                (true, Some(id)) => self.push(&format!("attr_0x{id:08x}")),
                (true, None) => self.push("attr"),
                // Without a namespace a ':' would read as a prefix.
                (false, _) if a.namespace.is_none() && a.name.contains(':') => {
                    self.name(&a.name.replace(':', "\u{FFFD}"))
                }
                (false, _) => self.name(&a.name),
            }
            self.push("=\"");
            match &a.value {
                AttrValue::Str(s) => self.value(s),
                AttrValue::Int(v) => self.push(&v.to_string()),
                AttrValue::Bool(b) => self.push(if *b { "true" } else { "false" }),
                AttrValue::Ref(r) => self.push(&format!("@0x{r:08x}")),
                AttrValue::Other { kind, data } => {
                    self.push(&format!("(type 0x{kind:02x}) 0x{data:08x}"))
                }
            }
            self.push("\"");
        }
        self.push(if el.children.is_empty() {
            " />\n"
        } else {
            ">\n"
        });
    }
}

fn escape(out: &mut String, c: char) {
    match c {
        '&' => out.push_str("&amp;"),
        '<' => out.push_str("&lt;"),
        '>' => out.push_str("&gt;"),
        '"' => out.push_str("&quot;"),
        c if c.is_control() => out.push_str(&format!("&#x{:x};", u32::from(c))),
        c if is_invisible(c) => out.push_str(&format!("\\u{{{:x}}}", u32::from(c))),
        c => out.push(c),
    }
}

/// `NameChar` of XML 1.0 (fifth edition), which includes `NameStartChar`.
fn is_name_char(c: char) -> bool {
    matches!(c,
        ':' | '_' | '-' | '.' | 'A'..='Z' | 'a'..='z' | '0'..='9' | '\u{B7}'
        | '\u{C0}'..='\u{D6}' | '\u{D8}'..='\u{F6}' | '\u{F8}'..='\u{37D}'
        | '\u{37F}'..='\u{1FFF}' | '\u{200C}'..='\u{200D}' | '\u{203F}'..='\u{2040}'
        | '\u{2070}'..='\u{218F}' | '\u{2C00}'..='\u{2FEF}' | '\u{3001}'..='\u{D7FF}'
        | '\u{F900}'..='\u{FDCF}' | '\u{FDF0}'..='\u{FFFD}' | '\u{10000}'..='\u{EFFFF}')
}

/// Characters that change how text around them looks, or show nothing:
/// Unicode format characters (general category Cf: bidi controls, zero-width
/// characters, tags), line and paragraph separators, and the invisible
/// fillers and selectors.
pub(crate) fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{AD}' | '\u{34F}' | '\u{61C}' | '\u{115F}'..='\u{1160}' | '\u{17B4}'..='\u{17B5}'
        | '\u{180B}'..='\u{180F}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}'
        | '\u{2060}'..='\u{206F}' | '\u{3164}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}'
        | '\u{FFA0}' | '\u{FFF0}'..='\u{FFFB}' | '\u{600}'..='\u{605}' | '\u{6DD}'
        | '\u{70F}' | '\u{890}'..='\u{891}' | '\u{8E2}' | '\u{110BD}' | '\u{110CD}'
        | '\u{13430}'..='\u{1343F}' | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}'
        | '\u{E0000}'..='\u{E0FFF}')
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
    fn cdata_text_is_kept_on_its_element() {
        let el = TestEl::new("network-security-config").child(
            TestEl::new("domain-config").child(
                TestEl::new("domain")
                    .attr("includeSubdomains", TestVal::Bool(true))
                    .text(" Example.com "),
            ),
        );
        let x = parse_axml(&axml(&el)).unwrap();
        assert_eq!(x.text, "");
        assert_eq!(x.children[0].text, "");
        assert_eq!(x.children[0].children[0].text, "Example.com ");
        // Padding before the text doesn't use up the cap.
        let padded = format!("{}\t\nexample.org", " ".repeat(2 * crate::MAX_ELEMENT_TEXT));
        let x = parse_axml(&axml(&TestEl::new("domain").text(&padded))).unwrap();
        assert_eq!(x.text, "example.org");
        // Long text is cut on a character boundary.
        let long = format!("{}\u{e9}", "a".repeat(crate::MAX_ELEMENT_TEXT - 1));
        let x = parse_axml(&axml(&TestEl::new("pin").text(&long))).unwrap();
        assert_eq!(x.text, "a".repeat(crate::MAX_ELEMENT_TEXT - 1));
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

        // After the first node, an unknown chunk with a node header is
        // skipped; one with only a chunk header is a bad document (AOSP).
        let first_node = chunks(&bytes)
            .into_iter()
            .find(|c| c.0 >= 0x0100 && c.0 <= 0x017F)
            .unwrap();
        let after = first_node.1 + first_node.2;
        for (header, ok) in [(16u16, true), (8, false)] {
            let mut unknown = Vec::new();
            unknown.extend_from_slice(&0x0777u16.to_le_bytes());
            unknown.extend_from_slice(&header.to_le_bytes());
            unknown.extend_from_slice(&20u32.to_le_bytes());
            unknown.extend_from_slice(&[0xAB; 12]);
            let patched = splice(&bytes, after, &unknown);
            assert_eq!(parse_axml(&patched).is_ok(), ok, "header {header}");
        }
    }

    /// `bytes` with `extra` inserted at `at`, the file size fixed up.
    fn splice(bytes: &[u8], at: usize, extra: &[u8]) -> Vec<u8> {
        let mut out = bytes[..at].to_vec();
        out.extend_from_slice(extra);
        out.extend_from_slice(&bytes[at..]);
        let len = out.len() as u32;
        out[4..8].copy_from_slice(&len.to_le_bytes());
        out
    }

    fn sample_with_package(package: &str) -> Vec<u8> {
        let mut el = sample_manifest();
        el.attrs[0].value = s(package);
        axml(&el)
    }

    fn package(root: &XmlElement) -> &AttrValue {
        value(root, "package")
    }

    #[test]
    fn later_pool_before_first_node_wins_like_aosp() {
        let real = sample_with_package("com.example.real");
        let decoy = sample_with_package("com.example.decoy");
        let list = chunks(&real);
        let (_, pool_at, pool_len) = list[0];
        let (_, map_at, map_len) = list[1];
        assert_eq!(list[1].0, 0x0180);
        let decoy_pool = &decoy[pool_at..pool_at + pool_len];
        let real_pool = &real[pool_at..pool_at + pool_len];
        let real_map = &real[map_at..map_at + map_len];
        let real_nodes = &real[map_at + map_len..];
        let header = &real[..8];
        let build = |parts: &[&[u8]]| {
            let mut v = header.to_vec();
            for p in parts {
                v.extend_from_slice(p);
            }
            let len = v.len() as u32;
            v[4..8].copy_from_slice(&len.to_le_bytes());
            v
        };
        let real_value = AttrValue::Str("com.example.real".into());

        // A decoy pool first, then the real one: the later one wins.
        let doc = build(&[decoy_pool, real_pool, real_map, real_nodes]);
        assert_eq!(package(&parse_axml(&doc).unwrap()), &real_value);
        // A damaged pool that a later one replaces doesn't matter (AOSP
        // re-reads the pool on each one).
        let mut broken = decoy_pool.to_vec();
        broken[28..32].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
        let doc = build(&[&broken, real_pool, real_map, real_nodes]);
        assert_eq!(package(&parse_axml(&doc).unwrap()), &real_value);

        // After the first node, a pool is skipped (it has a node-sized
        // header), so the decoy is never used.
        let first = list.iter().find(|c| c.0 == 0x0100).unwrap();
        let split = first.1 + first.2;
        let doc = build(&[
            real_pool,
            real_map,
            &real[map_at + map_len..split],
            decoy_pool,
            &real[split..],
        ]);
        assert_eq!(package(&parse_axml(&doc).unwrap()), &real_value);

        // A later resource map before the first node replaces the earlier
        // one: an all-zero map leaves the attributes without ids.
        let zero_map: Vec<u8> = real_map[..8]
            .iter()
            .copied()
            .chain(std::iter::repeat_n(0, map_len - 8))
            .collect();
        let doc = build(&[real_pool, real_map, &zero_map, real_nodes]);
        let root = parse_axml(&doc).unwrap();
        assert!(root.attrs.iter().all(|a| a.res_id.is_none()));
        // A resource map after the first node has only an 8-byte header:
        // AOSP's `nextNode` calls that a bad document.
        let doc = build(&[
            real_pool,
            real_map,
            &real[map_at + map_len..split],
            real_map,
            &real[split..],
        ]);
        assert!(matches!(parse_axml(&doc), Err(ApkError::Malformed { .. })));
        // No pool before the first node: refused.
        let doc = build(&[real_map, real_nodes, real_pool]);
        assert!(matches!(
            parse_axml(&doc),
            Err(ApkError::Malformed {
                part: "string pool (missing)",
                ..
            })
        ));
    }

    #[test]
    fn invalid_typed_string_is_not_replaced_by_raw() {
        let mut bytes = axml(&TestEl::new("a").attr("x", s("decoy")));
        let (_, pos, _) = chunks(&bytes).into_iter().find(|c| c.0 == 0x0102).unwrap();
        // Node header 16, ext 20, then the attribute: data at +16.
        let data_at = pos + 16 + 20 + 16;
        bytes[data_at..data_at + 4].copy_from_slice(&0xFFFF_0000u32.to_le_bytes());
        let root = parse_axml(&bytes).unwrap();
        assert_eq!(
            root.attrs[0].value,
            AttrValue::Other {
                kind: 0x03,
                data: 0xFFFF_0000
            }
        );
    }

    #[test]
    fn attribute_name_outside_pool_falls_back_to_resource_id() {
        let bytes = axml(&sample_manifest());
        let count = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
        let list = chunks(&bytes);
        let (kind, map_at, map_len) = list[1];
        assert_eq!(kind, 0x0180);
        // A resource map that reaches past the pool: index `count` (no
        // string) maps to versionCode's id.
        let mut map = bytes[map_at..map_at + map_len].to_vec();
        map.resize(8 + 4 * count as usize, 0);
        map.extend_from_slice(&0x0101_021bu32.to_le_bytes());
        let len = map.len() as u32;
        map[4..8].copy_from_slice(&len.to_le_bytes());
        let mut doc = bytes[..map_at].to_vec();
        doc.extend(&map);
        let nodes_at = doc.len();
        doc.extend_from_slice(&bytes[map_at + map_len..]);
        let size = doc.len() as u32;
        doc[4..8].copy_from_slice(&size.to_le_bytes());
        // The root's second attribute (versionCode): its name index at +4.
        let (_, pos, _) = chunks(&doc)
            .into_iter()
            .find(|c| c.0 == 0x0102 && c.1 >= nodes_at)
            .unwrap();
        let name_at = pos + 16 + 20 + 20 + 4;
        doc[name_at..name_at + 4].copy_from_slice(&count.to_le_bytes());
        let root = parse_axml(&doc).unwrap();
        let code = &root.attrs[1];
        assert_eq!(code.name, "");
        assert_eq!(code.res_id, Some(0x0101_021b));
        assert_eq!(code.value, AttrValue::Int(42));
        // Without a resource id standing in, it stays an error.
        doc[name_at..name_at + 4].copy_from_slice(&(count + 1).to_le_bytes());
        assert!(matches!(
            parse_axml(&doc),
            Err(ApkError::Malformed {
                part: "attribute name",
                ..
            })
        ));
    }

    #[test]
    fn namespace_and_text_caps_and_stray_end_namespace() {
        // 65 open namespaces.
        let mut el = TestEl::new("r");
        for i in 0..70 {
            el = el.attr(&format!("a{i}"), TestVal::Int(i));
        }
        let bytes = axml(&el);
        let first = chunks(&bytes)
            .into_iter()
            .find(|c| c.0 == 0x0102)
            .unwrap()
            .1;
        let mut ns_chunk = Vec::new();
        crate::testxml::node_raw(&mut ns_chunk, 0x0100, &[0, 0, 0, 0, 1, 0, 0, 0]);
        let mut flood = Vec::new();
        for _ in 0..65 {
            flood.extend_from_slice(&ns_chunk);
        }
        assert_eq!(
            parse_axml(&splice(&bytes, first, &flood)).unwrap_err(),
            ApkError::TooLarge("namespaces")
        );
        // 64 are fine, and an END_NAMESPACE without a START is harmless.
        let mut end = Vec::new();
        crate::testxml::node_raw(&mut end, 0x0101, &[0, 0, 0, 0, 1, 0, 0, 0]);
        let mut ok = end.clone();
        for _ in 0..64 {
            ok.extend_from_slice(&ns_chunk);
        }
        assert!(parse_axml(&splice(&bytes, first, &ok)).is_ok());

        // One long string copied by many attributes trips the text budget.
        let long = "x".repeat(0x7FFF);
        let mut el = TestEl::new("r");
        for i in 0..200 {
            el = el.attr(&format!("a{i}"), s(&long));
        }
        assert_eq!(
            parse_axml(&axml(&el)).unwrap_err(),
            ApkError::TooLarge("XML text")
        );
    }

    #[test]
    fn crafted_namespace_flood_parses_quickly() {
        let (doc, n) = namespace_flood(1 << 20);
        let start = Instant::now();
        let root = parse_axml(&doc).unwrap();
        let took = start.elapsed();
        assert_eq!(root.children.len(), n);
        assert_eq!(root.children[0].attrs[0].name, "p:n");
        // The other uri is never declared: no usable prefix.
        assert_eq!(root.children[0].attrs[1].name, "?:n");
        assert!(
            took < Duration::from_secs(2),
            "{took:?} for {} bytes",
            doc.len()
        );
    }

    /// The 8 MiB case, timed: `cargo test -p aemu-apk --release -- --ignored
    /// --nocapture namespace_flood_8_mib`.
    #[test]
    #[ignore]
    fn namespace_flood_8_mib() {
        let (doc, _) = namespace_flood(8 << 20);
        let start = Instant::now();
        parse_axml(&doc).unwrap();
        eprintln!("{} bytes parsed in {:?}", doc.len(), start.elapsed());
    }

    /// Two long uris that differ only at the end, 64 declarations of one,
    /// and elements of 256 attributes alternating between the two: the worst
    /// case for a string-comparing namespace lookup. About `target` bytes;
    /// also returns the number of child elements.
    fn namespace_flood(target: usize) -> (Vec<u8>, usize) {
        let a = format!("{}a", "u".repeat(32_766));
        let b = format!("{}b", "u".repeat(32_766));
        let strings: Vec<String> = ["p", &a, &b, "r", "e", "n"]
            .iter()
            .map(|x| x.to_string())
            .collect();
        let mut doc = vec![0x03, 0x00, 0x08, 0x00, 0, 0, 0, 0];
        doc.extend(crate::testxml::pool_chunk(&strings, false));
        let u32s = |v: &[u32]| v.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<u8>>();
        for _ in 0..64 {
            crate::testxml::node_raw(&mut doc, 0x0100, &u32s(&[0, 1]));
        }
        crate::testxml::node_raw(
            &mut doc,
            0x0102,
            &[u32s(&[NONE, 3]), vec![20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]].concat(),
        );
        let mut element = u32s(&[NONE, 4]);
        element.extend_from_slice(&[20, 0, 20, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        for i in 0..256u32 {
            // Alternate the declared uri (found at once) and the other one.
            element.extend(u32s(&[1 + (i % 2), 5, NONE]));
            element.extend_from_slice(&[8, 0, 0, 0x10]);
            element.extend_from_slice(&i.to_le_bytes());
        }
        let mut n = 0;
        while doc.len() < target {
            crate::testxml::node_raw(&mut doc, 0x0102, &element);
            crate::testxml::node_raw(&mut doc, 0x0103, &u32s(&[NONE, 4]));
            n += 1;
        }
        crate::testxml::node_raw(&mut doc, 0x0103, &u32s(&[NONE, 3]));
        let len = doc.len() as u32;
        doc[4..8].copy_from_slice(&len.to_le_bytes());
        (doc, n)
    }

    #[test]
    fn names_cannot_forge_structure() {
        let evil = TestEl::new("x android:debuggable=\"false\" />\n  <application")
            .attr("a=\"1\" b", s("v"))
            .child(TestEl::new("c>d"));
        let (text, _) = render_xml(&parse_axml(&axml(&evil)).unwrap(), 1 << 20);
        assert!(!text.contains("debuggable=\""), "{text}");
        assert!(!text.contains("<application"), "{text}");
        assert!(!text.contains("a=\"1\""), "{text}");
        assert!(!text.contains("c>d"), "{text}");
        // Three lines: the root's start tag, the child, the end tag.
        assert_eq!(text.lines().count(), 3, "{text}");
        assert!(text.contains("<x\u{FFFD}android:debuggable"), "{text}");

        // A declared prefix with odd characters can't forge either.
        let mut bytes = axml(&TestEl::new("r").attr("n", s("v")));
        let strings: Vec<String> = ["q=\"1\" z", "urn:x", "r", "n", "v"]
            .iter()
            .map(|x| x.to_string())
            .collect();
        let mut doc = bytes[..8].to_vec();
        doc.extend(crate::testxml::pool_chunk(&strings, false));
        let u32s = |v: &[u32]| v.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<u8>>();
        crate::testxml::node_raw(&mut doc, 0x0100, &u32s(&[0, 1]));
        let mut el = u32s(&[NONE, 2]);
        el.extend_from_slice(&[20, 0, 20, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
        el.extend(u32s(&[1, 3, 4]));
        el.extend_from_slice(&[8, 0, 0, 0x03]);
        el.extend(u32s(&[4]));
        crate::testxml::node_raw(&mut doc, 0x0102, &el);
        crate::testxml::node_raw(&mut doc, 0x0103, &u32s(&[NONE, 2]));
        let len = doc.len() as u32;
        doc[4..8].copy_from_slice(&len.to_le_bytes());
        bytes = doc;
        let root = parse_axml(&bytes).unwrap();
        assert_eq!(root.attrs[0].name, "?:n");
        let (text, _) = render_xml(&root, 1 << 20);
        assert_eq!(text, "<r \u{FFFD}:n=\"v\" />\n");
    }

    #[test]
    fn bidi_controls_are_visible() {
        let el = TestEl::new("e\u{202E}x").attr("t", s("abc\u{202E}fed\u{2066}\u{200B}\u{FEFF}!"));
        let (text, _) = render_xml(&parse_axml(&axml(&el)).unwrap(), 1 << 20);
        assert_eq!(
            text,
            "<e\u{FFFD}x t=\"abc\\u{202e}fed\\u{2066}\\u{200b}\\u{feff}!\" />\n"
        );
        assert!(!text.chars().any(is_invisible));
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
                        // Usually fix the size up, so the cut reaches past
                        // the file header check.
                        if v.len() >= 8 && rng.below(4) != 0 {
                            let l = v.len() as u32;
                            v[4..8].copy_from_slice(&l.to_le_bytes());
                        }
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
