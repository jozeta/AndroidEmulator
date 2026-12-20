//! One table-driven scanner for JavaScript, TypeScript, Kotlin and Java.

use super::super::highlight::{Out, Role};
use super::{Cur, Steps, in_list, is_space, is_word, is_word_start, quoted_end};

/// What differs between the C-like languages.
pub(super) struct CLike {
    pub keywords: &'static [&'static str],
    pub types: &'static [&'static str],
    pub line_comment: &'static str,
    pub block: Option<(&'static str, &'static str)>,
    /// Quote characters. A string ends at its line's end when its quote
    /// is missing.
    pub strings: &'static [char],
    /// A backtick string runs over lines and keeps `${...}` plain.
    pub template: bool,
    /// `@Name` is an annotation.
    pub annotations: bool,
    /// `"""` opens a string that runs over lines.
    pub triple: bool,
}

const JS_KEYWORDS: &[&str] = &[
    "async",
    "await",
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "debugger",
    "default",
    "delete",
    "do",
    "else",
    "export",
    "extends",
    "finally",
    "for",
    "from",
    "function",
    "if",
    "import",
    "in",
    "instanceof",
    "let",
    "new",
    "of",
    "return",
    "static",
    "super",
    "switch",
    "this",
    "throw",
    "try",
    "typeof",
    "var",
    "void",
    "while",
    "with",
    "yield",
    "true",
    "false",
    "null",
    "undefined",
];

const TS_KEYWORDS: &[&str] = &[
    "async",
    "await",
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "debugger",
    "declare",
    "default",
    "delete",
    "do",
    "else",
    "enum",
    "export",
    "extends",
    "finally",
    "for",
    "from",
    "function",
    "if",
    "implements",
    "import",
    "in",
    "instanceof",
    "interface",
    "keyof",
    "let",
    "namespace",
    "new",
    "of",
    "private",
    "protected",
    "public",
    "readonly",
    "return",
    "static",
    "super",
    "switch",
    "this",
    "throw",
    "try",
    "type",
    "typeof",
    "var",
    "void",
    "while",
    "yield",
    "true",
    "false",
    "null",
    "undefined",
];

const TS_TYPES: &[&str] = &[
    "any", "bigint", "boolean", "never", "number", "object", "string", "symbol", "unknown",
];

const KOTLIN_KEYWORDS: &[&str] = &[
    "abstract",
    "as",
    "break",
    "by",
    "class",
    "companion",
    "const",
    "continue",
    "data",
    "do",
    "else",
    "enum",
    "false",
    "final",
    "for",
    "fun",
    "if",
    "import",
    "in",
    "inline",
    "interface",
    "internal",
    "is",
    "lateinit",
    "null",
    "object",
    "open",
    "override",
    "package",
    "private",
    "protected",
    "public",
    "return",
    "sealed",
    "super",
    "suspend",
    "this",
    "throw",
    "true",
    "try",
    "typealias",
    "val",
    "var",
    "when",
    "while",
];

const KOTLIN_TYPES: &[&str] = &[
    "Any", "Boolean", "Byte", "Char", "Double", "Float", "Int", "List", "Long", "Map", "Nothing",
    "Set", "Short", "String", "Unit",
];

const JAVA_KEYWORDS: &[&str] = &[
    "abstract",
    "assert",
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "default",
    "do",
    "else",
    "enum",
    "extends",
    "final",
    "finally",
    "for",
    "goto",
    "if",
    "implements",
    "import",
    "instanceof",
    "interface",
    "native",
    "new",
    "package",
    "private",
    "protected",
    "public",
    "return",
    "static",
    "strictfp",
    "super",
    "switch",
    "synchronized",
    "this",
    "throw",
    "throws",
    "transient",
    "try",
    "volatile",
    "while",
    "true",
    "false",
    "null",
];

const JAVA_TYPES: &[&str] = &[
    "boolean", "byte", "char", "double", "float", "int", "long", "short", "void", "String",
    "Object", "Integer", "Long", "List", "Map",
];

pub(super) const JAVASCRIPT: CLike = CLike {
    keywords: JS_KEYWORDS,
    types: &[],
    line_comment: "//",
    block: Some(("/*", "*/")),
    strings: &['"', '\'', '`'],
    template: true,
    annotations: false,
    triple: false,
};

pub(super) const TYPESCRIPT: CLike = CLike {
    keywords: TS_KEYWORDS,
    types: TS_TYPES,
    line_comment: "//",
    block: Some(("/*", "*/")),
    strings: &['"', '\'', '`'],
    template: true,
    annotations: true,
    triple: false,
};

pub(super) const KOTLIN: CLike = CLike {
    keywords: KOTLIN_KEYWORDS,
    types: KOTLIN_TYPES,
    line_comment: "//",
    block: Some(("/*", "*/")),
    strings: &['"', '\''],
    template: false,
    annotations: true,
    triple: true,
};

pub(super) const JAVA: CLike = CLike {
    keywords: JAVA_KEYWORDS,
    types: JAVA_TYPES,
    line_comment: "//",
    block: Some(("/*", "*/")),
    strings: &['"', '\''],
    template: false,
    annotations: true,
    triple: true,
};

fn is_punct(c: u8) -> bool {
    matches!(
        c,
        b'{' | b'}'
            | b'('
            | b')'
            | b'['
            | b']'
            | b';'
            | b','
            | b'.'
            | b'<'
            | b'>'
            | b'+'
            | b'-'
            | b'*'
            | b'/'
            | b'%'
            | b'='
            | b'!'
            | b'&'
            | b'|'
            | b'^'
            | b'~'
            | b'?'
            | b':'
    )
}

pub(super) fn scan(text: &str, cfg: &CLike, out: &mut Out, steps: &mut Steps) {
    let mut c = Cur::new(text, out, steps);
    let n = c.len();
    while !c.done() {
        let ch = c.cur();
        if is_space(ch) {
            let e = c.run(c.i, is_space);
            c.emit(e, Role::Plain);
        } else if !cfg.line_comment.is_empty() && c.starts(cfg.line_comment) {
            let e = c.line_end(c.i);
            c.emit(e, Role::Comment);
        } else if let Some((open, close)) = cfg.block
            && c.starts(open)
        {
            let e = c
                .find(c.i + open.len(), close)
                .map_or(n, |p| p + close.len());
            c.emit(e, Role::Comment);
        } else if ch < 0x80 && cfg.strings.contains(&(ch as char)) {
            if cfg.triple && ch == b'"' && c.starts("\"\"\"") {
                let e = c.find(c.i + 3, "\"\"\"").map_or(n, |p| p + 3);
                c.emit(e, Role::Str);
            } else if cfg.template && ch == b'`' {
                template(&mut c);
            } else {
                let e = quoted_end(&c, c.i, c.len(), false, true, false);
                c.emit(e, Role::Str);
            }
        } else if cfg.annotations && ch == b'@' && is_word_start(c.at(c.i + 1)) {
            let e = c.run(c.i + 1, is_word);
            c.emit(e, Role::Type);
        } else if ch.is_ascii_digit() {
            let e = c.run(c.i, |x| is_word(x) || x == b'.');
            c.emit(e, Role::Number);
        } else if is_word_start(ch) {
            let e = c.run(c.i, is_word);
            let w = c.slice(c.i, e);
            let role = if in_list(cfg.keywords, w) {
                Role::Keyword
            } else if in_list(cfg.types, w) {
                Role::Type
            } else {
                Role::Plain
            };
            c.emit(e, role);
        } else if is_punct(ch) {
            c.emit(c.i + 1, Role::Punct);
        } else {
            c.emit(c.i + 1, Role::Plain);
        }
    }
}

/// A template literal from its backtick: the text is a string, each
/// `${...}` (to the first `}`) stays plain.
fn template(c: &mut Cur) {
    let n = c.len();
    let mut j = c.i + 1;
    while j < n {
        match c.at(j) {
            b'\\' => j += 2,
            b'`' => {
                j += 1;
                break;
            }
            b'$' if c.at(j + 1) == b'{' => {
                c.put(j, Role::Str);
                let k = c.find(j + 2, "}").map_or(n, |p| p + 1);
                c.put(k, Role::Plain);
                j = c.i;
            }
            _ => j += 1,
        }
    }
    c.put(j.min(n), Role::Str);
}
