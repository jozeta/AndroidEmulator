//! Custom scripts: the limits and name rule the core's script store and
//! [`script_bundle`](crate::script_bundle) share, and the hook templates
//! (M6 decision 2).
//!
//! Every input of a template (a class, method, parameter type, library or
//! symbol name, from the workbench and so from an APK) is hostile: it goes
//! into the generated script only as a JSON string literal on its own
//! `const` line (control, line-separator and invisible format characters
//! escaped as `\uXXXX`), never as code and never into a comment. The hook
//! templates cut inputs to [`MAX_TEMPLATE_INPUT`] chars and
//! [`MAX_TEMPLATE_PARAMS`] parameters; the method caller and "Try every
//! value" templates (M7 D5.1) refuse a longer name, argument, list line or
//! stop value instead. Method keys are read by one descriptor parser
//! ([`parse_overload`], [`java_params`]). Nothing here logs.

/// Largest script source, in bytes of UTF-8.
pub const MAX_SCRIPT_BYTES: usize = 256 * 1024;
/// Largest packed script (the bundle `frida-inject` loads), in bytes.
pub const MAX_BUNDLE_BYTES: usize = 1024 * 1024;
/// Longest script name, in chars (`[a-z0-9-]{1,48}`).
pub const MAX_SCRIPT_NAME: usize = 48;
/// Longest template input, in chars (longer ones are cut).
pub const MAX_TEMPLATE_INPUT: usize = 1024;
/// Most parameter types in a Java hook template (Dalvik's limit is 255).
pub const MAX_TEMPLATE_PARAMS: usize = 255;

/// Why a custom script can't be packed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ScriptError {
    #[error("The script is empty")]
    Empty,
    #[error("The script is larger than 256 KiB")]
    TooLarge,
    #[error("A script name is 1 to 48 lowercase letters, digits and hyphens")]
    BadName,
    #[error("The packed script is larger than 1 MiB")]
    BundleTooLarge,
    /// Frida reads the source up to its first NUL, so the device would run
    /// less than the text the user confirmed.
    #[error("The script contains a NUL character")]
    Nul,
    #[error("This isn't a method key such as Lcom/ex/Pin;->check(I)Z")]
    MalformedKey,
    #[error("A name in the method key holds characters that make it read as another method")]
    AmbiguousKey,
    #[error("A method has at most 255 parameters")]
    TooManyParams,
    #[error("A constructor or static initializer can't be called by a template")]
    NotCallable,
    #[error("A name, argument, value or stop value is longer than 1 KiB")]
    InputTooLong,
    #[error("The arguments are one JSON array with a value for each parameter")]
    BadArguments,
    #[error("Call on 1 to 100 live instances")]
    BadInstanceCount,
    #[error(
        "A range needs a step other than 0 that leads from From to To, with numbers \
         within ±9007199254740991"
    )]
    BadRange,
    #[error("Try every value takes at most 1000000 values in a range or 10000 lines in a list")]
    TooManyValues,
    #[error("There are no values to try")]
    NoValues,
    #[error("Try every value needs a method with exactly one parameter")]
    NeedsOneParameter,
    #[error("The value to stop at is one JSON value, such as true, 0 or \"ok\"")]
    BadStopValue,
    /// An inspection's settings (`inspect_bundle`'s config) aren't one
    /// JSON object.
    #[error("The inspection's settings aren't one JSON object")]
    BadConfig,
    #[error("The inspection's settings are larger than 256 KiB")]
    ConfigTooLarge,
}

/// A custom script run's nonce: 32 lower-hex digits from the OS CSPRNG,
/// made once per run. [`script_bundle`](crate::script_bundle) packs it so
/// that our own events carry it, and
/// [`parse_script_line`](crate::parse_script_line) takes an event only with
/// it. That keeps text the app controls (logged by the script, printed by
/// `frida-inject`) from passing for our events. It is not a secret from the
/// user's own script, which shares the JS realm with ours. `Debug` prints
/// `[nonce]`.
#[derive(Clone, PartialEq, Eq)]
pub struct RunNonce(String);

impl RunNonce {
    /// A new nonce from `aws_lc_rs::rand`.
    pub fn new_random() -> Result<RunNonce, crate::PlanError> {
        let mut bytes = [0u8; 16];
        aws_lc_rs::rand::fill(&mut bytes).map_err(|_| crate::PlanError::Random)?;
        Ok(RunNonce(hex::encode(bytes)))
    }

    /// The nonce's text (for the package and for tests).
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for RunNonce {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[nonce]")
    }
}

/// Whether `name` is a script name: 1 to [`MAX_SCRIPT_NAME`] of `a`–`z`,
/// `0`–`9` and `-`. Nothing else, so a name is always safe in a file name
/// (`s-<name>.js`) and in the module path `/user/<name>.js`.
pub fn valid_script_name(name: &str) -> bool {
    (1..=MAX_SCRIPT_NAME).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `s` as a JavaScript string literal: JSON, with U+2028, U+2029 and every
/// invisible format character (direction overrides and the like) escaped
/// too, so the literal is one plain line whatever `s` holds.
pub(crate) fn js_string(s: &str) -> String {
    let json = serde_json::to_string(s).unwrap_or_else(|_| String::from("\"\""));
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if c == '\u{2028}' || c == '\u{2029}' || aemu_adb::is_invisible_format(c) {
            let mut units = [0u16; 2];
            for u in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{u:04x}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// A template input as a literal, cut to [`MAX_TEMPLATE_INPUT`] chars.
fn input(s: &str) -> String {
    js_string(&crate::text::cut_chars(s, MAX_TEMPLATE_INPUT))
}

/// The *Empty* template: what a new script starts with.
pub const EMPTY_TEMPLATE: &str = "\
// A custom script runs as root inside the app, after you confirm it.
//
// It is a strict global script (not a module). `Java` is the Java bridge;
// wrap Java work in Java.perform(() => { ... }). console.log(...) and
// send(...) lines show in the run's Output, at most 200 a second (the rest
// are counted as dropped). Java.registerClass is not supported.
//
// Example:
// Java.perform(() => {
//   const Activity = Java.use('android.app.Activity');
//   Activity.onResume.implementation = function () {
//     console.log('onResume: ' + this.getClass().getName());
//     return this.onResume();
//   };
// });

console.log('Script loaded');
";

/// The *Java method hook* template: logs each call of `class.method` with
/// its arguments and return value. With `params` (the DEX browser's
/// parameter types, Java names such as `java.lang.String`, `int` or `[B`)
/// it hooks exactly that overload; without, every overload. `<init>` is
/// the bridge's `$init`.
pub fn java_hook_template(class: &str, method: &str, params: Option<&[String]>) -> String {
    let method = if method == "<init>" { "$init" } else { method };
    let params = match params {
        Some(list) => {
            let items: Vec<String> = list
                .iter()
                .take(MAX_TEMPLATE_PARAMS)
                .map(|p| input(p))
                .collect();
            format!("[{}]", items.join(","))
        }
        None => String::from("null"),
    };
    format!(
        "\
// Java method hook: logs each call with its arguments and return value.
// PARAMS names the exact overload; null hooks every overload.
const CLASS_NAME = {class};
const METHOD_NAME = {method};
const PARAMS = {params};

Java.perform(() => {{
  const cls = Java.use(CLASS_NAME);
  const method = cls[METHOD_NAME];
  const overloads = (PARAMS === null) ? method.overloads : [method.overload(...PARAMS)];
  for (const ov of overloads) {{
    ov.implementation = function (...args) {{
      console.log(CLASS_NAME + '.' + METHOD_NAME + '(' + args.map(String).join(', ') + ')');
      const ret = ov.apply(this, args);
      console.log('  returned ' + ret);
      return ret;
    }};
  }}
  console.log('Hooked ' + overloads.length + ' overload(s) of ' + CLASS_NAME + '.' + METHOD_NAME);
}});
",
        class = input(class),
        method = input(method),
    )
}

/// Frida's `Process.arch` name for Android ABI `abi` (`arm64-v8a`,
/// `x86_64`, `x86`), or `None` for an ABI the native hook doesn't take
/// (ARM32 and anything else).
pub fn frida_arch(abi: &str) -> Option<&'static str> {
    match abi {
        "arm64-v8a" => Some("arm64"),
        "x86_64" => Some("x64"),
        "x86" => Some("ia32"),
        _ => None,
    }
}

/// The *Native hook* template (M7 D4.2 to D4.4): hooks the function at
/// `offset` from the load base of library `lib` (its file name), built
/// for `abi`, whose first 8 bytes in the analysed file are `expect`;
/// `label` names it in the output. It waits for the library without a
/// time limit (a library already loaded first, then
/// `Process.attachModuleObserver`, else a hook on `android_dlopen_ext`),
/// then attaches only when `Process.arch` is the ABI's and the 8 bytes at
/// `base + OFFSET` are `expect`; otherwise it says why and attaches
/// nothing. `lib`, `abi` and `label` are JSON string literals; `offset`
/// is a number written from our own `u64` (never from text), and
/// `expect` hex from our own bytes, so neither can carry code. Frida 17's
/// API only.
pub fn native_offset_template(
    lib: &str,
    abi: &str,
    offset: u64,
    expect: [u8; 8],
    label: &str,
) -> String {
    let arch = frida_arch(abi).map_or_else(|| String::from("null"), js_string);
    format!(
        "\
// Native hook: waits for the library (no time limit; the run lasts until
// you stop it), checks that the app runs the library's ABI and that the
// code at the offset is the analysed file's, then logs each call.
// LIB, ABI, ARCH and LABEL are string literals. OFFSET (from the library's
// load base) is formatted from a 64-bit number by the app, never from text,
// and EXPECT (the function's first 8 bytes, hex) from the file's bytes.
const LIB = {lib};
const ABI = {abi};
const ARCH = {arch};
const OFFSET = {offset:#x};
const EXPECT = \"{expect}\";
const LABEL = {label};
let done = false;
let observer = null;
let dlopenHook = null;

function hex (buffer) {{
  return Array.from(new Uint8Array(buffer), (b) => ('0' + b.toString(16)).slice(-2)).join('');
}}

function stopWaiting () {{
  const o = observer;
  const d = dlopenHook;
  observer = null;
  dlopenHook = null;
  setTimeout(() => {{
    if (o !== null) {{
      o.detach();
    }}
    if (d !== null) {{
      d.detach();
    }}
  }}, 0);
}}

function hook (module) {{
  if (done) {{
    return;
  }}
  done = true;
  stopWaiting();
  if (Process.arch !== ARCH) {{
    console.log('This library is for ' + ABI + '; the app runs as ' + Process.arch);
    return;
  }}
  const target = module.base.add(OFFSET);
  let found = null;
  try {{
    found = hex(target.readByteArray(8));
  }} catch (e) {{
    found = null;
  }}
  if (found !== EXPECT) {{
    console.log('The code at this offset differs from the analysed file (' + LIB + ' + 0x' +
      OFFSET.toString(16) + '), so nothing was hooked');
    return;
  }}
  Interceptor.attach(target, {{
    onEnter (args) {{
      console.log(LABEL + ' called');
    }},
    onLeave (retval) {{
      console.log(LABEL + ' returned ' + retval);
      // retval.replace(1);
    }}
  }});
  console.log('Hooked ' + LABEL + ' in ' + LIB + ' at ' + target);
}}

const loaded = Process.findModuleByName(LIB);
if (loaded !== null) {{
  hook(loaded);
}} else if (typeof Process.attachModuleObserver === 'function') {{
  observer = Process.attachModuleObserver({{
    onAdded (module) {{
      if (module.name === LIB) {{
        hook(module);
      }}
    }}
  }});
  if (done) {{
    stopWaiting();
  }}
}} else {{
  const dlopen = Module.findGlobalExportByName('android_dlopen_ext');
  if (dlopen === null) {{
    console.log('Can\\'t wait for ' + LIB + ': android_dlopen_ext was not found');
  }} else {{
    dlopenHook = Interceptor.attach(dlopen, {{
      onLeave (retval) {{
        const module = Process.findModuleByName(LIB);
        if (module !== null) {{
          hook(module);
        }}
      }}
    }});
  }}
}}
if (!done) {{
  console.log('Waiting for ' + LIB + ' to load');
}}
",
        lib = input(lib),
        abi = input(abi),
        expect = hex::encode(expect),
        label = input(label),
    )
}

// ---- M7 F5: the method caller and "Try every value" (D5.1) ----

/// Most values "Try every value" takes from a range.
pub const MAX_TRY_VALUES: u64 = 1_000_000;
/// Most lines "Try every value" takes from a list.
pub const MAX_TRY_LINES: usize = 10_000;
/// Most live instances "Call on a live instance" calls the method on.
pub const MAX_CALL_INSTANCES: u32 = 100;
/// The rough rate "Try every value" is said to call at ("about"): it
/// depends on the method and the device, so it is an estimate only.
pub const TRY_CALLS_PER_SECOND: u32 = 2_000;
/// The largest integer a JS number holds exactly (a range's bounds).
const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// Characters a DEX name never holds that would change how a method key,
/// or the Java name made from it, reads.
const NAME_BREAKERS: &[char] = &['(', ')', ';', '/', '.', '[', '<', '>'];

/// One method overload read from its key (`Lcls;->m(II)V`): the class's
/// Java name, the method's name as the DEX holds it (`<init>` too), its
/// parameter types as Frida's `overload(…)` names them, and whether it is
/// static. A key carries no access flags, so [`parse_overload`] sets
/// `is_static` to false; the templates check the kind again at run time
/// from Frida's own method object. `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq)]
pub struct Overload {
    pub class: String,
    pub method: String,
    pub params: Vec<String>,
    pub is_static: bool,
}

impl std::fmt::Debug for Overload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Overload(class: {} bytes, method: {} bytes, params: {}, is_static: {})",
            self.class.len(),
            self.method.len(),
            self.params.len(),
            self.is_static
        )
    }
}

/// The values "Try every value" passes, one call each. `Debug` shows
/// counts only (a list may hold guesses at a secret).
#[derive(Clone, PartialEq, Eq)]
pub enum TryValues {
    /// `from`, `from + step`, … up to and including `to`.
    Range { from: i64, to: i64, step: i64 },
    /// One value per line, as typed.
    List(Vec<String>),
}

impl std::fmt::Debug for TryValues {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TryValues::Range { .. } => f.write_str("Range"),
            TryValues::List(lines) => write!(f, "List({} lines)", lines.len()),
        }
    }
}

/// When "Try every value" stops: at the first return value equal to a
/// JSON value, or at the first call that doesn't throw. `Debug` shows
/// lengths only.
#[derive(Clone, PartialEq, Eq)]
pub enum StopWhen {
    Returns(String),
    NoThrow,
}

impl std::fmt::Debug for StopWhen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StopWhen::Returns(v) => write!(f, "Returns({} bytes)", v.len()),
            StopWhen::NoThrow => f.write_str("NoThrow"),
        }
    }
}

/// What a "Try every value" script does, for the Scripts pane's fact line
/// (D5.3): the method (`Class.method`), at most how many calls, and about
/// how many a second. `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq)]
pub struct TemplateFacts {
    pub target: String,
    pub calls: u64,
    pub per_second: u32,
}

impl std::fmt::Debug for TemplateFacts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "TemplateFacts(target: {} bytes, calls: {}, per_second: {})",
            self.target.len(),
            self.calls,
            self.per_second
        )
    }
}

/// Method key `Lcls;->name(params)ret` as an [`Overload`]. The key is
/// hostile text (from an APK or typed), read strictly: one `->`, names
/// without [`NAME_BREAKERS`] (`<init>` and `<clinit>` aside), parameters
/// that parse whole ([`java_params`]), one return descriptor that ends the
/// key. Bounded by the key's length; no recursion.
pub fn parse_overload(key: &str) -> Result<Overload, ScriptError> {
    let (class_desc, rest) = key.split_once("->").ok_or(ScriptError::MalformedKey)?;
    if rest.contains("->") {
        return Err(ScriptError::AmbiguousKey);
    }
    let class = class_name(class_desc)?;
    let (name, sig) = rest.split_once('(').ok_or(ScriptError::MalformedKey)?;
    if name.is_empty() {
        return Err(ScriptError::MalformedKey);
    }
    if !matches!(name, "<init>" | "<clinit>") && name.contains(NAME_BREAKERS) {
        return Err(ScriptError::AmbiguousKey);
    }
    let (params, ret) = sig.split_once(')').ok_or(ScriptError::MalformedKey)?;
    let params = java_params(params)?;
    match descriptor(ret, true) {
        Ok((_, len)) if len == ret.len() => {}
        Ok(_) | Err(_) => return Err(ScriptError::AmbiguousKey),
    }
    Ok(Overload {
        class,
        method: name.to_owned(),
        params,
        is_static: false,
    })
}

/// The parameter descriptors of a method key as Frida's `overload(…)`
/// names them: a primitive or class by its Java name (`int`,
/// `java.lang.String`), an array as its descriptor with dots (`[B`,
/// `[Ljava.lang.String;`). The whole list must parse; more than
/// [`MAX_TEMPLATE_PARAMS`] is [`ScriptError::TooManyParams`].
pub fn java_params(mut list: &str) -> Result<Vec<String>, ScriptError> {
    let mut out = Vec::new();
    while !list.is_empty() {
        if out.len() >= MAX_TEMPLATE_PARAMS {
            return Err(ScriptError::TooManyParams);
        }
        let (name, len) = descriptor(list, false)?;
        out.push(name);
        list = list.get(len..).ok_or(ScriptError::MalformedKey)?;
    }
    Ok(out)
}

/// Class descriptor `Lpkg/Cls;` as its Java name: each `/` part is
/// non-empty and holds no [`NAME_BREAKERS`].
fn class_name(desc: &str) -> Result<String, ScriptError> {
    let inner = desc
        .strip_prefix('L')
        .and_then(|d| d.strip_suffix(';'))
        .ok_or(ScriptError::MalformedKey)?;
    if inner.is_empty() {
        return Err(ScriptError::MalformedKey);
    }
    if inner
        .split('/')
        .any(|part| part.is_empty() || part.contains(NAME_BREAKERS))
    {
        return Err(ScriptError::AmbiguousKey);
    }
    Ok(inner.replace('/', "."))
}

/// The descriptor at the start of `s` as Frida names it, and its length;
/// `V` only where `void_ok`.
fn descriptor(s: &str, void_ok: bool) -> Result<(String, usize), ScriptError> {
    let dims = s.bytes().take_while(|b| *b == b'[').count();
    if dims > 255 {
        return Err(ScriptError::MalformedKey);
    }
    // `[` is one byte, so `dims` is a character boundary.
    let base = s.get(dims..).ok_or(ScriptError::MalformedKey)?;
    let (len, primitive) = match base.bytes().next().ok_or(ScriptError::MalformedKey)? {
        b'V' if void_ok && dims == 0 => (1, Some("void")),
        b'Z' => (1, Some("boolean")),
        b'B' => (1, Some("byte")),
        b'S' => (1, Some("short")),
        b'C' => (1, Some("char")),
        b'I' => (1, Some("int")),
        b'J' => (1, Some("long")),
        b'F' => (1, Some("float")),
        b'D' => (1, Some("double")),
        b'L' => {
            let end = base.find(';').ok_or(ScriptError::MalformedKey)?;
            let class = base.get(..=end).ok_or(ScriptError::MalformedKey)?;
            class_name(class)?;
            (end + 1, None)
        }
        _ => return Err(ScriptError::MalformedKey),
    };
    let end = dims + len;
    let desc = s.get(..end).ok_or(ScriptError::MalformedKey)?;
    let name = match (dims, primitive) {
        (0, Some(p)) => p.to_owned(),
        (0, None) => class_name(desc)?,
        _ => desc.replace('/', "."),
    };
    Ok((name, end))
}

/// The overload's names as `const` lines, each a JSON string literal.
/// Names are never cut: one over [`MAX_TEMPLATE_INPUT`] chars is refused,
/// so the script names exactly the method shown. A constructor or static
/// initializer is refused.
fn target_lines(o: &Overload) -> Result<String, ScriptError> {
    if matches!(o.method.as_str(), "<init>" | "<clinit>") {
        return Err(ScriptError::NotCallable);
    }
    let too_long = |t: &str| t.chars().count() > MAX_TEMPLATE_INPUT;
    if too_long(&o.class) || too_long(&o.method) || o.params.iter().any(|p| too_long(p)) {
        return Err(ScriptError::InputTooLong);
    }
    if o.params.len() > MAX_TEMPLATE_PARAMS {
        return Err(ScriptError::TooManyParams);
    }
    let params: Vec<String> = o.params.iter().map(|p| js_string(p)).collect();
    Ok(format!(
        "const CLASS_NAME = {};\nconst METHOD_NAME = {};\nconst PARAMS = [{}];\n",
        js_string(&o.class),
        js_string(&o.method),
        params.join(",")
    ))
}

/// A user's JSON value at most [`MAX_TEMPLATE_INPUT`] bytes, or why not.
fn check_value(v: &serde_json::Value) -> Result<(), ScriptError> {
    let len = serde_json::to_string(v)
        .map(|s| s.len())
        .unwrap_or(usize::MAX);
    if len > MAX_TEMPLATE_INPUT {
        return Err(ScriptError::InputTooLong);
    }
    Ok(())
}

/// The typed arguments: one JSON array, a value per parameter, each at
/// most [`MAX_TEMPLATE_INPUT`] bytes. The template's run time matches each
/// to its parameter's type.
fn check_args(o: &Overload, args_json: &str) -> Result<(), ScriptError> {
    if args_json.len() > MAX_SCRIPT_BYTES {
        return Err(ScriptError::TooLarge);
    }
    let value: serde_json::Value =
        serde_json::from_str(args_json).map_err(|_| ScriptError::BadArguments)?;
    let items = value.as_array().ok_or(ScriptError::BadArguments)?;
    if items.len() != o.params.len() {
        return Err(ScriptError::BadArguments);
    }
    items.iter().try_for_each(check_value)
}

/// `script` when it fits [`MAX_SCRIPT_BYTES`].
fn within_cap(script: String) -> Result<String, ScriptError> {
    if script.len() > MAX_SCRIPT_BYTES {
        return Err(ScriptError::TooLarge);
    }
    Ok(script)
}

/// The run time both call templates and "Try every value" share: finding
/// the overload, and matching a JSON value to a parameter type with a
/// clear error on a mismatch.
const CALL_RUNTIME: &str = "\
// frida-java-bridge's Method.type for a static method.
const STATIC_METHOD = 2;
const WHOLE = {
  byte: [-128, 127],
  short: [-32768, 32767],
  int: [-2147483648, 2147483647],
  long: [-Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER]
};

function describe (v) {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'an array';
  return 'the ' + typeof v + ' ' + JSON.stringify(v);
}

function expected (type) {
  if (type in WHOLE) return 'a whole number from ' + WHOLE[type][0] + ' to ' + WHOLE[type][1];
  switch (type) {
    case 'boolean': return 'true or false';
    case 'float': case 'double': return 'a number';
    case 'char': return 'a string of one character';
    case 'java.lang.String': return 'a string or null';
    default: return type.startsWith('[') ? 'an array or null' : 'null (only null is passed for this type)';
  }
}

function elementType (type) {
  const inner = type.substring(1);
  if (inner === 'Ljava.lang.String;') return 'java.lang.String';
  const primitives = { Z: 'boolean', B: 'byte', S: 'short', C: 'char', I: 'int', J: 'long', F: 'float', D: 'double' };
  return (inner in primitives) ? primitives[inner] : null;
}

function toJava (v, type, where) {
  if (type in WHOLE) {
    if (typeof v === 'number' && Number.isInteger(v) && v >= WHOLE[type][0] && v <= WHOLE[type][1]) return v;
  } else if (type === 'boolean') {
    if (typeof v === 'boolean') return v;
  } else if (type === 'float' || type === 'double') {
    if (typeof v === 'number') return v;
  } else if (type === 'char') {
    if (typeof v === 'string' && v.length === 1) return v;
  } else if (type === 'java.lang.String') {
    if (v === null || typeof v === 'string') return v;
  } else if (v === null) {
    return null;
  } else if (type.startsWith('[') && Array.isArray(v)) {
    const elem = elementType(type);
    if (elem !== null) return Java.array(elem, v.map((x, i) => toJava(x, elem, where + '[' + i + ']')));
  }
  throw new Error(where + ' must be ' + expected(type) + ' for ' + type + ', not ' + describe(v));
}

function show (v) {
  return (typeof v === 'string') ? JSON.stringify(v) : String(v);
}

function findOverload (cls) {
  const method = cls[METHOD_NAME];
  if (method === undefined) throw new Error(CLASS_NAME + ' has no method ' + METHOD_NAME);
  return method.overload(...PARAMS);
}

function kindOf (ov) {
  const isStatic = ov.type === STATIC_METHOD;
  if (MODE === 'static' && !isStatic) {
    throw new Error(CLASS_NAME + '.' + METHOD_NAME + ' is not static: use the \"Call on a live instance\" template');
  }
  return isStatic;
}
";

/// The call templates' main part.
const CALL_MAIN: &str = "
function callOnce (target, ov, args) {
  try {
    console.log('  returned ' + show(ov.call(target, ...args)));
  } catch (e) {
    console.log('  threw ' + e);
  }
}

Java.perform(() => {
  const cls = Java.use(CLASS_NAME);
  const ov = findOverload(cls);
  const values = JSON.parse(ARGS_JSON);
  if (!Array.isArray(values) || values.length !== PARAMS.length) {
    throw new Error('ARGS_JSON must be a JSON array of ' + PARAMS.length + ' value(s)');
  }
  const args = values.map((v, i) => toJava(v, PARAMS[i], 'Argument ' + (i + 1)));
  if (kindOf(ov)) {
    console.log('Calling ' + CLASS_NAME + '.' + METHOD_NAME + ' (static)');
    callOnce(cls, ov, args);
    return;
  }
  let n = 0;
  Java.choose(CLASS_NAME, {
    onMatch (obj) {
      n += 1;
      console.log('Calling ' + CLASS_NAME + '.' + METHOD_NAME + ' on instance ' + n);
      callOnce(obj, ov, args);
      return (n >= FIRST_N) ? 'stop' : undefined;
    },
    onComplete () {
      console.log((n === 0) ? 'No live instance of ' + CLASS_NAME + ' was found' : 'Called on ' + n + ' instance(s)');
    }
  });
});
";

fn call_template(
    o: &Overload,
    args_json: &str,
    mode: &str,
    first_n: u32,
) -> Result<String, ScriptError> {
    let target = target_lines(o)?;
    check_args(o, args_json)?;
    let intro = if mode == "static" {
        "// Call a static method: calls the overload once with the arguments in\n\
         // ARGS_JSON (a JSON array, one value per parameter) and logs what it\n\
         // returns or throws.\n"
    } else {
        "// Call on a live instance: calls the overload on the first FIRST_N live\n\
         // instances (Java.choose) with the arguments in ARGS_JSON (a JSON array,\n\
         // one value per parameter) and logs what each returns or throws. A\n\
         // static method is called once on the class.\n"
    };
    let mut s = String::from(intro);
    s.push_str(&target);
    s.push_str(&format!(
        "const MODE = {};\nconst ARGS_JSON = {};\nconst FIRST_N = {first_n};\n\n",
        js_string(mode),
        js_string(args_json)
    ));
    s.push_str(CALL_RUNTIME);
    s.push_str(CALL_MAIN);
    within_cap(s)
}

/// The *Call a static method* template: overload `o` called once on its
/// class with `args_json` (a JSON array, one value per parameter, each at
/// most [`MAX_TEMPLATE_INPUT`] bytes), embedded as a JSON string literal
/// and matched to the parameter types at run time.
pub fn call_static_template(o: &Overload, args_json: &str) -> Result<String, ScriptError> {
    call_template(o, args_json, "static", 1)
}

/// The *Call on a live instance* template: as
/// [`call_static_template`], on the first `first_n` (1 to
/// [`MAX_CALL_INSTANCES`]) live instances found by `Java.choose`. A
/// method that turns out static at run time is called once on the class.
pub fn call_instance_template(
    o: &Overload,
    args_json: &str,
    first_n: u32,
) -> Result<String, ScriptError> {
    if !(1..=MAX_CALL_INSTANCES).contains(&first_n) {
        return Err(ScriptError::BadInstanceCount);
    }
    call_template(o, args_json, "instance", first_n)
}

/// How many values a range gives, or why it can't be tried.
fn range_count(from: i64, to: i64, step: i64) -> Result<u64, ScriptError> {
    let safe = -MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER;
    if step == 0 || !safe.contains(&from) || !safe.contains(&to) {
        return Err(ScriptError::BadRange);
    }
    let diff = i128::from(to) - i128::from(from);
    if diff != 0 && (diff > 0) != (step > 0) {
        return Err(ScriptError::BadRange);
    }
    let count = diff / i128::from(step) + 1;
    u64::try_from(count).map_err(|_| ScriptError::BadRange)
}

/// "Try every value"'s main part.
const TRY_MAIN: &str = "
const PROGRESS_MS = 1000;
const YIELD_EVERY = 1000;
const VALUES = JSON.parse(VALUES_JSON);
const IS_RANGE = !Array.isArray(VALUES);

function valueAt (i) {
  return IS_RANGE ? VALUES.from + i * VALUES.step : VALUES[i];
}

// A tried value as the parameter's type: a range's numbers as they are
// (a String parameter gets the number's text), a list's lines parsed for
// number, boolean and char parameters.
function tried (raw, type) {
  if (typeof raw === 'number') {
    return toJava((type === 'java.lang.String') ? String(raw) : raw, type, 'The value ' + raw);
  }
  let v = raw;
  if (type in WHOLE || type === 'float' || type === 'double') {
    v = (raw.trim() === '') ? NaN : Number(raw);
    if (!Number.isFinite(v)) throw new Error('The line ' + JSON.stringify(raw) + ' is not a number');
  } else if (type === 'boolean') {
    v = (raw === 'true') ? true : (raw === 'false') ? false : raw;
  }
  return toJava(v, type, 'The line ' + JSON.stringify(raw));
}

function same (ret, want) {
  if (want === null) return ret === null;
  if (ret === null || ret === undefined) return false;
  if (typeof want === 'boolean') return ret === want;
  if (typeof want === 'number') return Number(ret) === want;
  if (typeof want === 'string') return String(ret) === want;
  return JSON.stringify(ret) === JSON.stringify(want);
}

function run (target, ov) {
  const want = (STOP_JSON === null) ? undefined : JSON.parse(STOP_JSON);
  let i = 0;
  let skipped = 0;
  let firstSkip = null;
  let found = false;
  let last = Date.now();
  const started = last;
  console.log('Trying ' + TOTAL + ' value(s) on ' + CLASS_NAME + '.' + METHOD_NAME);
  function step () {
    Java.perform(() => {
      const end = Math.min(i + YIELD_EVERY, TOTAL);
      for (; i < end && !found; i++) {
        const raw = valueAt(i);
        let arg;
        try {
          arg = tried(raw, PARAMS[0]);
        } catch (e) {
          skipped += 1;
          if (firstSkip === null) firstSkip = e.message;
          continue;
        }
        let ret;
        let threw = false;
        try {
          ret = ov.call(target, arg);
        } catch (e) {
          threw = true;
        }
        if (!threw && (STOP_WHEN === 'no-throw' || same(ret, want))) {
          found = true;
          console.log('Found ' + show(raw) + ' after ' + (i + 1) + ' value(s): it returned ' + show(ret));
        }
        if (Date.now() - last >= PROGRESS_MS) {
          last = Date.now();
          console.log('Tried ' + (i + 1) + ' of ' + TOTAL);
        }
      }
    });
    if (!found && i < TOTAL) {
      setTimeout(step, 0);
      return;
    }
    if (skipped > 0) {
      console.log(skipped + ' value(s) could not be passed as ' + PARAMS[0] + '; the first: ' + firstSkip);
    }
    const seconds = Math.max((Date.now() - started) / 1000, 0.001);
    if (!found) console.log('No value matched after ' + i + ' value(s)');
    console.log('Done in ' + seconds.toFixed(1) + ' s, about ' + Math.round(i / seconds) + ' a second');
  }
  step();
}

Java.perform(() => {
  const cls = Java.use(CLASS_NAME);
  const ov = findOverload(cls);
  if (kindOf(ov)) {
    run(cls, ov);
    return;
  }
  let instance = null;
  Java.choose(CLASS_NAME, {
    onMatch (obj) {
      instance = obj;
      return 'stop';
    },
    onComplete () {
      if (instance === null) {
        console.log('No live instance of ' + CLASS_NAME + ' was found');
      } else {
        run(instance, ov);
      }
    }
  });
});
";

/// The *Try every value* template: overload `o` (one parameter) called
/// with each of `values` in turn until `stop`; progress once a second,
/// a yield every 1 000 calls. A range has at most [`MAX_TRY_VALUES`]
/// values within a JS number's exact range; a list at most
/// [`MAX_TRY_LINES`] lines of at most [`MAX_TEMPLATE_INPUT`] bytes each,
/// and the whole script fits [`MAX_SCRIPT_BYTES`]. Every value and the
/// stop value are JSON string literals. Returns the script and its facts.
pub fn try_every_template(
    o: &Overload,
    values: &TryValues,
    stop: &StopWhen,
) -> Result<(String, TemplateFacts), ScriptError> {
    let target = target_lines(o)?;
    if o.params.len() != 1 {
        return Err(ScriptError::NeedsOneParameter);
    }
    let (values_json, calls) = match values {
        TryValues::Range { from, to, step } => {
            let count = range_count(*from, *to, *step)?;
            if count > MAX_TRY_VALUES {
                return Err(ScriptError::TooManyValues);
            }
            (
                format!("{{\"from\":{from},\"to\":{to},\"step\":{step}}}"),
                count,
            )
        }
        TryValues::List(lines) => {
            if lines.is_empty() {
                return Err(ScriptError::NoValues);
            }
            if lines.len() > MAX_TRY_LINES {
                return Err(ScriptError::TooManyValues);
            }
            if lines.iter().any(|l| l.len() > MAX_TEMPLATE_INPUT) {
                return Err(ScriptError::InputTooLong);
            }
            let json = serde_json::to_string(lines).map_err(|_| ScriptError::TooLarge)?;
            if json.len() > MAX_SCRIPT_BYTES {
                return Err(ScriptError::TooLarge);
            }
            (json, lines.len() as u64)
        }
    };
    let (stop_when, stop_json) = match stop {
        StopWhen::Returns(v) => {
            if v.len() > MAX_TEMPLATE_INPUT {
                return Err(ScriptError::InputTooLong);
            }
            let value: serde_json::Value =
                serde_json::from_str(v).map_err(|_| ScriptError::BadStopValue)?;
            check_value(&value)?;
            ("returns", js_string(v))
        }
        StopWhen::NoThrow => ("no-throw", String::from("null")),
    };
    let stop_line = if stop_when == "returns" {
        "// It stops at the first return value equal to STOP_JSON."
    } else {
        "// It stops at the first call that doesn't throw."
    };
    let mut s = format!(
        "\
// Try every value: calls the overload with each value in VALUES_JSON (a
// range or a list) in turn, on the class if it is static, else on the
// first live instance. {stop_line}
// It reports progress once a second and yields every 1000 calls.
"
    );
    s.push_str(&target);
    s.push_str(&format!(
        "const MODE = {mode};\nconst VALUES_JSON = {values};\nconst TOTAL = {calls};\n\
         const STOP_WHEN = {when};\nconst STOP_JSON = {stop_json};\n\n",
        mode = js_string(if o.is_static { "static" } else { "instance" }),
        values = js_string(&values_json),
        when = js_string(stop_when),
    ));
    s.push_str(CALL_RUNTIME);
    s.push_str(TRY_MAIN);
    let s = within_cap(s)?;
    let facts = TemplateFacts {
        target: format!("{}.{}", o.class, o.method),
        calls,
        per_second: TRY_CALLS_PER_SECOND,
    };
    Ok((s, facts))
}

#[cfg(test)]
#[path = "script_tests.rs"]
mod tests;
