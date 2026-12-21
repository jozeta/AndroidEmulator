//! Custom scripts: the limits and name rule the core's script store and
//! [`script_bundle`](crate::script_bundle) share, and the hook templates
//! (M6 decision 2).
//!
//! Every input of a template (a class, method, parameter type, library or
//! symbol name, from the workbench and so from an APK) is hostile: it goes
//! into the generated script only as a JSON string literal on its own
//! `const` line (control, line-separator and invisible format characters
//! escaped as `\uXXXX`), never as code and never into a comment. Inputs
//! are cut to [`MAX_TEMPLATE_INPUT`] chars and [`MAX_TEMPLATE_PARAMS`]
//! parameters. Nothing here logs.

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

/// The *Native export hook* template: waits up to 30 s for the library to
/// load, then attaches to the symbol (an export, else any symbol Frida
/// finds) and logs each call and return value, with a commented
/// `retval.replace(1)`. Frida 17's API only (no static `Module` lookups).
pub fn native_hook_template(lib: &str, symbol: &str) -> String {
    format!(
        "\
// Native hook: waits up to 30 s for the library, then logs each call.
const LIB = {lib};
const SYMBOL = {symbol};
const WAIT_MS = 30000;
const started = Date.now();

function attach () {{
  const module = Process.findModuleByName(LIB);
  if (module === null) {{
    if (Date.now() - started < WAIT_MS) {{
      setTimeout(attach, 200);
    }} else {{
      console.log(LIB + ' was not loaded within 30 s');
    }}
    return;
  }}
  let address = module.findExportByName(SYMBOL);
  if (address === null) {{
    address = module.findSymbolByName(SYMBOL);
  }}
  if (address === null) {{
    console.log(SYMBOL + ' was not found in ' + LIB);
    return;
  }}
  Interceptor.attach(address, {{
    onEnter (args) {{
      console.log(SYMBOL + ' called');
    }},
    onLeave (retval) {{
      console.log(SYMBOL + ' returned ' + retval);
      // retval.replace(1);
    }}
  }});
  console.log('Hooked ' + LIB + '!' + SYMBOL + ' at ' + address);
}}

attach();
",
        lib = input(lib),
        symbol = input(symbol),
    )
}

#[cfg(test)]
#[path = "script_tests.rs"]
mod tests;
