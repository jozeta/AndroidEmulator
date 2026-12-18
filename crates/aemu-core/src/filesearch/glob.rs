//! Name filters for Search in files: `*` and `?` only, matched on the file's
//! name (not its folder), ASCII case ignored. A pattern that starts with `!`
//! excludes.
#![deny(clippy::indexing_slicing)]

/// The most name filters (include and exclude together).
pub const MAX_GLOBS: usize = 16;
/// The longest name filter, in characters.
pub const MAX_GLOB_CHARS: usize = 256;

/// Characters of a name that the filters look at (device names are at most
/// 255 bytes; a longer, hostile one is matched on its start).
const MAX_NAME_CHARS: usize = 1024;

/// Include and exclude filters, checked and ready to match.
#[derive(Clone, Default)]
pub(crate) struct NameFilter {
    include: Vec<Vec<char>>,
    exclude: Vec<Vec<char>>,
}

impl std::fmt::Debug for NameFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NameFilter")
            .field("include", &self.include.len())
            .field("exclude", &self.exclude.len())
            .finish()
    }
}

fn folded(s: &str) -> Vec<char> {
    s.chars().map(|c| c.to_ascii_lowercase()).collect()
}

impl NameFilter {
    /// The filters; a pattern in `include` that starts with `!` excludes, and
    /// a leading `!` in `exclude` is dropped. Refused: more than
    /// [`MAX_GLOBS`] in all, one over [`MAX_GLOB_CHARS`], an empty one.
    pub(crate) fn new(include: &[String], exclude: &[String]) -> Result<Self, &'static str> {
        if include.len().saturating_add(exclude.len()) > MAX_GLOBS {
            return Err("At most 16 name filters");
        }
        let mut out = Self::default();
        let all = include
            .iter()
            .map(|p| (p, false))
            .chain(exclude.iter().map(|p| (p, true)));
        for (raw, excluding) in all {
            let p = raw.trim();
            if p.chars().count() > MAX_GLOB_CHARS {
                return Err("A name filter can be at most 256 characters");
            }
            let (excluding, body) = match p.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (excluding, p),
            };
            if body.is_empty() {
                return Err("A name filter is empty");
            }
            if excluding {
                out.exclude.push(folded(body));
            } else {
                out.include.push(folded(body));
            }
        }
        Ok(out)
    }

    /// Whether a file of this name is searched: no exclude matches, and an
    /// include matches when there is one.
    pub(crate) fn allows(&self, name: &str) -> bool {
        if self.include.is_empty() && self.exclude.is_empty() {
            return true;
        }
        let name: Vec<char> = name
            .chars()
            .take(MAX_NAME_CHARS)
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if self.exclude.iter().any(|p| glob_match(p, &name)) {
            return false;
        }
        self.include.is_empty() || self.include.iter().any(|p| glob_match(p, &name))
    }
}

/// `*` (any run) and `?` (one character); everything else is literal. The
/// classic one-star backtrack: at most `pattern × name` steps.
fn glob_match(pattern: &[char], name: &[char]) -> bool {
    let (mut p, mut n) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        match (pattern.get(p), name.get(n)) {
            (Some('*'), _) => {
                star = Some((p, n));
                p += 1;
            }
            (Some(pc), Some(nc)) if *pc == '?' || pc == nc => {
                p += 1;
                n += 1;
            }
            _ => match star {
                Some((sp, sn)) => {
                    p = sp + 1;
                    n = sn + 1;
                    star = Some((sp, sn + 1));
                }
                None => return false,
            },
        }
    }
    pattern
        .get(p..)
        .is_some_and(|rest| rest.iter().all(|c| *c == '*'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(inc: &[&str], exc: &[&str]) -> NameFilter {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        NameFilter::new(&s(inc), &s(exc)).unwrap()
    }

    #[test]
    fn star_and_question_mark_match_names() {
        let x = f(&["*.xml", "a?c"], &[]);
        assert!(x.allows("strings.xml"));
        assert!(x.allows("STRINGS.XML"));
        assert!(x.allows("abc"));
        assert!(!x.allows("abbc"));
        assert!(!x.allows("lib.so"));
        // Brackets are plain characters.
        let y = f(&["[a].txt"], &[]);
        assert!(y.allows("[a].txt"));
        assert!(!y.allows("a.txt"));
    }

    #[test]
    fn excludes_win_and_bang_in_include_excludes() {
        let x = f(&["*", "!*.so"], &["*.png"]);
        assert!(x.allows("a.txt"));
        assert!(!x.allows("lib.so"));
        assert!(!x.allows("i.png"));
        // No include: everything not excluded.
        let y = f(&[], &["!*.so"]);
        assert!(y.allows("a.txt") && !y.allows("b.so"));
    }

    #[test]
    fn filter_limits_are_checked() {
        let many: Vec<String> = (0..17).map(|i| format!("*.{i}")).collect();
        assert!(NameFilter::new(&many, &[]).is_err());
        let (a, b) = many.split_at(8);
        assert!(NameFilter::new(a, b.split_at(8).0).is_ok());
        assert!(NameFilter::new(&["a".repeat(257)], &[]).is_err());
        assert!(NameFilter::new(&["a".repeat(256)], &[]).is_ok());
        assert!(NameFilter::new(&["!".to_owned()], &[]).is_err());
        assert!(NameFilter::new(&[" ".to_owned()], &[]).is_err());
    }

    #[test]
    fn many_stars_on_a_long_name_stay_bounded() {
        let x = f(&[&"*a".repeat(128)], &[]);
        let name = "a".repeat(100_000);
        assert!(x.allows(&name));
        assert!(!x.allows(&"b".repeat(100_000)));
    }
}
