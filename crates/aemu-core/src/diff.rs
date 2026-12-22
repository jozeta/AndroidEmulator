//! Compare: a line diff of two texts, and the text form of a flow or a
//! Repeater response that the diff compares.
//!
//! The diff is Myers' O(ND) algorithm in its linear-space form (middle
//! snake, divide and conquer); lines are compared whole. It is bounded:
//! at most [`MAX_DIFF_LINES`] lines a side and [`MAX_DIFF_EDITS`] edits,
//! beyond which the texts are [`Diff::TooDifferent`]. Time is
//! O((N+M)·D) with D ≤ [`MAX_DIFF_EDITS`]; memory is O(N+M) (two V arrays
//! of at most 2·([`MAX_DIFF_EDITS`]+3) entries, the line ids, the result).
//!
//! The text forms are made plain (`sanitize_line`): flows and responses
//! are untrusted network data.

use crate::analysis::{AnalysisBody, body_with_info};
use crate::view::{pretty_json_checked, sha256_hex};
use aemu_adb::sanitize_line;
use aemu_proxy::{FlowDetail, FlowId, FlowState, FlowStore, Header, Side};
use std::collections::HashMap;

/// Lines a side compares at most.
pub const MAX_DIFF_LINES: usize = 20_000;
/// Edits (removed plus added lines) a diff has at most.
pub const MAX_DIFF_EDITS: usize = 5_000;
/// The line after a text body that doesn't end in a line feed.
pub const NO_NEWLINE_AT_END: &str = "[no newline at end]";

/// What a line of the diff is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffOp {
    /// In both texts.
    Same,
    /// Only in the first text.
    Removed,
    /// Only in the second text.
    Added,
}

/// One line of the diff: its line in the first text (`a`) and in the
/// second (`b`), counted from 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffLine {
    pub op: DiffOp,
    pub a: Option<usize>,
    pub b: Option<usize>,
}

/// The diff of two texts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Diff {
    /// Every line of both, in order.
    Lines(Vec<DiffLine>),
    /// Too many lines or edits to compare line by line.
    TooDifferent { a_lines: usize, b_lines: usize },
}

/// The diff of `a` and `b` line by line (see the module).
pub fn line_diff(a: &str, b: &str) -> Diff {
    let (a_text, b_text): (Vec<&str>, Vec<&str>) = (a.lines().collect(), b.lines().collect());
    let too_different = Diff::TooDifferent {
        a_lines: a_text.len(),
        b_lines: b_text.len(),
    };
    if a_text.len() > MAX_DIFF_LINES || b_text.len() > MAX_DIFF_LINES {
        return too_different;
    }
    // Each distinct line gets a number: lines then compare as integers.
    let mut ids: HashMap<&str, u32> = HashMap::new();
    let mut a_ids = Vec::with_capacity(a_text.len());
    let mut b_ids = Vec::with_capacity(b_text.len());
    for (lines, out) in [(&a_text, &mut a_ids), (&b_text, &mut b_ids)] {
        for &l in lines {
            let next = ids.len() as u32;
            out.push(*ids.entry(l).or_insert(next));
        }
    }
    let mut out = Vec::with_capacity(a_ids.len().max(b_ids.len()));
    let mut m = Myers::new(&a_ids, &b_ids);
    if !m.diff(
        0,
        a_ids.len(),
        0,
        b_ids.len(),
        Some(MAX_DIFF_EDITS),
        &mut out,
    ) {
        return too_different;
    }
    // In each run of changes the removed lines come first.
    for run in out.split_mut(|l| l.op == DiffOp::Same) {
        run.sort_by_key(|l| l.op == DiffOp::Added);
    }
    Diff::Lines(out)
}

/// The linear-space Myers algorithm over line ids, with its two V arrays:
/// for each diagonal k, the furthest x reached forward (`fwd`) and
/// backward (`bwd`, counted from the end).
struct Myers<'a> {
    a: &'a [u32],
    b: &'a [u32],
    fwd: Vec<usize>,
    bwd: Vec<usize>,
    /// The index of diagonal 0.
    mid: isize,
}

impl<'a> Myers<'a> {
    fn new(a: &'a [u32], b: &'a [u32]) -> Myers<'a> {
        // A middle snake is found by step ⌈D/2⌉ and no part's D exceeds
        // the whole's (at most MAX_DIFF_EDITS); diagonals reach ±(d+1).
        let half = (a.len() + b.len()).div_ceil(2).min(MAX_DIFF_EDITS / 2 + 1);
        let len = 2 * (half + 2) + 1;
        Myers {
            a,
            b,
            fwd: vec![0; len],
            bwd: vec![0; len],
            mid: (half + 2) as isize,
        }
    }

    fn slot(&self, k: isize) -> usize {
        // Sized for every diagonal a search reaches: a miss is a bug.
        debug_assert!(
            self.mid + k >= 0 && ((self.mid + k) as usize) < self.fwd.len(),
            "diagonal {k} outside the V arrays"
        );
        (self.mid + k).max(0) as usize
    }

    fn get(v: &[usize], i: usize) -> isize {
        v.get(i).copied().unwrap_or(0) as isize
    }

    fn set(v: &mut [usize], i: usize, x: isize) {
        if let Some(s) = v.get_mut(i) {
            *s = x.max(0) as usize;
        }
    }

    fn same(&self, i: usize, j: usize) -> bool {
        matches!((self.a.get(i), self.b.get(j)), (Some(x), Some(y)) if x == y)
    }

    /// Diffs `a[a0..a1]` with `b[b0..b1]` into `out`; `false` (with `out`
    /// half done) when that takes more than `limit` edits.
    fn diff(
        &mut self,
        mut a0: usize,
        mut a1: usize,
        mut b0: usize,
        mut b1: usize,
        limit: Option<usize>,
        out: &mut Vec<DiffLine>,
    ) -> bool {
        // The common start and end.
        while a0 < a1 && b0 < b1 && self.same(a0, b0) {
            out.push(same_line(a0, b0));
            a0 += 1;
            b0 += 1;
        }
        let mut tail = 0;
        while a0 < a1 - tail && b0 < b1 - tail && self.same(a1 - tail - 1, b1 - tail - 1) {
            tail += 1;
        }
        a1 -= tail;
        b1 -= tail;
        let (n, m) = (a1 - a0, b1 - b0);
        if n == 0 || m == 0 {
            if limit.is_some_and(|l| n + m > l) {
                return false;
            }
            out.extend((a0..a1).map(removed_line));
            out.extend((b0..b1).map(added_line));
        } else {
            let Some((x, y, d)) = self.middle_snake(a0, a1, b0, b1, limit.map(|l| l / 2)) else {
                return false;
            };
            if limit.is_some_and(|l| d > l) {
                return false;
            }
            // Both parts are smaller (d ≥ 2 here) and their edits add up
            // to d: they need no limit.
            self.diff(a0, x, b0, y, None, out);
            self.diff(x, a1, y, b1, None, out);
        }
        out.extend((0..tail).map(|t| same_line(a1 + t, b1 + t)));
        true
    }

    /// The middle snake of `a[a0..a1]` and `b[b0..b1]` (both non-empty,
    /// their first and last lines differing): a point on an optimal path
    /// that splits it in two, and the edit distance D. `None` past step
    /// `limit` (D > 2·limit).
    fn middle_snake(
        &mut self,
        a0: usize,
        a1: usize,
        b0: usize,
        b1: usize,
        limit: Option<usize>,
    ) -> Option<(usize, usize, usize)> {
        let (n, m) = ((a1 - a0) as isize, (b1 - b0) as isize);
        let delta = n - m;
        let odd = delta & 1 == 1;
        let one = self.slot(1);
        Self::set(&mut self.fwd, one, 0);
        Self::set(&mut self.bwd, one, 0);
        let mut steps = (n + m + 1) / 2;
        if let Some(l) = limit {
            steps = steps.min(l as isize);
        }
        // Forward diagonal k meets backward diagonal delta − k.
        for d in 0..=steps {
            for k in (-d..=d).rev().step_by(2) {
                let down = Self::get(&self.fwd, self.slot(k + 1));
                let right = Self::get(&self.fwd, self.slot(k - 1));
                let mut x = if k == -d || (k != d && right < down) {
                    down
                } else {
                    right + 1
                };
                let mut y = x - k;
                let (x0, y0) = (x, y);
                while x < n && y < m && self.same(a0 + x as usize, b0 + y as usize) {
                    x += 1;
                    y += 1;
                }
                let slot = self.slot(k);
                Self::set(&mut self.fwd, slot, x);
                if odd
                    && (k - delta).abs() < d
                    && x + Self::get(&self.bwd, self.slot(delta - k)) >= n
                {
                    return Some((
                        a0 + x0.max(0) as usize,
                        b0 + y0.max(0) as usize,
                        (2 * d - 1) as usize,
                    ));
                }
            }
            for k in (-d..=d).rev().step_by(2) {
                let down = Self::get(&self.bwd, self.slot(k + 1));
                let right = Self::get(&self.bwd, self.slot(k - 1));
                let mut x = if k == -d || (k != d && right < down) {
                    down
                } else {
                    right + 1
                };
                let mut y = x - k;
                while x < n && y < m && self.same(a1 - 1 - x as usize, b1 - 1 - y as usize) {
                    x += 1;
                    y += 1;
                }
                let slot = self.slot(k);
                Self::set(&mut self.bwd, slot, x);
                if !odd
                    && (k - delta).abs() <= d
                    && x + Self::get(&self.fwd, self.slot(delta - k)) >= n
                {
                    return Some((
                        a1 - x.clamp(0, n) as usize,
                        b1 - y.clamp(0, m) as usize,
                        (2 * d) as usize,
                    ));
                }
            }
        }
        None
    }
}

fn same_line(a: usize, b: usize) -> DiffLine {
    DiffLine {
        op: DiffOp::Same,
        a: Some(a),
        b: Some(b),
    }
}

fn removed_line(a: usize) -> DiffLine {
    DiffLine {
        op: DiffOp::Removed,
        a: Some(a),
        b: None,
    }
}

fn added_line(b: usize) -> DiffLine {
    DiffLine {
        op: DiffOp::Added,
        a: None,
        b: Some(b),
    }
}

/// The text form of flow `d` that Compare diffs: the request line and
/// headers, a blank line, its body, a blank line, the status and the
/// response headers, a blank line and its body. Every line made plain.
pub fn flow_text(
    d: &FlowDetail,
    req: &AnalysisBody,
    res: &AnalysisBody,
    pretty_json: bool,
) -> String {
    let s = &d.summary;
    let mut out = String::new();
    push_line(&mut out, &format!("{} {}", s.method, s.url()));
    push_headers(&mut out, &d.req_headers);
    out.push('\n');
    push_body(&mut out, req, pretty_json);
    out.push('\n');
    let status = match (s.status, &s.state) {
        (Some(code), _) => format!("HTTP {code}"),
        (None, FlowState::Error(e)) => format!("No response: {e}"),
        (None, FlowState::Pending) => "No response yet".to_string(),
        (None, _) => "No response".to_string(),
    };
    push_line(&mut out, &status);
    push_headers(&mut out, &d.res_headers);
    out.push('\n');
    push_body(&mut out, res, pretty_json);
    out
}

/// Flow `id`'s text form ([`flow_text`]) with its bodies as analysis reads
/// them (decoded, at most `ANALYSIS_BODY` each); `None` when the flow is
/// no longer stored. Blocking: it may read spill files (call it off the
/// UI thread).
pub fn stored_flow_text(store: &FlowStore, id: FlowId, pretty_json: bool) -> Option<String> {
    let d = store.detail(id)?;
    let req = body_with_info(store, id, Side::Request, &d.req_body);
    let res = body_with_info(store, id, Side::Response, &d.res_body);
    Some(flow_text(&d, &req, &res, pretty_json))
}

/// The text form of a Repeater response: its head (status line and
/// headers), a blank line and its body (`body` as shown: decoded when it
/// was). Every line made plain.
pub fn response_text(head: &str, body: &[u8], pretty_json: bool) -> String {
    let mut out = String::new();
    for line in head.lines().filter(|l| !l.is_empty()) {
        push_line(&mut out, line);
    }
    out.push('\n');
    let body = match std::str::from_utf8(body) {
        _ if body.is_empty() => AnalysisBody::Empty,
        Ok(t) => AnalysisBody::Text(t.to_owned()),
        Err(_) => AnalysisBody::Bytes(body.to_vec()),
    };
    push_body(&mut out, &body, pretty_json);
    out
}

/// `line` made plain (tabs kept), then a line break.
fn push_line(out: &mut String, line: &str) {
    out.push_str(&sanitize_line(line, true));
    out.push('\n');
}

fn push_headers(out: &mut String, headers: &[Header]) {
    for h in headers {
        push_line(
            out,
            &format!("{}: {}", h.name, String::from_utf8_lossy(&h.value)),
        );
    }
}

/// A body's lines: text (indented when it is JSON and `pretty_json`), or
/// one line saying it is binary (its size and SHA-256) or can't be read.
fn push_body(out: &mut String, body: &AnalysisBody, pretty_json: bool) {
    let binary = |out: &mut String, bytes: &[u8]| {
        push_line(
            out,
            &format!(
                "[binary body: {} bytes, sha256 {}]",
                bytes.len(),
                sha256_hex(bytes)
            ),
        );
    };
    match body {
        AnalysisBody::Empty => {}
        AnalysisBody::Text(t)
            if t.chars()
                .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n')) =>
        {
            binary(out, t.as_bytes());
        }
        AnalysisBody::Text(t) => {
            // Only JSON is indented (the indenter would join other text's
            // lines).
            let pretty = if pretty_json {
                pretty_json_checked(t)
            } else {
                None
            };
            let text = pretty.as_deref().unwrap_or(t);
            // Split on line feeds only: a carriage return before one stays
            // and shows as `␍` (`sanitize_line`), so CRLF and LF differ.
            let text = text.strip_suffix('\n').unwrap_or(text);
            for line in text.split('\n') {
                push_line(out, line);
            }
            // The body's own ending, also when indented.
            if !t.ends_with('\n') {
                push_line(out, NO_NEWLINE_AT_END);
            }
        }
        AnalysisBody::Bytes(b) => binary(out, b),
        AnalysisBody::Unsearchable(why) => push_line(out, &format!("[body not readable: {why}]")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_proxy::{BodyInfo, EditMark, FlowSummary, Origin, Protocol, Transport};

    /// The edits of `diff` (removed plus added lines).
    fn edits(diff: &Diff) -> usize {
        match diff {
            Diff::Lines(l) => l.iter().filter(|l| l.op != DiffOp::Same).count(),
            Diff::TooDifferent { .. } => usize::MAX,
        }
    }

    /// The longest common subsequence of the lines, by dynamic
    /// programming (the bound a minimal diff meets).
    fn lcs(a: &str, b: &str) -> usize {
        let (a, b): (Vec<&str>, Vec<&str>) = (a.lines().collect(), b.lines().collect());
        let mut t = vec![vec![0usize; b.len() + 1]; a.len() + 1];
        for i in (0..a.len()).rev() {
            for j in (0..b.len()).rev() {
                t[i][j] = if a[i] == b[j] {
                    t[i + 1][j + 1] + 1
                } else {
                    t[i + 1][j].max(t[i][j + 1])
                };
            }
        }
        t[0][0]
    }

    /// The diff rebuilds both texts: its `a` lines in order are `a`, its
    /// `b` lines are `b`, and a same line is equal on both sides.
    fn check_valid(a: &str, b: &str, diff: &Diff) {
        let Diff::Lines(lines) = diff else {
            panic!("too different")
        };
        let (al, bl): (Vec<&str>, Vec<&str>) = (a.lines().collect(), b.lines().collect());
        let got_a: Vec<usize> = lines.iter().filter_map(|l| l.a).collect();
        let got_b: Vec<usize> = lines.iter().filter_map(|l| l.b).collect();
        assert_eq!(got_a, (0..al.len()).collect::<Vec<_>>());
        assert_eq!(got_b, (0..bl.len()).collect::<Vec<_>>());
        for l in lines {
            match l.op {
                DiffOp::Same => assert_eq!(al[l.a.unwrap()], bl[l.b.unwrap()]),
                DiffOp::Removed => assert!(l.a.is_some() && l.b.is_none()),
                DiffOp::Added => assert!(l.a.is_none() && l.b.is_some()),
            }
        }
    }

    fn ops(diff: &Diff) -> Vec<DiffOp> {
        match diff {
            Diff::Lines(l) => l.iter().map(|l| l.op).collect(),
            Diff::TooDifferent { .. } => panic!("too different"),
        }
    }

    #[test]
    fn identical_texts_are_all_same() {
        let t = "a\nb\nc\n";
        let d = line_diff(t, t);
        assert_eq!(ops(&d), vec![DiffOp::Same; 3]);
        check_valid(t, t, &d);
        assert_eq!(line_diff("", ""), Diff::Lines(vec![]));
    }

    #[test]
    fn one_changed_line_is_removed_then_added() {
        let (a, b) = ("a\nb\nc", "a\nB\nc");
        let d = line_diff(a, b);
        assert_eq!(
            d,
            Diff::Lines(vec![
                DiffLine {
                    op: DiffOp::Same,
                    a: Some(0),
                    b: Some(0)
                },
                DiffLine {
                    op: DiffOp::Removed,
                    a: Some(1),
                    b: None
                },
                DiffLine {
                    op: DiffOp::Added,
                    a: None,
                    b: Some(1)
                },
                DiffLine {
                    op: DiffOp::Same,
                    a: Some(2),
                    b: Some(2)
                },
            ])
        );
    }

    #[test]
    fn insertions_at_both_ends() {
        let (a, b) = ("m\nn", "x\ny\nm\nn\nz");
        let d = line_diff(a, b);
        use DiffOp::*;
        assert_eq!(ops(&d), vec![Added, Added, Same, Same, Added]);
        check_valid(a, b, &d);
        // And the other way round: removals at both ends.
        let d = line_diff(b, a);
        assert_eq!(ops(&d), vec![Removed, Removed, Same, Same, Removed]);
        check_valid(b, a, &d);
        // One side empty.
        assert_eq!(ops(&line_diff("", "a\nb")), vec![Added, Added]);
        assert_eq!(ops(&line_diff("a\nb", "")), vec![Removed, Removed]);
    }

    #[test]
    fn diff_is_minimal_on_known_cases() {
        let cases = [
            // Myers' paper: ABCABBA against CBABAC (D = 5).
            ("A\nB\nC\nA\nB\nB\nA", "C\nB\nA\nB\nA\nC"),
            ("a\nb\nc\nd\ne\nf", "a\nx\nc\ny\ne\nz"),
            ("1\n2\n3\n4\n5\n6\n7\n8", "8\n7\n6\n5\n4\n3\n2\n1"),
            ("x\na\nb\nx\nc\nd\nx", "a\nx\nb\nc\nx\nd"),
            (
                "{\n  \"a\": 1,\n  \"b\": 2\n}",
                "{\n  \"b\": 2,\n  \"a\": 1,\n  \"c\": 3\n}",
            ),
        ];
        for (a, b) in cases {
            let d = line_diff(a, b);
            check_valid(a, b, &d);
            let bound = a.lines().count() + b.lines().count() - 2 * lcs(a, b);
            assert_eq!(edits(&d), bound, "{a:?} / {b:?}");
        }
        // And many small random ones (a fixed generator).
        let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        for _ in 0..400 {
            let mut text = |len: u64| -> String {
                (0..next(len))
                    .map(|_| ((b'a' + next(4) as u8) as char).to_string())
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            let (a, b) = (text(14), text(14));
            let d = line_diff(&a, &b);
            check_valid(&a, &b, &d);
            let bound = a.lines().count() + b.lines().count() - 2 * lcs(&a, &b);
            assert_eq!(edits(&d), bound, "{a:?} / {b:?}");
        }
    }

    #[test]
    fn too_many_lines_is_too_different() {
        let long: String = "x\n".repeat(MAX_DIFF_LINES + 1);
        assert_eq!(
            line_diff(&long, "x"),
            Diff::TooDifferent {
                a_lines: MAX_DIFF_LINES + 1,
                b_lines: 1
            }
        );
        assert!(matches!(line_diff("x", &long), Diff::TooDifferent { .. }));
        // Exactly the limit still compares.
        let max: String = "x\n".repeat(MAX_DIFF_LINES);
        assert!(matches!(line_diff(&max, &max), Diff::Lines(_)));
    }

    #[test]
    fn too_many_edits_is_too_different() {
        let a: String = (0..3000).map(|i| format!("a{i}\n")).collect();
        let b: String = (0..3000).map(|i| format!("b{i}\n")).collect();
        // 6000 edits.
        assert_eq!(
            line_diff(&a, &b),
            Diff::TooDifferent {
                a_lines: 3000,
                b_lines: 3000
            }
        );
        // Exactly the limit still compares.
        let a: String = (0..2500).map(|i| format!("a{i}\n")).collect();
        let b: String = (0..2500).map(|i| format!("b{i}\n")).collect();
        let d = line_diff(&a, &b);
        assert_eq!(edits(&d), MAX_DIFF_EDITS);
        // One more is too many (odd and even distances both counted).
        let b1 = format!("{b}extra\n");
        assert!(matches!(line_diff(&a, &b1), Diff::TooDifferent { .. }));
    }

    #[test]
    fn crlf_only_difference_is_shown() {
        let head = "HTTP/1.1 200 OK\r\n";
        let crlf = response_text(head, b"a\r\nb\r\n", false);
        let lf = response_text(head, b"a\nb\n", false);
        // The carriage return stays visible at the line's end.
        assert!(crlf.ends_with("\na\u{240d}\nb\u{240d}\n"), "{crlf:?}");
        assert!(lf.ends_with("\na\nb\n"), "{lf:?}");
        let d = line_diff(&crlf, &lf);
        assert_eq!(edits(&d), 4, "both body lines changed");
        check_valid(&crlf, &lf, &d);
    }

    #[test]
    fn missing_final_newline_is_shown() {
        let head = "HTTP/1.1 200 OK\r\n";
        let without = response_text(head, b"a\nb", false);
        let with = response_text(head, b"a\nb\n", false);
        assert!(
            without.ends_with("\na\nb\n[no newline at end]\n"),
            "{without:?}"
        );
        assert!(!with.contains("[no newline at end]"), "{with:?}");
        assert_eq!(edits(&line_diff(&without, &with)), 1);
        // Indenting JSON keeps the body's own ending.
        let json = response_text(head, b"{\"a\":1}\n", true);
        assert!(json.ends_with("\n{\n  \"a\": 1\n}\n"), "{json:?}");
        let json = response_text(head, b"{\"a\":1}", true);
        assert!(json.ends_with("\n}\n[no newline at end]\n"), "{json:?}");
        // Text that only starts like JSON is left as it is.
        let log = response_text(head, b"[INFO] a\n  b\n", true);
        assert!(log.ends_with("\n[INFO] a\n  b\n"), "{log:?}");
    }

    #[test]
    fn diff_near_the_cap_is_fast() {
        let a: Vec<String> = (0..MAX_DIFF_LINES).map(|i| format!("line {i}")).collect();
        let mut b = a.clone();
        for i in (0..MAX_DIFF_LINES).step_by(8) {
            b[i] = format!("changed {i}");
        }
        let (a, b) = (a.join("\n"), b.join("\n"));
        let start = std::time::Instant::now();
        let d = line_diff(&a, &b);
        let took = start.elapsed();
        assert_eq!(edits(&d), MAX_DIFF_EDITS);
        assert!(took < std::time::Duration::from_secs(1), "{took:?}");
    }

    #[test]
    fn diff_of_20000_lines_is_fast() {
        let a: Vec<String> = (0..MAX_DIFF_LINES).map(|i| format!("line {i}")).collect();
        let mut b = a.clone();
        for i in (0..MAX_DIFF_LINES).step_by(1000) {
            b[i] = format!("changed {i}");
        }
        let (a, b) = (a.join("\n"), b.join("\n"));
        let start = std::time::Instant::now();
        let d = line_diff(&a, &b);
        let took = start.elapsed();
        assert_eq!(edits(&d), 40);
        check_valid(&a, &b, &d);
        assert!(took < std::time::Duration::from_millis(300), "{took:?}");
    }

    fn detail(req_headers: &[(&str, &str)], status: Option<u16>) -> FlowDetail {
        let headers = |h: &[(&str, &str)]| {
            h.iter()
                .map(|(n, v)| Header {
                    name: (*n).into(),
                    value: v.as_bytes().to_vec(),
                })
                .collect::<Vec<_>>()
        };
        FlowDetail {
            summary: FlowSummary {
                id: FlowId(7),
                seq: 7,
                conn: 1,
                started: time::OffsetDateTime::UNIX_EPOCH,
                device: "dev".into(),
                package: None,
                method: "POST".into(),
                scheme: "https".into(),
                host: "api.test".into(),
                path: "/v1/x?y=1".into(),
                status,
                content_type: None,
                req_size: 0,
                res_size: 0,
                duration_ms: None,
                state: FlowState::Complete,
                transport: Transport::Tcp,
                protocol: Some(Protocol::Http1),
                origin: Origin::Device,
                req_edit: EditMark::default(),
                res_edit: EditMark::default(),
                app_source: aemu_proxy::AppSource::Inferred,
                ws_messages: 0,
            },
            req_headers: headers(req_headers),
            res_headers: headers(&[("content-type", "image/png")]),
            headers_truncated: false,
            req_body: BodyInfo::default(),
            res_body: BodyInfo::default(),
            req_original: None,
            res_original: None,
            rules_applied: vec![],
            req_hold: None,
            res_hold: None,
            trailers: vec![],
        }
    }

    #[test]
    fn flow_text_marks_binary_bodies() {
        let png = vec![0x89, b'P', b'N', b'G', 0, 0xff, 0xfe];
        let d = detail(&[("x-a", "1\u{1b}[31m")], Some(200));
        let text = flow_text(
            &d,
            &AnalysisBody::Text("{\"a\":1}".into()),
            &AnalysisBody::Bytes(png.clone()),
            true,
        );
        assert!(
            text.starts_with("POST https://api.test/v1/x?y=1\n"),
            "{text}"
        );
        // Made plain: no escape character reaches the text.
        assert!(!text.contains('\u{1b}'), "{text}");
        assert!(text.contains("x-a: 1\u{241b}[31m"), "{text}");
        // Pretty JSON.
        assert!(text.contains("{\n  \"a\": 1\n}"), "{text}");
        assert!(text.contains("HTTP 200"), "{text}");
        let marker = format!("[binary body: 7 bytes, sha256 {}]", sha256_hex(&png));
        assert!(text.contains(&marker), "{text}");
        // Without Pretty JSON the body is as sent.
        let raw = flow_text(
            &d,
            &AnalysisBody::Text("{\"a\":1}".into()),
            &AnalysisBody::Empty,
            false,
        );
        assert!(raw.contains("\n{\"a\":1}\n"), "{raw}");
        // A text with control characters counts as binary too.
        let nul = flow_text(
            &d,
            &AnalysisBody::Text("a\0b".into()),
            &AnalysisBody::Unsearchable("no longer stored"),
            false,
        );
        assert!(nul.contains("[binary body: 3 bytes, sha256 "), "{nul}");
        assert!(
            nul.contains("[body not readable: no longer stored]"),
            "{nul}"
        );
        // Repeater responses.
        let r = response_text("HTTP/1.1 200 OK\r\ncontent-type: x\r\n", &png, false);
        assert!(r.starts_with("HTTP/1.1 200 OK\ncontent-type: x\n"), "{r}");
        assert!(r.contains(&marker), "{r}");
        // Pretty JSON leaves a text that isn't JSON as it is.
        let plain = response_text("HTTP/1.1 200 OK\r\n", b"a\nb c\n", true);
        assert!(plain.ends_with("\na\nb c\n"), "{plain}");
    }
}
