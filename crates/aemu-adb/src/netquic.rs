//! Blocking QUIC (UDP 443) on a Research device while its traffic goes
//! through the proxy, so apps fall back to TCP, which the proxy sees.
//!
//! As root, an own chain `AEMU_QUIC` rejects outgoing UDP to port 443 and is
//! hooked into `OUTPUT`, for IPv4 (`iptables`) and IPv6 (`ip6tables`). Each
//! rule is checked with `-C` before it is added, so applying it again (after a
//! snapshot load, a second Enable) never stacks rules. The rules live in the
//! kernel only: a reboot removes them. Fixed script text, no values.

/// Adds the chain and its hook (idempotent). Exits non-zero, naming the
/// table on stderr, when a rule can't be added.
const BLOCK_SH: &str = r#"[ "$(id -u)" = 0 ] || { echo "not root" >&2; exit 1; }
for t in iptables ip6tables; do
  "$t" -w -N AEMU_QUIC 2>/dev/null
  "$t" -w -C AEMU_QUIC -p udp --dport 443 -j REJECT 2>/dev/null ||
    "$t" -w -A AEMU_QUIC -p udp --dport 443 -j REJECT ||
    { echo "$t: the UDP 443 rule can't be added" >&2; exit 1; }
  "$t" -w -C OUTPUT -j AEMU_QUIC 2>/dev/null ||
    "$t" -w -I OUTPUT -j AEMU_QUIC ||
    { echo "$t: the chain can't be hooked into OUTPUT" >&2; exit 1; }
done"#;

/// Removes the hook (every copy, at most 8) and the chain. What isn't
/// there is fine; only a hook that stays is an error.
const UNBLOCK_SH: &str = r#"[ "$(id -u)" = 0 ] || { echo "not root" >&2; exit 1; }
for t in iptables ip6tables; do
  n=0
  while [ "$n" -lt 8 ] && "$t" -w -D OUTPUT -j AEMU_QUIC 2>/dev/null; do n=$((n + 1)); done
  "$t" -w -F AEMU_QUIC 2>/dev/null
  "$t" -w -X AEMU_QUIC 2>/dev/null
  if "$t" -w -C OUTPUT -j AEMU_QUIC 2>/dev/null; then
    echo "$t: the chain is still hooked into OUTPUT" >&2; exit 1
  fi
done
exit 0"#;

/// The device-shell arguments (`sh -c <script>`, run as root) that turn the
/// QUIC block on or off. Both are idempotent.
pub fn quic_block_args(on: bool) -> Vec<String> {
    let script = if on { BLOCK_SH } else { UNBLOCK_SH };
    ["sh", "-c", script].map(str::to_owned).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_args_check_before_they_insert() {
        let on = quic_block_args(true);
        assert_eq!(on[..2], ["sh", "-c"]);
        let s = &on[2];
        for (check, add) in [
            ("-C AEMU_QUIC -p udp --dport 443 -j REJECT", "-A AEMU_QUIC"),
            ("-C OUTPUT -j AEMU_QUIC", "-I OUTPUT -j AEMU_QUIC"),
        ] {
            let (c, a) = (s.find(check).unwrap(), s.find(add).unwrap());
            assert!(c < a, "{check} before {add}");
        }
        assert!(s.contains("ip6tables"));
        assert!(!quic_block_args(false)[2].contains("-I "));
    }

    /// A fake `iptables`/`ip6tables` keeping its rules in `$STATE/<name>`,
    /// and an `id` that says root.
    #[cfg(unix)]
    fn fake_bin(dir: &std::path::Path) -> std::path::PathBuf {
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let tables = r#"f="$STATE/$(basename "$0")"; touch "$f"
[ "$1" = -w ] && shift
op=$1; chain=$2; shift 2; rule="$chain $*"
echo "$(basename "$0") $op $rule" >> "$STATE/log"
case "$op" in
  -N) grep -qxF "chain $chain" "$f" && exit 1; echo "chain $chain" >> "$f" ;;
  -C) grep -qxF "$rule" "$f" ;;
  -A|-I) echo "$rule" >> "$f" ;;
  -D) grep -qxF "$rule" "$f" || exit 1
      awk -v r="$rule" 'd || $0 != r { print; next } { d = 1 }' "$f" > "$f.n"; mv "$f.n" "$f" ;;
  -F) grep -v "^$chain " "$f" > "$f.n"; mv "$f.n" "$f" ;;
  -X) grep -vxF "chain $chain" "$f" > "$f.n"; mv "$f.n" "$f" ;;
esac"#;
        for name in ["iptables", "ip6tables"] {
            aemu_testkit::scripts::write_script(&bin, name, tables);
        }
        aemu_testkit::scripts::write_script(&bin, "id", "echo 0");
        bin
    }

    #[cfg(unix)]
    fn run(args: &[String], bin: &std::path::Path, state: &std::path::Path) -> bool {
        let path = format!("{}:/usr/bin:/bin", bin.display());
        std::process::Command::new(&args[0])
            .args(&args[1..])
            .env("PATH", path)
            .env("STATE", state)
            .status()
            .unwrap()
            .success()
    }

    #[cfg(unix)]
    #[test]
    fn quic_args_are_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake_bin(tmp.path());
        let state = tmp.path();
        let rules = |name: &str| std::fs::read_to_string(state.join(name)).unwrap_or_default();
        assert!(run(&quic_block_args(true), &bin, state));
        let once = (rules("iptables"), rules("ip6tables"));
        assert!(run(&quic_block_args(true), &bin, state));
        assert_eq!(
            (rules("iptables"), rules("ip6tables")),
            once,
            "nothing stacked"
        );
        for table in ["iptables", "ip6tables"] {
            let text = rules(table);
            assert_eq!(text.matches("OUTPUT -j AEMU_QUIC").count(), 1, "{text}");
            assert_eq!(
                text.matches("AEMU_QUIC -p udp --dport 443 -j REJECT")
                    .count(),
                1,
                "{text}"
            );
        }
        assert!(run(&quic_block_args(false), &bin, state));
        assert!(
            run(&quic_block_args(false), &bin, state),
            "off twice is fine"
        );
        for table in ["iptables", "ip6tables"] {
            assert_eq!(rules(table).trim(), "", "{table} empty again");
        }
    }
}
