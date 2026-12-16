//! Device firewall rules on a Research device (root):
//!
//! - **QUIC block:** UDP 443 is refused while traffic goes through the
//!   proxy, so apps fall back to TCP, which the proxy sees.
//! - **Host isolation:** inside the emulator `10.0.2.2` is this computer's
//!   loopback, so an app on the device could reach the private adb server,
//!   the emulator consoles and gRPC ports and the proxy's internal ports.
//!   The `AEMU_HOST` chain refuses those (always), or everything on
//!   `10.0.2.2` but the device's own proxy listener (while the proxy is on).
//!
//! QUIC:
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

/// The host as the emulator's guest sees it.
const HOST: &str = "10.0.2.2";

/// The device-shell arguments (`sh -c <script>`, run as root) that set the
/// host isolation rules, replacing whatever set was there:
///
/// - `allow_only: None`: TCP and UDP to `10.0.2.2` are refused on
///   `adb_port` and every range in `blocked` (inclusive).
/// - `allow_only: Some(ports)`: TCP to `10.0.2.2` is allowed only on
///   `ports` (the proxy listener; two while it moves), everything else
///   (TCP and UDP) refused.
///
/// The new set is built in `AEMU_HOST_NEXT` and hooked in before the old
/// chain is unhooked and removed, then renamed `AEMU_HOST`: there is never
/// a moment without rules. Idempotent. Only numbers from here go into the
/// script.
pub fn host_isolation_args(
    adb_port: u16,
    blocked: &[(u16, u16)],
    allow_only: Option<&[u16]>,
) -> Vec<String> {
    let mut rules = Vec::new();
    match allow_only {
        Some(ports) => {
            for p in ports {
                rules.push(format!("-p tcp --dport {p} -j RETURN"));
            }
            rules.push("-p tcp -j REJECT".to_owned());
            rules.push("-p udp -j REJECT".to_owned());
        }
        None => {
            let ranges = std::iter::once((adb_port, adb_port)).chain(blocked.iter().copied());
            for (lo, hi) in ranges {
                let (lo, hi) = (lo.min(hi), lo.max(hi));
                let spec = if lo == hi {
                    lo.to_string()
                } else {
                    format!("{lo}:{hi}")
                };
                for proto in ["tcp", "udp"] {
                    rules.push(format!("-p {proto} --dport {spec} -j REJECT"));
                }
            }
        }
    }
    let mut script = String::from(
        r#"[ "$(id -u)" = 0 ] || { echo "not root" >&2; exit 1; }
t=iptables
fail() { echo "$t: $1" >&2; exit 1; }
"$t" -w -N AEMU_HOST_NEXT 2>/dev/null
"$t" -w -F AEMU_HOST_NEXT || fail "the new chain can't be made"
"#,
    );
    for rule in &rules {
        script.push_str(&format!(
            "\"$t\" -w -A AEMU_HOST_NEXT {rule} || fail \"a rule can't be added\"\n"
        ));
    }
    script.push_str(&format!(
        r#""$t" -w -C OUTPUT -d {HOST} -j AEMU_HOST_NEXT 2>/dev/null ||
  "$t" -w -I OUTPUT -d {HOST} -j AEMU_HOST_NEXT || fail "the new chain can't be hooked into OUTPUT"
{REMOVE_OLD}"$t" -w -E AEMU_HOST_NEXT AEMU_HOST || fail "the new chain can't be renamed"
"#
    ));
    ["sh".to_owned(), "-c".to_owned(), script].to_vec()
}

/// Unhooks (every copy, at most 8) and removes `AEMU_HOST`; an error when
/// it stays.
const REMOVE_OLD: &str = r#"n=0
while [ "$n" -lt 8 ] && "$t" -w -D OUTPUT -d 10.0.2.2 -j AEMU_HOST 2>/dev/null; do n=$((n + 1)); done
"$t" -w -F AEMU_HOST 2>/dev/null
"$t" -w -X AEMU_HOST 2>/dev/null
if "$t" -w -C OUTPUT -d 10.0.2.2 -j AEMU_HOST 2>/dev/null; then fail "the old chain is still hooked"; fi
"#;

/// The device-shell arguments that remove the host isolation rules (also a
/// half-made new chain). Idempotent.
pub fn host_isolation_off_args() -> Vec<String> {
    let script = format!(
        r#"[ "$(id -u)" = 0 ] || {{ echo "not root" >&2; exit 1; }}
t=iptables
fail() {{ echo "$t: $1" >&2; exit 1; }}
{REMOVE_OLD}n=0
while [ "$n" -lt 8 ] && "$t" -w -D OUTPUT -d 10.0.2.2 -j AEMU_HOST_NEXT 2>/dev/null; do n=$((n + 1)); done
"$t" -w -F AEMU_HOST_NEXT 2>/dev/null
"$t" -w -X AEMU_HOST_NEXT 2>/dev/null
exit 0"#
    );
    ["sh".to_owned(), "-c".to_owned(), script].to_vec()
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
  -E) grep -qxF "chain $1" "$f" && exit 1
      sed -e "s/^chain $chain\$/chain $1/" -e "s/^$chain /$1 /" -e "s/-j $chain\$/-j $1/" "$f" > "$f.n"; mv "$f.n" "$f" ;;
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

    #[cfg(unix)]
    fn table(state: &std::path::Path) -> Vec<String> {
        std::fs::read_to_string(state.join("iptables"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    #[cfg(unix)]
    #[test]
    fn host_isolation_blocks_our_ports_and_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake_bin(tmp.path());
        let state = tmp.path();
        let base = host_isolation_args(5037, &[(5554, 5683), (8554, 8682)], None);
        assert!(run(&base, &bin, state));
        let want = [
            "OUTPUT -d 10.0.2.2 -j AEMU_HOST",
            "chain AEMU_HOST",
            "AEMU_HOST -p tcp --dport 5037 -j REJECT",
            "AEMU_HOST -p udp --dport 5037 -j REJECT",
            "AEMU_HOST -p tcp --dport 5554:5683 -j REJECT",
            "AEMU_HOST -p udp --dport 5554:5683 -j REJECT",
            "AEMU_HOST -p tcp --dport 8554:8682 -j REJECT",
            "AEMU_HOST -p udp --dport 8554:8682 -j REJECT",
        ];
        let mut got = table(state);
        got.sort();
        let mut sorted = want.map(str::to_owned).to_vec();
        sorted.sort();
        assert_eq!(got, sorted);
        assert!(run(&base, &bin, state), "again");
        let mut again = table(state);
        again.sort();
        assert_eq!(again, sorted, "nothing stacked");
        // No IPv6 rules: 10.0.2.2 is IPv4 only.
        assert_eq!(
            std::fs::read_to_string(state.join("ip6tables")).unwrap_or_default(),
            ""
        );
    }

    #[cfg(unix)]
    #[test]
    fn host_isolation_allows_only_the_listener_while_the_proxy_is_on() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake_bin(tmp.path());
        let state = tmp.path();
        assert!(run(
            &host_isolation_args(5037, &[(5554, 5683)], None),
            &bin,
            state
        ));
        assert!(run(
            &host_isolation_args(5037, &[(5554, 5683)], Some(&[41000])),
            &bin,
            state
        ));
        let rules: Vec<String> = table(state)
            .into_iter()
            .filter(|r| r.starts_with("AEMU_HOST "))
            .collect();
        assert_eq!(
            rules,
            [
                "AEMU_HOST -p tcp --dport 41000 -j RETURN",
                "AEMU_HOST -p tcp -j REJECT",
                "AEMU_HOST -p udp -j REJECT",
            ]
        );
        assert_eq!(
            table(state)
                .iter()
                .filter(|r| r.starts_with("OUTPUT"))
                .count(),
            1
        );
        // The new chain was hooked in before the old one was unhooked.
        let log = std::fs::read_to_string(state.join("log")).unwrap();
        let second = log
            .rfind("-I OUTPUT -d 10.0.2.2 -j AEMU_HOST_NEXT")
            .unwrap();
        let unhook = log.rfind("-D OUTPUT -d 10.0.2.2 -j AEMU_HOST").unwrap();
        assert!(second < unhook, "{log}");
        // Two ports while the listener moves.
        assert!(run(
            &host_isolation_args(5037, &[], Some(&[41000, 42000])),
            &bin,
            state
        ));
        assert_eq!(
            table(state)
                .iter()
                .filter(|r| r.contains("-j RETURN"))
                .count(),
            2
        );
    }

    #[cfg(unix)]
    #[test]
    fn host_isolation_is_removed_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake_bin(tmp.path());
        let state = tmp.path();
        assert!(run(
            &host_isolation_args(5037, &[(5554, 5683)], None),
            &bin,
            state
        ));
        assert!(run(&host_isolation_off_args(), &bin, state));
        assert!(run(&host_isolation_off_args(), &bin, state), "twice");
        assert_eq!(table(state), Vec::<String>::new());
    }

    #[test]
    fn host_isolation_script_holds_only_numbers_from_rust() {
        let s = &host_isolation_args(5037, &[(5683, 5554)], None)[2];
        // A reversed range is put in order.
        assert!(s.contains("--dport 5554:5683"), "{s}");
        assert!(!s.contains("ip6tables"));
    }
}
