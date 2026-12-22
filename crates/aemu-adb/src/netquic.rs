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

/// The host's loopback as the emulator's guest sees it: IPv4, and the
/// slirp IPv6 host alias.
pub(crate) const HOST_V4: &str = "10.0.2.2";
const HOST_V6: &str = "fec0::2";
/// The emulator's DNS aliases (the host's first to fourth DNS servers);
/// slirp forwards them on any port, to a loopback resolver too.
const DNS_V4: [&str; 4] = ["10.0.2.3", "10.0.2.4", "10.0.2.5", "10.0.2.6"];
/// The IPv6 DNS alias.
const DNS_V6: &str = "fec0::3";
/// The user's own adb server (Android Studio, the SDK): it may be trusted
/// by our devices.
const USER_ADB_PORT: u16 = 5037;
/// The OS-assigned (ephemeral) ports of macOS and Windows: every port the
/// proxy engine binds (listeners, inner and one-shot dial ports) is one.
pub const EPHEMERAL_PORTS: (u16, u16) = (49152, 65535);

/// The device-shell arguments (`sh -c <script>`, run as root) that set the
/// host isolation rules, replacing whatever set was there. For the host
/// alias (`10.0.2.2`, and `fec0::2` with `ip6tables`):
///
/// - `allow_only: None`: TCP and UDP are refused on `adb_port`, 5037, the
///   ephemeral range and every range in `blocked` (inclusive); other ports
///   (a developer's own backend) stay reachable.
/// - `allow_only: Some(ports)`: TCP is allowed only on `ports` (the proxy
///   listener; two while it moves), everything else refused.
///
/// The DNS aliases `10.0.2.3`–`10.0.2.6` (and `fec0::3`) are refused
/// everything but port 53 in both modes.
///
/// The IPv4 table is done first: a failure in the IPv6 one (no
/// `ip6tables`) leaves the IPv4 rules in force and ends with an
/// `ip6tables: ` line on stderr (see [`host_isolation_ipv6_failure`]).
///
/// Per table, the new set is built in `AEMU_HOST_NEXT` and hooked in before
/// the old chain is unhooked and removed, then renamed `AEMU_HOST`: there
/// is never a moment without rules. Idempotent. Only numbers and fixed
/// addresses from here go into the script.
pub fn host_isolation_args(
    adb_port: u16,
    blocked: &[(u16, u16)],
    allow_only: Option<&[u16]>,
) -> Vec<String> {
    host_isolation_owned_args(adb_port, blocked, allow_only, &[])
}

/// [`host_isolation_args`] that, while the proxy is on (`allow_only` set),
/// also lets each `(uid, port)` of `owned` through, for that uid only
/// (`-m owner --uid-owner`): a redirected app reaches its own pair of
/// transparent listeners and no other app does (D21.8).
pub fn host_isolation_owned_args(
    adb_port: u16,
    blocked: &[(u16, u16)],
    allow_only: Option<&[u16]>,
    owned: &[(u32, u16)],
) -> Vec<String> {
    let mut ranges = vec![(adb_port, adb_port), (USER_ADB_PORT, USER_ADB_PORT)];
    ranges.extend(blocked.iter().map(|&(lo, hi)| (lo.min(hi), lo.max(hi))));
    ranges.push(EPHEMERAL_PORTS);
    let mut specs: Vec<String> = Vec::new();
    for (lo, hi) in ranges {
        let spec = if lo == hi {
            lo.to_string()
        } else {
            format!("{lo}:{hi}")
        };
        if !specs.contains(&spec) {
            specs.push(spec);
        }
    }
    let (mode, allow) = match allow_only {
        Some(ports) => (
            "allow",
            ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(" "),
        ),
        None => ("base", String::new()),
    };
    let owned_list = owned
        .iter()
        .map(|(uid, port)| format!("{uid}:{port}"))
        .collect::<Vec<_>>()
        .join(" ");
    // Short on purpose (one adb argument): the rules are made by loops
    // over these lists, which hold only numbers.
    let script = format!(
        r#"mode="{mode}" allow="{allow}" private="{private}" dns="{dns}" owned="{owned}"
[ "$(id -u)" = 0 ] || {{ echo "not root" >&2; exit 1; }}
fail() {{ echo "$t: $1" >&2; exit 1; }}
add() {{ "$t" -w -A AEMU_HOST_NEXT "$@" || fail "a rule can't be added"; }}
for t in iptables ip6tables; do
  if [ "$t" = iptables ]; then h={HOST_V4}; d=$dns; else h={HOST_V6}; d={DNS_V6}; fi
  "$t" -w -N AEMU_HOST_NEXT 2>/dev/null
  "$t" -w -F AEMU_HOST_NEXT || fail "the new chain can't be made"
  if [ "$mode" = allow ]; then
    for p in $allow; do add -d "$h" -p tcp --dport "$p" -j RETURN; done
    for o in $owned; do add -d "$h" -m owner --uid-owner "${{o%%:*}}" -p tcp --dport "${{o#*:}}" -j RETURN; done
    add -d "$h" -p tcp -j REJECT; add -d "$h" -p udp -j REJECT
  else
    for s in $private; do for p in tcp udp; do add -d "$h" -p "$p" --dport "$s" -j REJECT; done; done
  fi
  for a in $d; do
    add -d "$a" -p udp --dport 53 -j RETURN; add -d "$a" -p tcp --dport 53 -j RETURN
    add -d "$a" -p tcp -j REJECT; add -d "$a" -p udp -j REJECT
  done
  "$t" -w -C OUTPUT -j AEMU_HOST_NEXT 2>/dev/null ||
    "$t" -w -I OUTPUT -j AEMU_HOST_NEXT || fail "the new chain can't be hooked into OUTPUT"
{REMOVE_OLD}  "$t" -w -E AEMU_HOST_NEXT AEMU_HOST || fail "the new chain can't be renamed"
done"#,
        private = specs.join(" "),
        dns = DNS_V4.join(" "),
        owned = owned_list,
    );
    ["sh".to_owned(), "-c".to_owned(), script].to_vec()
}

/// The reason, when a [`host_isolation_args`] script failed in the IPv6
/// table only: the IPv4 table is done first, so its rules are in force.
/// `None` for any other failure (root, the IPv4 table).
pub fn host_isolation_ipv6_failure(stderr: &str) -> Option<&str> {
    stderr
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())?
        .strip_prefix("ip6tables: ")
}

/// Unhooks (every copy, at most 8; also the `-d 10.0.2.2` hook of the
/// first version) and removes `AEMU_HOST` in table `$t`; an error when it
/// stays hooked.
const REMOVE_OLD: &str = r#"n=0
while [ "$n" -lt 8 ] && "$t" -w -D OUTPUT -j AEMU_HOST 2>/dev/null; do n=$((n + 1)); done
while [ "$n" -lt 16 ] && "$t" -w -D OUTPUT -d 10.0.2.2 -j AEMU_HOST 2>/dev/null; do n=$((n + 1)); done
"$t" -w -F AEMU_HOST 2>/dev/null
"$t" -w -X AEMU_HOST 2>/dev/null
if "$t" -w -C OUTPUT -j AEMU_HOST 2>/dev/null; then fail "the old chain is still hooked"; fi
"#;

/// The device-shell arguments that remove the host isolation rules from
/// both tables (also a half-made new chain). Idempotent.
pub fn host_isolation_off_args() -> Vec<String> {
    let script = format!(
        r#"[ "$(id -u)" = 0 ] || {{ echo "not root" >&2; exit 1; }}
fail() {{ echo "$t: $1" >&2; exit 1; }}
for t in iptables ip6tables; do
{REMOVE_OLD}n=0
while [ "$n" -lt 8 ] && "$t" -w -D OUTPUT -j AEMU_HOST_NEXT 2>/dev/null; do n=$((n + 1)); done
"$t" -w -F AEMU_HOST_NEXT 2>/dev/null
"$t" -w -X AEMU_HOST_NEXT 2>/dev/null
done
exit 0"#
    );
    ["sh".to_owned(), "-c".to_owned(), script].to_vec()
}

#[cfg(test)]
pub(crate) mod tests {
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
    /// `-t <table>` keeps that table in `$STATE/<name>.<table>` (the
    /// filter table stays `$STATE/<name>`); `-S <chain>` lists the chain as
    /// `-N <chain>` and its rules as `-A <chain> <spec>` lines.
    #[cfg(unix)]
    pub(crate) fn fake_bin(dir: &std::path::Path) -> std::path::PathBuf {
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let tables = r#"f="$STATE/$(basename "$0")"
[ "$1" = -w ] && shift
tn=""
if [ "$1" = -t ]; then [ "$2" = filter ] || { f="$f.$2"; tn="-t $2 "; }; shift 2; fi
touch "$f"
op=$1; chain=$2; shift 2; rule="$chain $*"
echo "$(basename "$0") $tn$op $rule" >> "$STATE/log"
case "$op" in
  -S) grep -qxF "chain $chain" "$f" || exit 1; echo "-N $chain"
      grep "^$chain " "$f" | sed "s/^/-A /" ;;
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
    pub(crate) fn run(args: &[String], bin: &std::path::Path, state: &std::path::Path) -> bool {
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
    pub(crate) fn table_of(state: &std::path::Path, name: &str) -> Vec<String> {
        std::fs::read_to_string(state.join(name))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    #[cfg(unix)]
    pub(crate) fn table(state: &std::path::Path) -> Vec<String> {
        table_of(state, "iptables")
    }

    /// The chain's rules for `addr` (without the chain name).
    #[cfg(unix)]
    fn rules_for(state: &std::path::Path, name: &str, addr: &str) -> Vec<String> {
        let prefix = format!("AEMU_HOST -d {addr} ");
        table_of(state, name)
            .iter()
            .filter_map(|r| r.strip_prefix(&prefix).map(str::to_owned))
            .collect()
    }

    /// The private adb port the tests use (not 5037, which is always in).
    const PRIVATE: u16 = 5137;
    const RANGES: [(u16, u16); 2] = [(5554, 5683), (8554, 8682)];

    #[cfg(unix)]
    #[test]
    fn host_isolation_blocks_our_ports_and_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake_bin(tmp.path());
        let state = tmp.path();
        let base = host_isolation_args(PRIVATE, &RANGES, None);
        assert!(run(&base, &bin, state));
        let mut want = vec![];
        for spec in ["5137", "5037", "5554:5683", "8554:8682", "49152:65535"] {
            for proto in ["tcp", "udp"] {
                want.push(format!("-p {proto} --dport {spec} -j REJECT"));
            }
        }
        assert_eq!(rules_for(state, "iptables", "10.0.2.2"), want);
        // One hook, no destination on it (the rules carry theirs).
        let hooks: Vec<String> = table(state)
            .into_iter()
            .filter(|r| r.starts_with("OUTPUT"))
            .collect();
        assert_eq!(hooks, ["OUTPUT -j AEMU_HOST"]);
        let once = (table(state), table_of(state, "ip6tables"));
        assert!(run(&base, &bin, state), "again");
        assert_eq!(
            (table(state), table_of(state, "ip6tables")),
            once,
            "nothing stacked"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_base_set_always_holds_the_users_adb_and_the_ephemeral_range() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake_bin(tmp.path());
        let state = tmp.path();
        assert!(run(&host_isolation_args(PRIVATE, &[], None), &bin, state));
        let rules = rules_for(state, "iptables", "10.0.2.2");
        for spec in ["5037", "49152:65535", "5137"] {
            for proto in ["tcp", "udp"] {
                let rule = format!("-p {proto} --dport {spec} -j REJECT");
                assert!(rules.contains(&rule), "{rule}: {rules:?}");
            }
        }
    }

    #[test]
    fn the_script_stays_short() {
        // One adb argument; a long one was seen torn in the fake adb's log.
        let s = &host_isolation_args(PRIVATE, &RANGES, Some(&[41000, 42000]))[2];
        assert!(s.len() < 2048, "{}", s.len());
    }

    #[cfg(unix)]
    #[test]
    fn ipv6_rules_mirror_the_ipv4_host_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake_bin(tmp.path());
        let state = tmp.path();
        for allow in [None, Some(&[41000u16][..])] {
            assert!(run(
                &host_isolation_args(PRIVATE, &RANGES, allow),
                &bin,
                state
            ));
            let v4 = rules_for(state, "iptables", "10.0.2.2");
            assert!(!v4.is_empty());
            assert_eq!(rules_for(state, "ip6tables", "fec0::2"), v4, "{allow:?}");
            assert_eq!(
                table_of(state, "ip6tables")
                    .iter()
                    .filter(|r| r.starts_with("OUTPUT"))
                    .count(),
                1
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_ipv6_dns_alias_is_limited_to_port_53_too() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake_bin(tmp.path());
        let state = tmp.path();
        for allow in [None, Some(&[41000u16][..])] {
            assert!(run(
                &host_isolation_args(PRIVATE, &RANGES, allow),
                &bin,
                state
            ));
            assert_eq!(
                rules_for(state, "ip6tables", "fec0::3"),
                [
                    "-p udp --dport 53 -j RETURN",
                    "-p tcp --dport 53 -j RETURN",
                    "-p tcp -j REJECT",
                    "-p udp -j REJECT",
                ],
                "{allow:?}"
            );
            // The IPv4 aliases stay out of the IPv6 table.
            assert!(rules_for(state, "ip6tables", "10.0.2.3").is_empty());
        }
    }

    /// Runs `args`; its exit status and stderr.
    #[cfg(unix)]
    pub(crate) fn run_err(
        args: &[String],
        bin: &std::path::Path,
        state: &std::path::Path,
    ) -> (bool, String) {
        let path = format!("{}:/usr/bin:/bin", bin.display());
        let out = std::process::Command::new(&args[0])
            .args(&args[1..])
            .env("PATH", path)
            .env("STATE", state)
            .output()
            .unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    #[cfg(unix)]
    #[test]
    fn a_missing_ip6tables_leaves_the_ipv4_rules_and_says_only_ipv6_failed() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake_bin(tmp.path());
        std::fs::remove_file(bin.join("ip6tables")).unwrap();
        let state = tmp.path();
        let (ok, stderr) = run_err(&host_isolation_args(PRIVATE, &RANGES, None), &bin, state);
        assert!(!ok);
        let why = host_isolation_ipv6_failure(&stderr).unwrap_or_else(|| panic!("{stderr}"));
        assert!(why.contains("can't be made"), "{why}");
        // The IPv4 set is in place.
        assert!(!rules_for(state, "iptables", "10.0.2.2").is_empty());
        assert!(table_of(state, "iptables").contains(&"OUTPUT -j AEMU_HOST".to_owned()));
        // An IPv4 (or root) failure is never taken for an IPv6-only one.
        assert_eq!(host_isolation_ipv6_failure("not root"), None);
        assert_eq!(
            host_isolation_ipv6_failure("iptables: a rule can't be added"),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn dns_aliases_allow_port_53_only() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake_bin(tmp.path());
        let state = tmp.path();
        for allow in [None, Some(&[41000u16][..])] {
            assert!(run(
                &host_isolation_args(PRIVATE, &RANGES, allow),
                &bin,
                state
            ));
            for n in 3..=6 {
                assert_eq!(
                    rules_for(state, "iptables", &format!("10.0.2.{n}")),
                    [
                        "-p udp --dport 53 -j RETURN",
                        "-p tcp --dport 53 -j RETURN",
                        "-p tcp -j REJECT",
                        "-p udp -j REJECT",
                    ],
                    "10.0.2.{n} {allow:?}"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn host_isolation_allows_only_the_listener_while_the_proxy_is_on() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake_bin(tmp.path());
        let state = tmp.path();
        assert!(run(
            &host_isolation_args(PRIVATE, &RANGES, None),
            &bin,
            state
        ));
        assert!(run(
            &host_isolation_args(PRIVATE, &RANGES, Some(&[41000])),
            &bin,
            state
        ));
        assert_eq!(
            rules_for(state, "iptables", "10.0.2.2"),
            [
                "-p tcp --dport 41000 -j RETURN",
                "-p tcp -j REJECT",
                "-p udp -j REJECT",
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
        let second = log.rfind("iptables -I OUTPUT -j AEMU_HOST_NEXT").unwrap();
        let unhook = log.rfind("iptables -D OUTPUT -j AEMU_HOST").unwrap();
        assert!(second < unhook, "{log}");
        // Two ports while the listener moves.
        assert!(run(
            &host_isolation_args(PRIVATE, &[], Some(&[41000, 42000])),
            &bin,
            state
        ));
        assert_eq!(
            rules_for(state, "iptables", "10.0.2.2")
                .iter()
                .filter(|r| r.contains("-j RETURN"))
                .count(),
            2
        );
    }

    #[cfg(unix)]
    #[test]
    fn host_isolation_lets_each_pair_through_for_its_uid_only() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake_bin(tmp.path());
        let state = tmp.path();
        let owned = [(10_123, 50_000), (10_123, 50_001), (10_200, 50_002)];
        assert!(run(
            &host_isolation_owned_args(PRIVATE, &RANGES, Some(&[41000]), &owned),
            &bin,
            state
        ));
        assert_eq!(
            rules_for(state, "iptables", "10.0.2.2"),
            [
                "-p tcp --dport 41000 -j RETURN",
                "-m owner --uid-owner 10123 -p tcp --dport 50000 -j RETURN",
                "-m owner --uid-owner 10123 -p tcp --dport 50001 -j RETURN",
                "-m owner --uid-owner 10200 -p tcp --dport 50002 -j RETURN",
                "-p tcp -j REJECT",
                "-p udp -j REJECT",
            ]
        );
        assert_eq!(
            rules_for(state, "ip6tables", "fec0::2"),
            rules_for(state, "iptables", "10.0.2.2")
        );
        // Without the proxy (base mode) no pair is let through.
        assert!(run(
            &host_isolation_owned_args(PRIVATE, &RANGES, None, &owned),
            &bin,
            state
        ));
        assert!(
            !rules_for(state, "iptables", "10.0.2.2")
                .iter()
                .any(|r| r.contains("owner"))
        );
        // Eight uids' pairs and two listener ports still make one short
        // adb argument.
        let many: Vec<(u32, u16)> = (0..16u16)
            .map(|n| (19_990 + u32::from(n / 2), 65_000 + n))
            .collect();
        let s = &host_isolation_owned_args(PRIVATE, &RANGES, Some(&[41000, 42000]), &many)[2];
        assert!(s.len() < 2048, "{}", s.len());
    }

    #[cfg(unix)]
    #[test]
    fn host_isolation_is_removed_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake_bin(tmp.path());
        let state = tmp.path();
        assert!(run(
            &host_isolation_args(PRIVATE, &RANGES, None),
            &bin,
            state
        ));
        assert!(!table(state).is_empty());
        assert!(run(&host_isolation_off_args(), &bin, state));
        assert!(run(&host_isolation_off_args(), &bin, state), "twice");
        assert_eq!(table(state), Vec::<String>::new());
        assert_eq!(table_of(state, "ip6tables"), Vec::<String>::new());
    }

    #[test]
    fn host_isolation_script_holds_only_numbers_from_rust() {
        let s = &host_isolation_args(PRIVATE, &[(5683, 5554)], Some(&[41000]))[2];
        let first = s.lines().next().unwrap();
        // A reversed range is put in order; the lists hold numbers only.
        assert_eq!(
            first,
            r#"mode="allow" allow="41000" private="5137 5037 5554:5683 49152:65535" dns="10.0.2.3 10.0.2.4 10.0.2.5 10.0.2.6" owned="""#
        );
    }
}
